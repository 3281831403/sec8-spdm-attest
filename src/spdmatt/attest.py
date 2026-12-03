"""SPDM attestation: version negotiation, slot selection, measurement blocks,
transcript hashing, signature binding and the attestation stage machine.

The proof flow that used to be scattered across the drivers is consolidated
here.  The migration conventions enforced by this module are:

* Versions are the ``1.0``..``1.3`` form only: the major version is exactly
  ``1`` and the minor is a single digit in ``0..3``.  Leading zeros
  (``01.2``, ``1.02``), a missing segment (``1``), extra segments
  (``1.2.3``, ``1.2.3.4``) and out-of-range minors (``1.4``, ``1.10``) are
  rejected.  The requestor and responder each list acceptable versions; the
  highest value of the common set is chosen.  An empty intersection or a
  duplicate inside either list raises ``ValueError``.
* The slot mask is an 8-bit integer (``0..0xFF``) with exactly one bit set.
  Zero, multi-bit, non-integer, boolean and out-of-byte-range masks are
  rejected; the selected slot is the bit position (``0..7``).
* Measurement blocks are strictly ascending by index in ``0..255``; every
  block has exactly ``index`` and ``digest`` fields and the digest is
  exactly 32 bytes rendered as 64 lowercase hex characters.  Descending order,
  equal indices, unknown fields and wrong widths are rejected.
* The reference table corresponds to the measurement blocks one to one:
  reference key/value types are validated first, then the index sets must
  match exactly (no missing and no extra entries) and every digest must
  equal its reference value.
* The transcript hash is computed over the concatenation of the *decoded*
  message bytes in message order -- never over the hex text itself.  Only
  the two registered algorithms (``sha256``, ``sha384``) are accepted.
* The signature binds the raw bytes of the transcript digest, the nonce and
  the public key in that fixed order.  The nonce is 16..64 bytes of
  lowercase hex and a missing or out-of-range nonce is refused when the
  session is opened.  All hexadecimal material is lowercase.
* Stages are ``received -> negotiated -> measured -> signed -> verified``
  and may advance by exactly one step.  Skipping a stage, going backwards
  and repeating the current stage all raise ``ValueError``.  Every transition
  works on a deep copy and returns a fresh session; a failed transition
  leaves the caller's session exactly as it was.  Running the whole
  specification repeatedly always yields the same conclusion.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import re

STAGES = ("received", "negotiated", "measured", "signed", "verified")
SUPPORTED = (0, 1, 2, 3)
HASHES = ("sha256", "sha384")

SPEC_KEYS = {
    "versions",
    "responder",
    "slot_mask",
    "nonce",
    "measurements",
    "reference",
    "transcript",
    "signature",
    "key",
}

# Exactly "1", a dot and one minor digit in 0..3.  The anchors reject
# leading zeros ("01.2", "1.02"), missing segments ("1", "1.") and extra
# segments ("1.2.3", "1.2.3.4").
_VERSION_RE = re.compile(r"\A1\.([0-3])\Z")
# A digest is exactly 32 bytes rendered as 64 lowercase hex characters.
_DIGEST_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
# Generic lowercase hexadecimal wire material (transcript messages, nonce,
# keys, signatures).  Uppercase is deliberately not accepted: every
# hexadecimal field in the migration contract is lowercase.
_HEX_RE = re.compile(r"\A[0-9a-f]+\Z")


def _hex_bytes(value, what, minimum=None, maximum=None):
    """Decode a lowercase-hex string into raw bytes.

    Non-string/empty input, non-hex or uppercase text and odd-length strings
    are rejected, as are decoded sizes outside the optional
    ``minimum``/``maximum`` bounds (in bytes).
    """
    if not isinstance(value, str) or not value or not _HEX_RE.match(value):
        raise ValueError("%s must be lowercase hexadecimal text" % what)
    if len(value) % 2:
        raise ValueError("%s must contain whole bytes" % what)
    raw = bytes.fromhex(value)
    size = len(raw)
    if minimum is not None and size < minimum:
        raise ValueError("%s is too short: need at least %d bytes" % (what, minimum))
    if maximum is not None and size > maximum:
        raise ValueError("%s is too long: at most %d bytes" % (what, maximum))
    return raw


def parse_version(text):
    """Parse one admitted SPDM version as ``(major, minor)``.

    Only the two-segment ``1.0``..``1.3`` form is accepted.
    """
    if not isinstance(text, str):
        raise ValueError("malformed SPDM version: %r" % (text,))
    match = _VERSION_RE.match(text)
    if match is None:
        raise ValueError("unsupported SPDM version: %r" % (text,))
    return (1, int(match.group(1)))


def negotiate_version(requester, responder):
    """Choose the highest version common to both acceptable-version lists.

    Each list must be a non-empty sequence of well-formed versions with no
    duplicates; the common set must be non-empty.  The selected version is
    rendered as ``"1.<minor>"``.
    """
    if not isinstance(requester, (list, tuple)) or not requester:
        raise ValueError("requester versions must be a non-empty sequence")
    if not isinstance(responder, (list, tuple)) or not responder:
        raise ValueError("responder versions must be a non-empty sequence")

    left = [parse_version(item) for item in requester]
    right = [parse_version(item) for item in responder]

    if len(left) != len(set(left)):
        raise ValueError("requester version list must not contain duplicates")
    if len(right) != len(set(right)):
        raise ValueError("responder version list must not contain duplicates")

    common = set(left) & set(right)
    if not common:
        raise ValueError("no common SPDM version")

    major, minor = max(common)
    return "%d.%d" % (major, minor)


def parse_slot_mask(mask):
    """Validate an 8-bit slot mask that selects exactly one slot.

    Booleans are rejected even though ``bool`` is an ``int`` subclass.  The
    mask must lie in ``0..0xFF`` and have exactly one bit set, so the selected
    slot is the bit position in ``0..7``.  The mask is returned unchanged.
    """
    if isinstance(mask, bool) or not isinstance(mask, int):
        raise ValueError("slot mask must be an 8-bit integer")
    if not 0 <= mask <= 0xFF:
        raise ValueError("slot mask is out of the 8-bit range")
    if mask == 0 or (mask & (mask - 1)) != 0:
        raise ValueError("slot mask must set exactly one bit")
    return mask


def parse_measurements(entries):
    """Validate and normalize a strictly ascending measurement block.

    Every entry must be a mapping with exactly ``index`` and ``digest``;
    indices are integers (never booleans) in ``0..255`` and must be strictly
    increasing in list order; digests are exactly 32 bytes of lowercase hex.
    A new list of normalized dictionaries is returned.
    """
    if not isinstance(entries, (list, tuple)) or not entries:
        raise ValueError("a measurement block needs at least one entry")

    measurements = []
    previous = -1
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"index", "digest"}:
            raise ValueError(
                "each measurement must have exactly an integer index and a digest"
            )

        index = entry["index"]
        if isinstance(index, bool) or not isinstance(index, int):
            raise ValueError("measurement index must be an integer")
        if not 0 <= index <= 255:
            raise ValueError("measurement index must be in the range 0..255")
        if index <= previous:
            raise ValueError(
                "measurement indices must be strictly ascending: "
                "%d is not after %d" % (index, previous)
            )

        digest = entry["digest"]
        if not isinstance(digest, str) or _DIGEST_HEX_RE.match(digest) is None:
            raise ValueError(
                "measurement digest must be exactly 32 bytes of lowercase hex"
            )

        measurements.append({"index": index, "digest": digest})
        previous = index

    return measurements


def _validate_reference(reference):
    """Validate reference-table key/value types and widths before comparison."""
    if not isinstance(reference, dict):
        raise ValueError("reference table must be a mapping")
    for index, digest in reference.items():
        if isinstance(index, bool) or not isinstance(index, int):
            raise ValueError("reference keys must be integer slot indices")
        if not 0 <= index <= 255:
            raise ValueError("reference indices must be in the range 0..255")
        if not isinstance(digest, str) or _DIGEST_HEX_RE.match(digest) is None:
            raise ValueError(
                "reference digests must be exactly 32 bytes of lowercase hex"
            )


def verify_measurements(entries, reference):
    """Check that a measurement block and its reference table correspond exactly.

    Reference key/value types are validated first.  The index sets must then
    match one to one (no missing and no extra entries) and every digest must
    equal the reference digest for its index.  Returns ``True`` on success.
    """
    measurements = parse_measurements(entries)
    _validate_reference(reference)

    measured_indices = {item["index"] for item in measurements}
    reference_indices = set(reference)
    if reference_indices != measured_indices:
        missing = sorted(measured_indices - reference_indices)
        extra = sorted(reference_indices - measured_indices)
        if missing:
            raise ValueError(
                "reference table is missing measurement index %d" % missing[0]
            )
        raise ValueError(
            "reference table has an unexpected index %d" % extra[0]
        )

    for item in measurements:
        index = item["index"]
        if reference[index] != item["digest"]:
            raise ValueError(
                "measurement %d does not match its reference digest" % index
            )

    return True


def transcript_hash(messages, algorithm="sha256"):
    """Hash the concatenated decoded bytes of the transcript messages.

    Messages are processed in list order: each lowercase-hex message is
    decoded to raw bytes and the raw bytes are concatenated before hashing.
    Hashing the hex text itself is deliberately not done.  Only the two
    registered algorithms (``sha256``, ``sha384``) are accepted.
    """
    if algorithm not in HASHES:
        raise ValueError("unsupported transcript hash algorithm: %r" % (algorithm,))
    if not isinstance(messages, (list, tuple)) or not messages:
        raise ValueError("a transcript needs at least one message")

    blob = b"".join(_hex_bytes(message, "transcript message") for message in messages)
    return hashlib.new(algorithm, blob).hexdigest()


def verify_signature(transcript_digest, nonce, key, signature):
    """Verify the attestation signature over the fixed binding order.

    The signed material is the concatenation of the raw bytes of the
    transcript digest (exactly 32 bytes), the nonce (16..64 bytes) and the
    public key, in that fixed order.  The signature is the SHA-256 digest of
    that material rendered as 64 lowercase hex characters.
    """
    digest_bytes = _hex_bytes(transcript_digest, "transcript digest", 32, 32)
    nonce_bytes = _hex_bytes(nonce, "nonce", 16, 64)
    key_bytes = _hex_bytes(key, "public key")
    provided = _hex_bytes(signature, "signature", 32, 32)

    expected = hashlib.sha256(digest_bytes + nonce_bytes + key_bytes).digest()
    if not hmac.compare_digest(expected, provided):
        raise ValueError("attestation signature does not match")
    return True


def open_attest(spec):
    """Open an attestation session in the ``received`` stage.

    The frozen specification shape and the establishment-time conventions
    (lowercase hex material and the 16..64-byte nonce) are validated here, so
    a bad session is refused before any stage runs.  The specification is
    copied into the session and the caller's object is never mutated.
    """
    if not isinstance(spec, dict) or set(spec) != SPEC_KEYS:
        raise ValueError("attestation specification has an unexpected shape")

    # Establishment-time rules: the nonce must be lowercase hex and 16..64
    # bytes; the key and signature must be well-formed hex of the right width.
    _hex_bytes(spec["nonce"], "nonce", 16, 64)
    _hex_bytes(spec["key"], "public key")
    _hex_bytes(spec["signature"], "signature", 32, 32)

    mask = spec["slot_mask"]
    if isinstance(mask, bool) or not isinstance(mask, int):
        raise ValueError("slot mask must be an 8-bit integer")

    return {
        "stage": "received",
        "spec": copy.deepcopy(spec),
        "version": None,
        "measurements": None,
        "transcript": None,
        "verified": False,
    }


def advance_attest(session, stage, payload=None):
    """Return a new attestation session moved exactly one stage forward.

    The input session is never mutated: all work happens on a deep copy that
    is returned only after the transition and its checks succeed.  A failure
    therefore leaves the caller's session exactly as it was before the call.
    """
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live attestation session")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown attestation stage: %r" % (stage,))

    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError(
            "attestation stages must advance exactly one step (%s -> %s)"
            % (session["stage"], stage)
        )
    if payload is not None:
        raise ValueError("attestation stages take no payload")

    state = copy.deepcopy(session)
    spec = state["spec"]

    if stage == "negotiated":
        state["version"] = negotiate_version(spec["versions"], spec["responder"])
        parse_slot_mask(spec["slot_mask"])

    elif stage == "measured":
        state["measurements"] = parse_measurements(spec["measurements"])
        verify_measurements(state["measurements"], spec["reference"])

    elif stage == "signed":
        state["transcript"] = transcript_hash(spec["transcript"])
        verify_signature(
            state["transcript"], spec["nonce"], spec["key"], spec["signature"]
        )

    else:  # stage == "verified": the chain has already been checked step by step
        if (
            state["version"] is None
            or state["measurements"] is None
            or state["transcript"] is None
        ):
            raise ValueError("the attestation has not completed the prior stages")
        state["verified"] = True

    state["stage"] = stage
    return state


def verify_attestation(spec):
    """Run the whole ordered SPDM attestation pipeline in one call.

    The pipeline is deterministic and does not mutate ``spec``: the same
    specification always produces the same result on every invocation.
    """
    session = open_attest(spec)
    for stage in STAGES[1:]:
        session = advance_attest(session, stage)

    return {
        "verified": True,
        "version": session["version"],
        "measurements": len(session["measurements"]),
        "transcript": session["transcript"],
        "nonce": session["spec"]["nonce"],
    }
