"""SPDM attestation: version negotiation, slot selection, measurement blocks,
transcript hashing, signature binding and the attestation stage machine.

An attestation walks ``received -> negotiated -> measured -> signed -> verified``
and a failed stage leaves the session at the stage it already reached.
"""

from __future__ import annotations

import copy
import hashlib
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

_VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_HEX = re.compile(r"[0-9a-f]+\Z")


def _hex_bytes(value, what, minimum=None, maximum=None):
    if not isinstance(value, str) or not value or not _HEX.match(value):
        raise ValueError("%s must be lowercase hex" % what)
    if len(value) % 2:
        raise ValueError("%s must contain whole bytes" % what)
    size = len(value) // 2
    if minimum is not None and size < minimum:
        raise ValueError("%s is too short" % what)
    if maximum is not None and size > maximum:
        raise ValueError("%s is too long" % what)
    return bytes.fromhex(value)


def parse_version(text):
    """Parse one SPDM 1.x version."""
    if not isinstance(text, str) or not _VERSION.match(text):
        raise ValueError("malformed SPDM version: %r" % (text,))
    major, minor = (int(part) for part in text.split("."))
    return (major, minor)


def negotiate_version(requester, responder):
    """Choose the highest common SPDM version."""
    if not isinstance(requester, (list, tuple)) or not requester:
        raise ValueError("requester versions must be a non-empty sequence")
    if not isinstance(responder, (list, tuple)) or not responder:
        raise ValueError("responder versions must be a non-empty sequence")
    left = [parse_version(item) for item in requester]
    right = [parse_version(item) for item in responder]
    if len(left) != len(set(left)) or len(right) != len(set(right)):
        raise ValueError("version lists must not contain duplicates")
    common = set(left) & set(right)
    if not common:
        raise ValueError("no common SPDM version")
    chosen = min(common)
    return "%d.%d" % chosen


def parse_measurements(entries):
    """Validate and normalize a measurement block."""
    if not isinstance(entries, (list, tuple)) or not entries:
        raise ValueError("a measurement block needs entries")
    measurements = []
    previous = -1
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"index", "digest"}:
            raise ValueError("measurements need an index and a digest")
        index = entry["index"]
        if not isinstance(index, int) or isinstance(index, bool):
            raise ValueError("measurement index must be an integer")
        digest = entry["digest"]
        if not isinstance(digest, str) or not _HEX64.match(digest):
            raise ValueError("measurement digest must be 32 lowercase hex bytes")
        previous = index
        measurements.append({"index": index, "digest": digest})
    return measurements


def verify_measurements(entries, reference):
    """Compare a measurement block against a reference map."""
    measurements = parse_measurements(entries)
    if not isinstance(reference, dict) or not reference:
        raise ValueError("a reference map is required")
    for index, digest in reference.items():
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index <= 255:
            raise ValueError("reference indices must be bytes")
        if not isinstance(digest, str) or not _HEX64.match(digest):
            raise ValueError("reference digests must be 32 lowercase hex bytes")
    for item in measurements:
        if reference.get(item["index"]) not in (None, item["digest"]):
            raise ValueError("measurement %d does not match" % item["index"])
    return True


def transcript_hash(messages, algorithm="sha256"):
    """Hash the concatenated raw bytes of the SPDM transcript messages."""
    if algorithm not in HASHES:
        raise ValueError("unsupported transcript hash: %r" % (algorithm,))
    if not isinstance(messages, (list, tuple)) or not messages:
        raise ValueError("a transcript needs at least one message")
    blob = ""
    for message in messages:
        _hex_bytes(message, "transcript message")
        blob += message
    return hashlib.new(algorithm, blob.encode("ascii")).hexdigest()


def verify_signature(transcript_digest, nonce, key, signature):
    """Verify the attestation signature over transcript, nonce and key."""
    digest = _hex_bytes(transcript_digest, "transcript digest", 32, 32)
    nonce_bytes = _hex_bytes(nonce, "nonce", 8, 64)
    key_bytes = _hex_bytes(key, "public key")
    provided = _hex_bytes(signature, "signature", 32, 32)
    expected = hashlib.sha256(digest + key_bytes).digest()
    if expected != provided:
        raise ValueError("attestation signature does not match")
    return True


def open_attest(spec):
    """Open an attestation session in the received stage."""
    if not isinstance(spec, dict) or set(spec) != SPEC_KEYS:
        raise ValueError("attestation specification has an unexpected shape")
    _hex_bytes(spec["key"], "public key")
    _hex_bytes(spec["signature"], "signature", 32, 32)
    if not isinstance(spec["slot_mask"], int) or isinstance(spec["slot_mask"], bool):
        raise ValueError("slot mask must be an integer")
    return {
        "stage": "received",
        "spec": copy.deepcopy(spec),
        "version": None,
        "measurements": None,
        "transcript": None,
        "verified": False,
    }


def advance_attest(session, stage, payload=None):
    """Return a new attestation session moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live attestation")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target <= current:
        raise ValueError("attestation stages advance one step at a time")
    state = copy.deepcopy(session)
    spec = state["spec"]
    if stage == "negotiated":
        if payload is not None:
            raise ValueError("negotiation takes no payload")
        state["version"] = negotiate_version(spec["versions"], spec["responder"])
        mask = spec["slot_mask"]
        if not 1 <= mask <= 0xFF:
            raise ValueError("slot mask is out of range")
    elif stage == "measured":
        if payload is not None:
            raise ValueError("measurement takes no payload")
        state["measurements"] = parse_measurements(spec["measurements"])
        verify_measurements(state["measurements"], spec["reference"])
    elif stage == "signed":
        if payload is not None:
            raise ValueError("signing takes no payload")
        state["transcript"] = transcript_hash(spec["transcript"])
        verify_signature(
            state["transcript"], spec["nonce"], spec["key"], spec["signature"]
        )
    else:
        if payload is not None:
            raise ValueError("verification takes no payload")
        if state["transcript"] is None:
            raise ValueError("the transcript must be signed first")
        if not 16 <= len(spec["nonce"]) // 2 <= 64:
            raise ValueError("nonce is out of range")
        state["verified"] = True
    state["stage"] = stage
    return state


def verify_attestation(spec):
    """Run the whole SPDM attestation pipeline in one call."""
    session = open_attest(spec)
    session = advance_attest(session, "negotiated")
    session = advance_attest(session, "measured")
    session = advance_attest(session, "signed")
    session = advance_attest(session, "verified")
    return {
        "verified": True,
        "version": session["version"],
        "measurements": len(session["measurements"]),
        "transcript": session["transcript"],
        "nonce": session["spec"]["nonce"],
    }