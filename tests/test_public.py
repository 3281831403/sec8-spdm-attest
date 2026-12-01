"""Public contract tests for SPDM attestation."""

from __future__ import annotations

import hashlib

import pytest

from spdmatt import (
    advance_attest,
    negotiate_version,
    open_attest,
    parse_measurements,
    parse_version,
    transcript_hash,
    verify_attestation,
    verify_measurements,
    verify_signature,
)

NONCE = "aa" * 16
KEY = "bb" * 32
M0 = "11" * 32
M1 = "22" * 32
TRANSCRIPT = ["0102", "0304"]
DIGEST = hashlib.sha256(b"\x01\x02\x03\x04").hexdigest()
SIGNATURE = hashlib.sha256(
    bytes.fromhex(DIGEST) + bytes.fromhex(NONCE) + bytes.fromhex(KEY)
).hexdigest()


def make_spec():
    return {
        "versions": ["1.0", "1.2"],
        "responder": ["1.1", "1.2"],
        "slot_mask": 0x02,
        "nonce": NONCE,
        "measurements": [
            {"index": 0, "digest": M0},
            {"index": 1, "digest": M1},
        ],
        "reference": {0: M0, 1: M1},
        "transcript": list(TRANSCRIPT),
        "signature": SIGNATURE,
        "key": KEY,
    }


def test_versions_are_negotiated_to_the_highest_common() -> None:
    assert parse_version("1.3") == (1, 3)
    assert parse_version("1.0") == (1, 0)
    for bad in ("1.4", "2.0", "01.2", "1", "1.2.3", ""):
        with pytest.raises(ValueError):
            parse_version(bad)
    assert negotiate_version(["1.0", "1.2"], ["1.1", "1.2"]) == "1.2"
    assert negotiate_version(["1.0", "1.3"], ["1.3"]) == "1.3"
    with pytest.raises(ValueError):
        negotiate_version(["1.0"], ["1.2"])
    with pytest.raises(ValueError):
        negotiate_version(["1.0", "1.0"], ["1.0"])
    with pytest.raises(ValueError):
        negotiate_version([], ["1.0"])


def test_measurement_blocks_are_ordered() -> None:
    parsed = parse_measurements(make_spec()["measurements"])
    assert [item["index"] for item in parsed] == [0, 1]
    with pytest.raises(ValueError):
        parse_measurements(
            [{"index": 1, "digest": M1}, {"index": 0, "digest": M0}]
        )
    with pytest.raises(ValueError):
        parse_measurements([{"index": 0, "digest": M0}, {"index": 0, "digest": M1}])
    with pytest.raises(ValueError):
        parse_measurements([{"index": 256, "digest": M0}])
    with pytest.raises(ValueError):
        parse_measurements([{"index": 0, "digest": "11" * 31}])
    with pytest.raises(ValueError):
        parse_measurements([])


def test_reference_coverage_is_exact() -> None:
    entries = make_spec()["measurements"]
    assert verify_measurements(entries, {0: M0, 1: M1}) is True
    with pytest.raises(ValueError):
        verify_measurements(entries, {0: M0})
    with pytest.raises(ValueError):
        verify_measurements(entries, {0: M0, 1: M1, 2: M0})
    with pytest.raises(ValueError):
        verify_measurements(entries, {0: M1, 1: M1})


def test_transcript_and_signature_bind_the_nonce() -> None:
    assert transcript_hash(TRANSCRIPT) == DIGEST
    assert transcript_hash(["01", "02", "03", "04"], "sha256") == DIGEST
    assert verify_signature(DIGEST, NONCE, KEY, SIGNATURE) is True
    with pytest.raises(ValueError):
        verify_signature(DIGEST, "cc" * 16, KEY, SIGNATURE)
    with pytest.raises(ValueError):
        verify_signature(DIGEST, NONCE, KEY, "00" * 32)
    with pytest.raises(ValueError):
        transcript_hash([])
    with pytest.raises(ValueError):
        transcript_hash(["01"], "md5")
    with pytest.raises(ValueError):
        transcript_hash(["0"])


def test_attestation_pipeline_is_ordered_and_atomic() -> None:
    spec = make_spec()
    session = open_attest(spec)
    with pytest.raises(ValueError):
        advance_attest(session, "measured")
    negotiated = advance_attest(session, "negotiated")
    assert negotiated["version"] == "1.2"
    with pytest.raises(ValueError):
        advance_attest(negotiated, "signed")
    measured = advance_attest(negotiated, "measured")
    signed = advance_attest(measured, "signed")
    assert signed["transcript"] == DIGEST
    verified = advance_attest(signed, "verified")
    assert verified["verified"] is True
    assert session["stage"] == "received"
    assert session["version"] is None
    result = verify_attestation(spec)
    assert result == {
        "verified": True,
        "version": "1.2",
        "measurements": 2,
        "transcript": DIGEST,
        "nonce": NONCE,
    }
    multi_slot = make_spec()
    multi_slot["slot_mask"] = 0x03
    with pytest.raises(ValueError):
        verify_attestation(multi_slot)
    short = make_spec()
    short["nonce"] = "aa"
    with pytest.raises(ValueError):
        verify_attestation(short)