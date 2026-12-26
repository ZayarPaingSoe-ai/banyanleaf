"""Adversarial verification suite for BanyanLeaf v0.1.0 (Plane 1)."""

from __future__ import annotations

import json
import shutil
import sqlite3
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pymupdf
import pytest

from banyanleaf.compiler import build_pack
from banyanleaf.constants import (
    MAX_OPUS_CLIP_BYTES,
    MAX_PILOT_COMBINED_BYTES,
    BuildError,
    VerifyErrorCode,
    VerifyStatus,
)
from banyanleaf.crypto import (
    canonical_json_bytes,
    generate_keypair,
    sha256_hex,
    sign_archive,
    sign_trust_list,
    verify_archive,
    write_deterministic_zip,
)
from banyanleaf.pdf_extract import extract_pdf_to_drafts
from banyanleaf.search import search_archive

REPO_ROOT = Path(__file__).resolve().parent.parent
PILOT_ROOT = REPO_ROOT / "samples" / "mm-th-border-baseline"
BLPACK_SRC = PILOT_ROOT / "blpack_src"
BLLANG_SRC = PILOT_ROOT / "bllang_src"

ALL_PILOT_HAZARDS = [
    "evacuation",
    "first_aid",
    "flood",
    "landslide",
    "safe_water",
    "shelter",
    "trauma",
    "waterborne_hygiene",
]


def _make_ogg_opus_bytes(extra_payload: bytes = b"") -> bytes:
    """Create a minimal RFC 7845 Ogg Opus byte stream with valid OggS + OpusHead."""
    def ogg_crc(data: bytes) -> int:
        crc = 0
        for byte in data:
            crc ^= byte << 24
            for _ in range(8):
                crc = ((crc << 1) ^ 0x04C11DB7) if (crc & 0x80000000) else (crc << 1)
                crc &= 0xFFFFFFFF
        return crc

    def ogg_page(payload: bytes, htype: int, granule: int, serial: int, seq: int) -> bytes:
        segs: list[int] = []
        rem = len(payload)
        while rem >= 255:
            segs.append(255)
            rem -= 255
        segs.append(rem)
        hdr = struct.pack("<4sBBQIIIB", b"OggS", 0, htype, granule, serial, seq, 0, len(segs)) + bytes(segs)
        crc = ogg_crc(hdr + payload)
        return struct.pack("<4sBBQIIIB", b"OggS", 0, htype, granule, serial, seq, crc, len(segs)) + bytes(segs) + payload

    head = struct.pack("<8sBBHIhB", b"OpusHead", 1, 1, 312, 16000, 0, 0)
    vendor = b"BanyanLeaf-Test"
    tags = b"OpusTags" + struct.pack("<I", len(vendor)) + vendor + struct.pack("<I", 0)
    frame = bytes([0xF8, 0xFF, 0xFE]) + extra_payload
    return ogg_page(head, 2, 0, 1, 0) + ogg_page(tags, 0, 0, 1, 1) + ogg_page(frame, 4, 960, 1, 2)


@pytest.fixture()
def trust_env(tmp_path: Path) -> dict[str, Any]:
    """Create a complete 3-Root, 1-Issuer offline trust environment."""
    roots_dir = tmp_path / "roots"
    root_pub_dir = tmp_path / "root_pubs"
    issuers_dir = tmp_path / "issuers"
    root_pub_dir.mkdir(parents=True, exist_ok=True)

    r1 = generate_keypair(roots_dir, "root", "root1")
    r2 = generate_keypair(roots_dir, "root", "root2")
    r3 = generate_keypair(roots_dir, "root", "root3")
    for r in (r1, r2, r3):
        shutil.copy2(r["public_key_path"], root_pub_dir / Path(r["public_key_path"]).name)

    issuer = generate_keypair(issuers_dir, "issuer", "border_issuer")
    rogue_issuer = generate_keypair(issuers_dir, "issuer", "rogue_issuer")

    trust_payload = {
        "schema_version": "0.1.0",
        "sequence": 10,
        "generated_utc": "2026-01-10T00:00:00Z",
        "revoked_pubkeys": [],
        "issuers": [
            {
                "issuer_id": "who-redcross-border",
                "org_name": "WHO/Red Cross Border DRR Pilot",
                "pubkey_ed25519": issuer["pubkey_ed25519"],
                "allowed_pack_prefixes": ["mm-th-border-"],
                "allowed_hazards": ALL_PILOT_HAZARDS,
                "valid_until": "2027-12-31T23:59:59Z",
                "status": "active",
            }
        ],
    }
    unsigned_trust = tmp_path / "trust-list.json"
    unsigned_trust.write_text(json.dumps(trust_payload, indent=2), encoding="utf-8")
    signed_trust = tmp_path / "trust-list.signed.json"
    sign_trust_list(
        unsigned_trust,
        [Path(r1["private_key_path"]), Path(r2["private_key_path"])],
        signed_trust,
    )

    blpack = tmp_path / "mm-th-border-baseline-en.blpack"
    bllang = tmp_path / "mm-th-border-baseline-th-my.bllang"
    build_pack(BLPACK_SRC, "blpack", blpack)
    build_pack(BLLANG_SRC, "bllang", bllang)
    sign_archive(blpack, Path(issuer["private_key_path"]), "who-redcross-border")
    sign_archive(bllang, Path(issuer["private_key_path"]), "who-redcross-border")

    return {
        "tmp": tmp_path,
        "roots": (r1, r2, r3),
        "root_pub_dir": root_pub_dir,
        "issuer": issuer,
        "rogue_issuer": rogue_issuer,
        "trust_payload": trust_payload,
        "unsigned_trust": unsigned_trust,
        "signed_trust": signed_trust,
        "blpack": blpack,
        "bllang": bllang,
    }


def _rewrite_trust(tmp_path: Path, payload: dict[str, Any], key_paths: list[Path], name: str) -> Path:
    unsigned = tmp_path / f"{name}.unsigned.json"
    signed = tmp_path / f"{name}.signed.json"
    unsigned.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    sign_trust_list(unsigned, key_paths, signed)
    return signed


def _read_zip_members(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path, "r") as zf:
        return {n: zf.read(n) for n in zf.namelist()}


# --- 1. Determinism & Pilot Size Budget ---


def test_deterministic_blpack_build(tmp_path: Path) -> None:
    out1 = tmp_path / "a.blpack"
    out2 = tmp_path / "b.blpack"
    r1 = build_pack(BLPACK_SRC, "blpack", out1)
    r2 = build_pack(BLPACK_SRC, "blpack", out2)
    assert out1.read_bytes() == out2.read_bytes()
    assert r1["sha256_sqlite"] == r2["sha256_sqlite"]
    assert r1["sha256_archive"] == r2["sha256_archive"]


def test_deterministic_bllang_build(tmp_path: Path) -> None:
    out1 = tmp_path / "a.bllang"
    out2 = tmp_path / "b.bllang"
    r1 = build_pack(BLLANG_SRC, "bllang", out1)
    r2 = build_pack(BLLANG_SRC, "bllang", out2)
    assert out1.read_bytes() == out2.read_bytes()
    assert r1["sha256_sqlite"] == r2["sha256_sqlite"]
    assert r1["sha256_archive"] == r2["sha256_archive"]


def test_deterministic_signed_archive_reproducibility(trust_env: dict[str, Any]) -> None:
    tmp = trust_env["tmp"]
    issuer_key = Path(trust_env["issuer"]["private_key_path"])
    a = tmp / "signed_a.blpack"
    b = tmp / "signed_b.blpack"
    build_pack(BLPACK_SRC, "blpack", a)
    build_pack(BLPACK_SRC, "blpack", b)
    sign_archive(a, issuer_key, "who-redcross-border")
    sign_archive(b, issuer_key, "who-redcross-border")
    assert a.read_bytes() == b.read_bytes()


def test_pilot_combined_size_under_5mb_and_shelter_disclaimer(trust_env: dict[str, Any]) -> None:
    blpack_bytes = trust_env["blpack"].stat().st_size
    bllang_bytes = trust_env["bllang"].stat().st_size
    assert blpack_bytes + bllang_bytes < MAX_PILOT_COMBINED_BYTES

    members = _read_zip_members(trust_env["blpack"])
    db_file = trust_env["tmp"] / "check.sqlite"
    db_file.write_bytes(members["content.sqlite"])
    conn = sqlite3.connect(db_file)
    try:
        notes = [row[0] for row in conn.execute("SELECT notes FROM shelters").fetchall()]
        assert len(notes) >= 1
        assert all("SAMPLE DATA - NOT FOR LIVE DISPATCH" in n for n in notes)
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(journal_mode).lower() == "delete"
        page_size = conn.execute("PRAGMA page_size;").fetchone()[0]
        assert page_size == 4096
    finally:
        conn.close()


# --- 2. Safety Gates: Draft Refusal, Audio Validation & PDF Extraction ---


def test_build_refuses_draft_markdown(tmp_path: Path) -> None:
    src = tmp_path / "draft_pack"
    shutil.copytree(BLPACK_SRC, src)
    md = src / "sections" / "01_severe_bleeding_trauma.md"
    md.write_text(md.read_text(encoding="utf-8").replace("review_status: verified", "review_status: draft"), encoding="utf-8")
    with pytest.raises(BuildError, match="review_status"):
        build_pack(src, "blpack", tmp_path / "out.blpack")


def test_build_refuses_missing_review_status(tmp_path: Path) -> None:
    src = tmp_path / "missing_status"
    shutil.copytree(BLPACK_SRC, src)
    md = src / "sections" / "02_safe_water_ors.md"
    md.write_text(md.read_text(encoding="utf-8").replace("review_status: verified\n", ""), encoding="utf-8")
    with pytest.raises(BuildError, match="review_status"):
        build_pack(src, "blpack", tmp_path / "out.blpack")


def test_build_refuses_invalid_audio_magic(tmp_path: Path) -> None:
    src = tmp_path / "bad_audio"
    shutil.copytree(BLLANG_SRC, src)
    (src / "audio" / "phr_th_help.opus").write_bytes(b"RIFFfakewavdata1234567890")
    with pytest.raises(BuildError, match="OggS"):
        build_pack(src, "bllang", tmp_path / "out.bllang")


def test_build_refuses_missing_opus_head(tmp_path: Path) -> None:
    src = tmp_path / "bad_opus_head"
    shutil.copytree(BLLANG_SRC, src)
    (src / "audio" / "phr_my_help.opus").write_bytes(b"OggS" + b"\x00" * 64)
    with pytest.raises(BuildError, match="OpusHead"):
        build_pack(src, "bllang", tmp_path / "out.bllang")


def test_build_refuses_oversized_opus_clip(tmp_path: Path) -> None:
    src = tmp_path / "big_audio"
    shutil.copytree(BLLANG_SRC, src)
    oversized = _make_ogg_opus_bytes(extra_payload=b"\x00" * (MAX_OPUS_CLIP_BYTES + 100))
    assert len(oversized) > MAX_OPUS_CLIP_BYTES
    (src / "audio" / "phr_th_water.opus").write_bytes(oversized)
    with pytest.raises(BuildError, match="exceeds"):
        build_pack(src, "bllang", tmp_path / "out.bllang")


def test_extract_pdf_draft_gate_and_warnings(tmp_path: Path) -> None:
    pdf_path = tmp_path / "sample_manual.pdf"
    doc = pymupdf.open()
    page = doc.new_page(width=612, height=792)
    # Heading
    page.insert_text((50, 60), "Safe Water Protocol", fontsize=18)
    # Two-column blocks with vertical overlap + dosage + negation
    page.insert_text((50, 120), "Boil water for 3 minutes before drinking.", fontsize=11)
    page.insert_text((50, 140), "Dissolve 1 packet in 1 L clean water.", fontsize=11)
    page.insert_text((340, 120), "Do not drink raw floodwater. Never share cups.", fontsize=11)
    page.insert_text((340, 140), "Avoid touching exposed wires.", fontsize=11)
    # Table-like aligned rows
    page.insert_text((50, 220), "Age       Dose       Interval", fontsize=11)
    page.insert_text((50, 240), "Adult     200 mL     15 min", fontsize=11)
    page.insert_text((50, 260), "Child     100 mL     15 min", fontsize=11)
    doc.save(str(pdf_path))
    doc.close()

    draft_dir = tmp_path / "drafts"
    res = extract_pdf_to_drafts(pdf_path, draft_dir)
    assert res["sections_count"] >= 1
    codes = {w["code"] for w in res["warnings"]}
    assert "MULTI_COLUMN" in codes
    assert "TABLE_DETECTED" in codes
    assert "DOSAGE_OR_NUMERIC" in codes
    assert "SAFETY_NEGATION" in codes

    for fpath in res["files"]:
        text = Path(fpath).read_text(encoding="utf-8")
        assert "review_status: draft" in text

    # Attempt to compile draft output directly -> must fail
    build_src = tmp_path / "illegal_build"
    (build_src / "sections").mkdir(parents=True)
    shutil.copy2(BLPACK_SRC / "pack.yaml", build_src / "pack.yaml")
    for fpath in res["files"]:
        shutil.copy2(fpath, build_src / "sections" / Path(fpath).name)
    with pytest.raises(BuildError, match="review_status"):
        build_pack(build_src, "blpack", tmp_path / "should_fail.blpack")


# --- 3. Cryptographic Integrity, Archive Safety & Tamper Resistance ---


def test_valid_signed_blpack_and_bllang(trust_env: dict[str, Any]) -> None:
    for pack in (trust_env["blpack"], trust_env["bllang"]):
        rep = verify_archive(
            pack,
            trust_env["signed_trust"],
            trust_env["root_pub_dir"],
            last_sequence=10,
            now_iso="2026-06-01T00:00:00Z",
        )
        assert rep["status"] == VerifyStatus.VALID.value
        assert rep["error_code"] is None
        assert rep["warning"] is False
        assert rep["valid_root_signers"] == 2


def test_reject_one_byte_sqlite_tamper(trust_env: dict[str, Any]) -> None:
    members = _read_zip_members(trust_env["blpack"])
    tampered_sql = bytearray(members["content.sqlite"])
    tampered_sql[-1] ^= 0x01
    members["content.sqlite"] = bytes(tampered_sql)
    out = trust_env["tmp"] / "tampered_sql.blpack"
    write_deterministic_zip(out, members)
    rep = verify_archive(out, trust_env["signed_trust"], trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.SQLITE_HASH_MISMATCH.value


def test_reject_manifest_tamper(trust_env: dict[str, Any]) -> None:
    members = _read_zip_members(trust_env["blpack"])
    manifest = json.loads(members["manifest.json"].decode("utf-8"))
    manifest["version"] = "9.9.9"
    members["manifest.json"] = canonical_json_bytes(manifest)
    out = trust_env["tmp"] / "tampered_manifest.blpack"
    write_deterministic_zip(out, members)
    rep = verify_archive(out, trust_env["signed_trust"], trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.INVALID_SIGNATURE.value


def test_reject_swapped_signature(trust_env: dict[str, Any]) -> None:
    blpack_members = _read_zip_members(trust_env["blpack"])
    bllang_members = _read_zip_members(trust_env["bllang"])
    blpack_members["manifest.sig"] = bllang_members["manifest.sig"]
    out = trust_env["tmp"] / "swapped_sig.blpack"
    write_deterministic_zip(out, blpack_members)
    rep = verify_archive(out, trust_env["signed_trust"], trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.INVALID_SIGNATURE.value


def test_reject_missing_signature(trust_env: dict[str, Any]) -> None:
    unsigned = trust_env["tmp"] / "unsigned.blpack"
    build_pack(BLPACK_SRC, "blpack", unsigned)
    rep = verify_archive(unsigned, trust_env["signed_trust"], trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.MISSING_SIGNATURE.value


def test_reject_extra_unverified_zip_member(trust_env: dict[str, Any]) -> None:
    members = _read_zip_members(trust_env["blpack"])
    members["sneaky_payload.txt"] = b"unverified"
    out = trust_env["tmp"] / "extra_member.blpack"
    write_deterministic_zip(out, members)
    rep = verify_archive(out, trust_env["signed_trust"], trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.ARCHIVE_UNVERIFIED_MEMBER.value


def test_reject_zip_path_traversal(trust_env: dict[str, Any]) -> None:
    members = _read_zip_members(trust_env["blpack"])
    out = trust_env["tmp"] / "traversal.blpack"
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as zf:
        for k, v in members.items():
            zf.writestr(k, v)
        zf.writestr("../evil.sh", b"echo pwn")
    rep = verify_archive(out, trust_env["signed_trust"], trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.ARCHIVE_PATH_TRAVERSAL.value


def test_reject_compressed_zip_entry(trust_env: dict[str, Any]) -> None:
    members = _read_zip_members(trust_env["blpack"])
    out = trust_env["tmp"] / "deflated.blpack"
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for k, v in members.items():
            zf.writestr(k, v)
    rep = verify_archive(out, trust_env["signed_trust"], trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.ARCHIVE_INVALID.value


# --- 4. Trust Hierarchy, Quorum, Scoping, Revocation, Anti-Rollback & Expiry ---


def test_reject_revoked_issuer_status(trust_env: dict[str, Any]) -> None:
    r1, r2, _ = trust_env["roots"]
    payload = json.loads(json.dumps(trust_env["trust_payload"]))
    payload["sequence"] = 11
    payload["issuers"][0]["status"] = "revoked"
    signed = _rewrite_trust(trust_env["tmp"], payload, [Path(r1["private_key_path"]), Path(r2["private_key_path"])], "rev_status")
    rep = verify_archive(trust_env["blpack"], signed, trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.ISSUER_REVOKED.value


def test_reject_revoked_pubkey_list(trust_env: dict[str, Any]) -> None:
    r1, r2, _ = trust_env["roots"]
    payload = json.loads(json.dumps(trust_env["trust_payload"]))
    payload["sequence"] = 12
    payload["revoked_pubkeys"] = [trust_env["issuer"]["pubkey_ed25519"]]
    signed = _rewrite_trust(trust_env["tmp"], payload, [Path(r1["private_key_path"]), Path(r2["private_key_path"])], "rev_key")
    rep = verify_archive(trust_env["blpack"], signed, trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.KEY_REVOKED.value


def test_reject_unknown_issuer(trust_env: dict[str, Any]) -> None:
    pack = trust_env["tmp"] / "unknown_issuer.blpack"
    build_pack(BLPACK_SRC, "blpack", pack)
    sign_archive(pack, Path(trust_env["rogue_issuer"]["private_key_path"]), "untrusted-org")
    rep = verify_archive(pack, trust_env["signed_trust"], trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.UNKNOWN_ISSUER.value


def test_reject_scope_prefix_violation(trust_env: dict[str, Any]) -> None:
    r1, r2, _ = trust_env["roots"]
    payload = json.loads(json.dumps(trust_env["trust_payload"]))
    payload["issuers"][0]["allowed_pack_prefixes"] = ["other-region-"]
    signed = _rewrite_trust(trust_env["tmp"], payload, [Path(r1["private_key_path"]), Path(r2["private_key_path"])], "bad_prefix")
    rep = verify_archive(trust_env["blpack"], signed, trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.SCOPE_PREFIX_VIOLATION.value


def test_reject_scope_hazard_violation(trust_env: dict[str, Any]) -> None:
    r1, r2, _ = trust_env["roots"]
    payload = json.loads(json.dumps(trust_env["trust_payload"]))
    payload["issuers"][0]["allowed_hazards"] = ["flood", "shelter"]
    signed = _rewrite_trust(trust_env["tmp"], payload, [Path(r1["private_key_path"]), Path(r2["private_key_path"])], "bad_hazard")
    rep = verify_archive(trust_env["blpack"], signed, trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep["status"] == VerifyStatus.REJECT.value
    assert rep["error_code"] == VerifyErrorCode.SCOPE_HAZARD_VIOLATION.value


def test_reject_insufficient_root_quorum_1_of_3_and_duplicate(trust_env: dict[str, Any]) -> None:
    r1, _, _ = trust_env["roots"]
    r1_key = Path(r1["private_key_path"])
    # 1-of-3
    signed_one = _rewrite_trust(trust_env["tmp"], trust_env["trust_payload"], [r1_key], "quorum_1")
    rep1 = verify_archive(trust_env["blpack"], signed_one, trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep1["status"] == VerifyStatus.REJECT.value
    assert rep1["error_code"] == VerifyErrorCode.INSUFFICIENT_ROOT_QUORUM.value

    # Duplicate signature from same Root key must still count as 1 distinct signer
    signed_dup = _rewrite_trust(trust_env["tmp"], trust_env["trust_payload"], [r1_key, r1_key], "quorum_dup")
    rep2 = verify_archive(trust_env["blpack"], signed_dup, trust_env["root_pub_dir"], now_iso="2026-06-01T00:00:00Z")
    assert rep2["status"] == VerifyStatus.REJECT.value
    assert rep2["error_code"] == VerifyErrorCode.INSUFFICIENT_ROOT_QUORUM.value
    assert rep2["valid_root_signers"] == 1


def test_reject_trust_list_sequence_rollback(trust_env: dict[str, Any]) -> None:
    rep_rb = verify_archive(
        trust_env["blpack"],
        trust_env["signed_trust"],
        trust_env["root_pub_dir"],
        last_sequence=11,
        now_iso="2026-06-01T00:00:00Z",
    )
    assert rep_rb["status"] == VerifyStatus.REJECT.value
    assert rep_rb["error_code"] == VerifyErrorCode.TRUST_LIST_ROLLBACK.value

    rep_ok = verify_archive(
        trust_env["blpack"],
        trust_env["signed_trust"],
        trust_env["root_pub_dir"],
        last_sequence=10,
        now_iso="2026-06-01T00:00:00Z",
    )
    assert rep_ok["status"] == VerifyStatus.VALID.value


def test_fail_safe_valid_expired_offline_rule(trust_env: dict[str, Any]) -> None:
    rep = verify_archive(
        trust_env["blpack"],
        trust_env["signed_trust"],
        trust_env["root_pub_dir"],
        now_iso="2028-02-01T00:00:00Z",
    )
    assert rep["status"] == VerifyStatus.VALID_EXPIRED.value
    assert rep["error_code"] is None
    assert rep["warning"] is True
    assert "Guidance last verified 2026-01-15" in rep["expiry_banner"]


# --- 5. Multilingual Unspaced-Script FTS5 & Alias Search (SQLite 3.28 Compatible) ---


@pytest.mark.parametrize(
    ("query", "lang", "expected_section"),
    [
        ("bleeding", "en", "severe_bleeding_trauma"),
        ("oral rehydration", "en", "safe_water_ors"),
        ("nam thuam", None, "evacuation_shelter"),
        ("yee gyi", None, "evacuation_shelter"),
        ("ors", "en", "safe_water_ors"),
    ],
)
def test_blpack_english_and_alias_search(
    trust_env: dict[str, Any], query: str, lang: str | None, expected_section: str
) -> None:
    res = search_archive(trust_env["blpack"], query, lang=lang)
    assert res["count"] >= 1
    assert expected_section in [h["section_id"] for h in res["results"]]


@pytest.mark.parametrize(
    ("query", "lang", "expected_section"),
    [
        ("น้ำท่วม", "th", "evacuation_shelter"),
        ("ห้ามเลือด", "th", "severe_bleeding_trauma"),
        ("เกลือแร่", "th", "safe_water_ors"),
        ("ล้างมือ", "th", "waterborne_camp_hygiene"),
        ("ရေကြီးခြင်း", "my", "evacuation_shelter"),
        ("သွေးထွက်ခြင်း", "my", "severe_bleeding_trauma"),
        ("ဓာတ်ဆားရည်", "my", "safe_water_ors"),
        ("လက်ဆေး", "my", "waterborne_camp_hygiene"),
        ("nam thuam", None, "evacuation_shelter"),
        ("yee gyi", None, "evacuation_shelter"),
    ],
)
def test_bllang_unspaced_thai_burmese_fts5_and_alias_search(
    trust_env: dict[str, Any], query: str, lang: str | None, expected_section: str
) -> None:
    res = search_archive(trust_env["bllang"], query, lang=lang)
    assert res["count"] >= 1
    assert expected_section in [h["section_id"] for h in res["results"]]


def test_bllang_phrasebook_search_and_fts5_direct(trust_env: dict[str, Any]) -> None:
    # Ensure FTS5 directly matches unspaced Thai/Burmese tokens WITHOUT needing aliases
    members = _read_zip_members(trust_env["bllang"])
    db_path = trust_env["tmp"] / "fts_direct.sqlite"
    db_path.write_bytes(members["content.sqlite"])
    conn = sqlite3.connect(db_path)
    try:
        # Query unspaced compound tokens present inside search_tokens
        th_rows = conn.execute(
            "SELECT t.section_id FROM translations_fts JOIN section_translations t ON t.rowid=translations_fts.rowid WHERE translations_fts MATCH '\"ห้ามเลือด\"'"
        ).fetchall()
        assert any(r[0] == "severe_bleeding_trauma" for r in th_rows)
        my_rows = conn.execute(
            "SELECT t.section_id FROM translations_fts JOIN section_translations t ON t.rowid=translations_fts.rowid WHERE translations_fts MATCH '\"ဓာတ်ဆားရည်\"'"
        ).fetchall()
        assert any(r[0] == "safe_water_ors" for r in my_rows)
        pcount = conn.execute("SELECT COUNT(*) FROM phrasebook").fetchone()[0]
        assert pcount == 6
    finally:
        conn.close()


# --- 6. End-to-End CLI Subprocess Smoke Test ---


def test_cli_end_to_end_json_outputs(trust_env: dict[str, Any]) -> None:
    py = sys.executable
    # verify VALID -> exit 0
    proc_ok = subprocess.run(
        [
            py,
            "-m",
            "banyanleaf.cli",
            "verify",
            "--archive",
            str(trust_env["blpack"]),
            "--trust-list",
            str(trust_env["signed_trust"]),
            "--root-keys",
            str(trust_env["root_pub_dir"]),
            "--now",
            "2026-06-01T00:00:00Z",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc_ok.returncode == 0, proc_ok.stderr
    assert json.loads(proc_ok.stdout)["status"] == "VALID"

    # verify VALID_EXPIRED -> exit 0 with warning
    proc_exp = subprocess.run(
        [
            py,
            "-m",
            "banyanleaf.cli",
            "verify",
            "--archive",
            str(trust_env["blpack"]),
            "--trust-list",
            str(trust_env["signed_trust"]),
            "--root-keys",
            str(trust_env["root_pub_dir"]),
            "--now",
            "2028-01-01T00:00:00Z",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc_exp.returncode == 0, proc_exp.stderr
    exp_json = json.loads(proc_exp.stdout)
    assert exp_json["status"] == "VALID_EXPIRED"
    assert exp_json["warning"] is True

    # search Thai unspaced -> exit 0
    proc_search = subprocess.run(
        [
            py,
            "-m",
            "banyanleaf.cli",
            "search",
            "--archive",
            str(trust_env["bllang"]),
            "--query",
            "น้ำท่วม",
            "--lang",
            "th",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc_search.returncode == 0, proc_search.stderr
    s_json = json.loads(proc_search.stdout)
    assert s_json["count"] >= 1
    assert s_json["results"][0]["section_id"] == "evacuation_shelter"
