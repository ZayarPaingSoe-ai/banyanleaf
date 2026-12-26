"""Three-tier Ed25519 trust governance, deterministic ZIP I/O, and pack verification."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from banyanleaf.constants import (
    ED25519_PUBKEY_BYTES,
    ED25519_SIGNATURE_BYTES,
    HAZARD_SLUG_RE,
    MIN_ROOT_QUORUM,
    PACK_ID_RE,
    REQUIRED_ISSUER_FIELDS,
    REQUIRED_MANIFEST_FIELDS,
    REQUIRED_SIGNED_MEMBERS,
    REQUIRED_TRUST_PAYLOAD_FIELDS,
    REQUIRED_UNSIGNED_MEMBERS,
    VALID_KEY_ROLES,
    VALID_PACK_KINDS,
    ZIP_CREATE_SYSTEM_UNIX,
    ZIP_FIXED_TIMESTAMP,
    ZIP_UNIX_FILE_ATTR,
    ZIP_UTF8_FLAG,
    CryptoError,
    VerifyErrorCode,
    VerifyStatus,
)


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize ``obj`` to canonical UTF-8 JSON bytes (RFC 8259, sorted keys)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def parse_iso8601_utc(value: str) -> datetime:
    """Parse an ISO 8601 timestamp requiring an explicit timezone; return UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp must be a non-empty ISO 8601 string.")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp must include timezone offset or 'Z': {value!r}")
    return dt.astimezone(timezone.utc)


def format_iso8601_utc(dt: datetime) -> str:
    """Format a timezone-aware datetime as canonical ISO 8601 UTC (``YYYY-MM-DDTHH:MM:SSZ``)."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _encode_b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _decode_b64_fixed(text: str, expected_len: int, label: str) -> bytes:
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"Invalid base64 {label}: empty value.")
    raw = base64.b64decode(text.strip(), validate=True)
    if len(raw) != expected_len:
        raise ValueError(
            f"Invalid {label} length: expected {expected_len} bytes, got {len(raw)}."
        )
    return raw


def _public_bytes_raw(pubkey: Ed25519PublicKey) -> bytes:
    return pubkey.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _load_private_key(key_path: Path) -> Ed25519PrivateKey:
    data = key_path.read_bytes()
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"Expected Ed25519 private key at {key_path}")
    return key


def _load_public_key_b64_file(pub_path: Path) -> Ed25519PublicKey:
    raw = _decode_b64_fixed(
        pub_path.read_text(encoding="utf-8"),
        ED25519_PUBKEY_BYTES,
        f"public key ({pub_path.name})",
    )
    return Ed25519PublicKey.from_public_bytes(raw)


def generate_keypair(out_dir: Path, role: str, name: str) -> dict[str, Any]:
    """Generate an Ed25519 key pair (``<name>.key`` PEM + ``<name>.pub`` raw base64)."""
    if role not in VALID_KEY_ROLES:
        raise ValueError(f"Unsupported key role {role!r}; expected one of {sorted(VALID_KEY_ROLES)}.")
    if not name or not PACK_ID_RE.match(name):
        raise ValueError(f"Invalid key label {name!r}; must match {PACK_ID_RE.pattern}.")

    out_dir.mkdir(parents=True, exist_ok=True)
    key_path = out_dir / f"{name}.key"
    pub_path = out_dir / f"{name}.pub"

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = _public_bytes_raw(public_key)
    pub_b64 = _encode_b64(pub_raw)

    key_path.write_bytes(priv_pem)
    pub_path.write_text(pub_b64 + "\n", encoding="utf-8")

    return {
        "role": role,
        "name": name,
        "key_id": sha256_hex(pub_raw)[:16],
        "private_key_path": str(key_path),
        "public_key_path": str(pub_path),
        "pubkey_ed25519": pub_b64,
    }


def write_deterministic_zip(out_path: Path, members: dict[str, bytes]) -> None:
    """Write an uncompressed, bit-for-bit deterministic ``ZIP_STORED`` archive."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_STORED) as zf:
        for name in sorted(members.keys()):
            info = zipfile.ZipInfo(filename=name, date_time=ZIP_FIXED_TIMESTAMP)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = ZIP_CREATE_SYSTEM_UNIX
            info.external_attr = ZIP_UNIX_FILE_ATTR
            info.flag_bits |= ZIP_UTF8_FLAG
            zf.writestr(info, members[name], compress_type=zipfile.ZIP_STORED)
    out_path.write_bytes(buf.getvalue())


def _is_unsafe_zip_member(name: str) -> bool:
    if not name or "\x00" in name:
        return True
    if name.startswith("/") or name.startswith("\\") or "\\" in name or ":" in name:
        return True
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return True
    return False


def inspect_archive_safely(
    archive_path: Path, *, require_signature: bool = True
) -> dict[str, bytes]:
    """Validate ZIP safety/structure and return exact archive member bytes.

    Raises ``CryptoError`` with specific ``VerifyErrorCode`` on any violation.
    """
    if not archive_path.is_file():
        raise CryptoError(
            VerifyErrorCode.ARCHIVE_INVALID, f"Archive not found: {archive_path}"
        )
    try:
        zf = zipfile.ZipFile(archive_path, mode="r")
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise CryptoError(
            VerifyErrorCode.ARCHIVE_INVALID, f"Corrupted or invalid ZIP archive: {exc}"
        ) from exc

    with zf:
        infos = zf.infolist()
        seen: set[str] = set()
        for info in infos:
            name = info.filename
            # 1. Path traversal / unsafe names checked FIRST.
            if _is_unsafe_zip_member(name):
                raise CryptoError(
                    VerifyErrorCode.ARCHIVE_PATH_TRAVERSAL,
                    f"Unsafe archive member path rejected: {name!r}",
                )
            # 2. Duplicate members rejected.
            if name in seen:
                raise CryptoError(
                    VerifyErrorCode.ARCHIVE_INVALID,
                    f"Duplicate archive member rejected: {name!r}",
                )
            seen.add(name)
            # 3. Compression rejected (must be ZIP_STORED for zero-copy reading).
            if info.compress_type != zipfile.ZIP_STORED:
                raise CryptoError(
                    VerifyErrorCode.ARCHIVE_INVALID,
                    f"Compressed archive member rejected (must be ZIP_STORED): {name!r}",
                )

        allowed = REQUIRED_SIGNED_MEMBERS if require_signature else REQUIRED_SIGNED_MEMBERS
        extra = sorted(seen - allowed)
        if extra:
            raise CryptoError(
                VerifyErrorCode.ARCHIVE_UNVERIFIED_MEMBER,
                f"Archive contains extra unverified member(s): {extra}",
            )

        missing_core = sorted(REQUIRED_UNSIGNED_MEMBERS - seen)
        if missing_core:
            raise CryptoError(
                VerifyErrorCode.ARCHIVE_MISSING_MEMBER,
                f"Archive missing required member(s): {missing_core}",
            )

        if require_signature and "manifest.sig" not in seen:
            raise CryptoError(
                VerifyErrorCode.MISSING_SIGNATURE,
                "Archive is missing detached Ed25519 signature (manifest.sig).",
            )

        members: dict[str, bytes] = {}
        try:
            for name in sorted(seen):
                members[name] = zf.read(name)
        except (zipfile.BadZipFile, RuntimeError, OSError, EOFError) as exc:
            raise CryptoError(
                VerifyErrorCode.ARCHIVE_INVALID,
                f"Failed to read archive member bytes: {exc}",
            ) from exc
        return members


def validate_manifest_dict(manifest: Any) -> dict[str, Any]:
    """Validate manifest fields, taxonomy, timestamps, and digest formatting."""
    if not isinstance(manifest, dict):
        raise CryptoError(
            VerifyErrorCode.MANIFEST_INVALID, "manifest.json must be a JSON object."
        )
    missing = sorted(REQUIRED_MANIFEST_FIELDS - set(manifest.keys()))
    if missing:
        raise CryptoError(
            VerifyErrorCode.MANIFEST_INVALID,
            f"manifest.json missing required field(s): {missing}",
        )
    if manifest["pack_kind"] not in VALID_PACK_KINDS:
        raise CryptoError(
            VerifyErrorCode.MANIFEST_INVALID,
            f"Invalid pack_kind: {manifest['pack_kind']!r}",
        )
    pack_id = manifest["pack_id"]
    if not isinstance(pack_id, str) or not PACK_ID_RE.match(pack_id):
        raise CryptoError(
            VerifyErrorCode.MANIFEST_INVALID, f"Invalid pack_id: {pack_id!r}"
        )
    hazards = manifest["hazards"]
    if not isinstance(hazards, list) or not hazards:
        raise CryptoError(
            VerifyErrorCode.MANIFEST_INVALID, "manifest.hazards must be a non-empty list."
        )
    for slug in hazards:
        if not isinstance(slug, str) or not HAZARD_SLUG_RE.match(slug):
            raise CryptoError(
                VerifyErrorCode.MANIFEST_INVALID, f"Invalid hazard slug: {slug!r}"
            )
    try:
        pub_dt = parse_iso8601_utc(manifest["published_utc"])
        exp_dt = parse_iso8601_utc(manifest["expires_utc"])
    except ValueError as exc:
        raise CryptoError(VerifyErrorCode.MANIFEST_INVALID, str(exc)) from exc
    if exp_dt < pub_dt:
        raise CryptoError(
            VerifyErrorCode.MANIFEST_INVALID,
            "manifest.expires_utc must not precede manifest.published_utc.",
        )
    digest = manifest["sha256_sqlite"]
    if not isinstance(digest, str) or len(digest) != 64:
        raise CryptoError(
            VerifyErrorCode.MANIFEST_INVALID,
            "manifest.sha256_sqlite must be a 64-character lowercase hex SHA-256 string.",
        )
    try:
        bytes.fromhex(digest)
    except ValueError as exc:
        raise CryptoError(
            VerifyErrorCode.MANIFEST_INVALID, "manifest.sha256_sqlite is not valid hex."
        ) from exc
    return manifest


def _validate_trust_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise CryptoError(
            VerifyErrorCode.TRUST_LIST_INVALID,
            "Trust list payload must be a JSON object.",
        )
    missing = sorted(REQUIRED_TRUST_PAYLOAD_FIELDS - set(payload.keys()))
    if missing:
        raise CryptoError(
            VerifyErrorCode.TRUST_LIST_INVALID,
            f"Trust list payload missing required field(s): {missing}",
        )
    seq = payload["sequence"]
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        raise CryptoError(
            VerifyErrorCode.TRUST_LIST_INVALID,
            "Trust list sequence must be a positive integer.",
        )
    try:
        parse_iso8601_utc(payload["generated_utc"])
    except ValueError as exc:
        raise CryptoError(VerifyErrorCode.TRUST_LIST_INVALID, str(exc)) from exc
    if not isinstance(payload["revoked_pubkeys"], list):
        raise CryptoError(
            VerifyErrorCode.TRUST_LIST_INVALID,
            "Trust list revoked_pubkeys must be a list.",
        )
    if not isinstance(payload["issuers"], list):
        raise CryptoError(
            VerifyErrorCode.TRUST_LIST_INVALID, "Trust list issuers must be a list."
        )
    for issuer in payload["issuers"]:
        if not isinstance(issuer, dict):
            raise CryptoError(
                VerifyErrorCode.TRUST_LIST_INVALID, "Each issuer entry must be an object."
            )
        imissing = sorted(REQUIRED_ISSUER_FIELDS - set(issuer.keys()))
        if imissing:
            raise CryptoError(
                VerifyErrorCode.TRUST_LIST_INVALID,
                f"Issuer entry missing required field(s): {imissing}",
            )
    return payload


def sign_trust_list(
    trust_list_path: Path, key_paths: list[Path], out_path: Path
) -> dict[str, Any]:
    """Sign canonical ``trust-list.json`` payload with the supplied Root private keys."""
    if not key_paths:
        raise ValueError("At least one Root signing key must be provided.")
    raw = json.loads(trust_list_path.read_text(encoding="utf-8"))
    payload = raw["payload"] if isinstance(raw, dict) and "payload" in raw else raw
    _validate_trust_payload(payload)

    payload_bytes = canonical_json_bytes(payload)
    signatures: list[dict[str, str]] = []
    for kp in key_paths:
        priv = _load_private_key(kp)
        pub_raw = _public_bytes_raw(priv.public_key())
        sig = priv.sign(payload_bytes)
        signatures.append(
            {
                "key_id": sha256_hex(pub_raw)[:16],
                "pubkey_ed25519": _encode_b64(pub_raw),
                "sig_ed25519": _encode_b64(sig),
            }
        )

    signed_doc = {"payload": payload, "signatures": signatures}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(signed_doc, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {
        "out_path": str(out_path),
        "sequence": payload["sequence"],
        "signatures_count": len(signatures),
        "key_ids": [s["key_id"] for s in signatures],
    }


def sign_archive(archive_path: Path, key_path: Path, issuer_id: str) -> dict[str, Any]:
    """Sign an archive's canonical ``manifest.json`` with an Ed25519 issuer key."""
    if not issuer_id or not PACK_ID_RE.match(issuer_id):
        raise ValueError(f"Invalid issuer_id {issuer_id!r}.")

    members = inspect_archive_safely(archive_path, require_signature=False)
    sqlite_bytes = members["content.sqlite"]
    try:
        manifest = json.loads(members["manifest.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoError(
            VerifyErrorCode.MANIFEST_INVALID, f"Invalid manifest.json: {exc}"
        ) from exc

    validate_manifest_dict(manifest)
    actual_sha = sha256_hex(sqlite_bytes)
    if actual_sha != manifest["sha256_sqlite"]:
        raise CryptoError(
            VerifyErrorCode.SQLITE_HASH_MISMATCH,
            "content.sqlite SHA-256 does not match manifest.sha256_sqlite before signing.",
        )

    manifest["issuer_id"] = issuer_id
    manifest_bytes = canonical_json_bytes(manifest)

    priv = _load_private_key(key_path)
    sig_bytes = priv.sign(manifest_bytes)
    if len(sig_bytes) != ED25519_SIGNATURE_BYTES:
        raise RuntimeError("Unexpected Ed25519 signature length.")

    write_deterministic_zip(
        archive_path,
        {
            "content.sqlite": sqlite_bytes,
            "manifest.json": manifest_bytes,
            "manifest.sig": sig_bytes,
        },
    )
    archive_bytes = archive_path.read_bytes()
    return {
        "archive_path": str(archive_path),
        "pack_id": manifest["pack_id"],
        "pack_kind": manifest["pack_kind"],
        "issuer_id": issuer_id,
        "sha256_sqlite": actual_sha,
        "sha256_archive": sha256_hex(archive_bytes),
        "archive_bytes": len(archive_bytes),
    }


def _load_trusted_root_keys(root_keys_dir: Path) -> set[bytes]:
    if not root_keys_dir.is_dir():
        raise CryptoError(
            VerifyErrorCode.TRUST_LIST_INVALID,
            f"Root keys directory does not exist: {root_keys_dir}",
        )
    trusted: set[bytes] = set()
    for pub_file in sorted(root_keys_dir.glob("*.pub")):
        try:
            pub = _load_public_key_b64_file(pub_file)
            trusted.add(_public_bytes_raw(pub))
        except (OSError, ValueError) as exc:
            raise CryptoError(
                VerifyErrorCode.TRUST_LIST_INVALID,
                f"Failed to load trusted root key {pub_file.name}: {exc}",
            ) from exc
    if not trusted:
        raise CryptoError(
            VerifyErrorCode.TRUST_LIST_INVALID,
            f"No trusted Root public keys (*.pub) found in {root_keys_dir}",
        )
    return trusted


def verify_archive(
    archive_path: Path,
    trust_list_path: Path,
    root_keys_dir: Path,
    *,
    last_sequence: int | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    """Execute full offline 3-tier verification and return the structured report."""
    now_dt = (
        parse_iso8601_utc(now_iso) if now_iso is not None else datetime.now(timezone.utc)
    )
    report: dict[str, Any] = {
        "status": VerifyStatus.REJECT.value,
        "error_code": None,
        "message": "",
        "warning": False,
        "expiry_banner": None,
        "pack_id": None,
        "pack_kind": None,
        "version": None,
        "issuer_id": None,
        "trust_sequence": None,
        "valid_root_signers": 0,
        "published_utc": None,
        "expires_utc": None,
        "evaluated_at_utc": format_iso8601_utc(now_dt),
    }

    try:
        # 1. Archive safety & structure
        members = inspect_archive_safely(archive_path, require_signature=True)
        sqlite_bytes = members["content.sqlite"]
        manifest_bytes = members["manifest.json"]
        sig_bytes = members["manifest.sig"]

        # 2. Manifest parsing & validation
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CryptoError(
                VerifyErrorCode.MANIFEST_INVALID,
                f"Malformed manifest.json: {exc}",
            ) from exc
        validate_manifest_dict(manifest)

        report["pack_id"] = manifest["pack_id"]
        report["pack_kind"] = manifest["pack_kind"]
        report["version"] = manifest["version"]
        report["issuer_id"] = manifest["issuer_id"]
        report["published_utc"] = manifest["published_utc"]
        report["expires_utc"] = manifest["expires_utc"]

        # 3. SQLite integrity check
        actual_sha = sha256_hex(sqlite_bytes)
        if actual_sha != manifest["sha256_sqlite"]:
            raise CryptoError(
                VerifyErrorCode.SQLITE_HASH_MISMATCH,
                f"SQLite SHA-256 mismatch: expected {manifest['sha256_sqlite']}, got {actual_sha}.",
            )

        # 4. Signed trust list & 2-of-3 distinct Root quorum
        try:
            signed_trust = json.loads(trust_list_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CryptoError(
                VerifyErrorCode.TRUST_LIST_INVALID,
                f"Failed to read/parse trust list: {exc}",
            ) from exc
        if not isinstance(signed_trust, dict):
            raise CryptoError(
                VerifyErrorCode.TRUST_LIST_INVALID,
                "Signed trust list must be a JSON object.",
            )
        if "payload" not in signed_trust or "signatures" not in signed_trust:
            raise CryptoError(
                VerifyErrorCode.TRUST_LIST_INVALID,
                "Signed trust list must contain 'payload' and 'signatures'.",
            )
        payload = _validate_trust_payload(signed_trust["payload"])
        sigs = signed_trust["signatures"]
        if not isinstance(sigs, list):
            raise CryptoError(
                VerifyErrorCode.TRUST_LIST_INVALID,
                "Trust list 'signatures' must be a list.",
            )
        report["trust_sequence"] = payload["sequence"]

        trusted_roots = _load_trusted_root_keys(root_keys_dir)
        payload_bytes = canonical_json_bytes(payload)
        valid_root_pubkeys: set[bytes] = set()
        for entry in sigs:
            if not isinstance(entry, dict):
                continue
            try:
                pub_raw = _decode_b64_fixed(
                    entry.get("pubkey_ed25519", ""),
                    ED25519_PUBKEY_BYTES,
                    "root pubkey",
                )
                sig_raw = _decode_b64_fixed(
                    entry.get("sig_ed25519", ""),
                    ED25519_SIGNATURE_BYTES,
                    "root signature",
                )
                if pub_raw not in trusted_roots:
                    continue
                pub_key = Ed25519PublicKey.from_public_bytes(pub_raw)
                pub_key.verify(sig_raw, payload_bytes)
                valid_root_pubkeys.add(pub_raw)
            except (ValueError, InvalidSignature):
                continue

        report["valid_root_signers"] = len(valid_root_pubkeys)
        if len(valid_root_pubkeys) < MIN_ROOT_QUORUM:
            raise CryptoError(
                VerifyErrorCode.INSUFFICIENT_ROOT_QUORUM,
                f"Trust list requires at least {MIN_ROOT_QUORUM} distinct valid Root signatures, got {len(valid_root_pubkeys)}.",
            )

        # 5. Anti-rollback monotonic sequence check
        if last_sequence is not None and payload["sequence"] < last_sequence:
            raise CryptoError(
                VerifyErrorCode.TRUST_LIST_ROLLBACK,
                f"Trust list sequence rollback detected: {payload['sequence']} < last seen {last_sequence}.",
            )

        # 6. Issuer lookup & revocation checks
        issuer_id = manifest["issuer_id"]
        issuer: dict[str, Any] | None = None
        for candidate in payload["issuers"]:
            if candidate["issuer_id"] == issuer_id:
                issuer = candidate
                break
        if issuer is None:
            raise CryptoError(
                VerifyErrorCode.UNKNOWN_ISSUER,
                f"Issuer {issuer_id!r} not found in trust list.",
            )

        if issuer["status"] != "active":
            raise CryptoError(
                VerifyErrorCode.ISSUER_REVOKED,
                f"Issuer {issuer_id!r} status is {issuer['status']!r} (not active).",
            )

        try:
            issuer_pub_raw = _decode_b64_fixed(
                issuer["pubkey_ed25519"], ED25519_PUBKEY_BYTES, "issuer pubkey"
            )
        except ValueError as exc:
            raise CryptoError(VerifyErrorCode.TRUST_LIST_INVALID, str(exc)) from exc

        revoked_raw: set[bytes] = set()
        for rev in payload["revoked_pubkeys"]:
            try:
                revoked_raw.add(
                    _decode_b64_fixed(rev, ED25519_PUBKEY_BYTES, "revoked pubkey")
                )
            except ValueError as exc:
                raise CryptoError(VerifyErrorCode.TRUST_LIST_INVALID, str(exc)) from exc

        if issuer_pub_raw in revoked_raw:
            raise CryptoError(
                VerifyErrorCode.KEY_REVOKED,
                f"Public key for issuer {issuer_id!r} is listed in revoked_pubkeys.",
            )

        # 7. Issuer validity at signing/publishing time
        published_dt = parse_iso8601_utc(manifest["published_utc"])
        try:
            issuer_valid_until_dt = parse_iso8601_utc(issuer["valid_until"])
        except ValueError as exc:
            raise CryptoError(VerifyErrorCode.TRUST_LIST_INVALID, str(exc)) from exc
        if published_dt > issuer_valid_until_dt:
            raise CryptoError(
                VerifyErrorCode.ISSUER_EXPIRED_AT_SIGNING,
                f"Issuer {issuer_id!r} expired ({issuer['valid_until']}) before pack publication ({manifest['published_utc']}).",
            )

        # 8. Scope enforcement (pack_id prefix + hazards)
        prefixes = issuer["allowed_pack_prefixes"]
        if not isinstance(prefixes, list) or not any(
            isinstance(p, str) and manifest["pack_id"].startswith(p) for p in prefixes
        ):
            raise CryptoError(
                VerifyErrorCode.SCOPE_PREFIX_VIOLATION,
                f"pack_id {manifest['pack_id']!r} is outside issuer {issuer_id!r} allowed prefixes {prefixes}.",
            )

        allowed_hazards = set(issuer["allowed_hazards"])
        disallowed = sorted(set(manifest["hazards"]) - allowed_hazards)
        if disallowed:
            raise CryptoError(
                VerifyErrorCode.SCOPE_HAZARD_VIOLATION,
                f"Pack hazard(s) {disallowed} exceed issuer {issuer_id!r} allowed_hazards {sorted(allowed_hazards)}.",
            )

        # 9. Detached Ed25519 signature over exact manifest.json bytes
        if len(sig_bytes) != ED25519_SIGNATURE_BYTES:
            raise CryptoError(
                VerifyErrorCode.INVALID_SIGNATURE,
                f"manifest.sig must be exactly {ED25519_SIGNATURE_BYTES} bytes, got {len(sig_bytes)}.",
            )
        issuer_pubkey = Ed25519PublicKey.from_public_bytes(issuer_pub_raw)
        try:
            issuer_pubkey.verify(sig_bytes, manifest_bytes)
        except InvalidSignature as exc:
            raise CryptoError(
                VerifyErrorCode.INVALID_SIGNATURE,
                "Ed25519 signature verification failed for manifest.json.",
            ) from exc

        # 10. Fail-safe offline expiry check
        expires_dt = parse_iso8601_utc(manifest["expires_utc"])
        if now_dt > expires_dt:
            verified_date = published_dt.strftime("%Y-%m-%d")
            report["status"] = VerifyStatus.VALID_EXPIRED.value
            report["warning"] = True
            report["expiry_banner"] = (
                f"Guidance last verified {verified_date} — update when online"
            )
            report["message"] = (
                "All cryptographic and scope checks passed, but pack guidance is expired."
            )
        else:
            report["status"] = VerifyStatus.VALID.value
            report["message"] = "Pack signature, trust quorum, scope, and integrity verified."

    except CryptoError as exc:
        report["status"] = VerifyStatus.REJECT.value
        report["error_code"] = exc.code.value
        report["message"] = exc.message

    return report
