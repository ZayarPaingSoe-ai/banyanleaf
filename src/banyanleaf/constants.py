"""Shared constants, taxonomy definitions, and status/error codes for BanyanLeaf v0.1.0."""

from __future__ import annotations

import re
from enum import Enum

SCHEMA_VERSION = "0.1.0"
MIN_APP_VERSION_DEFAULT = "0.1.0"

# Deterministic ZIP container rules (SPEC.md Section 4.1)
ZIP_FIXED_TIMESTAMP: tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)
ZIP_UNIX_FILE_ATTR: int = 0o100644 << 16
ZIP_CREATE_SYSTEM_UNIX: int = 3
ZIP_UTF8_FLAG: int = 0x800

REQUIRED_UNSIGNED_MEMBERS: frozenset[str] = frozenset({"content.sqlite", "manifest.json"})
REQUIRED_SIGNED_MEMBERS: frozenset[str] = frozenset(
    {"content.sqlite", "manifest.json", "manifest.sig"}
)

# SQLite determinism rules (SPEC.md Section 5.1)
SQLITE_PAGE_SIZE: int = 4096

# Opus audio validation & pilot size ceilings (SPEC.md Sections 4.4 & 5.4)
OGGS_MAGIC: bytes = b"OggS"
OPUS_HEAD_MAGIC: bytes = b"OpusHead"
MAX_OPUS_CLIP_BYTES: int = 32_768  # 32 KB per phrasebook clip
MAX_PILOT_COMBINED_BYTES: int = 5 * 1024 * 1024  # 5 MB combined .blpack + .bllang

# Ed25519 sizes (RFC 8032)
ED25519_PUBKEY_BYTES: int = 32
ED25519_SIGNATURE_BYTES: int = 64
MIN_ROOT_QUORUM: int = 2

# Extensible hazard taxonomy (SPEC.md Section 3)
HAZARD_CATEGORIES: frozenset[str] = frozenset({"health", "natural", "man_made", "general"})
CANONICAL_HAZARDS: frozenset[str] = frozenset(
    {
        "first_aid",
        "safe_water",
        "trauma",
        "evacuation",
        "shelter",
        "flood",
        "earthquake",
        "landslide",
        "fire",
        "heatwave",
        "conflict_displacement",
        "telecom_blackout",
        "waterborne_hygiene",
    }
)

HAZARD_SLUG_RE: re.Pattern[str] = re.compile(r"^[a-z0-9_]+$")
PACK_ID_RE: re.Pattern[str] = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
VALID_PACK_KINDS: frozenset[str] = frozenset({"blpack", "bllang"})
VALID_KEY_ROLES: frozenset[str] = frozenset({"root", "issuer"})

REQUIRED_MANIFEST_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "pack_kind",
        "pack_id",
        "version",
        "issuer_id",
        "lang",
        "hazards",
        "published_utc",
        "expires_utc",
        "min_app_version",
        "sha256_sqlite",
    }
)

REQUIRED_TRUST_PAYLOAD_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "sequence",
        "generated_utc",
        "revoked_pubkeys",
        "issuers",
    }
)

REQUIRED_ISSUER_FIELDS: frozenset[str] = frozenset(
    {
        "issuer_id",
        "org_name",
        "pubkey_ed25519",
        "allowed_pack_prefixes",
        "allowed_hazards",
        "valid_until",
        "status",
    }
)


class VerifyStatus(str, Enum):
    """Three-state offline verification outcome (SPEC.md Section 6.4)."""

    VALID = "VALID"
    VALID_EXPIRED = "VALID_EXPIRED"
    REJECT = "REJECT"


class VerifyErrorCode(str, Enum):
    """Canonical error codes emitted when verification returns REJECT."""

    ARCHIVE_INVALID = "ARCHIVE_INVALID"
    ARCHIVE_PATH_TRAVERSAL = "ARCHIVE_PATH_TRAVERSAL"
    ARCHIVE_UNVERIFIED_MEMBER = "ARCHIVE_UNVERIFIED_MEMBER"
    ARCHIVE_MISSING_MEMBER = "ARCHIVE_MISSING_MEMBER"
    MISSING_SIGNATURE = "MISSING_SIGNATURE"
    MANIFEST_INVALID = "MANIFEST_INVALID"
    SQLITE_HASH_MISMATCH = "SQLITE_HASH_MISMATCH"
    TRUST_LIST_INVALID = "TRUST_LIST_INVALID"
    INSUFFICIENT_ROOT_QUORUM = "INSUFFICIENT_ROOT_QUORUM"
    TRUST_LIST_ROLLBACK = "TRUST_LIST_ROLLBACK"
    UNKNOWN_ISSUER = "UNKNOWN_ISSUER"
    ISSUER_REVOKED = "ISSUER_REVOKED"
    KEY_REVOKED = "KEY_REVOKED"
    ISSUER_EXPIRED_AT_SIGNING = "ISSUER_EXPIRED_AT_SIGNING"
    SCOPE_PREFIX_VIOLATION = "SCOPE_PREFIX_VIOLATION"
    SCOPE_HAZARD_VIOLATION = "SCOPE_HAZARD_VIOLATION"
    INVALID_SIGNATURE = "INVALID_SIGNATURE"


class BanyanLeafError(Exception):
    """Base exception for BanyanLeaf toolchain errors."""


class BuildError(BanyanLeafError):
    """Raised when pack compilation fails a safety, schema, or audio validation gate."""


class CryptoError(BanyanLeafError):
    """Raised when cryptographic operations or archive inspection fail."""

    def __init__(self, code: VerifyErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
