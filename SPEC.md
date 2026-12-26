# BanyanLeaf Technical Specification (v0.1.0 — Plane 1)

**Status:** Draft for Stage 1 Checkpoint Approval  
**License:** [CC0 1.0 Universal](LICENSE-CC0)  
**Target Downstream Baseline:** Android 11+ (API 30+, 4 GB RAM, stock **SQLite 3.28**)

---

## 1. Scope & Design Goals

**BanyanLeaf** (`banyanleaf`, `v0.1.0`) defines an offline-first, cryptographically verified Disaster Risk Reduction (DRR) content packaging format and reference pure-Python toolchain for the **Myanmar–Thailand border region**.

Key engineering constraints:
- **Zero network dependency** during pack verification, mounting, and full-text search.
- **Zero-copy friendly archive layout:** uncompressed ZIP (`ZIP_STORED`) containing a single self-contained SQLite database.
- **Stock Android 11 / SQLite 3.28 compatibility:** avoids FTS5 `trigram` (introduced in SQLite 3.34) by performing compile-time and query-time word/syllable segmentation for unspaced Thai (`th`) and Burmese (`my`) scripts.
- **Fail-safe humanitarian cryptography:** three-tier Ed25519 trust governance with 2-of-3 Root quorum, issuer prefix/hazard scoping, monotonic anti-rollback sequences, and offline-safe expiry (`VALID_EXPIRED`).
- **Combined pilot budget:** reference `en` `.blpack` + bilingual `th`/`my` `.bllang` strictly **< 5 MB (5,242,880 bytes)**.

Out of scope for `v0.1.0`: Android/Kotlin UI code, Gradle projects, Nearby Connections P2P transfer, LLM/GGUF loaders, NDK bindings, Docker configs, and web UIs.

---

## 2. Dual-Agency Content Workflow

Raw PDFs **must never** be compiled directly into life-safety packs. Content enters through a mandatory two-stage safety gate.

### 2.1 Stage 1: Draft PDF Extraction (`extract-pdf`)
`banyanleaf extract-pdf <input.pdf> --out <draft_dir>` extracts text using `PyMuPDF` (`fitz`), splits headings/sections into individual Markdown files under `<draft_dir>/`, and writes YAML frontmatter:

```yaml
---
id: "section_01_slug"
title: "Extracted Heading Title"
hazard_category: "general"
hazards: []
source_ref: "input.pdf#page=1"
review_status: "draft"
reviewer_org: ""
---
```

The extractor performs automated heuristic scans per section/document and emits explicit structured review warnings (printed to stderr/stdout and recorded in an extraction report JSON when requested):

| Warning Code | Trigger Heuristic | Why Human Review Is Mandatory |
|---|---|---|
| `MULTI_COLUMN` | Distinct horizontal text-block column clusters detected on a page (two or more non-overlapping X-ranges with substantial vertical overlap). | Reading order may be interleaved or truncated. |
| `TABLE_DETECTED` | Grid/table structures detected via PyMuPDF `find_tables()` or aligned multi-tab/column numeric rows. | Dosage tables, triage matrices, and ratios lose structure in plain text. |
| `DOSAGE_OR_NUMERIC` | Numeric quantities paired with measurement/time/ratio units (e.g., `mg`, `mL`, `ml`, `L`, `g`, `kg`, `tsp`, `tbsp`, `drops`, `sachet`, `packet`, `%`, `min`, `minute`, `minutes`, `hr`, `hour`, `hours`, `sec`, `seconds`, `°C`, `°F`). | OCR/extraction errors in doses or times can cause severe harm. |
| `SAFETY_NEGATION` | Case-insensitive matches for `\b(do not|don't|never|avoid|must not|cannot|contraindicated|stop if)\b`. | Dropped or split negations invert critical life-safety instructions. |

### 2.2 Stage 2: Verified GitOps Build (`build`)
`banyanleaf build --input <dir> --kind [blpack|bllang] --out <file>` reads curated UTF-8 source directories:

**Base pack (`--kind blpack`) input directory:**
```text
<input>/
├── pack.yaml            # Pack metadata (pack_id, version, lang, hazards, published_utc, expires_utc, min_app_version, issuer_id)
├── sections/
│   └── *.md             # Verified checklists with YAML frontmatter (review_status: verified)
├── shelters.csv         # Optional/recommended shelter rows (id,name,region,lat,lon,hazard_safe,capacity,phone,notes)
└── aliases.csv          # Optional alias mappings (alias_term,lang_code,section_id)
```

**Language & audio overlay (`--kind bllang`) input directory:**
```text
<input>/
├── pack.yaml            # Pack metadata (pack_id, version, lang, target_pack_id, hazards, published_utc, expires_utc, min_app_version, issuer_id)
├── translations/
│   └── *.md             # Verified translated checklists (review_status: verified; includes section_id, lang_code)
├── aliases.csv          # Optional localized/Romanized/slang aliases (alias_term,lang_code,section_id)
├── phrasebook.csv       # Phrasebook index (phrase_id,category,icon_key,lang_code,text_local,phonetic_guide,audio_file)
└── audio/
    └── *.opus           # Ogg Opus clips referenced by phrasebook.csv (<= 32,768 bytes each)
```

**Hard Build Gate:**
- If **any** Markdown file in `sections/` or `translations/` lacks YAML frontmatter, has `review_status != "verified"`, omits required fields, or specifies an invalid `hazard_category`/`hazards` slug, `build` **MUST hard-fail** (non-zero exit code) without writing an output archive.
- For `bllang`, every referenced audio file must exist, start with `b"OggS"`, contain `b"OpusHead"` in its initial header bytes, and be `<= 32,768` bytes; otherwise `build` **MUST hard-fail**.

---

## 3. Extensible Hazard Taxonomy

Sections and manifests share a single canonical taxonomy that supports health, natural, and man-made emergencies without schema changes.

- **`hazard_category`** (single enum value):
  - `health`
  - `natural`
  - `man_made`
  - `general`
- **`hazards`** (non-empty array of canonical lowercase slugs matching `^[a-z0-9_]+$`):
  - Initial baseline slugs:
    - `first_aid`
    - `safe_water`
    - `trauma`
    - `evacuation`
    - `shelter`
    - `flood`
    - `earthquake`
    - `landslide`
    - `fire`
    - `heatwave`
    - `conflict_displacement`
    - `telecom_blackout`
    - `waterborne_hygiene`
  - Additional slugs matching `^[a-z0-9_]+$` are accepted without SQLite schema changes, provided the signing issuer's `allowed_hazards` in `trust-list.json` explicitly grants them.

---

## 4. Deterministic Archive Format (`.blpack` & `.bllang`)

### 4.1 Container Rules
- Format: Standard **ZIP archive** using **uncompressed storage (`ZIP_STORED`)** for zero-copy reading on Android 11+.
- Determinism rules:
  - Archive members are written in strict ASCII alphabetical order: `content.sqlite`, `manifest.json`, and (after `sign`) `manifest.sig`.
  - Every `ZipInfo.date_time` is normalized to `(2026, 1, 1, 0, 0, 0)`.
  - Every `ZipInfo.compress_type` is `ZIP_STORED` (`0`).
  - Every `ZipInfo.external_attr` is normalized to `(0o100644 << 16)` (regular file, `0644`).
  - `ZipInfo.create_system` is normalized to `3` (Unix) so cross-OS builds produce identical SHA-256 hashes.
- Strict member allowlist:
  - **Unsigned build artifact:** exactly `{"content.sqlite", "manifest.json"}`.
  - **Signed archive (accepted by `verify`):** exactly `{"content.sqlite", "manifest.json", "manifest.sig"}`.
  - **Reject immediately** on duplicate member names, extra unverified files, compressed entries (`compress_type != 0`), absolute paths, backslashes, or path-traversal segments (`..`).

### 4.2 Canonical `manifest.json`
Serialized as canonical UTF-8 JSON with `sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=False`, no trailing newline:

| Field | Type | Description |
|---|---|---|
| `schema_version` | string | Format version, `"0.1.0"`. |
| `pack_kind` | string | `"blpack"` or `"bllang"`. |
| `pack_id` | string | Stable identifier matching `^[a-z0-9][a-z0-9._-]*$`. |
| `version` | string | Semantic version of the pack content (e.g., `"0.1.0"`). |
| `issuer_id` | string | Issuer ID claiming authority (populated/updated by `sign`; may be `""` or pre-set in unsigned build). |
| `lang` | string | BCP 47 tag or comma-delimited sorted overlay code (e.g., `"en"`, `"th,my"`). |
| `hazards` | array[string] | Sorted deduplicated union of all canonical hazard slugs covered by the pack. |
| `published_utc` | string | ISO 8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`). |
| `expires_utc` | string | ISO 8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`), strictly `>= published_utc`. |
| `min_app_version` | string | Minimum downstream reader version (e.g., `"0.1.0"`). |
| `sha256_sqlite` | string | Lowercase hex SHA-256 digest of the exact bytes of `content.sqlite`. |

### 4.3 Detached Signature (`manifest.sig`)
- Exactly **64 raw bytes**: RFC 8032 Ed25519 signature over the exact bytes of `manifest.json`.
- Signing sets `issuer_id` in `manifest.json` (if updated), re-canonicalizes `manifest.json`, computes the 64-byte signature, and rewrites the archive deterministically.

### 4.4 Pilot Size Ceiling
- Combined size of the compiled reference pilot `mm-th-border-baseline` (`.blpack` + `.bllang`) must be strictly **< 5,242,880 bytes (5 MB)**.

---

## 5. SQLite Schema & Android 11 Unspaced-Script Search

### 5.1 Deterministic SQLite Build Pragmas
To guarantee bit-for-bit reproducible `content.sqlite`, `.blpack`, and `.bllang` archives across runs, the builder enforces:
```sql
PRAGMA page_size = 4096;
PRAGMA journal_mode = DELETE;
PRAGMA encoding = 'UTF-8';
PRAGMA foreign_keys = ON;
```
1. Execute `PRAGMA journal_mode = DELETE;` (no `-wal` / `-shm` sidecar files) and fixed `PRAGMA page_size = 4096;` **before** any `CREATE TABLE` statement.
2. Insert all rows in deterministic sorted primary-key order across **every** table:
   - `sections`: sorted by `id`
   - `aliases`: sorted by `(alias_term, lang_code, section_id)`
   - `shelters`: sorted by `id`
   - `section_translations`: sorted by `(pack_id, section_id, lang_code)`
   - `phrasebook`: sorted by `phrase_id`
3. **Prohibit** runtime timestamp defaults or non-deterministic expressions (`CURRENT_TIMESTAMP`, `datetime('now')`, `strftime(...)`) inside SQLite rows, column defaults, or triggers. No wall-clock timestamps or random IDs may be stored in SQLite.
4. Rebuild FTS5 indexes once after all inserts via `INSERT INTO <fts_table>(<fts_table>) VALUES('rebuild');`, commit, run `VACUUM;`, and confirm `PRAGMA journal_mode = DELETE;` before closing so output `.sqlite` bytes are strictly identical across runs.

### 5.2 Base Pack (`.blpack`) DDL
```sql
CREATE TABLE sections (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    hazard_category TEXT NOT NULL CHECK (hazard_category IN ('health', 'natural', 'man_made', 'general')),
    hazards_json TEXT NOT NULL,
    checklist_md TEXT NOT NULL,
    body_text TEXT NOT NULL,
    search_tokens TEXT NOT NULL,
    source_ref TEXT NOT NULL,
    reviewer_org TEXT NOT NULL
);

CREATE VIRTUAL TABLE sections_fts USING fts5(
    title,
    search_tokens,
    body_text,
    content='sections',
    content_rowid='rowid',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TABLE aliases (
    alias_term TEXT NOT NULL,
    lang_code TEXT NOT NULL,
    section_id TEXT NOT NULL,
    PRIMARY KEY (alias_term, lang_code, section_id)
);

CREATE TABLE shelters (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    region TEXT NOT NULL,
    lat REAL NOT NULL,
    lon REAL NOT NULL,
    hazard_safe_json TEXT NOT NULL,
    capacity INTEGER NOT NULL,
    phone TEXT NOT NULL,
    notes TEXT NOT NULL
);
```

### 5.3 Overlay Pack (`.bllang`) DDL
```sql
CREATE TABLE section_translations (
    pack_id TEXT NOT NULL,
    section_id TEXT NOT NULL,
    lang_code TEXT NOT NULL,
    title TEXT NOT NULL,
    checklist_md TEXT NOT NULL,
    body_text TEXT NOT NULL,
    search_tokens TEXT NOT NULL,
    reviewer_org TEXT NOT NULL,
    PRIMARY KEY (pack_id, section_id, lang_code)
);

CREATE VIRTUAL TABLE translations_fts USING fts5(
    title,
    search_tokens,
    content='section_translations',
    content_rowid='rowid',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TABLE aliases (
    alias_term TEXT NOT NULL,
    lang_code TEXT NOT NULL,
    section_id TEXT NOT NULL,
    PRIMARY KEY (alias_term, lang_code, section_id)
);

CREATE TABLE phrasebook (
    phrase_id TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    icon_key TEXT NOT NULL,
    lang_code TEXT NOT NULL,
    text_local TEXT NOT NULL,
    phonetic_guide TEXT NOT NULL,
    audio_opus BLOB NOT NULL
);
```

### 5.4 Opus Audio Validation Contract
Every `audio_opus` clip embedded in `phrasebook` MUST satisfy:
1. File length: `> 0` and `<= 32,768` bytes (32 KB maximum per clip).
2. Starts with the 4-byte Ogg capture pattern `b"OggS"`.
3. Contains the 8-byte Opus identification magic `b"OpusHead"` within the initial Ogg identification page header (typically byte offset 28).

### 5.5 Compile-Time & Query-Time Tokenization (SQLite 3.28 Compatible)
Because Android 11's stock SQLite 3.28 lacks FTS5 `trigram`, unspaced scripts are segmented symmetrically at both **compile time** (`search_tokens`) and **query time** (`banyanleaf search`):

- **English / Latin (`en`):** Unicode NFC normalization, lowercase, split on non-alphanumeric boundaries.
- **Thai (`th`):** Uses `pythainlp.tokenize.word_tokenize(..., engine="newmm")` when `pythainlp` is installed. When unavailable, falls back deterministically to a zero-dependency pure-Python segmenter combining a longest-match curated Thai DRR lexicon with Thai grapheme/syllable cluster boundaries (consonants `U+0E01–U+0E2E`, leading vowels `U+0E40–U+0E44`, combining vowels/tone marks).
- **Burmese (`my`):** Pure-Python Myanmar Unicode syllable/word segmenter combining a longest-match curated Burmese DRR lexicon with Unicode syllable-boundary segmentation (handling consonants `U+1000–U+1021`, stacked virama/asat `U+1039`/`U+103A`, medials `U+103B–U+103E`, dependent vowels `U+102B–U+1032`, tone marks `U+1036–U+1038`, and Myanmar punctuation `U+104A–U+104B`).
- **Aliases:** Normalized lowercase exact/prefix lookup against `aliases(alias_term, lang_code, section_id)` merges Romanized spellings, crisis slang, and cross-border terms (e.g., `nam thuam`, `yee gyi`, `bleeding`, `ors`) with FTS5 hits.

---

## 6. Three-Tier Cryptographic Trust & Verification Contract

### 6.1 Key Files (`keygen`)
- Private key: `<name>.key` — PKCS#8 PEM unencrypted Ed25519 private key.
- Public key: `<name>.pub` — UTF-8 file containing the base64-encoded raw 32-byte Ed25519 public key (single line, stripped).

### 6.2 Signed Trust List (`trust-list.json` -> `signed.json`)
Input unsigned `trust-list.json` (the trust-list payload):
```json
{
  "schema_version": "0.1.0",
  "sequence": 1,
  "generated_utc": "2026-01-01T00:00:00Z",
  "revoked_pubkeys": [],
  "issuers": [
    {
      "issuer_id": "who-redcross-border",
      "org_name": "WHO/Red Cross Border DRR Pilot",
      "pubkey_ed25519": "<base64-32-bytes>",
      "allowed_pack_prefixes": ["mm-th-border-"],
      "allowed_hazards": ["first_aid", "safe_water", "trauma", "evacuation", "shelter", "waterborne_hygiene"],
      "valid_until": "2027-12-31T23:59:59Z",
      "status": "active"
    }
  ]
}
```

Output signed trust list (`signed.json`):
```json
{
  "payload": { "...canonical trust list fields..." },
  "signatures": [
    {
      "key_id": "<sha256-prefix-or-label>",
      "pubkey_ed25519": "<base64-32-bytes>",
      "sig_ed25519": "<base64-64-bytes>"
    }
  ]
}
```
Each signature is an RFC 8032 Ed25519 signature over the exact canonical UTF-8 JSON bytes of `payload` (`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=False`).

### 6.3 Strict Verification Order
`banyanleaf verify` executes checks strictly offline in this order:
1. **Archive Safety & Structure:** Valid ZIP, no path traversal / backslashes / absolute paths, no duplicate names, `ZIP_STORED` only, exact member allowlist (`content.sqlite`, `manifest.json`, `manifest.sig`).
2. **Manifest Parsing & Validation:** Valid canonical UTF-8 JSON with all required fields, valid `pack_kind`, ISO 8601 UTC timestamps, valid hazard slugs.
3. **SQLite Integrity:** SHA-256 of exact `content.sqlite` bytes equals `manifest.sha256_sqlite`.
4. **Trust List & Root Quorum:** Valid signed trust list JSON; load all trusted Root public keys from `--root-keys <dir>`; verify at least **2 distinct** trusted Root public keys hold valid Ed25519 signatures over canonical `payload` bytes.
5. **Anti-Rollback:** If `--last-sequence <int>` is provided and `payload.sequence < last_sequence`, reject with `TRUST_LIST_ROLLBACK`.
6. **Issuer Lookup & Revocation:** Locate `manifest.issuer_id` in `payload.issuers`. Reject if missing (`UNKNOWN_ISSUER`), if `status != "active"` (`ISSUER_REVOKED`), or if `issuer.pubkey_ed25519` appears in `payload.revoked_pubkeys` (`KEY_REVOKED`).
7. **Issuer Validity at Signing Time:** Reject if `manifest.published_utc > issuer.valid_until` (`ISSUER_EXPIRED_AT_SIGNING`).
8. **Scope Enforcement:**
   - `manifest.pack_id` must start with at least one entry in `issuer.allowed_pack_prefixes` (`SCOPE_PREFIX_VIOLATION`).
   - Every hazard in `manifest.hazards` must be present in `issuer.allowed_hazards` (`SCOPE_HAZARD_VIOLATION`).
9. **Pack Signature:** `manifest.sig` must be exactly 64 bytes and verify cleanly under `issuer.pubkey_ed25519` over the exact bytes of `manifest.json` (`INVALID_SIGNATURE`).
10. **Fail-Safe Offline Expiry Check:** Compare evaluation clock `--now` (default: current UTC time) against `manifest.expires_utc`:
    - If `now <= expires_utc` -> **`VALID`**
    - If `now > expires_utc` -> **`VALID_EXPIRED`**

### 6.4 Three-State Output & Error Codes

| Status | Exit Code | Meaning |
|---|---|---|
| `VALID` | `0` | All cryptographic, scope, integrity, and freshness checks passed. |
| `VALID_EXPIRED` | `0` | All cryptographic, scope, and integrity checks passed, but `now > expires_utc`. Mount allowed with `warning: true` and `expiry_banner: "Guidance last verified <YYYY-MM-DD> — update when online"`. |
| `REJECT` | `1` | Verification failed hard; pack **MUST NOT** be mounted. |

Canonical JSON report schema (`--json`):
```json
{
  "status": "VALID | VALID_EXPIRED | REJECT",
  "error_code": null,
  "message": "string",
  "warning": false,
  "expiry_banner": null,
  "pack_id": "string | null",
  "pack_kind": "blpack | bllang | null",
  "version": "string | null",
  "issuer_id": "string | null",
  "trust_sequence": 1,
  "valid_root_signers": 2,
  "published_utc": "string | null",
  "expires_utc": "string | null",
  "evaluated_at_utc": "string"
}
```

Canonical `error_code` enum for `REJECT`:
- `ARCHIVE_INVALID`
- `ARCHIVE_PATH_TRAVERSAL`
- `ARCHIVE_UNVERIFIED_MEMBER`
- `ARCHIVE_MISSING_MEMBER`
- `MISSING_SIGNATURE`
- `MANIFEST_INVALID`
- `SQLITE_HASH_MISMATCH`
- `TRUST_LIST_INVALID`
- `INSUFFICIENT_ROOT_QUORUM`
- `TRUST_LIST_ROLLBACK`
- `UNKNOWN_ISSUER`
- `ISSUER_REVOKED`
- `KEY_REVOKED`
- `ISSUER_EXPIRED_AT_SIGNING`
- `SCOPE_PREFIX_VIOLATION`
- `SCOPE_HAZARD_VIOLATION`
- `INVALID_SIGNATURE`

---

## 7. CLI Specification (`banyanleaf`)

Implemented using standard-library `argparse` with zero extra CLI dependencies.

| Command | Arguments & Flags | Output / Exit Behavior |
|---|---|---|
| `keygen` | `--out <dir> --role [root\|issuer] --name <label>` | Writes `<label>.key` (PEM private) and `<label>.pub` (base64 raw 32-byte public). Exit `0`. |
| `trust-sign` | `--trust-list <json> --keys <k1,k2[,k3]> --out <signed.json>` | Signs canonical payload with each provided key; writes signed wrapper JSON. Exit `0`. |
| `extract-pdf` | `<pdf> --out <draft_dir>` | Extracts draft Markdown files with `review_status: draft` and prints hazard/layout warnings. Exit `0`. |
| `build` | `--input <dir> --kind [blpack\|bllang] --out <file>` | Validates `review_status == verified`, taxonomy, and Opus clips; writes deterministic unsigned `ZIP_STORED` archive. Hard-fails on errors. |
| `sign` | `--archive <file> --key <ed25519.key> --issuer-id <id>` | Updates `issuer_id` in canonical `manifest.json`, computes detached Ed25519 `manifest.sig`, rewrites deterministic archive. |
| `verify` | `--archive <file> --trust-list <signed.json> --root-keys <dir> [--last-sequence <int>] [--now <iso8601>] [--json]` | Evaluates three-state verification (`VALID`/`VALID_EXPIRED` -> exit `0`; `REJECT` -> exit `1`). |
| `search` | `--archive <file> --query <text> [--lang <en\|th\|my>] [--json]` | Segments query symmetrically, searches FTS5 + aliases, returns ranked hits (`section_id`, `title`, `match_source`, `snippet`). Exit `0`. |

---

## 8. Planned Stage 2 Layout (Pending Approval)

```text
src/banyanleaf/
├── __init__.py       # Package version & exports
├── constants.py      # Taxonomy, archive member rules, Opus & size limits, error codes
├── crypto.py         # Ed25519 keygen, canonical JSON, trust-list signing, 3-state verify
├── tokenize.py       # en/th/my segmentation (optional pythainlp + pure-Python fallback)
├── pdf_extract.py    # Safety-gated PyMuPDF draft extractor + warning detectors
├── compiler.py       # Markdown/CSV/Opus validation, deterministic SQLite + ZIP builder
├── search.py         # SQLite 3.28-compatible FTS5 + alias search engine
└── cli.py            # argparse entrypoint implementing all 7 subcommands

samples/mm-th-border-baseline/
├── blpack_src/       # en baseline (severe bleeding, safe water/ORS, evacuation/shelter, hygiene) + sample shelters
├── bllang_src/       # th + my overlay translations, aliases, phrasebook.csv, valid Ogg Opus clips
└── README.md         # Provenance & SAMPLE DATA disclaimer

tests/
└── test_banyanleaf.py  # 20+ adversarial security, determinism, validation & multilingual search tests
```
