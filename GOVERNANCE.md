# BanyanLeaf Governance Specification

This document defines the open governance, stewardship, trust-anchor operations, and Digital Public Good (DPG) compliance model for **BanyanLeaf** (`banyanleaf`, **v0.1.0 — Plane 1**).

BanyanLeaf is designed as a community-owned, offline-first Digital Public Good serving Disaster Risk Reduction (DRR) responders and displaced populations in the **Myanmar–Thailand border region**.

---

## 1. Alignment with the 9 Digital Public Goods Alliance (DPGA) Indicators

| # | DPGA Indicator | How BanyanLeaf Satisfies It |
|---|---|---|
| **1** | **Relevance to Sustainable Development Goals (SDGs)** | Directly advances **SDG 3** (Good Health & Well-being: first aid, trauma, safe water, ORS), **SDG 6** (Clean Water & Sanitation: waterborne disease prevention & hygiene), **SDG 11** (Sustainable Cities & Communities: evacuation & shelter readiness), **SDG 13** (Climate Action: flood, heatwave, landslide DRR), and **SDG 16** (Peace, Justice & Strong Institutions: resilient, transparent public-interest information for conflict-displaced populations). |
| **2** | **Use of Approved Open Licenses** | Strict dual licensing: **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) for all software source code (`src/banyanleaf/`, `tests/`, tooling), and **CC0-1.0** ([LICENSE-CC0](LICENSE-CC0)) for `SPEC.md`, `GOVERNANCE.md`, pack schemas, taxonomies, and dummy `samples/` test fixtures. Real disaster manuals and verified translations published by partner humanitarian agencies may remain licensed under **CC BY 4.0** to preserve institutional attribution and provenance. |
| **3** | **Clear Ownership** | Code stewardship rests with the open BanyanLeaf maintainer collective under Apache-2.0. Content provenance and agency licensing (`source_ref`, `reviewer_org`, and `CC BY 4.0` attribution where applicable) are preserved explicitly alongside dummy `CC0-1.0` test fixtures. Trademark, pack extension, and trust-root endorsement boundaries are documented transparently in [TRADEMARK.md](TRADEMARK.md). |
| **4** | **Platform Independence** | Built in pure Python (`>=3.11`) with minimal open dependencies (`cryptography`, `PyYAML`, `PyMuPDF`, optional `pythainlp` with zero-dependency fallback). Output archives use uncompressed standard ZIP (`ZIP_STORED`) and stock **SQLite 3.28** FTS5 (`unicode61`)—zero proprietary cloud services, zero DRM, and zero network calls required for verification or search. |
| **5** | **Documentation** | Normative technical contracts live in [SPEC.md](SPEC.md); governance and trust-hierarchy rules live in this file; licensing and brand boundaries live in `LICENSE-APACHE`, `LICENSE-CC0`, and `TRADEMARK.md`. Every CLI command provides deterministic machine-readable `--json` output and reproducible walkthroughs. |
| **6** | **Mechanism for Extracting Data** | Both source inputs (GitOps Markdown with YAML frontmatter, UTF-8 CSV tables, Ogg Opus audio) and compiled outputs (unencrypted, uncompressed `.blpack` / `.bllang` ZIP containers housing standard SQLite databases) are openly inspectable with standard tools (`unzip`, `sqlite3`, text editors). No vendor lock-in or obfuscation exists. |
| **7** | **Adherence to Privacy and Applicable Laws** | Zero telemetry, zero analytics, zero user accounts, zero tracking identifiers, and zero personally identifiable information (PII) collection. Verification, indexing, and search run 100% locally offline. Shelter records contain only institutional facility metadata (and pilot fixtures contain synthetic placeholders). |
| **8** | **Adherence to Standards & Best Practices** | Conforms to **RFC 8032** (Ed25519 digital signatures), **RFC 8259** (canonical JSON serialization), **ISO 8601** UTC timestamps, **BCP 47** language tags (`en`, `th`, `my`), **RFC 7845** (Ogg Opus encapsulation), **SQLite FTS5** (`unicode61 remove_diacritics 2`), **ZIP** (`ZIP_STORED` deterministic archives), **Unicode NFC** normalization, and **Semantic Versioning** (`0.1.0`). |
| **9** | **Do No Harm by Design** | Enforces technical safeguards against harm: **(a)** mandatory dual-agency safety gate (`extract-pdf` forces `review_status: draft` and emits warnings on multi-column layouts, tables, dosages, and safety negations; `build` hard-fails on unverified drafts); **(b)** fail-safe offline expiry (`VALID_EXPIRED` mounts cryptographically valid guidance with an explicit banner rather than locking out survivors offline); **(c)** explicit labeling of synthetic pilot shelter rows (`SAMPLE DATA - NOT FOR LIVE DISPATCH`); **(d)** scoped issuer keys (`allowed_pack_prefixes`, `allowed_hazards`) and **2-of-3 Root quorum** preventing single-key compromise or unauthorized medical/evacuation guidance publishing. |

---

## 2. Three-Tier Cryptographic Trust Hierarchy

BanyanLeaf decouples **format interoperability** from **trust authority**. Anyone may compile and verify packs against their own Root keys; official or coalition deployments anchor trust in a three-tier Ed25519 hierarchy.

### Tier 1 — Governance Root Keyholders (2-of-3 Quorum)
- Three independent institutions or stewards each hold an offline hardware-backed or air-gapped Ed25519 Root key pair.
- **No single Root key** can unilaterally authorize, alter, or revoke an issuer.
- Every published `trust-list.json` **must** carry valid signatures from at least **2 distinct trusted Root keys** (`2-of-3` quorum) over the exact canonical UTF-8 payload bytes.
- Root key rotation requires publishing a transitional trust list signed by the outgoing quorum, accompanied by an out-of-band governance notice.

### Tier 2 — Coalition Trust List (`trust-list.json`)
The signed trust list encodes the authoritative registry of permitted issuers:
- `sequence` — Strictly monotonic positive integer. Downstream verifiers store the highest seen sequence and **REJECT** any trust list with a lower sequence number (anti-rollback defense).
- `issuers[]` — Scoped issuer records containing:
  - `issuer_id` — Unique lowercase identifier.
  - `org_name` — Human-readable organization name.
  - `pubkey_ed25519` — Base64-encoded raw 32-byte Ed25519 public key.
  - `allowed_pack_prefixes` — List of `pack_id` prefixes this issuer may sign (e.g., `["mm-th-border-"]`).
  - `allowed_hazards` — List of canonical hazard slugs this issuer may publish (e.g., `["first_aid", "safe_water", "trauma"]`).
  - `valid_until` — ISO 8601 UTC expiration timestamp for the issuer authorization.
  - `status` — `"active"` or `"revoked"`.
- `revoked_pubkeys[]` — List of base64-encoded raw 32-byte Ed25519 public keys permanently revoked across all issuers (checked independently of `status`).

### Tier 3 — Scoped Agency Issuers
- Humanitarian, health, or civil-defense organizations sign only packs matching their assigned `allowed_pack_prefixes` and `allowed_hazards`.
- For example, a local shelter committee authorized for `["evacuation", "shelter", "flood"]` cannot validly sign a pack claiming `first_aid` or `trauma` guidance; verifiers immediately return `REJECT` (`SCOPE_HAZARD_VIOLATION`).
- Issuers sign the exact canonical bytes of `manifest.json` using RFC 8032 Ed25519, producing `manifest.sig`.

---

## 3. Key Rotation, Compromise Response & Revocation

1. **Routine Issuer Rotation:** Add the new issuer key alongside the old key in a new `trust-list.json` (`sequence + 1`), sign with 2-of-3 Root keys, transition pack signing, and subsequently mark the old entry `status: "revoked"`.
2. **Emergency Key Compromise:** Immediately publish a new `trust-list.json` with incremented `sequence`, set the affected issuer's `status` to `"revoked"`, and append the compromised raw public key to `revoked_pubkeys`. Any pack signed by that key is immediately rejected (`KEY_REVOKED` / `ISSUER_REVOKED`).
3. **Offline Expiry Safety Principle:** When a pack's `expires_utc` passes while a device is offline, verification returns `VALID_EXPIRED` (exit code `0`, `warning: true`) with an explicit expiry banner (`"Guidance last verified <date> — update when online"`). Cryptographic failures, scope violations, and revocations **always** return `REJECT` (non-zero exit code).

---

## 4. Dual-Agency Content Review Policy

No raw PDF or machine-extracted text may be compiled into a signed BanyanLeaf pack:
1. **Stage A (Automated Draft Extraction):** `banyanleaf extract-pdf` splits source PDFs into Markdown files marked `review_status: draft` and flags layout/content risks (`MULTI_COLUMN`, `TABLE_DETECTED`, `DOSAGE_OR_NUMERIC`, `SAFETY_NEGATION`).
2. **Stage B (Human Verification & GitOps Sign-off):** A qualified subject-matter reviewer (e.g., WHO/Red Cross trained focal point) validates accuracy, dosages, negations, and local translations, records `reviewer_org`, and sets `review_status: verified`.
3. **Stage C (Build Gate):** `banyanleaf build` hard-fails if any Markdown input file has `review_status != verified`.

---

## 5. Maintainer & RFC Decision Process

- **Taxonomy Extensions:** New `hazards` slugs (`^[a-z0-9_]+$`) may be proposed via pull request to `SPEC.md` and `src/banyanleaf/` with rationale, intended agency scope, and sample aliases.
- **Schema & Cryptographic Changes:** Changes affecting `manifest.json`, SQLite table schemas, FTS5 tokenizer contracts, or Ed25519 trust verification require an RFC issue, maintainer consensus, and a `schema_version` / minor-version bump.
- **Issuer Onboarding:** Coalition deployments define their own onboarding criteria; for official BanyanLeaf reference trust lists, onboarding requires verifiable organizational identity, a documented content-review workflow, and 2-of-3 Root keyholder approval.
- **Code of Conduct & Conflict Disclosure:** Maintainers and Root keyholders must act in the humanitarian interest, maintain operational neutrality (Do No Harm), and disclose conflicts of interest before participating in trust-list votes.

---

## 6. Pilot Data Disclaimer

Sample data committed under `samples/mm-th-border-baseline/` is intended solely for software verification, interoperability testing, and workflow demonstration. Sample shelter rows are explicitly tagged `SAMPLE DATA - NOT FOR LIVE DISPATCH` and must not be used for live emergency dispatch or operational routing.
