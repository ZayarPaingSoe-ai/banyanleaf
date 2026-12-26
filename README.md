# BanyanLeaf

**BanyanLeaf** (`banyanleaf`, **v0.1.0 — Plane 1**) is an open-source, offline-first Digital Public Good (DPG) for Disaster Risk Reduction (DRR) serving the **Myanmar–Thailand border region**.

It compiles human-verified multilingual hazard guidance and low-bitrate Opus audio phrasebooks into compact, deterministically built, Ed25519-signed archives readable without network access on **Android 11+ (API 30+, 4 GB RAM baseline, stock SQLite 3.28)**.

## Pack Formats

- **`.blpack`** — Verified base hazard manual archive (`en` baseline in v0.1.0), containing structured checklists, aliases, shelter rows, and compile-time tokenized SQLite FTS5 search indexes.
- **`.bllang`** — Verified language and Opus audio phrasebook overlay (`th` + `my` in v0.1.0), adding translated guidance, localized search indexes, and validated Ogg Opus audio clips (`<= 32 KB` per clip).

## Dual Licensing

BanyanLeaf separates software licensing from humanitarian content licensing:

- **Software source code** (`src/banyanleaf/`, `tests/`, packaging/tooling scripts): [Apache License 2.0](LICENSE-APACHE) (`Apache-2.0`).
- **Open specifications, pack schemas, and dummy test fixtures** (`SPEC.md`, `GOVERNANCE.md`, schemas, and synthetic `samples/` fixtures): [CC0 1.0 Universal](LICENSE-CC0) (`CC0-1.0`).
- **Partner agency disaster manuals and translations (downstream):** Real disaster manuals and verified translations published by partner humanitarian agencies may remain licensed under **CC BY 4.0** to preserve institutional attribution and provenance.

Use of the **BanyanLeaf** name, `.blpack`/`.bllang` marks, and trust-list endorsements is governed by [TRADEMARK.md](TRADEMARK.md).

## Documentation

- [SPEC.md](SPEC.md) — Normative v0.1.0 technical specification (workflows, taxonomy, archive format, SQLite schema, unspaced-script tokenization, cryptographic verification, CLI contracts).
- [GOVERNANCE.md](GOVERNANCE.md) — Open governance model aligned to all 9 Digital Public Goods Alliance (DPGA) indicators and three-tier Ed25519 trust hierarchy.
- [TRADEMARK.md](TRADEMARK.md) — Name, file extension, and trust-anchor usage policy.

## Repository Layout

```text
banyanleaf/
├── .gitignore
├── pyproject.toml
├── README.md
├── LICENSE-APACHE
├── LICENSE-CC0
├── GOVERNANCE.md
├── TRADEMARK.md
├── SPEC.md
├── src/
│   └── banyanleaf/              # Stage 2: pure-Python compiler, extractor, verifier, CLI
├── samples/
│   └── mm-th-border-baseline/   # Stage 2: WHO/Red Cross baseline pilot fixtures (en, th, my)
└── tests/                       # Stage 2: 20+ adversarial pytest verification suite
```

## Strict v0.1.0 Scope Boundary

BanyanLeaf **v0.1.0 (Plane 1)** is strictly pure Python, SQLite, and open specifications:

- **In scope:** Dual-agency safety-gated PDF draft extractor, GitOps Markdown pack compiler, deterministic `.blpack`/`.bllang` pack builder, three-tier Ed25519 trust-list signing and verification with fail-safe offline expiry (`VALID` / `VALID_EXPIRED` / `REJECT`), Android 11 / SQLite 3.28-compatible unspaced-script FTS5 search (`en`, `th`, `my`), pilot dataset (< 5 MB combined), and adversarial `pytest` suite.
- **Out of scope:** Android/Kotlin UI code, Gradle projects, Nearby Connections P2P networking, LLM/GGUF loaders, NDK bindings, Docker setups, and web UIs.

> **Safety Notice:** Pilot shelter records included in `samples/mm-th-border-baseline/` (Stage 2) are synthetic fixtures tagged `SAMPLE DATA - NOT FOR LIVE DISPATCH`. Never compile unverified PDF extracts directly into life-safety packs.
