"""Safety-gated GitOps Markdown compiler producing deterministic .blpack / .bllang archives."""

from __future__ import annotations

import csv
import json
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

import yaml

from banyanleaf.constants import (
    HAZARD_CATEGORIES,
    HAZARD_SLUG_RE,
    MAX_OPUS_CLIP_BYTES,
    MIN_APP_VERSION_DEFAULT,
    OGGS_MAGIC,
    OPUS_HEAD_MAGIC,
    PACK_ID_RE,
    SCHEMA_VERSION,
    SQLITE_PAGE_SIZE,
    VALID_PACK_KINDS,
    BuildError,
)
from banyanleaf.crypto import (
    canonical_json_bytes,
    parse_iso8601_utc,
    sha256_hex,
    write_deterministic_zip,
)
from banyanleaf.tokenize import tokens_to_index_string

_BLPACK_DDL = """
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
"""

_BLLANG_DDL = """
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
"""


def parse_markdown_with_frontmatter(md_path: Path) -> tuple[dict[str, Any], str]:
    """Parse UTF-8 Markdown with leading YAML frontmatter; raise BuildError on failure."""
    raw = md_path.read_text(encoding="utf-8")
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.startswith("---\n"):
        raise BuildError(f"{md_path.name}: missing required YAML frontmatter delimiter ('---').")
    end_idx = normalized.find("\n---\n", 4)
    if end_idx == -1:
        raise BuildError(f"{md_path.name}: unterminated YAML frontmatter block.")
    fm_text = normalized[4:end_idx]
    body_md = normalized[end_idx + 5 :].strip()
    try:
        meta = yaml.safe_load(fm_text)
    except yaml.YAMLError as exc:
        raise BuildError(f"{md_path.name}: invalid YAML frontmatter: {exc}") from exc
    if not isinstance(meta, dict):
        raise BuildError(f"{md_path.name}: YAML frontmatter must be a mapping.")
    return meta, body_md


def _strip_markdown_plain(md_text: str) -> str:
    """Produce plain searchable body text from Markdown checklist content."""
    lines: list[str] = []
    for raw_line in md_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("<!--"):
            continue
        for prefix in ("### ", "## ", "# ", "- [ ] ", "- [x] ", "- ", "* "):
            if line.startswith(prefix):
                line = line[len(prefix) :]
                break
        lines.append(line.replace("**", "").replace("`", "").strip())
    return "\n".join(line for line in lines if line)


def _validate_hazards_list(hazards: Any, label: str) -> list[str]:
    if not isinstance(hazards, list) or not hazards:
        raise BuildError(f"{label}: 'hazards' must be a non-empty list of canonical slugs.")
    cleaned: list[str] = []
    for slug in hazards:
        if not isinstance(slug, str) or not HAZARD_SLUG_RE.match(slug):
            raise BuildError(
                f"{label}: invalid hazard slug {slug!r} (must match ^[a-z0-9_]+$)."
            )
        cleaned.append(slug)
    return sorted(set(cleaned))


def validate_opus_bytes(data: bytes, clip_name: str) -> None:
    """Validate Ogg Opus magic headers and enforce the 32 KB per-clip size ceiling."""
    if not data:
        raise BuildError(f"Audio clip {clip_name!r} is empty.")
    if len(data) > MAX_OPUS_CLIP_BYTES:
        raise BuildError(
            f"Audio clip {clip_name!r} exceeds {MAX_OPUS_CLIP_BYTES} byte limit ({len(data)} bytes)."
        )
    if not data.startswith(OGGS_MAGIC):
        raise BuildError(
            f"Audio clip {clip_name!r} does not start with OggS magic bytes."
        )
    if OPUS_HEAD_MAGIC not in data[:128]:
        raise BuildError(
            f"Audio clip {clip_name!r} is missing OpusHead identification header."
        )


def _load_aliases_csv(aliases_path: Path) -> list[tuple[str, str, str]]:
    if not aliases_path.is_file():
        return []
    rows: set[tuple[str, str, str]] = set()
    with aliases_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        required = {"alias_term", "lang_code", "section_id"}
        if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
            raise BuildError(
                f"{aliases_path.name}: must include columns {sorted(required)}."
            )
        for row in reader:
            term = (row.get("alias_term") or "").strip().lower()
            lang_code = (row.get("lang_code") or "").strip().lower()
            section_id = (row.get("section_id") or "").strip()
            if term and lang_code and section_id:
                rows.add((term, lang_code, section_id))
    return sorted(rows)


def _load_shelters_csv(shelters_path: Path) -> list[tuple[Any, ...]]:
    if not shelters_path.is_file():
        return []
    rows: dict[str, tuple[Any, ...]] = {}
    with shelters_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        required = {
            "id",
            "name",
            "region",
            "lat",
            "lon",
            "hazard_safe",
            "capacity",
            "phone",
            "notes",
        }
        if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
            raise BuildError(
                f"{shelters_path.name}: must include columns {sorted(required)}."
            )
        for row in reader:
            sid = (row.get("id") or "").strip()
            if not sid:
                continue
            hazard_raw = (row.get("hazard_safe") or "").strip()
            hazards = sorted(
                {h.strip() for h in hazard_raw.replace(";", ",").split(",") if h.strip()}
            )
            for h in hazards:
                if not HAZARD_SLUG_RE.match(h):
                    raise BuildError(
                        f"{shelters_path.name}: invalid hazard slug {h!r} in shelter {sid!r}."
                    )
            rows[sid] = (
                sid,
                (row.get("name") or "").strip(),
                (row.get("region") or "").strip(),
                float((row.get("lat") or "0").strip()),
                float((row.get("lon") or "0").strip()),
                json.dumps(hazards, separators=(",", ":"), ensure_ascii=False),
                int((row.get("capacity") or "0").strip()),
                (row.get("phone") or "").strip(),
                (row.get("notes") or "").strip(),
            )
    return [rows[k] for k in sorted(rows.keys())]


def _load_phrasebook_csv(
    phrasebook_path: Path, audio_dir: Path
) -> list[tuple[str, str, str, str, str, str, bytes]]:
    if not phrasebook_path.is_file():
        return []
    rows: dict[str, tuple[str, str, str, str, str, str, bytes]] = {}
    with phrasebook_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        required = {
            "phrase_id",
            "category",
            "icon_key",
            "lang_code",
            "text_local",
            "phonetic_guide",
            "audio_file",
        }
        if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
            raise BuildError(
                f"{phrasebook_path.name}: must include columns {sorted(required)}."
            )
        for row in reader:
            pid = (row.get("phrase_id") or "").strip()
            if not pid:
                continue
            audio_file = (row.get("audio_file") or "").strip()
            audio_path = (audio_dir / audio_file).resolve()
            # Prevent path escape out of audio_dir
            if audio_dir.resolve() not in audio_path.parents or not audio_path.is_file():
                raise BuildError(
                    f"Phrasebook clip {audio_file!r} for {pid!r} not found in {audio_dir}."
                )
            audio_bytes = audio_path.read_bytes()
            validate_opus_bytes(audio_bytes, audio_file)
            rows[pid] = (
                pid,
                (row.get("category") or "").strip(),
                (row.get("icon_key") or "").strip(),
                (row.get("lang_code") or "").strip().lower(),
                (row.get("text_local") or "").strip(),
                (row.get("phonetic_guide") or "").strip(),
                audio_bytes,
            )
    return [rows[k] for k in sorted(rows.keys())]


def _init_deterministic_sqlite(db_path: Path, ddl: str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    # Force fixed page size & DELETE journal mode (no -wal/-shm sidecars) BEFORE creating tables.
    conn.execute(f"PRAGMA page_size = {SQLITE_PAGE_SIZE};")
    conn.execute("PRAGMA journal_mode = DELETE;")
    conn.execute("PRAGMA encoding = 'UTF-8';")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(ddl)
    return conn


def _finalize_deterministic_sqlite(conn: sqlite3.Connection, fts_table: str) -> None:
    conn.execute(f"INSERT INTO {fts_table}({fts_table}) VALUES('rebuild');")
    conn.commit()
    conn.execute("VACUUM;")
    mode = conn.execute("PRAGMA journal_mode = DELETE;").fetchone()
    if mode is None or str(mode[0]).lower() != "delete":
        raise BuildError(f"Failed to enforce SQLite journal_mode=DELETE (got {mode}).")
    conn.close()


def _load_pack_meta(input_dir: Path, kind: str) -> dict[str, Any]:
    pack_yaml = input_dir / "pack.yaml"
    if not pack_yaml.is_file():
        raise BuildError(f"Missing pack metadata file: {pack_yaml}")
    meta = yaml.safe_load(pack_yaml.read_text(encoding="utf-8"))
    if not isinstance(meta, dict):
        raise BuildError("pack.yaml must be a YAML mapping.")

    for field in ("pack_id", "version", "lang", "published_utc", "expires_utc"):
        if not meta.get(field) or not isinstance(meta[field], str):
            raise BuildError(f"pack.yaml missing required string field: {field!r}")

    pack_id = meta["pack_id"].strip()
    if not PACK_ID_RE.match(pack_id):
        raise BuildError(f"Invalid pack_id {pack_id!r} in pack.yaml.")

    try:
        pub_dt = parse_iso8601_utc(meta["published_utc"])
        exp_dt = parse_iso8601_utc(meta["expires_utc"])
    except ValueError as exc:
        raise BuildError(f"pack.yaml invalid timestamp: {exc}") from exc
    if exp_dt < pub_dt:
        raise BuildError("pack.yaml expires_utc must not precede published_utc.")

    meta_hazards: list[str] = []
    if "hazards" in meta and meta["hazards"] is not None:
        meta_hazards = _validate_hazards_list(meta["hazards"], "pack.yaml")

    return {
        "pack_id": pack_id,
        "target_pack_id": str(meta.get("target_pack_id", "")).strip(),
        "version": meta["version"].strip(),
        "issuer_id": str(meta.get("issuer_id", "")).strip(),
        "lang": meta["lang"].strip(),
        "hazards": meta_hazards,
        "published_utc": meta["published_utc"].strip(),
        "expires_utc": meta["expires_utc"].strip(),
        "min_app_version": str(
            meta.get("min_app_version", MIN_APP_VERSION_DEFAULT)
        ).strip(),
        "kind": kind,
    }


def _compile_blpack(
    input_dir: Path, pack_meta: dict[str, Any], db_path: Path
) -> tuple[list[str], dict[str, int]]:
    sections_dir = input_dir / "sections"
    if not sections_dir.is_dir():
        raise BuildError(f"Missing sections directory: {sections_dir}")
    md_files = sorted(sections_dir.glob("*.md"))
    if not md_files:
        raise BuildError(f"No Markdown section files found in {sections_dir}")

    section_rows: dict[str, tuple[str, ...]] = {}
    all_hazards: set[str] = set(pack_meta["hazards"])

    for md_path in md_files:
        meta, checklist_md = parse_markdown_with_frontmatter(md_path)
        review_status = str(meta.get("review_status", "")).strip().lower()
        if review_status != "verified":
            raise BuildError(
                f"SAFETY GATE REFUSED BUILD: {md_path.name} has review_status={review_status!r} (must be 'verified')."
            )
        sid = str(meta.get("id", "")).strip()
        title = str(meta.get("title", "")).strip()
        category = str(meta.get("hazard_category", "")).strip().lower()
        source_ref = str(meta.get("source_ref", "")).strip()
        reviewer_org = str(meta.get("reviewer_org", "")).strip()
        if not sid or not title or not source_ref or not reviewer_org:
            raise BuildError(
                f"{md_path.name}: missing required metadata (id, title, source_ref, reviewer_org)."
            )
        if category not in HAZARD_CATEGORIES:
            raise BuildError(
                f"{md_path.name}: invalid hazard_category {category!r}; expected one of {sorted(HAZARD_CATEGORIES)}."
            )
        if sid in section_rows:
            raise BuildError(f"Duplicate section id {sid!r} in {md_path.name}.")
        hazards = _validate_hazards_list(meta.get("hazards"), md_path.name)
        all_hazards.update(hazards)

        body_text = _strip_markdown_plain(checklist_md)
        search_tokens = tokens_to_index_string(
            f"{title}\n{body_text}", lang=pack_meta["lang"]
        )
        section_rows[sid] = (
            sid,
            title,
            category,
            json.dumps(hazards, separators=(",", ":"), ensure_ascii=False),
            checklist_md,
            body_text,
            search_tokens,
            source_ref,
            reviewer_org,
        )

    aliases_rows = _load_aliases_csv(input_dir / "aliases.csv")
    shelter_rows = _load_shelters_csv(input_dir / "shelters.csv")

    conn = _init_deterministic_sqlite(db_path, _BLPACK_DDL)
    # Deterministic sorted primary-key insertion order across EVERY table.
    for sid in sorted(section_rows.keys()):
        conn.execute(
            """
            INSERT INTO sections (
                id, title, hazard_category, hazards_json,
                checklist_md, body_text, search_tokens, source_ref, reviewer_org
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            section_rows[sid],
        )
    for row in aliases_rows:
        conn.execute(
            "INSERT INTO aliases (alias_term, lang_code, section_id) VALUES (?, ?, ?)",
            row,
        )
    for row in shelter_rows:
        conn.execute(
            """
            INSERT INTO shelters (
                id, name, region, lat, lon, hazard_safe_json, capacity, phone, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            row,
        )
    _finalize_deterministic_sqlite(conn, "sections_fts")

    counts = {
        "sections": len(section_rows),
        "aliases": len(aliases_rows),
        "shelters": len(shelter_rows),
    }
    return sorted(all_hazards), counts


def _compile_bllang(
    input_dir: Path, pack_meta: dict[str, Any], db_path: Path
) -> tuple[list[str], dict[str, int]]:
    trans_dir = input_dir / "translations"
    if not trans_dir.is_dir():
        raise BuildError(f"Missing translations directory: {trans_dir}")
    md_files = sorted(trans_dir.glob("*.md"))
    if not md_files:
        raise BuildError(f"No Markdown translation files found in {trans_dir}")

    target_pack_id = pack_meta["target_pack_id"] or pack_meta["pack_id"]
    trans_rows: dict[tuple[str, str, str], tuple[str, ...]] = {}
    all_hazards: set[str] = set(pack_meta["hazards"])

    for md_path in md_files:
        meta, checklist_md = parse_markdown_with_frontmatter(md_path)
        review_status = str(meta.get("review_status", "")).strip().lower()
        if review_status != "verified":
            raise BuildError(
                f"SAFETY GATE REFUSED BUILD: {md_path.name} has review_status={review_status!r} (must be 'verified')."
            )
        pid = str(meta.get("pack_id", target_pack_id)).strip()
        sid = str(meta.get("section_id") or meta.get("id") or "").strip()
        lang_code = str(meta.get("lang_code", "")).strip().lower()
        title = str(meta.get("title", "")).strip()
        reviewer_org = str(meta.get("reviewer_org", "")).strip()
        if not pid or not sid or not lang_code or not title or not reviewer_org:
            raise BuildError(
                f"{md_path.name}: missing required translation metadata (pack_id, section_id, lang_code, title, reviewer_org)."
            )
        if meta.get("hazards"):
            all_hazards.update(_validate_hazards_list(meta["hazards"], md_path.name))
        pk = (pid, sid, lang_code)
        if pk in trans_rows:
            raise BuildError(f"Duplicate translation key {pk!r} in {md_path.name}.")

        body_text = _strip_markdown_plain(checklist_md)
        search_tokens = tokens_to_index_string(f"{title}\n{body_text}", lang=lang_code)
        trans_rows[pk] = (
            pid,
            sid,
            lang_code,
            title,
            checklist_md,
            body_text,
            search_tokens,
            reviewer_org,
        )

    if not all_hazards:
        raise BuildError("bllang pack must declare at least one hazard slug in pack.yaml or translations.")

    aliases_rows = _load_aliases_csv(input_dir / "aliases.csv")
    phrasebook_rows = _load_phrasebook_csv(
        input_dir / "phrasebook.csv", input_dir / "audio"
    )

    conn = _init_deterministic_sqlite(db_path, _BLLANG_DDL)
    # Deterministic sorted primary-key insertion order across EVERY table.
    for pk in sorted(trans_rows.keys()):
        conn.execute(
            """
            INSERT INTO section_translations (
                pack_id, section_id, lang_code, title,
                checklist_md, body_text, search_tokens, reviewer_org
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            trans_rows[pk],
        )
    for row in aliases_rows:
        conn.execute(
            "INSERT INTO aliases (alias_term, lang_code, section_id) VALUES (?, ?, ?)",
            row,
        )
    for row in phrasebook_rows:
        conn.execute(
            """
            INSERT INTO phrasebook (
                phrase_id, category, icon_key, lang_code,
                text_local, phonetic_guide, audio_opus
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            row,
        )
    _finalize_deterministic_sqlite(conn, "translations_fts")

    counts = {
        "section_translations": len(trans_rows),
        "aliases": len(aliases_rows),
        "phrasebook": len(phrasebook_rows),
    }
    return sorted(all_hazards), counts


def build_pack(input_dir: Path, kind: str, out_path: Path) -> dict[str, Any]:
    """Compile a verified source directory into a deterministic ``.blpack`` or ``.bllang`` archive."""
    if kind not in VALID_PACK_KINDS:
        raise BuildError(f"Unsupported pack kind {kind!r}; expected one of {sorted(VALID_PACK_KINDS)}.")
    if not input_dir.is_dir():
        raise BuildError(f"Input directory does not exist: {input_dir}")

    pack_meta = _load_pack_meta(input_dir, kind)

    with tempfile.TemporaryDirectory(prefix="banyanleaf_build_") as tmpdir:
        db_path = Path(tmpdir) / "content.sqlite"
        if kind == "blpack":
            hazards, counts = _compile_blpack(input_dir, pack_meta, db_path)
        else:
            hazards, counts = _compile_bllang(input_dir, pack_meta, db_path)

        sqlite_bytes = db_path.read_bytes()

    sqlite_sha = sha256_hex(sqlite_bytes)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "pack_kind": kind,
        "pack_id": pack_meta["pack_id"],
        "version": pack_meta["version"],
        "issuer_id": pack_meta["issuer_id"],
        "lang": pack_meta["lang"],
        "hazards": hazards,
        "published_utc": pack_meta["published_utc"],
        "expires_utc": pack_meta["expires_utc"],
        "min_app_version": pack_meta["min_app_version"],
        "sha256_sqlite": sqlite_sha,
    }
    manifest_bytes = canonical_json_bytes(manifest)

    write_deterministic_zip(
        out_path,
        {
            "content.sqlite": sqlite_bytes,
            "manifest.json": manifest_bytes,
        },
    )
    archive_bytes = out_path.read_bytes()
    return {
        "out_path": str(out_path),
        "pack_id": manifest["pack_id"],
        "pack_kind": kind,
        "version": manifest["version"],
        "lang": manifest["lang"],
        "hazards": hazards,
        "counts": counts,
        "sqlite_bytes": len(sqlite_bytes),
        "archive_bytes": len(archive_bytes),
        "sha256_sqlite": sqlite_sha,
        "sha256_archive": sha256_hex(archive_bytes),
    }
