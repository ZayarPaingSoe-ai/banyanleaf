"""SQLite 3.28-compatible multilingual FTS5 + alias search engine."""

from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

from banyanleaf.crypto import inspect_archive_safely
from banyanleaf.tokenize import build_fts_query, normalize_text, tokenize_text


def _make_snippet(text: str, limit: int = 180) -> str:
    compact = " ".join(text.split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 1].rstrip() + "…"


def _lang_matches(row_lang: str, target_lang: str | None) -> bool:
    if not target_lang:
        return True
    rl = row_lang.strip().lower()
    tl = target_lang.strip().lower()
    return rl == tl or rl.startswith(tl + "-") or tl.startswith(rl + "-")


def search_archive(
    archive_path: Path,
    query: str,
    *,
    lang: str | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    """Search a ``.blpack`` or ``.bllang`` archive using FTS5 and aliases offline."""
    members = inspect_archive_safely(archive_path, require_signature=False)
    manifest = json.loads(members["manifest.json"].decode("utf-8"))
    pack_kind = manifest["pack_kind"]
    pack_id = manifest["pack_id"]

    norm_query = normalize_text(query).strip()
    lower_query = norm_query.lower()
    query_tokens = tokenize_text(norm_query, lang=lang)
    fts_expr = build_fts_query(query_tokens)

    results: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    phrasebook_hits: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="banyanleaf_search_") as tmpdir:
        db_path = Path(tmpdir) / "content.sqlite"
        db_path.write_bytes(members["content.sqlite"])
        conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            # 1. Alias lookup (exact match prioritized over prefix match)
            alias_rows = conn.execute(
                """
                SELECT alias_term, lang_code, section_id
                FROM aliases
                WHERE alias_term = ? OR alias_term LIKE ?
                ORDER BY CASE WHEN alias_term = ? THEN 0 ELSE 1 END,
                         alias_term ASC,
                         section_id ASC
                """,
                (lower_query, f"{lower_query}%", lower_query),
            ).fetchall()

            alias_matched_sections: list[tuple[str, str]] = []
            for arow in alias_rows:
                if lang and not _lang_matches(arow["lang_code"], lang):
                    # Allow cross-border Romanized aliases (e.g., lang_code='th-latn'/'my-latn')
                    if not arow["lang_code"].startswith(lang.lower()):
                        continue
                alias_matched_sections.append((arow["section_id"], arow["alias_term"]))

            if pack_kind == "blpack":
                for sid, term in alias_matched_sections:
                    key = (sid, "en")
                    if key in seen_keys:
                        continue
                    row = conn.execute(
                        "SELECT id, title, hazard_category, body_text FROM sections WHERE id = ?",
                        (sid,),
                    ).fetchone()
                    if row is not None:
                        seen_keys.add(key)
                        results.append(
                            {
                                "section_id": row["id"],
                                "lang_code": manifest.get("lang", "en"),
                                "title": row["title"],
                                "hazard_category": row["hazard_category"],
                                "match_source": f"alias:{term}",
                                "score": 0.0,
                                "snippet": _make_snippet(row["body_text"]),
                            }
                        )

                # 2. FTS5 search on sections_fts
                if fts_expr:
                    fts_rows = conn.execute(
                        """
                        SELECT s.id, s.title, s.hazard_category, s.body_text,
                               bm25(sections_fts) AS rank
                        FROM sections_fts
                        JOIN sections s ON s.rowid = sections_fts.rowid
                        WHERE sections_fts MATCH ?
                        ORDER BY rank ASC, s.id ASC
                        LIMIT ?
                        """,
                        (fts_expr, limit),
                    ).fetchall()
                    for row in fts_rows:
                        key = (row["id"], "en")
                        if key in seen_keys:
                            continue
                        seen_keys.add(key)
                        results.append(
                            {
                                "section_id": row["id"],
                                "lang_code": manifest.get("lang", "en"),
                                "title": row["title"],
                                "hazard_category": row["hazard_category"],
                                "match_source": "fts5",
                                "score": round(float(row["rank"]), 6),
                                "snippet": _make_snippet(row["body_text"]),
                            }
                        )
            else:
                # bllang overlay search
                for sid, term in alias_matched_sections:
                    rows = conn.execute(
                        """
                        SELECT section_id, lang_code, title, body_text
                        FROM section_translations
                        WHERE section_id = ?
                        ORDER BY lang_code ASC, section_id ASC
                        """,
                        (sid,),
                    ).fetchall()
                    for row in rows:
                        if lang and not _lang_matches(row["lang_code"], lang):
                            continue
                        key = (row["section_id"], row["lang_code"])
                        if key in seen_keys:
                            continue
                        seen_keys.add(key)
                        results.append(
                            {
                                "section_id": row["section_id"],
                                "lang_code": row["lang_code"],
                                "title": row["title"],
                                "match_source": f"alias:{term}",
                                "score": 0.0,
                                "snippet": _make_snippet(row["body_text"]),
                            }
                        )

                # FTS5 search on translations_fts
                if fts_expr:
                    fts_rows = conn.execute(
                        """
                        SELECT t.section_id, t.lang_code, t.title, t.body_text,
                               bm25(translations_fts) AS rank
                        FROM translations_fts
                        JOIN section_translations t ON t.rowid = translations_fts.rowid
                        WHERE translations_fts MATCH ?
                        ORDER BY rank ASC, t.section_id ASC, t.lang_code ASC
                        LIMIT ?
                        """,
                        (fts_expr, limit),
                    ).fetchall()
                    for row in fts_rows:
                        if lang and not _lang_matches(row["lang_code"], lang):
                            continue
                        key = (row["section_id"], row["lang_code"])
                        if key in seen_keys:
                            continue
                        seen_keys.add(key)
                        results.append(
                            {
                                "section_id": row["section_id"],
                                "lang_code": row["lang_code"],
                                "title": row["title"],
                                "match_source": "fts5",
                                "score": round(float(row["rank"]), 6),
                                "snippet": _make_snippet(row["body_text"]),
                            }
                        )

                # Phrasebook substring match (useful for emergency spoken prompts)
                if lower_query:
                    prows = conn.execute(
                        """
                        SELECT phrase_id, category, icon_key, lang_code,
                               text_local, phonetic_guide, length(audio_opus) AS audio_bytes
                        FROM phrasebook
                        WHERE lower(text_local) LIKE ?
                           OR lower(phonetic_guide) LIKE ?
                           OR lower(category) LIKE ?
                        ORDER BY phrase_id ASC
                        LIMIT ?
                        """,
                        (f"%{lower_query}%", f"%{lower_query}%", f"%{lower_query}%", limit),
                    ).fetchall()
                    for prow in prows:
                        if lang and not _lang_matches(prow["lang_code"], lang):
                            continue
                        phrasebook_hits.append(
                            {
                                "phrase_id": prow["phrase_id"],
                                "category": prow["category"],
                                "icon_key": prow["icon_key"],
                                "lang_code": prow["lang_code"],
                                "text_local": prow["text_local"],
                                "phonetic_guide": prow["phonetic_guide"],
                                "audio_bytes": prow["audio_bytes"],
                            }
                        )
        finally:
            conn.close()

    results = results[:limit]
    payload: dict[str, Any] = {
        "pack_id": pack_id,
        "pack_kind": pack_kind,
        "query": norm_query,
        "lang": lang,
        "query_tokens": query_tokens,
        "count": len(results),
        "results": results,
    }
    if pack_kind == "bllang":
        payload["phrasebook_hits"] = phrasebook_hits
    return payload
