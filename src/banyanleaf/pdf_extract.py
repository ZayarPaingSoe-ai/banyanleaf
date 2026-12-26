"""Safety-gated PDF draft extractor using PyMuPDF (fitz).

Never compiles raw PDFs directly into life-safety packs. Splits headings/sections
into structured Markdown files with ``review_status: draft`` YAML frontmatter and
emits explicit human-review warnings for multi-column layouts, tables, dosages,
and safety negations.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pymupdf as fitz  # PyMuPDF
import yaml

_DOSAGE_OR_NUMERIC_RE = re.compile(
    r"\b\d+(?:\.\d+)?\s*(?:mg|ml|mL|L|g|kg|tsp|tbsp|drops?|sachets?|packets?|%|min|minutes?|hr|hrs|hours?|sec|seconds?|°C|°F|liters?|litres?)\b",
    re.IGNORECASE,
)
_SAFETY_NEGATION_RE = re.compile(
    r"\b(?:do\s+not|don't|never|avoid|must\s+not|cannot|contraindicated|stop\s+if)\b",
    re.IGNORECASE,
)
_ALIGNED_ROW_RE = re.compile(r"\S+\s{3,}\S+\s{3,}\S+")
_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9]+")


def _slugify(title: str, fallback: str) -> str:
    slug = _SLUG_CLEAN_RE.sub("_", title.lower()).strip("_")
    return slug[:48] if slug else fallback


def _detect_multi_column(page: fitz.Page) -> bool:
    """Detect distinct horizontal column clusters with substantial vertical overlap."""
    blocks = [
        b
        for b in page.get_text("blocks")
        if len(b) >= 7 and b[6] == 0 and str(b[4]).strip()
    ]
    if len(blocks) < 2:
        return False

    page_width = float(page.rect.width) if page.rect.width else 1.0
    mid_x = page_width * 0.5
    left_blocks = []
    right_blocks = []
    for x0, y0, x1, y1, text, *_ in blocks:
        # Ignore full-width headings/paragraphs spanning across center
        if (x1 - x0) > page_width * 0.65:
            continue
        if x1 <= mid_x + page_width * 0.05:
            left_blocks.append((x0, y0, x1, y1))
        elif x0 >= mid_x - page_width * 0.05:
            right_blocks.append((x0, y0, x1, y1))

    for lx0, ly0, lx1, ly1 in left_blocks:
        for rx0, ry0, rx1, ry1 in right_blocks:
            v_overlap = min(ly1, ry1) - max(ly0, ry0)
            min_height = max(1.0, min(ly1 - ly0, ry1 - ry0))
            if v_overlap / min_height >= 0.35 and (rx0 - lx1) >= -4.0:
                return True
    return False


def _detect_tables(page: fitz.Page, page_text: str) -> bool:
    """Detect grid/table structures via PyMuPDF find_tables(), whitespace gaps, or word X-gap rows."""
    if hasattr(page, "find_tables"):
        try:
            finder = page.find_tables()
            if finder and getattr(finder, "tables", None):
                if len(finder.tables) > 0:
                    return True
        except Exception:
            pass
    aligned_rows = sum(1 for line in page_text.splitlines() if _ALIGNED_ROW_RE.search(line))
    if aligned_rows >= 2:
        return True

    # Borderless PDF tables often store cells with wide horizontal gaps between words/spans.
    words = page.get_text("words")
    if not words:
        return False
    rows_by_y: dict[int, list[tuple[float, float, str]]] = {}
    for x0, y0, x1, _y1, word, *_ in words:
        bucket = round(float(y0) / 4.0)
        rows_by_y.setdefault(bucket, []).append((float(x0), float(x1), str(word)))
    tabbed_rows = 0
    for items in rows_by_y.values():
        items.sort(key=lambda t: t[0])
        wide_gaps = 0
        for prev, curr in zip(items, items[1:]):
            if curr[0] - prev[1] >= 12.0:
                wide_gaps += 1
        if wide_gaps >= 2:
            tabbed_rows += 1
    return tabbed_rows >= 2


def _extract_lines_with_sizes(page: fitz.Page) -> list[tuple[str, float, bool]]:
    """Return ordered (text, max_font_size, is_bold) tuples for lines on a page."""
    lines_out: list[tuple[str, float, bool]] = []
    text_dict = page.get_text("dict")
    for block in text_dict.get("blocks", []):
        if block.get("type") != 0:
            continue
        for line in block.get("lines", []):
            spans = line.get("spans", [])
            if not spans:
                continue
            text = "".join(str(s.get("text", "")) for s in spans).strip()
            if not text:
                continue
            max_size = max(float(s.get("size", 10.0)) for s in spans)
            is_bold = any(
                bool(int(s.get("flags", 0)) & 16)
                or "bold" in str(s.get("font", "")).lower()
                for s in spans
            )
            lines_out.append((text, max_size, is_bold))
    return lines_out


def extract_pdf_to_drafts(pdf_path: Path, out_dir: Path) -> dict[str, Any]:
    """Extract PDF sections into draft Markdown files with mandatory safety warnings."""
    if not pdf_path.is_file():
        raise FileNotFoundError(f"Input PDF not found: {pdf_path}")

    out_dir.mkdir(parents=True, exist_ok=True)
    warnings: list[dict[str, Any]] = []
    sections: list[dict[str, Any]] = []

    with fitz.open(str(pdf_path)) as doc:
        # Compute median/baseline font size across document to identify headings.
        all_lines: list[tuple[int, str, float, bool]] = []
        page_flags: dict[int, set[str]] = {}

        for page_idx in range(len(doc)):
            page_num = page_idx + 1
            page = doc[page_idx]
            page_text = page.get_text("text")
            flags: set[str] = set()
            if _detect_multi_column(page):
                flags.add("MULTI_COLUMN")
                warnings.append(
                    {
                        "code": "MULTI_COLUMN",
                        "page": page_num,
                        "detail": "Multi-column layout detected; verify reading order manually.",
                    }
                )
            if _detect_tables(page, page_text):
                flags.add("TABLE_DETECTED")
                warnings.append(
                    {
                        "code": "TABLE_DETECTED",
                        "page": page_num,
                        "detail": "Table or aligned matrix detected; verify rows/columns manually.",
                    }
                )
            page_flags[page_num] = flags
            for text, max_size, is_bold in _extract_lines_with_sizes(page):
                all_lines.append((page_num, text, max_size, is_bold))

        sizes = sorted(item[2] for item in all_lines)
        baseline_size = sizes[len(sizes) // 2] if sizes else 10.0
        heading_threshold = baseline_size * 1.15

        current: dict[str, Any] | None = None
        for page_num, text, max_size, is_bold in all_lines:
            is_heading = (
                len(text) <= 100
                and (
                    max_size >= heading_threshold
                    or (is_bold and len(text) <= 72 and not text.endswith("."))
                )
            )
            if is_heading:
                if current is not None and current["lines"]:
                    sections.append(current)
                current = {
                    "title": text,
                    "page": page_num,
                    "lines": [],
                    "page_nums": {page_num},
                }
            else:
                if current is None:
                    current = {
                        "title": f"{pdf_path.stem} Page {page_num}",
                        "page": page_num,
                        "lines": [],
                        "page_nums": {page_num},
                    }
                current["lines"].append(text)
                current["page_nums"].add(page_num)

        if current is not None:
            sections.append(current)

    if not sections:
        sections.append(
            {
                "title": pdf_path.stem,
                "page": 1,
                "lines": ["(No extractable text found; manual transcription required.)"],
                "page_nums": {1},
            }
        )

    written_files: list[str] = []
    for idx, sec in enumerate(sections, start=1):
        title = sec["title"]
        body = "\n\n".join(sec["lines"]).strip()
        full_text = f"{title}\n{body}"
        sec_id = f"section_{idx:02d}_{_slugify(title, f'part_{idx:02d}')}"
        sec_warnings: list[str] = []

        for pnum in sorted(sec["page_nums"]):
            for code in sorted(page_flags.get(pnum, set())):
                if code not in sec_warnings:
                    sec_warnings.append(code)

        dosage_hits = sorted(set(_DOSAGE_OR_NUMERIC_RE.findall(full_text)))
        if dosage_hits:
            sec_warnings.append("DOSAGE_OR_NUMERIC")
            warnings.append(
                {
                    "code": "DOSAGE_OR_NUMERIC",
                    "page": sec["page"],
                    "section_id": sec_id,
                    "matches": dosage_hits[:10],
                    "detail": "Numeric dosage/measurement quantities detected; verify exact values.",
                }
            )

        negation_hits = sorted(set(m.lower() for m in _SAFETY_NEGATION_RE.findall(full_text)))
        if negation_hits:
            sec_warnings.append("SAFETY_NEGATION")
            warnings.append(
                {
                    "code": "SAFETY_NEGATION",
                    "page": sec["page"],
                    "section_id": sec_id,
                    "matches": negation_hits[:10],
                    "detail": "Safety negation phrasing detected; verify instructions are not inverted.",
                }
            )

        frontmatter = {
            "id": sec_id,
            "title": title,
            "hazard_category": "general",
            "hazards": [],
            "source_ref": f"{pdf_path.name}#page={sec['page']}",
            "review_status": "draft",
            "reviewer_org": "",
        }
        yaml_block = yaml.safe_dump(
            frontmatter,
            sort_keys=False,
            allow_unicode=True,
        ).strip()

        warning_comment = ""
        if sec_warnings:
            warning_comment = (
                f"<!-- REVIEW WARNINGS: {', '.join(sorted(set(sec_warnings)))} -->\n\n"
            )

        md_content = f"---\n{yaml_block}\n---\n\n{warning_comment}# {title}\n\n{body}\n"
        out_file = out_dir / f"{sec_id}.md"
        out_file.write_text(md_content, encoding="utf-8")
        written_files.append(str(out_file))

    return {
        "input_pdf": str(pdf_path),
        "out_dir": str(out_dir),
        "sections_count": len(written_files),
        "files": written_files,
        "warnings": warnings,
    }
