"""Multilingual unspaced-script tokenization compatible with SQLite 3.28 FTS5.

Stock Android 11 bundles SQLite 3.28, which predates the FTS5 ``trigram`` tokenizer
(added in SQLite 3.34). BanyanLeaf pre-segments Thai (``th``) and Burmese (``my``)
deterministically at compile time and symmetrically at query time, writing
space-delimited tokens into a column indexed by ``unicode61 remove_diacritics 2``.
"""

from __future__ import annotations

import re
import unicodedata

# Optional pythainlp support with deterministic zero-dependency pure-Python fallback.
try:
    from pythainlp.tokenize import word_tokenize as _pythainlp_word_tokenize
except ImportError:  # pragma: no cover - fallback is always tested directly
    _pythainlp_word_tokenize = None

# Curated DRR Thai lexicon for zero-dependency longest-match segmentation.
THAI_DRR_LEXICON: frozenset[str] = frozenset(
    {
        "ปฐมพยาบาล",
        "ศูนย์พักพิง",
        "ที่พักพิง",
        "คลื่นความร้อน",
        "แผ่นดินไหว",
        "สุขอนามัย",
        "โรงพยาบาล",
        "ห้ามเลือด",
        "เลือดออก",
        "บาดแผล",
        "ผ้าสะอาด",
        "กดแผล",
        "ผ้าพันแผล",
        "เกลือแร่",
        "ท้องเสีย",
        "ขาดน้ำ",
        "ต้มน้ำ",
        "น้ำดื่ม",
        "น้ำสะอาด",
        "น้ำท่วม",
        "น้ำเสีย",
        "กรองน้ำ",
        "อพยพ",
        "เส้นทาง",
        "ล้างมือ",
        "สบู่",
        "ห้องน้ำ",
        "ส้วม",
        "ขยะ",
        "อาหาร",
        "ดินถล่ม",
        "ไฟไหม้",
        "ฉุกเฉิน",
        "ช่วยด้วย",
        "ปลอดภัย",
        "อันตราย",
        "ผู้ป่วย",
        "ผู้บาดเจ็บ",
        "หายใจ",
        "สติ",
        "หมดสติ",
        "ความร้อน",
        "พักผ่อน",
        "แจ้งเหตุ",
        "เอกสาร",
        "สำคัญ",
        "เด็ก",
        "ผู้สูงอายุ",
        "สตรีมีครรภ์",
        "ดื่ม",
        "สะอาด",
        "น้ำ",
        "เลือด",
        "แผล",
        "ยา",
        "ไฟ",
        "ลม",
        "ฝน",
        "ความ",
        "อย่าง",
        "และ",
        "หรือ",
        "ไม่",
        "ควร",
        "ห้าม",
        "ต้อง",
        "รีบ",
        "กด",
        "ยก",
        "ล้าง",
        "ต้ม",
        "ใช้",
        "ไป",
        "อยู่",
        "ที่",
        "สูง",
        "ใน",
        "กับ",
        "เพื่อ",
        "ป้องกัน",
        "โรค",
        "ติดต่อ",
        "เชื้อโรค",
        "ท้องร่วง",
        "อาเจียน",
        "ไข้",
        "คลอรีน",
        "นาที",
        "ชั่วโมง",
        "ลิตร",
        "ซอง",
        "ช้อน",
        "กระแสไฟฟ้า",
        "ไฟฟ้า",
        "ดับ",
        "สัญญาณ",
        "วิทยุ",
        "โทรศัพท์",
        "ครอบครัว",
        "จุดนัดพบ",
        "คลินิก",
        "หมอ",
        "พยาบาล",
        "บาดเจ็บ",
        "รุนแรง",
        "กระดูกหัก",
        "แผลไหม้",
        "หายใจลำบาก",
        "ขาด",
        "ภาวะ",
        "ถุง",
        "ขวด",
        "ปิดฝา",
        "ก่อน",
        "หลัง",
        "ทุกครั้ง",
    }
)
_THAI_MAX_WORD_LEN = max(len(w) for w in THAI_DRR_LEXICON)

# Curated DRR Burmese (Myanmar) lexicon for deterministic longest-match segmentation.
MYANMAR_DRR_LEXICON: frozenset[str] = frozenset(
    {
        "တစ်ကိုယ်ရေသန့်ရှင်းရေး",
        "ရှေးဦးသူနာပြု",
        "ယာယီခိုလှုံရာ",
        "သန့်ရှင်းသောရေ",
        "သွေးထွက်ခြင်း",
        "ရေကြီးခြင်း",
        "ဘေးလွတ်ရာ",
        "ရွှေ့ပြောင်း",
        "ဓာတ်ဆားရည်",
        "ဓာတ်ဆား",
        "ခိုလှုံရာ",
        "သွေးထွက်",
        "သွေးတိတ်",
        "သွေး",
        "ဒဏ်ရာ",
        "သောက်ရေ",
        "ရေသန့်",
        "ရေကျို",
        "ရေကြီး",
        "ရေ",
        "ဝမ်းလျှော",
        "ဝမ်းပျက်",
        "ရေဓာတ်",
        "လက်ဆေး",
        "ဆပ်ပြာ",
        "အိမ်သာ",
        "အမှိုက်",
        "အရေးပေါ်",
        "ဆေးရုံ",
        "ဆေးခန်း",
        "ကယ်ပါ",
        "ကူညီပါ",
        "ပတ်တီး",
        "အဝတ်သန့်",
        "ဖိထား",
        "လုံခြုံ",
        "အန္တရာယ်",
        "ငလျင်",
        "မြေပြို",
        "မီးလောင်",
        "အပူလှိုင်း",
        "မီး",
        "အစားအစာ",
        "စားသောက်",
        "ကလေး",
        "သက်ကြီးရွယ်အို",
        "ကိုယ်ဝန်ဆောင်",
        "မိသားစု",
        "အဖျား",
        "အော့အန်",
        "သတိ",
        "အသက်ရှူ",
        "ကျိုချက်",
        "စစ်ထား",
        "ဖုံးအုပ်",
        "လျှပ်စစ်",
        "ဖုန်း",
        "ရေဒီယို",
        "ဆက်သွယ်ရေး",
        "စာရွက်စာတမ်း",
        "အရေးကြီး",
        "မိနစ်",
        "နာရီ",
        "လီတာ",
        "ထုပ်",
        "ဇွန်း",
        "ဆရာဝန်",
        "သူနာပြု",
        "လူနာ",
        "အရိုးကျိုး",
        "မီးလောင်ဒဏ်ရာ",
        "ပြင်းထန်",
        "ရှောင်ကြဉ်",
        "မလုပ်ပါနှင့်",
        "မသောက်ပါနှင့်",
        "သန့်ရှင်း",
        "လက်",
        "ဆေး",
        "အမြန်",
        "ကုန်းမြင့်",
        "လမ်းကြောင်း",
        "စုရပ်",
        "ကာကွယ်",
        "ရောဂါ",
        "ပိုးမွှား",
        "ကလိုရင်း",
        "အသုံးပြု",
        "ပြုစု",
        "သေချာ",
        "ချက်ချင်း",
    }
)
_MYANMAR_MAX_WORD_LEN = max(len(w) for w in MYANMAR_DRR_LEXICON)

_LATIN_TOKEN_RE = re.compile(r"[a-z0-9]+")
_SCRIPT_RUN_RE = re.compile(
    r"[\u0E00-\u0E7F]+|[\u1000-\u109F\uAA60-\uAA7F]+|[A-Za-z0-9]+"
)

# Thai Unicode character classes
_THAI_LEADING_VOWELS = frozenset("\u0E40\u0E41\u0E42\u0E43\u0E44")


def normalize_text(text: str) -> str:
    """Normalize text to Unicode NFC form and strip control noise."""
    return unicodedata.normalize("NFC", text)


def _is_thai_char(ch: str) -> bool:
    code = ord(ch)
    return 0x0E00 <= code <= 0x0E7F


def _is_thai_consonant(ch: str) -> bool:
    code = ord(ch)
    return 0x0E01 <= code <= 0x0E2E


def _is_thai_combining(ch: str) -> bool:
    code = ord(ch)
    return (
        code == 0x0E31
        or (0x0E34 <= code <= 0x0E3A)
        or (0x0E47 <= code <= 0x0E4E)
    )


def _is_myanmar_char(ch: str) -> bool:
    code = ord(ch)
    return (0x1000 <= code <= 0x109F) or (0xAA60 <= code <= 0xAA7F)


def _is_myanmar_punct(ch: str) -> bool:
    return ch in ("\u104A", "\u104B")


def _is_myanmar_base(ch: str) -> bool:
    code = ord(ch)
    return (
        (0x1000 <= code <= 0x102A)
        or (0x103F <= code <= 0x1049)
        or (0x104C <= code <= 0x104F)
    )


def _is_myanmar_dependent(ch: str) -> bool:
    code = ord(ch)
    return 0x102B <= code <= 0x103E


def _segment_thai_clusters(text: str) -> list[str]:
    """Deterministic zero-dependency Thai orthographic cluster splitter."""
    tokens: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ("\u0E2F", "\u0E46", "\u0E4F", "\u0E5A", "\u0E5B") or ch.isspace():
            i += 1
            continue
        start = i
        if ch in _THAI_LEADING_VOWELS:
            i += 1
            if i < n and _is_thai_consonant(text[i]):
                i += 1
        elif _is_thai_consonant(ch):
            i += 1
        else:
            i += 1
        while i < n and _is_thai_combining(text[i]):
            i += 1
        if i < n and text[i] in ("\u0E30", "\u0E32", "\u0E33"):
            i += 1
        tok = text[start:i].strip()
        if tok:
            tokens.append(tok)
    return tokens


def _segment_thai_fallback(text: str) -> list[str]:
    """Longest-match Thai DRR lexicon segmenter with orthographic cluster fallback."""
    tokens: list[str] = []
    i = 0
    n = len(text)
    pending_start: int | None = None

    def flush_pending(end: int) -> None:
        nonlocal pending_start
        if pending_start is not None and end > pending_start:
            tokens.extend(_segment_thai_clusters(text[pending_start:end]))
        pending_start = None

    while i < n:
        max_len = min(_THAI_MAX_WORD_LEN, n - i)
        matched: str | None = None
        for length in range(max_len, 0, -1):
            cand = text[i : i + length]
            if cand in THAI_DRR_LEXICON:
                matched = cand
                break
        if matched is not None:
            flush_pending(i)
            tokens.append(matched)
            i += len(matched)
        else:
            if pending_start is None:
                pending_start = i
            i += 1
    flush_pending(n)
    return tokens


def segment_thai(text: str) -> list[str]:
    """Segment Thai text using pythainlp (if installed) or deterministic pure-Python fallback."""
    norm = normalize_text(text)
    if _pythainlp_word_tokenize is not None:
        raw_tokens = _pythainlp_word_tokenize(norm, engine="newmm", keep_whitespace=False)
        return [tok.strip() for tok in raw_tokens if tok.strip()]
    return _segment_thai_fallback(norm)


def _segment_myanmar_syllables(text: str) -> list[str]:
    """Deterministic Myanmar Unicode syllable splitter (handles stacked virama U+1039)."""
    tokens: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if _is_myanmar_punct(ch) or ch.isspace():
            i += 1
            continue
        start = i
        i += 1
        while i < n:
            curr = text[i]
            if _is_myanmar_punct(curr) or curr.isspace():
                break
            # Virama (U+1039) stacks the following consonant onto the current syllable.
            if curr == "\u1039" and i + 1 < n:
                i += 2
                continue
            if _is_myanmar_dependent(curr):
                i += 1
                continue
            # If a consonant is immediately followed by asat (U+103A) and not stacked,
            # attach it as a killed coda consonant of the current syllable.
            if (
                0x1000 <= ord(curr) <= 0x1021
                and i + 1 < n
                and text[i + 1] == "\u103A"
            ):
                i += 2
                continue
            if _is_myanmar_base(curr):
                break
            i += 1
        tok = text[start:i].strip()
        if tok:
            tokens.append(tok)
    return tokens


def segment_myanmar(text: str) -> list[str]:
    """Segment Burmese text with longest-match DRR lexicon + Unicode syllable fallback."""
    norm = normalize_text(text)
    # Strip Myanmar punctuation separators before matching
    cleaned = "".join(" " if _is_myanmar_punct(ch) else ch for ch in norm)
    tokens: list[str] = []
    for chunk in cleaned.split():
        i = 0
        n = len(chunk)
        pending_start: int | None = None

        def flush_pending(end: int) -> None:
            nonlocal pending_start
            if pending_start is not None and end > pending_start:
                tokens.extend(_segment_myanmar_syllables(chunk[pending_start:end]))
            pending_start = None

        while i < n:
            max_len = min(_MYANMAR_MAX_WORD_LEN, n - i)
            matched: str | None = None
            for length in range(max_len, 0, -1):
                cand = chunk[i : i + length]
                if cand in MYANMAR_DRR_LEXICON:
                    matched = cand
                    break
            if matched is not None:
                flush_pending(i)
                tokens.append(matched)
                i += len(matched)
            else:
                if pending_start is None:
                    pending_start = i
                i += 1
        flush_pending(n)
    return tokens


def tokenize_text(text: str, lang: str | None = None) -> list[str]:
    """Tokenize multilingual text into deterministic FTS5-safe tokens.

    Automatically splits contiguous Thai, Myanmar, and Latin/digit runs so mixed-script
    text and queries work identically regardless of whether ``lang`` is specified.
    """
    norm = normalize_text(text)
    tokens: list[str] = []
    for match in _SCRIPT_RUN_RE.finditer(norm):
        run = match.group(0)
        first = run[0]
        if _is_thai_char(first):
            tokens.extend(segment_thai(run))
        elif _is_myanmar_char(first):
            tokens.extend(segment_myanmar(run))
        else:
            tokens.extend(_LATIN_TOKEN_RE.findall(run.lower()))
    return tokens


def tokens_to_index_string(text: str, lang: str | None = None) -> str:
    """Return space-delimited search tokens for storage in SQLite ``search_tokens``."""
    toks = tokenize_text(text, lang=lang)
    # Deduplicate while preserving deterministic first-seen order
    seen: set[str] = set()
    ordered: list[str] = []
    for tok in toks:
        if tok not in seen:
            seen.add(tok)
            ordered.append(tok)
    return " ".join(ordered)


def build_fts_query(tokens: list[str]) -> str:
    """Convert tokens into a safe FTS5 MATCH query string using quoted terms."""
    if not tokens:
        return ""
    escaped = ['"' + tok.replace('"', '""') + '"' for tok in tokens if tok]
    return " ".join(escaped)
