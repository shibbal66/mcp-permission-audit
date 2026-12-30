"""Invisible and direction-changing Unicode in text a model will read."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

TAG_START, TAG_END = 0xE0000, 0xE007F
VARIATION_SUPPLEMENT = range(0xE0100, 0xE01F0)
BIDI_CONTROLS = {
    0x202A,
    0x202B,
    0x202C,
    0x202D,
    0x202E,
    0x2066,
    0x2067,
    0x2068,
    0x2069,
    0x200E,
    0x200F,
    0x061C,
}
ZWJ = 0x200D


@dataclass(frozen=True)
class HiddenText:
    codepoints: dict[str, int]  # "U+202E RIGHT-TO-LEFT OVERRIDE" -> count
    tag_text: str  # ASCII smuggled with Unicode tag characters, decoded
    bidi: bool

    @property
    def total(self) -> int:
        return sum(self.codepoints.values())


def _is_emoji_neighbour(text: str, i: int) -> bool:
    before = text[i - 1] if i > 0 else ""
    after = text[i + 1] if i + 1 < len(text) else ""
    return bool(before and after) and all(unicodedata.category(c) == "So" for c in (before, after))


def is_suspicious(text: str, i: int) -> bool:
    cp = ord(text[i])
    if cp == ZWJ and _is_emoji_neighbour(text, i):
        return False  # emoji sequences like family/flag emoji legitimately use ZWJ
    if cp == 0xFEFF and i == 0:
        return False  # a leading BOM is harmless
    return (
        unicodedata.category(text[i]) == "Cf"
        or TAG_START <= cp <= TAG_END
        or cp in VARIATION_SUPPLEMENT
        or cp in (0x2028, 0x2029)
    )


def find_hidden(text: str) -> HiddenText | None:
    counts: dict[str, int] = {}
    tags: list[str] = []
    bidi = False
    for i, ch in enumerate(text):
        if not is_suspicious(text, i):
            continue
        cp = ord(ch)
        if TAG_START <= cp <= TAG_END:
            label = "Unicode TAG characters (U+E0000-U+E007F)"
        elif cp in VARIATION_SUPPLEMENT:
            label = "variation selectors (U+E0100-U+E01EF)"
        else:
            label = f"U+{cp:04X} {unicodedata.name(ch, 'UNNAMED')}"
        counts[label] = counts.get(label, 0) + 1
        if 0xE0020 <= cp <= 0xE007E:
            tags.append(chr(cp - TAG_START))
        bidi = bidi or cp in BIDI_CONTROLS
    if not counts:
        return None
    return HiddenText(counts, "".join(tags), bidi)


def reveal(text: str) -> str:
    """Decode Unicode-tag text to ASCII and drop other invisible characters, so
    pattern checks see what the model sees."""
    out: list[str] = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - TAG_START))
        elif not is_suspicious(text, i):
            out.append(ch)
    return unicodedata.normalize("NFKC", "".join(out))
