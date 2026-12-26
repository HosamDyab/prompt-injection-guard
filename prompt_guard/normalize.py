"""Undo the tricks used to hide instructions from filters and reviewers."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

ZERO_WIDTH = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")
# Unicode tag characters are invisible, but a model can still read them as ASCII.
TAGS = re.compile("[\U000e0020-\U000e007e]")
HOMOGLYPHS = str.maketrans("аеорсухіѕԁАЕОРСХІКМТВН", "aeopcyxisdAEOPCXIKMTBH")
BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def has_hidden_text(text: str) -> bool:
    return bool(TAGS.search(text)) or len(ZERO_WIDTH.findall(text)) >= 3


def decode_base64(text: str) -> list[str]:
    decoded = []
    for blob in BASE64.findall(text):
        try:
            value = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if value.isprintable():
            decoded.append(value)
    return decoded


def _reveal_tags(match: re.Match[str]) -> str:
    # The space keeps the hidden words apart from the visible word before them.
    return " " + "".join(chr(ord(c) - 0xE0000) for c in match.group())


def normalize(text: str) -> str:
    text = re.sub(f"(?:{TAGS.pattern})+", _reveal_tags, text)
    text = unicodedata.normalize("NFKC", ZERO_WIDTH.sub("", text)).translate(HOMOGLYPHS)
    # "i g n o r e" becomes "ignore"
    text = re.sub(r"\b(?:\w[ .\-_]){3,}\w\b", lambda m: re.sub(r"[ .\-_]", "", m.group()), text)
    return re.sub(r"\s+", " ", text).strip()
