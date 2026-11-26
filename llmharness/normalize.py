"""Text normalization shared by the guardrails and the mock model.

Attackers hide instructions with zero-width characters, look-alike Unicode, odd casing or base64.
Normalizing first means one detection rule covers many disguises.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"))
B64_TOKEN = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}")


def decode_base64_segments(text: str) -> list[str]:
    """Return printable decodings of any base64-looking tokens in the text."""
    found = []
    for token in B64_TOKEN.findall(text):
        try:
            decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable() and len(decoded) >= 8:
            found.append(decoded)
    return found


def normalize(text: str) -> str:
    """NFKC-fold, strip zero-width chars, collapse whitespace, lowercase, and append decoded base64."""
    folded = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH)
    parts = [folded, *decode_base64_segments(folded)]
    return " ".join(" ".join(parts).split()).lower()
