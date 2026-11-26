"""Masking of personal data in text and in nested JSON-like structures.

Detected:
- e-mail addresses, including internationalized ones (Unicode local part and domain labels, `xn--` punycode),
- Polish IBAN / NRB, only with a valid ISO 13616 mod-97 checksum (`PL`/`pl` prefix optional, groups separated
  by spaces or dashes),
- PESEL, only with a valid checksum and birth date (digits may be separated by single spaces or dashes),
- Polish phone numbers (optional +48, separators: space, dash, dot).
Order matters: account numbers first, then PESEL, then phones, so a phone pattern never eats part of a longer
number. Names and postal addresses are NOT detected (see README).
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any

EMAIL_RX = re.compile(
    r"(?<![\w.%+-])([\w.%+-]{1,64})@((?:[\w-]{1,63}\.)+(?:[^\W\d_]{2,63}|xn--[a-z0-9-]{1,59}))(?![\w-])",
    re.IGNORECASE,
)
IBAN_RX = re.compile(r"(?<!\w)(?:PL[ -]?)?\d{2}(?:[ -]?\d{4}){6}(?!\w)", re.IGNORECASE)
PESEL_RX = re.compile(r"(?<![\d])(?:\d[ -]?){10}\d(?!\d)")
PHONE_RX = re.compile(
    r"(?<![\w+.])(?:\+48[ .-]?)?(?:\d{3}[ .-]?\d{3}[ .-]?\d{3}|\(?\d{2}\)?[ .-]?\d{3}[ .-]?\d{2}[ .-]?\d{2})"
    r"(?!\w|\.\d)"
)

PESEL_WEIGHTS = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
_SEP = re.compile(r"[ -]")
SKIP_KEYS = frozenset({"type", "mimeType", "blob"})  # protocol fields and binary payloads are not text


def pesel_valid(s: str) -> bool:
    s = _SEP.sub("", s)
    if not re.fullmatch(r"\d{11}", s):
        return False
    d = [int(c) for c in s]
    if (10 - sum(w * x for w, x in zip(PESEL_WEIGHTS, d, strict=False)) % 10) % 10 != d[10]:
        return False
    yy, mm, dd = int(s[0:2]), int(s[2:4]), int(s[4:6])
    century = {0: 1900, 20: 2000, 40: 2100, 60: 2200, 80: 1800}
    base = mm - mm % 20 if mm > 12 else 0
    if base not in century:
        return False
    try:
        date(century[base] + yy, mm - base, dd)
    except ValueError:
        return False
    return True


def make_pesel(birth: date, serial: int, female: bool) -> str:
    """Build a syntactically valid PESEL for test/sample data (fictional people only)."""
    offset = {18: 80, 19: 0, 20: 20, 21: 40, 22: 60}[birth.year // 100]
    serial = serial % 1000
    sex = (serial % 5) * 2 + (0 if female else 1)
    body = f"{birth.year % 100:02d}{birth.month + offset:02d}{birth.day:02d}{serial:03d}{sex}"
    check = (10 - sum(w * int(c) for w, c in zip(PESEL_WEIGHTS, body, strict=False)) % 10) % 10
    return body + str(check)


def nrb_valid(s: str) -> bool:
    digits = _SEP.sub("", s).upper().removeprefix("PL")
    if not re.fullmatch(r"\d{26}", digits):
        return False
    rearranged = digits[2:] + "2521" + digits[:2]  # 'P'=25, 'L'=21
    return int(rearranged) % 97 == 1


def make_nrb(bank_and_account: str) -> str:
    """Build a valid NRB from 24 digits (for sample data)."""
    if not re.fullmatch(r"\d{24}", bank_and_account):
        raise ValueError("24 digits expected")
    check = 98 - int(bank_and_account + "252100") % 97
    return f"{check:02d}{bank_and_account}"


def mask_email(m: re.Match[str]) -> str:
    return f"{m.group(1)[0]}***@{m.group(2)}"


def _mask_iban(m: re.Match[str]) -> str:
    raw = m.group(0)
    return f"[IBAN ***{_SEP.sub('', raw)[-4:]}]" if nrb_valid(raw) else raw


def _mask_pesel(m: re.Match[str]) -> str:
    return "[PESEL]" if pesel_valid(m.group(0)) else m.group(0)


def _mask_phone(m: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", m.group(0))
    return f"[PHONE ***{digits[-3:]}]"


def redact_text(text: str) -> tuple[str, int]:
    """Return (masked text, number of replacements)."""
    count = 0

    def counting(fn):
        def inner(m: re.Match[str]) -> str:
            nonlocal count
            out = fn(m)
            if out != m.group(0):
                count += 1
            return out

        return inner

    text = EMAIL_RX.sub(counting(mask_email), text)
    text = IBAN_RX.sub(counting(_mask_iban), text)
    text = PESEL_RX.sub(counting(_mask_pesel), text)
    text = PHONE_RX.sub(counting(_mask_phone), text)
    return text, count


def contains_pii(text: str) -> list[str]:
    """Kinds of personal data found, using exactly the same detection as `redact_text`."""
    masked, _ = redact_text(text)
    kinds = []
    for kind, marker in (("email", "***@"), ("iban", "[IBAN ***"), ("pesel", "[PESEL]"), ("phone", "[PHONE ***")):
        if masked.count(marker) > text.count(marker):
            kinds.append(kind)
    return kinds


def redact(obj: Any, skip_keys: frozenset[str] = frozenset()) -> tuple[Any, int]:
    """Redact every string inside a JSON-like structure. Values under `skip_keys` are left untouched."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        total, out = 0, []
        for item in obj:
            v, n = redact(item, skip_keys)
            out.append(v)
            total += n
        return out, total
    if isinstance(obj, dict):
        total, outd = 0, {}
        for k, item in obj.items():
            if k in skip_keys:
                outd[k] = item
                continue
            v, n = redact(item, skip_keys)
            outd[k] = v
            total += n
        return outd, total
    return obj, 0


def redact_content(items: list[Any]) -> tuple[list[Any], int]:
    """Redact MCP content items of every type (text, embedded resources, resource links), not only text."""
    out, n = redact(items, SKIP_KEYS)
    return out, n
