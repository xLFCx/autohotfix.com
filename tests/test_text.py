# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`_text.safe`: format and control characters become visible escapes."""

from autohotfix._text import safe

BS = chr(92)


def test_safe_escapes_bidi_override():
    assert safe("a" + chr(0x202E) + "b") == "a" + BS + "u202eb"


def test_safe_escapes_zero_width_and_line_sep():
    raw = "a" + chr(0x200B) + "b" + chr(0x2028) + "c" + chr(0x2029) + "d"
    assert safe(raw) == "a" + BS + "u200bb" + BS + "u2028c" + BS + "u2029d"
    assert safe("x" + chr(0xE0041)) == "x" + BS + "U000e0041"  # tag character (Cf, astral)
    assert safe("p" + chr(0xE000)) == "p" + BS + "ue000"  # private use (Co)


def test_safe_keeps_plain_unicode():
    plain = "caf" + chr(0xE9) + " " + chr(0x65E5) + BS + "n"
    assert safe(plain) == plain
