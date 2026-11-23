# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
import pytest

from autohotfix.lanes.pins import PinSyncRefused, sync_requirements

NV = {"example-pkg": "2.0", "other": "3.1.4"}

UNTOUCHED = (
    "-r base.txt\n-c cons.txt\n-e .\n--index-url https://x.example/simple\n"
    "https://x.example/other-1.0.tar.gz\nother @ https://x.example/o.whl\n"
)

CASES = [
    # (id, text, new_versions, expected_text, expected_changed)
    ("plain", "other==1.0\n", NV, "other==3.1.4\n", ["other"]),
    ("name-casing-kept", "Example_Pkg==1.0\n", NV, "Example_Pkg==2.0\n", ["example-pkg"]),
    ("extras", "other[a,b]==1.0\n", NV, "other[a,b]==3.1.4\n", ["other"]),
    ("extras-and-spaces", "other [ a ] == 1.0\n", NV, "other [ a ] == 3.1.4\n", ["other"]),
    ("spaces-around-eq", "other  ==  1.0  \n", NV, "other  ==  3.1.4  \n", ["other"]),
    ("leading-ws", "   other==1.0\n", NV, "   other==3.1.4\n", ["other"]),
    (
        "marker",
        'other==1.0 ; python_version>="3.12"\n',
        NV,
        'other==3.1.4 ; python_version>="3.12"\n',
        ["other"],
    ),
    (
        "marker-with-eqeq-inside",
        'other==1.0; python_version=="3.12"\n',
        NV,
        'other==3.1.4; python_version=="3.12"\n',
        ["other"],
    ),
    (
        "marker-only-no-pin",
        'other ; python_version=="3.12"\n',
        NV,
        'other ; python_version=="3.12"\n',
        [],
    ),
    ("comment", "other==1.0  # keep this\n", NV, "other==3.1.4  # keep this\n", ["other"]),
    (
        "marker-and-comment",
        'other==1.0 ; os_name=="posix" # c==1\n',
        NV,
        'other==3.1.4 ; os_name=="posix" # c==1\n',
        ["other"],
    ),
    ("comment-line", "# other==1.0\n", NV, "# other==1.0\n", []),
    ("blank-lines", "\n\nother==1.0\n\n", NV, "\n\nother==3.1.4\n\n", ["other"]),
    ("no-trailing-newline", "other==1.0", NV, "other==3.1.4", ["other"]),
    ("crlf", "other==1.0\r\n", NV, "other==3.1.4\r\n", ["other"]),
    (
        "crlf-lf-mixed",
        "a==1\r\nother==1.0\nexample_pkg==1.0\r\nz==9\n",
        NV,
        "a==1\r\nother==3.1.4\nexample_pkg==2.0\r\nz==9\n",
        ["example-pkg", "other"],
    ),
    ("crlf-no-final-eol", "x==1\r\nother==1.0", NV, "x==1\r\nother==3.1.4", ["other"]),
    ("bom", "﻿other==1.0\n", NV, "﻿other==3.1.4\n", ["other"]),
    ("bom-then-comment", "﻿# hi\nother==1.0\n", NV, "﻿# hi\nother==3.1.4\n", ["other"]),
    (
        "range-untouched",
        "other>=1.0\nother~=1.0\nother<2\n",
        NV,
        "other>=1.0\nother~=1.0\nother<2\n",
        [],
    ),
    ("arbitrary-equality-untouched", "other===1.0\n", NV, "other===1.0\n", []),
    (
        "options-and-urls-untouched",
        UNTOUCHED,
        NV,
        UNTOUCHED,
        [],
    ),
    ("not-in-new-versions", "unrelated==1.0\n", NV, "unrelated==1.0\n", []),
    ("missing-pin-not-an-error", "other>=1\n", {"other": "2"}, "other>=1\n", []),
    ("same-version-not-changed", "other==3.1.4\n", NV, "other==3.1.4\n", []),
    (
        "equal-version-other-spelling-unchanged",
        "other==1.0\n",
        {"other": "1.0.0"},
        "other==1.0\n",
        [],
    ),
    (
        "hyphen-underscore-dot-match",
        "Example.Pkg==1.0\n",
        NV,
        "Example.Pkg==2.0\n",
        ["example-pkg"],
    ),
    (
        "prefix-name-not-confused",
        "other-extra==1.0\nxother==1.0\n",
        NV,
        "other-extra==1.0\nxother==1.0\n",
        [],
    ),
    (
        "continuation-for-unmanaged-package-untouched",
        "unrelated==1.0 \\\n    --hash=sha256:abc\nother==1.0\n",
        NV,
        "unrelated==1.0 \\\n    --hash=sha256:abc\nother==3.1.4\n",
        ["other"],
    ),
    (
        "pin-text-inside-continuation-not-edited",
        "unrelated \\\n  other==1.0\n",
        NV,
        "unrelated \\\n  other==1.0\n",
        [],
    ),
    (
        "backslash-after-comment-line-does-not-continue",
        "# note \\\nother==1.0\n",
        NV,
        "# note \\\nother==3.1.4\n",
        ["other"],
    ),
]


@pytest.mark.parametrize(
    "text,nv,want_text,want_changed", [c[1:] for c in CASES], ids=[c[0] for c in CASES]
)
def test_sync(text, nv, want_text, want_changed):
    got_text, got_changed = sync_requirements(text, nv)
    assert got_text == want_text
    assert got_changed == want_changed
    # idempotent
    again_text, again_changed = sync_requirements(got_text, nv)
    assert again_text == got_text
    assert again_changed == []


@pytest.mark.parametrize(
    "text",
    [
        "other==1.0 --hash=sha256:abc\n",
        "other==1.0 \\\n    --hash=sha256:abc\n",
        "other==1.0 \\\r\n    --hash=sha256:abc\r\n",
        "other==1.0 \\\n",
    ],
)
def test_hash_or_continuation_refused(text):
    with pytest.raises(PinSyncRefused):
        sync_requirements(text, NV)


@pytest.mark.parametrize(
    "text",
    [
        "other==1.0,!=1.0.1\n",
        "other==1.*\n",
        "other==1.0#x\n",
        "other==1.0 --no-binary x\n",
        "other ==\\\n 1.0\n",
        "other\\\n==1.0\n",
        "Other[a] \\\n  ==1.0\n",
        "x==1\nother==1.0,<2",
    ],
)
def test_unsafe_target_pin_refused_not_silently_skipped(text):
    with pytest.raises(PinSyncRefused, match="other: cannot safely edit pin line"):
        sync_requirements(text, NV)


def test_refusal_names_line_number_and_line():
    with pytest.raises(PinSyncRefused) as e:
        sync_requirements("x==1\nother==1.*\n", NV)
    assert "line 2" in str(e.value) and "other==1.*" in str(e.value)


@pytest.mark.parametrize("text", ["other>=1.0\n", "other~=1.0\n", "other<2\n", "other===1.0\n"])
def test_targeted_non_pin_forms_pass_through(text):
    assert sync_requirements(text, NV) == (text, [])


def test_non_target_multispec_passes_through():
    text = "unrelated==1.0,!=1.0.1\nunrelated==1.*\nother==1.0\n"
    assert sync_requirements(text, NV) == (text.replace("other==1.0", "other==3.1.4"), ["other"])


def test_bom_first_line_pin_and_bom_with_refusal():
    assert sync_requirements("\ufeffother==1.0", NV) == ("\ufeffother==3.1.4", ["other"])
    with pytest.raises(PinSyncRefused):
        sync_requirements("\ufeffother==1.*\n", NV)


def test_no_trailing_newline_after_continuation_free_last_line():
    assert sync_requirements("a==1\nother==1.0 # c", NV) == ("a==1\nother==3.1.4 # c", ["other"])


def test_refusal_only_for_managed_package():
    text = "unrelated==1.0 --hash=sha256:abc\n"
    assert sync_requirements(text, NV) == (text, [])


@pytest.mark.parametrize(
    "nv",
    [
        {"bad name!": "1.0"},
        {"": "1.0"},
        {"other": "not a version"},
        {"other": ""},
        {"other": "1.0", "Example_Pkg": "x"},
    ],
)
def test_invalid_input_is_valueerror_before_any_change(nv):
    with pytest.raises(ValueError):
        sync_requirements("other==1.0\n", nv)


def test_invalid_input_wins_over_refusal():
    with pytest.raises(ValueError):
        sync_requirements("other==1.0 --hash=sha256:a\n", {"other": "bogus"})


def test_keys_compared_normalised():
    assert sync_requirements("example-pkg==1\n", {"Example_PKG": "2"}) == (
        "example-pkg==2\n",
        ["example-pkg"],
    )


def test_version_written_exactly_as_given():
    assert sync_requirements("other==1.0\n", {"other": "2.0.post1"})[0] == "other==2.0.post1\n"


def test_conflicting_duplicate_keys_rejected():
    with pytest.raises(ValueError):
        sync_requirements("other==1\n", {"other": "2", "OTHER": "3"})


def test_empty():
    assert sync_requirements("", NV) == ("", [])


def test_same_package_pinned_on_two_lines_is_refused():
    """M4: a target pinned on several lines (e.g. split by markers) is refused, never all
    rewritten."""
    text = 'a==1\nother==1.0 ; python_version<"3.12"\nother==1.5 ; python_version>="3.12"\n'
    with pytest.raises(PinSyncRefused) as e:
        sync_requirements(text, NV)
    assert str(e.value) == "other: pinned on more than one line (2, 3)"


def test_equal_version_is_not_rewritten_cosmetically():
    """M3: `==1.0` and 1.0.0 are the same version (PEP 440): text untouched, not changed."""
    assert sync_requirements("x==1\nother==1.0  # c\n", {"other": "1.0.0"}) == (
        "x==1\nother==1.0  # c\n",
        [],
    )


# ---- plan 3 task 3: helpers for the pre-write pin check


def test_pinned_names_lists_normalised_eq_pins_only():
    from autohotfix.lanes.pins import pinned_names

    text = (
        "\ufeffFlask[async]==3.0\nMy_Pkg == 1.0 ; python_version>'3'\nrange>=1\n# x==1\nzed===1.0\n"
    )
    assert pinned_names(text) == frozenset({"flask", "my-pkg"})


def test_first_include_line_finds_requirement_and_constraint_lines():
    from autohotfix.lanes.pins import first_include_line

    assert first_include_line("a==1\n  -r base.txt\n-c x\n") == "-r base.txt"
    assert first_include_line("a==1\n--constraint=c.txt\r\n") == "--constraint=c.txt"
    assert first_include_line("--requirement b.txt") == "--requirement b.txt"
    assert first_include_line("a==1\n--index-url https://x\n# -r no\n") is None
