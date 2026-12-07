"""Public acceptance tests for the YARA style scanner exercise."""

from __future__ import annotations

import pytest

from yaralite import (
    STAGES,
    build_facts,
    compile_rule,
    evaluate_condition,
    profile,
    run_scan,
    scan_data,
)

RULE = {
    "name": "demo",
    "strings": [
        {"id": "$a", "type": "text", "value": "powershell", "modifiers": ["nocase"]},
        {"id": "$b", "type": "hex", "value": "4D5A00", "modifiers": []},
    ],
    "condition": "$a and $b",
}


def rule(strings, condition, name="demo"):
    return {"name": name, "strings": strings, "condition": condition}


def entry(sid, value, kind="text", modifiers=()):
    return {"id": sid, "type": kind, "value": value, "modifiers": list(modifiers)}


def test_profile_and_compile():
    front = profile()
    assert front["stages"] == ["compile", "scan", "count", "condition", "report"]
    assert front["modifiers"] == ["nocase", "wide", "xor"]
    assert front["xor_range"] == [1, 255] and front["max_data"] == 65536

    compiled = compile_rule(RULE)
    assert compiled["stage"] == "compile" and compiled["stages"] == ["compile"]
    assert [item["id"] for item in compiled["strings"]] == ["$a", "$b"]
    assert compiled["ast"][0] == "and"

    with pytest.raises(ValueError):
        compile_rule(rule([entry("$a", "x")], "ghost"))

    with pytest.raises(ValueError):
        compile_rule(rule([entry("$a", "x"), entry("$a", "y")], "$a"))


def test_text_modifiers():
    data = b"run POWERSHELL then c\x00m\x00d\x00"
    out = run_scan(
        {
            "rule": rule(
                [entry("$a", "PowerShell", modifiers=["nocase"]), entry("$b", "cmd", modifiers=["wide"])],
                "$a and $b",
            ),
            "data": data,
        }
    )
    assert out["state"] == "valid" and out["matched"] is True
    assert out["counts"] == {"$a": 1, "$b": 1}
    assert out["audit"][0]["offsets"] == {
        "$a": [data.index(b"POWERSHELL")],
        "$b": [data.index(b"c\x00m\x00d\x00")],
    }


def test_hex_wildcards_and_jumps():
    wildcard = run_scan({"rule": rule([entry("$m", "4D5A??00", "hex")], "$m"), "data": b"MZ\x90\x00"})
    assert wildcard["matched"] is True and wildcard["counts"] == {"$m": 1}

    jump = run_scan(
        {
            "rule": rule([entry("$m", "4D5A{2-4}00", "hex")], "$m"),
            "data": b"MZ" + b"abcd" + b"\x00",
        }
    )
    assert jump["matched"] is True

    gap = run_scan(
        {
            "rule": rule([entry("$m", "4D5A{2-4}00", "hex")], "$m"),
            "data": b"MZ" + b"abcde" + b"\x00",
        }
    )
    assert gap["matched"] is False


def test_counts_and_filesize():
    overlap = run_scan({"rule": rule([entry("$a", "aa")], "#a == 2"), "data": b"aaaa"})
    assert overlap["state"] == "valid" and overlap["matched"] is True
    assert overlap["counts"] == {"$a": 2}

    size = run_scan({"rule": rule([entry("$a", "hello")], "filesize == 5"), "data": b"hello"})
    assert size["matched"] is True and size["filesize"] == 5

    scanned = scan_data(compile_rule(rule([entry("$a", "MZ")], "$a")), b"MZxxMZ")
    counted = build_facts(scanned)
    assert counted["counts"] == {"$a": 2}
    evaluated = evaluate_condition(counted)
    assert evaluated["stage"] == "condition" and evaluated["matched"] is True


def test_condition_offsets_comparisons_and_xor():
    offset = run_scan({"rule": rule([entry("$a", "MZ")], "$a at 4"), "data": b"MZxxMZ"})
    assert offset["matched"] is True
    assert run_scan({"rule": rule([entry("$a", "MZ")], "$a at 1"), "data": b"MZxxMZ"})["matched"] is False

    counted = run_scan({"rule": rule([entry("$a", "aa")], "#a >= 2"), "data": b"aaaa"})
    assert counted["matched"] is True

    xored = run_scan(
        {"rule": rule([entry("$a", "AB", modifiers=["xor"])], "$a"), "data": b"\xbe\xbd"}
    )
    assert xored["matched"] is True
    assert xored["stages"] == list(STAGES)