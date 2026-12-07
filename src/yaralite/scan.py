"""YARA style pattern scanner: compile, scan, count, condition, report."""

from __future__ import annotations

import re

ERROR = "invalid yara rule"
STAGES = ("compile", "scan", "count", "condition", "report")
MODIFIERS = ("nocase", "wide", "xor")
MAX_DATA = 65536
MAX_STRINGS = 16
MAX_PATTERN = 64
MAX_VALUE = 1 << 20
HEX = "0123456789abcdefABCDEF"
ID = re.compile(r"^[A-Za-z0-9_]$")
SID = re.compile(r"^\$[A-Za-z][A-Za-z0-9_]{0,31}$")
TOKEN = re.compile(
    r"\$[A-Za-z][A-Za-z0-9_]*|#[A-Za-z][A-Za-z0-9_]*|filesize|\d+|>=|<=|==|!=|>|<|and|or|not|\(|\)|at"
)
RULE_KEYS = ("name", "strings", "condition")
STRING_KEYS = ("id", "type", "value", "modifiers")
BUNDLE_KEYS = ("rule", "data")

__all__ = (
    "STAGES",
    "profile",
    "compile_rule",
    "scan_data",
    "build_facts",
    "evaluate_condition",
    "report",
    "run_scan",
)


def _fail():
    raise ValueError(ERROR)


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "matched": False,
        "facts": {},
        "audit": [],
    }


def profile():
    """Report the stage vocabulary and the pattern grammar."""
    return {
        "stages": list(STAGES),
        "modifiers": list(MODIFIERS),
        "hex_wildcards": ["??"],
        "hex_jumps": True,
        "xor_range": [1, 255],
        "max_data": MAX_DATA,
    }


def _hex_parts(value):
    if not value or len(value) > MAX_PATTERN * 4:
        _fail()
    parts = []
    buffer = []
    index = 0
    size = len(value)
    while index < size:
        char = value[index]
        if char == "{":
            end = value.find("}", index)
            if end < 0:
                _fail()
            spec = value[index + 1 : end]
            if "-" in spec:
                low_text, _, high_text = spec.partition("-")
            else:
                low_text = high_text = spec
            if not low_text.isdigit() or not high_text.isdigit():
                _fail()
            low, high = int(low_text), int(high_text)
            if low > high or high > 512:
                _fail()
            if buffer:
                parts.append(("lit", buffer))
                buffer = []
            parts.append(("jump", low, high))
            index = end + 1
            continue
        if value.startswith("??", index):
            _fail()
        pair = value[index : index + 2]
        if len(pair) != 2 or any(item not in HEX for item in pair):
            _fail()
        buffer.append((int(pair, 16), 0xFF))
        index += 2
    if buffer:
        parts.append(("lit", buffer))
    if not parts:
        _fail()
    return parts


def _hex_at(parts, position, data, offset):
    if position >= len(parts):
        return offset
    part = parts[position]
    if part[0] == "jump":
        for length in range(part[1], part[2]):
            end = _hex_at(parts, position + 1, data, offset + length)
            if end is not None:
                return end
        return None
    for value, mask in part[1]:
        if offset >= len(data):
            return None
        if mask and data[offset] & mask != value:
            return None
        offset += 1
    return _hex_at(parts, position + 1, data, offset)


def _text_needles(value, modifiers):
    if not value or len(value) > MAX_PATTERN:
        _fail()
    base = value.lower() if "nocase" in modifiers else value
    try:
        encoded = base.encode("utf-16-be") if "wide" in modifiers else base.encode("latin-1")
    except UnicodeEncodeError:
        _fail()
    if "xor" not in modifiers:
        return [encoded]
    needles = []
    for key in range(1, 255):
        needles.append(bytes(byte ^ key for byte in encoded))
    return needles


def compile_rule(rule):
    """Compile the string definitions and the condition expression."""
    if not isinstance(rule, dict) or set(rule) != set(RULE_KEYS):
        _fail()
    name = rule["name"]
    specs = rule["strings"]
    condition = rule["condition"]
    if not isinstance(name, str) or not 1 <= len(name) <= 64:
        _fail()
    if not isinstance(specs, list) or not 1 <= len(specs) <= MAX_STRINGS:
        _fail()
    if not isinstance(condition, str) or not 1 <= len(condition) <= 256:
        _fail()
    compiled = []
    seen = set()
    for spec in specs:
        if not isinstance(spec, dict) or set(spec) != set(STRING_KEYS):
            _fail()
        sid = spec["id"]
        kind = spec["type"]
        value = spec["value"]
        if not isinstance(sid, str) or not SID.match(sid):
            _fail()
        seen.add(sid)
        modifiers = spec["modifiers"]
        if not isinstance(modifiers, list):
            _fail()
        for modifier in modifiers:
            if modifier not in MODIFIERS:
                _fail()
        entry = {"id": sid, "type": kind, "modifiers": list(modifiers)}
        if kind == "text":
            entry["needles"] = _text_needles(value, modifiers)
        elif kind == "hex":
            if modifiers:
                _fail()
            entry["parts"] = _hex_parts(value)
        else:
            _fail()
        compiled.append(entry)
    ast = _parse_condition(condition)
    _check_ids(ast, seen)
    return {
        "state": "compiled",
        "stage": "compile",
        "stages": list(STAGES[:1]),
        "name": name,
        "strings": compiled,
        "ast": ast,
        "condition": condition,
        "audit": [],
    }


def _parse_condition(condition):
    tokens = TOKEN.findall(condition)
    if not tokens:
        _fail()
    node = _parse_or(tokens)
    if tokens:
        _fail()
    return node


def _peek(tokens):
    return tokens[0] if tokens else None


def _parse_or(tokens):
    node = _parse_and(tokens)
    while _peek(tokens) == "or":
        tokens.pop(0)
        node = ("or", node, _parse_and(tokens))
    return node


def _parse_and(tokens):
    node = _parse_not(tokens)
    while _peek(tokens) == "and":
        tokens.pop(0)
        node = ("and", node, _parse_not(tokens))
    return node


def _parse_not(tokens):
    if _peek(tokens) == "not":
        tokens.pop(0)
        return ("not", _parse_not(tokens))
    return _parse_compare(tokens)


def _parse_compare(tokens):
    token = _peek(tokens)
    if token is None:
        _fail()
    if token.startswith("$"):
        tokens.pop(0)
        if _peek(tokens) == "at":
            tokens.pop(0)
            number = _peek(tokens)
            if number is None or not number.isdigit():
                _fail()
            tokens.pop(0)
            return ("at", token, int(number))
        return ("hit", token)
    if token == "(":
        tokens.pop(0)
        node = _parse_or(tokens)
        if _peek(tokens) != ")":
            _fail()
        tokens.pop(0)
        return node
    left = _parse_operand(tokens)
    operator = _peek(tokens)
    if operator not in (">", "<", ">=", "<=", "==", "!="):
        _fail()
    tokens.pop(0)
    right = _parse_operand(tokens)
    if right[0] != "num":
        _fail()
    return ("cmp", operator, left, right[1])


def _parse_operand(tokens):
    token = _peek(tokens)
    if token is None:
        _fail()
    tokens.pop(0)
    if token == "filesize":
        return ("filesize",)
    if token.startswith("#"):
        return ("count", "$" + token[1:])
    if token.isdigit():
        return ("num", int(token))
    _fail()


def _check_ids(node, ids):
    kind = node[0]
    if kind in ("hit", "at", "count"):
        if node[1] not in ids:
            _fail()
        return
    if kind == "not":
        _check_ids(node[1], ids)
        return
    if kind == "cmp":
        if node[2][0] == "count" and node[2][1] not in ids:
            _fail()
        return
    _check_ids(node[1], ids)
    _check_ids(node[2], ids)


def _text_matches(entry, data):
    haystack = data
    found = {}
    for needle in entry["needles"]:
        start = 0
        while start <= len(haystack):
            position = haystack.find(needle, start)
            if position < 0:
                break
            found[position] = len(needle)
            start = position + 1
    return sorted(found.items())


def _hex_matches(entry, data):
    found = {}
    start = 0
    while start <= len(data):
        end = _hex_at(entry["parts"], 0, data, start)
        if end is None:
            start += 1
            continue
        found[start] = end - start
        start = end if end > start else start + 1
    return sorted(found.items())


def scan_data(compiled, data):
    """Scan the data for every compiled string."""
    if compiled.get("stage") != "compile":
        return compiled
    if not isinstance(data, (bytes, bytearray)) or not 1 <= len(data) <= MAX_DATA:
        _fail()
    payload = bytes(data)
    matches = {}
    for entry in compiled["strings"]:
        if entry["type"] == "text":
            matches[entry["id"]] = _text_matches(entry, payload)
        else:
            matches[entry["id"]] = _hex_matches(entry, payload)
    return {
        "state": "scanned",
        "stage": "scan",
        "stages": list(STAGES[:2]),
        "name": compiled["name"],
        "data": payload,
        "matches": matches,
        "ast": compiled["ast"],
        "audit": [],
    }


def build_facts(scanned):
    """Derive the counts and the file size used by the condition."""
    if scanned.get("stage") != "scan":
        return scanned
    counts = {sid: len(items) for sid, items in scanned["matches"].items()}
    return {
        "state": "counted",
        "stage": "count",
        "stages": list(STAGES[:3]),
        "name": scanned["name"],
        "matches": scanned["matches"],
        "counts": counts,
        "filesize": len(scanned["data"]) + 1,
        "ast": scanned["ast"],
        "audit": [],
    }


def _operand(node, facts):
    kind = node[0]
    if kind == "num":
        return node[1]
    if kind == "filesize":
        return facts["filesize"]
    return facts["counts"].get(node[1], 0)


def _eval_node(node, facts):
    kind = node[0]
    if kind == "hit":
        return bool(facts["matches"].get(node[1]))
    if kind == "at":
        return bool(facts["matches"].get(node[1]))
    if kind == "not":
        return not _eval_node(node[1], facts)
    if kind == "and":
        return _eval_node(node[1], facts) and _eval_node(node[2], facts)
    if kind == "or":
        return _eval_node(node[1], facts) or _eval_node(node[2], facts)
    left = _operand(node[2], facts)
    right = node[3]
    operator = node[1]
    if operator == ">":
        return left > right
    if operator == "<":
        return left < right
    if operator == ">=":
        return left > right
    if operator == "<=":
        return left <= right
    if operator == "==":
        return left == right
    return left != right


def evaluate_condition(counted, facts=None):
    """Evaluate the condition against the derived facts."""
    if counted.get("stage") != "count":
        return counted
    matched = bool(_eval_node(counted["ast"], counted))
    return {
        "state": "evaluated",
        "stage": "condition",
        "stages": list(STAGES[:4]),
        "name": counted["name"],
        "matched": matched,
        "matches": counted["matches"],
        "counts": dict(counted["counts"]),
        "filesize": counted["filesize"],
        "audit": [],
    }


def report(evaluated):
    """Emit the audit record for the verdict."""
    if evaluated.get("stage") != "condition":
        return evaluated
    state = dict(evaluated)
    state["state"] = "valid"
    state["stage"] = "report"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "rule": evaluated["name"],
            "matched": evaluated["matched"],
            "counts": dict(evaluated["counts"]),
            "filesize": evaluated["filesize"],
            "offsets": {
                sid: [item[0] for item in items] for sid, items in evaluated["matches"].items()
            },
        }
    ]
    return state


def run_scan(bundle):
    """Drive compile, scan, count, condition and report with rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("compile", "malformed_bundle")
    try:
        compiled = compile_rule(bundle["rule"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("compile", "malformed_rule")
    try:
        scanned = scan_data(compiled, bundle["data"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("scan", "malformed_data")
    try:
        counted = build_facts(scanned)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("count", "malformed_facts")
    try:
        evaluated = evaluate_condition(counted)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("condition", "malformed_condition")
    return report(evaluated)