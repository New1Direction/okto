"""The JSON helpers keep the output format and strictness okto's files rely on."""

from __future__ import annotations

import pytest

from selfhswarm import jsonio


def test_dumps_is_compact_utf8_in_insertion_order() -> None:
    value = {"b": [1, 2.5, 1.0, None, True], "a": 'é\u2028"\\\n\x01'}

    out = jsonio.dumps(value)

    assert out == '{"b":[1,2.5,1.0,null,true],"a":"é\u2028\\"\\\\\\n\\u0001"}'.encode()
    assert jsonio.loads(out) == value


def test_dumps_indents_when_asked() -> None:
    assert jsonio.dumps({"a": [1]}, indent=2) == b'{\n  "a": [\n    1\n  ]\n}'


def test_dumps_writes_non_finite_numbers_as_null() -> None:
    assert jsonio.dumps([float("nan"), float("inf")]) == b"[null,null]"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"{",
        b"[1,]",
        b"NaN",
        b"[Infinity]",
        b'"\xff"',
        b'"\\ud800"',
        b"[1] trailing",
        b"[" * 100_000,
    ],
)
def test_loads_rejects_invalid_json_with_value_error(data: bytes) -> None:
    with pytest.raises(ValueError):
        jsonio.loads(data)


def test_loads_accepts_text_and_keeps_the_last_duplicate_key() -> None:
    assert jsonio.loads('{"a":1,"a":2}') == {"a": 2}
