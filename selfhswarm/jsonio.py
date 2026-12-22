"""
JSON bytes in and out, through the pydantic-core parser that Pydantic installs.

okto parses bytes it did not write: proxied responses and bus messages. This
replaced orjson, whose newest release (3.13.0) has three unfixed advisories:
GHSA-x24x-6cph-g679, GHSA-8w9h-qcf8-jg86 and GHSA-xx49-6mph-j9xm.
"""

from __future__ import annotations

from typing import Any

from pydantic_core import from_json, to_json


def loads(data: bytes | bytearray | str) -> Any:
    """
    Parse strict JSON. Raises ValueError on anything else, bare NaN and Infinity included.

    A number too large for a float (1e999) becomes infinity, as in the standard library.
    """
    return from_json(data, allow_inf_nan=False)


def dumps(value: Any, *, indent: int | None = None) -> bytes:
    """Serialise to UTF-8 bytes: compact unless *indent* is set, NaN and Infinity as null."""
    return to_json(value, indent=indent, inf_nan_mode="null")
