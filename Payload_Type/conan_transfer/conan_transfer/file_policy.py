"""Shared task-side policy for synthetic laboratory filenames."""

from __future__ import annotations

import re

MAX_FILENAME_BYTES = 64
_PATTERN = re.compile(r"^synthetic-[A-Za-z0-9][A-Za-z0-9._-]*\.(?:txt|bin)$")


def validate_synthetic_filename(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("filename must be a string")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("filename must contain ASCII characters only") from exc
    if (not 1 <= len(encoded) <= MAX_FILENAME_BYTES or ".." in value or
            _PATTERN.fullmatch(value) is None):
        raise ValueError(
            "filename must match synthetic-[A-Za-z0-9][A-Za-z0-9._-]*.(txt|bin), "
            "contain no '..', and be at most 64 bytes"
        )
    return value
