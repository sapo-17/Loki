"""Shared task-side policy for transfer basenames.

The agent accepts a plain basename, any file type, and no fixed byte ceiling.
Directory components, alternate data streams, Windows-reserved device names,
control characters, and trailing dots/spaces remain rejected.
"""

from __future__ import annotations

import re

MAX_FILENAME_BYTES = 255
_FORBIDDEN = set('\\/:*?"<>|')
_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def validate_transfer_filename(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("filename must be a string")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("filename must contain ASCII characters only") from exc
    if not 1 <= len(encoded) <= MAX_FILENAME_BYTES:
        raise ValueError(f"filename must be 1-{MAX_FILENAME_BYTES} ASCII bytes")
    if any(byte < 0x20 or byte > 0x7E for byte in encoded):
        raise ValueError("filename must contain printable ASCII characters only")
    if any(character in _FORBIDDEN for character in value):
        raise ValueError("filename must be a basename without path, stream, or wildcard characters")
    if value in (".", "..") or value.endswith((" ", ".")):
        raise ValueError("filename must not be '.', '..', or end with a dot or space")
    stem = value.split(".", 1)[0].upper()
    if stem in _RESERVED:
        raise ValueError("filename uses a Windows-reserved device name")
    if re.search(r"[\x00-\x1f]", value):
        raise ValueError("filename contains control characters")
    return value