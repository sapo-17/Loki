"""Validation and rendering for Loki's generated C configuration."""

from __future__ import annotations

from dataclasses import dataclass
import base64
import binascii
import ipaddress
import re
from urllib.parse import urlsplit
import uuid

ASCII_FIELD = re.compile(r"^[\x20-\x7e]+$")
PATH_FIELD = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@/-]+$")

TRANSFER_ROOT = r"C:\ProgramData\Loki\Transfer"
TRANSFER_ROOT_MAX_LENGTH = 240
AUDIT_FILENAME = "loki-audit.jsonl"
TRANSFER_CHUNK_SIZE = 65000
DEFAULT_SLEEP_SECONDS = 15
DEFAULT_JITTER_PERCENT = 20
MAX_SLEEP_SECONDS = 86400
MAX_JITTER_PERCENT = 90
_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_WINDOWS_INVALID_PATH_CHARS = frozenset('<>:"|?*/')


class BuildConfigError(ValueError):
    pass


@dataclass(frozen=True)
class BuildConfig:
    payload_uuid: uuid.UUID
    aes_key: bytes
    host: str
    port: int
    path: str
    tls: bool
    user_agent: str
    marker_path: str
    marker_token: str
    transfer_root: str
    audit_filename: str
    transfer_chunk_size: int
    sleep_seconds: int
    jitter_percent: int
    built_unix: int
    expires_unix: int


def _ascii(value: str, field: str, maximum: int) -> str:
    if not value or len(value) > maximum or ASCII_FIELD.fullmatch(value) is None:
        raise BuildConfigError(f"{field} must be 1-{maximum} printable ASCII characters")
    return value


def _transfer_root(value: str) -> str:
    """Validate a build-time absolute local Windows transfer directory."""
    if not isinstance(value, str):
        raise BuildConfigError("transfer_root must be a string")
    value = value.rstrip("\\")
    if not value or len(value) > TRANSFER_ROOT_MAX_LENGTH:
        raise BuildConfigError(
            f"transfer_root must be 1-{TRANSFER_ROOT_MAX_LENGTH} characters"
        )
    if ASCII_FIELD.fullmatch(value) is None:
        raise BuildConfigError("transfer_root must contain printable ASCII only")
    parts = value.split("\\")
    if len(parts) < 2 or re.fullmatch(r"[A-Za-z]:", parts[0]) is None:
        raise BuildConfigError(
            "transfer_root must be an absolute local drive path such as C:\\Loki\\Transfer"
        )
    for part in parts[1:]:
        if not part or part in (".", ".."):
            raise BuildConfigError("transfer_root must not contain empty, . or .. components")
        if any(character in _WINDOWS_INVALID_PATH_CHARS for character in part):
            raise BuildConfigError("transfer_root contains a Windows-invalid character")
        if part.endswith((" ", ".")):
            raise BuildConfigError("transfer_root components must not end with a space or dot")
        if part.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
            raise BuildConfigError("transfer_root contains a Windows-reserved name")
    return value


def from_mythic(
    payload_uuid: str,
    c2_parameters: dict,
    build_id: str,
    built_unix: int,
    lifetime_seconds: int = 14 * 24 * 60 * 60,
    transfer_root: str = TRANSFER_ROOT,
) -> BuildConfig:
    callback = c2_parameters.get("callback_host")
    if not isinstance(callback, str):
        raise BuildConfigError("callback_host is required")
    parsed = urlsplit(callback)
    if parsed.scheme not in ("http", "https") or parsed.hostname is None:
        raise BuildConfigError("callback_host must use http:// or https://")
    if parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise BuildConfigError("callback_host must not contain credentials, path, query, or fragment")
    host = _ascii(parsed.hostname, "callback host", 253)
    try:
        callback_ip = ipaddress.ip_address(host)
    except ValueError:
        if host.lower() != "localhost" and not host.lower().endswith(".test"):
            raise BuildConfigError("callback hostname must be localhost or end in .test")
    else:
        if not (callback_ip.is_private or callback_ip.is_loopback or callback_ip.is_link_local):
            raise BuildConfigError("callback IP must be private, loopback, or link-local")

    try:
        port = int(c2_parameters.get("callback_port", 443 if parsed.scheme == "https" else 80))
    except (TypeError, ValueError) as exc:
        raise BuildConfigError("callback_port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise BuildConfigError("callback_port is out of range")

    post_uri = c2_parameters.get("post_uri", "data")
    if not isinstance(post_uri, str):
        raise BuildConfigError("post_uri must be a string")
    post_uri = post_uri.strip("/")
    if not post_uri or len(post_uri) > 200 or PATH_FIELD.fullmatch(post_uri) is None or ".." in post_uri:
        raise BuildConfigError("post_uri contains unsupported characters")
    path = "/" + post_uri

    crypto = c2_parameters.get("AESPSK")
    if not isinstance(crypto, dict) or crypto.get("value") != "aes256_hmac":
        raise BuildConfigError("Loki requires AESPSK=aes256_hmac")
    try:
        aes_key = base64.b64decode(crypto.get("enc_key", ""), validate=True)
        decryption_key = base64.b64decode(crypto.get("dec_key", ""), validate=True)
    except (binascii.Error, TypeError) as exc:
        raise BuildConfigError("AESPSK keys are not valid base64") from exc
    if len(aes_key) != 32 or decryption_key != aes_key:
        raise BuildConfigError("AESPSK keys must be the same 32-byte value")

    if c2_parameters.get("proxy_host") not in (None, ""):
        raise BuildConfigError("Loki does not support proxies")
    headers = c2_parameters.get("headers") or {}
    if not isinstance(headers, dict):
        raise BuildConfigError("headers must be a dictionary")
    unsupported = {name for name, value in headers.items()
                   if name.lower() != "user-agent" and value not in (None, "")}
    if unsupported:
        raise BuildConfigError("unsupported HTTP headers: " + ", ".join(sorted(unsupported)))
    user_agent_value = next(
        (value for name, value in headers.items() if name.lower() == "user-agent"),
        "Loki/0.2/0.2",
    )
    user_agent = _ascii(str(user_agent_value or "Loki/0.2/0.2"), "User-Agent", 200)

    if built_unix <= 0 or lifetime_seconds <= 0:
        raise BuildConfigError("invalid build lifetime")
    try:
        sleep_seconds = int(c2_parameters.get("callback_interval", DEFAULT_SLEEP_SECONDS))
        jitter_percent = int(c2_parameters.get("callback_jitter", DEFAULT_JITTER_PERCENT))
    except (TypeError, ValueError) as exc:
        raise BuildConfigError("callback_interval and callback_jitter must be integers") from exc
    if not 1 <= sleep_seconds <= MAX_SLEEP_SECONDS:
        raise BuildConfigError("callback_interval is out of range")
    if not 0 <= jitter_percent <= MAX_JITTER_PERCENT:
        raise BuildConfigError("callback_jitter is out of range")
    parsed_build_id = uuid.UUID(build_id)
    transfer_root = _transfer_root(transfer_root)
    return BuildConfig(
        payload_uuid=uuid.UUID(payload_uuid),
        aes_key=aes_key,
        host=host,
        port=port,
        path=path,
        tls=parsed.scheme == "https",
        user_agent=user_agent,
        marker_path=r"C:\ProgramData\Loki\loki.allow",
        marker_token=f"LOKI-LAB-V1:{parsed_build_id}\n",
        transfer_root=transfer_root,
        audit_filename=AUDIT_FILENAME,
        transfer_chunk_size=TRANSFER_CHUNK_SIZE,
        sleep_seconds=sleep_seconds,
        jitter_percent=jitter_percent,
        built_unix=built_unix,
        expires_unix=built_unix + lifetime_seconds,
    )


def _c_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _byte_array(value: bytes) -> str:
    return ", ".join(f"0x{item:02x}U" for item in value)


def render_header(config: BuildConfig) -> str:
    return f"""#ifndef LOKI_CONFIG_H
#define LOKI_CONFIG_H

#include <stdint.h>

static const uint8_t LOKI_PAYLOAD_UUID[16] = {{{_byte_array(config.payload_uuid.bytes)}}};
static const uint8_t LOKI_AES_KEY[32] = {{{_byte_array(config.aes_key)}}};
#define LOKI_CALLBACK_HOST L\"{_c_escape(config.host)}\"
#define LOKI_CALLBACK_PORT {config.port}U
#define LOKI_CALLBACK_PATH L\"{_c_escape(config.path)}\"
#define LOKI_CALLBACK_TLS {1 if config.tls else 0}
#define LOKI_USER_AGENT L\"{_c_escape(config.user_agent)}\"
#define LOKI_MARKER_PATH L\"{_c_escape(config.marker_path)}\"
#define LOKI_MARKER_TOKEN \"{_c_escape(config.marker_token)}\"
#define LOKI_ROOT L\"{_c_escape(config.transfer_root)}\"
#define LOKI_AUDIT_FILENAME L\"{_c_escape(config.audit_filename)}\"
#define LOKI_CHUNK_SIZE {config.transfer_chunk_size}U
#define LOKI_SLEEP_SECONDS {config.sleep_seconds}U
#define LOKI_JITTER_PERCENT {config.jitter_percent}U
#define LOKI_DORMANT_SLEEP_MS 300000U
#define LOKI_BUILT_UNIX {config.built_unix}ULL
#define LOKI_EXPIRES_UNIX {config.expires_unix}ULL

#endif
"""
