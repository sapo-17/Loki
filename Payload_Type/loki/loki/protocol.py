"""Bounded Loki protocol v4 codec."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from enum import IntEnum, IntFlag
import ipaddress
import json
import struct
from typing import Any, Iterable
import uuid

from .file_policy import validate_transfer_filename

MAGIC = b"CNAN"
VERSION = 4
MAX_BODY = 65536
MAX_TEXT = 255
MAX_TEXT16 = 65535
MAX_IPS = 8
MAX_TASKS = 8
CHUNK_SIZE = 65000
OUTPUT_CHUNK_SIZE = 60000
SHA256_SIZE = 32
EXEC_PROGRAM_MAX = 512
EXEC_FLAGS_MAX = 512
EXEC_COMMAND_MAX = 4096
EXEC_TIMEOUT_MAX = 3600
EXEC_OUTPUT_MAX = 16 * 1024 * 1024
HEADER = struct.Struct(">4sBBHI")
PROBE_RESULT = struct.Struct(">BBBBIBBBBI")


class ProtocolError(ValueError):
    """Raised when a frame violates the protocol contract."""


class MessageKind(IntEnum):
    CHECKIN_REQUEST = 0x01
    TASK_REQUEST = 0x02
    RESPONSE_REQUEST = 0x03
    DOWNLOAD_REGISTER_REQUEST = 0x04
    DOWNLOAD_CHUNK_REQUEST = 0x05
    UPLOAD_CHUNK_REQUEST = 0x06
    COMMAND_RESULT_REQUEST = 0x07
    EXEC_OUTPUT_REQUEST = 0x08
    EXEC_RESULT_REQUEST = 0x09
    CHECKIN_RESPONSE = 0x81
    TASK_RESPONSE = 0x82
    RESPONSE_ACK = 0x83
    DOWNLOAD_REGISTER_ACK = 0x84
    DOWNLOAD_CHUNK_ACK = 0x85
    UPLOAD_CHUNK_RESPONSE = 0x86
    COMMAND_RESULT_ACK = 0x87
    EXEC_OUTPUT_ACK = 0x88
    EXEC_RESULT_ACK = 0x89


class CommandId(IntEnum):
    ENVIRONMENT_PROBE = 0x01
    DOWNLOAD = 0x02
    UPLOAD = 0x03
    SHELLCODE_EXECUTE = 0x04
    PERSIST = 0x05
    EXEC = 0x06


class Family(IntFlag):
    KVM_QEMU = 1 << 0
    HYPER_V = 1 << 1
    VMWARE = 1 << 2
    VIRTUALBOX = 1 << 3
    XEN = 1 << 4


class Evidence(IntFlag):
    CPUID_HYPERVISOR = 1 << 0
    SMBIOS_KVM_QEMU = 1 << 1
    SMBIOS_HYPER_V = 1 << 2
    SMBIOS_VMWARE = 1 << 3
    SMBIOS_VIRTUALBOX = 1 << 4
    SMBIOS_XEN = 1 << 5
    REGISTRY_KVM_QEMU = 1 << 6
    REGISTRY_HYPER_V = 1 << 7
    REGISTRY_VMWARE = 1 << 8
    REGISTRY_VIRTUALBOX = 1 << 9
    REGISTRY_XEN = 1 << 10
    SERVICE_KVM_QEMU = 1 << 11
    SERVICE_HYPER_V = 1 << 12
    SERVICE_VMWARE = 1 << 13
    SERVICE_VIRTUALBOX = 1 << 14
    SERVICE_XEN = 1 << 15
    PROCESS_KVM_QEMU = 1 << 16
    PROCESS_HYPER_V = 1 << 17
    PROCESS_VMWARE = 1 << 18
    PROCESS_VIRTUALBOX = 1 << 19
    PROCESS_XEN = 1 << 20


class ProbeError(IntFlag):
    DEBUGGER = 1 << 0
    CPUID = 1 << 1
    SMBIOS = 1 << 2
    REGISTRY = 1 << 3
    SERVICES = 1 << 4
    PROCESSES = 1 << 5
    CPU = 1 << 6
    MEMORY = 1 << 7
    DISK = 1 << 8


@dataclass(frozen=True)
class Frame:
    kind: MessageKind
    flags: int
    body: bytes

    def encode(self) -> bytes:
        if self.flags != 0:
            raise ProtocolError("protocol v4 flags must be zero")
        if len(self.body) > MAX_BODY:
            raise ProtocolError("body exceeds protocol limit")
        return HEADER.pack(MAGIC, VERSION, int(self.kind), self.flags, len(self.body)) + self.body

    @classmethod
    def decode(cls, data: bytes) -> "Frame":
        if len(data) < HEADER.size:
            raise ProtocolError("truncated frame header")
        magic, version, raw_kind, flags, body_length = HEADER.unpack_from(data)
        if magic != MAGIC:
            raise ProtocolError("invalid frame magic")
        if version != VERSION:
            raise ProtocolError("unsupported protocol version")
        if flags != 0:
            raise ProtocolError("protocol v4 flags must be zero")
        if body_length > MAX_BODY:
            raise ProtocolError("declared body exceeds protocol limit")
        if len(data) != HEADER.size + body_length:
            raise ProtocolError("frame length mismatch")
        try:
            kind = MessageKind(raw_kind)
        except ValueError as exc:
            raise ProtocolError("unknown message kind") from exc
        return cls(kind=kind, flags=flags, body=data[HEADER.size:])


class Writer:
    def __init__(self, limit: int = MAX_BODY):
        self._data = bytearray()
        self._limit = limit

    def _append(self, value: bytes) -> None:
        if len(self._data) + len(value) > self._limit:
            raise ProtocolError("encoded body exceeds limit")
        self._data.extend(value)

    def u8(self, value: int) -> None:
        if not 0 <= value <= 0xFF:
            raise ProtocolError("u8 out of range")
        self._append(bytes((value,)))

    def u16(self, value: int) -> None:
        if not 0 <= value <= 0xFFFF:
            raise ProtocolError("u16 out of range")
        self._append(struct.pack(">H", value))

    def u32(self, value: int) -> None:
        if not 0 <= value <= 0xFFFFFFFF:
            raise ProtocolError("u32 out of range")
        self._append(struct.pack(">I", value))

    def u64(self, value: int) -> None:
        if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
            raise ProtocolError("u64 out of range")
        self._append(struct.pack(">Q", value))

    def raw(self, value: bytes) -> None:
        self._append(value)

    def uuid(self, value: str | uuid.UUID) -> None:
        parsed = value if isinstance(value, uuid.UUID) else uuid.UUID(value)
        self.raw(parsed.bytes)

    def text8(self, value: str) -> None:
        encoded = value.encode("utf-8")
        if len(encoded) > MAX_TEXT:
            raise ProtocolError("text field exceeds 255 UTF-8 bytes")
        self.u8(len(encoded))
        self.raw(encoded)

    def text16(self, value: str) -> None:
        encoded = value.encode("utf-8")
        if len(encoded) > MAX_TEXT16:
            raise ProtocolError("text16 field exceeds 65535 UTF-8 bytes")
        self.u16(len(encoded))
        self.raw(encoded)

    def finish(self) -> bytes:
        return bytes(self._data)


class Reader:
    def __init__(self, data: bytes):
        if len(data) > MAX_BODY:
            raise ProtocolError("body exceeds protocol limit")
        self._data = memoryview(data)
        self._offset = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self._offset + size > len(self._data):
            raise ProtocolError("truncated message body")
        start = self._offset
        self._offset += size
        return bytes(self._data[start:self._offset])

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def uuid(self) -> str:
        return str(uuid.UUID(bytes=self.take(16)))

    def text8(self) -> str:
        length = self.u8()
        try:
            return self.take(length).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ProtocolError("invalid UTF-8 text field") from exc

    def text16(self) -> str:
        length = self.u16()
        try:
            return self.take(length).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ProtocolError("invalid UTF-8 text16 field") from exc

    def done(self) -> None:
        if self._offset != len(self._data):
            raise ProtocolError("trailing message body data")


def encode_checkin_response(callback_uuid: str, success: bool) -> bytes:
    writer = Writer()
    writer.uuid(callback_uuid)
    writer.u8(1 if success else 0)
    return Frame(MessageKind.CHECKIN_RESPONSE, 0, writer.finish()).encode()


def decode_checkin_request(body: bytes) -> dict[str, Any]:
    reader = Reader(body)
    payload_uuid = reader.uuid()
    pid = reader.u32()
    integrity_level = reader.u8()
    architecture = reader.u8()
    ip_count = reader.u8()
    reserved = reader.u8()
    if reserved != 0 or ip_count > MAX_IPS:
        raise ProtocolError("invalid checkin bounds")
    os_build = reader.u32()
    host = reader.text8()
    user = reader.text8()
    domain = reader.text8()
    process_name = reader.text8()
    ips = [reader.text8() for _ in range(ip_count)]
    reader.done()
    for value in ips:
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ProtocolError("invalid checkin IP address") from exc
    if architecture != 1:
        raise ProtocolError("unsupported architecture code")
    return {
        "action": "checkin",
        "uuid": payload_uuid,
        "pid": pid,
        "integrity_level": integrity_level,
        "architecture": "x64",
        "os": f"Windows build {os_build}",
        "host": host,
        "user": user,
        "domain": domain,
        "process_name": process_name,
        "ips": ips,
    }


def decode_task_request(body: bytes) -> dict[str, Any]:
    reader = Reader(body)
    maximum = reader.u8()
    reader.done()
    if not 1 <= maximum <= MAX_TASKS:
        raise ProtocolError(f"Loki requests 1-{MAX_TASKS} tasks")
    return {"action": "get_tasking", "tasking_size": maximum}


def _task_parameters(task: dict[str, Any]) -> dict[str, Any]:
    parameters = task.get("parameters", {})
    if isinstance(parameters, str):
        try:
            parameters = json.loads(parameters)
        except json.JSONDecodeError as exc:
            raise ProtocolError("task parameters are not valid JSON") from exc
    if not isinstance(parameters, dict):
        raise ProtocolError("task parameters must be an object")
    return parameters

def _transfer_filename(parameters: dict[str, Any]) -> str:
    try:
        return validate_transfer_filename(parameters["filename"])
    except (KeyError, ValueError) as exc:
        raise ProtocolError("task filename violates the transfer policy") from exc


def _exec_string(parameters: dict[str, Any],
                 name: str,
                 maximum: int,
                 *,
                 default: str | None = None,
                 allow_empty: bool = False) -> str:
    value = parameters.get(name, default)
    if value is None:
        value = default
    if not isinstance(value, str):
        raise ProtocolError(f"exec {name} must be a string")
    if "\x00" in value:
        raise ProtocolError(f"exec {name} contains a NUL byte")
    if len(value.encode("utf-8")) > maximum:
        raise ProtocolError(f"exec {name} exceeds {maximum} UTF-8 bytes")
    if not value and not allow_empty:
        raise ProtocolError(f"exec {name} must not be empty")
    return value


def _exec_integer(parameters: dict[str, Any],
                  name: str,
                  default: int,
                  minimum: int,
                  maximum: int) -> int:
    value = parameters.get(name, default)
    if not isinstance(value, int) or isinstance(value, bool):
        raise ProtocolError(f"exec {name} must be an integer")
    if not minimum <= value <= maximum:
        raise ProtocolError(f"exec {name} is out of range")
    return value


def encode_task_response(tasks: Iterable[dict[str, Any]]) -> bytes:
    selected = list(tasks)
    if len(selected) > MAX_TASKS:
        raise ProtocolError(f"Loki accepts at most {MAX_TASKS} tasks")
    writer = Writer()
    writer.u8(len(selected))
    for task in selected:
        command_name = task.get("command")
        try:
            command = {
                "environment_probe": CommandId.ENVIRONMENT_PROBE,
                "download": CommandId.DOWNLOAD,
                "upload": CommandId.UPLOAD,
                "shellcode_execute": CommandId.SHELLCODE_EXECUTE,
                "persist": CommandId.PERSIST,
                "exec": CommandId.EXEC,
            }[command_name]
        except KeyError as exc:
            raise ProtocolError("unsupported task command") from exc
        writer.uuid(task["id"])
        writer.u8(command)
        if command is CommandId.DOWNLOAD:
            parameters = _task_parameters(task)
            writer.text8(_transfer_filename(parameters))
        elif command is CommandId.UPLOAD:
            parameters = _task_parameters(task)
            writer.uuid(parameters["file"])
            writer.text8(_transfer_filename(parameters))
            size = parameters["size"]
            digest = parameters["sha256"]
            if not isinstance(size, int) or size <= 0:
                raise ProtocolError("upload size must be positive")
            if not isinstance(digest, str) or len(digest) != SHA256_SIZE * 2:
                raise ProtocolError("upload SHA-256 is invalid")
            try:
                digest_bytes = bytes.fromhex(digest)
            except ValueError as exc:
                raise ProtocolError("upload SHA-256 is invalid") from exc
            writer.u64(size)
            writer.raw(digest_bytes)
        elif command is CommandId.SHELLCODE_EXECUTE:
            parameters = _task_parameters(task)
            writer.uuid(parameters["file"])
            size = parameters["size"]
            digest = parameters["sha256"]
            if not isinstance(size, int) or size <= 0:
                raise ProtocolError("shellcode size must be positive")
            if not isinstance(digest, str) or len(digest) != SHA256_SIZE * 2:
                raise ProtocolError("shellcode SHA-256 is invalid")
            try:
                digest_bytes = bytes.fromhex(digest)
            except ValueError as exc:
                raise ProtocolError("shellcode SHA-256 is invalid") from exc
            writer.u64(size)
            writer.raw(digest_bytes)
        elif command is CommandId.PERSIST:
            parameters = _task_parameters(task)
            action = parameters.get("action")
            if action == "install":
                writer.u8(1)
            elif action == "remove":
                writer.u8(2)
            else:
                raise ProtocolError("persist action must be install or remove")
        elif command is CommandId.EXEC:
            parameters = _task_parameters(task)
            program = _exec_string(parameters, "program", EXEC_PROGRAM_MAX,
                                   default="cmd.exe")
            flags = _exec_string(parameters, "flags", EXEC_FLAGS_MAX,
                                 default="", allow_empty=True)
            command_text = _exec_string(parameters, "command", EXEC_COMMAND_MAX)
            timeout = _exec_integer(parameters, "timeout_seconds", 30, 1,
                                    EXEC_TIMEOUT_MAX)
            maximum = _exec_integer(parameters, "max_output_bytes",
                                    4 * 1024 * 1024, 1, EXEC_OUTPUT_MAX)
            writer.text16(program)
            writer.text16(flags)
            writer.text16(command_text)
            writer.u16(timeout)
            writer.u32(maximum)
    return Frame(MessageKind.TASK_RESPONSE, 0, writer.finish()).encode()


def _flag_names(enum_type: type[IntFlag], value: int) -> list[str]:
    known_mask = 0
    names: list[str] = []
    for item in enum_type:
        known_mask |= int(item)
        if value & int(item):
            names.append(item.name.lower())
    if value & ~known_mask:
        raise ProtocolError(f"unknown {enum_type.__name__} bits")
    return names


def _bucket(value: int, labels: tuple[str, ...], field: str) -> str:
    if value >= len(labels):
        raise ProtocolError(f"invalid {field} bucket")
    return labels[value]


def decode_probe_result(data: bytes) -> dict[str, Any]:
    if len(data) != PROBE_RESULT.size:
        raise ProtocolError("invalid probe result size")
    (schema, behavior_changed, debugger, families, evidence, cpu, ram, disk,
     reserved, errors) = PROBE_RESULT.unpack(data)
    if schema != 1 or behavior_changed != 0 or reserved != 0 or debugger & ~0x03:
        raise ProtocolError("invalid probe result fields")
    return {
        "schema_version": schema,
        "behavior_changed": False,
        "debugger": {
            "local": bool(debugger & 0x01),
            "parallel_process": bool(debugger & 0x02),
        },
        "hypervisor_families": _flag_names(Family, families),
        "evidence": _flag_names(Evidence, evidence),
        "resources": {
            "logical_cpu": _bucket(cpu, ("1", "2", "3-4", "5-8", "9-16", "17-32", "33+"), "CPU"),
            "ram_gib": _bucket(ram, ("<2", "2-3", "4-7", "8-15", "16-31", "32+"), "RAM"),
            "system_disk_gib": _bucket(disk, ("<20", "20-39", "40-79", "80-159", "160-319", "320+"), "disk"),
        },
        "errors": _flag_names(ProbeError, errors),
    }


def decode_response_request(body: bytes) -> dict[str, Any]:
    reader = Reader(body)
    task_id = reader.uuid()
    status = reader.u8()
    result = reader.take(PROBE_RESULT.size)
    reader.done()
    if status not in (0, 1):
        raise ProtocolError("invalid response status")
    return {
        "action": "post_response",
        "responses": [{
            "task_id": task_id,
            "completed": True,
            "status": "success" if status == 0 else "error",
            "user_output": decode_probe_result(result),
        }],
    }


def decode_download_register_request(body: bytes) -> dict[str, Any]:
    reader = Reader(body)
    task_id = reader.uuid()
    total_chunks = reader.u32()
    chunk_size = reader.u32()
    filename = reader.text8()
    reader.done()
    if chunk_size != CHUNK_SIZE or total_chunks < 1:
        raise ProtocolError("invalid download registration bounds")
    return {
        "action": "post_response",
        "responses": [{
            "task_id": task_id,
            "download": {
                "total_chunks": total_chunks,
                "chunk_size": chunk_size,
                "filename": filename,
            },
            "loki_stage": "download_register",
        }],
    }


def decode_download_chunk_request(body: bytes) -> dict[str, Any]:
    reader = Reader(body)
    task_id = reader.uuid()
    file_id = reader.uuid()
    chunk_num = reader.u32()
    chunk_length = reader.u16()
    chunk_data = reader.take(chunk_length)
    reader.done()
    if chunk_num == 0 or not 1 <= chunk_length <= CHUNK_SIZE:
        raise ProtocolError("invalid download chunk bounds")
    return {
        "action": "post_response",
        "responses": [{
            "task_id": task_id,
            "download": {
                "file_id": file_id,
                "chunk_num": chunk_num,
                "chunk_data": base64.b64encode(chunk_data).decode("ascii"),
            },
            "loki_stage": "download_chunk",
        }],
    }


def decode_upload_chunk_request(body: bytes) -> dict[str, Any]:
    reader = Reader(body)
    task_id = reader.uuid()
    file_id = reader.uuid()
    chunk_num = reader.u32()
    reader.done()
    if chunk_num == 0:
        raise ProtocolError("upload chunk numbers start at one")
    return {
        "action": "post_response",
        "responses": [{
            "task_id": task_id,
            "upload": {
                "file_id": file_id,
                "chunk_num": chunk_num,
                "chunk_size": CHUNK_SIZE,
            },
            "loki_stage": "upload_chunk",
        }],
    }


def decode_command_result_request(body: bytes) -> dict[str, Any]:
    reader = Reader(body)
    task_id = reader.uuid()
    try:
        command = CommandId(reader.u8())
    except ValueError as exc:
        raise ProtocolError("unknown result command") from exc
    status = reader.u8()
    size = reader.u64()
    digest = reader.take(SHA256_SIZE)
    error_code = reader.u32()
    label = reader.text8()
    reader.done()
    if status not in (0, 1):
        raise ProtocolError("invalid command result status")
    success = status == 0
    if command in (CommandId.DOWNLOAD, CommandId.UPLOAD):
        direction = "download" if command is CommandId.DOWNLOAD else "upload"
        output: dict[str, Any] = {
            "operation": direction,
            "filename": label,
            "bytes": size,
            "sha256": digest.hex() if success else None,
            "status": "success" if success else "error",
            "error_code": error_code,
        }
    elif command is CommandId.SHELLCODE_EXECUTE:
        output = {
            "operation": "shellcode_execute",
            "bytes": size,
            "sha256": digest.hex() if success else None,
            "exit_code": error_code,
            "status": "success" if success else "error",
        }
    elif command is CommandId.PERSIST:
        output = {
            "operation": "persist",
            "action": label,
            "status": "success" if success else "error",
            "error_code": error_code,
        }
    else:
        raise ProtocolError("invalid command result")
    return {
        "action": "post_response",
        "responses": [{
            "task_id": task_id,
            "completed": True,
            "status": "success" if success else "error",
            "user_output": output,
            "loki_stage": "command_result",
        }],
    }


def decode_exec_output_request(body: bytes) -> dict[str, Any]:
    reader = Reader(body)
    task_id = reader.uuid()
    sequence = reader.u32()
    length = reader.u16()
    data = reader.take(length)
    reader.done()
    if sequence == 0 or not 1 <= length <= OUTPUT_CHUNK_SIZE:
        raise ProtocolError("invalid exec output chunk bounds")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
    return {
        "action": "post_response",
        "responses": [{
            "task_id": task_id,
            "status": "success",
            "user_output": text,
            "loki_stage": "exec_output",
        }],
    }


def decode_exec_result_request(body: bytes) -> dict[str, Any]:
    reader = Reader(body)
    task_id = reader.uuid()
    exit_code = reader.u32()
    output_bytes = reader.u64()
    truncated = reader.u8()
    timed_out = reader.u8()
    error_code = reader.u32()
    reader.done()
    if truncated not in (0, 1) or timed_out not in (0, 1):
        raise ProtocolError("invalid exec result flags")
    success = error_code == 0 and timed_out == 0
    output = {
        "operation": "exec",
        "exit_code": exit_code,
        "output_bytes": output_bytes,
        "truncated": bool(truncated),
        "timed_out": bool(timed_out),
        "status": "success" if success else "error",
        "error_code": error_code,
    }
    return {
        "action": "post_response",
        "responses": [{
            "task_id": task_id,
            "completed": True,
            "status": "success" if success else "error",
            "user_output": output,
            "loki_stage": "exec_result",
        }],
    }


def _single_response(message: dict[str, Any]) -> dict[str, Any]:
    responses = message.get("responses", [])
    if not isinstance(responses, list) or len(responses) != 1 or not isinstance(responses[0], dict):
        raise ProtocolError("expected exactly one Mythic response acknowledgement")
    return responses[0]


def _response_success(response: dict[str, Any]) -> bool:
    return response.get("status") == "success"


def encode_response_ack(success: bool) -> bytes:
    return Frame(MessageKind.RESPONSE_ACK, 0, bytes((1 if success else 0,))).encode()


def encode_download_register_ack(response: dict[str, Any]) -> bytes:
    writer = Writer()
    success = _response_success(response)
    writer.u8(1 if success else 0)
    writer.uuid(response["file_id"] if success else uuid.UUID(int=0))
    return Frame(MessageKind.DOWNLOAD_REGISTER_ACK, 0, writer.finish()).encode()


def encode_download_chunk_ack(response: dict[str, Any]) -> bytes:
    writer = Writer()
    writer.u8(1 if _response_success(response) else 0)
    writer.u32(int(response.get("chunk_num", 0)))
    return Frame(MessageKind.DOWNLOAD_CHUNK_ACK, 0, writer.finish()).encode()


def _decode_chunk_data(value: Any) -> bytes:
    if isinstance(value, bytes):
        data = value
    elif isinstance(value, str):
        try:
            data = base64.b64decode(value, validate=True)
        except ValueError as exc:
            raise ProtocolError("Mythic upload chunk is not valid base64") from exc
    else:
        raise ProtocolError("Mythic upload chunk has an unsupported type")
    if not 1 <= len(data) <= CHUNK_SIZE:
        raise ProtocolError("Mythic upload chunk is outside protocol bounds")
    return data


def encode_upload_chunk_response(response: dict[str, Any]) -> bytes:
    writer = Writer()
    success = _response_success(response)
    writer.u8(1 if success else 0)
    writer.uuid(response["file_id"] if success else uuid.UUID(int=0))
    writer.u32(int(response.get("total_chunks", 0)))
    writer.u32(int(response.get("chunk_num", 0)))
    data = _decode_chunk_data(response["chunk_data"]) if success else b""
    writer.u16(len(data))
    writer.raw(data)
    return Frame(MessageKind.UPLOAD_CHUNK_RESPONSE, 0, writer.finish()).encode()


def encode_command_result_ack(response: dict[str, Any]) -> bytes:
    return Frame(
        MessageKind.COMMAND_RESULT_ACK,
        0,
        bytes((1 if _response_success(response) else 0,)),
    ).encode()


def encode_exec_output_ack(response: dict[str, Any]) -> bytes:
    return Frame(
        MessageKind.EXEC_OUTPUT_ACK,
        0,
        bytes((1 if _response_success(response) else 0,)),
    ).encode()


def encode_exec_result_ack(response: dict[str, Any]) -> bytes:
    return Frame(
        MessageKind.EXEC_RESULT_ACK,
        0,
        bytes((1 if _response_success(response) else 0,)),
    ).encode()


def encode_post_response(message: dict[str, Any]) -> bytes:
    response = _single_response(message)
    stage = response.get("loki_stage")
    if stage == "download_register":
        return encode_download_register_ack(response)
    if stage == "download_chunk":
        return encode_download_chunk_ack(response)
    if stage == "upload_chunk":
        return encode_upload_chunk_response(response)
    if stage == "command_result":
        return encode_command_result_ack(response)
    if stage == "exec_output":
        return encode_exec_output_ack(response)
    if stage == "exec_result":
        return encode_exec_result_ack(response)
    return encode_response_ack(_response_success(response))
