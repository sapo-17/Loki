"""Pure conversion between Loki protocol v4 and Mythic dictionaries."""

from __future__ import annotations

import json
from typing import Any

from .protocol import (
    Frame,
    MessageKind,
    ProtocolError,
    decode_checkin_request,
    decode_command_result_request,
    decode_download_chunk_request,
    decode_download_register_request,
    decode_exec_output_request,
    decode_exec_result_request,
    decode_response_request,
    decode_task_request,
    decode_upload_chunk_request,
    encode_checkin_response,
    encode_post_response,
    encode_task_response,
)


def agent_to_mythic(message: bytes) -> dict[str, Any]:
    frame = Frame.decode(message)
    if frame.kind is MessageKind.CHECKIN_REQUEST:
        return decode_checkin_request(frame.body)
    if frame.kind is MessageKind.TASK_REQUEST:
        return decode_task_request(frame.body)
    if frame.kind is MessageKind.RESPONSE_REQUEST:
        translated = decode_response_request(frame.body)
    elif frame.kind is MessageKind.DOWNLOAD_REGISTER_REQUEST:
        translated = decode_download_register_request(frame.body)
    elif frame.kind is MessageKind.DOWNLOAD_CHUNK_REQUEST:
        translated = decode_download_chunk_request(frame.body)
    elif frame.kind is MessageKind.UPLOAD_CHUNK_REQUEST:
        translated = decode_upload_chunk_request(frame.body)
    elif frame.kind is MessageKind.COMMAND_RESULT_REQUEST:
        translated = decode_command_result_request(frame.body)
    elif frame.kind is MessageKind.EXEC_OUTPUT_REQUEST:
        translated = decode_exec_output_request(frame.body)
    elif frame.kind is MessageKind.EXEC_RESULT_REQUEST:
        translated = decode_exec_result_request(frame.body)
    else:
        raise ProtocolError("agent sent a server-only message kind")
    for response in translated["responses"]:
        if ("user_output" in response and
                response.get("loki_stage") != "exec_output"):
            response["user_output"] = json.dumps(
                response["user_output"], sort_keys=True, separators=(",", ":")
            )
    return translated


def mythic_to_agent(message: dict[str, Any]) -> bytes:
    action = message.get("action")
    if action == "checkin":
        return encode_checkin_response(message.get("id"), message.get("status") == "success")
    if action == "get_tasking":
        tasks = message.get("tasks", [])
        if not isinstance(tasks, list):
            raise ProtocolError("Mythic task response is not a list")
        return encode_task_response(tasks)
    if action == "post_response":
        return encode_post_response(message)
    raise ProtocolError("unsupported Mythic action")
