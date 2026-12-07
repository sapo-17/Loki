import base64
import pathlib
import sys
import unittest
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "Payload_Type" / "loki"))

from loki.protocol import (  # noqa: E402
    CHUNK_SIZE,
    MAX_BODY,
    MAX_TASKS,
    CommandId,
    Frame,
    HEADER,
    MAGIC,
    MessageKind,
    ProtocolError,
    Reader,
    Writer,
    decode_command_result_request,
    decode_download_chunk_request,
    decode_download_register_request,
    decode_exec_output_request,
    decode_exec_result_request,
    decode_task_request,
    decode_upload_chunk_request,
    encode_post_response,
    encode_task_response,
)

TASK_ID = "ffeeddcc-bbaa-4988-8776-554433221100"
FILE_ID = "00112233-4455-4677-8899-aabbccddeeff"
DIGEST = bytes(range(32))


class FrameTests(unittest.TestCase):
    def test_round_trip_matches_shared_fixture(self):
        encoded = Frame(MessageKind.TASK_REQUEST, 0, bytes((MAX_TASKS,))).encode()
        fixture = bytes.fromhex(
            (ROOT / "tests" / "fixtures" / "task_request_v4.hex").read_text()
        )
        self.assertEqual(encoded, fixture)
        self.assertEqual(Frame.decode(encoded).body, bytes((MAX_TASKS,)))

    def test_rejects_invalid_frames(self):
        valid = Frame(MessageKind.TASK_REQUEST, 0, bytes((MAX_TASKS,))).encode()
        invalid_frames = [
            valid[:-1],
            valid + b"\x00",
            b"FAIL" + valid[4:],
            valid[:4] + b"\x02" + valid[5:],
            valid[:5] + b"\xff" + valid[6:],
            HEADER.pack(MAGIC, 3, MessageKind.TASK_REQUEST, 1, 1) + b"\x08",
            HEADER.pack(MAGIC, 3, MessageKind.TASK_REQUEST, 0, MAX_BODY + 1)
            + b"x" * (MAX_BODY + 1),
        ]
        for value in invalid_frames:
            with self.subTest(value=value[:16]):
                with self.assertRaises(ProtocolError):
                    Frame.decode(value)

    def test_u64_round_trip(self):
        writer = Writer()
        writer.u64(0x0102030405060708)
        reader = Reader(writer.finish())
        self.assertEqual(reader.u64(), 0x0102030405060708)
        reader.done()


class TaskTests(unittest.TestCase):
    def test_task_request_accepts_a_batch(self):
        self.assertEqual(decode_task_request(b"\x01")["tasking_size"], 1)
        self.assertEqual(decode_task_request(bytes((MAX_TASKS,)))["tasking_size"], MAX_TASKS)
        for value in (b"\x00", bytes((MAX_TASKS + 1,)), b"\x01\x00"):
            with self.subTest(value=value):
                with self.assertRaises(ProtocolError):
                    decode_task_request(value)

    def test_encodes_each_supported_command(self):
        probe = Frame.decode(encode_task_response([
            {"id": TASK_ID, "command": "environment_probe", "parameters": ""}
        ]))
        self.assertEqual(
            probe.body,
            b"\x01" + uuid.UUID(TASK_ID).bytes + bytes((CommandId.ENVIRONMENT_PROBE,)),
        )

        download = Frame.decode(encode_task_response([{
            "id": TASK_ID,
            "command": "download",
            "parameters": {"filename": "quarterly report (final).pdf"},
        }]))
        reader = Reader(download.body)
        self.assertEqual(reader.u8(), 1)
        self.assertEqual(reader.uuid(), TASK_ID)
        self.assertEqual(reader.u8(), CommandId.DOWNLOAD)
        self.assertEqual(reader.text8(), "quarterly report (final).pdf")
        reader.done()

        upload = Frame.decode(encode_task_response([{
            "id": TASK_ID,
            "command": "upload",
            "parameters": {
                "file": FILE_ID,
                "filename": "archive.tar.gz",
                "size": 10**12,
                "sha256": DIGEST.hex(),
            },
        }]))
        reader = Reader(upload.body)
        self.assertEqual(reader.u8(), 1)
        self.assertEqual(reader.uuid(), TASK_ID)
        self.assertEqual(reader.u8(), CommandId.UPLOAD)
        self.assertEqual(reader.uuid(), FILE_ID)
        self.assertEqual(reader.text8(), "archive.tar.gz")
        self.assertEqual(reader.u64(), 10**12)
        self.assertEqual(reader.take(32), DIGEST)
        reader.done()

        shellcode = Frame.decode(encode_task_response([{
            "id": TASK_ID,
            "command": "shellcode_execute",
            "parameters": {"file": FILE_ID, "size": 300, "sha256": DIGEST.hex()},
        }]))
        reader = Reader(shellcode.body)
        self.assertEqual(reader.u8(), 1)
        self.assertEqual(reader.uuid(), TASK_ID)
        self.assertEqual(reader.u8(), CommandId.SHELLCODE_EXECUTE)
        self.assertEqual(reader.uuid(), FILE_ID)
        self.assertEqual(reader.u64(), 300)
        self.assertEqual(reader.take(32), DIGEST)
        reader.done()

        persist = Frame.decode(encode_task_response([{
            "id": TASK_ID,
            "command": "persist",
            "parameters": {"action": "install"},
        }]))
        reader = Reader(persist.body)
        self.assertEqual(reader.u8(), 1)
        self.assertEqual(reader.uuid(), TASK_ID)
        self.assertEqual(reader.u8(), CommandId.PERSIST)
        self.assertEqual(reader.u8(), 1)
        reader.done()

    def test_encodes_exec_task(self):
        encoded = encode_task_response([{
            "id": TASK_ID,
            "command": "exec",
            "parameters": {
                "program": "powershell.exe",
                "flags": "-NoLogo -NoProfile -Command",
                "command": "Write-Output loki",
                "timeout_seconds": 45,
                "max_output_bytes": 123456,
            },
        }])
        reader = Reader(Frame.decode(encoded).body)
        self.assertEqual(reader.u8(), 1)
        self.assertEqual(reader.uuid(), TASK_ID)
        self.assertEqual(reader.u8(), CommandId.EXEC)
        self.assertEqual(reader.text16(), "powershell.exe")
        self.assertEqual(reader.text16(), "-NoLogo -NoProfile -Command")
        self.assertEqual(reader.text16(), "Write-Output loki")
        self.assertEqual(reader.u16(), 45)
        self.assertEqual(reader.u32(), 123456)
        reader.done()

    def test_rejects_exec_out_of_bounds(self):
        for parameters in (
            {"program": "cmd.exe", "command": ""},
            {"program": "cmd.exe", "command": "whoami", "timeout_seconds": 0},
            {"program": "cmd.exe", "command": "whoami", "max_output_bytes": 0},
            {"program": "cmd.exe", "command": "whoami", "program": "x" * 513},
            {"program": "cmd.exe", "command": "whoami\x00"},
        ):
            with self.subTest(parameters=parameters):
                with self.assertRaises(ProtocolError):
                    encode_task_response([{
                        "id": TASK_ID,
                        "command": "exec",
                        "parameters": parameters,
                    }])

    def test_batches_multiple_tasks(self):
        encoded = encode_task_response([
            {"id": TASK_ID, "command": "environment_probe", "parameters": ""},
            {"id": TASK_ID, "command": "persist", "parameters": {"action": "remove"}},
        ])
        reader = Reader(Frame.decode(encoded).body)
        self.assertEqual(reader.u8(), 2)
        reader.uuid()
        self.assertEqual(reader.u8(), CommandId.ENVIRONMENT_PROBE)
        reader.uuid()
        self.assertEqual(reader.u8(), CommandId.PERSIST)
        self.assertEqual(reader.u8(), 2)
        reader.done()

    def test_rejects_unsupported_and_out_of_bounds_uploads(self):
        with self.assertRaises(ProtocolError):
            encode_task_response([
                {"id": TASK_ID, "command": "shell", "parameters": {}}
            ])
        with self.assertRaises(ProtocolError):
            encode_task_response([{
                "id": TASK_ID,
                "command": "download",
                "parameters": {"filename": "../payload.bin"},
            }])
        with self.assertRaises(ProtocolError):
            encode_task_response([{
                "id": TASK_ID,
                "command": "upload",
                "parameters": {
                    "file": FILE_ID,
                    "filename": "payload.bin",
                    "size": 0,
                    "sha256": DIGEST.hex(),
                },
            }])


class ExecMessageTests(unittest.TestCase):
    def test_exec_output_decoding_and_ack(self):
        writer = Writer()
        writer.uuid(TASK_ID)
        writer.u32(3)
        writer.u16(5)
        writer.raw(b"hello")
        message = decode_exec_output_request(writer.finish())
        response = message["responses"][0]
        self.assertEqual(response["user_output"], "hello")
        self.assertEqual(response["loki_stage"], "exec_output")
        self.assertNotIn("completed", response)
        ack = Frame.decode(encode_post_response(message))
        self.assertEqual(ack.kind, MessageKind.EXEC_OUTPUT_ACK)
        self.assertEqual(ack.body, b"\x01")

    def test_exec_result_decoding(self):
        writer = Writer()
        writer.uuid(TASK_ID)
        writer.u32(42)
        writer.u64(123)
        writer.u8(1)
        writer.u8(0)
        writer.u32(0)
        message = decode_exec_result_request(writer.finish())
        response = message["responses"][0]
        self.assertTrue(response["completed"])
        self.assertEqual(response["status"], "success")
        output = response["user_output"]
        self.assertEqual(output["operation"], "exec")
        self.assertEqual(output["exit_code"], 42)
        self.assertEqual(output["output_bytes"], 123)
        self.assertTrue(output["truncated"])
        self.assertFalse(output["timed_out"])
        ack = Frame.decode(encode_post_response(message))
        self.assertEqual(ack.kind, MessageKind.EXEC_RESULT_ACK)

class TransferMessageTests(unittest.TestCase):
    def test_download_registration_and_chunk_translation(self):
        writer = Writer()
        writer.uuid(TASK_ID)
        writer.u32(2)
        writer.u32(CHUNK_SIZE)
        writer.text8("quarterly report (final).pdf")
        registration = decode_download_register_request(writer.finish())
        self.assertEqual(registration["responses"][0]["download"]["total_chunks"], 2)
        self.assertEqual(
            registration["responses"][0]["loki_stage"],
            "download_register",
        )

        writer = Writer()
        writer.uuid(TASK_ID)
        writer.uuid(FILE_ID)
        writer.u32(1)
        writer.u16(4)
        writer.raw(b"test")
        chunk = decode_download_chunk_request(writer.finish())
        self.assertEqual(
            base64.b64decode(chunk["responses"][0]["download"]["chunk_data"]),
            b"test",
        )

    def test_upload_request_and_result_translation(self):
        writer = Writer()
        writer.uuid(TASK_ID)
        writer.uuid(FILE_ID)
        writer.u32(3)
        request = decode_upload_chunk_request(writer.finish())
        upload = request["responses"][0]["upload"]
        self.assertEqual(upload["chunk_num"], 3)
        self.assertEqual(upload["chunk_size"], CHUNK_SIZE)

        writer = Writer()
        writer.uuid(TASK_ID)
        writer.u8(CommandId.UPLOAD)
        writer.u8(0)
        writer.u64(4)
        writer.raw(DIGEST)
        writer.u32(0)
        writer.text8("archive.tar.gz")
        result = decode_command_result_request(writer.finish())
        output = result["responses"][0]["user_output"]
        self.assertEqual(output["sha256"], DIGEST.hex())
        self.assertEqual(output["bytes"], 4)
        self.assertEqual(result["responses"][0]["status"], "success")

    def test_shellcode_and_persist_results(self):
        writer = Writer()
        writer.uuid(TASK_ID)
        writer.u8(CommandId.SHELLCODE_EXECUTE)
        writer.u8(0)
        writer.u64(300)
        writer.raw(DIGEST)
        writer.u32(42)
        writer.text8("shellcode")
        shellcode = decode_command_result_request(writer.finish())
        output = shellcode["responses"][0]["user_output"]
        self.assertEqual(output["operation"], "shellcode_execute")
        self.assertEqual(output["exit_code"], 42)
        self.assertEqual(output["bytes"], 300)

        writer = Writer()
        writer.uuid(TASK_ID)
        writer.u8(CommandId.PERSIST)
        writer.u8(0)
        writer.u64(0)
        writer.raw(bytes(32))
        writer.u32(0)
        writer.text8("install")
        persist = decode_command_result_request(writer.finish())
        output = persist["responses"][0]["user_output"]
        self.assertEqual(output["operation"], "persist")
        self.assertEqual(output["action"], "install")

    def test_encodes_correlated_mythic_acknowledgements(self):
        registration = Frame.decode(encode_post_response({"responses": [{
            "status": "success",
            "file_id": FILE_ID,
            "loki_stage": "download_register",
        }]}))
        reader = Reader(registration.body)
        self.assertEqual(reader.u8(), 1)
        self.assertEqual(reader.uuid(), FILE_ID)
        reader.done()

        upload = Frame.decode(encode_post_response({"responses": [{
            "status": "success",
            "file_id": FILE_ID,
            "total_chunks": 1,
            "chunk_num": 1,
            "chunk_data": base64.b64encode(b"test").decode(),
            "loki_stage": "upload_chunk",
        }]}))
        reader = Reader(upload.body)
        self.assertEqual(reader.u8(), 1)
        self.assertEqual(reader.uuid(), FILE_ID)
        self.assertEqual(reader.u32(), 1)
        self.assertEqual(reader.u32(), 1)
        self.assertEqual(reader.u16(), 4)
        self.assertEqual(reader.take(4), b"test")
        reader.done()

    def test_rejects_invalid_chunk_bounds_and_base64(self):
        for data in ("not-base64!", base64.b64encode(b"x" * (CHUNK_SIZE + 1)).decode()):
            with self.subTest(data=data[:16]):
                with self.assertRaises(ProtocolError):
                    encode_post_response({"responses": [{
                        "status": "success",
                        "file_id": FILE_ID,
                        "total_chunks": 1,
                        "chunk_num": 1,
                        "chunk_data": data,
                        "loki_stage": "upload_chunk",
                    }]})


if __name__ == "__main__":
    unittest.main()