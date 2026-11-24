import base64
import pathlib
import sys
import unittest
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "Payload_Type" / "conan_transfer"))

from conan_transfer.protocol import (  # noqa: E402
    CHUNK_SIZE,
    MAX_FILE_SIZE,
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
        encoded = Frame(MessageKind.TASK_REQUEST, 0, b"\x01").encode()
        fixture = bytes.fromhex(
            (ROOT / "tests" / "fixtures" / "task_request_v2.hex").read_text()
        )
        self.assertEqual(encoded, fixture)
        self.assertEqual(Frame.decode(encoded).body, b"\x01")

    def test_rejects_invalid_frames(self):
        valid = Frame(MessageKind.TASK_REQUEST, 0, b"\x01").encode()
        invalid_frames = [
            valid[:-1],
            valid + b"\x00",
            b"FAIL" + valid[4:],
            valid[:4] + b"\x03" + valid[5:],
            valid[:5] + b"\xff" + valid[6:],
            HEADER.pack(MAGIC, 2, MessageKind.TASK_REQUEST, 1, 1) + b"\x01",
            HEADER.pack(MAGIC, 2, MessageKind.TASK_REQUEST, 0, 4097) + b"x" * 4097,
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
    def test_task_request_requires_one(self):
        self.assertEqual(decode_task_request(b"\x01")["tasking_size"], 1)
        for value in (b"\x00", b"\x02", b"\x01\x00"):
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
            "command": "lab_download",
            "parameters": {"filename": "synthetic-report.txt"},
        }]))
        reader = Reader(download.body)
        self.assertEqual(reader.u8(), 1)
        self.assertEqual(reader.uuid(), TASK_ID)
        self.assertEqual(reader.u8(), CommandId.LAB_DOWNLOAD)
        self.assertEqual(reader.text8(), "synthetic-report.txt")
        reader.done()

        upload = Frame.decode(encode_task_response([{
            "id": TASK_ID,
            "command": "lab_upload",
            "parameters": {
                "file": FILE_ID,
                "filename": "synthetic-input.bin",
                "size": 17,
                "sha256": DIGEST.hex(),
            },
        }]))
        reader = Reader(upload.body)
        self.assertEqual(reader.u8(), 1)
        self.assertEqual(reader.uuid(), TASK_ID)
        self.assertEqual(reader.u8(), CommandId.LAB_UPLOAD)
        self.assertEqual(reader.uuid(), FILE_ID)
        self.assertEqual(reader.text8(), "synthetic-input.bin")
        self.assertEqual(reader.u64(), 17)
        self.assertEqual(reader.take(32), DIGEST)
        reader.done()

    def test_rejects_unsupported_and_out_of_bounds_uploads(self):
        with self.assertRaises(ProtocolError):
            encode_task_response([
                {"id": TASK_ID, "command": "shell", "parameters": {}}
            ])
        with self.assertRaises(ProtocolError):
            encode_task_response([{
                "id": TASK_ID,
                "command": "lab_download",
                "parameters": {"filename": "../synthetic-input.bin"},
            }])
        for size in (0, MAX_FILE_SIZE + 1):
            with self.subTest(size=size):
                with self.assertRaises(ProtocolError):
                    encode_task_response([{
                        "id": TASK_ID,
                        "command": "lab_upload",
                        "parameters": {
                            "file": FILE_ID,
                            "filename": "synthetic-input.bin",
                            "size": size,
                            "sha256": DIGEST.hex(),
                        },
                    }])


class TransferMessageTests(unittest.TestCase):
    def test_download_registration_and_chunk_translation(self):
        writer = Writer()
        writer.uuid(TASK_ID)
        writer.u32(2)
        writer.u32(CHUNK_SIZE)
        writer.text8("synthetic-report.txt")
        registration = decode_download_register_request(writer.finish())
        self.assertEqual(registration["responses"][0]["download"]["total_chunks"], 2)
        self.assertEqual(
            registration["responses"][0]["conan_transfer_stage"],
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
        writer.u8(CommandId.LAB_UPLOAD)
        writer.u8(0)
        writer.u64(4)
        writer.raw(DIGEST)
        writer.u32(0)
        writer.text8("synthetic-input.bin")
        result = decode_command_result_request(writer.finish())
        output = result["responses"][0]["user_output"]
        self.assertEqual(output["sha256"], DIGEST.hex())
        self.assertEqual(output["bytes"], 4)
        self.assertEqual(result["responses"][0]["status"], "success")

    def test_encodes_correlated_mythic_acknowledgements(self):
        registration = Frame.decode(encode_post_response({"responses": [{
            "status": "success",
            "file_id": FILE_ID,
            "conan_transfer_stage": "download_register",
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
            "conan_transfer_stage": "upload_chunk",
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
                        "conan_transfer_stage": "upload_chunk",
                    }]})


if __name__ == "__main__":
    unittest.main()
