import base64
import json
import pathlib
import sys
import unittest
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "Payload_Type" / "conan_transfer"))

from conan_transfer.protocol import (  # noqa: E402
    CHUNK_SIZE,
    Evidence,
    Family,
    Frame,
    MessageKind,
    PROBE_RESULT,
    ProtocolError,
    Reader,
    Writer,
)
from conan_transfer.translator_codec import agent_to_mythic, mythic_to_agent  # noqa: E402

PAYLOAD_ID = "00112233-4455-4677-8899-aabbccddeeff"
CALLBACK_ID = "10213243-5465-4768-899a-abbccddeeff0"
TASK_ID = "ffeeddcc-bbaa-4988-8776-554433221100"
FILE_ID = "00112233-4455-4677-8899-aabbccddeeff"


class TranslatorTests(unittest.TestCase):
    def test_checkin_request(self):
        writer = Writer()
        writer.uuid(PAYLOAD_ID)
        writer.u32(42)
        writer.u8(2)
        writer.u8(1)
        writer.u8(1)
        writer.u8(0)
        writer.u32(17763)
        for value in ("lab-server", "student", "school-lab.test",
                      "conan-transfer.exe", "10.0.0.20"):
            writer.text8(value)
        result = agent_to_mythic(
            Frame(MessageKind.CHECKIN_REQUEST, 0, writer.finish()).encode()
        )
        self.assertEqual(result["uuid"], PAYLOAD_ID)
        self.assertEqual(result["user"], "student")
        self.assertEqual(result["domain"], "school-lab.test")

    def test_tasking_response_encodes_upload(self):
        encoded = mythic_to_agent({
            "action": "get_tasking",
            "tasks": [{
                "id": TASK_ID,
                "command": "lab_upload",
                "parameters": {
                    "file": FILE_ID,
                    "filename": "synthetic-input.bin",
                    "size": 4,
                    "sha256": "00" * 32,
                },
            }],
        })
        reader = Reader(Frame.decode(encoded).body)
        self.assertEqual(reader.u8(), 1)
        self.assertEqual(reader.uuid(), TASK_ID)
        self.assertEqual(reader.u8(), 3)
        self.assertEqual(reader.uuid(), FILE_ID)

    def test_transfer_messages_preserve_correlation_stage(self):
        writer = Writer()
        writer.uuid(TASK_ID)
        writer.u32(1)
        writer.u32(CHUNK_SIZE)
        writer.text8("synthetic-result.txt")
        registration = agent_to_mythic(
            Frame(MessageKind.DOWNLOAD_REGISTER_REQUEST, 0, writer.finish()).encode()
        )
        self.assertEqual(
            registration["responses"][0]["conan_transfer_stage"],
            "download_register",
        )

        reply = mythic_to_agent({
            "action": "post_response",
            "responses": [{
                "status": "success",
                "file_id": FILE_ID,
                "total_chunks": 1,
                "chunk_num": 1,
                "chunk_data": base64.b64encode(b"test").decode(),
                "conan_transfer_stage": "upload_chunk",
            }],
        })
        self.assertEqual(Frame.decode(reply).kind, MessageKind.UPLOAD_CHUNK_RESPONSE)

    def test_probe_result_becomes_json_string(self):
        result = PROBE_RESULT.pack(
            1, 0, 0, int(Family.KVM_QEMU),
            int(Evidence.CPUID_HYPERVISOR),
            2, 3, 4, 0, 0,
        )
        body = uuid.UUID(TASK_ID).bytes + b"\x00" + result
        translated = agent_to_mythic(
            Frame(MessageKind.RESPONSE_REQUEST, 0, body).encode()
        )
        output = json.loads(translated["responses"][0]["user_output"])
        self.assertEqual(output["hypervisor_families"], ["kvm_qemu"])
        self.assertFalse(output["behavior_changed"])

    def test_unknown_action_is_rejected(self):
        with self.assertRaises(ProtocolError):
            mythic_to_agent({"action": "shell"})


if __name__ == "__main__":
    unittest.main()
