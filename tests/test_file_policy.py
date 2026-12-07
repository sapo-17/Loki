import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "Payload_Type" / "loki"))

from loki.file_policy import validate_transfer_filename  # noqa: E402


class FilePolicyTests(unittest.TestCase):
    def test_accepts_plain_basenames_of_any_type(self):
        for value in (
            "report.txt",
            "archive.tar.gz",
            "payload.exe",
            "README",
            "quarterly report (final).pdf",
            "a" * 255,
        ):
            with self.subTest(value=value):
                self.assertEqual(validate_transfer_filename(value), value)

    def test_rejects_paths_streams_devices_and_invalid_endings(self):
        invalid = (
            "../payload.bin",
            "dir/payload.bin",
            r"C:\Temp\payload.bin",
            "payload.bin:stream",
            "CON",
            "con.txt",
            "LPT1.log",
            "trailing.",
            "trailing ",
            "control\x01name",
            "nonascii-é.bin",
            "",
            "a" * 256,
            None,
        )
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_transfer_filename(value)


if __name__ == "__main__":
    unittest.main()