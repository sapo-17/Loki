import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "Payload_Type" / "conan_transfer"))

from conan_transfer.file_policy import validate_synthetic_filename  # noqa: E402


class FilePolicyTests(unittest.TestCase):
    def test_accepts_only_bounded_synthetic_basename(self):
        for value in (
            "synthetic-a.txt",
            "synthetic-report_01.bin",
            "synthetic-A.b-c.txt",
        ):
            with self.subTest(value=value):
                self.assertEqual(validate_synthetic_filename(value), value)

    def test_rejects_paths_streams_links_names_and_wrong_extensions(self):
        invalid = (
            "../synthetic-a.txt",
            "synthetic-../a.txt",
            r"C:\\Temp\\synthetic-a.txt",
            "synthetic-a.txt:stream",
            "synthetic-a.exe",
            "other-a.txt",
            "synthetic-é.txt",
            "synthetic-.txt",
            "synthetic-" + "a" * 60 + ".txt",
            "",
            None,
        )
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_synthetic_filename(value)


if __name__ == "__main__":
    unittest.main()
