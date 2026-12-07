import base64
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "Payload_Type" / "loki"))

from loki.build_config import (  # noqa: E402
    AUDIT_FILENAME,
    TRANSFER_CHUNK_SIZE,
    TRANSFER_ROOT,
    TRANSFER_ROOT_MAX_LENGTH,
    BuildConfigError,
    from_mythic,
    render_header,
)

PAYLOAD_ID = "00112233-4455-4677-8899-aabbccddeeff"
BUILD_ID = "10213243-5465-4768-899a-abbccddeeff0"
KEY = bytes(range(32))


def parameters(**overrides):
    values = {
        "callback_host": "http://127.0.0.1",
        "callback_port": 8080,
        "post_uri": "data",
        "AESPSK": {
            "value": "aes256_hmac",
            "enc_key": base64.b64encode(KEY).decode(),
            "dec_key": base64.b64encode(KEY).decode(),
        },
        "headers": {"User-Agent": "Loki/0.2/0.2"},
        "proxy_host": "",
        "callback_interval": "15",
        "callback_jitter": "20",
    }
    values.update(overrides)
    return values


class BuildConfigTests(unittest.TestCase):
    def test_valid_configuration_and_header(self):
        config = from_mythic(PAYLOAD_ID, parameters(), BUILD_ID, 1_700_000_000)
        self.assertEqual(config.host, "127.0.0.1")
        self.assertEqual(config.sleep_seconds, 15)
        self.assertEqual(config.jitter_percent, 20)
        self.assertEqual(config.expires_unix - config.built_unix, 14 * 24 * 60 * 60)
        self.assertEqual(
            config.marker_token,
            f"LOKI-LAB-V1:{BUILD_ID}\n",
        )
        header = render_header(config)
        self.assertIn("LOKI_CALLBACK_PORT 8080U", header)
        self.assertIn("LOKI_CALLBACK_TLS 0", header)
        self.assertIn(
            f'LOKI_ROOT L"{TRANSFER_ROOT.replace(chr(92), chr(92) * 2)}"',
            header,
        )
        self.assertIn(f'LOKI_AUDIT_FILENAME L"{AUDIT_FILENAME}"', header)
        self.assertIn(f"LOKI_CHUNK_SIZE {TRANSFER_CHUNK_SIZE}U", header)
        self.assertIn("LOKI_SLEEP_SECONDS 15U", header)
        self.assertIn("LOKI_JITTER_PERCENT 20U", header)
        self.assertNotIn("MAX_FILE_SIZE", header)
        self.assertNotIn(base64.b64encode(KEY).decode(), header)

    def test_accepts_and_renders_custom_transfer_root(self):
        root = r"D:\Lab\Loki Transfer"
        config = from_mythic(
            PAYLOAD_ID, parameters(), BUILD_ID, 1_700_000_000, transfer_root=root
        )
        self.assertEqual(config.transfer_root, root)
        header = render_header(config)
        self.assertIn(
            f'LOKI_ROOT L"{root.replace(chr(92), chr(92) * 2)}"',
            header,
        )

    def test_rejects_invalid_transfer_roots(self):
        invalid = [
            "",
            "relative\\path",
            "C:",
            "C:\\",
            "C:/Loki/Transfer",
            "\\server\\share",
            "\\?\\C:\\Loki",
            "C:\\Loki\\..\\Transfer",
            "C:\\Loki\\.\\Transfer",
            "C:\\Loki\\Transfer ",
            "C:\\Loki\\Transfer.",
            "C:\\Loki\\NUL",
            "C:\\Loki\\con.txt",
            "C:\\Loki\\file:stream",
            "C:\\Loki\\file?.txt",
            "C:\\Loki\\file*.txt",
            "C:\\Loki\\file|name",
            "C:\\Loki\\file\"name",
            "C:\\Loki\\file<name",
            "C:\\Loki\\file>name",
            "C:\\Loki\\file/name",
            "C:\\Loki\\caf\u00e9",
            "C:\\" + ("x" * (TRANSFER_ROOT_MAX_LENGTH + 1)),
        ]
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(BuildConfigError):
                    from_mythic(
                        PAYLOAD_ID,
                        parameters(),
                        BUILD_ID,
                        1_700_000_000,
                        transfer_root=value,
                    )

    def test_requires_native_mythic_encryption(self):
        with self.assertRaisesRegex(BuildConfigError, "aes256_hmac"):
            from_mythic(
                PAYLOAD_ID,
                parameters(AESPSK={"value": "none", "enc_key": None}),
                BUILD_ID,
                1_700_000_000,
            )

    def test_rejects_proxy_custom_header_and_out_of_lab_callback(self):
        invalid = [
            parameters(proxy_host="http://proxy"),
            parameters(headers={"X-Test": "value"}),
            parameters(callback_host="http://127.0.0.1/path"),
            parameters(callback_host="http://8.8.8.8"),
            parameters(callback_host="https://example.com"),
            parameters(AESPSK={
                "value": "aes256_hmac",
                "enc_key": base64.b64encode(KEY).decode(),
                "dec_key": base64.b64encode(bytes(reversed(KEY))).decode(),
            }),
        ]
        for values in invalid:
            with self.subTest(values=values):
                with self.assertRaises(BuildConfigError):
                    from_mythic(PAYLOAD_ID, values, BUILD_ID, 1_700_000_000)

    def test_rejects_invalid_sleep_and_jitter(self):
        for values in (
            parameters(callback_interval="0"),
            parameters(callback_interval="86401"),
            parameters(callback_jitter="-1"),
            parameters(callback_jitter="91"),
            parameters(callback_interval="not-a-number"),
        ):
            with self.subTest(values=values):
                with self.assertRaises(BuildConfigError):
                    from_mythic(PAYLOAD_ID, values, BUILD_ID, 1_700_000_000)


if __name__ == "__main__":
    unittest.main()