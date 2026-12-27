import tempfile
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

from wav_chunk_audit import audit, main


def chunk(name, body):
    return name + struct.pack("<I", len(body)) + body + (b"\0" if len(body) & 1 else b"")


def wave(*chunks):
    body = b"WAVE" + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


class WavAuditTests(unittest.TestCase):
    def test_valid_wave(self):
        self.assertEqual(audit(wave(chunk(b"fmt ", b"1234"), chunk(b"data", b"\0\0"))), [])

    def test_short_header(self):
        self.assertIn("truncated", audit(b"RIFF")[0])

    def test_wrong_signature(self):
        self.assertTrue(any("missing RIFF" in issue for issue in audit(b"NOPE" + wave(chunk(b"fmt ", b"1234"), chunk(b"data", b""))[4:])))

    def test_chunk_exceeds_riff(self):
        result = audit(wave(b"data" + struct.pack("<I", 100) + b"x"))
        self.assertTrue(any("beyond RIFF boundary" in issue for issue in result))

    def test_odd_chunk_requires_padding(self):
        raw = b"RIFF" + struct.pack("<I", 4 + 9) + b"WAVE" + b"JUNK" + struct.pack("<I", 1) + b"x"
        result = audit(raw)
        self.assertTrue(any("missing pad byte" in issue for issue in result))

    def test_cli_audits_file_without_reading_all_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "large.wav"
            path.write_bytes(wave(chunk(b"fmt ", b"1234"), chunk(b"data", b"\0" * 1024)))
            with patch.object(Path, "read_bytes", side_effect=AssertionError("whole-file read")):
                self.assertEqual(main([str(path)]), 0)


if __name__ == "__main__":
    unittest.main()
