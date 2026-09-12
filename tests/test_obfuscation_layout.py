"""Synthetic Mach-O fixtures; no proprietary sample is needed."""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from inspect_obfuscation import inspect_sections


def fixture(payload=bytes(8)):
    header = struct.pack('<IiiIIIII', 0xfeedfacf, 0x100000c, 0, 6, 1, 152, 0, 0)
    segment = struct.pack('<II16sQQQQiiII', 0x19, 152, b'__ETC', 0x140000,
                          len(payload), 184, len(payload), 3, 3, 1, 0)
    section = struct.pack('<16s16sQQIIIIIIII', b'__PII', b'__ETC', 0x140000,
                          len(payload), 184, 0, 0, 0, 0, 0, 0, 0)
    return header + segment + section + payload


class LayoutTests(unittest.TestCase):
    def test_regular_zero_filled_section(self):
        item, = inspect_sections(fixture())
        self.assertEqual((item['segment'], item['section']), ('__ETC', '__PII'))
        self.assertEqual(item['flags'], '0x0')
        self.assertEqual(item['file_offset'], '0xb8')
        self.assertEqual(item['zero_bytes'], 8)
        self.assertTrue(item['all_zero'])

    def test_nonzero_payload(self):
        item, = inspect_sections(fixture(b'\0' * 7 + b'\x01'))
        self.assertFalse(item['all_zero'])
        self.assertEqual(item['zero_bytes'], 7)

    def test_truncated_section(self):
        with self.assertRaisesRegex(ValueError, 'file bounds'):
            inspect_sections(fixture()[:-1])

    def test_invalid_command_size(self):
        image = bytearray(fixture())
        struct.pack_into('<I', image, 36, 0)
        with self.assertRaisesRegex(ValueError, 'command size'):
            inspect_sections(image)

    def test_rejects_non_macho(self):
        with self.assertRaisesRegex(ValueError, 'Mach-O'):
            inspect_sections(bytes(32))


if __name__ == '__main__':
    unittest.main()
