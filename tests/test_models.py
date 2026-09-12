"""Sample-independent checks; no SDK or emulation dependency is required."""
import json
from pathlib import Path
import struct
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from decode_guard_tables import decode_table
from verify_guard_tables import accumulators

class TableDecoderTests(unittest.TestCase):
    def test_signed_relative_range_and_auxiliary(self):
        image = bytearray(80)
        struct.pack_into('<III', image, 32, 1, 2, 3)
        struct.pack_into('<III', image, 44, 0xffffffee, 0xffffffec, 0xfffffff0)
        struct.pack_into('<III', image, 56, 0, 0xffffffec, 0)
        self.assertEqual(decode_table(image, 32), [dict(index=1, start='0x8', length=4, end_exclusive='0xc', auxiliary='0x1')])
    def test_invalid_header(self):
        for base in (-1, 2, 100):
            with self.assertRaises(ValueError): decode_table(bytes(8), base)
    def test_out_of_image_range(self):
        image = bytearray(24)
        struct.pack_into('<III', image, 12, 100, 96, 0)
        with self.assertRaisesRegex(ValueError, 'outside image'): decode_table(image, 0)
    def test_missing_terminator(self):
        with self.assertRaisesRegex(ValueError, 'terminator'): decode_table(bytes(12), 0)

class ChecksumTests(unittest.TestCase):
    def test_sliding_window_and_byte_tail(self):
        first, second = 0x04030201, 0x05040302
        values = accumulators(bytes([1, 2, 3, 4, 5]), [dict(start='0x0', end_exclusive='0x5')])
        expected = first + second + 12, -first - 12, 4 * second - 15
        self.assertEqual(values, tuple(value & 0xffffffff for value in expected))
    def test_range_index_restarts(self):
        values = accumulators(bytes([1, 2, 3, 4]), [dict(start='0x0', end_exclusive='0x4')] * 2)
        first = 0x04030201 + 9
        self.assertEqual(values, (2 * first, (-2 * first) & 0xffffffff, (-20) & 0xffffffff))
    def test_catalog_matches_expected_inventory(self):
        tables = json.loads((ROOT / 'data/table_catalog.json').read_text())
        expected = json.loads((ROOT / 'data/integrity_expectations.json').read_text())
        self.assertEqual(len(tables), 24)
        self.assertEqual(sum(table['range_count'] for table in tables), 28947)
        self.assertEqual({t['table'] for t in tables} - set(expected), {'0xb3088'})

if __name__ == '__main__': unittest.main()
