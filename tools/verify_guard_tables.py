"""Reproduce initialization and all 23 integrity accumulators at image base zero."""
import json
import struct
from support import DATA, RESULTS, load_binary
from decode_guard_tables import decode_catalog


def accumulators(image, ranges):
    one = two = three = 0
    for region in ranges:
        block = image[int(region['start'], 16):int(region['end_exclusive'], 16)]
        for index in range(len(block)):
            word = int.from_bytes(block[index:index + 4], 'little') if index + 4 <= len(block) else block[index]
            one = (one + word) & 0xffffffff
            if index + 4 > len(block) or index % 4 == 0:
                two = (two - word) & 0xffffffff
            three = (three + one + two - index - 1) & 0xffffffff
    return one, two, three


if __name__ == '__main__':
    original = load_binary()
    image = bytearray(original)
    tables = decode_catalog(original)
    initializer = next(t for t in tables if t['table'] == '0xb3088')
    key = original[0xb00f4:0xb00f4 + 128]
    for region in initializer['ranges']:
        start = int(region['start'], 16)
        for index in range(region['length']):
            image[start + index] ^= key[index & 127]
    expected = json.loads((DATA / 'integrity_expectations.json').read_text())
    output = []
    for table in tables:
        if table['table'] not in expected:
            continue
        entry = expected[table['table']]
        values = accumulators(image, table['ranges'])
        reference = tuple(int(v, 16) for v in entry['values'])
        if values != reference:
            raise ValueError(f'Accumulator mismatch for {table["table"]}')
        for value, locations in zip(values, entry['constant_locations']):
            if not locations or any(struct.unpack_from('<I', original, int(a, 16))[0] != value for a in locations):
                raise ValueError(f'Stored constant mismatch for {table["table"]}')
        output.append(dict(table=table['table'], computed=[hex(v) for v in values], matched=True))
    if len(output) != 23:
        raise ValueError('Expected 23 integrity tables')
    (RESULTS / 'integrity_tables_verification.json').write_text(json.dumps(dict(
        image_base=0, all_matched=True, results=output,
        scope='Offline image with initialization reproduced; live ASLR and server behavior not tested.'
    ), indent=2) + '\n')
    print('23/23 integrity tables match all three expected and stored constants')
