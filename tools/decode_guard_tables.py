"""Decode the catalogued chained range tables from a local TMXProfiling image."""
import json
import struct
from support import DATA, RESULTS, load_binary


def decode_table(image, base):
    if base < 0 or base + 12 > len(image):
        raise ValueError('Table header outside image')
    pa, pb, pc = struct.unpack_from('<III', image, base)
    rows = []
    for index in range(1, (len(image) - base) // 12):
        a, b, c = struct.unpack_from('<III', image, base + 12 * index)
        relative = (a - pa - pb - pc) & 0xffffffff
        if relative & 0x80000000:
            relative -= 1 << 32
        start = base + relative
        length = (pb + a - b) & 0xffffffff
        auxiliary = (c - b - pc) & 0xffffffff
        if length == 0:
            return rows
        if start < 0 or start + length > len(image):
            raise ValueError(f'Decoded range outside image at table {base:#x}, record {index}')
        rows.append(dict(index=index, start=hex(start), length=length,
                         end_exclusive=hex(start + length), auxiliary=hex(auxiliary)))
        pa, pb, pc = a, b, c
    raise ValueError(f'No zero-length terminator for table {base:#x}')


def decode_catalog(image):
    output = []
    for item in json.loads((DATA / 'table_catalog.json').read_text()):
        rows = decode_table(image, int(item['table'], 16))
        if len(rows) != item['range_count']:
            raise ValueError(f'Unexpected number of ranges in {item["table"]}')
        output.append(dict(item, ranges=rows))
    return output


if __name__ == '__main__':
    tables = decode_catalog(load_binary())
    (RESULTS / 'decoded_guard_ranges.json').write_text(json.dumps(tables, indent=2) + '\n')
    print(f'{len(tables)} tables; {sum(len(t["ranges"]) for t in tables)} ranges')
