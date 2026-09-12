"""Inspect the Mach-O layout supporting this sample's obfuscation analysis."""
import hashlib
import json
import struct
from support import RESULTS, SAMPLE_SHA256, load_binary


def inspect_sections(image):
    if len(image) < 32 or struct.unpack_from('<I', image)[0] != 0xfeedfacf:
        raise ValueError('Expected a little-endian 64-bit Mach-O image')
    command_count, command_bytes = struct.unpack_from('<II', image, 16)
    command_end = 32 + command_bytes
    if command_end > len(image):
        raise ValueError('Truncated Mach-O load commands')
    offset = 32
    sections = []
    for _ in range(command_count):
        if offset + 8 > command_end:
            raise ValueError('Missing load-command header')
        command, size = struct.unpack_from('<II', image, offset)
        if size < 8 or offset + size > command_end:
            raise ValueError('Invalid load-command size')
        if command == 0x19:  # LC_SEGMENT_64
            if size < 72:
                raise ValueError('Truncated segment command')
            segment = image[offset + 8:offset + 24].split(b'\0')[0].decode('ascii')
            maxprot, initprot, count = struct.unpack_from('<III', image, offset + 56)
            if 72 + 80 * count > size:
                raise ValueError('Truncated section headers')
            for index in range(count):
                at = offset + 72 + 80 * index
                name = image[at:at + 16].split(b'\0')[0].decode('ascii')
                if (segment, name) not in {('__TEXT', '__text'), ('__DATA', '__data'),
                                           ('__DATA', '__mod_init_func'), ('__ETC', '__PII')}:
                    continue
                address, length = struct.unpack_from('<QQ', image, at + 32)
                file_offset = struct.unpack_from('<I', image, at + 48)[0]
                flags = struct.unpack_from('<I', image, at + 64)[0]
                if file_offset + length > len(image):
                    raise ValueError('Section exceeds file bounds')
                data = image[file_offset:file_offset + length]
                item = dict(segment=segment, section=name, address=hex(address),
                            file_offset=hex(file_offset), size=hex(length), size_bytes=length,
                            flags=hex(flags), segment_maxprot=maxprot, segment_initprot=initprot)
                if name == '__PII':
                    item.update(zero_bytes=data.count(0), all_zero=not any(data),
                                sha256=hashlib.sha256(data).hexdigest())
                if name == '__mod_init_func':
                    if length % 8:
                        raise ValueError('Misaligned initializer pointer array')
                    item['pointers_at_image_base_zero'] = [hex(x[0]) for x in struct.iter_unpack('<Q', data)]
                sections.append(item)
        offset += size
    if offset != command_end:
        raise ValueError('Load-command length mismatch')
    return sections


if __name__ == '__main__':
    report = dict(sample_sha256=SAMPLE_SHA256, sections=inspect_sections(load_binary()),
                  attribution_note='Section presence is measured; association with Arxan was an analyst-supplied clue, not a vendor signature verification.')
    (RESULTS / 'obfuscation_layout.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
