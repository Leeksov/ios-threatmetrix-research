"""Apply locally verified rewrites to an IDA ANALYSIS database only.
Reconstructs instruction rewrites; curated types/comments are in the supplied IDB.
"""
import json
from pathlib import Path
import ida_bytes, ida_auto
root=Path(__file__).resolve().parents[1]/'data'
patches=json.loads((root/'applied_manifest.json').read_text())+json.loads((root/'stack_pair_manifest.json').read_text())
for p in patches:
    a=int(p['address'],16)
    if ida_bytes.get_bytes(a,4) not in (bytes.fromhex(p['original']),bytes.fromhex(p['replacement'])):
        raise RuntimeError('Unexpected bytes at '+hex(a))
for p in patches:
    a=int(p['address'],16)
    ida_bytes.patch_bytes(a,bytes.fromhex(p['replacement']))
    ida_bytes.set_cmt(a,'Analysis-only locally verified rewrite: '+p['pattern'],False)
    ida_auto.auto_mark_range(a,a+4,ida_auto.AU_CODE)
print('Applied',len(patches),'IDB-only rewrites. No input-file modification.')
