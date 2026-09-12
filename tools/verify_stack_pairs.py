from support import load_binary, RESULTS
from pathlib import Path
import struct,json,random,sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
from unicorn import arm64_const as R
b=load_binary();r=Path(__file__).resolve().parents[1]/'data';ps=json.loads((r/'applied_manifest.json').read_text());ps=[p for p in ps if p['pattern']=='cancelled_address_offset']
u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.mem_map(0,0x200000);u.mem_write(0,b);u.mem_map(0x1000000,0x200000)
regs=[getattr(R,'UC_ARM64_REG_X'+str(i)) for i in range(31)]+[R.UC_ARM64_REG_SP,R.UC_ARM64_REG_NZCV];rng=random.Random(365);patches=[];count=0
for p in ps:
 a=int(p['address'],16);start=a-24;end=a+8
 for trial in range(3):
  init=[rng.getrandbits(64) for _ in regs];init[29]=0x1100000;init[31]=0x1101000;init[32]=0;states=[]
  for changed in [False,True]:
   u.mem_write(start,b[start:end])
   if changed:
    u.mem_write(a,bytes.fromhex(p['replacement']));u.mem_write(a-16,bytes.fromhex('1f2003d5'));u.mem_write(a+4,bytes.fromhex('1f2003d5'))
   u.ctl_remove_cache(start,end)
   for reg,value in zip(regs,init):u.reg_write(reg,value)
   u.emu_start(start,end,count=30)
   assert u.reg_read(R.UC_ARM64_REG_PC)==end
   states.append([u.reg_read(reg) for reg in regs])
  assert states[0]==states[1],p
  count+=1
 for site in [a-16,a+4]:patches.append(dict(address=hex(site),original=b[site:site+4].hex(),replacement='1f2003d5',pattern='balanced_stack_pair',branch=hex(a)))
(RESULTS/'stack_pair_manifest.json').write_text(json.dumps(patches,indent=2))
(RESULTS/'stack_pair_verification.json').write_text(json.dumps(dict(pairs=len(ps),sites=len(patches),comparisons=count,passed=True)))
print('Stack pairs',len(ps),'sites',len(patches),'comparisons',count,'PASS')
