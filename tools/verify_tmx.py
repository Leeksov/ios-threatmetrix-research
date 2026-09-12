from support import load_binary, RESULTS
"""Offline ARM64 verification. Usage: python3 verify_tmx.py /path/to/TMXProfiling
Requires unicorn and capstone. No host Mach API calls or app execution.
"""
import sys,json,struct,random,hashlib,re
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R
root=Path(__file__).resolve().parents[1]/'data'
b=load_binary()
assert hashlib.sha256(b).hexdigest()=='ba4ca36d31c84eed793845167062c6280ca5e4a1325259c66a1e27c1fe7b88a6'
patches=json.loads((root/'applied_manifest.json').read_text())
u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.mem_map(0,0x200000);u.mem_write(0,b)
u.mem_map(0x1000000,0x200000)
c=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
regs=[getattr(R,'UC_ARM64_REG_X'+str(i)) for i in range(31)]+[R.UC_ARM64_REG_SP,R.UC_ARM64_REG_NZCV]
rng=random.Random(365);checks=0
for p in patches:
 a=int(p['address'],16);target=int(p['target'],16)
 if p['pattern']=='zero_mask_constant':
  ins=next(c.disasm(b[a-32:a-28],a-32))
  start=a-(32 if ins.mnemonic in ('str','stur') and ins.op_str.startswith('xzr,') else 40)
 elif p['pattern']=='multiply_one':start=a-12
 else:start=a-24
 for trial in range(3):
  values=[rng.getrandbits(64) for _ in regs]
  values[29]=0x1100000;values[31]=0x1101000;values[32]=0
  if p['pattern']=='zero_mask_constant':
   first=next(c.disasm(b[start:start+4],start))
   base=re.search(r'\[(\w+)',first.op_str).group(1)
   if base.startswith('x'):values[int(base[1:])]=0x1100000
  states=[]
  for version in (p['original'],p['replacement']):
   u.mem_write(a,bytes.fromhex(version));u.ctl_remove_cache(start,a+4)
   u.mem_write(0x10ff000,bytes(0x4000))
   for reg,value in zip(regs,values):u.reg_write(reg,value)

   try:u.emu_start(start,target,count=30)
   except Exception:
    print('FAILED',p,hex(start),hex(u.reg_read(R.UC_ARM64_REG_PC)),flush=True);raise
   assert u.reg_read(R.UC_ARM64_REG_PC)==target,(p,'bad branch')
   states.append(([u.reg_read(reg) for reg in regs],bytes(u.mem_read(0x10ff000,0x4000))))
  assert states[0]==states[1],p
  checks+=1
 u.mem_write(a,bytes.fromhex(p['original']));u.ctl_remove_cache(start,a+4)
print('Branch-local equivalence:',checks,'comparisons PASS',flush=True)
u.mem_write(0xa00b0,struct.pack('<Q',0x1000100));u.mem_write(0x1000100,struct.pack('<Q',0x1122334455667788))
u.mem_write(0xa01f8,struct.pack('<Q',0x1000200));u.mem_write(0x1000200,struct.pack('<I',123))
case={}
def hook(u,a,size,user):
 if a==0x92824:
  cnt=u.reg_read(R.UC_ARM64_REG_X3);ports=u.reg_read(R.UC_ARM64_REG_X4)
  case['input_count']=struct.unpack('<I',u.mem_read(cnt,4))[0]
  case['mask']=u.reg_read(R.UC_ARM64_REG_X1)
  u.mem_write(cnt,struct.pack('<I',len(case['ports'])))
  for i,p in enumerate(case['ports']):u.mem_write(ports+4*i,struct.pack('<I',p))
  u.reg_write(R.UC_ARM64_REG_X0,case['error'])
  u.reg_write(R.UC_ARM64_REG_PC,u.reg_read(R.UC_ARM64_REG_LR))
 elif a==0x92224:raise RuntimeError('stack check failed')
u.hook_add(UC_HOOK_CODE,hook,begin=0x92200,end=0x92830)
results=[]
for ports,error in [([],0),([0],0),([0xffffffff],0),([1],0),([0,0xffffffff,1234],0),([1234],5)]:
 case={'ports':ports,'error':error}
 u.reg_write(R.UC_ARM64_REG_SP,0x1101000);u.reg_write(R.UC_ARM64_REG_LR,0x1ff000)
 u.emu_start(0x5e13c,0x1ff000,count=10000)
 assert u.reg_read(R.UC_ARM64_REG_PC)==0x1ff000
 actual=u.reg_read(R.UC_ARM64_REG_X0)&255
 expected=int(error==0 and any(p not in (0,0xffffffff) for p in ports))
 assert actual==expected,(case,actual,expected)
 results.append(dict(case,result=actual))
print('Exception-port predicate:',len(results),'cases PASS',flush=True)
(RESULTS/'all_branches_verification.json').write_text(json.dumps({'binary_sha256':hashlib.sha256(b).hexdigest(),'applied_sites':len(patches),'branch_comparisons':checks,'exception_cases':results,'scope':'Local rewrite equivalence, not whole-program equivalence. Mach API mocked; no claim about live kernel behavior.'},indent=2)+'\n')
