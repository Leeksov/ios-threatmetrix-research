from support import load_binary, RESULTS
"""Offline tests of original TMX ARM64. Requires unicorn; no host Mach calls.
Usage: python3 verify_runtime_signals.py /path/to/TMXProfiling
"""
from pathlib import Path
import sys,struct,json,itertools,hashlib
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R
root=Path(__file__).resolve().parents[1]/'data'
b=load_binary()
assert hashlib.sha256(b).hexdigest()=='ba4ca36d31c84eed793845167062c6280ca5e4a1325259c66a1e27c1fe7b88a6'
u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.mem_map(0,0x200000);u.mem_map(0x1000000,0x200000)
case={};calls=[]
def reset():
 u.mem_write(0,bytes(0x200000));u.mem_write(0x1000000,bytes(0x200000));off=32
 for _ in range(struct.unpack_from('<I',b,16)[0]):
  cmd,size=struct.unpack_from('<II',b,off)
  if cmd==0x19:
   va,vs,fo,fs=struct.unpack_from('<QQQQ',b,off+24)
   if fs:u.mem_write(va,b[fo:fo+fs])
  off+=size
 u.mem_write(0xa00b0,struct.pack('<Q',0x1000100));u.mem_write(0x1000100,struct.pack('<Q',0x1122334455667788))
 u.ctl_remove_cache(0x52b8,0x9202c)
 for i in range(31):u.reg_write(getattr(R,'UC_ARM64_REG_X'+str(i)),0)
 calls.clear()
def hook(u,a,size,user):
 x=[u.reg_read(getattr(R,'UC_ARM64_REG_X'+str(i))) for i in range(6)];calls.append(hex(a))
 if a==0x924b8:u.reg_write(R.UC_ARM64_REG_X0,365)
 elif a==0x9280c:
  u.mem_write(x[2],bytes(648));u.mem_write(x[2]+32,struct.pack('<I',case.get('flags',0)))
  u.reg_write(R.UC_ARM64_REG_X0,case.get('error',0))
 elif a==0x92278:
  assert x[1]==8
  u.mem_write(x[0],struct.pack('<Q',case['random']))
 else:raise RuntimeError('Unmodelled host call: '+hex(a))
 u.reg_write(R.UC_ARM64_REG_PC,u.reg_read(R.UC_ARM64_REG_LR))
u.hook_add(UC_HOOK_CODE,hook,begin=0x9202c,end=0x93000)
def run(addr,*args):
 u.reg_write(R.UC_ARM64_REG_SP,0x1110000);u.reg_write(R.UC_ARM64_REG_LR,0x1ff000)
 for i,value in enumerate(args):u.reg_write(getattr(R,'UC_ARM64_REG_X'+str(i)),value)
 u.emu_start(addr,0x1ff000,count=20000000)
 assert u.reg_read(R.UC_ARM64_REG_PC)==0x1ff000, 'Instruction limit reached'
 return u.reg_read(R.UC_ARM64_REG_X0)
slots=[0x13e590,0x13e578,0x13e558,0x13e4f0,0x13e520,0x13e4a8,0x13e598,0x13e640,0x13e5c8,0x13e588]
emitters=[0x79544,0x578d4,0x732c8,0x3aec8,0x5e3b0,0x28558,0x3c714,0x7eb24,0x7beb4,0x8a388]
result={}
for i,(emitter,slot) in enumerate(zip(emitters,slots),1):
 reset();run(emitter)
 assert struct.unpack('<Q',u.mem_read(slot,8))[0]==i
 assert run(0x17efc)==1
reset();assert run(0x17efc)==0
result['atomic_emitters']=10;result['aggregator_cases']=11
reset();run(0x27640)
actual=bytes(u.mem_read(0xefd50,28));expected=bytes(x^b[0xb00f4+i%128] for i,x in enumerate(b[0xefd50:0xefd50+28]));assert actual==expected
result['initializer']=actual.decode().rstrip('\0')
checks=[]
for flags,error in [(0,0),(0x800,0),(0x800,5)]:
 reset();case=dict(flags=flags,error=error);v=run(0x32444)
 assert v==int(error==0 and flags&0x800!=0)
 assert all(struct.unpack('<Q',u.mem_read(a,8))[0]==0 for a in slots)
 checks.append(dict(flags=flags,error=error,result=v))
result['debugger']=checks
mutations=[]
for a in [0x1234c,0x5e13c,0x7c5fc]:
 reset();case=dict(flags=0,error=0)
 u.mem_write(a,bytes([b[a]^1]));u.ctl_remove_cache(a,a+4)
 v=run(0x32444)
 assert v==0 and struct.unpack('<Q',u.mem_read(0x13e598,8))[0]==7
 assert run(0x17efc)==1
 mutations.append(dict(changed_address=hex(a),debugger_result=v,guard_mask=7))
result['in_memory_mutations']=mutations
reset();count=0
for seed in [0,1,2,19,20,59,60,(1<<64)-1]:
 for noise in [0,(1<<64)-1,0x123456789abcdef0]:
  for f1,f2,f3 in itertools.product([0,1],repeat=3):
   case={'random':noise};pos=seed%20+21*(seed%3)
   expected=(noise&~((1<<20)|(1<<41)|(1<<pos)))|(f1<<20)|(f2<<41)|(f3<<pos)
   assert run(0x11c84,seed,f1,f2,f3)==expected
   count+=1
result['flag_encoding_cases']=count
result['scope']='Original ARM64, fresh isolated memory. getpid/sysctl/arc4random_buf modelled. No live app/server validation.'
(RESULTS/'runtime_signals_verification.json').write_text(json.dumps(result,indent=2)+'\n')
print('PASS: 10 emitters, 11 aggregator cases, initializer, 3 debugger cases, 3 mutations, 192 encodings')
