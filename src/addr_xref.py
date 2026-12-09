import struct, sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM

TARGET = int(sys.argv[1], 0)
path = r'C:\Users\Admin\AppData\Local\Temp\opencode\ipa_explore\Utilityvhuh_orig'
data = open(path, 'rb').read()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
code = data[0xc70:0x10aa04]

BRANCHES = {'b', 'br', 'blr', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz'}
insns = list(md.disasm(code, 0xc70))
regvals = {}
for idx, insn in enumerate(insns):
    m = insn.mnemonic
    ops = insn.operands
    if m in BRANCHES or m.startswith('b.'):
        regvals = {}
        continue
    if m == 'bl':
        for r in range(0, 19):
            regvals.pop(r, None)
        continue
    if m == 'adrp' and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
        regvals[ops[0].reg] = ops[1].imm
    elif m == 'add' and len(ops) >= 3 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_REG and ops[2].type == ARM64_OP_IMM:
        base = regvals.get(ops[1].reg)
        if base is not None:
            regvals[ops[0].reg] = base + ops[2].imm
    elif m in ('ldr', 'ldur', 'str', 'stur', 'ldrb', 'ldur', 'strb', 'ldrh', 'strh', 'ldrsw') and len(ops) == 2 and ops[1].type == ARM64_OP_MEM:
        mem = ops[1].mem
        base = regvals.get(mem.base)
        if base is not None and base + mem.disp == TARGET:
            print('0x%x %s %s' % (insn.address, m, insn.op_str))
            for j in range(max(0, idx-6), idx):
                p = insns[j]
                print('    0x%x %s %s' % (p.address, p.mnemonic, p.op_str))
    elif m == 'mov' and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_REG:
        regvals[ops[0].reg] = regvals.get(ops[1].reg)
