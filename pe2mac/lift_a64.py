"""Lift a 32-bit or 64-bit x86 PE module to C for arm64, ahead of time. The C is compiled with clang for
arm64-apple-macos.

Discovery of a 32-bit module is the x86-64 rewriter's (rewrite.py): the same recursive descent, relocation candidates
and prologue scan, so both paths see exactly the same code. A 64-bit module is found from its function table (.pdata),
its entry point and exports, and recursive descent from each. Emission:

  * Every basic block becomes one C function `void blk(cpu_t *c)`. Blocks end in a guaranteed tail call to the next
    block (direct branches) or to a64_go (indirect branches, returns), so guest control flow never grows the host
    stack and a guest call is just a push of its return address and a jump.
  * Code addresses stay the ORIGINAL guest addresses everywhere: a call pushes the original return address, vtables
    and callbacks keep their values, and an indirect branch looks its target up in the block map. Nothing is patched.
  * Guest registers are C locals inside a block (loaded at entry, stored at every exit), so the compiler keeps them
    in arm64 registers and drops what a block never changes.
  * Flags are lazy (runtime/arm64/x86cpu.h): an instruction records (op, result, a, b) and a reader asks for one
    condition. op is a constant at the reader in nearly every block, and the compiler folds the read to one compare.
  * 32-bit guest memory is pe2_mem + the 32-bit address (a 4 GB window), so wraparound at 4 GB is the same as on x86.
    A 64-bit program's addresses are host addresses.

What cannot be lifted is not guessed at: an instruction this file does not know becomes a call to a64_unimpl, which
stops the program and names it, and the lift reports every such mnemonic with its count.
"""
import os
import bisect, re, struct
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pe2mac.rewrite import PE, Rewriter, Slim, flow_mn, JCC, LOOPS, UNSUPPORTED  # noqa: E402
from pe2mac.rewrite import flow_mn as _flow_mn  # noqa: E402


def flow_mn(m):
    # 'notrack jmp/call' (CET: MSVC's switch jumps carry it, 354 in curl.exe) is the plain branch; the arm64 lifter
    # left every one of them unlifted, so the first switch statement ended the program
    return _flow_mn(m[8:] if m.startswith('notrack ') else m)
import capstone  # noqa: E402
from capstone import x86_const as X  # noqa: E402

CC = {'o': 0, 'no': 1, 'b': 2, 'ae': 3, 'e': 4, 'ne': 5, 'be': 6, 'a': 7, 's': 8, 'ns': 9, 'p': 10, 'np': 11,
      'l': 12, 'ge': 13, 'le': 14, 'g': 15}
SZ = {1: 0, 2: 1, 4: 2, 8: 3}
MASK = {1: '0xffu', 2: '0xffffu', 4: '0xffffffffu', 8: '~0ull'}
CT = {1: 'uint8_t', 2: 'uint16_t', 4: 'uint32_t', 8: 'uint64_t'}
ST = {1: 'int8_t', 2: 'int16_t', 4: 'int32_t', 8: 'int64_t'}
COND = 'f_cond({cc}, fop, fres, fa, fb, fcf)'
EFL = 'f_all(fop, fres, fa, fb, fcf)'
CF = 'f_cf(fop, fres, fa, fb, fcf)'
SEGS = ('cs', 'ds', 'es', 'ss', 'fs', 'gs')


class Unlifted(Exception):
    pass


def hx(v):
    return f'{v & 0xffffffff:#x}u'


def hx64(v):
    v &= 0xffffffffffffffff
    return f'{v:#x}u' if v <= 0xffffffff else f'{v:#x}ull'


class Reg:
    """a register operand made by hand (the accumulator of mul/div/cmpxchg, string instruction registers)"""
    type = X.X86_OP_REG

    def __init__(self, name, size):
        self.name, self.size = name, size


class XV(Reg):
    """a vector operand given as C: one 128-bit half of a ymm register, or a VEX temporary (lift_a64 AVX)"""
    def __init__(self, c):
        super().__init__('xmmv', 16); self.c = c
        self.reg = ('xv', c)   # equal only for the same C value: a zero idiom (pxor x, x) stays valid


class Imm:
    type = X.X86_OP_IMM
    def __init__(self, v):
        self.imm, self.size = v, 1


class _Disp:
    def __init__(self, m, off):
        self._m, self.disp = m, m.disp + off
    def __getattr__(self, k):
        return getattr(self._m, k)


class MemPart:
    """bytes [off, off + size) of a memory operand: a half of a 256-bit access"""
    type = X.X86_OP_MEM
    def __init__(self, op, off, size):
        self.size, self.mem = size, _Disp(op.mem, off)


# DAISY_A64_TRACE=0x5d9ea7,0x780184c8: the lifted code reports the registers at those instructions (a debugging build)
TRACEPTS = {int(x, 16) for x in os.environ.get('DAISY_A64_TRACE', '').split(',') if x.strip()}

class Lifter:
    def __init__(self, rw, bits=32):
        self.rw, self.pe, self.bits = rw, rw.pe, bits
        self.reg = rw.cs.reg_name
        self.unimpl = defaultdict(list)
        self.vexmiss = 0   # VEX instructions left unlifted: the image then turns AVX off (a64_cpuid)
        self.top = None                  # the start of the block being written, when it loops to itself
        self.xloc = ()                   # the SSE registers the block being written keeps in locals
        self.nolock = False              # writing the plain version of a locked instruction (see insn)
        self.mmx = False                 # the instruction being written uses MMX registers (see insn)
        self.W = bits // 8                               # stack slot and pointer size
        self.T = 'uint32_t' if bits == 32 else 'uint64_t'   # a register value
        self.A = self.T                                  # an address
        if bits == 32:
            self.gpr = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi']
            names = {}
            for r in self.gpr:
                names[r] = (r, 4, False); names[r[1:]] = (r, 2, False)
            for r in ('eax', 'ecx', 'edx', 'ebx'):
                names[r[1] + 'l'] = (r, 1, False); names[r[1] + 'h'] = (r, 1, True)
        else:
            self.gpr = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi'] + [f'r{k}' for k in range(8, 16)]
            names = {}
            for r in self.gpr[:8]:
                names[r] = (r, 8, False); names['e' + r[1:]] = (r, 4, False); names[r[1:]] = (r, 2, False)
            for r in ('rax', 'rcx', 'rdx', 'rbx'):
                names[r[1] + 'l'] = (r, 1, False); names[r[1] + 'h'] = (r, 1, True)
            for r in ('rsp', 'rbp', 'rsi', 'rdi'):
                names[r[1:] + 'l'] = (r, 1, False)
            for k in range(8, 16):
                r = f'r{k}'
                names[r] = (r, 8, False); names[r + 'd'] = (r, 4, False); names[r + 'w'] = (r, 2, False); names[r + 'b'] = (r, 1, False)
        self.names = names
        n = len(self.gpr)
        self.LOAD = (f'{self.T} ' + ', '.join(f'{r} = c->r[{k}]' for k, r in enumerate(self.gpr)) +
                     '; greg_t fres = c->fres, fa = c->fa, fb = c->fb; uint32_t fop = c->fop, fcf = c->fcf; '
                     'uint8_t *const M = ' + ('pe2_mem' if bits == 32 else '0') + '; (void)M;')
        self.SYNC = self.SYNC0 = (' '.join(f'c->r[{k}] = {r};' for k, r in enumerate(self.gpr)) +
                     ' c->fop = fop; c->fres = fres; c->fa = fa; c->fb = fb; c->fcf = fcf;')
        self.RELOAD = self.RELOAD0 = (' '.join(f'{r} = c->r[{k}];' for k, r in enumerate(self.gpr)) +
                       ' fop = c->fop; fres = c->fres; fa = c->fa; fb = c->fb; fcf = c->fcf;')
        assert n in (8, 16)
        # precise state at a memory access (64-bit): before each instruction that can fault on memory, the registers
        # changed since the last such point and the instruction's address are stored in cpu_t, so a fault there
        # becomes a Windows access violation with the exact context (w64/a64glue.c on_fault). DAISY_A64_PRECISE=0
        # leaves it out (faults then stop the program, as before).
        self.precise = bits == 64 and os.environ.get('DAISY_A64_PRECISE', '1') != '0'
        # DAISY_A64_UNALIGNED=0: no misaligned fallback for locked instructions (only for checking that it is needed)
        self.unaligned = os.environ.get('DAISY_A64_UNALIGNED', '1') != '0'
        self.reg_index = {r: k for k, r in enumerate(self.gpr)}
        # register names used by the implicit-operand instructions
        a = self.gpr
        self.AX, self.CX, self.DX, self.SP, self.SI, self.DI, self.BP, self.BX = a[0], a[1], a[2], a[4], a[6], a[7], a[5], a[3]

    def acc(self, size, which='a'):
        """the accumulator (or edx/rdx with which='d') at an operand size, as a register operand"""
        nm = {('a', 1): 'al', ('a', 2): 'ax', ('a', 4): 'eax', ('a', 8): 'rax',
              ('d', 1): 'dl', ('d', 2): 'dx', ('d', 4): 'edx', ('d', 8): 'rdx'}[(which, size)]
        return Reg(nm, size)

    # ---------- block structure ----------
    def leaders(self):
        """block starts: every address the map needs (entries, return sites) and every branch target or join"""
        ins, pe = self.rw.insns, self.pe
        L = {r for r in self.rw.entries if r in ins}
        for rva, i in ins.items():
            m = flow_mn(i.mnemonic)
            nxt = rva + i.size
            if m in JCC or m in LOOPS or m in ('jecxz', 'jrcxz', 'jmp', 'call'):
                op = i.operands[0]
                if op.type == X.X86_OP_IMM and op.imm - pe.base in ins:
                    L.add(op.imm - pe.base)
                if m != 'jmp' and nxt in ins:
                    L.add(nxt)                # a call's return site, a conditional branch's fall-through
            elif m in ('ret', 'int3', 'hlt', 'ud2') and nxt in ins:
                L.add(nxt)
        # an instruction whose predecessor by address does not fall into it starts a block
        prev_end = None
        for rva in sorted(ins):
            if prev_end != rva:
                L.add(rva)
            i = ins[rva]
            prev_end = rva + i.size if flow_mn(i.mnemonic) not in ('ret', 'jmp') else None
        return L

    def B(self, rva):
        return f'{self.prefix}_B{rva + self.pe.base:08x}'

    # ---------- operands ----------
    def rname(self, op):
        return op.name if isinstance(op, Reg) else self.reg(op.reg)

    def ea(self, op, lea=False, insn=None):
        m = op.mem
        parts = []
        insn = insn or self.cur
        if m.base == X.X86_REG_RIP:
            return hx64(insn.address + insn.size + m.disp)
        if m.base:
            parts.append(self.areg(self.reg(m.base)))
        if m.index:
            ix = self.areg(self.reg(m.index))
            parts.append(f'{ix} * {m.scale}u' if m.scale != 1 else ix)
        mv = getattr(self.rw, 'moved', None)
        if mv and parts and abs(m.disp) >= 0x10000:
            # an image address beside an index register (Disc64.rebase), whole (leaq 0x62b920(%r11)) or split between
            # the constant and the index (leaq 0x39c120(%r11), the sum lands in .bss) - or a large struct offset
            # beside a pointer (a 75 MB .bss puts offsets like 0x11cdc60 inside the image's range). Every pointer on
            # arm64 sits above 4 GB, so the values decide: registers below 4 GB whose sum lands in the image move
            rs = ' + '.join(parts)
            parts.append(f'({hx64(m.disp)} + ((uint64_t)({rs}) + 0x100000000ull < 0x200000000ull && '
                         f'(uint64_t)({rs}) + {hx64(m.disp)} - {hx64(mv[0] - 0x1000)} < {hx64(mv[1] - mv[0] + 0x1000)} ? {hx64(mv[2])} : 0))')
        elif m.disp or not parts:
            parts.append(hx(m.disp) if self.bits == 32 else hx64(m.disp))
        seg = m.segment
        if not lea and seg == (X.X86_REG_FS if self.bits == 32 else X.X86_REG_GS):
            segbase = 'c->fsbase'
        elif not lea and seg in (X.X86_REG_FS, X.X86_REG_GS):
            raise Unlifted(f'{self.reg(seg)}: segment')
        else:
            segbase = None
        s = ' + '.join(parts)
        if self.bits == 64 and insn.prefix[3] == 0x67:
            # 32-bit addressing in 64-bit code: the OFFSET wraps at 4 GB, the segment base is then added in full.
            # Truncating the sum instead turned winpthread's `mov rax, gs:[eax]` (eax = 0x30, the TEB's self pointer)
            # into a read of the TEB address's low half (Chocolate Doom on arm64 died there with no message).
            s = f'(uint64_t)(uint32_t)({s})'
            return f'({s} + {segbase})' if segbase else s
        if segbase: s += ' + ' + segbase
        return f'({self.A})({s})'

    def areg(self, name):
        """an address register: a full register, or (32-bit addressing in 64-bit code) its low half"""
        if name in self.gpr:
            return name
        if self.bits == 64 and name in self.names and self.names[name][1] == 4:
            return f'(uint32_t){self.names[name][0]}'
        raise Unlifted(f'address register {name}')

    def rd(self, op, size=None):
        """C expression for an integer operand's value (unsigned, zero-extended)"""
        size = size or op.size
        if op.type == X.X86_OP_REG:
            n = self.rname(op)
            if n not in self.names:
                raise Unlifted(f'register {n}')
            base, s, hi = self.names[n]
            if hi: return f'(({base} >> 8) & 0xffu)'
            if s == self.W: return base
            if s == 4: return f'(uint32_t){base}'
            return f'({base} & {MASK[s]})'
        if op.type == X.X86_OP_IMM:
            v = op.imm & {1: 0xff, 2: 0xffff, 4: 0xffffffff, 8: 0xffffffffffffffff}[size]
            mv = getattr(self.rw, 'moved', None)
            if mv and size == 8 and self.cur.mnemonic in ('add', 'mov', 'push') and mv[0] <= v < mv[1] \
                    and any(a0 <= v - (mv[0] - 0x1000) < a1 for a0, a1 in mv[3]):
                # a 64-bit image address made by arithmetic, inside data the file holds (Disc64.rebase); added to a
                # register, it moves only when that register holds an index, as in ea()
                d0 = self.cur.operands[0]
                if self.cur.mnemonic == 'add' and d0.type == X.X86_OP_REG:
                    r = f'(uint64_t){self.rd(d0, 8)}'
                    return (f'({hx64(v)} + ({r} + 0x100000000ull < 0x200000000ull && {r} + {hx64(v)} - {hx64(mv[0] - 0x1000)} '
                            f'< {hx64(mv[1] - mv[0] + 0x1000)} ? {hx64(mv[2])} : 0))')
                v += mv[2]
            return hx64(v) if size == 8 else hx(v)
        if op.type == X.X86_OP_MEM:
            return f'LD{8 * size}(M, {self.ea(op)})'
        raise Unlifted('operand')

    def wr(self, op, v, ea=None):
        """C statement storing v into an integer operand (ea: an address already computed)"""
        if op.type == X.X86_OP_REG:
            n = self.rname(op)
            if n not in self.names:
                raise Unlifted(f'register {n}')
            base, s, hi = self.names[n]
            T = self.T
            if hi: return f'{base} = ({base} & ~({T})0xff00u) | ((({T})({v})) & 0xffu) << 8;'
            if s == self.W: return f'{base} = ({T})({v});'
            if s == 4: return f'{base} = (uint32_t)({v});'      # a 32-bit write clears the upper half, as on x86-64
            return f'{base} = ({base} & ~({T}){MASK[s]}) | (({T})({v}) & {MASK[s]});'
        if op.type == X.X86_OP_MEM:
            return f'ST{8 * op.size}(M, {ea or self.ea(op)}, ({CT[op.size]})({v}));'
        raise Unlifted('destination')

    def rmw(self, op):
        """(prelude, read expr, writer) for an operand read and then written, its address computed once"""
        if op.type == X.X86_OP_MEM:
            return [f'{self.A} ea = {self.ea(op)};'], f'LD{8 * op.size}(M, ea)', lambda v: self.wr(op, v, 'ea')
        return [], self.rd(op), lambda v: self.wr(op, v)

    def setf(self, kind, size, res, a='0', b='0'):
        return f'fop = FOP({kind}, {SZ[size]}); fres = (greg_t)({res}); fa = (greg_t)({a}); fb = (greg_t)({b});'

    def raw(self, fl):
        return f'fop = FOP(F_RAW, 2); fres = (uint32_t)({fl}); fa = 0; fb = 0;'

    def sx(self, v, size):
        return f'({self.T})(int64_t)({ST[size]})({v})'

    def xr(self, op):
        if isinstance(op, XV): return op.c
        n = self.rname(op)
        if n.startswith('mm') and len(n) == 3: return f'c->mm[{n[2]}]'   # MMX: the low 8 bytes count
        if not n.startswith('xmm'): raise Unlifted(f'register {n}')
        # an SSE register the block keeps in a local (see block); the rest stay in cpu_t
        return f'a64x{n[3:]}' if n in self.xloc else f'c->x[{n[3:]}]'

    def isgpr(self, op):
        return op.type == X.X86_OP_REG and self.rname(op) in self.names

    # ---------- exits ----------
    def gaddr(self, rva):
        return hx64(rva + self.pe.base) if self.bits == 64 else hx(rva + self.pe.base)

    def goto(self, rva):
        if rva == self.top:
            # a branch back to the start of this block (a loop that is one block): the registers and flags stay in
            # locals; going round through cpu_t stored and reloaded all of them on every iteration. The program's
            # memory is read again on each pass, as x86 does: a loop with no call or store in it (Max Payne's sndmfc
            # spins on "cmp [flag], 1; jne" until its sound thread finishes) was otherwise compiled to one read and
            # a spin that never ends
            return ['__asm__ volatile("" ::: "memory"); goto a64top;']
        if rva in self.blocks:
            return [self.SYNC, f'MUSTTAIL return {self.B(rva)}(c);']
        return [f'c->eip = {self.gaddr(rva)};', self.SYNC, 'MUSTTAIL return a64_go(c);']

    def go_ind(self, target):
        return [f'c->eip = {target};', self.SYNC, 'MUSTTAIL return a64_go(c);']

    def push(self, v):
        W = self.W
        return [f'{{ {self.T} pv = {v}; {self.SP} -= {W}; ST{8 * W}(M, {self.SP}, pv); }}']

    def trap(self, rva, kind):
        return [self.SYNC, f'a64_trap(c, {self.gaddr(rva)}, {kind});']

    def locked(self, i):
        return i.prefix[0] == 0xf0 and not self.nolock

    # ---------- one instruction: (lines, ends the block) ----------
    def insn(self, rva, i):
        m = flow_mn(i.mnemonic)
        ops = i.operands
        nxt = rva + i.size
        base = self.pe.base
        self.cur = i
        if m in ('int3', 'hlt', 'int', 'ud2', 'int1', 'into', 'syscall', 'sysenter') or (self.bits == 32 and m in UNSUPPORTED):
            return self.trap(rva, 0), True
        if self.bits == 32 and i.prefix[3] == 0x67:
            raise Unlifted('16-bit addressing')
        W, SP, CX = self.W, self.SP, self.CX
        # control flow
        if m in JCC or m in ('jecxz', 'jrcxz') or m in LOOPS:
            t = ops[0].imm - base
            if t not in self.rw.insns:
                return self.trap(rva, 1), True
            cx = CX if m != 'jecxz' or self.bits == 32 else '(uint32_t)' + CX
            if m in ('jecxz', 'jrcxz'): cond = f'{cx} == 0'
            elif m == 'loop': cond = f'--{CX} != 0'
            elif m == 'loope': cond = f'--{CX} != 0 && f_zf(fop, fres)'
            elif m == 'loopne': cond = f'--{CX} != 0 && !f_zf(fop, fres)'
            else: cond = COND.format(cc=CC[m[1:]])
            return [f'if ({cond}) {{'] + self.goto(t) + ['}'] + self.goto(nxt), True
        if m == 'jmp':
            if ops[0].type == X.X86_OP_IMM:
                t = ops[0].imm - base
                if t not in self.rw.insns:
                    return self.trap(rva, 1), True
                return self.goto(t), True
            if ops[0].type == X.X86_OP_MEM and ops[0].size in (6, 10):
                return self.trap(rva, 2), True
            return self.go_ind(self.rd(ops[0], W)), True
        if m == 'call':
            if ops[0].type == X.X86_OP_IMM:
                t = ops[0].imm - base
                if t not in self.rw.insns and t not in self.rw.import_targets:
                    return self.trap(rva, 1), True
                return self.push(self.gaddr(nxt)) + self.goto(t), True
            if ops[0].type == X.X86_OP_MEM and ops[0].size in (6, 10):
                return self.trap(rva, 2), True
            # the target is read before the stack pointer moves ("call [esp + 4]" reads the old one)
            return [f'{{ {self.T} t = {self.rd(ops[0], W)};'] + self.push(self.gaddr(nxt)) + self.go_ind('t') + ['}'], True
        if m == 'ret':
            n = ops[0].imm if ops else 0
            return [f'{{ {self.T} t = LD{8 * W}(M, {SP}); {SP} += {W + n}u;'] + self.go_ind('t') + ['}'], True
        # capstone names a locked instruction "lock add" (and "xacquire lock add" with an HLE hint, which only
        # hints): the handler is the plain one, which reads the prefix itself to make the access atomic
        for pre in ('xacquire ', 'xrelease ', 'lock '):
            if m.startswith(pre): m = m[len(pre):]
        h = getattr(self, 'i_' + m.replace(' ', '_'), None)
        if h is None:
            raise Unlifted(m)
        # an MMX instruction: the SSE handlers run on its 64-bit registers (low half of an xmm_t, see xr), with
        # 8-byte memory operands and the half-crossing ones (unpack high, pack, pmovmskb) narrowed
        self.mmx = any(op.type == X.X86_OP_REG and self.rname(op).startswith('mm') for op in ops)
        out = h(i, ops)
        if out is None:
            raise Unlifted(m)
        mo = next((op for op in ops if op.type == X.X86_OP_MEM), None)
        if self.unaligned and mo is not None and mo.size in (2, 4, 8) and m in ATOMIC_RMW and (i.prefix[0] == 0xf0 or m in ('xchg', 'cmpxchg8b')):
            # x86 makes a locked access to any address atomic; an arm64 atomic that crosses a 16-byte boundary faults.
            # A misaligned address takes the same operation done plainly under one global lock instead.
            self.nolock = True
            try:
                plain = h(i, ops)
            finally:
                self.nolock = False
            out = [f'if (__builtin_expect(({self.A})({self.ea(mo)}) & {mo.size - 1}u, 0)) {{ a64_ulock();'] + plain + \
                  ['a64_uunlock(); } else {'] + out + ['}']
        return out, False

    # ---------- integer ----------
    def i_nop(self, i, o): return []
    i_pause = i_fwait = i_wait = i_lfence = i_prefetchnta = i_prefetcht0 = i_prefetcht1 = i_prefetcht2 = i_prefetchw = i_nop
    i_prefetch = i_endbr32 = i_endbr64 = i_fnop = i_nop
    def i_mfence(self, i, o): return ['__atomic_thread_fence(__ATOMIC_SEQ_CST);']
    i_sfence = i_mfence

    def i_mov(self, i, o):
        if o[0].type == X.X86_OP_REG and self.rname(o[0]) in SEGS:
            return []                         # loading a segment register: flat memory, nothing to do
        if o[1].type == X.X86_OP_REG and self.rname(o[1]) in SEGS:
            sel = ({'cs': 0x1b, 'ds': 0x23, 'es': 0x23, 'ss': 0x23, 'fs': 0x3b, 'gs': 0} if self.bits == 32 else
                   {'cs': 0x33, 'ds': 0x2b, 'es': 0x2b, 'ss': 0x2b, 'fs': 0x53, 'gs': 0x2b})[self.rname(o[1])]
            return [self.wr(o[0], hx(sel))]   # the selectors a Windows program sees
        return [self.wr(o[0], self.rd(o[1], o[0].size))]
    i_movabs = i_mov

    def i_movzx(self, i, o): return [self.wr(o[0], self.rd(o[1]))]
    def i_movsx(self, i, o): return [self.wr(o[0], self.sx(self.rd(o[1]), o[1].size))]
    i_movsxd = i_movsx
    def i_lea(self, i, o): return [self.wr(o[0], self.ea(o[1], lea=True))]
    def i_movbe(self, i, o): return [self.wr(o[0], f'__builtin_bswap{8 * o[0].size}({self.rd(o[1])})')]

    def i_xchg(self, i, o):
        if o[0].type == X.X86_OP_MEM or o[1].type == X.X86_OP_MEM:
            mo, ro = (o[0], o[1]) if o[0].type == X.X86_OP_MEM else (o[1], o[0])
            t = CT[mo.size]
            if self.nolock:
                return [f'{{ {self.A} ea = {self.ea(mo)}; {t} v = ({t})LD{8 * mo.size}(M, ea); ST{8 * mo.size}(M, ea, ({t}){self.rd(ro)});',
                        self.wr(ro, 'v'), '}']
            return [f'{{ {self.A} ea = {self.ea(mo)}; {t} v = __atomic_exchange_n(({t} *)MEM(ea), ({t}){self.rd(ro)}, __ATOMIC_SEQ_CST);',
                    self.wr(ro, 'v'), '}']
        if o[0].type == X.X86_OP_REG and o[1].type == X.X86_OP_REG and o[0].reg == o[1].reg and o[0].size != 4:
            return []                         # xchg ax, ax (16-bit nop); "xchg eax, eax" still clears the upper half
        return [f'{{ {self.T} a = {self.rd(o[0])}, b = {self.rd(o[1])};', self.wr(o[0], 'b'), self.wr(o[1], 'a'), '}']

    def alu(self, i, o, kind, expr, store=True, carry=False):
        s, T = o[0].size, self.T
        pre, a, w = self.rmw(o[0]) if store else ([], self.rd(o[0]), None)
        b = self.rd(o[1], s)
        lock = self.locked(i) and o[0].type == X.X86_OP_MEM
        out = ['{'] + pre + [f'{T} b = {b};']
        if carry:
            out.append(f'uint32_t ci = {CF};')
        if lock and not carry and kind in ('F_ADD', 'F_SUB', 'F_LOGIC'):
            fn = {'+': 'add', '-': 'sub', '&': 'and', '|': 'or', '^': 'xor'}[expr]
            out.append(f'{T} a = __atomic_fetch_{fn}(({CT[s]} *)MEM(ea), ({CT[s]})b, __ATOMIC_SEQ_CST); {T} r = a {expr} b;')
        elif lock and carry:
            ct, op = CT[s], ('+ ci' if expr == '+' else '- ci')
            out.append(f'{ct} old = __atomic_load_n(({ct} *)MEM(ea), __ATOMIC_SEQ_CST), nw; '
                       f'do nw = ({ct})(old {expr} ({ct})b {op}); while (!__atomic_compare_exchange_n(({ct} *)MEM(ea), &old, nw, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)); '
                       f'{T} a = old; {T} r = a {expr} b {op};')
        else:
            out.append(f'{T} a = {a}; {T} r = a {expr} b' + (' + ci' if carry and expr == '+' else ' - ci' if carry else '') + ';')
            if store:
                out.append(w('r'))
        out.append(self.setf(kind, s, 'r', 'a', 'b'))
        if carry:
            out.append('fcf = ci;')
        out.append('}')
        return out

    def i_add(self, i, o): return self.alu(i, o, 'F_ADD', '+')
    def i_sub(self, i, o): return self.alu(i, o, 'F_SUB', '-')
    def i_and(self, i, o): return self.alu(i, o, 'F_LOGIC', '&')
    def i_or(self, i, o): return self.alu(i, o, 'F_LOGIC', '|')
    def i_xor(self, i, o):
        if o[0].type == X.X86_OP_REG and o[1].type == X.X86_OP_REG and o[0].reg == o[1].reg:
            return [self.wr(o[0], '0'), self.setf('F_LOGIC', o[0].size, '0')]
        return self.alu(i, o, 'F_LOGIC', '^')
    def i_cmp(self, i, o): return self.alu(i, o, 'F_SUB', '-', store=False)
    def i_test(self, i, o): return self.alu(i, o, 'F_LOGIC', '&', store=False)
    def i_adc(self, i, o): return self.alu(i, o, 'F_ADC', '+', carry=True)
    def i_sbb(self, i, o): return self.alu(i, o, 'F_SBB', '-', carry=True)

    def incdec(self, i, o, kind, d):
        s, T = o[0].size, self.T
        pre, a, w = self.rmw(o[0])
        out = ['{'] + pre + [f'fcf = {CF};']
        if self.locked(i) and o[0].type == X.X86_OP_MEM:
            out.append(f'{T} r = ({T})__atomic_{"add" if d > 0 else "sub"}_fetch(({CT[s]} *)MEM(ea), 1, __ATOMIC_SEQ_CST);')
        else:
            out += [f'{T} r = {a} {"+" if d > 0 else "-"} 1u;', w('r')]
        return out + [f'fop = FOP({kind}, {SZ[s]}); fres = r; fa = 0; fb = 0; }}']

    def i_inc(self, i, o): return self.incdec(i, o, 'F_INC', 1)
    def i_dec(self, i, o): return self.incdec(i, o, 'F_DEC', -1)

    def i_neg(self, i, o):
        pre, a, w = self.rmw(o[0])
        if self.locked(i) and o[0].type == X.X86_OP_MEM:
            ct = CT[o[0].size]
            return ['{'] + pre + [f'{ct} old = __atomic_load_n(({ct} *)MEM(ea), __ATOMIC_SEQ_CST); '
                                  f'while (!__atomic_compare_exchange_n(({ct} *)MEM(ea), &old, ({ct})(0u - old), 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)); '
                                  f'{self.T} b = old; {self.T} r = 0u - b;', self.setf('F_SUB', o[0].size, 'r', '0', 'b'), '}']
        return ['{'] + pre + [f'{self.T} b = {a}; {self.T} r = 0u - b;', w('r'), self.setf('F_SUB', o[0].size, 'r', '0', 'b'), '}']

    def i_not(self, i, o):
        pre, a, w = self.rmw(o[0])
        if self.locked(i) and o[0].type == X.X86_OP_MEM:
            ct = CT[o[0].size]
            return ['{'] + pre + [f'__atomic_fetch_xor(({ct} *)MEM(ea), ({ct})~0ull, __ATOMIC_SEQ_CST);', '}']
        return ['{'] + pre + [w(f'~{a}'), '}']

    def i_mul(self, i, o):
        s, b = o[0].size, self.rd(o[0])
        A, D = self.acc(s), self.acc(s, 'd')
        if s == 8:
            return [f'{{ unsigned __int128 p = (unsigned __int128){self.rd(A)} * {b};', self.wr(A, '(uint64_t)p'), self.wr(D, '(uint64_t)(p >> 64)'),
                    self.setf('F_MUL', 8, '(uint64_t)p', '0', '(uint64_t)(p >> 64) != 0'), '}']
        if s == 4:
            return [f'{{ uint64_t p = (uint64_t){self.rd(A)} * {b};', self.wr(A, '(uint32_t)p'), self.wr(D, '(uint32_t)(p >> 32)'),
                    self.setf('F_MUL', 4, '(uint32_t)p', '0', '(p >> 32) != 0'), '}']
        if s == 2:
            return [f'{{ uint32_t p = {self.rd(A)} * {b};', self.wr(A, 'p'), self.wr(D, 'p >> 16'), self.setf('F_MUL', 2, 'p', '0', '(p >> 16) != 0'), '}']
        return [f'{{ uint32_t p = {self.rd(A)} * {b};', self.wr(self.acc(2), 'p'), self.setf('F_MUL', 1, 'p', '0', '(p >> 8) != 0'), '}']

    def i_imul(self, i, o):
        if len(o) == 1:
            s, b = o[0].size, self.rd(o[0])
            A, D = self.acc(s), self.acc(s, 'd')
            if s == 8:
                return [f'{{ __int128 p = (__int128)(int64_t){self.rd(A)} * (int64_t){b};', self.wr(A, '(uint64_t)p'), self.wr(D, '(uint64_t)((unsigned __int128)p >> 64)'),
                        self.setf('F_MUL', 8, '(uint64_t)p', '0', 'p != (int64_t)p'), '}']
            if s == 4:
                return [f'{{ int64_t p = (int64_t)(int32_t){self.rd(A)} * (int32_t){b};', self.wr(A, '(uint32_t)p'), self.wr(D, '(uint32_t)((uint64_t)p >> 32)'),
                        self.setf('F_MUL', 4, '(uint32_t)p', '0', 'p != (int32_t)p'), '}']
            if s == 2:
                return [f'{{ int32_t p = (int16_t){self.rd(A)} * (int16_t){b};', self.wr(A, 'p'), self.wr(D, '(uint32_t)p >> 16'), self.setf('F_MUL', 2, 'p', '0', 'p != (int16_t)p'), '}']
            return [f'{{ int32_t p = (int8_t){self.rd(A)} * (int8_t){b};', self.wr(self.acc(2), 'p'), self.setf('F_MUL', 1, 'p', '0', 'p != (int8_t)p'), '}']
        s = o[0].size
        a, b = (self.rd(o[0]), self.rd(o[1], s)) if len(o) == 2 else (self.rd(o[1]), self.rd(o[2], s))
        if s == 8:
            return [f'{{ __int128 p = (__int128)(int64_t){a} * (int64_t){b};', self.wr(o[0], '(uint64_t)p'), self.setf('F_MUL', 8, '(uint64_t)p', '0', 'p != (int64_t)p'), '}']
        return [f'{{ int64_t p = (int64_t)({ST[s]}){a} * ({ST[s]}){b};', self.wr(o[0], 'p'), self.setf('F_MUL', s, 'p', '0', f'p != ({ST[s]})p'), '}']

    def divtrap(self, i):
        return f'{{ {self.SYNC} a64_trap(c, {hx64(i.address)}, 3); }}'

    def i_div(self, i, o):
        s, d = o[0].size, self.rd(o[0])
        A, D, trap = self.acc(s), self.acc(s, 'd'), self.divtrap(i)
        if s == 8:
            return [f'{{ uint64_t d = {d}; unsigned __int128 n = (unsigned __int128){self.rd(D)} << 64 | {self.rd(A)}; if (!d || n / d > ~0ull) {trap}',
                    self.wr(A, '(uint64_t)(n / d)'), self.wr(D, '(uint64_t)(n % d)'), '}']
        if s == 4:
            return [f'{{ uint32_t d = {d}; uint64_t n = (uint64_t){self.rd(D)} << 32 | {self.rd(A)}; if (!d || n / d > 0xffffffffu) {trap}',
                    self.wr(A, '(uint32_t)(n / d)'), self.wr(D, '(uint32_t)(n % d)'), '}']
        if s == 2:
            return [f'{{ uint32_t d = {d}; uint32_t n = {self.rd(D)} << 16 | {self.rd(A)}; if (!d || n / d > 0xffffu) {trap}',
                    self.wr(A, 'n / d'), self.wr(D, 'n % d'), '}']
        return [f'{{ uint32_t d = {d}; uint32_t n = {self.rd(self.acc(2))}; if (!d || n / d > 0xffu) {trap}', self.wr(self.acc(2), '(n % d) << 8 | (n / d)'), '}']

    def i_idiv(self, i, o):
        s, d = o[0].size, self.rd(o[0])
        A, D, trap = self.acc(s), self.acc(s, 'd'), self.divtrap(i)
        if s == 8:
            return [f'{{ __int128 d = (int64_t){d}; __int128 n = (__int128)((unsigned __int128){self.rd(D)} << 64 | {self.rd(A)}); if (!d) {trap} if (d == -1 && n == -(__int128)1 << 63) {trap}',
                    f'__int128 q = n / d; if (q != (int64_t)q) {trap}', self.wr(A, '(uint64_t)q'), self.wr(D, '(uint64_t)(n % d)'), '}']
        if s == 4:
            return [f'{{ int64_t d = (int32_t){d}; int64_t n = (int64_t)((uint64_t){self.rd(D)} << 32 | {self.rd(A)}); if (!d || (n == INT64_MIN && d == -1)) {trap}',
                    f'int64_t q = n / d; if (q != (int32_t)q) {trap}', self.wr(A, '(uint32_t)q'), self.wr(D, '(uint32_t)(n % d)'), '}']
        if s == 2:
            return [f'{{ int32_t d = (int16_t){d}; int32_t n = (int32_t)({self.rd(D)} << 16 | {self.rd(A)}); if (!d) {trap} int32_t q = n / d; if (q != (int16_t)q) {trap}',
                    self.wr(A, 'q'), self.wr(D, 'n % d'), '}']
        return [f'{{ int32_t d = (int8_t){d}; int32_t n = (int16_t){self.rd(self.acc(2))}; if (!d) {trap} int32_t q = n / d; if (q != (int8_t)q) {trap}',
                self.wr(self.acc(2), '((uint32_t)(n % d) & 0xff) << 8 | ((uint32_t)q & 0xff)'), '}']

    def zx_else(self, op, s):
        """a shift or rotate whose masked count is 0 changes nothing, except that on x86-64 a 32-bit register
        destination is still written, which clears its upper half"""
        if self.bits == 64 and s == 4 and op.type == X.X86_OP_REG:
            return f'}} else {{ {self.wr(op, self.rd(op))} }}'
        return '}'

    def count(self, o, s):
        """shift count, masked as x86 does: 63 for 64-bit operands, 31 for the rest"""
        cnt = '1u' if len(o) == 1 else self.rd(o[1], 1) if o[1].type != X.X86_OP_IMM else hx(o[1].imm & 0xff)
        return f'({cnt}) & {63 if s == 8 else 31}u'

    def shift(self, i, o, kind):
        s, T = o[0].size, self.T
        pre, a, w = self.rmw(o[0])
        if kind == 'F_SHL': e = '(a << n)'
        elif kind == 'F_SHR': e = 'a >> n'
        else: e = f'({T})((int64_t)({ST[s]})a >> n)'
        body = [f'{T} a = {a} & {MASK[s]}; {T} r = {e};', w('r'), self.setf(kind, s, 'r', 'a', 'n')]
        return ['{'] + pre + [f'uint32_t n = {self.count(o, s)}; if (n) {{'] + body + [self.zx_else(o[0], s), '}']

    def i_shl(self, i, o): return self.shift(i, o, 'F_SHL')
    i_sal = i_shl
    def i_shr(self, i, o): return self.shift(i, o, 'F_SHR')
    def i_sar(self, i, o): return self.shift(i, o, 'F_SAR')

    def rot(self, i, o, left, through):
        s, bits, T = o[0].size, 8 * o[0].size, self.T
        pre, a, w = self.rmw(o[0])
        msb = f'(uint32_t)((r >> {bits - 1}) & 1u)'
        if not through:
            nn = f'n % {bits}u' if bits < 32 else 'n'
            e = f'(a << k | a >> ({bits}u - k)) & {MASK[s]}' if left else f'(a >> k | a << ({bits}u - k)) & {MASK[s]}'
            cf = '(uint32_t)(r & 1u)' if left else msb
            of = f'({msb}) ^ (uint32_t)(r & 1u)' if left else f'(({msb}) ^ (uint32_t)((r >> {bits - 2}) & 1u))'
            body = [f'{T} a = {a} & {MASK[s]}; uint32_t k = {nn}; {T} r = k ? {e} : a;', w('r'),
                    f'uint32_t fl = {EFL}; fl = (fl & ~(FL_CF | FL_OF)) | ({cf}) | ({of}) << 11;', self.raw('fl')]
        else:
            step = (f'uint32_t o = (uint32_t)((r >> {bits - 1}) & 1u); r = ((r << 1) | cf) & {MASK[s]}; cf = o;' if left else
                    f'uint32_t o = (uint32_t)(r & 1u); r = (r >> 1) | (({T})cf << {bits - 1}); cf = o;')
            nn = f'n % {bits + 1}u' if bits < 32 else 'n'
            body = [f'{T} r = {a} & {MASK[s]}; uint32_t cf = {CF}; for (uint32_t k = {nn}; k; k--) {{ {step} }}', w('r')]
            # OF (defined for a count of 1): rcl, the new top bit xor CF; rcr, the top two bits of the result
            of = f'(({msb}) ^ cf)' if left else f'(({msb}) ^ (uint32_t)((r >> {bits - 2}) & 1u))'
            body += [f'uint32_t fl = {EFL}; fl = (fl & ~(FL_CF | FL_OF)) | cf | ({of} << 11);', self.raw('fl')]
        return ['{'] + pre + [f'uint32_t n = {self.count(o, s)}; if (n) {{'] + body + [self.zx_else(o[0], s), '}']

    def i_rol(self, i, o): return self.rot(i, o, True, False)
    def i_ror(self, i, o): return self.rot(i, o, False, False)
    def i_rcl(self, i, o): return self.rot(i, o, True, True)
    def i_rcr(self, i, o): return self.rot(i, o, False, True)

    def dshift(self, i, o, left):
        s, bits, T = o[0].size, 8 * o[0].size, self.T
        pre, a, w = self.rmw(o[0])
        b = self.rd(o[1])
        cnt = self.rd(o[2], 1) if o[2].type != X.X86_OP_IMM else hx(o[2].imm & 0xff)
        if bits == 64:
            e = '(a << n) | (b >> (64 - n))' if left else '(a >> n) | (b << (64 - n))'
        elif bits == 32:
            e = '(uint32_t)((((uint64_t)a << 32 | b) << n) >> 32)' if left else '(uint32_t)(((uint64_t)b << 32 | a) >> n)'
        else:
            e = '(uint32_t)((((uint64_t)a << 16 | b) << n) >> 16)' if left else '(uint32_t)(((uint64_t)b << 16 | a) >> n)'
        return ['{'] + pre + [f'uint32_t n = ({cnt}) & {63 if s == 8 else 31}u; if (n) {{ {T} a = {a}, b = {b}; {T} r = {e};', w('r'),
                              self.setf('F_SHL' if left else 'F_SHR', s, 'r', 'a', 'n'), self.zx_else(o[0], s), '}']

    def i_shld(self, i, o): return self.dshift(i, o, True)
    def i_shrd(self, i, o): return self.dshift(i, o, False)

    def bitop(self, i, o, how):
        s, T = o[0].size, self.T
        one = '1ull' if s == 8 else '1u'
        if o[0].type == X.X86_OP_MEM:
            if o[1].type == X.X86_OP_IMM:
                pre = [f'{self.A} ea = {self.ea(o[0])}; uint32_t k = {hx(o[1].imm & (8 * s - 1))};']
            else:   # a register bit offset addresses memory beyond the operand
                pre = [f'int64_t off = (int64_t)({ST[s]}){self.rd(o[1])}; {self.A} ea = {self.ea(o[0])} + ({self.A})((off >> {3 + SZ[s]}) * {s}); uint32_t k = (uint32_t)off & {8 * s - 1}u;']
            a, w = f'LD{8 * s}(M, ea)', (lambda v: self.wr(o[0], v, 'ea'))
        else:
            pre = [f'uint32_t k = (uint32_t){self.rd(o[1])} & {8 * s - 1}u;']
            a, w = self.rd(o[0]), (lambda v: self.wr(o[0], v))
        if how and self.locked(i) and o[0].type == X.X86_OP_MEM:
            ct, fn = CT[s], {'s': 'or', 'r': 'and', 'c': 'xor'}[how]
            v = f'~({ct})({one} << k)' if how == 'r' else f'({ct})({one} << k)'
            return ['{'] + pre + [f'{T} a = __atomic_fetch_{fn}(({ct} *)MEM(ea), {v}, __ATOMIC_SEQ_CST); uint32_t bit = (uint32_t)(a >> k) & 1u;',
                                  f'uint32_t fl = ({EFL} & ~FL_CF) | bit;', self.raw('fl'), '}']
        out = ['{'] + pre + [f'{T} a = {a}; uint32_t bit = (uint32_t)(a >> k) & 1u;']
        if how == 's': out.append(w(f'a | ({one} << k)'))
        if how == 'r': out.append(w(f'a & ~({one} << k)'))
        if how == 'c': out.append(w(f'a ^ ({one} << k)'))
        return out + [f'uint32_t fl = ({EFL} & ~FL_CF) | bit;', self.raw('fl'), '}']

    def i_bt(self, i, o): return self.bitop(i, o, '')
    def i_bts(self, i, o): return self.bitop(i, o, 's')
    def i_btr(self, i, o): return self.bitop(i, o, 'r')
    def i_btc(self, i, o): return self.bitop(i, o, 'c')

    def i_bsf(self, i, o):
        ll = 'll' if o[0].size == 8 else ''
        return [f'{{ {self.T} v = {self.rd(o[1])}; if (v) {{', self.wr(o[0], f'__builtin_ctz{ll}(v)'), '}', self.setf('F_LOGIC', o[0].size, 'v'), '}']

    def i_bsr(self, i, o):
        ll, top = ('ll', 63) if o[0].size == 8 else ('', 31)
        return [f'{{ {self.T} v = {self.rd(o[1])}; if (v) {{', self.wr(o[0], f'{top} - __builtin_clz{ll}(v)'), '}', self.setf('F_LOGIC', o[0].size, 'v'), '}']

    def i_tzcnt(self, i, o):
        s = o[0].size; ll = 'll' if s == 8 else ''
        return [f'{{ {self.T} v = {self.rd(o[1])}; uint32_t r = v ? (uint32_t)__builtin_ctz{ll}(v) : {8 * s}u;', self.wr(o[0], 'r'),
                self.raw('(v == 0 ? FL_CF : 0) | (r == 0 ? FL_ZF : 0)'), '}']

    def i_lzcnt(self, i, o):
        s = o[0].size; ll = 'll' if s == 8 else ''
        sub = 0 if s == 8 else 32 - 8 * s
        return [f'{{ {self.T} v = {self.rd(o[1])}; uint32_t r = v ? (uint32_t)__builtin_clz{ll}(v) - {sub}u : {8 * s}u;', self.wr(o[0], 'r'),
                self.raw('(v == 0 ? FL_CF : 0) | (r == 0 ? FL_ZF : 0)'), '}']

    def i_popcnt(self, i, o):
        ll = 'll' if o[0].size == 8 else ''
        return [f'{{ {self.T} v = {self.rd(o[1])};', self.wr(o[0], f'__builtin_popcount{ll}(v)'), self.raw('v == 0 ? FL_ZF : 0'), '}']

    def i_bswap(self, i, o): return [self.wr(o[0], f'__builtin_bswap{8 * o[0].size}({self.rd(o[0])})')]
    def i_cdq(self, i, o): return [self.wr(self.acc(4, 'd'), f'(uint32_t)((int32_t){self.rd(self.acc(4))} >> 31)')]
    def i_cqo(self, i, o): return [self.wr(self.acc(8, 'd'), f'(uint64_t)((int64_t){self.rd(self.acc(8))} >> 63)')]
    def i_cwde(self, i, o): return [self.wr(self.acc(4), f'(uint32_t)(int32_t)(int16_t){self.rd(self.acc(2))}')]
    def i_cdqe(self, i, o): return [self.wr(self.acc(8), f'(uint64_t)(int64_t)(int32_t){self.rd(self.acc(4))}')]
    def i_cbw(self, i, o): return [self.wr(self.acc(2), f'(uint32_t)(int16_t)(int8_t){self.rd(self.acc(1))}')]
    def i_cwd(self, i, o): return [self.wr(self.acc(2, 'd'), f'((int16_t){self.rd(self.acc(2))} < 0) ? 0xffffu : 0u')]

    def i_xadd(self, i, o):
        s, T = o[0].size, self.T
        if o[0].type == X.X86_OP_MEM and self.nolock:
            return [f'{{ {self.A} ea = {self.ea(o[0])}; {T} b = {self.rd(o[1])}; {T} a = LD{8 * s}(M, ea); ST{8 * s}(M, ea, ({CT[s]})(a + b));',
                    self.wr(o[1], 'a'), self.setf('F_ADD', s, 'a + b', 'a', 'b'), '}']
        if o[0].type == X.X86_OP_MEM:
            return [f'{{ {self.A} ea = {self.ea(o[0])}; {T} b = {self.rd(o[1])}; {T} a = __atomic_fetch_add(({CT[s]} *)MEM(ea), ({CT[s]})b, __ATOMIC_SEQ_CST);',
                    self.wr(o[1], 'a'), self.setf('F_ADD', s, 'a + b', 'a', 'b'), '}']
        return [f'{{ {T} a = {self.rd(o[0])}, b = {self.rd(o[1])};', self.wr(o[1], 'a'), self.wr(o[0], 'a + b'), self.setf('F_ADD', s, 'a + b', 'a', 'b'), '}']

    def i_cmpxchg(self, i, o):
        s, T = o[0].size, self.T
        acc = self.acc(s)
        if o[0].type == X.X86_OP_MEM:
            # exp ends as the value memory held, whether or not the exchange happened
            xc = (f'{{ {CT[s]} cur = ({CT[s]})LD{8 * s}(M, ea); if (cur == exp) ST{8 * s}(M, ea, ({CT[s]}){self.rd(o[1])}); exp = cur; }}' if self.nolock else
                  f'__atomic_compare_exchange_n(({CT[s]} *)MEM(ea), &exp, ({CT[s]}){self.rd(o[1])}, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);')
            return [f'{{ {self.A} ea = {self.ea(o[0])}; {CT[s]} exp = ({CT[s]}){self.rd(acc)};', xc,
                    f'{T} a = {self.rd(acc)};', self.setf('F_SUB', s, 'a - exp', 'a', 'exp'), self.wr(acc, 'exp'), '}']
        return [f'{{ {T} a = {self.rd(acc)}, d = {self.rd(o[0])};', self.setf('F_SUB', s, 'a - d', 'a', 'd'),
                # the accumulator is written either way, and a failed exchange writes the destination back: each write
                # clears the upper half of a 32-bit register (as Rosetta does; the memory form already writes both)
                f'if ((a & {MASK[s]}) == d) {{', self.wr(o[0], self.rd(o[1])), self.wr(acc, 'a'), '} else {', self.wr(acc, 'd'), self.wr(o[0], 'd'), '} }']

    def i_cmpxchg8b(self, i, o):
        A, D, B, C = self.acc(4), self.acc(4, 'd'), Reg('ebx', 4), Reg('ecx', 4)
        return [f'{{ {self.A} ea = {self.ea(o[0])}; uint64_t exp = (uint64_t){self.rd(D)} << 32 | {self.rd(A)};',
                (f'uint64_t cur = LD64(M, ea); int ok = cur == exp; if (ok) ST64(M, ea, (uint64_t){self.rd(C)} << 32 | {self.rd(B)}); exp = cur;' if self.nolock else
                 f'int ok = __atomic_compare_exchange_n((uint64_t *)MEM(ea), &exp, (uint64_t){self.rd(C)} << 32 | {self.rd(B)}, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);'),
                # edx:eax is written only when the exchange fails (a write would clear their upper halves on x86-64)
                f'if (!ok) {{ {self.wr(A, "(uint32_t)exp")} {self.wr(D, "(uint32_t)(exp >> 32)")} }}',
                f'uint32_t fl = ({EFL} & ~FL_ZF) | (ok ? FL_ZF : 0);', self.raw('fl'), '}']

    def i_cmpxchg16b(self, i, o):
        return [f'{{ uint64_t ea = {self.ea(o[0])}; unsigned __int128 exp = (unsigned __int128)rdx << 64 | rax;',
                'int ok = __atomic_compare_exchange_n((unsigned __int128 *)MEM(ea), &exp, (unsigned __int128)rcx << 64 | rbx, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);',
                f'rax = (uint64_t)exp; rdx = (uint64_t)(exp >> 64); uint32_t fl = ({EFL} & ~FL_ZF) | (ok ? FL_ZF : 0);', self.raw('fl'), '}']

    def i_lahf(self, i, o): return [self.wr(Reg('ah', 1), f'(({EFL}) & 0xd5u) | 2u')]
    def i_sahf(self, i, o): return [f'{{ uint32_t fl = ({EFL} & ~0xd5u) | ((uint32_t)({self.AX} >> 8) & 0xd5u);', self.raw('fl'), '}']
    def i_clc(self, i, o): return [f'{{ uint32_t fl = {EFL} & ~FL_CF;', self.raw('fl'), '}']
    def i_stc(self, i, o): return [f'{{ uint32_t fl = {EFL} | FL_CF;', self.raw('fl'), '}']
    def i_cmc(self, i, o): return [f'{{ uint32_t fl = {EFL} ^ FL_CF;', self.raw('fl'), '}']
    def i_cld(self, i, o): return ['c->df = 0;']
    def i_std(self, i, o): return ['c->df = 1;']

    def i_push(self, i, o):
        if o[0].type == X.X86_OP_REG and self.rname(o[0]) in SEGS:
            return self.push(hx({'cs': 0x1b, 'fs': 0x3b, 'gs': 0}.get(self.rname(o[0]), 0x23)))
        if o[0].size == 2:
            return [f'{{ uint32_t pv = {self.rd(o[0])}; {self.SP} -= 2; ST16(M, {self.SP}, (uint16_t)pv); }}']
        return self.push(self.rd(o[0], self.W))

    def i_pop(self, i, o):
        SP, W = self.SP, self.W
        if o[0].type == X.X86_OP_REG and self.rname(o[0]) in SEGS:
            return [f'{SP} += {W};']
        if o[0].size == 2:
            return [f'{{ uint32_t v = LD16(M, {SP}); {SP} += 2;', self.wr(o[0], 'v'), '}']
        # pop [esp + x] addresses memory with the stack pointer after the pop, as on x86
        return [f'{{ {self.T} v = LD{8 * W}(M, {SP}); {SP} += {W};', self.wr(o[0], 'v'), '}']

    def i_pushal(self, i, o):
        return ['{ uint32_t s0 = esp; esp -= 32; ST32(M, esp + 28, eax); ST32(M, esp + 24, ecx); ST32(M, esp + 20, edx); ST32(M, esp + 16, ebx);',
                'ST32(M, esp + 12, s0); ST32(M, esp + 8, ebp); ST32(M, esp + 4, esi); ST32(M, esp, edi); }']

    def i_popal(self, i, o):
        return ['edi = LD32(M, esp); esi = LD32(M, esp + 4); ebp = LD32(M, esp + 8); ebx = LD32(M, esp + 16);',
                'edx = LD32(M, esp + 20); ecx = LD32(M, esp + 24); eax = LD32(M, esp + 28); esp += 32;']

    # the 16-bit forms MSVC inline assembly makes of pusha/popa: 2-byte slots, popaw writes only the low halves
    def i_pushaw(self, i, o):
        return ['{ uint32_t s0 = esp; esp -= 16; ST16(M, esp + 14, (uint16_t)eax); ST16(M, esp + 12, (uint16_t)ecx); ST16(M, esp + 10, (uint16_t)edx);',
                'ST16(M, esp + 8, (uint16_t)ebx); ST16(M, esp + 6, (uint16_t)s0); ST16(M, esp + 4, (uint16_t)ebp); ST16(M, esp + 2, (uint16_t)esi); ST16(M, esp, (uint16_t)edi); }']

    def i_popaw(self, i, o):
        lo = lambda r, k: f'{r} = ({r} & 0xffff0000u) | LD16(M, esp + {k});'
        return [' '.join([lo('edi', 0), lo('esi', 2), lo('ebp', 4), lo('ebx', 8), lo('edx', 10), lo('ecx', 12), lo('eax', 14)]) + ' esp += 16;']

    def i_pushfd(self, i, o): return self.push(f'({EFL}) | 0x202u | (c->df << 10) | c->idf')
    i_pushfq = i_pushfd
    def i_popfd(self, i, o):
        SP, W = self.SP, self.W
        return [f'{{ uint32_t fl = (uint32_t)LD{8 * W}(M, {SP}); {SP} += {W}; c->df = (fl >> 10) & 1u; c->idf = fl & 0x200000u;', self.raw('fl & FL_ARITH'), '}']
    i_popfq = i_popfd

    def i_leave(self, i, o):
        SP, BP, W = self.SP, self.BP, self.W
        return [f'{SP} = {BP}; {BP} = LD{8 * W}(M, {SP}); {SP} += {W};']

    def i_enter(self, i, o):
        if o[1].imm != 0:
            return None
        return self.push(self.BP) + [f'{self.BP} = {self.SP}; {self.SP} -= {hx(o[0].imm)};']

    def i_xlatb(self, i, o): return [self.wr(self.acc(1), f'LD8(M, {self.BX} + {self.rd(self.acc(1))})')]

    def i_cpuid(self, i, o): return [self.SYNC, 'a64_cpuid(c);', self.RELOAD]
    def i_rdtsc(self, i, o):
        return ['{ uint64_t t = a64_rdtsc();', self.wr(self.acc(4), '(uint32_t)t'), self.wr(self.acc(4, 'd'), '(uint32_t)(t >> 32)'), '}']

    def setcc(self, cc): return lambda i, o: [self.wr(o[0], COND.format(cc=cc))]

    def cmovcc(self, cc):
        def h(i, o):
            if self.bits == 64 and o[0].size == 4:      # a 32-bit cmov clears the upper half even when it does not move
                return [self.wr(o[0], f'{COND.format(cc=cc)} ? {self.rd(o[1])} : {self.rd(o[0])}')]
            return [f'if ({COND.format(cc=cc)}) {{', self.wr(o[0], self.rd(o[1])), '}']
        return h

    def __getattr__(self, name):
        if name.startswith('i_set') and name[5:] in CC: return self.setcc(CC[name[5:]])
        if name.startswith('i_cmov') and name[6:] in CC: return self.cmovcc(CC[name[6:]])
        if name.startswith('i_') and name[2:] in STRING_OPS: return lambda i, o: self.string(i, o)
        if name.startswith('i_') and name[2:] in FCMOV: return lambda i, o: self.fcmov(i, o, FCMOV[name[2:]])
        if name.startswith('i_') and (name[2:] in X87_ARITH or name[2:-1] in X87_ARITH):
            return lambda i, o: self.farith(i, o)
        if name.startswith('i_cmp') and name[-2:] in ('ss', 'sd', 'ps', 'pd') and name[5:-2] in AVX_PRED:
            return lambda i, o: self.ssecmp(i, o, AVX_PRED[name[5:-2]], name[-2:])
        if name.startswith('i_v') and name not in ('i_verr', 'i_verw'):
            h = getattr(self, 'i_' + name[3:], None)   # a VEX form of an SSE instruction
            if h is not None:
                return lambda i, o: self.vex(i, o, name[3:], h)
        raise AttributeError(name)

    # ---------- string instructions ----------
    def string(self, i, o):
        mn = i.mnemonic.split()
        rep = mn[0] if len(mn) > 1 else ''
        base, s = mn[-1][:-1], {'b': 1, 'w': 2, 'd': 4, 'q': 8}[mn[-1][-1]]
        SI, DI, CX, T = self.SI, self.DI, self.CX, self.T
        step = f'(c->df ? -({T}){s} : ({T}){s})'
        acc = self.acc(s)
        L, S = f'LD{8 * s}', f'ST{8 * s}'
        if base == 'movs': body = f'{S}(M, {DI}, {L}(M, {SI})); {SI} += {step}; {DI} += {step};'
        elif base == 'stos': body = f'{S}(M, {DI}, ({CT[s]}){self.AX}); {DI} += {step};'
        elif base == 'lods': body = self.wr(acc, f'{L}(M, {SI})') + f' {SI} += {step};'
        elif base == 'cmps': body = f'{{ {T} a = {L}(M, {SI}), b = {L}(M, {DI}); {self.setf("F_SUB", s, "a - b", "a", "b")} }} {SI} += {step}; {DI} += {step};'
        elif base == 'scas': body = f'{{ {T} a = {self.rd(acc)}, b = {L}(M, {DI}); {self.setf("F_SUB", s, "a - b", "a", "b")} }} {DI} += {step};'
        else: return None
        if not rep:
            return [body]
        if base == 'stos' and s == 1:      # the common memset: one native call, same result
            return [f'if ({CX} && !c->df) {{ memset(MEM({DI}), (int)({self.AX} & 0xff), {CX}); {DI} += {CX}; {CX} = 0; }}',
                    f'while ({CX}) {{ {body} {CX}--; }}']
        if base == 'movs' and s in (1, 4, 8):  # the common memcpy: forward copies that do not overlap the source ahead
            n = CX if s == 1 else f'{CX} * {s}u'
            return [f'if ({CX} && !c->df && ({DI} - {SI} >= {n})) {{ memmove(MEM({DI}), MEM({SI}), {n}); {SI} += {n}; {DI} += {n}; {CX} = 0; }}',
                    f'while ({CX}) {{ {body} {CX}--; }}']
        if base in ('cmps', 'scas'):
            stop = '!f_zf(fop, fres)' if rep in ('rep', 'repe', 'repz') else 'f_zf(fop, fres)'
            return [f'while ({CX}) {{ {body} {CX}--; if ({stop}) break; }}']
        return [f'while ({CX}) {{ {body} {CX}--; }}']


    # ---------- x87 ----------
    def fsrc(self, op):
        """value of an x87 source operand as a double"""
        if op.type == X.X86_OP_REG:
            return f'ST({self.reg(op.reg)[3]})'
        return {4: 'LDF(M, {a})', 8: 'LDD(M, {a})', 10: 'f80_load(MEM({a}))'}[op.size].format(a=self.ea(op))

    def isrc(self, op):
        return {2: '(double)(int16_t)LD16(M, {a})', 4: '(double)(int32_t)LD32(M, {a})', 8: '(double)(int64_t)LD64(M, {a})'}[op.size].format(a=self.ea(op))

    def i_fld(self, i, o): return [f'{{ double v = {self.fsrc(o[0])}; fpush(c, v); }}']
    def i_fild(self, i, o): return [f'fpush(c, {self.isrc(o[0])});']

    def fstore(self, op, v):
        if op.type == X.X86_OP_REG:
            return f'ST({self.reg(op.reg)[3]}) = {v};'
        a = self.ea(op)
        return {4: f'STF(M, {a}, (float){v});', 8: f'STD_(M, {a}, {v});', 10: f'f80_store(MEM({a}), {v});'}[op.size]

    def i_fst(self, i, o): return [self.fstore(o[0], 'ST(0)')]
    def i_fstp(self, i, o): return [self.fstore(o[0], 'ST(0)'), 'fpop(c);']

    def i_fist(self, i, o, pop=False, tr=False):
        s = o[0].size
        v = 'ST(0)' if not tr else 'trunc(ST(0))'
        st = f'ST{8 * s}(M, {self.ea(o[0])}, ({CT[s]})fist{8 * s}(c, {v}));'
        return [st] + (['fpop(c);'] if pop else [])

    def i_fistp(self, i, o): return self.i_fist(i, o, True)
    def i_fisttp(self, i, o): return self.i_fist(i, o, True, True)

    def i_fld1(self, i, o): return ['fpush(c, 1.0);']
    def i_fldz(self, i, o): return ['fpush(c, 0.0);']
    def i_fldpi(self, i, o): return ['fpush(c, M_PI);']
    def i_fldl2e(self, i, o): return ['fpush(c, M_LOG2E);']
    def i_fldl2t(self, i, o): return ['fpush(c, 3.321928094887362347870319429489390175864831393);']
    def i_fldlg2(self, i, o): return ['fpush(c, 0.301029995663981195213738894724493026768189881);']
    def i_fldln2(self, i, o): return ['fpush(c, M_LN2);']

    def i_fxch(self, i, o):
        k = self.reg(o[-1].reg)[3] if o else '1'
        return [f'{{ double t = ST(0); ST(0) = ST({k}); ST({k}) = t; }}']

    def farith(self, i, o):
        m = i.mnemonic
        base = m[1:]
        pop = base.endswith('p') and 'f' + base[:-1] in X87_ARITH
        if pop: base = base[:-1]
        integer = base.startswith('i')
        if integer: base = base[1:]
        rev = base.endswith('r')
        opn = {'add': '+', 'sub': '-', 'subr': '-', 'mul': '*', 'div': '/', 'divr': '/'}[base]
        if not o:                                   # faddp with no operands = faddp st(1), st(0)
            dst, src = 'ST(1)', 'ST(0)'; pop = True
        elif o[0].type == X.X86_OP_MEM:
            dst, src = 'ST(0)', self.isrc(o[0]) if integer else self.fsrc(o[0])
        elif len(o) == 2:
            dst, src = f'ST({self.reg(o[0].reg)[3]})', f'ST({self.reg(o[1].reg)[3]})'
        elif pop:
            dst, src = f'ST({self.reg(o[0].reg)[3]})', 'ST(0)'
        else:
            dst, src = 'ST(0)', f'ST({self.reg(o[0].reg)[3]})'
        x, y = (src, dst) if rev else (dst, src)
        e = f'x87_mul(c->fcw, {x}, {y})' if opn == '*' else f'x87_div(c->fcw, {x}, {y})' if opn == '/' else f'{x} {opn} {y}'
        return [f'{{ double v = {e}; {dst} = v; }}'] + (['fpop(c);'] if pop else [])

    def i_fchs(self, i, o): return ['ST(0) = -ST(0);']
    def i_fabs(self, i, o): return ['ST(0) = fabs(ST(0));']
    def i_fsqrt(self, i, o): return ['ST(0) = sse_sqrt(ST(0));']   # x86's NaN for the root of a negative
    def i_fsin(self, i, o): return ['ST(0) = sin(ST(0)); c->fsw &= ~0x400;']
    def i_fcos(self, i, o): return ['ST(0) = cos(ST(0)); c->fsw &= ~0x400;']
    def i_fsincos(self, i, o): return ['{ double v = ST(0); ST(0) = sin(v); fpush(c, cos(v)); c->fsw &= ~0x400; }']
    def i_fptan(self, i, o): return ['ST(0) = tan(ST(0)); fpush(c, 1.0); c->fsw &= ~0x400;']
    def i_fpatan(self, i, o): return ['{ double v = atan2(ST(1), ST(0)); fpop(c); ST(0) = v; }']
    def i_frndint(self, i, o): return ['ST(0) = frnd(c, ST(0));']
    def i_fscale(self, i, o): return ['ST(0) = x87_scale(ST(0), ST(1));']
    # expm1 and log1p keep the precision near 0 that the x87 instructions exist for
    def i_f2xm1(self, i, o): return ['ST(0) = sse_fix(expm1(ST(0) * M_LN2), ST(0), 0.0);']
    def i_fyl2x(self, i, o): return ['{ double v = sse_fix(ST(1) * log2(ST(0)), ST(0), ST(1)); fpop(c); ST(0) = v; }']
    def i_fyl2xp1(self, i, o): return ['{ double v = sse_fix(ST(1) * (log1p(ST(0)) / M_LN2), ST(0), ST(1)); fpop(c); ST(0) = v; }']
    def i_fprem(self, i, o):
        return ['{ double x = ST(0), y = ST(1), p; if (fprem_partial(x, y, &p)) { ST(0) = p; c->fsw = (uint16_t)((c->fsw & ~0x4700u) | 0x400u); } else {',
                'ST(0) = sse_fix(fmod(x, y), x, y); c->fsw = (uint16_t)((c->fsw & ~0x4700u) | fprem_cc(x, y, 0)); } }']
    def i_fprem1(self, i, o):
        return ['{ double x = ST(0), y = ST(1), p; if (fprem_partial(x, y, &p)) { ST(0) = p; c->fsw = (uint16_t)((c->fsw & ~0x4700u) | 0x400u); } else {',
                'ST(0) = sse_fix(remainder(x, y), x, y); c->fsw = (uint16_t)((c->fsw & ~0x4700u) | fprem_cc(x, y, 1)); } }']
    def i_fxtract(self, i, o):
        # 0: exponent -inf, significand 0; an infinity: +inf and itself; a NaN: itself twice
        return ['{ double v = ST(0), ex, sg; if (v == 0) { ex = -INFINITY; sg = v; } else if (isinf(v)) { ex = INFINITY; sg = v; }',
                'else if (v != v) { ex = sg = sse_fix(v, v, 0.0); } else { int e = 0; sg = frexp(v, &e) * 2.0; ex = (double)(e - 1); }',
                'ST(0) = ex; fpush(c, sg); }']

    def fcompare(self, i, o, pops, integer=False):
        if not o: src = 'ST(1)'
        elif o[0].type == X.X86_OP_MEM: src = self.isrc(o[0]) if integer else self.fsrc(o[0])
        else: src = f'ST({self.reg(o[-1].reg)[3]})'
        return [f'fcom_set(c, ST(0), {src});'] + ['fpop(c);'] * pops

    def i_fcom(self, i, o): return self.fcompare(i, o, 0)
    def i_fcomp(self, i, o): return self.fcompare(i, o, 1)
    def i_fcompp(self, i, o): return self.fcompare(i, o, 2)
    i_fucom, i_fucomp, i_fucompp = i_fcom, i_fcomp, i_fcompp
    def i_ficom(self, i, o): return self.fcompare(i, o, 0, True)
    def i_ficomp(self, i, o): return self.fcompare(i, o, 1, True)
    def i_ftst(self, i, o): return ['fcom_set(c, ST(0), 0.0);']

    def fcomi(self, i, o, pop):
        src = f'ST({self.reg(o[-1].reg)[3]})' if o else 'ST(1)'
        return [self.raw(f'fcomi_flags(ST(0), {src})')] + (['fpop(c);'] if pop else [])

    def i_fcomi(self, i, o): return self.fcomi(i, o, False)
    def i_fucomi(self, i, o): return self.fcomi(i, o, False)
    def i_fcomip(self, i, o): return self.fcomi(i, o, True)
    def i_fucomip(self, i, o): return self.fcomi(i, o, True)
    i_fcompi, i_fucompi = i_fcomip, i_fucomip

    def i_fxam(self, i, o):
        # C3 C2 C0: 101 empty, 001 nan, 011 infinity, 010 normal, 100 zero; C1 = sign
        return ['{ double v = ST(0); uint16_t cc = c->ftag[c->top] ? 0x4100 : isnan(v) ? 0x0100 : isinf(v) ? 0x0500 : v == 0 ? 0x4000 : 0x0400;',   # no double is denormal in the x87's format
                'if (signbit(v)) cc |= 0x200; c->fsw = (uint16_t)((c->fsw & ~0x4700u) | cc); }']

    def i_fnstsw(self, i, o):
        if o and o[0].type == X.X86_OP_MEM:
            return [f'ST16(M, {self.ea(o[0])}, fsw_read(c));']
        return [self.wr(Reg('ax', 2), 'fsw_read(c)')]
    i_fstsw = i_fnstsw

    def i_fnstcw(self, i, o): return [f'ST16(M, {self.ea(o[0])}, c->fcw);']
    i_fstcw = i_fnstcw
    def i_fldcw(self, i, o): return [f'c->fcw = LD16(M, {self.ea(o[0])});']
    def i_fnclex(self, i, o): return ['c->fsw &= 0x4700u;']
    i_fclex = i_fnclex
    def i_fninit(self, i, o): return ['c->fcw = 0x37f; c->fsw = 0; c->top = 0; memset(c->ftag, 1, 8);']
    i_finit = i_fninit
    def i_ffree(self, i, o): return [f'c->ftag[(c->top + {self.reg(o[0].reg)[3]}) & 7] = 1;']
    def i_fincstp(self, i, o): return ['c->top = (c->top + 1) & 7;']
    def i_fdecstp(self, i, o): return ['c->top = (c->top - 1) & 7;']

    def fcmov(self, i, o, cc):
        return [f'if ({COND.format(cc=cc)}) ST(0) = ST({self.reg(o[1].reg)[3]});']

    def fenv(self, i, o, save):
        # the 28-byte protected-mode environment: control, status, tag words (each in a dword), pointers zero
        a = self.ea(o[0])
        if save:
            return [f'{{ {self.A} ea = {a}; uint32_t tw = 0; for (int k = 0; k < 8; k++) tw |= (c->ftag[k] ? 3u : 0u) << (2 * k);',
                    'ST32(M, ea, c->fcw | 0xffff0000u); ST32(M, ea + 4, fsw_read(c) | 0xffff0000u); ST32(M, ea + 8, tw | 0xffff0000u);',
                    'for (int k = 12; k < 28; k += 4) ST32(M, ea + k, 0); }']
        return [f'{{ {self.A} ea = {a}; c->fcw = LD16(M, ea); uint16_t sw = LD16(M, ea + 4); c->fsw = sw & 0xc7ffu; c->top = (sw >> 11) & 7;',
                'uint16_t tw = LD16(M, ea + 8); for (int k = 0; k < 8; k++) c->ftag[k] = ((tw >> (2 * k)) & 3) == 3; }']

    def i_fnstenv(self, i, o): return self.fenv(i, o, True)
    i_fstenv = i_fnstenv
    def i_fldenv(self, i, o): return self.fenv(i, o, False)

    def i_fnsave(self, i, o):
        a = self.ea(o[0])
        return self.fenv(i, o, True) + [f'{{ {self.A} ea = {a} + 28; for (int k = 0; k < 8; k++) f80_store(MEM(ea + 10 * k), ST(k)); }}',
                                        'c->fcw = 0x37f; c->fsw = 0; c->top = 0; memset(c->ftag, 1, 8);']
    i_fsave = i_fnsave

    def i_frstor(self, i, o):
        a = self.ea(o[0])
        return self.fenv(i, o, False) + [f'{{ {self.A} ea = {a} + 28; for (int k = 0; k < 8; k++) ST(k) = f80_load(MEM(ea + 10 * k)); }}']

    # ---------- SSE ----------
    def xsrc(self, op, size=16):
        """(prelude, C name of an xmm_t holding the operand)"""
        if op.type == X.X86_OP_REG:
            return [], self.xr(op)
        a = self.ea(op)
        if getattr(self, 'mmx', False): size = min(size, 8)   # an MMX memory operand is 8 bytes
        if size == 16:
            return [f'xmm_t s_; LDX(M, {a}, &s_);'], 's_'
        return [f'xmm_t s_ = {{0}}; memcpy(&s_, MEM({a}), {size});'], 's_'

    def xbin(self, o, lanes, expr, msize=16):
        """dst.lane[k] = expr(d, s) for each lane; expr uses {d} and {s}"""
        pre, s = self.xsrc(o[1], msize)
        d = self.xr(o[0])
        fld, n = lanes
        body = expr.format(d=f'd_.{fld}[k]', s=f'{s}.{fld}[k]')
        return ['{'] + pre + [f'xmm_t d_ = {d}; for (int k = 0; k < {n}; k++) d_.{fld}[k] = {body}; {d} = d_; }}']

    def xscalar(self, o, fld, expr, size):
        pre, s = self.xsrc(o[1], size)
        d = self.xr(o[0])
        return ['{'] + pre + [f'{d}.{fld}[0] = {expr.format(d=f"{d}.{fld}[0]", s=f"{s}.{fld}[0]")}; }}']

    def i_movaps(self, i, o):
        if o[0].type == X.X86_OP_MEM:
            return [f'STX(M, {self.ea(o[0])}, &{self.xr(o[1])});']
        pre, s = self.xsrc(o[1])
        return ['{'] + pre + [f'{self.xr(o[0])} = {s}; }}']
    i_movups = i_movapd = i_movupd = i_movdqa = i_movdqu = i_movntps = i_movntpd = i_movntdq = i_lddqu = i_movaps

    def i_movss(self, i, o):
        if o[0].type == X.X86_OP_MEM:
            return [f'ST32(M, {self.ea(o[0])}, {self.xr(o[1])}.d[0]);']
        if o[1].type == X.X86_OP_MEM:
            return [f'{{ xmm_t v = {{0}}; v.d[0] = LD32(M, {self.ea(o[1])}); {self.xr(o[0])} = v; }}']
        return [f'{self.xr(o[0])}.d[0] = {self.xr(o[1])}.d[0];']

    def i_movsd(self, i, o):
        if o[0].type == X.X86_OP_REG and self.rname(o[0]).startswith('xmm') or o[1].type == X.X86_OP_REG and self.rname(o[1]).startswith('xmm'):
            if o[0].type == X.X86_OP_MEM:
                return [f'ST64(M, {self.ea(o[0])}, {self.xr(o[1])}.q[0]);']
            if o[1].type == X.X86_OP_MEM:
                return [f'{{ xmm_t v = {{0}}; v.q[0] = LD64(M, {self.ea(o[1])}); {self.xr(o[0])} = v; }}']
            return [f'{self.xr(o[0])}.q[0] = {self.xr(o[1])}.q[0];']
        return self.string(i, o)

    def i_movd(self, i, o):
        if o[0].type == X.X86_OP_REG and self.rname(o[0]).startswith('xmm') and o[1].size == 8:
            return [f'{{ xmm_t v = {{0}}; v.q[0] = {self.rd(o[1])}; {self.xr(o[0])} = v; }}']
        if o[1].type == X.X86_OP_REG and self.rname(o[1]).startswith('xmm') and o[0].size == 8:
            return [self.wr(o[0], f'{self.xr(o[1])}.q[0]')]
        if o[0].type == X.X86_OP_REG and self.rname(o[0]).startswith('xmm'):
            return [f'{{ xmm_t v = {{0}}; v.d[0] = {self.rd(o[1])}; {self.xr(o[0])} = v; }}']
        if self.mmx and o[0].type == X.X86_OP_REG and self.rname(o[0]).startswith('mm'):   # movd mm, r/m32: zero-extended
            return [f'{{ xmm_t v = {{0}}; v.d[0] = {self.rd(o[1])}; {self.xr(o[0])} = v; }}']
        return [self.wr(o[0], f'{self.xr(o[1])}.d[0]')]

    def i_movq(self, i, o):
        if self.mmx:                           # movq mm, mm/m64 and movq m64, mm
            if o[0].type == X.X86_OP_MEM: return [f'ST64(M, {self.ea(o[0])}, {self.xr(o[1])}.q[0]);']
            pre, s = self.xsrc(o[1], 8)
            return ['{'] + pre + [f'xmm_t v = {{0}}; v.q[0] = {s}.q[0]; {self.xr(o[0])} = v; }}']
        if self.isgpr(o[0]) or self.isgpr(o[1]):
            return self.i_movd(i, o)           # movq between a 64-bit register and an xmm register
        if o[0].type == X.X86_OP_MEM:
            return [f'ST64(M, {self.ea(o[0])}, {self.xr(o[1])}.q[0]);']
        pre, s = self.xsrc(o[1], 8)
        return ['{'] + pre + [f'xmm_t v = {{0}}; v.q[0] = {s}.q[0]; {self.xr(o[0])} = v; }}']

    def i_movlps(self, i, o):
        if o[0].type == X.X86_OP_MEM:
            return [f'ST64(M, {self.ea(o[0])}, {self.xr(o[1])}.q[0]);']
        return [f'{self.xr(o[0])}.q[0] = LD64(M, {self.ea(o[1])});']
    i_movlpd = i_movlps

    def i_movhps(self, i, o):
        if o[0].type == X.X86_OP_MEM:
            return [f'ST64(M, {self.ea(o[0])}, {self.xr(o[1])}.q[1]);']
        return [f'{self.xr(o[0])}.q[1] = LD64(M, {self.ea(o[1])});']
    i_movhpd = i_movhps

    def i_movhlps(self, i, o): return [f'{self.xr(o[0])}.q[0] = {self.xr(o[1])}.q[1];']
    def i_movlhps(self, i, o): return [f'{self.xr(o[0])}.q[1] = {self.xr(o[1])}.q[0];']

    def i_movmskps(self, i, o):
        x = self.xr(o[1])
        return [self.wr(o[0], f'({x}.d[0] >> 31) | ({x}.d[1] >> 31) << 1 | ({x}.d[2] >> 31) << 2 | ({x}.d[3] >> 31) << 3')]

    def i_movmskpd(self, i, o):
        x = self.xr(o[1])
        return [self.wr(o[0], f'(uint32_t)({x}.q[0] >> 63) | (uint32_t)({x}.q[1] >> 63) << 1')]

    def i_pmovmskb(self, i, o):
        x = self.xr(o[1])
        return [f'{{ uint32_t r = 0; for (int k = 0; k < {8 if self.mmx else 16}; k++) r |= (uint32_t)({x}.b[k] >> 7) << k;', self.wr(o[0], 'r'), '}']

    def i_sqrtss(self, i, o): return self.xscalar(o, 'f', 'sse_sqrtf({s})', 4)
    def i_sqrtsd(self, i, o): return self.xscalar(o, 'g', 'sse_sqrt({s})', 8)
    def i_sqrtps(self, i, o): return self.xbin(o, ('f', 4), 'sse_sqrtf({s})')
    def i_sqrtpd(self, i, o): return self.xbin(o, ('g', 2), 'sse_sqrt({s})')
    def i_rcpss(self, i, o): return self.xscalar(o, 'f', 'sse_rcp({s})', 4)
    def i_rcpps(self, i, o): return self.xbin(o, ('f', 4), 'sse_rcp({s})')
    def i_rsqrtss(self, i, o): return self.xscalar(o, 'f', 'sse_rsqrt({s})', 4)
    def i_rsqrtps(self, i, o): return self.xbin(o, ('f', 4), 'sse_rsqrt({s})')

    def i_andps(self, i, o): return self.xbin(o, ('q', 2), '{d} & {s}')
    def i_andnps(self, i, o): return self.xbin(o, ('q', 2), '~{d} & {s}')
    def i_orps(self, i, o): return self.xbin(o, ('q', 2), '{d} | {s}')
    def i_xorps(self, i, o):
        if o[1].type == X.X86_OP_REG and o[0].reg == o[1].reg:
            return [f'memset(&{self.xr(o[0])}, 0, 16);']
        return self.xbin(o, ('q', 2), '{d} ^ {s}')
    i_andpd = i_pand = i_andps
    i_andnpd = i_pandn = i_andnps
    i_orpd = i_por = i_orps
    i_xorpd = i_pxor = i_xorps

    def comis(self, i, o, dbl):
        pre, s = self.xsrc(o[1], 8 if dbl else 4)
        f = 'g' if dbl else 'f'
        return ['{'] + pre + [self.raw(f'fcomi_flags({self.xr(o[0])}.{f}[0], {s}.{f}[0])'), '}']

    def i_comiss(self, i, o): return self.comis(i, o, False)
    def i_ucomiss(self, i, o): return self.comis(i, o, False)
    def i_comisd(self, i, o): return self.comis(i, o, True)
    def i_ucomisd(self, i, o): return self.comis(i, o, True)

    def ssecmp(self, i, o, pred, kind):
        f, n, sz, w = {'ss': ('f', 1, 4, 'd'), 'sd': ('g', 1, 8, 'q'), 'ps': ('f', 4, 16, 'd'), 'pd': ('g', 2, 16, 'q')}[kind]
        pre, s = self.xsrc(o[1], sz)
        d = self.xr(o[0])
        ones = '0xffffffffu' if w == 'd' else '~0ull'
        return ['{'] + pre + [f'xmm_t d_ = {d}; for (int k = 0; k < {n}; k++) d_.{w}[k] = sse_cmp({pred}, {d}.{f}[k], {s}.{f}[k]) ? {ones} : 0; {d} = d_; }}']

    # conversions
    def i_cvtsi2ss(self, i, o): return [f'{self.xr(o[0])}.f[0] = (float)({ST[o[1].size]}){self.rd(o[1])};']
    def i_cvtsi2sd(self, i, o): return [f'{self.xr(o[0])}.g[0] = (double)({ST[o[1].size]}){self.rd(o[1])};']
    def i_cvtss2sd(self, i, o):
        pre, s = self.xsrc(o[1], 4)
        return ['{'] + pre + [f'{self.xr(o[0])}.g[0] = (double){s}.f[0]; }}']
    def i_cvtsd2ss(self, i, o):
        pre, s = self.xsrc(o[1], 8)
        return ['{'] + pre + [f'{self.xr(o[0])}.f[0] = (float){s}.g[0]; }}']
    def cvt2si(self, o, dbl, tr):
        pre, s = self.xsrc(o[1], 8 if dbl else 4)
        return ['{'] + pre + [self.wr(o[0], f'cvt_i{64 if o[0].size == 8 else 32}({s}.{"g" if dbl else "f"}[0], {int(tr)}, c->mxcsr)'), '}']
    def i_cvtss2si(self, i, o): return self.cvt2si(o, False, False)
    def i_cvttss2si(self, i, o): return self.cvt2si(o, False, True)
    def i_cvtsd2si(self, i, o): return self.cvt2si(o, True, False)
    def i_cvttsd2si(self, i, o): return self.cvt2si(o, True, True)
    def i_cvtdq2ps(self, i, o): return self.xconv(o, 'f', 4, 'sd', '(float)')
    def xconv(self, o, df, n, sf, cast, ssize=16):
        pre, s = self.xsrc(o[1], ssize)
        d = self.xr(o[0])
        return ['{'] + pre + [f'xmm_t d_ = {{0}}; for (int k = 0; k < {n}; k++) d_.{df}[k] = {cast}{s}.{sf}[k]; {d} = d_; }}']
    def i_cvtps2dq(self, i, o):
        pre, s = self.xsrc(o[1])
        return ['{'] + pre + [f'xmm_t d_; for (int k = 0; k < 4; k++) d_.sd[k] = cvt_i32({s}.f[k], 0, c->mxcsr); {self.xr(o[0])} = d_; }}']
    def i_cvttps2dq(self, i, o):
        pre, s = self.xsrc(o[1])
        return ['{'] + pre + [f'xmm_t d_; for (int k = 0; k < 4; k++) d_.sd[k] = cvt_i32({s}.f[k], 1, 0); {self.xr(o[0])} = d_; }}']
    def i_cvtps2pd(self, i, o): return self.xconv(o, 'g', 2, 'f', '(double)', 8)
    def i_cvtpd2ps(self, i, o): return self.xconv(o, 'f', 2, 'g', '(float)')
    def i_cvtdq2pd(self, i, o): return self.xconv(o, 'g', 2, 'sd', '(double)', 8)
    def i_cvttpd2dq(self, i, o):
        pre, s = self.xsrc(o[1])
        return ['{'] + pre + [f'xmm_t d_ = {{0}}; for (int k = 0; k < 2; k++) d_.sd[k] = cvt_i32({s}.g[k], 1, 0); {self.xr(o[0])} = d_; }}']
    def i_cvtpd2dq(self, i, o):
        pre, s = self.xsrc(o[1])
        return ['{'] + pre + [f'xmm_t d_ = {{0}}; for (int k = 0; k < 2; k++) d_.sd[k] = cvt_i32({s}.g[k], 0, c->mxcsr); {self.xr(o[0])} = d_; }}']

    # shuffles
    def i_shufps(self, i, o):
        pre, s = self.xsrc(o[1]); d = self.xr(o[0]); k = o[2].imm
        return ['{'] + pre + [f'xmm_t d_; d_.d[0] = {d}.d[{k & 3}]; d_.d[1] = {d}.d[{(k >> 2) & 3}]; d_.d[2] = {s}.d[{(k >> 4) & 3}]; d_.d[3] = {s}.d[{(k >> 6) & 3}]; {d} = d_; }}']
    def i_shufpd(self, i, o):
        pre, s = self.xsrc(o[1]); d = self.xr(o[0]); k = o[2].imm
        return ['{'] + pre + [f'xmm_t d_; d_.q[0] = {d}.q[{k & 1}]; d_.q[1] = {s}.q[{(k >> 1) & 1}]; {d} = d_; }}']
    def i_pshufd(self, i, o):
        pre, s = self.xsrc(o[1]); d = self.xr(o[0]); k = o[2].imm
        return ['{'] + pre + [f'xmm_t d_; ' + ' '.join(f'd_.d[{j}] = {s}.d[{(k >> (2 * j)) & 3}];' for j in range(4)) + f' {d} = d_; }}']
    def i_pshuflw(self, i, o):
        pre, s = self.xsrc(o[1]); d = self.xr(o[0]); k = o[2].imm
        return ['{'] + pre + [f'xmm_t d_ = {s}; ' + ' '.join(f'd_.w[{j}] = {s}.w[{(k >> (2 * j)) & 3}];' for j in range(4)) + f' {d} = d_; }}']
    def i_pshufhw(self, i, o):
        pre, s = self.xsrc(o[1]); d = self.xr(o[0]); k = o[2].imm
        return ['{'] + pre + [f'xmm_t d_ = {s}; ' + ' '.join(f'd_.w[{4 + j}] = {s}.w[{4 + ((k >> (2 * j)) & 3)}];' for j in range(4)) + f' {d} = d_; }}']

    def unpck(self, o, fld, n, hi):
        if self.mmx: n //= 2                  # MMX: the halves of 8 bytes
        pre, s = self.xsrc(o[1]); d = self.xr(o[0]); h = n if hi else 0
        return ['{'] + pre + [f'xmm_t d_; for (int k = 0; k < {n}; k++) {{ d_.{fld}[2 * k] = {d}.{fld}[{h} + k]; d_.{fld}[2 * k + 1] = {s}.{fld}[{h} + k]; }} {d} = d_; }}']
    def i_unpcklps(self, i, o): return self.unpck(o, 'd', 2, False)
    def i_unpckhps(self, i, o): return self.unpck(o, 'd', 2, True)
    def i_unpcklpd(self, i, o): return self.unpck(o, 'q', 1, False)
    def i_unpckhpd(self, i, o): return self.unpck(o, 'q', 1, True)
    def i_punpcklbw(self, i, o): return self.unpck(o, 'b', 8, False)
    def i_punpckhbw(self, i, o): return self.unpck(o, 'b', 8, True)
    def i_punpcklwd(self, i, o): return self.unpck(o, 'w', 4, False)
    def i_punpckhwd(self, i, o): return self.unpck(o, 'w', 4, True)
    def i_punpckldq(self, i, o): return self.unpck(o, 'd', 2, False)
    def i_punpckhdq(self, i, o): return self.unpck(o, 'd', 2, True)
    i_punpcklqdq, i_punpckhqdq = i_unpcklpd, i_unpckhpd

    def pack(self, o, sfld, n, dfld, sat):
        if self.mmx: n //= 2
        pre, s = self.xsrc(o[1]); d = self.xr(o[0])
        return ['{'] + pre + [f'xmm_t d_; for (int k = 0; k < {n}; k++) {{ d_.{dfld}[k] = {sat}({d}.{sfld}[k]); d_.{dfld}[{n} + k] = {sat}({s}.{sfld}[k]); }} {d} = d_; }}']
    def i_packuswb(self, i, o): return self.pack(o, 'sw', 8, 'b', 'sat_u8')
    def i_packsswb(self, i, o): return self.pack(o, 'sw', 8, 'sb', 'sat_s8')
    def i_packssdw(self, i, o): return self.pack(o, 'sd', 4, 'sw', 'sat_s16')
    def i_packusdw(self, i, o): return self.pack(o, 'sd', 4, 'w', 'sat_u16')

    def pshift(self, i, o, fld, n, bits, kind):
        d = self.xr(o[0])
        if o[1].type == X.X86_OP_IMM:
            cnt = hx(o[1].imm & 0xff)
            pre = []
        else:
            pre, s = self.xsrc(o[1])
            cnt = f'({s}.q[0] > 255 ? 255u : (uint32_t){s}.q[0])'
        if kind == 'l': e = f'k_ >= {bits} ? 0 : {d}.{fld}[k] << k_'
        elif kind == 'r': e = f'k_ >= {bits} ? 0 : {d}.{fld}[k] >> k_'
        else: e = f'{d}.s{fld}[k] >> (k_ >= {bits} ? {bits - 1} : k_)'
        return ['{'] + pre + [f'uint32_t k_ = {cnt}; for (int k = 0; k < {n}; k++) {d}.{fld}[k] = {e}; }}']
    def i_psllw(self, i, o): return self.pshift(i, o, 'w', 8, 16, 'l')
    def i_pslld(self, i, o): return self.pshift(i, o, 'd', 4, 32, 'l')
    def i_psllq(self, i, o): return self.pshift(i, o, 'q', 2, 64, 'l')
    def i_psrlw(self, i, o): return self.pshift(i, o, 'w', 8, 16, 'r')
    def i_psrld(self, i, o): return self.pshift(i, o, 'd', 4, 32, 'r')
    def i_psrlq(self, i, o): return self.pshift(i, o, 'q', 2, 64, 'r')
    def i_psraw(self, i, o): return self.pshift(i, o, 'w', 8, 16, 'a')
    def i_psrad(self, i, o): return self.pshift(i, o, 'd', 4, 32, 'a')
    def i_pslldq(self, i, o):
        d, k = self.xr(o[0]), min(o[1].imm, 16)
        return [f'{{ xmm_t d_ = {{0}}; memcpy(d_.b + {k}, {d}.b, {16 - k}); {d} = d_; }}']
    def i_psrldq(self, i, o):
        d, k = self.xr(o[0]), min(o[1].imm, 16)
        return [f'{{ xmm_t d_ = {{0}}; memcpy(d_.b, {d}.b + {k}, {16 - k}); {d} = d_; }}']

    def i_pmullw(self, i, o): return self.xbin(o, ('sw', 8), '(int16_t)({d} * {s})')
    def i_pmulhw(self, i, o): return self.xbin(o, ('sw', 8), '(int16_t)(((int32_t){d} * {s}) >> 16)')
    def i_pmulhuw(self, i, o): return self.xbin(o, ('w', 8), '(uint16_t)(((uint32_t){d} * {s}) >> 16)')
    def i_pmulld(self, i, o): return self.xbin(o, ('d', 4), '{d} * {s}')
    def i_pmuludq(self, i, o):
        pre, s = self.xsrc(o[1]); d = self.xr(o[0])
        return ['{'] + pre + [f'xmm_t d_; d_.q[0] = (uint64_t){d}.d[0] * {s}.d[0]; d_.q[1] = (uint64_t){d}.d[2] * {s}.d[2]; {d} = d_; }}']
    def i_pmaddwd(self, i, o):
        pre, s = self.xsrc(o[1]); d = self.xr(o[0])
        return ['{'] + pre + [f'xmm_t d_; for (int k = 0; k < 4; k++) d_.sd[k] = (int32_t){d}.sw[2 * k] * {s}.sw[2 * k] + (int32_t){d}.sw[2 * k + 1] * {s}.sw[2 * k + 1]; {d} = d_; }}']
    def i_psadbw(self, i, o):
        pre, s = self.xsrc(o[1]); d = self.xr(o[0])
        return ['{'] + pre + [f'xmm_t d_ = {{0}}; for (int h = 0; h < 2; h++) {{ uint32_t t = 0; for (int k = 0; k < 8; k++) {{ int v = (int){d}.b[8 * h + k] - {s}.b[8 * h + k]; t += (uint32_t)(v < 0 ? -v : v); }} d_.q[h] = t; }} {d} = d_; }}']

    def i_ldmxcsr(self, i, o): return [f'c->mxcsr = LD32(M, {self.ea(o[0])});']
    def i_stmxcsr(self, i, o): return [f'ST32(M, {self.ea(o[0])}, c->mxcsr);']
    def i_movnti(self, i, o): return [self.wr(o[0], self.rd(o[1]))]

    def i_pinsrw(self, i, o):
        k = o[2].imm & (3 if self.mmx else 7)
        return [f'{self.xr(o[0])}.w[{k}] = (uint16_t){self.rd(o[1], 2)};']
    def i_pextrw(self, i, o):
        return [self.wr(o[0], f'{self.xr(o[1])}.w[{o[2].imm & (3 if self.mmx else 7)}]')]
    # MMX alone: pshufw, emms (the x87 registers it shares become empty), and its moves (movd/movq below)
    def i_pshufw(self, i, o):
        pre, s = self.xsrc(o[1], 8); d = self.xr(o[0]); k = o[2].imm
        return ['{'] + pre + [f'xmm_t d_ = {{0}}; ' + ' '.join(f'd_.w[{j}] = {s}.w[{(k >> (2 * j)) & 3}];' for j in range(4)) + f' {d} = d_; }}']
    def i_emms(self, i, o): return ['memset(c->ftag, 1, 8);']
    i_femms = i_emms
    def i_movntq(self, i, o): return [f'ST64(M, {self.ea(o[0])}, {self.xr(o[1])}.q[0]);']

    # ---------- SSE3, SSSE3, SSE4.1 (and crc32/pcmpgtq of SSE4.2): the x86-64-v2 baseline Rosetta offers. Programs built
    # for it use these without asking cpuid (Chocolate Doom stopped at movddup), so a64_cpuid advertises what is here.
    def xn(self, k):
        """an SSE register named by number (an implicit operand: xmm0 of blendv)"""
        return f'a64x{k}' if f'xmm{k}' in self.xloc else f'c->x[{k}]'
    def xop(self, o, size, body, init='{d}'):
        """d_ starts as init, body fills it from {d} (dst) and {s} (src); dst = d_"""
        pre, s = self.xsrc(o[1], size); d = self.xr(o[0])
        sub = lambda t: t.replace('{d}', d).replace('{s}', s)   # not str.format: the bodies hold C braces
        return ['{'] + pre + [f'xmm_t d_ = {sub(init)}; ' + sub(body) + f' {d} = d_; }}']
    def i_movddup(self, i, o): return self.xop(o, 8, 'd_.q[1] = d_.q[0];', '{s}')
    def i_movsldup(self, i, o): return self.xop(o, 16, 'd_.d[1] = d_.d[0]; d_.d[3] = d_.d[2];', '{s}')
    def i_movshdup(self, i, o): return self.xop(o, 16, 'd_.d[0] = d_.d[1]; d_.d[2] = d_.d[3];', '{s}')
    # every float result goes through sse_fix/sse_fixf: x86's NaN rules (first operand's NaN, negative default NaN)
    @staticmethod
    def fx(f, a, op, b): return f"{'sse_fixf' if f == 'f' else 'sse_fix'}({a} {op} {b}, {a}, {b})"
    def horiz(self, o, f, op):
        n = 4 if f == 'f' else 2; h = n // 2
        return self.xop(o, 16, ' '.join(f'd_.{f}[{j}] = {self.fx(f, f"{{d}}.{f}[{2 * j}]", op, f"{{d}}.{f}[{2 * j + 1}]")};' for j in range(h)) + ' ' +
                        ' '.join(f'd_.{f}[{h + j}] = {self.fx(f, f"{{s}}.{f}[{2 * j}]", op, f"{{s}}.{f}[{2 * j + 1}]")};' for j in range(h)))
    def i_haddps(self, i, o): return self.horiz(o, 'f', '+')
    def i_hsubps(self, i, o): return self.horiz(o, 'f', '-')
    def i_haddpd(self, i, o): return self.horiz(o, 'g', '+')
    def i_hsubpd(self, i, o): return self.horiz(o, 'g', '-')
    def addsub(self, o, f, n):
        return self.xop(o, 16, ' '.join(f'd_.{f}[{j}] = {self.fx(f, f"{{d}}.{f}[{j}]", "-" if j % 2 == 0 else "+", f"{{s}}.{f}[{j}]")};' for j in range(n)))
    def i_addsubps(self, i, o): return self.addsub(o, 'f', 4)
    def i_addsubpd(self, i, o): return self.addsub(o, 'g', 2)
    # SSSE3
    def i_pshufb(self, i, o): return self.xop(o, 16, 'for (int k = 0; k < 16; k++) d_.b[k] = ({s}.b[k] & 0x80) ? 0 : {d}.b[{s}.b[k] & 15];')
    def i_palignr(self, i, o):
        n = o[2].imm & 0xff
        return self.xop(o, 16, f'uint8_t t_[32]; memcpy(t_, &{{s}}, 16); memcpy(t_ + 16, &{{d}}, 16); for (int k = 0; k < 16; k++) d_.b[k] = k + {n} < 32 ? t_[k + {n}] : 0;')
    def i_pmaddubsw(self, i, o): return self.xop(o, 16, 'for (int k = 0; k < 8; k++) d_.sw[k] = sat_s16((int){d}.b[2 * k] * {s}.sb[2 * k] + (int){d}.b[2 * k + 1] * {s}.sb[2 * k + 1]);')
    def i_pmulhrsw(self, i, o): return self.xop(o, 16, 'for (int k = 0; k < 8; k++) d_.sw[k] = (int16_t)(((((int32_t){d}.sw[k] * {s}.sw[k]) >> 14) + 1) >> 1);')
    def hpair(self, o, fld, n, op, sat=''):
        h = n // 2
        return self.xop(o, 16, f'for (int k = 0; k < {h}; k++) {{ d_.{fld}[k] = {sat}((int64_t){{d}}.{fld}[2 * k] {op} {{d}}.{fld}[2 * k + 1]); d_.{fld}[{h} + k] = {sat}((int64_t){{s}}.{fld}[2 * k] {op} {{s}}.{fld}[2 * k + 1]); }}')
    def i_phaddw(self, i, o): return self.hpair(o, 'sw', 8, '+')
    def i_phaddd(self, i, o): return self.hpair(o, 'sd', 4, '+')
    def i_phaddsw(self, i, o): return self.hpair(o, 'sw', 8, '+', 'sat_s16')
    def i_phsubw(self, i, o): return self.hpair(o, 'sw', 8, '-')
    def i_phsubd(self, i, o): return self.hpair(o, 'sd', 4, '-')
    def i_phsubsw(self, i, o): return self.hpair(o, 'sw', 8, '-', 'sat_s16')
    def i_pabsb(self, i, o): return self.xop(o, 16, 'for (int k = 0; k < 16; k++) d_.b[k] = (uint8_t)({s}.sb[k] < 0 ? -{s}.sb[k] : {s}.sb[k]);')
    def i_pabsw(self, i, o): return self.xop(o, 16, 'for (int k = 0; k < 8; k++) d_.w[k] = (uint16_t)({s}.sw[k] < 0 ? -{s}.sw[k] : {s}.sw[k]);')
    def i_pabsd(self, i, o): return self.xop(o, 16, 'for (int k = 0; k < 4; k++) d_.d[k] = {s}.sd[k] < 0 ? 0u - {s}.d[k] : {s}.d[k];')
    def psign(self, o, f, n): return self.xop(o, 16, f'for (int k = 0; k < {n}; k++) d_.{f}[k] = {{s}}.{f}[k] < 0 ? -{{d}}.{f}[k] : {{s}}.{f}[k] ? {{d}}.{f}[k] : 0;')
    def i_psignb(self, i, o): return self.psign(o, 'sb', 16)
    def i_psignw(self, i, o): return self.psign(o, 'sw', 8)
    def i_psignd(self, i, o): return self.psign(o, 'sd', 4)
    # SSE4.1
    def i_pmaxsb(self, i, o): return self.xbin(o, ('sb', 16), '{d} > {s} ? {d} : {s}')
    def i_pmaxsd(self, i, o): return self.xbin(o, ('sd', 4), '{d} > {s} ? {d} : {s}')
    def i_pmaxuw(self, i, o): return self.xbin(o, ('w', 8), '{d} > {s} ? {d} : {s}')
    def i_pmaxud(self, i, o): return self.xbin(o, ('d', 4), '{d} > {s} ? {d} : {s}')
    def i_pminsb(self, i, o): return self.xbin(o, ('sb', 16), '{d} < {s} ? {d} : {s}')
    def i_pminsd(self, i, o): return self.xbin(o, ('sd', 4), '{d} < {s} ? {d} : {s}')
    def i_pminuw(self, i, o): return self.xbin(o, ('w', 8), '{d} < {s} ? {d} : {s}')
    def i_pminud(self, i, o): return self.xbin(o, ('d', 4), '{d} < {s} ? {d} : {s}')
    def i_pcmpeqq(self, i, o): return self.xbin(o, ('q', 2), '{d} == {s} ? ~0ull : 0')
    def i_pcmpgtq(self, i, o): return self.xbin(o, ('sq', 2), '{d} > {s} ? -1ll : 0')
    def i_pmuldq(self, i, o): return self.xop(o, 16, 'd_.sq[0] = (int64_t){d}.sd[0] * {s}.sd[0]; d_.sq[1] = (int64_t){d}.sd[2] * {s}.sd[2];')
    def i_packusdw(self, i, o): return self.pack(o, 'sd', 4, 'w', 'sat_u16')
    def pmov(self, o, sf, df, n):
        # the source is the low n lanes: 16 / size-ratio bytes from memory
        size = n * {'b': 1, 'sb': 1, 'w': 2, 'sw': 2, 'd': 4, 'sd': 4}[sf]
        return self.xop(o, size, f'for (int k = 0; k < {n}; k++) d_.{df}[k] = {{s}}.{sf}[k];', '(xmm_t){0}')
    def i_pmovsxbw(self, i, o): return self.pmov(o, 'sb', 'sw', 8)
    def i_pmovsxbd(self, i, o): return self.pmov(o, 'sb', 'sd', 4)
    def i_pmovsxbq(self, i, o): return self.pmov(o, 'sb', 'sq', 2)
    def i_pmovsxwd(self, i, o): return self.pmov(o, 'sw', 'sd', 4)
    def i_pmovsxwq(self, i, o): return self.pmov(o, 'sw', 'sq', 2)
    def i_pmovsxdq(self, i, o): return self.pmov(o, 'sd', 'sq', 2)
    def i_pmovzxbw(self, i, o): return self.pmov(o, 'b', 'w', 8)
    def i_pmovzxbd(self, i, o): return self.pmov(o, 'b', 'd', 4)
    def i_pmovzxbq(self, i, o): return self.pmov(o, 'b', 'q', 2)
    def i_pmovzxwd(self, i, o): return self.pmov(o, 'w', 'd', 4)
    def i_pmovzxwq(self, i, o): return self.pmov(o, 'w', 'q', 2)
    def i_pmovzxdq(self, i, o): return self.pmov(o, 'd', 'q', 2)
    def i_pblendw(self, i, o):
        k = o[2].imm & 0xff
        return self.xop(o, 16, ' '.join(f'd_.w[{j}] = {{s}}.w[{j}];' for j in range(8) if k >> j & 1))
    def i_blendps(self, i, o):
        k = o[2].imm & 0xf
        return self.xop(o, 16, ' '.join(f'd_.d[{j}] = {{s}}.d[{j}];' for j in range(4) if k >> j & 1))
    def i_blendpd(self, i, o):
        k = o[2].imm & 3
        return self.xop(o, 16, ' '.join(f'd_.q[{j}] = {{s}}.q[{j}];' for j in range(2) if k >> j & 1))
    def blendv(self, o, f, n, top):
        m = self.xn(0)   # the mask is xmm0, whether or not the disassembler lists it
        return self.xop(o, 16, f'for (int k = 0; k < {n}; k++) if ({m}.{f}[k] >> {top}) d_.{f}[k] = {{s}}.{f}[k];')
    def i_pblendvb(self, i, o): return self.blendv(o, 'b', 16, 7)
    def i_blendvps(self, i, o): return self.blendv(o, 'd', 4, 31)
    def i_blendvpd(self, i, o): return self.blendv(o, 'q', 2, 63)
    def i_pinsrb(self, i, o): return [f'{self.xr(o[0])}.b[{o[2].imm & 15}] = (uint8_t){self.rd(o[1], 1)};']
    def i_pinsrd(self, i, o): return [f'{self.xr(o[0])}.d[{o[2].imm & 3}] = (uint32_t){self.rd(o[1], 4)};']
    def i_pinsrq(self, i, o): return [f'{self.xr(o[0])}.q[{o[2].imm & 1}] = (uint64_t){self.rd(o[1], 8)};']
    def i_pextrb(self, i, o): return [self.wr(o[0], f'{self.xr(o[1])}.b[{o[2].imm & 15}]')]
    def i_pextrd(self, i, o): return [self.wr(o[0], f'{self.xr(o[1])}.d[{o[2].imm & 3}]')]
    def i_pextrq(self, i, o): return [self.wr(o[0], f'{self.xr(o[1])}.q[{o[2].imm & 1}]')]
    def i_extractps(self, i, o): return [self.wr(o[0], f'{self.xr(o[1])}.d[{o[2].imm & 3}]')]
    def i_insertps(self, i, o):
        k = o[2].imm & 0xff; d = self.xr(o[0])
        src = f'{self.xr(o[1])}.d[{k >> 6 & 3}]' if o[1].type == X.X86_OP_REG else f'LD32(M, {self.ea(o[1])})'
        zero = ' '.join(f'{d}.d[{j}] = 0;' for j in range(4) if k >> j & 1)
        return [f'{{ uint32_t v_ = {src}; {d}.d[{k >> 4 & 3}] = v_; {zero} }}']
    def i_ptest(self, i, o):
        pre, s = self.xsrc(o[1]); d = self.xr(o[0])
        return ['{'] + pre + [f'uint64_t z_ = ({d}.q[0] & {s}.q[0]) | ({d}.q[1] & {s}.q[1]), c_ = (~{d}.q[0] & {s}.q[0]) | (~{d}.q[1] & {s}.q[1]);',
                              self.raw('(z_ ? 0 : FL_ZF) | (c_ ? 0 : FL_CF)'), '}']
    def i_movntdqa(self, i, o): return self.i_movdqa(i, o)
    def rnd(self, o, f, n, size, keep):
        k = o[2].imm & 0xff
        init = '{d}' if keep else '{s}'
        return self.xop(o, size, f'for (int k = 0; k < {n}; k++) d_.{f}[k] = sse_round({{s}}.{f}[k], {k}, c->mxcsr);', init)
    def i_roundps(self, i, o): return self.rnd(o, 'f', 4, 16, False)
    def i_roundpd(self, i, o): return self.rnd(o, 'g', 2, 16, False)
    def i_roundss(self, i, o): return self.rnd(o, 'f', 1, 4, True)
    def i_roundsd(self, i, o): return self.rnd(o, 'g', 1, 8, True)
    def i_phminposuw(self, i, o):
        return self.xop(o, 16, 'int m_ = 0; for (int k = 1; k < 8; k++) if ({s}.w[k] < {s}.w[m_]) m_ = k; d_.w[0] = {s}.w[m_]; d_.w[1] = (uint16_t)m_;', '(xmm_t){0}')
    def i_mpsadbw(self, i, o):
        k = o[2].imm & 7; a, b = (k >> 2) * 4, (k & 3) * 4
        return self.xop(o, 16, f'for (int j = 0; j < 8; j++) {{ int t_ = 0; for (int m = 0; m < 4; m++) {{ int x_ = {{d}}.b[{a} + j + m] - {{s}}.b[{b} + m]; t_ += x_ < 0 ? -x_ : x_; }} d_.w[j] = (uint16_t)t_; }}', '(xmm_t){0}')
    def dp(self, o, f, n):
        # the manual's order: each selected product (unselected = +0), then (p0 + p1) + (p2 + p3), each step with x86 NaN rules
        k = o[2].imm & 0xff; T = 'float' if f == 'f' else 'double'
        p = ' '.join(f'{T} p{j}_ = ({k} >> {4 + j} & 1) ? {self.fx(f, f"{{d}}.{f}[{j}]", "*", f"{{s}}.{f}[{j}]")} : 0;' for j in range(n))
        t = self.fx(f, 'p0_', '+', 'p1_') if n == 2 else self.fx(f, f'({self.fx(f, "p0_", "+", "p1_")})', '+', f'({self.fx(f, "p2_", "+", "p3_")})')
        if n == 4: t = f'{T} a_ = {self.fx(f, "p0_", "+", "p1_")}, b_ = {self.fx(f, "p2_", "+", "p3_")}; {T} t_ = {self.fx(f, "a_", "+", "b_")};'
        else: t = f'{T} t_ = {t};'
        return self.xop(o, 16, p + ' ' + t + f' for (int j = 0; j < {n}; j++) d_.{f}[j] = ({k} >> j & 1) ? t_ : 0;', '(xmm_t){0}')
    def i_dpps(self, i, o): return self.dp(o, 'f', 4)
    def i_dppd(self, i, o): return self.dp(o, 'g', 2)
    # SSE4.2 crc32 (Castagnoli, as the instruction computes it)
    def i_crc32(self, i, o):
        n = o[1].size; fn = {1: 'b', 2: 'h', 4: 'w', 8: 'd'}[n]
        return [self.wr(o[0], f'__builtin_arm_crc32c{fn}((uint32_t){self.rd(o[0], 4)}, {self.rd(o[1], n)})')]

    # ---------- emission ----------

    # ---------- output ----------
    def emit(self, prefix, outdir, shard_blocks=4000):
        self.prefix = prefix
        pe, ins = self.pe, self.rw.insns
        self.blocks = self.leaders()
        order = sorted(self.blocks)
        os.makedirs(outdir, exist_ok=True)
        gen = '/* generated by pe2mac/lift_a64.py - do not edit */\n'
        g64 = '#define GUEST64 1\n' if self.bits == 64 else ''
        # lifted 64-bit code sits in a section of its own, so the fault handler can tell a fault in it from one in ours
        # lifted code goes in the ordinary __text: past 128 MB of it (ImageMagick) a direct branch is out of reach,
        # and the linker places its branch islands only there. tools/daisy64.py links it between two markers
        # (a64lift_begin/end), which is how the runtime tells lifted code from its own.
        sect = ''
        # each file declares only the blocks it names: one header declaring every block was re-read by every file
        # (ScummVM: 3.7 million blocks, a 256 MB header, 3 GB and most of the time per file, about 4 hours in all)
        with open(os.path.join(outdir, f'{prefix}.h'), 'w') as f:
            f.write(gen + '#pragma once\n' + g64 + '#include "x86cpu.h"\n')
        def decls(names): return ''.join(f'__attribute__((visibility("hidden"))) void {n}(cpu_t *c);\n' for n in sorted(names))
        named = re.compile(r'\b' + re.escape(prefix) + r'_B[0-9a-f]+\b')
        files = []
        for k in range(0, len(order), shard_blocks):
            path = os.path.join(outdir, f'{prefix}_{k // shard_blocks:03d}.c')
            files.append(path)
            body = ''.join(self.block(r) for r in order[k:k + shard_blocks])
            with open(path, 'w') as f:
                f.write(gen + f'#include "{prefix}.h"\n' + decls(set(named.findall(body))) + sect + body)
        # the block map: every block start, sorted by guest address
        with open(os.path.join(outdir, f'{prefix}_map.c'), 'w') as f:
            if self.bits == 32:
                f.write(gen + f'#include "{prefix}.h"\n#include "pe2.h"\n' + decls(self.B(r) for r in order) + 'static const pe2_entry map[] = {\n')
                for r in order:
                    f.write(f'    {{{r + pe.base:#x}u, 0, (uint64_t)(uintptr_t){self.B(r)}}},\n')
                f.write(f'}};\nconst pe2_moddesc {prefix}_mod = {{{pe.base:#x}u, {len(order)}u, map, 0, 0}};\n')
            else:
                f.write(gen + f'#include "{prefix}.h"\n' + decls(self.B(r) for r in order) + 'static const a64_entry64 map[] = {\n')
                for r in order:
                    f.write(f'    {{{r + pe.base:#x}ull, {self.B(r)}}},\n')
                f.write(f'}};\nconst a64_mod64 {prefix}_mod = {{{pe.base:#x}ull, {len(order)}u, {int(self.vexmiss > 0)}u, map}};\n')
        files.append(os.path.join(outdir, f'{prefix}_map.c'))
        self.stats = dict(blocks=len(order), instructions=len(ins), shards=len(files) - 1)
        return files

    NO_ACCESS = ('lea', 'nop', 'prefetch', 'prefetchw', 'prefetcht0', 'prefetcht1', 'prefetcht2', 'prefetchnta')

    def faults(self, i):
        """an instruction that reads or writes memory other than through rsp (the stack is always mapped)"""
        if i.mnemonic in self.NO_ACCESS:
            return False
        for op in i.operands:
            if op.type == X.X86_OP_MEM and not (op.mem.base and self.reg(op.mem.base) == 'rsp'):
                return True
        return False

    def written(self, i):
        """the register-file pieces an instruction changes: base register names, and 'flags'"""
        try:
            _, wr = i.regs_access()
        except Exception:   # capstone cannot say: count everything as changed
            return set(self.gpr) | {'flags'}
        out = set()
        for r in wr:
            n = self.reg(r)
            if n in ('rflags', 'eflags', 'flags'):
                out.add('flags')
            elif n in self.names:
                out.add(self.names[n][0])
            elif n[:3] in ('xmm', 'ymm'):
                out.add('xmm' + n[3:])
        return out

    def xmm_regs(self, start):
        """(SSE registers the block reads or writes, those it writes), or None when capstone cannot say for one of
        its instructions (the block then uses cpu_t for all of them)"""
        ins, r, used, wrote = self.rw.insns, start, set(), set()
        while True:
            i = ins[r]; nxt = r + i.size
            try:
                rd, wr = i.regs_access()
            except Exception:
                return None
            for x in rd: n = self.reg(x); used |= {'xmm' + n[3:]} if n[:3] in ('xmm', 'ymm') else set()
            for x in wr: n = self.reg(x); wrote |= {'xmm' + n[3:]} if n[:3] in ('xmm', 'ymm') else set()
            if self.flow(i) or nxt in self.blocks or nxt not in ins: break
            r = nxt
        return used | wrote, wrote

    def sync_dirty(self, dirty, addr):
        st = [f'c->eip = {hx64(addr)};'] + [f'c->r[{self.reg_index[r]}] = {r};' for r in self.gpr if r in dirty]
        st += [f'c->x[{x[3:]}] = a64x{x[3:]};' for x in sorted(dirty) if x in self.xloc]
        if 'flags' in dirty:
            st.append('c->fop = fop; c->fres = fres; c->fa = fa; c->fb = fb; c->fcf = fcf;')
        # the barrier keeps these stores: without it they are dead to the compiler (the block's exit stores the same
        # fields again, and `restrict` says the access in between cannot touch them), and it keeps the access after
        # them. c is an operand: a clobber alone does not cover memory reached only through a restrict pointer.
        return ' '.join(st) + ' __asm__ volatile("" : : "r"(c) : "memory");'


    @staticmethod
    def flow(i):
        m = flow_mn(i.mnemonic)
        return m in JCC or m in LOOPS or m in ('jecxz', 'jrcxz', 'jmp', 'call', 'ret') or m in UNSUPPORTED

    def loops_to(self, start):
        """whether the block that starts at start branches straight back to its own start"""
        ins, base, r = self.rw.insns, self.pe.base, start
        while True:
            i = ins[r]; nxt = r + i.size
            if self.flow(i):
                o = i.operands
                return flow_mn(i.mnemonic) != 'call' and len(o) == 1 and o[0].type == X.X86_OP_IMM and o[0].imm - base == start
            if nxt in self.blocks or nxt not in ins: return False
            r = nxt

    def block(self, start):
        ins = self.rw.insns
        # the SSE registers live in locals for the block, like the general registers: in cpu_t every vector
        # operation went through memory (a store and a reload between each step of a 64-bit integer op in SSE)
        xr = self.xmm_regs(start)
        self.xloc, xw = (xr[0], xr[1]) if xr else ((), set())
        xload = ' '.join(f'xmm_t a64x{x[3:]} = c->x[{x[3:]}];' for x in sorted(self.xloc))
        xsync = ' '.join(f'c->x[{x[3:]}] = a64x{x[3:]};' for x in sorted(xw))
        self.SYNC, self.RELOAD = self.SYNC0 + (' ' + xsync if xsync else ''), self.RELOAD0 + (' ' + ' '.join(f'a64x{x[3:]} = c->x[{x[3:]}];' for x in sorted(self.xloc)) if self.xloc else '')
        out = [f'void {self.B(start)}(cpu_t *restrict c) {{', '    ' + self.LOAD + (' ' + xload if xload else '')]
        rva = start
        dirty = set()
        self.top = start if self.loops_to(start) else None
        if self.top is not None:
            out.append('    a64top: __attribute__((unused));')
            if self.precise:
                # coming round again, cpu_t holds the previous iteration's registers only where they were synced:
                # everything the block writes counts as unsynced at its start
                r = start
                while True:
                    i = ins[r]; dirty |= self.written(i); nxt = r + i.size
                    if self.flow(i) or nxt in self.blocks or nxt not in ins: break
                    r = nxt
        while True:
            i = ins[rva]
            out.append(f'    /* {i.address:08x} {i.mnemonic} {i.op_str} */')
            if i.address in TRACEPTS and self.bits == 32:
                out.append('    a64_tracept(' + hx64(i.address) + ', ' + ', '.join(self.gpr[:8]) + ');')
            if self.precise:
                if self.faults(i):
                    out.append('    ' + self.sync_dirty(dirty, i.address)); dirty = set()
                dirty |= self.written(i)
            stop = [self.SYNC, f'a64_unimpl(c, {hx64(i.address)}, "{i.mnemonic} {i.op_str}");']
            try:
                lines, ends = self.insn(rva, i)
            except Unlifted as e:
                self.unimpl[str(e)].append(i.address)
                self.vexmiss += (opcode_byte(i) in (0xc4, 0xc5) and i.mnemonic not in VEX_UNOFFERED) or i.mnemonic in SSE42_STR
                lines, ends = stop, True
            except (KeyError, IndexError, AttributeError, ValueError, TypeError) as e:
                self.unimpl[f'{i.mnemonic}:{type(e).__name__}'].append(i.address)
                self.vexmiss += (opcode_byte(i) in (0xc4, 0xc5) and i.mnemonic not in VEX_UNOFFERED) or i.mnemonic in SSE42_STR
                lines, ends = stop, True
            out += ['    ' + ln for ln in lines]
            if ends:
                break
            nxt = rva + i.size
            if nxt in self.blocks or nxt not in ins:
                out += ['    ' + ln for ln in self.goto(nxt)]
                break
            rva = nxt
        out.append('}\n')
        self.SYNC, self.RELOAD, self.xloc, self.top = self.SYNC0, self.RELOAD0, (), None
        return '\n'.join(out) + '\n'

    # ---------- AVX, AVX2, FMA ----------
    # A VEX instruction is its SSE twin given a separate first source (vaddps d, a, b is d = a; addps d, b) and, at 256
    # bits, the same operation on each 128-bit half. cpu_t keeps the upper halves in yh[]. A VEX.128 write zeroes the
    # upper half of each register it writes; a legacy SSE write leaves it alone (the hardware rule). The operations that
    # cross halves are written out below. tests/arm64/certify.py proves every form against x86.
    def vreg(self, op):
        """number of a vector register operand (xmm or ymm), else None"""
        if op.type != X.X86_OP_REG or isinstance(op, Reg): return None
        n = self.reg(op.reg)
        return int(n[3:]) if n[:3] in ('xmm', 'ymm') else None
    def isymm(self, op): return op.type == X.X86_OP_REG and not isinstance(op, Reg) and self.reg(op.reg).startswith('ymm')
    def vwide(self, o): return any(self.isymm(op) or (op.type == X.X86_OP_MEM and op.size == 32) for op in o)
    def vpart(self, op, hi, wide):
        """one 128-bit half of an operand, in the shape a legacy handler takes; an xmm operand of a 256-bit
        instruction (a shift count) is the same for both halves"""
        n = self.vreg(op)
        if n is not None:
            return XV(f'c->yh[{n}]' if hi and self.isymm(op) else self.xn(n))
        if op.type == X.X86_OP_MEM and wide and op.size == 32:
            return MemPart(op, 16 * hi, 16)
        return op
    def vset(self, op, lo, hi):
        """a whole ymm register from two xmm_t values (cpu_t too when the block keeps it in a local: capstone does
        not list every register these write)"""
        n = self.vreg(op); t = self.xn(n)
        return [f'{t} = {lo};' + (f' c->x[{n}] = {t};' if t != f'c->x[{n}]' else '') + f' c->yh[{n}] = {hi};']
    def v256(self, op, tag):
        """(prelude, [lo, hi]) copies of a 256-bit operand"""
        if op.type == X.X86_OP_MEM:
            return [f'xmm_t {tag}0, {tag}1; LDX(M, {self.ea(op)}, &{tag}0); LDX(M, {self.ea(MemPart(op, 16, 16))}, &{tag}1);'], [f'{tag}0', f'{tag}1']
        n = self.vreg(op)
        return [f'xmm_t {tag}0 = {self.xn(n)}, {tag}1 = c->yh[{n}];'], [f'{tag}0', f'{tag}1']
    def vzero_written(self, i):
        out = []
        for r in i.regs_access()[1]:
            n = self.reg(r)
            if n[:3] in ('xmm', 'ymm'):
                out.append(f'c->yh[{n[3:]}] = (xmm_t){{0}};')
        return out

    def vex(self, i, o, leg, h=None):
        """a VEX form through its legacy handler: NDS forms copy the first source into a temporary destination"""
        if opcode_byte(i) not in (0xc4, 0xc5):
            raise Unlifted(f'{i.mnemonic}: not VEX')
        h = h or getattr(self, 'i_' + leg)
        wide = self.vwide(o)
        if wide and (self.vreg(o[0]) is not None and not self.isymm(o[0]) or o[0].type == X.X86_OP_MEM and o[0].size != 32):
            raise Unlifted(f'{i.mnemonic}: crosses halves')   # a narrowing form with no handler of its own
        nds = len(o) >= 3 and self.vreg(o[1]) is not None and leg not in NOT_NDS
        out = []
        for hi in ((0, 1) if wide else (0,)):
            ops = [self.vpart(op, hi, wide) for op in o]
            if hi and leg in IMM_HI and o[-1].type == X.X86_OP_IMM:
                ops[-1] = Imm(o[-1].imm >> IMM_HI[leg])
            body = h(i, [XV('vd_')] + ops[2:]) if nds else h(i, ops)
            if body is None:
                raise Unlifted(i.mnemonic)
            out += (['{', f'xmm_t vd_ = {ops[1].c};'] + body + [f'{ops[0].c} = vd_; }}']) if nds else body
        return out + ([] if wide else self.vzero_written(i))

    def i_vzeroupper(self, i, o): return ['memset(c->yh, 0, sizeof c->yh);']
    def i_vzeroall(self, i, o):
        return ['memset(c->yh, 0, sizeof c->yh);'] + [f'{self.xn(k)} = (xmm_t){{0}};' + (f' c->x[{k}] = (xmm_t){{0}};' if self.xn(k) != f'c->x[{k}]' else '')
                                                       for k in range(8 if self.bits == 32 else 16)]
    def vbcast(self, i, o, f):
        sz = {'b': 1, 'w': 2, 'd': 4, 'q': 8}[f]
        pre, s = self.xsrc(self.vpart(o[1], 0, False), sz)
        return ['{'] + pre + [f'xmm_t v_; for (int k = 0; k < {16 // sz}; k++) v_.{f}[k] = {s}.{f}[0];'] + \
            self.vset(o[0], 'v_', 'v_' if self.isymm(o[0]) else '(xmm_t){0}') + ['}']
    def i_vbroadcastf128(self, i, o):
        pre, s = self.xsrc(o[1], 16)
        return ['{'] + pre + [f'xmm_t v_ = {s};'] + self.vset(o[0], 'v_', 'v_') + ['}']
    i_vbroadcasti128 = i_vbroadcastf128
    def i_vinsertf128(self, i, o):
        n = self.vreg(o[1]); pre, s = self.xsrc(self.vpart(o[2], 0, False), 16)
        lo, hi = (self.xn(n), 's2_') if o[3].imm & 1 else ('s2_', f'c->yh[{n}]')
        return ['{'] + pre + [f'xmm_t s2_ = {s}; xmm_t l_ = {lo}, h_ = {hi};'] + self.vset(o[0], 'l_', 'h_') + ['}']
    i_vinserti128 = i_vinsertf128
    def i_vextractf128(self, i, o):
        n = self.vreg(o[1]); v = f'c->yh[{n}]' if o[2].imm & 1 else self.xn(n)
        if o[0].type == X.X86_OP_MEM:
            return [f'memcpy(MEM({self.ea(o[0])}), &{v}, 16);']
        return ['{', f'xmm_t v_ = {v};'] + self.vset(o[0], 'v_', '(xmm_t){0}') + ['}']
    i_vextracti128 = i_vextractf128
    def i_vperm2f128(self, i, o):
        pa, A = self.v256(o[1], 'va'); pb, B = self.v256(o[2], 'vb'); im = o[3].imm
        sel = lambda k: '(xmm_t){0}' if im >> (4 * k + 3) & 1 else (A + B)[im >> 4 * k & 3]   # noqa: E731
        return ['{'] + pa + pb + [f'xmm_t l_ = {sel(0)}, h_ = {sel(1)};'] + self.vset(o[0], 'l_', 'h_') + ['}']
    i_vperm2i128 = i_vperm2f128
    def i_vpermq(self, i, o):
        p, S = self.v256(o[1], 'vs'); im = o[2].imm
        return ['{'] + p + [f'uint64_t q_[4] = {{{S[0]}.q[0], {S[0]}.q[1], {S[1]}.q[0], {S[1]}.q[1]}}; xmm_t l_, h_;'] + \
            [f'{("l_", "h_")[k >> 1]}.q[{k & 1}] = q_[{im >> 2 * k & 3}];' for k in range(4)] + self.vset(o[0], 'l_', 'h_') + ['}']
    i_vpermpd = i_vpermq
    def i_vpermd(self, i, o):
        pi, I = self.v256(o[1], 'vi'); pt, T = self.v256(o[2], 'vt')
        return ['{'] + pi + pt + [f'uint32_t t_[8]; memcpy(t_, &{T[0]}, 16); memcpy(t_ + 4, &{T[1]}, 16); xmm_t l_, h_;',
                                  f'for (int k = 0; k < 4; k++) {{ l_.d[k] = t_[{I[0]}.d[k] & 7]; h_.d[k] = t_[{I[1]}.d[k] & 7]; }}'] + \
            self.vset(o[0], 'l_', 'h_') + ['}']
    i_vpermps = i_vpermd
    def i_vpermilps(self, i, o):
        if o[2].type == X.X86_OP_IMM:
            return self.vex(i, o, 'pshufd')
        return self.vex(i, o, 'permilps', lambda i, o: self.xop(o, 16, 'for (int k = 0; k < 4; k++) d_.d[k] = {d}.d[{s}.d[k] & 3];'))
    def i_vpermilpd(self, i, o):
        if o[2].type == X.X86_OP_IMM:
            return self.vex(i, o, 'permilpdi', lambda i, o: self.xop(o, 16, f'd_.q[0] = {{s}}.q[{o[2].imm & 1}]; d_.q[1] = {{s}}.q[{o[2].imm >> 1 & 1}];'))
        return self.vex(i, o, 'permilpd', lambda i, o: self.xop(o, 16, 'for (int k = 0; k < 2; k++) d_.q[k] = {d}.q[{s}.q[k] >> 1 & 1];'))
    def i_vpblendd(self, i, o):
        return self.vex(i, o, 'pblendd', lambda i, o: self.xop(o, 16, f'for (int k = 0; k < 4; k++) if ({o[2].imm} >> k & 1) d_.d[k] = {{s}}.d[k];'))
    def vblendv(self, i, o, f, n, top):
        return self.vex(i, o, 'blendv', lambda i, o: self.xop(o, 16, f'for (int k = 0; k < {n}; k++) if ({self.xr(o[2])}.{f}[k] >> {top}) d_.{f}[k] = {{s}}.{f}[k];'))
    def i_vblendvps(self, i, o): return self.vblendv(i, o, 'd', 4, 31)
    def i_vblendvpd(self, i, o): return self.vblendv(i, o, 'q', 2, 63)
    def i_vpblendvb(self, i, o): return self.vblendv(i, o, 'b', 16, 7)
    def vshiftv(self, i, o, f, n, w, kind):
        e = {'l': f'{{s}}.{f}[k] > {w - 1} ? 0 : {{d}}.{f}[k] << {{s}}.{f}[k]', 'r': f'{{s}}.{f}[k] > {w - 1} ? 0 : {{d}}.{f}[k] >> {{s}}.{f}[k]',
             'a': f'(uint{w}_t)({{d}}.s{f}[k] >> ({{s}}.{f}[k] > {w - 1} ? {w - 1} : {{s}}.{f}[k]))'}[kind]
        return self.vex(i, o, 'shv', lambda i, o: self.xop(o, 16, f'for (int k = 0; k < {n}; k++) d_.{f}[k] = {e};'))
    def i_vpsllvd(self, i, o): return self.vshiftv(i, o, 'd', 4, 32, 'l')
    def i_vpsllvq(self, i, o): return self.vshiftv(i, o, 'q', 2, 64, 'l')
    def i_vpsrlvd(self, i, o): return self.vshiftv(i, o, 'd', 4, 32, 'r')
    def i_vpsrlvq(self, i, o): return self.vshiftv(i, o, 'q', 2, 64, 'r')
    def i_vpsravd(self, i, o): return self.vshiftv(i, o, 'd', 4, 32, 'a')

    def fma(self, o, form, kind, neg, sub):
        """d = +-(a * b) +- c with one rounding; form names which operands are a, b and c (132: d * op3 + op2).
        sub: 0 add, 1 subtract, 'even'/'odd' subtract on those elements only (fmaddsub, fmsubadd)"""
        f, n, sz, t = {'ps': ('f', 4, 16, 'float'), 'pd': ('g', 2, 16, 'double'), 'ss': ('f', 1, 4, 'float'), 'sd': ('g', 1, 8, 'double')}[kind]
        pre, s3 = self.xsrc(o[2], sz); d = self.xr(o[0]); s2 = self.xr(o[1])
        a, b, c = {'132': ('x1', 'x3', 'x2'), '213': ('x2', 'x1', 'x3'), '231': ('x2', 'x3', 'x1')}[form]
        cond = {0: '0', 1: '1', 'even': '!(k & 1)', 'odd': '(k & 1)'}[sub]
        fn = 'fmaf' if f == 'f' else 'fma'
        return ['{'] + pre + [f'xmm_t d_ = {d}; for (int k = 0; k < {n}; k++) {{ {t} x1 = {d}.{f}[k], x2 = {s2}.{f}[k], x3 = {s3}.{f}[k], c_ = {c};',
                              f'if ({cond}) c_ = -c_; d_.{f}[k] = fma_fix{f}({fn}({"-" if neg else ""}{a}, {b}, c_), x1, x2, x3); }} {d} = d_; }}']

    def vwiden(self, i, o, leg, shift):
        """vpmovzx/vpmovsx/vcvtdq2pd/vcvtps2pd into a ymm register: the legacy form twice, the upper half from the
        source moved down by what the lower half used"""
        if not self.isymm(o[0]):
            return self.vex(i, o, leg)
        h = getattr(self, 'i_' + leg); n = self.vreg(o[0])
        if o[1].type == X.X86_OP_MEM:
            pre, lo, hi = [], o[1], MemPart(o[1], shift, 16)
        else:
            sx = self.xn(self.vreg(o[1]))
            pre, lo, hi = [f'xmm_t vw_ = {{0}}; memcpy(&vw_, (uint8_t *)&{sx} + {shift}, {16 - shift});'], XV(sx), XV('vw_')
        t = self.xn(n)
        return ['{'] + pre + h(i, [XV(f'c->yh[{n}]'), hi]) + h(i, [XV(t), lo]) + ([f'c->x[{n}] = {t};'] if t != f'c->x[{n}]' else []) + ['}']
    def vnarrow(self, i, o, leg):
        """vcvtpd2ps/vcvtpd2dq/vcvttpd2dq from a ymm source: each half gives two lanes"""
        if not self.vwide(o):
            return self.vex(i, o, leg)
        h = getattr(self, 'i_' + leg)
        return ['{', 'xmm_t n0_ = {0}, n1_ = {0};'] + h(i, [XV('n0_'), self.vpart(o[1], 0, True)]) + h(i, [XV('n1_'), self.vpart(o[1], 1, True)]) + \
            ['n0_.q[1] = n1_.q[0];'] + self.vset(o[0], 'n0_', '(xmm_t){0}') + ['}']
    def i_vcvtpd2ps(self, i, o): return self.vnarrow(i, o, 'cvtpd2ps')
    def i_vcvtpd2dq(self, i, o): return self.vnarrow(i, o, 'cvtpd2dq')
    def i_vcvttpd2dq(self, i, o): return self.vnarrow(i, o, 'cvttpd2dq')
    def i_vcvtdq2pd(self, i, o): return self.vwiden(i, o, 'cvtdq2pd', 8)
    def i_vcvtps2pd(self, i, o): return self.vwiden(i, o, 'cvtps2pd', 8)

    def i_vptest(self, i, o):
        if not self.vwide(o):
            return self.vex(i, o, 'ptest')
        pa, A = self.v256(o[0], 'va'); pb, B = self.v256(o[1], 'vb')
        return ['{'] + pa + pb + [f'uint64_t z_ = 0, c_ = 0; for (int k = 0; k < 2; k++) {{ z_ |= ({A[0]}.q[k] & {B[0]}.q[k]) | ({A[1]}.q[k] & {B[1]}.q[k]);'
                                  f' c_ |= (~{A[0]}.q[k] & {B[0]}.q[k]) | (~{A[1]}.q[k] & {B[1]}.q[k]); }}', self.raw('(z_ ? 0 : FL_ZF) | (c_ ? 0 : FL_CF)'), '}']
    def vmask(self, i, o, leg, f, n, top):
        if not self.vwide(o):
            return self.vex(i, o, leg)
        p, S = self.v256(o[1], 'vs')
        return ['{'] + p + [f'uint32_t m_ = 0; for (int k = 0; k < {n}; k++) m_ |= ({S[0]}.{f}[k] >> {top} & 1) << k | ({S[1]}.{f}[k] >> {top} & 1) << (k + {n});',
                            self.wr(o[0], 'm_'), '}']
    def i_vmovmskps(self, i, o): return self.vmask(i, o, 'movmskps', 'd', 4, 31)
    def i_vmovmskpd(self, i, o): return self.vmask(i, o, 'movmskpd', 'q', 2, 63)
    def i_vpmovmskb(self, i, o): return self.vmask(i, o, 'pmovmskb', 'b', 16, 7)
    def maskmov(self, i, o, f, w):
        """masked loads and stores touch only the elements the mask selects (programs use them at buffer ends)"""
        wide = self.vwide(o); store = o[0].type == X.X86_OP_MEM; out = []
        for hi in ((0, 1) if wide else (0,)):
            ops = [self.vpart(op, hi, wide) for op in o]
            mem = MemPart(o[0] if store else o[2], 16 * hi, 16) if wide else (o[0] if store else o[2])
            k = f'for (int k = 0; k < {16 // w}; k++) if ({ops[1].c}.{f}[k] >> {8 * w - 1})'
            a = f'MEM(({self.A})({self.ea(mem)}) + {w}u * k)'
            out.append(f'{k} memcpy({a}, &{ops[2].c}.{f}[k], {w});' if store else f'{{ xmm_t r_ = {{0}}; {k} memcpy(&r_.{f}[k], {a}, {w}); {ops[0].c} = r_; }}')
        return out + ([] if wide or store else self.vzero_written(i))
    def i_vmaskmovps(self, i, o): return self.maskmov(i, o, 'd', 4)
    def i_vmaskmovpd(self, i, o): return self.maskmov(i, o, 'q', 8)
    i_vpmaskmovd = i_vmaskmovps
    i_vpmaskmovq = i_vmaskmovpd
    def gather(self, i, o, wi, wd):
        m = o[1].mem; ix = self.reg(m.index)
        if m.segment or not ix[:3] in ('xmm', 'ymm'):
            raise Unlifted(f'{i.mnemonic}: address')
        dst, xi, mk = self.vreg(o[0]), int(ix[3:]), self.vreg(o[2])
        n = min((32 if self.isymm(o[0]) else 16) // wd, (32 if ix.startswith('ymm') else 16) // wi)
        base = f'({self.A})({self.areg(self.reg(m.base))})' if m.base else '0'
        ld = lambda v, r: f'memcpy({v}, &{self.xn(r)}, 16); memcpy({v} + 16, &c->yh[{r}], 16);'   # noqa: E731
        return ['{', 'uint8_t D_[32], I_[32], K_[32];', ld('D_', dst), ld('I_', xi), ld('K_', mk),
                f'for (int k = 0; k < {n}; k++) {{ int{8 * wi}_t ix_; uint{8 * wd}_t km_; memcpy(&ix_, I_ + {wi} * k, {wi}); memcpy(&km_, K_ + {wd} * k, {wd});',
                f'  if (km_ >> {8 * wd - 1}) memcpy(D_ + {wd} * k, MEM({base} + ({self.A})((int64_t)ix_ * {m.scale}) + ({self.A})({m.disp}ll)), {wd}); }}',
                f'memset(D_ + {n * wd}, 0, {32 - n * wd}); xmm_t l_, h_; memcpy(&l_, D_, 16); memcpy(&h_, D_ + 16, 16);'] + \
            self.vset(o[2], '(xmm_t){0}', '(xmm_t){0}') + self.vset(o[0], 'l_', 'h_') + ['}']

    # ---------- BMI1, BMI2 ----------
    def bmi_flags(self, w, cf):
        return self.raw(f'(r == 0 ? FL_ZF : 0) | (r >> {w - 1} & 1 ? FL_SF : 0) | ({cf} ? FL_CF : 0)')
    def bmi(self, o, expr, cf='0', flags=True, src=1):
        s = o[0].size; T = 'uint32_t' if s == 4 else 'uint64_t'
        out = ['{', f'{T} v = {self.rd(o[src])};'] + ([f'{T} u = {self.rd(o[src + 1])};'] if len(o) > src + 1 and o[src + 1].type != X.X86_OP_IMM else [])
        out += [f'{T} r = {expr};', self.wr(o[0], 'r')] + ([self.bmi_flags(8 * s, cf)] if flags else []) + ['}']
        return out
    def i_andn(self, i, o): return self.bmi(o, '~v & u')
    def i_blsi(self, i, o): return self.bmi(o, '-v & v', 'v != 0')
    def i_blsmsk(self, i, o): return self.bmi(o, '(v - 1) ^ v', 'v == 0')
    def i_blsr(self, i, o): return self.bmi(o, '(v - 1) & v', 'v == 0')
    def i_bextr(self, i, o):
        w = 8 * o[0].size
        return self.bmi(o, f'(u & 0xff) >= {w} ? 0 : (u >> 8 & 0xff) >= {w} ? v >> (u & 0xff) : v >> (u & 0xff) & ((v - v + 1) << (u >> 8 & 0xff)) - 1')
    def i_bzhi(self, i, o):
        w = 8 * o[0].size
        return self.bmi(o, f'(u & 0xff) < {w} ? v & (((v - v + 1) << (u & 0xff)) - 1) : v', f'(u & 0xff) > {w - 1}')
    def i_shlx(self, i, o): return self.bmi(o, f'v << (u & {8 * o[0].size - 1})', flags=False)
    def i_shrx(self, i, o): return self.bmi(o, f'v >> (u & {8 * o[0].size - 1})', flags=False)
    def i_sarx(self, i, o):
        w = 8 * o[0].size
        return self.bmi(o, f'(uint{w}_t)((int{w}_t)v >> (u & {w - 1}))', flags=False)
    def i_rorx(self, i, o):
        w = 8 * o[0].size; n = o[2].imm & (w - 1)
        return self.bmi(o, f'v >> {n} | v << {w - n}' if n else 'v', flags=False)
    def i_pdep(self, i, o): return self.bmi(o, f'a64_pdep(v, u, {8 * o[0].size})', flags=False)
    def i_pext(self, i, o): return self.bmi(o, f'a64_pext(v, u, {8 * o[0].size})', flags=False)
    def i_mulx(self, i, o):
        s = o[0].size
        if s == 4:
            p = [f'uint64_t p = (uint64_t){self.rd(Reg("edx", 4))} * {self.rd(o[2])};', self.wr(o[1], '(uint32_t)p'), self.wr(o[0], 'p >> 32')]
        else:
            p = [f'unsigned __int128 p = (unsigned __int128){self.rd(Reg("rdx", 8))} * {self.rd(o[2])};', self.wr(o[1], '(uint64_t)p'), self.wr(o[0], '(uint64_t)(p >> 64)')]
        return ['{'] + p + ['}']
    def i_xgetbv(self, i, o):
        return [self.wr(Reg('eax', 4), '7'), self.wr(Reg('edx', 4), '0')]   # XCR0: x87, SSE and AVX state enabled


class Slim64:
    """One decoded instruction as the 64-bit lifter keeps it: 1 KB each made ffmpeg.exe (13 million instructions)
    need 13 GB. Only the fields read all the time are kept; the bytes are read back from the image and anything else
    (operands, op_str, ...) decodes them again when asked."""
    __slots__ = ('address', 'size', 'mnemonic', '_pre', '_d')
    _last = (None, None)

    def __init__(self, insn, d):
        self.address, self.size, self.mnemonic, self._d = insn.address, insn.size, sys.intern(insn.mnemonic), d
        p = insn.prefix; self._pre = p[0] | p[1] << 8 | p[2] << 16 | p[3] << 24

    @property
    def prefix(self): p = self._pre; return [p & 255, p >> 8 & 255, p >> 16 & 255, p >> 24 & 255]

    @property
    def bytes(self):
        r = self.address - self._d.pe.base; return bytes(self._d.pe.img[r:r + self.size])

    def __getattr__(self, name):
        key, full = Slim64._last
        if key is not self:
            full = next(self._d.cs.disasm(self.bytes, self.address, 1)); Slim64._last = (self, full)
        return getattr(full, name)


class Disc64:
    """Code discovery for a 64-bit PE: the function table (.pdata) gives every function that has unwind data, and its
    whole range is decoded (switch case blocks included, which no recursive descent reaches); the entry point, the
    exports, relocated pointers into code (vtables, callbacks) and RIP-relative addresses of code (lea rcx, [func])
    are followed by recursive descent, which finds leaf functions that have no .pdata entry."""

    def __init__(self, path, base=None):
        from pe2mac.pe64 import PE64
        self.pe = pe = PE64(path)
        if not pe.is64:
            raise SystemExit(f'{path}: not a 64-bit program')
        if base and base != pe.base:
            self.guess_relocs = True   # only the arm64 build moves a module that has none (see rebase)
            self.rebase(base)
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cs.detail = True
        self.insns, self.entries, self.problems = {}, set(), defaultdict(list)
        self.import_targets = ()
        self.code = [(va, va + sz) for _, va, sz, _, _, ch in pe.secs if ch & 0x20000000]

    def rebase(self, base):
        """move the image to base: every 64-bit relocation gets the difference (the lifted code then holds the new
        addresses, and the image written for the runtime is this relocated one)"""
        pe = self.pe
        r, n = pe.dirs[5]
        delta, end = base - pe.base, r + n
        if not n:
            # a program built without relocations (older MinGW-w64: base 0x400000, relocations stripped). Apple silicon
            # reserves the first 4 GB of every process, so it cannot stay at its own address. Its code is
            # mostly position-independent (RIP-relative; the few absolute code operands are moved at the end), and what
            # pins it is the 64-bit pointers in its data: every aligned quadword outside the code
            # that holds an address inside the image is one of those (vtables, pointer tables, the TLS and load
            # config directories), and is moved as a relocation would move it.
            if not getattr(self, 'guess_relocs', False):
                raise SystemExit(f'{pe.path}: no relocations, cannot move it to {base:#x}')
            lo, hi, k = pe.base, pe.base + pe.size, 0
            # the loader's own tables hold offsets, not addresses, and an offset past 4 MB looks like one: the
            # import descriptors, name and address tables (Rocks'n'Diamonds: an import table offset was "moved" and the
            # loader read 400 MB past the image), exports, resources, unwind entries, debug and delay-load data
            skip = [(dv, dv + ds) for d, (dv, ds) in enumerate(pe.dirs[:14]) if dv and ds and d in (0, 1, 2, 3, 6, 12, 13)]
            iv = pe.dirs[1][0]
            while iv and iv + 20 <= pe.size and struct.unpack_from('<I', pe.img, iv + 12)[0]:
                for t in struct.unpack_from('<IIIII', pe.img, iv)[0::4]:
                    e = t
                    while t and e + 8 <= pe.size and struct.unpack_from('<Q', pe.img, e)[0]: e += 8
                    if t: skip.append((t, e + 8))
                iv += 20
            def skipped(a): return any(s0 <= a < s1 for s0, s1 in skip)
            # the end of a string is not a pointer: with a large image (Rocks'n'Diamonds reaches 80 MB with its .bss)
            # the last few characters of a string and its zero padding ("ode" then five zeros, 0x65646f) read as an
            # address inside it. Moving one rewrote the text: a config token stopped matching its suffix and the
            # game's own list check found one entry too many. A word that carries on the text before it (printable
            # byte before it; printable bytes, then only zeros) is left alone. A real pointer table is preceded by
            # another pointer or a zero, whose last byte is 0.
            def text_tail(a, v):
                if a == 0 or not 0x20 <= pe.img[a - 1] < 0x7f: return False
                bs = v.to_bytes(8, 'little').rstrip(b'\0')
                return bool(bs) and all(0x20 <= c < 0x7f for c in bs)
            for _, va, sz, _, _, ch in pe.secs:
                if ch & 0x20000000:
                    # MinGW keeps its constructor and destructor lists in the code section (__CTOR_LIST__ and
                    # __DTOR_LIST__ at the end of .text: -1, the functions, 0). Rocks'n'Diamonds' start-up called an
                    # unmoved constructor at its old address
                    for a in range(va, min(va + sz, pe.size) - 15, 8):
                        if struct.unpack_from('<Q', pe.img, a)[0] != 2 ** 64 - 1: continue
                        e, ok = a + 8, []
                        while e + 8 <= min(va + sz, pe.size):
                            v = struct.unpack_from('<Q', pe.img, e)[0]
                            if not v: break
                            if not (lo + 0x1000 <= v < hi): ok = None; break
                            ok.append(e); e += 8
                        if ok and e + 8 <= min(va + sz, pe.size) and len(ok) <= 4096:
                            for q in ok: struct.pack_into('<Q', pe.img, q, struct.unpack_from('<Q', pe.img, q)[0] + delta); k += 1
                    continue
                # the image base itself is a pointer too when it sits in read-only data: MinGW's .refptr.__ImageBase
                # (Rocks'n'Diamonds' start-up reads the "MZ" through it). Elsewhere a bare 0x400000 is more likely a size
                lo1 = lo if not ch & 0x80000000 else lo + 0x1000
                for a in range(va, min(va + sz, pe.size) - 7, 8):
                    v = struct.unpack_from('<Q', pe.img, a)[0]
                    if lo1 <= v < hi and skipped(a): continue
                    if lo1 <= v < hi and text_tail(a, v): continue
                    if lo1 <= v < hi: struct.pack_into('<Q', pe.img, a, v + delta); k += 1
            print(f'{os.path.basename(pe.path)}: no relocations; moved {k} pointers in its data to {base:#x}')
            # its code is not position-independent either: array indexing names image addresses beside a register
            # (Rocks'n'Diamonds: leaq 0x62b920(%r11), testb $8, 0x6cf70f(%rsi), and addq $0x62b920, %r11 to make a
            # loop's end - its config suffix tables went unread and its list check failed); Lifter.ea and rd move them
            self.moved = (lo + 0x1000, hi, delta, [(va, va + min(sz, raw)) for _, va, sz, raw, _, ch in pe.secs if raw])
            pe.base = base
            return
        while r < end:
            pg, sz = struct.unpack_from('<II', pe.img, r)
            if sz < 8: break
            for k in range((sz - 8) // 2):
                e = struct.unpack_from('<H', pe.img, r + 8 + 2 * k)[0]
                t, a = e >> 12, pg + (e & 0xfff)
                if t == 10: struct.pack_into('<Q', pe.img, a, (struct.unpack_from('<Q', pe.img, a)[0] + delta) & (2 ** 64 - 1))
                elif t: raise SystemExit(f'{pe.path}: relocation type {t}')
            r += sz
        pe.base = base

    def in_code(self, rva):
        return any(a <= rva < b for a, b in self.code)

    def u32(self, r): return struct.unpack_from('<I', self.pe.img, r)[0]

    def decode(self, start, end=None):
        """recursive descent from start; with end, a linear sweep of [start, end) as well"""
        work, img, base = [start], self.pe.img, self.pe.base
        while work:
            rva = work.pop()
            while self.in_code(rva) and (end is None or rva < end):
                if rva in self.insns:
                    # already decoded (reached earlier from a call or lea): descent stops here, but the sweep goes on
                    # past it, or the cases of a jump table after it are never decoded (a WndProc reached by its lea)
                    if end is None: break
                    rva += self.insns[rva].size; continue
                try:
                    i = next(self.cs.disasm(bytes(img[rva:rva + 16]), rva + base, 1))
                except StopIteration:
                    self.problems['undecodable'].append(rva)
                    break
                self.insns[rva] = Slim64(i, self)
                m = flow_mn(i.mnemonic)
                if m in JCC or m in LOOPS or m in ('jmp', 'call', 'jrcxz', 'jecxz'):
                    op = i.operands[0]
                    if op.type == X.X86_OP_IMM:
                        t = op.imm - base
                        work.append(t)
                        if m == 'call': self.entries.add(t)
                    elif op.type == X.X86_OP_MEM and op.mem.base == X.X86_REG_RIP and m == 'jmp':
                        pass            # an import thunk: jmp [rip + iat slot]
                for op in i.operands:   # lea rcx, [rip + func]: a callback or a thread start
                    if op.type == X.X86_OP_MEM and op.mem.base == X.X86_REG_RIP and i.mnemonic == 'lea':
                        t = i.address + i.size + op.mem.disp - base
                        if self.in_code(t): work.append(t); self.entries.add(t)
                if end is None and m in ('ret', 'jmp', 'int3', 'ud2', 'hlt'):
                    break
                rva += i.size
            end = None                  # the linear sweep covers the first range only

    def scope_targets(self, begin, end, unwind):
        img = self.pe.img
        if unwind & 1 or unwind + 4 > len(img):
            return []
        flags, ncodes = img[unwind] >> 3, img[unwind + 2]
        if not flags & 3:
            return []
        h = unwind + 4 + 2 * ((ncodes + 1) & ~1) + 4      # past the codes and the handler's address
        if h + 4 > len(img):
            return []
        # the handler itself (often the import thunk of __C_specific_handler): the runtime calls it by this address
        handler = struct.unpack_from('<I', img, h - 4)[0]
        out = [handler] if self.in_code(handler) else []
        n = struct.unpack_from('<I', img, h)[0]
        if not 0 < n <= 64 or h + 4 + 16 * n > len(img):
            return out
        for k in range(n):
            sb, se, filt, jump = struct.unpack_from('<IIII', img, h + 4 + 16 * k)
            if not (begin <= sb < se <= end):
                return out[:1]                          # not a scope table (a C++ handler's data, for one)
            out += [x for x in (filt, jump) if x > 1 and self.in_code(x)]
        return out

    def cxx_targets(self, begin, end, unwind):
        """catch continuations in __CxxFrameHandler4's compressed tables (the layout of vcruntime's ehdata4)"""
        img = self.pe.img; L = len(img)
        if unwind & 1 or unwind + 4 > L: return []
        flags, ncodes = img[unwind] >> 3, img[unwind + 2]
        if not flags & 3 or flags & 4: return []
        h = unwind + 4 + 2 * ((ncodes + 1) & ~1) + 4
        if h + 4 > L: return []
        fi = struct.unpack_from('<I', img, h)[0]
        if not 0 < fi < L - 16: return []
        if struct.unpack_from('<I', img, fi)[0] in (0x19930520, 0x19930521, 0x19930522):
            # __CxxFrameHandler3: the continuation is what the catch funclet returns, but the funclets themselves (the
            # unwind actions and each catch's addressOfHandler) can be jump thunks of an incrementally linked program that
            # nothing else reaches (supertux.exe: a catch(...) through a thunk at 0x140013557)
            out = []
            try:
                _, maxst, um, ntry, tm = struct.unpack_from('<IiIII', img, fi)
                for k in range(maxst if 0 < maxst <= 65536 and 0 < um < L else 0):
                    act = struct.unpack_from('<I', img, um + 8 * k + 4)[0]
                    if act and self.in_code(act): out.append(act)
                for k in range(ntry if 0 < ntry <= 4096 and 0 < tm < L else 0):
                    nc, ha = struct.unpack_from('<iI', img, tm + 20 * k + 12)
                    for c in range(nc if 0 < nc <= 256 and 0 < ha < L else 0):
                        h = struct.unpack_from('<I', img, ha + 20 * c + 12)[0]
                        if h and self.in_code(h): out.append(h)
            except struct.error:
                pass
            return out
        neg = (1, 2, 1, 3, 1, 2, 1, 4, 1, 2, 1, 3, 1, 2, 1, 5)
        def uns(p):
            n = neg[img[p] & 15]; v = struct.unpack_from('<I', img, p + n - 4)[0]   # the 4 bytes that end the field
            return v >> (32 - 7 * n if n < 5 else 0), p + n
        def sint(p): return struct.unpack_from('<i', img, p)[0], p + 4
        out = []
        try:
            hd = img[fi]; p = fi + 1
            if hd & 0x80 or not hd & 0x18: return []
            if hd & 4: _, p = uns(p)
            um, tb = 0, 0
            if hd & 8: um, p = sint(p)
            if hd & 0x10: tb, p = sint(p)
            if 0 < um < L:
                # the unwind map: each destructor action is a funclet the runtime calls while unwinding
                nu, q = uns(um)
                for _ in range(nu if 0 < nu <= 4096 else 0):
                    ty, q = uns(q); ty &= 3
                    if ty:
                        c, q = sint(q)
                        if self.in_code(c): out.append(c)
                        if ty != 3: _, q = uns(q)
            if not 0 < tb < L: return out
            nt, p = uns(tb)
            if not 0 < nt <= 256: return out
            for _ in range(nt):
                _, p = uns(p); _, p = uns(p); _, p = uns(p); ha, p = sint(p)
                if not 0 < ha < L: return out
                nh, q = uns(ha)
                if not 0 < nh <= 64: return out
                for _ in range(nh):
                    th = img[q]; q += 1
                    if th & 1: _, q = uns(q)
                    if th & 2: _, q = sint(q)
                    if th & 4: _, q = uns(q)
                    # the catch funclet: usually in .pdata already, but an incrementally linked program points the
                    # table at its jump thunk, which nothing else reaches (supertux.exe called one that was not lifted)
                    c, q = sint(q)
                    if self.in_code(c): out.append(c)
                    for _ in range((th >> 4) & 3):
                        if th & 8: c, q = sint(q)
                        else: c, q = uns(q); c += begin
                        if begin <= c < end + 0x10000 and self.in_code(c): out.append(c)
        except (struct.error, IndexError):
            return out
        return out

    def throw_targets(self, ti):
        """the code a ThrowInfo names (vcruntime's ehdata: attributes, pmfnUnwind, pForwardCompat, pCatchableTypeArray;
        each CatchableType: properties, pType, mdisp, pdisp, vdisp, sizeOrOffset, copyFunction), or [] when ti is not one"""
        img = self.pe.img; L = len(img)
        if self.in_code(ti) or not 0 < ti <= L - 16: return []
        attrs, unw, fwd, cta = struct.unpack_from('<IIII', img, ti)
        if attrs >= 0x20 or (unw and not self.in_code(unw)) or (fwd and not self.in_code(fwd)) or not 0 < cta <= L - 4: return []
        n = struct.unpack_from('<I', img, cta)[0]
        if not 1 <= n <= 64 or cta + 4 + 4 * n > L: return []
        out = [x for x in (unw, fwd) if x]
        for k in range(n):
            ct = struct.unpack_from('<I', img, cta + 4 + 4 * k)[0]
            if not 0 < ct <= L - 28: return []
            props, ptype, _, pdisp, _, size, copy = struct.unpack_from('<IIiiiII', img, ct)
            if props >= 0x20 or not 0 < ptype < L or pdisp < -1 or size >= 1 << 24 or (copy and not self.in_code(copy)): return []
            if copy: out.append(copy)
        return out

    def discover(self):
        pe = self.pe
        seeds = [pe.entry]
        er, _ = pe.dirs[0]
        if er:      # exports
            n, afn = struct.unpack_from('<I', pe.img, er + 20)[0], struct.unpack_from('<I', pe.img, er + 28)[0]
            seeds += [self.u32(afn + 4 * k) for k in range(n) if self.in_code(self.u32(afn + 4 * k))]
        pr, psz = pe.dirs[3]
        funcs = [struct.unpack_from('<III', pe.img, pr + 12 * k)[:2] for k in range(psz // 12)] if pr else []
        rr, rsz = pe.dirs[5]
        p, relocs = rr, []
        while rr and p < rr + rsz:
            page, bsz = struct.unpack_from('<II', pe.img, p)
            if bsz < 8: break
            for k in range((bsz - 8) // 2):
                e = struct.unpack_from('<H', pe.img, p + 8 + 2 * k)[0]
                if e >> 12 == 10: relocs.append(page + (e & 0xfff))
            p += bsz
        for r in relocs:
            t = struct.unpack_from('<Q', pe.img, r)[0] - pe.base
            if self.in_code(t): seeds.append(t)
        self.entries.update(seeds)
        self.entries.update(b for b, _ in funcs)
        for b, e in funcs:
            self.decode(b, e)
        # exception scopes (__C_specific_handler's table in each function's unwind data): the filter and the place
        # an __except continues are reached only through the table, so they are entries too
        for b, e, u in ([struct.unpack_from('<III', pe.img, pr + 12 * k) for k in range(psz // 12)] if pr else []):
            for t in self.scope_targets(b, e, u):
                self.entries.add(t); self.decode(t)
        for s in seeds:
            self.decode(s)
        # C++ catch blocks: where the program continues after a catch is reached only through the exception data
        # (__CxxFrameHandler4 keeps it in the handler map; __CxxFrameHandler3's catch funclet returns it with
        # lea rax, [rip + X]; ret), so each continuation is an entry (supertux.exe jumped to one that was never lifted)
        for _ in range(2):
            new = set()
            for b, e, u in ([struct.unpack_from('<III', pe.img, pr + 12 * k) for k in range(psz // 12)] if pr else []):
                new.update(self.cxx_targets(b, e, u))
            order = sorted(self.insns)
            for k, r in enumerate(order[:-1]):
                i = self.insns[r]
                if i.mnemonic == 'lea' and i.operands[1].type == X.X86_OP_MEM and i.operands[1].mem.base == X.X86_REG_RIP \
                        and self.insns[order[k + 1]].mnemonic == 'ret':
                    t = i.address + i.size + i.operands[1].mem.disp - pe.base
                    if self.in_code(t): new.add(t)
                # a C++ throw (lea rdx, [ThrowInfo]; call _CxxThrowException): the thrown object's destructor and each
                # catchable type's copy constructor are called by vcruntime through these tables alone, and an
                # incrementally linked program names jump thunks there that nothing else reaches (supertux.exe: the
                # destructor thunk at 0x140013557, run after a catch)
                if i.mnemonic == 'lea' and i.operands[1].type == X.X86_OP_MEM and i.operands[1].mem.base == X.X86_REG_RIP \
                        and i.operands[0].reg == X.X86_REG_RDX:
                    new.update(self.throw_targets(i.address + i.size + i.operands[1].mem.disp - pe.base))
            new -= self.entries
            if not new: break
            self.entries.update(new)
            for t in new: self.decode(t)
        # switch tables: their case blocks are reached only through the table, so each case is an entry (a case after
        # padding is otherwise not a block start, and the indirect jump finds no code there)
        for _ in range(4):
            new = self.jump_tables() - self.entries
            if not new: break
            self.entries.update(new)
            for t in new: self.decode(t)
        # an int3 run between functions is padding the sweep decoded; it is still lifted (it traps if reached)
        self.stats = dict(functions=len(funcs), relocs=len(relocs), cases=len(self.cases))

    def jump_tables(self):
        """the case targets of every `jmp reg` that reads a table of 32-bit offsets. Two shapes:
           gcc/clang  lea rB, [rip + T]; movsxd rX, dword ptr [rB + rI*4]; add rX, rB; jmp rX    (target = T + entry)
           msvc       lea rB, [rip + ImageBase]; mov eX, dword ptr [rB + rI*4 + D]; add rX, rB; jmp rX  (target = image + entry)
           The case count comes from the bounds check before it (cmp rI, N; ja), else the table is read while its
           targets stay inside the function that holds the jump."""
        pe, ins = self.pe, self.insns; base = pe.base
        order = sorted(ins); at = {r: k for k, r in enumerate(order)}
        pr, psz = pe.dirs[3]
        funcs = sorted(struct.unpack_from('<II', pe.img, pr + 12 * k) for k in range(psz // 12)) if pr else []
        uwof = {t[0]: t[2] for t in (struct.unpack_from('<III', pe.img, pr + 12 * k) for k in range(psz // 12))} if pr else {}
        ents = sorted(self.entries)
        def func_of(r):
            lo, hi = 0, len(funcs)
            while lo < hi:
                m = (lo + hi) // 2
                if funcs[m][0] <= r: lo = m + 1
                else: hi = m
            if lo and funcs[lo - 1][0] <= r < funcs[lo - 1][1]: return funcs[lo - 1]
            # no unwind entry covers it (curl.exe has functions without one): the gap between the neighbouring entries
            # holds it, which bounds an unchecked table the same way (a table read zero cases before, and the switch
            # jumped to code that was never lifted)
            g0 = funcs[lo - 1][1] if lo else 0; g1 = funcs[lo][0] if lo < len(funcs) else len(pe.img)
            if g0 <= r < g1 and g1 - g0 <= 0x40000: return (g0, g1)
            # a program with almost no unwind entries (curl.exe: 103 for 3 MB of code): the known function starts
            # (call targets, exports) around it
            j = bisect.bisect_right(ents, r)
            return (ents[j - 1], ents[j] if j < len(ents) else g1) if j else None
        out = set(); self.cases = getattr(self, 'cases', set())
        for r in order:
            i = ins[r]
            if flow_mn(i.mnemonic) != 'jmp' or i.operands[0].type != X.X86_OP_REG: continue
            jr = i.operands[0].reg; k = at[r]; back = [ins[order[j]] for j in range(max(0, k - 12), k)][::-1]
            lea = {}; load = None; bound = None
            for b in back:
                ops = b.operands
                if b.mnemonic == 'lea' and ops[1].type == X.X86_OP_MEM and ops[1].mem.base == X.X86_REG_RIP:
                    lea.setdefault(ops[0].reg, b.address + b.size + ops[1].mem.disp - base)
                elif load is None and b.mnemonic in ('movsxd', 'mov') and len(ops) == 2 and ops[1].type == X.X86_OP_MEM \
                        and ops[1].mem.scale == 4 and ops[1].size == 4 and ops[1].mem.index:
                    load = (ops[1].mem.base, ops[1].mem.index, ops[1].mem.disp, b.mnemonic, b)
                elif load and bound is None and b.mnemonic == 'cmp' and ops[1].type == X.X86_OP_IMM:
                    bound = ops[1].imm + 1
                if b.mnemonic in ('ret', 'call') or (flow_mn(b.mnemonic) == 'jmp' and b is not i): break
            if load and load[0] not in lea:
                # the base can be loaded once at the top of the function (hoisted out of a loop): the last lea of that
                # register from the function's start to the jump. A big function can be split into several unwind
                # entries (sqlite3.exe's interpreter loop: the switch sits in a later piece, the lea in the first), so
                # pieces that follow on from the previous one without a ret or jmp between them count as one function.
                f0 = func_of(r)
                for _ in range(8):
                    if not f0 or f0[0] not in at or not at[f0[0]]: break
                    pv = ins[order[at[f0[0]] - 1]]
                    if pv.mnemonic in ('ret', 'int3') or flow_mn(pv.mnemonic) == 'jmp': break
                    g = func_of(order[at[f0[0]] - 1])
                    if not g or g[0] >= f0[0]: break
                    f0 = (g[0], f0[1])
                # a piece split off by the compiler names its parent in its unwind data (chained unwind info): the
                # piece after an epilogue ends in ret, so the walk above stops there (Qt5Gui's QTransform::mapRect: a
                # switch in the third piece, its lea rdx, [ImageBase] in the first, and a case jumped to unlifted code)
                for _ in range(8):
                    u = uwof.get(f0[0]) if f0 else None
                    if not u or u + 4 > len(pe.img) or not (pe.img[u] >> 3) & 4: break
                    q = u + 4 + 2 * ((pe.img[u + 2] + 1) & ~1)
                    if q + 12 > len(pe.img): break
                    pb = struct.unpack_from('<I', pe.img, q)[0]
                    if not pb < f0[0]: break
                    f0 = (pb, f0[1])
                for j in range(k - 1, -1, -1):
                    q = ins[order[j]]
                    if f0 and order[j] < f0[0]: break
                    if not f0 and k - j > 400: break
                    if q.mnemonic == 'lea' and q.operands[0].reg == load[0] and q.operands[1].type == X.X86_OP_MEM \
                            and q.operands[1].mem.base == X.X86_REG_RIP:
                        lea[load[0]] = q.address + q.size + q.operands[1].mem.disp - base; break
            if not load or load[0] not in lea: continue
            if bound is None:
                # no compare guards it when the index can only be small: CPython's opcode switch (python312.dll) indexes
                # its 256-entry table with movzx ecx, bl. The last write of the index register sets the length; without
                # it the walk stopped at the first case outside this unwind piece (36 of 191 cases, a jump to unlifted code)
                fam = lambda rg: re.sub(r'^[re]|[xlhdwb]$|[dwb]$', '', i.reg_name(rg)) if rg else ''
                ix = fam(load[1])
                k0 = at.get(load[4].address - base, k)   # from the table load back: the index is often reused after it
                for j in range(k0 - 1, max(-1, k0 - 48), -1):
                    q = ins[order[j]]; qo = q.operands
                    if flow_mn(q.mnemonic) == 'jmp' or q.mnemonic in ('ret', 'call'): break
                    if not qo or qo[0].type != X.X86_OP_REG or fam(qo[0].reg) != ix: continue
                    if q.mnemonic == 'movzx' and len(qo) == 2: bound = 256 if qo[1].size == 1 else 4096
                    elif q.mnemonic == 'and' and len(qo) == 2 and qo[1].type == X.X86_OP_IMM and 0 <= qo[1].imm < 4096: bound = qo[1].imm + 1
                    elif q.mnemonic in ('cmp', 'test'): continue
                    break
            rb = lea[load[0]]
            if load[3] == 'movsxd' and not load[2]: tab, rel = rb, rb          # entries relative to the table
            elif load[3] == 'mov' and rb == 0: tab, rel = load[2], 0           # image-relative entries (rB = ImageBase)
            else: continue
            f = func_of(r); n = bound if bound and 0 < bound <= 4096 else 4096
            for e in range(n):
                if not 0 <= tab + 4 * e <= len(pe.img) - 4: break
                v = struct.unpack_from('<i', pe.img, tab + 4 * e)[0]; t = (rel + v) & 0xffffffff
                if not self.in_code(t) or (not bound and (not f or not f[0] <= t < f[1])): break
                out.add(t); self.cases.add(t)
        return out


STRING_OPS = {f'{p}{b}{s}' for p in ('', 'rep ', 'repe ', 'repne ') for b in ('movs', 'stos', 'lods', 'cmps', 'scas') for s in 'bwdq'}
STRING_OPS = {s.replace(' ', '_') for s in STRING_OPS}
FCMOV = {'fcmovb': 2, 'fcmove': 4, 'fcmovbe': 6, 'fcmovu': 10, 'fcmovnb': 3, 'fcmovne': 5, 'fcmovnbe': 7, 'fcmovnu': 11}
# read-modify-write instructions whose locked form the lifter makes atomic (insn: the misaligned fallback)
ATOMIC_RMW = {'add', 'sub', 'and', 'or', 'xor', 'adc', 'sbb', 'inc', 'dec', 'neg', 'not', 'bts', 'btr', 'btc', 'xadd',
              'xchg', 'cmpxchg', 'cmpxchg8b'}
X87_ARITH = {'fadd', 'fsub', 'fsubr', 'fmul', 'fdiv', 'fdivr', 'fiadd', 'fisub', 'fisubr', 'fimul', 'fidiv', 'fidivr'}
SSE_PRED = {'eq': 0, 'lt': 1, 'le': 2, 'unord': 3, 'neq': 4, 'nlt': 5, 'nle': 6, 'ord': 7}
# the 32 VEX compare predicates as the disassembler spells them (bit 4 only makes the compare signalling)
AVX_PRED = {p: k for k, p in enumerate('eq lt le unord neq nlt nle ord eq_uq nge ngt false neq_oq ge gt true eq_os lt_oq le_oq '
                                        'unord_s neq_us nlt_uq nle_uq ord_s eq_us nge_uq ngt_uq false_os neq_os ge_oq gt_oq true_us'.split())}
# VEX forms that keep the legacy operand list (the second operand is a source, not a separate first source)
NOT_NDS = {'pshufd', 'pshuflw', 'pshufhw', 'roundps', 'roundpd', 'pextrb', 'pextrw', 'pextrd', 'pextrq', 'extractps',
           'aeskeygenassist', 'pcmpestri', 'pcmpestrm', 'pcmpistri', 'pcmpistrm', 'fma', 'permilpdi'}
# immediates whose upper-half bits sit higher at 256 bits (one bit per element, or a second 3-bit field)
IMM_HI = {'blendps': 4, 'blendpd': 2, 'shufpd': 2, 'mpsadbw': 3, 'pblendd': 4, 'permilpdi': 2}
# VEX instructions of features a64_cpuid does not offer: a program never runs them, so leaving them unlifted does not
# turn AVX off (AES, PCLMUL, F16C, GFNI, AVX-VNNI, AVX-IFMA, SSE4.2 strings)
VEX_UNOFFERED = {'vaesenc', 'vaesenclast', 'vaesdec', 'vaesdeclast', 'vaesimc', 'vaeskeygenassist', 'vpclmulqdq', 'vcvtph2ps',
                 'vcvtps2ph', 'vgf2p8affineqb', 'vgf2p8affineinvqb', 'vgf2p8mulb', 'vpdpbusd', 'vpdpbusds', 'vpdpwssd', 'vpdpwssds',
                 'vpmadd52luq', 'vpmadd52huq', 'vpcmpestri', 'vpcmpestrm', 'vpcmpistri', 'vpcmpistrm'}
# SSE4.2 string compares are not lifted and cpuid leaves sse4.2 off, but a program's runtime takes AVX to mean sse4.2
# too (the Microsoft C runtime's strrchr runs pcmpistri once AVX is offered: sqlite3 hung there), so one of these
# left unlifted turns AVX off for the image like an unlifted VEX instruction
SSE42_STR = {'pcmpestri', 'pcmpestrm', 'pcmpistri', 'pcmpistrm'}
LEGACY_PREFIX = {0x66, 0x67, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65, 0xf0}


def opcode_byte(i):
    """the first byte after the legacy prefixes: 0xc4/0xc5 VEX, 0x62 EVEX, 0x8f XOP"""
    b = bytes(i.bytes); k = 0
    while k < len(b) - 1 and b[k] in LEGACY_PREFIX:
        k += 1
    return b[k]


for _op, _f in (('vbroadcastss', 'd'), ('vbroadcastsd', 'q'), ('vpbroadcastb', 'b'), ('vpbroadcastw', 'w'), ('vpbroadcastd', 'd'), ('vpbroadcastq', 'q')):
    setattr(Lifter, f'i_{_op}', lambda self, i, o, f=_f: self.vbcast(i, o, f))
for _op, _wi, _wd in (('vpgatherdd', 4, 4), ('vpgatherdq', 4, 8), ('vpgatherqd', 8, 4), ('vpgatherqq', 8, 8), ('vgatherdps', 4, 4),
                      ('vgatherdpd', 4, 8), ('vgatherqps', 8, 4), ('vgatherqpd', 8, 8)):
    setattr(Lifter, f'i_{_op}', lambda self, i, o, wi=_wi, wd=_wd: self.gather(i, o, wi, wd))
for _sz, _w in (('bw', 8), ('bd', 4), ('bq', 2), ('wd', 8), ('wq', 4), ('dq', 8)):
    for _s in 'sz':
        setattr(Lifter, f'i_vpmov{_s}x{_sz}', lambda self, i, o, leg=f'pmov{_s}x{_sz}', w=_w: self.vwiden(i, o, leg, w))
for _op, _neg, _sub in (('fmadd', 0, 0), ('fmsub', 0, 1), ('fnmadd', 1, 0), ('fnmsub', 1, 1), ('fmaddsub', 0, 'even'), ('fmsubadd', 0, 'odd')):
    for _form in ('132', '213', '231'):
        for _kind in (('ps', 'pd') if 'sub' in _op[2:] and 'add' in _op[2:] else ('ps', 'pd', 'ss', 'sd')):
            setattr(Lifter, f'i_v{_op}{_form}{_kind}', lambda self, i, o, a=(_form, _kind, _neg, _sub):
                    self.vex(i, o, 'fma', lambda i2, o2: self.fma(o2, *a)))


def _arith():
    # add/sub/mul/div/min/max for ss/sd/ps/pd
    ops = {'add': '+', 'sub': '-', 'mul': '*', 'div': '/'}
    for n, sym in ops.items():
        for k, (fld, lanes, size) in {'ss': ('f', 1, 4), 'sd': ('g', 1, 8), 'ps': ('f', 4, 16), 'pd': ('g', 2, 16)}.items():
            e = ('sse_fixf' if fld == 'f' else 'sse_fix') + f'({{d}} {sym} {{s}}, {{d}}, {{s}})'   # x86 NaN results
            if lanes == 1:
                setattr(Lifter, f'i_{n}{k}', lambda self, i, o, e=e, fld=fld, size=size: self.xscalar(o, fld, e, size))
            else:
                setattr(Lifter, f'i_{n}{k}', lambda self, i, o, e=e, fld=fld, lanes=lanes: self.xbin(o, (fld, lanes), e))
    for n, (fn, gn) in {'min': ('sse_minf', 'sse_min'), 'max': ('sse_maxf', 'sse_max')}.items():
        setattr(Lifter, f'i_{n}ss', lambda self, i, o, fn=fn: self.xscalar(o, 'f', fn + '({d}, {s})', 4))
        setattr(Lifter, f'i_{n}sd', lambda self, i, o, gn=gn: self.xscalar(o, 'g', gn + '({d}, {s})', 8))
        setattr(Lifter, f'i_{n}ps', lambda self, i, o, fn=fn: self.xbin(o, ('f', 4), fn + '({d}, {s})'))
        setattr(Lifter, f'i_{n}pd', lambda self, i, o, gn=gn: self.xbin(o, ('g', 2), gn + '({d}, {s})'))
    # packed integer add/sub/compare/min/max/avg
    lanes = {'b': ('b', 16, 'sb'), 'w': ('w', 8, 'sw'), 'd': ('d', 4, 'sd'), 'q': ('q', 2, 'sq')}
    for s, (u, n, sg) in lanes.items():
        setattr(Lifter, f'i_padd{s}', lambda self, i, o, u=u, n=n: self.xbin(o, (u, n), '{d} + {s}'))
        setattr(Lifter, f'i_psub{s}', lambda self, i, o, u=u, n=n: self.xbin(o, (u, n), '{d} - {s}'))
        if s != 'q':
            setattr(Lifter, f'i_pcmpeq{s}', lambda self, i, o, u=u, n=n: self.xbin(o, (u, n), '{d} == {s} ? -1 : 0'))
            setattr(Lifter, f'i_pcmpgt{s}', lambda self, i, o, sg=sg, n=n: self.xbin(o, (sg, n), '{d} > {s} ? -1 : 0'))
    sat = {'paddusb': ('b', 16, 'sat_u8({d} + {s})'), 'paddusw': ('w', 8, 'sat_u16({d} + {s})'),
           'psubusb': ('b', 16, 'sat_u8({d} - {s})'), 'psubusw': ('w', 8, 'sat_u16({d} - {s})'),
           'paddsb': ('sb', 16, 'sat_s8({d} + {s})'), 'paddsw': ('sw', 8, 'sat_s16({d} + {s})'),
           'psubsb': ('sb', 16, 'sat_s8({d} - {s})'), 'psubsw': ('sw', 8, 'sat_s16({d} - {s})'),
           'pminub': ('b', 16, '{d} < {s} ? {d} : {s}'), 'pmaxub': ('b', 16, '{d} > {s} ? {d} : {s}'),
           'pminsw': ('sw', 8, '{d} < {s} ? {d} : {s}'), 'pmaxsw': ('sw', 8, '{d} > {s} ? {d} : {s}'),
           'pavgb': ('b', 16, '(uint8_t)(({d} + {s} + 1) >> 1)'), 'pavgw': ('w', 8, '(uint16_t)(({d} + {s} + 1) >> 1)')}
    for n, (u, cnt, e) in sat.items():
        setattr(Lifter, f'i_{n}', lambda self, i, o, u=u, cnt=cnt, e=e: self.xbin(o, (u, cnt), e))


_arith()




def lift(path, prefix, outdir, base=None):
    with open(path, 'rb') as f:
        b = f.read(4096)
    pe_off = struct.unpack_from('<I', b, 0x3c)[0] if b[:2] == b'MZ' else 0
    is64 = pe_off and struct.unpack_from('<H', b, pe_off + 24)[0] == 0x20b
    if is64:
        rw = Disc64(path, base)
        rw.discover()
        lf = Lifter(rw, 64)
    else:
        rw = Rewriter(PE(path, base), prefix)
        rw.discover()
        lf = Lifter(rw, 32)
    files = lf.emit(prefix, outdir)
    return rw.pe, rw, lf, files


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('pe')
    ap.add_argument('prefix')
    ap.add_argument('outdir')
    ap.add_argument('--base', type=lambda v: int(v, 0))
    a = ap.parse_args()
    pe, rw, lf, files = lift(a.pe, a.prefix, a.outdir, a.base)
    print(f'{a.pe}: {lf.bits}-bit, base {pe.base:#x}', ' '.join(f'{k}={v}' for k, v in {**rw.stats, **lf.stats}.items()))
    bad = 0
    for k, v in sorted(rw.problems.items()):
        print(f'  PROBLEM {k}: {len(v)} e.g. ' + ' '.join(f'{x + pe.base:#x}' for x in v[:6]))
        bad += len(v)
    for k, v in sorted(lf.unimpl.items(), key=lambda kv: -len(kv[1])):
        print(f'  UNLIFTED {k}: {len(v)} e.g. ' + ' '.join(f'{x:#x}' for x in v[:6]))
    print(f'  problems total: {bad}, unlifted instructions: {sum(len(v) for v in lf.unimpl.values())}')


if __name__ == '__main__':
    main()
