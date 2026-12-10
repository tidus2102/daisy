import os
"""Rewrite a 32-bit x86 PE (Windows) module into x86-64 assembly for macOS, ahead of time.

The model: the original image is mapped at its own base (below 4 GB) and stays the data the program sees. Its code is
re-emitted as 64-bit code that keeps the original 32-bit register semantics:

  * Most instructions are emitted unchanged. With 32-bit registers in an address the assembler adds the 0x67
    address-size prefix, so effective addresses wrap at 32 bits exactly as on the original CPU. x87 and SSE run natively.
  * The stack keeps 4-byte slots: push/pop/call/ret/leave/pushfd/popfd/pushad/popad are expanded into lea esp + mov.
  * Registers r8-r15 do not exist in 32-bit code, so they are free for the rewrite:
      r9   = new target of an indirect call
      r11  = scratch
      r15  = this thread's TEB (fs:[x] becomes [r15d + x])
    r14/r15 are callee-saved in the System V ABI, so native code called from the game preserves them.
  * Every indirect call/jump looks its target up in the address map, so code pointers held in data (vtables,
    callbacks, switch tables, the import table) keep their original values. Direct branches go straight to labels.
  * Return addresses pushed by rewritten calls are NEW code addresses (the code is linked below 4 GB), so ret needs
    no lookup.

Code is found by recursive descent from the entry point and exports, then from relocation targets that land in an
executable section. A relocation-derived start is kept only if it decodes cleanly, does not overlap known code at a
different boundary, and every relocation it covers lands exactly on an immediate or displacement field.
"""
import struct
import sys
from collections import defaultdict

import capstone
from capstone import x86_const as X

SIZE_PTR = {1: 'byte', 2: 'word', 4: 'dword', 6: 'fword', 8: 'qword', 10: 'tbyte', 16: 'xmmword'}
REG = None  # filled with the capstone instance's reg_name


class Slim:
    """What is kept of one decoded instruction. A full capstone instruction with its detail is about 4 KB, and a big
    game has millions of them: a 27 MB program passed 10 GB within 41 s and froze a 32 GB Mac. The fields the
    rewriter reads all the time are kept; anything else (operands, opcode, ...) decodes the bytes again when asked."""
    __slots__ = ('address', 'size', 'mnemonic', 'op_str', 'bytes', 'prefix', 'imm_offset', 'disp_offset', '_cs')
    _last = (None, None)

    def __init__(self, insn, cs):
        self.address, self.size, self.bytes = insn.address, insn.size, bytes(insn.bytes)
        self.mnemonic, self.op_str = sys.intern(insn.mnemonic), insn.op_str
        self.prefix, self.imm_offset, self.disp_offset = list(insn.prefix), insn.imm_offset, insn.disp_offset
        self._cs = cs

    def __getattr__(self, name):
        key, full = Slim._last
        if key is not self:
            full = next(self._cs.disasm(self.bytes, self.address, 1)); Slim._last = (self, full)
        return getattr(full, name)

HIGH8 = {X.X86_REG_AH, X.X86_REG_BH, X.X86_REG_CH, X.X86_REG_DH}
JCC = {'je', 'jne', 'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle', 'jo', 'jno', 'js', 'jns', 'jp', 'jnp'}
# Instructions that do not exist in 64-bit mode or change the meaning of rcx/rsp upper halves. Reaching one is an
# error the rewriter reports by name instead of emitting something subtly wrong.
UNSUPPORTED = {'aaa', 'aas', 'daa', 'das', 'aam', 'aad', 'bound', 'into', 'lds', 'les', 'arpl', 'salc',
               'jcxz', 'in', 'out', 'insb', 'insd',
               'outsb', 'outsd', 'sysenter', 'retf', 'iretd', 'lcall', 'ljmp'}
LOOPS = {'loop', 'loope', 'loopne'}


# The disassembler sometimes prints the wrong memory size for scalar SSE operands (e.g. comisd with xmmword),
# which the assembler rejects. The size is fixed by the instruction, so set it from the mnemonic.
SSE_DWORD = {'addss', 'subss', 'mulss', 'divss', 'sqrtss', 'maxss', 'minss', 'comiss', 'ucomiss', 'movss', 'cmpss',
             'rcpss', 'rsqrtss', 'cvtss2sd', 'cvtss2si', 'cvttss2si', 'cvtsi2sd', 'cvtsi2ss', 'movd'}
SSE_QWORD = {'addsd', 'subsd', 'mulsd', 'divsd', 'sqrtsd', 'maxsd', 'minsd', 'comisd', 'ucomisd', 'cmpsd', 'cvtsd2ss',
             'cvtsd2si', 'cvttsd2si', 'movq', 'movlps', 'movhps', 'movlpd', 'movhpd', 'cvtps2pd', 'cvtdq2pd', 'cvtpi2ps',
             'cvtpi2pd'}
_SIZE_RE = __import__('re').compile(r'\b(xmmword|qword|dword) ptr')


def flow_mn(m):
    """The mnemonic of a branch without the prefixes that do not change it: 'repz ret' (the AMD two-byte return
    that compilers emit after a jump target) and MPX 'bnd' are plain ret/jmp/call/jcc."""
    for p in ('repz ', 'rep ', 'bnd '):
        if m.startswith(p) and m[len(p):].split(' ')[0] in {'ret', 'jmp', 'call'} | JCC:
            return m[len(p):]
    return m

def fix_sse_size(m, text):
    if 'ptr [' not in text or not ('xmm' in text or 'mm' in text):
        return text
    if m in SSE_DWORD:
        return _SIZE_RE.sub('dword ptr', text)
    if m in SSE_QWORD or (m == 'movsd' and 'xmm' in text):
        return _SIZE_RE.sub('qword ptr', text)
    return text


def clr_native_entry(pe):
    """The RVA of the native start function of a mixed .NET and C++ program, or None. Its PE entry point only jumps to
    mscoree's _CorExeMain, which on Windows starts the .NET runtime, which then calls the native method the .NET header's
    entry token names (MethodDef table, implementation flags native)."""
    r, n = pe.dirs[14] if len(pe.dirs) > 14 else (0, 0)
    if not r or n < 72 or pe.off(r) is None: return None
    b = pe.b; h = pe.off(r)
    md_rva, flags, ep = struct.unpack_from('<I', b, h + 8)[0], struct.unpack_from('<I', b, h + 16)[0], struct.unpack_from('<I', b, h + 20)[0]
    if flags & 0x10: return ep                       # COMIMAGE_FLAGS_NATIVE_ENTRYPOINT: the token is the RVA itself
    if ep >> 24 != 6 or pe.off(md_rva) is None: return None
    m = pe.off(md_rva)
    if b[m:m + 4] != b'BSJB': return None
    p = m + 16 + struct.unpack_from('<I', b, m + 12)[0] + 2
    ns = struct.unpack_from('<H', b, p)[0]; p += 2; tab = None
    for _ in range(ns):
        o = struct.unpack_from('<I', b, p)[0]; p += 8
        e = b.index(b'\0', p); nm = b[p:e]; p = (e + 4) & ~3
        if nm in (b'#~', b'#-'): tab = m + o
    if tab is None: return None
    hs = b[tab + 6]; valid = struct.unpack_from('<Q', b, tab + 8)[0]; q = tab + 24; rows = {}
    for i in range(64):
        if valid >> i & 1: rows[i] = struct.unpack_from('<I', b, q)[0]; q += 4
    S, G, B = (4 if hs & 1 else 2), (4 if hs & 2 else 2), (4 if hs & 4 else 2)
    ix = lambda t: 4 if rows.get(t, 0) > 0xffff else 2
    cx = lambda ts, bits: 4 if max(rows.get(t, 0) for t in ts) >= 1 << (16 - bits) else 2
    size = {0: 2 + S + 3 * G, 1: cx((0, 26, 35, 1), 2) + 2 * S, 2: 4 + 2 * S + cx((2, 1, 27), 2) + ix(4) + ix(6),
            3: ix(4), 4: 2 + S + B, 5: ix(6)}
    for t in range(6): q += size[t] * rows.get(t, 0)
    k = (ep & 0xffffff) - 1
    if not 0 <= k < rows.get(6, 0): return None
    rva, impl = struct.unpack_from('<IH', b, q + k * (8 + S + B + ix(8)))
    return rva if rva and impl & 3 == 1 else None    # code type native

class PE:
    def __init__(self, path, newbase=None):
        self.path = path
        self.b = b = bytearray(open(path, 'rb').read())
        pe = struct.unpack_from('<I', b, 0x3c)[0]
        if b[pe:pe + 4] != b'PE\0\0':
            raise SystemExit(f'{path}: not a PE file')
        mach, nsec = struct.unpack_from('<HH', b, pe + 4)
        if mach != 0x14c:
            raise SystemExit(f'{path}: machine {mach:#x} is not i386')
        optsz = struct.unpack_from('<H', b, pe + 20)[0]
        opt = pe + 24
        self.entry_rva = struct.unpack_from('<I', b, opt + 16)[0]
        self.base = struct.unpack_from('<I', b, opt + 28)[0]
        self.size_of_image = struct.unpack_from('<I', b, opt + 56)[0]
        self.dirs = [struct.unpack_from('<II', b, opt + 96 + 8 * i) for i in range(16)]
        self.sections = []
        for i in range(nsec):
            s = opt + optsz + 40 * i
            name = b[s:s + 8].rstrip(b'\0').decode('latin-1')
            vsize, va, rsize, rptr = struct.unpack_from('<IIII', b, s + 8)
            chars = struct.unpack_from('<I', b, s + 36)[0]
            self.sections.append((name, va, vsize, rsize, rptr, chars))
        self.relocs = self._relocs()
        self.exports = self._exports()
        # a mixed .NET and C++ program enters through mscoree; its native start code is named by the .NET header
        e = clr_native_entry(self)
        if e: self.entry_rva = e
        self.orig_base = self.base
        if newbase is not None and newbase != self.base:
            # rebase now, so every address the disassembler prints is already the final one
            delta = (newbase - self.base) & 0xffffffff
            for r in self.relocs:
                o = self.off(r)
                if o is not None:
                    struct.pack_into('<I', b, o, (struct.unpack_from('<I', b, o)[0] + delta) & 0xffffffff)
            self.base = newbase

    def off(self, rva):
        for _, va, vs, rs, rp, _ in self.sections:
            if va <= rva < va + max(vs, rs):
                return rva - va + rp if rva - va < rs else None
        return None

    def u32(self, rva):
        o = self.off(rva)
        return None if o is None else struct.unpack_from('<I', self.b, o)[0]

    def u16(self, rva):
        o = self.off(rva)
        return None if o is None or o + 2 > len(self.b) else struct.unpack_from('<H', self.b, o)[0]

    def is_string_literal(self, rva):
        """A string constant kept in the code section: a Delphi string (2009 and later: the header before it is
        {code page, element size 1 or 2, reference count -1, length}, the characters end in a NUL) or a plain
        4-aligned C string. A pushed or moved address of one is data, even when its bytes decode as instructions."""
        o = self.off(rva)
        # a start right after the compiler's padding (int3, nop) or a return is a function: MSVC's common prologue
        # push ebx / push ebp / push esi / push edi / push 0 reads "SUVWj" and a NUL, and Alien Swarm's material
        # system called a skipped method through its vtable and stopped
        if o is not None and o >= 3 and (self.b[o - 1] in (0xcc, 0x90) or self.b[o - 1] == 0xc3 or self.b[o - 3] == 0xc2): return False
        # the same after a switch's jump table, which MSVC places between the function's last ret and the next function:
        # the dword before the start is a pointer into code (relocated, when the module has relocations). Mega Man X4's
        # virtual method at 0x402ce0 (push esi / push edi / push 20h / push 0 reads "VWj j" and a NUL) was skipped, and
        # the program stopped on "indirect branch to 0x402ce0, which has no rewritten code"
        prev = self.u32(rva - 4) if o is not None and o >= 4 and not rva & 3 else None
        if prev is not None and self.is_exec(prev - self.base) and (not self.relocs or rva - 4 in self.relocs): return False
        if o is not None and not rva & 3:
            # a plain C string constant (PAnsiChar / PWideChar literal), 4-aligned, printable, NUL-terminated
            k = 0
            while o + k < len(self.b) and 0x20 <= self.b[o + k] < 0x7f and k < 4096: k += 1
            # a relocated address inside the span is an instruction operand, never text: MSVC's tiny startup routines
            # (push offset x / call atexit / pop / ret) read as "hp)H\0" and were skipped, so a Clickteam Fusion game
            # jumped to its own unrewritten initializer and stopped
            if k >= 4 and o + k < len(self.b) and self.b[o + k] == 0 and not any(rva + j in self.relocs for j in range(k)): return True
            k = 0
            while o + 2 * k + 1 < len(self.b) and 0x20 <= self.b[o + 2 * k] < 0x7f and self.b[o + 2 * k + 1] == 0 and k < 4096: k += 1
            if k >= 3 and o + 2 * k + 1 < len(self.b) and self.b[o + 2 * k] == 0 and self.b[o + 2 * k + 1] == 0 and not any(rva + j in self.relocs for j in range(2 * k)): return True
        if self.u32(rva - 8) != 0xffffffff: return False
        n, es = self.u32(rva - 4), self.u16(rva - 10)
        if n is None or es not in (1, 2) or not 0 < n < 0x100000: return False
        end = rva + n * es
        return (self.u16(end) == 0) if es == 2 else (self.off(end) is not None and self.b[self.off(end)] == 0)

    def exec_ranges(self):
        """(rva, size) of each executable section's bytes in the file"""
        return [(va, min(vs or rs, rs)) for _, va, vs, rs, _, ch in self.sections if ch & 0x20000000 and rs]

    def is_exec(self, rva):
        return any(va <= rva < va + max(vs, rs) and ch & 0x20000000 for _, va, vs, rs, _, ch in self.sections)

    def code_bytes(self, rva):
        for _, va, vs, rs, rp, ch in self.sections:
            if va <= rva < va + rs and ch & 0x20000000:
                # a view, not a copy: copying the rest of the section for every instruction made a 16 MB program
                # take hours (quadratic)
                if getattr(self, '_mv', None) is None: self._mv = memoryview(self.b)
                return self._mv[rp + (rva - va):rp + rs], va + rs
        return None, None

    def _relocs(self):
        rva, size = self.dirs[5]
        out = set()
        if not rva:
            return out
        o, end = self.off(rva), self.off(rva) + size
        while o < end:
            page, sz = struct.unpack_from('<II', self.b, o)
            if sz < 8:
                break
            for i in range((sz - 8) // 2):
                e = struct.unpack_from('<H', self.b, o + 8 + 2 * i)[0]
                if e >> 12 == 3:            # IMAGE_REL_BASED_HIGHLOW
                    out.add(page + (e & 0xfff))
                elif e >> 12 != 0:
                    raise SystemExit(f'relocation type {e >> 12} not handled')
            o += sz
        return out

    def _exports(self):
        rva, _ = self.dirs[0]
        out = {}
        if not rva:
            return out
        e = self.off(rva)
        nfun, nnames, af, an, ao = struct.unpack_from('<IIIII', self.b, e + 20)
        for i in range(nnames):
            name = self.b[self.off(self.u32(an + 4 * i)):].split(b'\0')[0].decode()
            ordinal = struct.unpack_from('<H', self.b, self.off(ao + 2 * i))[0]
            out[name] = self.u32(af + 4 * ordinal)
        # functions exported by ordinal only (MFC42.DLL exports almost all of its 6,000 this way): entries too, when
        # they lie in code (an address inside the export directory is a forwarder, elsewhere it may be data)
        self.ordinal_exports = [a for a in (self.u32(af + 4 * k) for k in range(nfun))
                                if a and not rva <= a < rva + self.dirs[0][1] and self.is_exec(a)]
        return out


class Rewriter:
    def __init__(self, pe, prefix):
        global REG
        self.pe, self.prefix = pe, prefix
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.cs.detail = True
        REG = self.cs.reg_name
        self.insns = {}            # rva -> insn
        self.covered = {}          # byte rva -> start rva of the instruction covering it
        self.entries = set()       # rvas that get a address-map entry
        self.problems = defaultdict(list)
        self.drop_why = {}
        self.pending_calls = set()
        self.import_targets = ()    # branch targets that are import stubs, not code (32-bit Mac images)
        self.seh = set()           # exception handlers pushed into an SEH frame: their address stays the original
        self.data_targets = set()  # addresses relocations point at that are data (Delphi class-record tables)

    # ---------- discovery ----------
    def decode_from(self, start, speculative=False):
        """Recursive descent from one start. Returns the new instructions, or None if a speculative start is bad."""
        pe, new, work = self.pe, {}, [start]
        while work:
            rva = work.pop()
            while True:
                if rva in self.insns or rva in new:
                    break
                # A start inside an already-decoded instruction is allowed: x86 streams can overlap (and the earlier
                # decode may itself be data read after a call that never returns). Each start gets its own code.
                code, end = pe.code_bytes(rva)
                if code is None:
                    if speculative:
                        self.why = 'out-of-code'; return None
                    self.problems['branch-out-of-code'].append(rva)
                    break
                insn = next(self.cs.disasm(bytes(code[:16]), pe.base + rva, 1), None)
                if insn is None:
                    if speculative:
                        self.why = 'undecodable'; return None
                    self.problems['undecodable'].append(rva)
                    break
                # every relocation inside the instruction must sit exactly on its imm or disp field
                for k in range(insn.size):
                    if rva + k in pe.relocs:
                        fld = (insn.disp_offset if insn.disp_offset and k == insn.disp_offset else None,
                               insn.imm_offset if insn.imm_offset and k == insn.imm_offset else None)
                        # mov al/eax <-> [moffs32] (A0-A3) carries its address in the last 4 bytes, reported as neither
                        moffs = insn.opcode[0] in (0xA0, 0xA1, 0xA2, 0xA3) and k == insn.size - 4
                        if fld == (None, None) and not moffs:
                            if speculative:
                                self.why = 'reloc-not-on-field'; return None
                            self.problems['reloc-not-on-field'].append(rva)
                # int3 after a call that never returns is ordinary padding: it ends the path, it does not disprove it
                if speculative and insn.mnemonic in UNSUPPORTED:
                    self.why = 'unsupported'; return None
                new[rva] = insn
                m = flow_mn(insn.mnemonic)
                if m in JCC or m in ('jecxz', 'jmp', 'call') or m in LOOPS:
                    op = insn.operands[0]
                    if op.type == X.X86_OP_IMM and op.imm - pe.base in self.import_targets:
                        pass                                   # an import stub: bound by name, there is nothing to decode
                    elif op.type == X.X86_OP_IMM:
                        if m == 'call':
                            self.entries.add(op.imm - pe.base)
                        if m == 'call' and speculative:
                            # a candidate is judged on its own body: callees are checked as their own candidates, so
                            # one callee running into data after a no-return call cannot reject a real function
                            self.pending_calls.add(op.imm - pe.base)
                        else:
                            work.append(op.imm - pe.base)
                if m in ('ret', 'jmp', 'int3', 'hlt', 'ud2') or m in UNSUPPORTED:
                    break
                # a relocation starting right where a call would return is a pointer table (no instruction begins with
                # a 4-byte address): the call never returns. MSVC puts a switch's jump table straight after the
                # __report_rangecheckfailure call that guards it; running on into it rejected every case of the switch
                if m == 'call' and rva + insn.size in pe.relocs:
                    break
                # the same with alignment padding between (llvm-mingw's libunwind: call abort; nop; the table at the
                # next 16-byte boundary)
                if m == 'call':
                    q, o = rva + insn.size, pe.off(rva + insn.size)
                    while o is not None and q - (rva + insn.size) < 16 and pe.b[o] in (0x90, 0xcc): q += 1; o += 1
                    if q != rva + insn.size and q in pe.relocs and q % 4 == 0:
                        break
                rva += insn.size
        return new

    def commit(self, new):
        for rva, insn in new.items():
            self.insns[rva] = Slim(insn, self.cs)
            for k in range(1, insn.size):
                self.covered[rva + k] = rva

    def prologue_scan(self):
        """Functions only reached through an address the program computes (no relocation names them, no call reaches
        them): a Clickteam Fusion runtime jumped to one and stopped. A compiler's function start right after the
        padding or the return that ends the function before it is taken as a function, if the strict decode accepts it."""
        pe, b = self.pe, self.pe.b
        heads = (b'\x55\x8b\xec', b'\x8b\xff\x55\x8b\xec', b'\x55\x89\xe5')
        found = 0
        for sec_rva, sec_size in pe.exec_ranges():
            o0 = pe.off(sec_rva)
            if o0 is None: continue
            for h in heads:
                i = b.find(h, o0, o0 + sec_size)
                while i >= 0:
                    c = sec_rva + (i - o0)
                    prev = b[i - 1] if i else 0
                    after_ret = i >= 1 and prev == 0xc3 or i >= 3 and b[i - 3] == 0xc2
                    if (prev in (0xcc, 0x90) or after_ret) and c not in self.insns and c not in self.data_targets and not pe.is_string_literal(c):
                        self.why = ''
                        new = self.decode_from(c, speculative=True)
                        if new is not None: self.commit(new); self.entries.add(c); found += 1
                    i = b.find(h, i + 1, o0 + sec_size)
        while self.pending_calls:
            todo = sorted(self.pending_calls - set(self.insns)); self.pending_calls = set()
            for c in todo:
                self.commit(self.decode_from(c)); self.entries.add(c)
        self.prologues_found = found

    def switch_tables(self):
        """A program without relocations (Cave Story, TMNF's setup) gives no hint where its switch tables are, so their
        cases were never decoded ("indirect branch to 0x482ebd, which has no rewritten code"). Each jmp [idx*4 + table]
        names its table; the cases' count comes from the compare that guards it (cmp idx, imm, or a register loaded
        with push imm; pop reg / mov reg, imm, as MSVC writes for small bounds), else the table is read while its
        entries point into code. The entries keep their original values: the address map takes the jump to each case."""
        pe = self.pe; done = set()
        for _ in range(8):
            new = set(); order = sorted(self.insns); at = {r: k for k, r in enumerate(order)}
            for r in order:
                i = self.insns[r]; ops = i.operands
                if flow_mn(i.mnemonic) != 'jmp' or len(ops) != 1 or ops[0].type != X.X86_OP_MEM or r in done: continue
                m = ops[0].mem
                if m.base or not m.index or m.scale != 4: continue
                tab = (m.disp & 0xffffffff) - pe.base
                if pe.off(tab) is None: continue
                done.add(r); bound = None; consts = {}
                back = [self.insns[order[j]] for j in range(max(0, at[r] - 10), at[r])]
                for j, q in enumerate(back):   # forward through the window: the last constant a register was given
                    qo = q.operands
                    if q.mnemonic == 'mov' and len(qo) == 2 and qo[0].type == X.X86_OP_REG and qo[1].type == X.X86_OP_IMM:
                        consts[qo[0].reg] = qo[1].imm
                    elif q.mnemonic == 'pop' and qo and qo[0].type == X.X86_OP_REG and j and back[j - 1].mnemonic == 'push' \
                            and back[j - 1].operands[0].type == X.X86_OP_IMM:
                        consts[qo[0].reg] = back[j - 1].operands[0].imm
                    elif q.mnemonic == 'and' and len(qo) == 2 and qo[0].type == X.X86_OP_REG and qo[0].reg == m.index \
                            and qo[1].type == X.X86_OP_IMM and 0 <= qo[1].imm < 4096:
                        bound = qo[1].imm + 1   # memcpy's tail: jmp [eax*4 + t] after and eax, 3 (entry 0 overlaps code)
                    elif q.mnemonic == 'cmp' and len(qo) == 2 and qo[0].type == X.X86_OP_REG and qo[0].reg == m.index:
                        if qo[1].type == X.X86_OP_IMM: bound = qo[1].imm + 1
                        elif qo[1].type == X.X86_OP_REG and qo[1].reg in consts: bound = consts[qo[1].reg] + 1
                n = bound if bound and 0 < bound <= 4096 else 1024
                for e in range(n):
                    v = pe.u32(tab + 4 * e)
                    if v is None or not pe.is_exec(v - pe.base):
                        if bound: continue   # an entry for a value the guard rules out can be anything
                        break
                    new.add(v - pe.base)
            # a function named only by an immediate (push offset cb / mov [x], offset cb: AssaultCube's atexit callback
            # at 0x49d490): with no relocations it is found here, if it starts where functions start (after int3/nop
            # padding or a ret, or 16-aligned), so a constant that happens to fall inside code is not taken
            ends = {k + self.insns[k].size for k in order if flow_mn(self.insns[k].mnemonic) in ('ret', 'jmp')}
            for r in order:
                i = self.insns[r]
                if i.mnemonic not in ('push', 'mov') or not i.operands or i.operands[-1].type != X.X86_OP_IMM: continue
                t = (i.operands[-1].imm & 0xffffffff) - pe.base
                if t in self.insns or t in new or not pe.is_exec(t): continue
                o = pe.off(t - 1)
                if o is None: continue
                # MinGW packs a function straight after the previous one's jmp (OpenArena's qsort comparator at 0x441e3c)
                o2 = pe.off(t)
                head = bytes(pe.b[o2:o2 + 3]) if o2 is not None else b''
                if pe.b[o] in (0xcc, 0x90, 0xc3) or (t & 15) == 0 or t in ends or head in (b'\x55\x89\xe5', b'\x55\x8b\xec'):
                    new.add(t)
            new -= set(self.entries)
            if not new: break
            for t in sorted(new):
                self.entries.add(t)
                if t not in self.insns: self.commit(self.decode_from(t))

    def relocated_switch_tables(self):
        """A switch's jump table in a relocated module: jmp [idx*4 + table] whose entries are relocated pointers into code.
        Every case is code, but the speculative decode of a relocation target refuses one whose path runs on into the
        table behind it (LOVE's lua51.dll, LuaJIT's conversion switch at 0x10034a4e: case 0x10034b19 was never decoded
        and the program stopped on "indirect branch ... which has no rewritten code"). Cases are decoded the trusted way;
        the table keeps its original values and the address map takes the jump."""
        pe = self.pe
        for _ in range(8):
            new = set()
            for r, i in list(self.insns.items()):
                ops = i.operands
                if flow_mn(i.mnemonic) != 'jmp' or len(ops) != 1 or ops[0].type != X.X86_OP_MEM: continue
                m = ops[0].mem
                if m.base or not m.index or m.scale != 4: continue
                tab = (m.disp & 0xffffffff) - pe.base
                for e in range(4096):
                    if tab + 4 * e not in pe.relocs: break
                    v = (pe.u32(tab + 4 * e) or 0) - pe.base
                    if not pe.is_exec(v): break
                    if v not in self.insns: new.add(v)
                    self.entries.add(v)
            if not new: break
            for t in sorted(new):
                if t not in self.insns: self.commit(self.decode_from(t))
                self.entries.add(t)
            while self.pending_calls:
                todo = sorted(self.pending_calls - set(self.insns)); self.pending_calls = set()
                for c in todo: self.commit(self.decode_from(c)); self.entries.add(c)

    def discover(self):
        pe = self.pe
        seeds = [pe.entry_rva] + list(pe.exports.values()) + [a for a in getattr(pe, 'ordinal_exports', ()) if a not in pe.exports.values()]
        self.entries.update(seeds)
        for s in seeds:
            self.commit(self.decode_from(s))
        # relocation targets inside executable sections: vtables, callbacks, switch tables, push offset func
        reloc_sites = pe.relocs
        if not reloc_sites:
            # a program linked without relocations (Cave Story's Doukutsu.exe, fixed at 0x400000): what a relocation
            # would have named is every aligned dword in its data that holds an address in its code (the C runtime's
            # initializer tables, callbacks, vtables). Each is still only a candidate: the checked decode below decides.
            reloc_sites = set()
            for _, va, vs, rs, rp, ch in pe.sections:
                if ch & 0x20000000 or not rs: continue
                for r in range(va, va + min(vs or rs, rs) - 3, 4):
                    v = pe.u32(r)
                    if v is not None and pe.is_exec(v - pe.base): reloc_sites.add(r)
        cands = sorted({pe.u32(r) - pe.base for r in reloc_sites if pe.u32(r) is not None})
        kept = 0
        # A candidate's acceptance can depend on what is already decoded (its path merges into known code instead of
        # running on into data), so passes repeat until nothing new is accepted.
        # Delphi class records (VMTs) sit in the code section: vmtSelfPtr points just past the negative fields
        # (88 bytes in Delphi 2009 and later, 76 before), and the fields after it point at data tables (interfaces,
        # init/field/method/dynamic tables, type info, class name, parent) whose bytes may decode as instructions.
        self.data_targets = set()
        for r in reloc_sites:
            v = pe.u32(r)
            if v is None: continue
            for neg in (88, 76):
                if v - pe.base == r + neg and self.is_vmt(r):
                    for f in range(r + 4, r + neg - 40, 4):
                        t = pe.u32(f)
                        if t and f in reloc_sites: self.data_targets.add(t - pe.base)
        pending = [c for c in cands if pe.is_exec(c) and c not in reloc_sites and not pe.is_string_literal(c) and c not in self.data_targets]
        for _pass in range(4):
            dropped_now, progress = [], False
            self.drop_why = {}
            for c in pending:
                if c in self.insns:
                    self.entries.add(c)
                    continue
                self.why = ''
                new = self.decode_from(c, speculative=True)
                if new is None:
                    dropped_now.append(c)
                    self.drop_why[self.why] = self.drop_why.get(self.why, 0) + 1
                    continue
                self.commit(new)
                self.entries.add(c)
                kept += 1; progress = True
            while self.pending_calls:                 # callees of accepted candidates
                todo = sorted(self.pending_calls - set(self.insns)); self.pending_calls = set()
                for c in todo:
                    # a direct call from accepted code is real code: decode it the trusted way
                    self.commit(self.decode_from(c)); self.entries.add(c); progress = True
            pending = dropped_now
            if not progress:
                break
        # a relocation target that is also a compiler's function start (the standard prologue, right after padding or the
        # return ending the function before it) is code even when the speculative decode refuses it: that decode runs on
        # past a call that never returns into the data behind it. Codename CURE's launcher hands such a function to
        # tier0 as a callback, and the call reached no rewritten code.
        heads, b = (b'\x55\x8b\xec', b'\x8b\xff\x55\x8b\xec', b'\x55\x89\xe5'), pe.b
        for c in list(pending):
            o = pe.off(c)
            if o is None or not o: continue
            # a function the compiler started without a frame pointer (Notepad++'s virtual methods: sub esp, imm32)
            # has no recognisable head, but MSVC still pads to a 16-byte start after int3s: a relocated pointer
            # landing exactly there is a function too
            padded = b[o - 1] == 0xcc and c % 16 == 0
            if not padded and not any(b.startswith(h, o) for h in heads): continue
            if not (b[o - 1] in (0xcc, 0x90, 0xc3) or o >= 3 and b[o - 3] == 0xc2): continue
            self.commit(self.decode_from(c)); self.entries.add(c); kept += 1; pending.remove(c)
            while self.pending_calls:
                todo = sorted(self.pending_calls - set(self.insns)); self.pending_calls = set()
                for d in todo: self.commit(self.decode_from(d)); self.entries.add(d)
        dropped = len(pending)
        for c in sorted(self.eh_pads() - set(self.insns)):
            self.commit(self.decode_from(c)); self.entries.add(c)
        for c in self.eh_pads(): self.entries.add(c)
        if not pe.relocs:
            self.switch_tables()
        else:
            self.relocated_switch_tables()
        # any address a relocation points at that ended up decoded (switch-table targets, callbacks found late)
        # must be reachable through the address map
        for c in cands:
            if c in self.insns:
                self.entries.add(c)
        # Delphi exception handlers: an address the program takes (push, or mov into its frame record) of a 5-byte
        # "jmp HandleXxx" is read back at +5 (the finally/except code, or the "on E: X" table), so it stays the
        # original address; the code at handler + 5 is decoded so a branch there can be mapped.
        reloc_targets = {pe.u32(x) for x in pe.relocs}
        for r in sorted(self.insns):
            ins = self.insns[r]
            if not ins.imm_offset or r + ins.imm_offset not in pe.relocs: continue
            h = (pe.u32(r + ins.imm_offset) or 0) - pe.base
            j = self.insns.get(h)
            if j is None or flow_mn(j.mnemonic) != 'jmp' or j.size != 5 or j.bytes[0] != 0xe9: continue
            self.seh.add(h)
            # handler + 5 is the finally/except code, except for an "on E: X do" handler, where it is a table:
            # {count, then count x (class or 0, handler)} with the handlers relocated
            n = pe.u32(h + 5)
            if n is not None and 1 <= n <= 256 and h + 13 in pe.relocs and (h + 9 in pe.relocs or pe.u32(h + 9) == 0): continue
            if h + 5 not in self.insns and pe.is_exec(h + 5):
                new = self.decode_from(h + 5, speculative=True)
                if new is not None: self.commit(new)
            if h + 5 in self.insns: self.entries.add(h + 5)
            # try/finally: the code after "jmp HandleFinally; jmp finally" is where execution goes on; the program pushes
            # its address and jumps there through a register, so it is code even when the speculative decode refuses
            # it (it often ends in a call that never returns, followed by padding)
            j5 = self.insns.get(h + 5)
            if j5 is not None and flow_mn(j5.mnemonic) == 'jmp':
                c = h + 5 + j5.size
                if c not in self.insns and c + pe.base in reloc_targets and pe.is_exec(c):
                    self.commit(self.decode_from(c)); self.entries.add(c)
        while self.pending_calls:                     # direct callees of the code decoded there
            todo = sorted(self.pending_calls - set(self.insns)); self.pending_calls = set()
            for c in todo:
                self.commit(self.decode_from(c)); self.entries.add(c)
        self.offset_tables()
        self.prologue_scan()
        # an address the code reads or writes as memory ([X], [X + reg*4]) is data, even where its bytes were also
        # decoded as instructions (a constant set or table in the code section); pointers to it stay original
        for r, ins in self.insns.items():
            if ins.disp_offset and r + ins.disp_offset in pe.relocs and ins.mnemonic != 'lea':   # lea takes an address, it reads nothing
                for op in ins.operands:
                    if op.type == X.X86_OP_MEM and op.mem.disp and (op.mem.disp & 0xffffffff) == pe.u32(r + ins.disp_offset):
                        self.data_targets.add((op.mem.disp & 0xffffffff) - pe.base)
        # a relocation target that itself begins with a relocated pointer is a pointer table, never code: no instruction
        # starts with a 4-byte address. msvcp140 keeps its vtables in .text; std::locale's was decoded as code, its
        # address became the rewritten code's, and the first virtual call read code bytes as a pointer.
        # The same holds for one that starts with two zero bytes ("add [eax], al", which no compiled function begins
        # with): msvcp140's virtual-base tables {0, offset} sit there too, and a stream constructor read its offset
        # out of rewritten code.
        for t in reloc_targets:
            r = t - pe.base
            if not pe.is_exec(r): continue
            w = pe.u32(r)
            if r in pe.relocs or (w is not None and not w & 0xffff): self.data_targets.add(r)
        self.stats = dict(instructions=len(self.insns), entries=len(self.entries), reloc_starts_kept=kept,
                          reloc_starts_dropped=dropped, offset_table_entries=getattr(self, 'offset_entries', 0))

    def offset_tables(self):
        """Code reached as a base address plus a 16-bit offset read from a table: LuaJIT builds its interpreter's
        dispatch table as lj_vm_asm_begin + lj_bc_ofs[op] ("movzx eax, word [lj_bc_ofs + i*2]; add eax, offset
        lj_vm_asm_begin"). With the base turned into the rewritten code's address, base + offset landed in the middle
        of unrelated rewritten code (LOVE: SIGILL 5 bytes into vm_ffi_callback). The base stays the original address,
        so the sum is an original handler address the address map takes, and every handler is decoded as an entry."""
        pe = self.pe; self.offset_bases = set()
        order = sorted(self.insns)
        for k, r in enumerate(order):
            i = self.insns[r]
            if i.mnemonic != 'movzx' or not i.disp_offset or r + i.disp_offset not in pe.relocs: continue
            ops = i.operands
            if len(ops) != 2 or ops[0].type != X.X86_OP_REG or ops[1].type != X.X86_OP_MEM or ops[1].size != 2: continue
            tab = (ops[1].mem.disp & 0xffffffff) - pe.base; dst = ops[0].reg
            if pe.off(tab) is None or pe.is_exec(tab): continue
            for j in order[k + 1:k + 6]:
                a = self.insns[j]
                if not (a.mnemonic == 'add' and a.imm_offset and j + a.imm_offset in pe.relocs): continue
                ao = a.operands
                if ao[0].type != X.X86_OP_REG or ao[0].reg != dst: continue
                base = (pe.u32(j + a.imm_offset) or 0) - pe.base
                if not pe.is_exec(base) or base in self.offset_bases: break
                self.offset_bases.add(base); n = 0
                # the table holds one offset per opcode; it ends where an offset no longer leads to code that decodes
                for e in range(1024):
                    v = pe.u16(tab + 2 * e)
                    if v is None or not pe.is_exec(base + v): break
                    t = base + v
                    if t not in self.insns:
                        self.why = ''; new = self.decode_from(t, speculative=True)
                        if new is None: break
                        self.commit(new)
                    self.entries.add(t); n += 1
                while self.pending_calls:
                    todo = sorted(self.pending_calls - set(self.insns)); self.pending_calls = set()
                    for c in todo: self.commit(self.decode_from(c)); self.entries.add(c)
                self.offset_entries = getattr(self, 'offset_entries', 0) + n
                break

    def keep_original(self, t):
        """an address that stays the original one wherever the program holds it (code immediates and data alike, so
        comparisons between the two still match): exception handlers read at +5, constants and tables that are data"""
        # DAISY_ORIGINAL_CODE_PTRS=1: the program reads its own machine code through the addresses it holds (learned at
        # run time, learn/code-read.txt "*"), so every code address it holds stays the original one
        if os.environ.get('DAISY_ORIGINAL_CODE_PTRS') == '1': return True
        return t in self.seh or t in self.data_targets or t in getattr(self, 'offset_bases', ()) or self.pe.is_string_literal(t)

    def is_vmt(self, r):
        """r is a VMT's vmtSelfPtr: the class name field (r + 32) is a relocated pointer to a short string that is an
        identifier, and the instance size (r + 36) is plausible"""
        pe = self.pe
        if r + 32 not in pe.relocs: return False
        nm, size = pe.u32(r + 32), pe.u32(r + 36)
        if nm is None or size is None or not 4 <= size < 0x1000000: return False
        o = pe.off(nm - pe.base)
        if o is None or not 1 <= pe.b[o] < 64: return False
        name = pe.b[o + 1:o + 1 + pe.b[o]]
        return all(c == 95 or 48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122 for c in name)

    # ---------- emission ----------
    def L(self, rva):
        return f'{self.prefix}_L{rva + self.pe.base:08x}'

    def mem(self, op):
        m = op.mem
        parts = []
        if m.segment == X.X86_REG_FS and getattr(self, 'in_lea', False):
            pass                               # lea ignores the segment ("lea ax, fs:[eax]" is padding in Delphi's Move)
        elif m.segment == X.X86_REG_FS:
            parts.append('r15d')
        elif m.segment not in (0, X.X86_REG_DS, X.X86_REG_SS, X.X86_REG_ES, X.X86_REG_CS):
            raise ValueError(f'segment {REG(m.segment)}')
        if m.base:
            parts.append(REG(m.base))
        if m.index:
            parts.append(f'{REG(m.index)}*{m.scale}')
        if len([p for p in parts if '*' not in p]) > 2 or (m.segment == X.X86_REG_FS and m.base and m.index and parts[0] == 'r15d'):
            raise ValueError('fs: with base and index')
        expr = ' + '.join(parts) if parts else ''
        d = m.disp & 0xffffffff
        if parts:
            expr += f' + {m.disp:#x}' if m.disp >= 0 else f' - {-m.disp:#x}'
        else:
            if d >= 0x80000000:
                raise ValueError(f'absolute address {d:#x} >= 2 GB')
            expr = f'{d:#x}'
        return f'{SIZE_PTR[op.size]} ptr [{expr}]'

    def operand(self, op):
        if op.type == X.X86_OP_REG:
            return REG(op.reg)
        if op.type == X.X86_OP_IMM:
            if self.code_imm is not None and op.imm & 0xffffffff == self.code_imm:
                return 'r11d'
            return f'{op.imm & 0xffffffff:#x}' if op.size == 4 else f'{op.imm:#x}'
        return self.mem(op)

    def eh_section(self):
        """the module's DWARF unwind tables (MinGW and llvm-mingw programs): (rva, bytes) or None"""
        b = self.pe.b; pe_off = struct.unpack_from('<I', b, 0x3c)[0]
        symtab, nsym = struct.unpack_from('<II', b, pe_off + 12)
        for name, va, vs, rs, rp, _ in self.pe.sections:
            if name.startswith('/') and name[1:].isdigit() and symtab:   # a long name: "/n" = offset in the COFF string table
                o = symtab + 18 * nsym + int(name[1:]); name = bytes(b[o:o + 32]).split(b'\0')[0].decode('latin1')
            if name in ('.eh_frame', '.eh_fram') and rs: return va, bytes(b[rp:rp + min(vs or rs, rs)])
        return None

    def eh_ranges(self):
        """(start, end) rvas of the sections the DWARF unwinder and the C++ personality read: .eh_frame and
        .gcc_except_table (long names are "/n" offsets into the COFF string table)"""
        b = self.pe.b; pe_off = struct.unpack_from('<I', b, 0x3c)[0]
        symtab, nsym = struct.unpack_from('<II', b, pe_off + 12); out = []
        for name, va, vs, rs, rp, _ in self.pe.sections:
            if name.startswith('/') and name[1:].isdigit() and symtab:
                o = symtab + 18 * nsym + int(name[1:]); name = bytes(b[o:o + 32]).split(b'\0')[0].decode('latin1')
            if name in ('.eh_frame', '.eh_fram', '.gcc_except_table', '.gcc_exc'): out.append((va, va + max(vs, rs)))
        return out

    def eh_pads(self):
        """Landing pads named by .eh_frame's LSDAs. A C++ catch or cleanup is reached only by the unwinder jumping
        there, never by a branch, so discovery never sees it (Luanti's catch of SettingNotFoundException)."""
        if hasattr(self, '_eh_pads'): return self._eh_pads
        pads = set(); self._eh_pads = pads
        sec = self.eh_section()
        if not sec: return pads
        pe, base = self.pe, self.pe.base

        def rd(rva, n):
            o = pe.off(rva); return bytes(pe.b[o:o + n]) if o is not None else None

        def uleb(buf, i):
            v = sh = 0
            while True:
                c = buf[i]; i += 1; v |= (c & 0x7f) << sh; sh += 7
                if c < 0x80: return v, i

        def sleb(buf, i):
            v = sh = 0
            while True:
                c = buf[i]; i += 1; v |= (c & 0x7f) << sh; sh += 7
                if c < 0x80:
                    if c & 0x40: v -= 1 << sh
                    return v, i

        def ptr(buf, i, enc, field_va):
            """read one encoded pointer at buf[i] (field_va = its address, for pc-relative ones)"""
            f = enc & 0x0f
            if f == 0x01: v, j = uleb(buf, i)
            elif f == 0x09: v, j = sleb(buf, i)
            else:
                n, sg = {0x00: (4, False), 0x02: (2, False), 0x03: (4, False), 0x04: (8, False),
                         0x0a: (2, True), 0x0b: (4, True), 0x0c: (8, True)}[f]
                v = int.from_bytes(buf[i:i + n], 'little', signed=sg); j = i + n
            if (enc & 0x70) == 0x10: v += field_va
            return v & 0xffffffff, j

        va0, eh = sec; cies = {}; i = 0; lsdas = []
        try:
            while i + 8 <= len(eh):
                ln = int.from_bytes(eh[i:i + 4], 'little')
                if ln == 0 or ln == 0xffffffff: break
                st = i + 4; idv = int.from_bytes(eh[st:st + 4], 'little'); end = st + ln
                if idv == 0:                                    # CIE
                    j = st + 4; ver = eh[j]; j += 1; k = eh.index(b'\0', j); aug = eh[j:k].decode('latin1'); j = k + 1
                    _, j = uleb(eh, j); _, j = sleb(eh, j)
                    if ver == 1: j += 1
                    else: _, j = uleb(eh, j)
                    fenc, lenc = 0, 0xff
                    if aug.startswith('z'):
                        _, j = uleb(eh, j)
                        for ch in aug[1:]:
                            if ch == 'R': fenc = eh[j]; j += 1
                            elif ch == 'L': lenc = eh[j]; j += 1
                            elif ch == 'P': pe_ = eh[j]; j += 1; _, j = ptr(eh, j, pe_, base + va0 + j)
                            else: break
                    cies[i] = (fenc, lenc, aug.startswith('z'))
                else:                                           # FDE
                    c = cies.get(st - idv)
                    if c:
                        fenc, lenc, z = c; j = st + 4
                        pc, j = ptr(eh, j, fenc, base + va0 + j); _, j = ptr(eh, j, fenc & 0x0f, 0)
                        if z:
                            _, j = uleb(eh, j)
                            if lenc != 0xff:
                                l, j = ptr(eh, j, lenc, base + va0 + j)
                                if l: lsdas.append((pc, l))
                i = end
            for pc, l in lsdas:
                buf = rd(l - base, 4096)
                if not buf: continue
                j = 0; lpe = buf[j]; j += 1; lpstart = pc
                if lpe != 0xff: lpstart, j = ptr(buf, j, lpe, l + j)
                tte = buf[j]; j += 1
                if tte != 0xff: _, j = uleb(buf, j)
                cse = buf[j]; j += 1; cl, j = uleb(buf, j); cend = j + cl
                while j < cend and j < len(buf) - 8:
                    _, j = ptr(buf, j, cse, 0); _, j = ptr(buf, j, cse, 0); lp, j = ptr(buf, j, cse, 0); _, j = uleb(buf, j)
                    if lp:
                        t = (lpstart + lp - base) & 0xffffffff
                        if pe.is_exec(t): pads.add(t)
        except (IndexError, KeyError, ValueError):
            pass
        return pads

    def emit_insn(self, rva, insn, nxt):
        m, ops = flow_mn(insn.mnemonic), insn.operands
        self.in_lea = m == 'lea'
        out = []
        push_ret = host_ret = [f'lea r11, [rip + {self.L(nxt)}]', 'lea esp, [esp - 4]', 'mov dword ptr [esp], r11d']
        if getattr(self, 'unwinder', False):
            # the unwinder's own frames carry original return addresses: it reads them to find its unwind tables
            push_ret = ['lea esp, [esp - 4]', f'mov dword ptr [esp], {nxt + self.pe.base:#x}']
        if m in UNSUPPORTED:
            self.problems[f'unsupported:{m}'].append(rva)
            return ['ud2']
        if m in ('int3', 'hlt', 'int', 'ud2', 'int1', 'icebp', 'into'):
            return ['ud2']
        if m.startswith('bnd '):
            m = m[4:]                          # the MPX prefix on a branch changes nothing without MPX
        if insn.prefix[3] == 0x67:
            raise ValueError('16-bit addressing')  # no 32-bit program addresses memory this way; bytes of data
        if any(op.type == X.X86_OP_MEM and op.mem.segment == X.X86_REG_FS for op in ops) and \
                any(op.type == X.X86_OP_REG and op.reg in HIGH8 for op in ops):
            raise ValueError('high byte register with fs:')  # [r15d + x] needs a REX prefix, which ah..dh cannot take
        if m in ('jmp', 'call') and ops and ops[0].type == X.X86_OP_MEM and ops[0].size == 6:
            return ['ud2']                     # far transfer through a 16:32 pointer: never real code here
        if insn.prefix[0] in (0xf0,) and m in ('push', 'pop', 'call', 'jmp', 'ret'):
            raise ValueError('lock on control flow')
        if (m in JCC or m in ('jecxz', 'jmp', 'call') or m in LOOPS) and ops[0].type == X.X86_OP_IMM \
                and ops[0].imm - self.pe.base not in self.insns:
            # only reachable through bytes that were never real code (data decoded after a no-return call)
            return ['ud2']
        if m == 'jecxz':
            # jecxz has only an 8-bit reach, and the rewritten code between it and its target is longer than the
            # original: hop over a full-range jump instead (MPC-HC: ld "unexpected bindingNone" for the leftover rel8)
            k = self.L(rva)
            return [f'jecxz {k}_t', f'jmp {k}_n', f'{k}_t:', f'jmp {self.L(ops[0].imm - self.pe.base)}', f'{k}_n:']
        if m in JCC or (m == 'jmp' and ops[0].type == X.X86_OP_IMM):
            return [f'{m} {self.L(ops[0].imm - self.pe.base)}']
        if m == 'call':
            if ops[0].type == X.X86_OP_IMM:
                return push_ret + [f'jmp {self.L(ops[0].imm - self.pe.base)}']
            # every code pointer the program can hold already is the address of rewritten code; r11 builds the return address
            # an address below the runtime is an original one the program computed: the runtime maps it
            k = self.L(rva) + '_x'
            return [f'mov r9d, {self.operand(ops[0])}', 'cmp r9d, 0xa0000000', f'jae {k}', 'call _pe2_fix_r9', f'{k}:'] + host_ret + ['jmp r9']
            # (an indirect call can reach a Mac function through the import table, whose plain ret cannot take an
            # original address; _pe2_guestify turns these into original ones before the unwinder reads the stack)
        if m == 'jmp':
            k = self.L(rva) + '_x'
            pre = []
            o = ops[0]
            if getattr(self, 'unwinder', False) and o.type == X.X86_OP_MEM and not o.mem.base and not o.mem.index:
                # an import stub (jmp [__imp_x]) reached by a direct call, which pushed an original return address: a
                # Mac function's plain ret cannot take that, so it becomes the rewritten one first
                pre = ['mov r9d, dword ptr [esp]', 'cmp r9d, 0xa0000000', f'jae {k}h', 'call _pe2_fix_r9',
                       'mov dword ptr [esp], r9d', f'{k}h:']
            return pre + [f'mov r11d, {self.operand(ops[0])}', 'cmp r11d, 0xa0000000', f'jae {k}', 'call _pe2_fix_r11', f'{k}:', 'jmp r11']
        if m == 'ret':
            n = ops[0].imm if ops else 0
            k = self.L(rva) + '_r'
            return ['mov r11d, dword ptr [esp]', f'lea esp, [esp + {4 + n}]', 'cmp r11d, 0xa0000000', f'jae {k}', 'call _pe2_fix_r11', f'{k}:', 'jmp r11']
        if m == 'push':
            # a segment register pushes the selector Windows gives a 32-bit program (code 0x1b, data 0x23, TEB 0x3b)
            seg = {'cs': 0x1b, 'ds': 0x23, 'es': 0x23, 'ss': 0x23, 'fs': 0x3b, 'gs': 0}.get(self.operand(ops[0]))
            if seg is not None:
                return ['lea esp, [esp - 4]', f'mov dword ptr [esp], {seg}']
            if ops[0].size == 2:
                if ops[0].type == X.X86_OP_IMM:   # push word imm (66 6a / 66 68): movzx takes no immediate (FLAC in VLC)
                    return ['lea esp, [esp - 2]', f'mov word ptr [esp], {ops[0].imm & 0xffff:#x}']
                return [f'movzx r11d, {self.operand(ops[0])}', 'lea esp, [esp - 2]', 'mov word ptr [esp], r11w']
            if ops[0].size != 4:
                raise ValueError('16-bit push')
            return [f'mov r11d, {self.operand(ops[0])}', 'lea esp, [esp - 4]', 'mov dword ptr [esp], r11d']
        if m == 'pop':
            # segment registers are flat here: popping one only drops the selector
            if self.operand(ops[0]) in ('ds', 'es', 'ss', 'fs', 'gs'):
                return ['lea esp, [esp + 4]']
            if ops[0].size == 2:
                return ['movzx r11d, word ptr [esp]', 'lea esp, [esp + 2]', f'mov {self.operand(ops[0])}, r11w']
            if ops[0].size != 4:
                raise ValueError('16-bit pop')
            return ['mov r11d, dword ptr [esp]', 'lea esp, [esp + 4]', f'mov {self.operand(ops[0])}, r11d']
        if m in LOOPS:
            # in 64-bit mode loop counts in rcx; keep it to ecx: decrement without touching flags, then branch
            t = self.L(ops[0].imm - self.pe.base); out = ['lea ecx, [ecx - 1]', f'jecxz {self.L(nxt)}']
            out.append(f'jmp {t}' if m == 'loop' else f'{"je" if m == "loope" else "jne"} {t}')
            return out
        if m == 'pushal':
            return ['mov r11d, esp', 'lea esp, [esp - 32]', 'mov dword ptr [esp + 28], eax', 'mov dword ptr [esp + 24], ecx',
                    'mov dword ptr [esp + 20], edx', 'mov dword ptr [esp + 16], ebx', 'mov dword ptr [esp + 12], r11d',
                    'mov dword ptr [esp + 8], ebp', 'mov dword ptr [esp + 4], esi', 'mov dword ptr [esp], edi']
        if m == 'popal':
            return ['mov edi, dword ptr [esp]', 'mov esi, dword ptr [esp + 4]', 'mov ebp, dword ptr [esp + 8]',
                    'mov ebx, dword ptr [esp + 16]', 'mov edx, dword ptr [esp + 20]', 'mov ecx, dword ptr [esp + 24]',
                    'mov eax, dword ptr [esp + 28]', 'lea esp, [esp + 32]']
        # MSVC inline assembly assembles pusha/popa as these 16-bit forms (66 60 / 66 61): eight 2-byte slots, and popaw
        # writes only the low halves (Max Payne's rlmfc.dll wraps its CPUID check in them)
        if m == 'pushaw':
            return ['mov r11d, esp', 'lea esp, [esp - 16]', 'mov word ptr [esp + 14], ax', 'mov word ptr [esp + 12], cx',
                    'mov word ptr [esp + 10], dx', 'mov word ptr [esp + 8], bx', 'mov word ptr [esp + 6], r11w',
                    'mov word ptr [esp + 4], bp', 'mov word ptr [esp + 2], si', 'mov word ptr [esp], di']
        if m == 'popaw':
            return ['mov di, word ptr [esp]', 'mov si, word ptr [esp + 2]', 'mov bp, word ptr [esp + 4]',
                    'mov bx, word ptr [esp + 8]', 'mov dx, word ptr [esp + 10]', 'mov cx, word ptr [esp + 12]',
                    'mov ax, word ptr [esp + 14]', 'lea esp, [esp + 16]']
        if m == 'enter':
            if ops[1].imm != 0:
                raise ValueError('enter with nesting level')
            return ['mov r11d, ebp', 'lea esp, [esp - 4]', 'mov dword ptr [esp], r11d', 'mov ebp, esp', f'lea esp, [esp - {ops[0].imm}]']
        if m == 'leave':
            return ['mov esp, ebp', 'mov ebp, dword ptr [esp]', 'lea esp, [esp + 4]']
        if m == 'pushfd':
            return ['pushfq', 'pop r11', 'lea esp, [esp - 4]', 'mov dword ptr [esp], r11d']
        if m == 'popfd':
            return ['mov r11d, dword ptr [esp]', 'lea esp, [esp + 4]', 'push r11', 'popfq']
        # everything else is the original instruction; only fs: operands and absolute addresses are re-spelled
        if any(o.type == X.X86_OP_MEM and o.mem.segment == X.X86_REG_FS for o in ops):
            text = ', '.join(self.operand(o) for o in ops)
            pre = 'lock ' if insn.prefix[0] == 0xf0 else ''
            return [f'{pre}{m} {text}']
        text = insn.op_str
        if self.code_imm is not None:
            h = f'{self.code_imm:#x}'
            if not text.endswith(', ' + h):
                raise ValueError('code address in an unexpected operand')
            text = text[:-len(h)] + 'r11d'
        return [fix_sse_size(m, f'{m} {text}'.rstrip())]

    def emit(self, out):
        pe = self.pe
        w = out.write
        w('# generated by pe2mac/rewrite.py - do not edit\n.intel_syntax noprefix\n.text\n.p2align 4\n')
        order = sorted(self.insns)
        # libunwind (llvm-mingw) captures the registers here and walks the stack by return address; this module's
        # calls push the address of rewritten code, so the walk found no unwind table and every C++ throw ended in
        # terminate (Luanti). pe2_guestify swaps them for the original addresses just before the capture.
        self.unwinder = '_Unwind_RaiseException' in pe.exports
        # A MinGW C++ program can link libgcc's unwinder and libstdc++ in statically: no export names the unwinder, so
        # there is nothing to hook. The whole module then pushes original return addresses, as the unwinder module
        # above does, and the walk reads the addresses its tables hold (Crawl tiles: a throw resumed 2 bytes into the
        # rewritten return site and died). Each return then costs a lookup, so only such modules pay it: unwind
        # tables, libgcc's frame registration, libstdc++'s exception type, and no unwinder imported from a DLL.
        if not self.unwinder and self.eh_section() and b'__register_frame_info' in pe.b and b'St9exception' in pe.b \
                and b'_Unwind_RaiseException' not in pe.b and b'_Unwind_Resume' not in pe.b:
            self.unwinder = True
            self.stats['static_unwinder'] = 1
        self.unw_hooks = {v for k, v in pe.exports.items() if self.unwinder and v in self.insns and (k.startswith('_Unwind_') or k in ('__unw_getcontext', 'unw_getcontext'))}
        for i, rva in enumerate(order):
            insn = self.insns[rva]
            nxt = rva + insn.size
            if rva in self.entries:
                # An entry's rewritten address is even. The program can hold it as a C++ member-function pointer
                # (Itanium ABI, MinGW), where bit 0 means "virtual, look it up in the vtable": VLC's Qt took an odd
                # one for a vtable offset and jumped to garbage. The padding is a nop where code falls through.
                w('.p2align 1, 0x90\n')
            w(f'{self.L(rva)}:  # {insn.mnemonic} {insn.op_str}\n')
            if rva in self.unw_hooks:
                w('    call _pe2_guestify\n')   # the stack's return addresses become the original ones first
            # an immediate that is a code address (push offset func) becomes the address of the rewritten code
            self.code_imm = None
            # never imul: a relocated imul immediate is a pointer table inside the code decoded as an instruction (opcode
            # 0x69; never run), and imul has no register form of its third operand (Notepad++, LOVE, Luanti did not assemble)
            if insn.imm_offset and rva + insn.imm_offset in pe.relocs and insn.mnemonic != 'imul':
                v = pe.u32(rva + insn.imm_offset)
                if v - pe.base in self.entries and v - pe.base in self.insns and not self.keep_original(v - pe.base):
                    self.code_imm = v
            try:
                lines = self.emit_insn(rva, insn, nxt)
                if self.code_imm is not None:
                    lines = [f'lea r11d, [rip + {self.L(self.code_imm - pe.base)}]'] + lines
            except ValueError as e:
                self.problems[f'emit:{e}'].append(rva)
                lines = ['ud2']
            for ln in lines:
                w(f'    {ln}\n')
            # fall-through must reach the instruction at nxt; with overlapping streams that may not be the next label
            falls = flow_mn(insn.mnemonic) not in ('ret', 'jmp', 'int3', 'hlt', 'ud2') and insn.mnemonic not in UNSUPPORTED
            if falls:
                following = order[i + 1] if i + 1 < len(order) else None
                if nxt not in self.insns:
                    w('    ud2\n')
                elif following != nxt:
                    w(f'    jmp {self.L(nxt)}\n')
        # a call whose return point was never decoded (the callee never returns and data follows): the pushed return
        # address still names a label
        for r in sorted({rva + self.insns[rva].size for rva in order if self.insns[rva].mnemonic == 'call'} - set(self.insns)):
            w(f'{self.L(r)}:\n    ud2\n')
        w(f'\n.data\n.p2align 3\n.globl _{self.prefix}_entrymap\n_{self.prefix}_entrymap:\n')
        for rva in sorted(self.entries):
            if rva in self.insns:
                w(f'    .long {rva + pe.base:#x}, 0\n    .quad {self.L(rva)}\n')
        n = sum(1 for r in self.entries if r in self.insns)
        w(f'.globl _{self.prefix}_entrycount\n_{self.prefix}_entrycount:\n    .long {n}\n')
        # code pointers in data (vtables, callback and switch tables): where they are, and the code they now point to
        w(f'.p2align 3\n_{self.prefix}_fixups:\n'); nf = 0
        # The DWARF unwind tables keep original addresses: llvm-mingw's i386 FDEs hold each function's start as an
        # absolute, relocated pointer. Turned into rewritten-code addresses, no FDE matched the original return
        # addresses the unwinder walks (pe2_guestify), phase 1 found no frame, and every C++ throw ended in terminate
        # (Luanti: "uncaught exception of type SettingNotFoundException" from a throw its own caller catches).
        ehr = self.eh_ranges()
        for r in sorted(pe.relocs):
            v = pe.u32(r)
            if any(lo <= r < hi for lo, hi in ehr): continue
            if v is not None and v - pe.base in self.entries and v - pe.base in self.insns and not self.keep_original(v - pe.base):   # the same address as the code's immediates hold
                w(f'    .long {r + pe.base:#x}, 0\n    .quad {self.L(v - pe.base)}\n'); nf += 1
        self.stats['fixups'] = nf
        # return sites of a module with DWARF unwind tables: original address and rewritten code, by original address
        # (pe2_guestify and ret map between the two)
        rets = sorted({rva + self.insns[rva].size for rva in order if self.insns[rva].mnemonic == 'call'} & set(self.insns)) if self.eh_section() or self.unwinder else []
        w(f'.p2align 3\n_{self.prefix}_retmap:\n')
        for r in rets: w(f'    .long {r + pe.base:#x}, 0\n    .quad {self.L(r)}\n')
        self.stats['return_sites'] = len(rets)
        # module descriptor the loader reads: load base, entry points (for exports), code pointers in data
        w(f'.p2align 3\n.globl _{self.prefix}_mod\n_{self.prefix}_mod:\n    .long {pe.base:#x}, {n}\n'
          f'    .quad _{self.prefix}_entrymap\n    .quad _{self.prefix}_fixups\n    .quad {nf}\n'
          f'    .quad _{self.prefix}_retmap\n    .quad {len(rets)}\n')


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('pe')
    ap.add_argument('prefix')
    ap.add_argument('out')
    ap.add_argument('--base', type=lambda v: int(v, 0))
    a = ap.parse_args()
    pe = PE(a.pe, a.base)
    rw = Rewriter(pe, a.prefix)
    rw.discover()
    with open(a.out, 'w') as f:
        rw.emit(f)
    print(f'{a.pe}: base {pe.base:#x}', ' '.join(f'{k}={v}' for k, v in rw.stats.items()))
    bad = 0
    for k, v in sorted(rw.problems.items()):
        print(f'  PROBLEM {k}: {len(v)} e.g. ' + ' '.join(f'{x + pe.base:#x}' for x in v[:6]))
        bad += len(v)
    print(f'  problems total: {bad}')


if __name__ == '__main__':
    main()
