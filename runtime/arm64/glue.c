/* Native <-> lifted-code glue for arm64: the arm64 counterpart of runtime/glue.s.

   - The guest window: 4 GB of address space, 4 GB aligned, mapped before main. The guest's null page is left
     inaccessible, and this binary's own image is aliased into the window at PE2_HOSTALIAS (a shared mapping of the
     same pages), so runtime statics handed to the program are visible to it at a 32-bit address.
   - a64_go: the dispatcher every indirect branch, return and unknown target goes through. It looks the guest address
     up in the block map, calls a native when the address is an import stub, and ends a nested call at its sentinel.
   - pe2_call_game: a native calling program code (entry point, DllMain, window procedures, thread starts). */
#include "../pe2.h"
#include "x86cpu.h"
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include <time.h>
#include <unistd.h>

uint8_t *pe2_mem;
uint64_t pe2_img_lo, pe2_img_hi;

extern const pe2_modreg pe2_modules[];
extern uint32_t pe2_argbytes[];
uint64_t pe2_dispatch(uint32_t idx, uint32_t *args);
uint64_t pe2_missing_c(uint32_t idx);
typedef struct { uint64_t target, ecx; } fixres;
fixres pe2_fix_target(uint32_t orig, uint64_t from);

#define WINDOW 0x100000000ull
#define SENTINEL 0xfffffff0u            /* the return address of a native -> guest call: never code */
#define STUB_NATIVE_END 0x40000u        /* PE2_STUBS + 16 * 16384 natives, then 16 * 4096 missing stubs */
#define STUB_END 0x50000u

static void die(const char *m) { fprintf(stderr, "pe2: %s\n", m); fflush(stderr); _exit(70); }

/* Before main: nothing else may land in the window, and the loader and heap expect it to be there. */
__attribute__((constructor(101))) static void window_init(void) {
    mach_port_t task = mach_task_self();
    mach_vm_address_t base = 0;
    /* 4 GB aligned and clear of the shared cache and the first allocations: try upward from 32 GB */
    for (uint64_t b = 0x800000000ull; b < 0x400000000000ull; b += WINDOW) {
        mach_vm_address_t a = b;
        if (mach_vm_allocate(task, &a, PE2_HOSTALIAS, VM_FLAGS_FIXED) == KERN_SUCCESS) { base = b; break; }
    }
    if (!base) die("cannot map the 4 GB guest window");
    pe2_mem = (uint8_t *)(uintptr_t)base;
    mprotect(pe2_mem, 0x10000, PROT_NONE);           /* a null pointer in the program faults, as on Windows */
    /* this image's segments (not page zero, not the link edit data) */
    const struct mach_header_64 *h = (const struct mach_header_64 *)&_mh_execute_header;
    intptr_t slide = 0;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) if (_dyld_get_image_header(i) == (const struct mach_header *)h) slide = _dyld_get_image_vmaddr_slide(i);
    uint64_t lo = ~0ull, hi = 0;
    const struct load_command *lc = (const struct load_command *)(h + 1);
    for (uint32_t i = 0; i < h->ncmds; i++, lc = (const struct load_command *)((const char *)lc + lc->cmdsize)) {
        if (lc->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
        if (!sg->vmsize || !strcmp(sg->segname, "__PAGEZERO") || !strcmp(sg->segname, "__LINKEDIT")) continue;
        uint64_t s = sg->vmaddr + (uint64_t)slide;
        if (s < lo) lo = s;
        if (s + sg->vmsize > hi) hi = s + sg->vmsize;
    }
    if (hi - lo > WINDOW - PE2_HOSTALIAS - 0x1000000) die("the runtime image is too large to alias into the guest window");
    mach_vm_address_t dst = base + PE2_HOSTALIAS; vm_prot_t cur, max;
    if (mach_vm_remap(task, &dst, hi - lo, 0, VM_FLAGS_FIXED, task, lo, FALSE, &cur, &max, VM_INHERIT_SHARE) != KERN_SUCCESS)
        die("cannot alias the runtime image into the guest window");
    pe2_img_lo = lo; pe2_img_hi = hi;
    /* the rest of the window stays reserved, so no other mapping ends up at a guest address */
    mach_vm_address_t rest = (dst + (hi - lo) + 0xffff) & ~0xffffull;
    if (rest < base + WINDOW) {
        mach_vm_address_t a = rest;
        if (mach_vm_allocate(task, &a, base + WINDOW - rest, VM_FLAGS_FIXED) == KERN_SUCCESS) mprotect((void *)(uintptr_t)a, base + WINDOW - rest, PROT_NONE);
    }
}

uint32_t pe2_a32_bad(const void *p) {
    static int said;
    if (said++ < 8) {
        Dl_info di = {0}; void *ra = __builtin_return_address(0);
        dladdr(ra, &di);
        fprintf(stderr, "pe2: a host pointer %p outside the guest window was handed to the program (from %s)\n", p, di.dli_sname ? di.dli_sname : "?");
    }
    return (uint32_t)(uintptr_t)p;
}

/* ---------------------------------------------------------------- the block map */
typedef void (*blk_fn)(cpu_t *);
/* One 64-bit word a block: its guest address above, its code's offset from a64_go below (the lifted code is in this
   binary, within 2 GB of it). A lookup reads one word, where two arrays cost two cache misses, and every return
   and indirect jump of the program comes here. In front, a small cache of recent targets that stays in the CPU's
   cache; a word is written whole, so a thread reading it sees an old entry or a new one, never half of each. */
static uint64_t *g_map; static uint64_t g_cap;
#define BCACHE (1u << 15)
static uint64_t g_bcache[BCACHE];
void a64_go(cpu_t *c);
static inline uint64_t bpack(uint32_t a, blk_fn f) { return (uint64_t)a << 32 | (uint32_t)(int32_t)((intptr_t)f - (intptr_t)a64_go); }
static inline blk_fn bfn(uint64_t w) { return (blk_fn)((intptr_t)a64_go + (int32_t)(uint32_t)w); }
static const pe2_entry **g_byfn; static uint64_t g_nbyfn;     /* every block sorted by host address: crash reports */
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

static uint32_t hash32(uint32_t x) { x ^= x >> 16; x *= 0x7feb352dU; x ^= x >> 15; x *= 0x846ca68bU; x ^= x >> 16; return x; }
static int byfn_cmp(const void *a, const void *b) {
    uint64_t x = (*(const pe2_entry *const *)a)->neu, y = (*(const pe2_entry *const *)b)->neu; return x < y ? -1 : x > y;
}
static void map_init(void) {
    uint64_t n = 0;
    for (const pe2_modreg *r = pe2_modules; r->name; r++) n += r->desc->count;
    g_cap = 1024; while (g_cap < 2 * n) g_cap <<= 1;
    g_map = calloc(g_cap, 8);
    g_byfn = malloc((n + 1) * sizeof *g_byfn);
    for (const pe2_modreg *r = pe2_modules; r->name; r++)
        for (uint32_t i = 0; i < r->desc->count; i++) {
            const pe2_entry *e = &r->desc->map[i];
            intptr_t d = (intptr_t)e->neu - (intptr_t)a64_go;
            if (d != (int32_t)d || !e->orig) { fprintf(stderr, "pe2: block %#x is out of the map's reach\n", e->orig); _exit(70); }
            uint64_t k = hash32(e->orig) & (g_cap - 1);
            while (g_map[k] && (uint32_t)(g_map[k] >> 32) != e->orig) k = (k + 1) & (g_cap - 1);
            g_map[k] = bpack(e->orig, (blk_fn)(uintptr_t)e->neu); g_byfn[g_nbyfn++] = e;
        }
    qsort(g_byfn, g_nbyfn, sizeof *g_byfn, byfn_cmp);
}
static inline blk_fn lookup(uint32_t a) {
    uint64_t *cs = &g_bcache[(a ^ (a >> 15)) & (BCACHE - 1)], w = __atomic_load_n(cs, __ATOMIC_RELAXED);
    if ((uint32_t)(w >> 32) == a && w) return bfn(w);
    uint64_t k = hash32(a) & (g_cap - 1);
    for (;;) {
        w = g_map[k];
        if (!w) return 0;
        if ((uint32_t)(w >> 32) == a) { __atomic_store_n(cs, w, __ATOMIC_RELAXED); return bfn(w); }
        k = (k + 1) & (g_cap - 1);
    }
}
/* the guest block a host pc is in (the nearest block start below it) */
static uint32_t guest_of_pc(uint64_t pc) {
    if (!g_nbyfn) return 0;
    uint64_t lo = 0, hi = g_nbyfn;
    while (lo + 1 < hi) { uint64_t m = (lo + hi) / 2; if (g_byfn[m]->neu <= pc) lo = m; else hi = m; }
    return g_byfn[lo]->neu <= pc && pc - g_byfn[lo]->neu < 0x100000 ? g_byfn[lo]->orig : 0;
}

/* ---------------------------------------------------------------- natives */
static __thread uint32_t t_last_native;
/* setjmp/longjmp need the program's registers and return address, which a native does not see: call_native leaves
   the emulated cpu here, and a native that moves the program elsewhere (longjmp) sets t_jump to the new target. */
static __thread cpu_t *t_cpu;
static __thread uint32_t t_jump;
static uint64_t a64_setjmp(uint32_t *a) {
    cpu_t *c = t_cpu; uint8_t *M = pe2_mem; uint32_t b = a[0], esp = (uint32_t)c->r[ESP];
    uint32_t v[10] = {(uint32_t)c->r[EBP], (uint32_t)c->r[EBX], (uint32_t)c->r[EDI], (uint32_t)c->r[ESI], esp, LD32(M, esp),
                      *teb32(TEB_SEH), 0xffffffffu, 0x30324356u, 0};   /* Microsoft's layout, as runtime/glue.s */
    memcpy(P(b), v, sizeof v); return 0;
}
CDECL(msvcrt, _setjmp) { return a64_setjmp(a); }
CDECL(msvcrt, _setjmp3) { return a64_setjmp(a); }
CDECL(msvcrt, longjmp) {
    cpu_t *c = t_cpu; uint32_t v[10]; memcpy(v, P(a[0]), sizeof v);
    *teb32(TEB_SEH) = v[6];            /* handlers registered since setjmp are dropped (C code has none) */
    c->r[EBP] = v[0]; c->r[EBX] = v[1]; c->r[EDI] = v[2]; c->r[ESI] = v[3]; c->r[ESP] = v[4] + 4;
    t_jump = v[5]; return a[1] ? a[1] : 1;
}
/* a call to an import stub: the native runs with the arguments above the return address, then the stub's stack
   adjustment is made (stdcall pops its arguments) and the return address is the next target */
static uint32_t call_native(cpu_t *c, uint32_t t) {
    uint8_t *M = pe2_mem;
    uint32_t esp = c->r[ESP], off = t - PE2_STUBS, ret;
    if (off >= STUB_NATIVE_END) {
        uint64_t r = pe2_missing_c((off - STUB_NATIVE_END) / 16);
        c->r[EAX] = (uint32_t)r; c->r[EDX] = 0;
        ret = LD32(M, esp); c->r[ESP] = esp + 4 + (uint32_t)(r >> 32);
        return ret;
    }
    uint32_t idx = off / 16, ab = pe2_argbytes[idx];
    t_last_native = idx + 1;
    memcpy(pe2_teb + TEB_ECX, &c->r[ECX], 4);           /* thiscall natives read their object here */
    if (ab & 0xe0000000u) {
        if (ab & (1u << 29)) { memcpy(pe2_teb + TEB_ARG0, &c->x[0].g[0], 8); memcpy(pe2_teb + TEB_ARG1, &c->x[1].g[0], 8); }
        else {
            double v = fpop(c); memcpy(pe2_teb + TEB_ARG0, &v, 8);
            if (ab & (1u << 30)) { v = fpop(c); memcpy(pe2_teb + TEB_ARG1, &v, 8); }
        }
    }
    t_cpu = c;
    uint64_t r = pe2_dispatch(idx, (uint32_t *)P(esp + 4));
    if (t_jump) { uint32_t to = t_jump; t_jump = 0; c->r[EAX] = (uint32_t)r; return to; }   /* longjmp: registers already set */
    c->r[EAX] = (uint32_t)r; c->r[EDX] = (uint32_t)(r >> 32);
    uint32_t fl; memcpy(&fl, pe2_teb + TEB_FRETFLAG, 4);
    if (fl) { double d; uint32_t z = 0; memcpy(&d, pe2_teb + TEB_FRET, 8); memcpy(pe2_teb + TEB_FRETFLAG, &z, 4); fpush(c, d); }
    if (ab & (1u << 29)) { memset(&c->x[0], 0, 16); memcpy(&c->x[0].g[0], pe2_teb + TEB_FRET, 8); }
    ret = LD32(M, esp);
    c->r[ESP] = esp + 4 + (ab & 0x1fffffffu);
    return ret;
}

void a64_go(cpu_t *c) {
    uint32_t t = c->eip;
    for (;;) {
        blk_fn f = lookup(t);
        if (f) MUSTTAIL return f(c);
        if (t == SENTINEL) return;                        /* the end of a native -> guest call */
        if (t - PE2_STUBS < STUB_END) { t = call_native(c, t); continue; }
        /* not a block start: a thunk the program built (Delphi, ATL), or a target that was never found as code */
        fixres r = pe2_fix_target(t, 0);
        if (r.ecx >> 32) c->r[ECX] = (uint32_t)r.ecx;
        if ((uint32_t)r.target == t && !lookup(t)) {
            fprintf(stderr, "pe2: indirect branch to %#x, which has no lifted code\n", t); fflush(stderr); _exit(73);
        }
        t = (uint32_t)r.target;
    }
}

/* ---------------------------------------------------------------- native -> guest */
static __thread cpu_t *t_cpu;
static cpu_t *cpu_get(void) {
    if (!t_cpu) {
        t_cpu = calloc(1, sizeof *t_cpu);
        t_cpu->fcw = 0x37f; t_cpu->mxcsr = 0x1f80; memset(t_cpu->ftag, 1, 8);
        t_cpu->fop = FOP(F_RAW, 2);
    }
    return t_cpu;
}

static void run(cpu_t *c, uint32_t target, const uint32_t *args, uint32_t n, uint32_t sp, uint32_t ecx, uint64_t teb) {
    uint8_t *M = pe2_mem;
    pthread_once(&g_once, map_init);
    c->fsbase = A32((void *)(uintptr_t)teb);
    for (uint32_t i = n; i-- > 0;) { sp -= 4; ST32(M, sp, args[i]); }
    sp -= 4; ST32(M, sp, SENTINEL);
    c->r[EAX] = 0; c->r[ECX] = ecx; c->r[EDX] = 0; c->r[EBX] = 0; c->r[ESI] = 0; c->r[EDI] = 0; c->r[EBP] = 0;
    c->r[ESP] = sp; c->df = 0; c->eip = target;
    c->depth++;
    a64_go(c);
    c->depth--;
}

/* same contract as the x86-64 glue: returns edx:eax. stacktop is used only for the outermost call on a thread; a
   nested call (a native the program called, calling back) runs below the program's current stack pointer */
uint64_t pe2_call_game(uint64_t target, const uint32_t *args, uint32_t n, uint64_t stacktop, uint64_t ecx, uint64_t teb) {
    cpu_t *c = cpu_get();
    if (!c->depth) { run(c, (uint32_t)target, args, n, (uint32_t)stacktop & ~15u, (uint32_t)ecx, teb); return (uint64_t)c->r[EDX] << 32 | c->r[EAX]; }
    cpu_t saved = *c;
    run(c, (uint32_t)target, args, n, (saved.r[ESP] - 256) & ~15u, (uint32_t)ecx, teb);
    uint64_t r = (uint64_t)c->r[EDX] << 32 | c->r[EAX];
    uint16_t fcw = c->fcw; uint32_t mxcsr = c->mxcsr;
    *c = saved; c->fcw = fcw; c->mxcsr = mxcsr;
    return r;
}
/* a call whose result is a float or double in st0 */
long double a64_call_game_fp(uint64_t target, const uint32_t *args, uint32_t n, uint64_t stacktop, uint64_t ecx, uint64_t teb) {
    cpu_t *c = cpu_get();
    int nested = c->depth != 0; cpu_t saved = *c;
    run(c, (uint32_t)target, args, n, nested ? (saved.r[ESP] - 256) & ~15u : (uint32_t)stacktop & ~15u, (uint32_t)ecx, teb);
    double v = c->ftag[c->top] ? 0.0 : fpop(c);
    if (nested) { uint16_t fcw = c->fcw; uint32_t mxcsr = c->mxcsr; *c = saved; c->fcw = fcw; c->mxcsr = mxcsr; }
    return v;
}

/* ---------------------------------------------------------------- traps and machine queries */
static void dump(cpu_t *c) {
    fprintf(stderr, "pe2: eax=%08x ecx=%08x edx=%08x ebx=%08x esp=%08x ebp=%08x esi=%08x edi=%08x\n",
            c->r[0], c->r[1], c->r[2], c->r[3], c->r[4], c->r[5], c->r[6], c->r[7]);
    uint8_t *M = pe2_mem;
    if (c->r[ESP] >= 0x10000) fprintf(stderr, "pe2: stack %08x %08x %08x %08x %08x %08x\n", LD32(M, c->r[ESP]), LD32(M, c->r[ESP] + 4),
                                      LD32(M, c->r[ESP] + 8), LD32(M, c->r[ESP] + 12), LD32(M, c->r[ESP] + 16), LD32(M, c->r[ESP] + 20));
    /* PE2_CRASH_WORDS=1 (or a list of addresses, "0x8884b8,0x20fece20"): the words at each register that points into the
       program's memory, and at each listed address, for finding which object held the bad value */
    const char *w = getenv("PE2_CRASH_WORDS");
    if (w) {
        static const char *rn[8] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
        for (int k = 0; k < 8 + 16; k++) {
            uint32_t a; char nm[16];
            if (k < 8) { a = c->r[k]; snprintf(nm, sizeof nm, "[%s]", rn[k]); }
            else { if (!*w) break; char *e; a = (uint32_t)strtoul(w, &e, 0); w = *e == ',' ? e + 1 : e + strlen(e); if (!a) continue; snprintf(nm, sizeof nm, "[%#x]", a); }
            if (a < 0x10000 || a > 0xbffffff0u) continue;
            fprintf(stderr, "pe2: %-11s", nm); for (int j = 0; j < 12; j++) fprintf(stderr, " %08x", LD32(M, a + 4 * j)); fprintf(stderr, "\n");
        }
    }
}
void a64_tracept(uint32_t addr, uint32_t eax, uint32_t ecx, uint32_t edx, uint32_t ebx, uint32_t esp, uint32_t ebp, uint32_t esi, uint32_t edi) {
    fprintf(stderr, "a64: at %#x eax=%08x ecx=%08x edx=%08x ebx=%08x esp=%08x ebp=%08x esi=%08x edi=%08x\n", addr, eax, ecx, edx, ebx, esp, ebp, esi, edi);
}
void a64_unimpl(cpu_t *c, greg_t addr, const char *what) {
    fprintf(stderr, "pe2: the program reached an instruction DAISY cannot run on arm64 yet: %#x %s\n", addr, what);
    dump(c); fflush(stderr); _exit(74);
}
void a64_trap(cpu_t *c, greg_t addr, int kind) {
    static const char *why[] = {"a breakpoint or halt", "a branch into bytes that are not code", "a far transfer", "an integer divide error"};
    fprintf(stderr, "pe2: %s at %#x\n", why[kind & 3], addr);
    dump(c); fflush(stderr); _exit(72);
}
void a64_cpuid(cpu_t *c) {
    uint32_t leaf = c->r[EAX];
    if (leaf == 0) { c->r[EAX] = 1; c->r[EBX] = 0x756e6547; c->r[EDX] = 0x49656e69; c->r[ECX] = 0x6c65746e; return; }   /* GenuineIntel */
    if (leaf == 1) {
        /* family 6; fpu tsc cx8 cmov mmx fxsr sse sse2: what the lifter runs */
        c->r[EAX] = 0x000306a9; c->r[EBX] = 0x00010800; c->r[ECX] = 0; c->r[EDX] = 0x07808111; return;
    }
    c->r[EAX] = c->r[EBX] = c->r[ECX] = c->r[EDX] = 0;
}
uint64_t a64_rdtsc(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }   /* a 1 GHz counter */
void a64_fx(cpu_t *c, int op) { (void)op; a64_unimpl(c, 0, "x87 operation"); }

void a64_crash_report(int sig, siginfo_t *si, void *uc_) {
    _STRUCT_ARM_THREAD_STATE64 *s = &((ucontext_t *)uc_)->uc_mcontext->__ss;
    uint64_t pc = __darwin_arm_thread_state64_get_pc(*s);
    uint64_t fa = (uint64_t)(uintptr_t)si->si_addr;
    fprintf(stderr, "pe2: signal %d pc=%#llx addr=%p", sig, (unsigned long long)pc, si->si_addr);
    if (fa - (uint64_t)(uintptr_t)pe2_mem < WINDOW) fprintf(stderr, " (guest address %#x)", (uint32_t)fa);
    fputc('\n', stderr);
    uint32_t g = guest_of_pc(pc);
    if (g) fprintf(stderr, "pe2: in the lifted block at guest address %#x\n", g);
    else { Dl_info di; if (dladdr((void *)(uintptr_t)pc, &di) && di.dli_sname) fprintf(stderr, "pe2: in %s\n", di.dli_sname); }
    if (t_cpu) dump(t_cpu);    /* the registers as of the last block exit */
}
