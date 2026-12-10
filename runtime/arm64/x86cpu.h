/* The 32-bit x86 machine state and the helpers that code lifted by pe2mac/lift_a64.py uses on arm64.

   Guest memory is a 4 GB window: guest address x is host address pe2_mem + x (pe2_mem is 4 GB aligned, so the low 32
   bits of a host pointer into the window are the guest address). Every block of lifted code is a C function
   void blk(cpu_t *c); blocks chain with guaranteed tail calls, so a guest call/jump/return never grows the host stack.

   Flags are lazy: an instruction that sets flags records (op, result, a, b, carry-in) and the flags are computed only
   when something reads them. op is a compile-time constant at almost every site, so the compiler folds each read down
   to the one comparison it needs. */
#pragma once
#include <stdint.h>
#include <string.h>
#include <math.h>

#define MUSTTAIL __attribute__((musttail))

typedef union { uint8_t b[16]; uint16_t w[8]; uint32_t d[4]; uint64_t q[2]; float f[4]; double g[2];
                int8_t sb[16]; int16_t sw[8]; int32_t sd[4]; int64_t sq[2]; } xmm_t;

#ifdef GUEST64
/* a 64-bit program: its addresses are host addresses (no window), 16 registers of 64 bits */
typedef uint64_t greg_t;
#define NGREG 16
#define NXMM 16
#else
typedef uint32_t greg_t;
#define NGREG 8
#define NXMM 8
#endif
typedef struct cpu {
    greg_t r[NGREG];               /* eax ecx edx ebx esp ebp esi edi (r8-r15 for a 64-bit program) */
    greg_t eip;                    /* the guest target an indirect transfer hands to a64_go */
    greg_t fres, fa, fb;           /* lazy flags: result and operands */
    uint32_t fop, fcf;             /* lazy flags: operation, carry in */
    uint32_t df;                   /* direction flag: 0 or 1 */
    greg_t fsbase;                 /* TEB address (fs: on 32-bit, gs: on 64-bit) */
    uint32_t depth;                /* nested native -> guest calls running on this thread */
    double st[8];                  /* x87 registers, physical order; st(i) is st[(top + i) & 7] */
    uint32_t top;
    uint16_t fcw, fsw;             /* fsw keeps C0-C3 only; top is kept in `top` */
    uint8_t ftag[8];               /* 1 = empty */
    uint32_t mxcsr;
    xmm_t x[NXMM];
    xmm_t mm[8];                   /* MMX registers, the low 8 bytes (the SSE code runs on them); kept apart from x87,
                                      which programs leave with emms */
    uint32_t idf;                  /* EFLAGS ID (bit 21) as popf last wrote it: MinGW code flips it to prove cpuid
                                      exists (SDL2 saw no cpuid, so no SSE2 and no audio converters) */
    xmm_t yh[NXMM];                /* upper halves of the ymm registers (AVX); x[] holds the lower halves */
} cpu_t;

enum { EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI };

extern uint8_t *pe2_mem;
void a64_go(cpu_t *c);                                   /* dispatch to c->eip */
void a64_unimpl(cpu_t *c, greg_t addr, const char *what) __attribute__((noreturn));
/* DAISY_A64_TRACE=addr,... at build time: the registers each time the program reaches one of those instructions */
void a64_tracept(uint32_t addr, uint32_t eax, uint32_t ecx, uint32_t edx, uint32_t ebx, uint32_t esp, uint32_t ebp, uint32_t esi, uint32_t edi);
void a64_trap(cpu_t *c, greg_t addr, int kind) __attribute__((noreturn));
#ifdef GUEST64
/* the block map of a lifted 64-bit module: guest addresses are full 64-bit (the image's own base) */
typedef struct { uint64_t orig; void (*fn)(cpu_t *); } a64_entry64;
typedef struct { uint64_t base; uint32_t count, novex; const a64_entry64 *map; } a64_mod64;   /* novex: a VEX instruction was not lifted */
#endif
void a64_cpuid(cpu_t *c);
uint64_t a64_rdtsc(void);
void a64_fx(cpu_t *c, int op);                           /* rare x87 operations, out of line */

/* ---------------------------------------------------------------- memory */
#ifdef GUEST64
#define MEM(a) ((uint8_t *)(uintptr_t)(a))
#else
#define MEM(a) (M + (uint32_t)(a))
#endif
static inline uint8_t  LD8(uint8_t *M, greg_t a)  { return *MEM(a); }
static inline uint16_t LD16(uint8_t *M, greg_t a) { uint16_t v; memcpy(&v, MEM(a), 2); return v; }
static inline uint32_t LD32(uint8_t *M, greg_t a) { uint32_t v; memcpy(&v, MEM(a), 4); return v; }
static inline uint64_t LD64(uint8_t *M, greg_t a) { uint64_t v; memcpy(&v, MEM(a), 8); return v; }
static inline void ST8(uint8_t *M, greg_t a, uint8_t v)   { *MEM(a) = v; }
static inline void ST16(uint8_t *M, greg_t a, uint16_t v) { memcpy(MEM(a), &v, 2); }
static inline void ST32(uint8_t *M, greg_t a, uint32_t v) { memcpy(MEM(a), &v, 4); }
static inline void ST64(uint8_t *M, greg_t a, uint64_t v) { memcpy(MEM(a), &v, 8); }
static inline float  LDF(uint8_t *M, greg_t a) { float v; memcpy(&v, MEM(a), 4); return v; }
static inline double LDD(uint8_t *M, greg_t a) { double v; memcpy(&v, MEM(a), 8); return v; }
static inline void STF(uint8_t *M, greg_t a, float v)  { memcpy(MEM(a), &v, 4); }
static inline void STD_(uint8_t *M, greg_t a, double v) { memcpy(MEM(a), &v, 8); }
static inline void LDX(uint8_t *M, greg_t a, xmm_t *x) { memcpy(x, MEM(a), 16); }
static inline void STX(uint8_t *M, greg_t a, const xmm_t *x) { memcpy(MEM(a), x, 16); }

/* ---------------------------------------------------------------- lazy flags */
enum { F_ADD, F_SUB, F_LOGIC, F_INC, F_DEC, F_SHL, F_SHR, F_SAR, F_ADC, F_SBB, F_MUL, F_RAW };
#define FOP(kind, sz) ((kind) << 2 | (sz))      /* sz: 0 = 8 bits, 1 = 16, 2 = 32, 3 = 64 */
#define FL_CF 0x001u
#define FL_PF 0x004u
#define FL_AF 0x010u
#define FL_ZF 0x040u
#define FL_SF 0x080u
#define FL_OF 0x800u
#define FL_ARITH (FL_CF | FL_PF | FL_AF | FL_ZF | FL_SF | FL_OF)

typedef uint64_t fv_t;                          /* flag operands are kept at 64 bits; each op masks to its width */
static inline fv_t f_mask(uint32_t sz) { return sz == 0 ? 0xffu : sz == 1 ? 0xffffu : sz == 2 ? 0xffffffffu : ~0ull; }
static inline fv_t f_msb(uint32_t sz)  { return sz == 0 ? 0x80u : sz == 1 ? 0x8000u : sz == 2 ? 0x80000000u : 1ull << 63; }
static inline int64_t f_sext(fv_t v, uint32_t sz) { return sz == 0 ? (int8_t)v : sz == 1 ? (int16_t)v : sz == 2 ? (int32_t)v : (int64_t)v; }

static inline uint32_t f_cf(uint32_t op, fv_t res, fv_t a, fv_t b, uint32_t cf) {
    uint32_t sz = op & 3, bits = 8u << sz; fv_t m = f_mask(sz);
    res &= m; a &= m; b &= m;
    switch (op >> 2) {
    case F_ADD: return res < a;
    case F_ADC: return cf ? res <= a : res < a;
    case F_SUB: return a < b;
    case F_SBB: return cf ? a <= b : a < b;
    case F_LOGIC: return 0;
    case F_INC: case F_DEC: return cf;
    case F_SHL: return b && b < bits ? (uint32_t)((a >> (bits - b)) & 1) : b == bits ? (uint32_t)(a & 1) : 0;
    case F_SHR: return (uint32_t)((a >> (b - 1)) & 1);
    case F_SAR: return (uint32_t)((f_sext(a, sz) >> (b - 1 > 63 ? 63 : b - 1)) & 1);
    case F_MUL: return (uint32_t)b;
    default: return (uint32_t)(res & FL_CF);    /* F_RAW: res is the flag word */
    }
}
static inline uint32_t f_of(uint32_t op, fv_t res, fv_t a, fv_t b, uint32_t cf) {
    uint32_t sz = op & 3; fv_t m = f_mask(sz), h = f_msb(sz);
    res &= m; a &= m; b &= m;
    switch (op >> 2) {
    case F_ADD: case F_ADC: return ((a ^ res) & (b ^ res) & h) != 0;
    case F_SUB: case F_SBB: return ((a ^ b) & (a ^ res) & h) != 0;
    case F_LOGIC: return 0;
    case F_INC: return res == h;
    case F_DEC: return res == h - 1;
    case F_SHL: return ((res & h) != 0) ^ f_cf(op, res, a, b, cf);
    case F_SHR: return (a & h) != 0;
    case F_SAR: return 0;
    case F_MUL: return (uint32_t)b;
    default: return (res & FL_OF) != 0;
    }
}
static inline uint32_t f_zf(uint32_t op, fv_t res) { return (op >> 2) == F_RAW ? (res & FL_ZF) != 0 : (res & f_mask(op & 3)) == 0; }
static inline uint32_t f_sf(uint32_t op, fv_t res) { return (op >> 2) == F_RAW ? (res & FL_SF) != 0 : (res & f_msb(op & 3)) != 0; }
static inline uint32_t f_pf(uint32_t op, fv_t res) { return (op >> 2) == F_RAW ? (res & FL_PF) != 0 : !__builtin_parity((uint32_t)(res & 0xff)); }
static inline uint32_t f_af(uint32_t op, fv_t res, fv_t a, fv_t b) {
    switch (op >> 2) {
    case F_ADD: case F_ADC: case F_SUB: case F_SBB: return ((a ^ b ^ res) & 0x10) != 0;
    case F_INC: return (res & 0xf) == 0;
    case F_DEC: return (res & 0xf) == 0xf;
    case F_RAW: return (res & FL_AF) != 0;
    default: return 0;
    }
}
static inline uint32_t f_all(uint32_t op, fv_t res, fv_t a, fv_t b, uint32_t cf) {
    return f_cf(op, res, a, b, cf) | f_pf(op, res) << 2 | f_af(op, res, a, b) << 4 | f_zf(op, res) << 6 |
           f_sf(op, res) << 7 | f_of(op, res, a, b, cf) << 11;
}
/* conditions in x86 encoding order: o no b ae e ne be a s ns p np l ge le g */
static inline int f_cond(int cc, uint32_t op, fv_t res, fv_t a, fv_t b, uint32_t cf) {
    uint32_t sz = op & 3; fv_t m = f_mask(sz);
    if ((op >> 2) == F_SUB) {                   /* cmp/sub: plain comparisons of the operands */
        fv_t ua = a & m, ub = b & m;
        int64_t sa = f_sext(a, sz), sb = f_sext(b, sz);
        switch (cc) {
        case 2: return ua < ub;  case 3: return ua >= ub; case 4: return ua == ub; case 5: return ua != ub;
        case 6: return ua <= ub; case 7: return ua > ub;
        case 12: return sa < sb; case 13: return sa >= sb; case 14: return sa <= sb; case 15: return sa > sb;
        }
    }
    if ((op >> 2) == F_LOGIC) {
        int64_t s = f_sext(res, sz); fv_t u = res & m;
        switch (cc) {
        case 0: return 0; case 1: return 1; case 2: return 0; case 3: return 1;
        case 4: return u == 0; case 5: return u != 0; case 6: return u == 0; case 7: return u != 0;
        case 8: return s < 0; case 9: return s >= 0;
        case 12: return s < 0; case 13: return s >= 0; case 14: return s <= 0; case 15: return s > 0;
        }
    }
    switch (cc) {
    case 0: return f_of(op, res, a, b, cf);
    case 1: return !f_of(op, res, a, b, cf);
    case 2: return f_cf(op, res, a, b, cf);
    case 3: return !f_cf(op, res, a, b, cf);
    case 4: return f_zf(op, res);
    case 5: return !f_zf(op, res);
    case 6: return f_cf(op, res, a, b, cf) | f_zf(op, res);
    case 7: return !(f_cf(op, res, a, b, cf) | f_zf(op, res));
    case 8: return f_sf(op, res);
    case 9: return !f_sf(op, res);
    case 10: return f_pf(op, res);
    case 11: return !f_pf(op, res);
    case 12: return f_sf(op, res) != f_of(op, res, a, b, cf);
    case 13: return f_sf(op, res) == f_of(op, res, a, b, cf);
    case 14: return f_zf(op, res) || f_sf(op, res) != f_of(op, res, a, b, cf);
    default: return !f_zf(op, res) && f_sf(op, res) == f_of(op, res, a, b, cf);
    }
}

/* ---------------------------------------------------------------- x87 (kept as double: arm64 has no 80-bit type) */
#define ST(i) (c->st[(c->top + (i)) & 7])
static inline void fpush(cpu_t *c, double v) { c->top = (c->top - 1) & 7; c->st[c->top] = v; c->ftag[c->top] = 0; }
static inline double fpop(cpu_t *c) { double v = c->st[c->top]; c->ftag[c->top] = 1; c->top = (c->top + 1) & 7; return v; }
static inline uint16_t fsw_read(cpu_t *c) { return (uint16_t)((c->fsw & 0xc7ffu) | (c->top & 7) << 11); }
/* fcom: C3 C2 C0 = 000 greater, 001 less, 100 equal, 111 unordered */
static inline void fcom_set(cpu_t *c, double a, double b) {
    uint16_t cc = isnan(a) || isnan(b) ? 0x4500 : a < b ? 0x0100 : a == b ? 0x4000 : 0;
    c->fsw = (uint16_t)((c->fsw & ~0x4700u) | cc);
}
/* fcomi / comiss: ZF PF CF = 000 greater, 001 less, 100 equal, 111 unordered */
static inline uint32_t fcomi_flags(double a, double b) {
    return isnan(a) || isnan(b) ? (FL_ZF | FL_PF | FL_CF) : a < b ? FL_CF : a == b ? FL_ZF : 0;
}
static inline double frnd(cpu_t *c, double v) {           /* round by the control word's RC field */
    switch ((c->fcw >> 10) & 3) { case 0: return nearbyint(v); case 1: return floor(v); case 2: return ceil(v); default: return trunc(v); }
}
static inline int32_t fist32(cpu_t *c, double v) { v = frnd(c, v); return v >= -2147483648.0 && v < 2147483648.0 ? (int32_t)v : INT32_MIN; }
static inline int16_t fist16(cpu_t *c, double v) { v = frnd(c, v); return v >= -32768.0 && v < 32768.0 ? (int16_t)v : INT16_MIN; }
static inline int64_t fist64(cpu_t *c, double v) { v = frnd(c, v); return v >= -9223372036854775808.0 && v < 9223372036854775808.0 ? (int64_t)v : INT64_MIN; }
/* 80-bit memory operands (fld/fstp tbyte) */
static inline double f80_load(const uint8_t *p) {
    uint64_t man; uint16_t se; memcpy(&man, p, 8); memcpy(&se, p + 8, 2);
    int e = se & 0x7fff; double s = se & 0x8000 ? -1.0 : 1.0;
    if (e == 0 && man == 0) return s * 0.0;
    if (e == 0x7fff) return (man << 1) ? NAN : s * INFINITY;
    return s * ldexp((double)man, e - 16383 - 63);
}
static inline void f80_store(uint8_t *p, double v) {
    uint64_t man = 0; uint16_t se = signbit(v) ? 0x8000 : 0;
    if (isnan(v)) { se |= 0x7fff; man = 0xc000000000000000ull; }
    else if (isinf(v)) { se |= 0x7fff; man = 0x8000000000000000ull; }
    else if (v != 0) { int e; double f = frexp(fabs(v), &e); man = (uint64_t)ldexp(f, 64); se |= (uint16_t)(e - 1 + 16383); }
    memcpy(p, &man, 8); memcpy(p + 8, &se, 2);
}

/* ---------------------------------------------------------------- misaligned locked instructions
   x86 makes a locked access atomic at any address; an arm64 atomic that crosses a 16-byte boundary faults. The lifted
   code does a misaligned locked operation plainly while holding this one lock (lift_a64.py insn). Weak: every file
   that includes this defines it, and the linker keeps one. */
__attribute__((weak)) volatile uintptr_t a64_ulock_v;   /* 0, or the holder's a64_ulock_me address */
__attribute__((weak)) __thread char a64_ulock_me;
static inline void a64_ulock(void) {
    uintptr_t me = (uintptr_t)&a64_ulock_me;
    while (__atomic_exchange_n(&a64_ulock_v, me, __ATOMIC_ACQUIRE))
        while (__atomic_load_n(&a64_ulock_v, __ATOMIC_RELAXED)) __builtin_arm_yield();
}
static inline void a64_uunlock(void) { __atomic_store_n(&a64_ulock_v, 0, __ATOMIC_RELEASE); }
/* a memory fault inside the plain operation leaves the lock held by this thread: the fault path drops it, or the
   next misaligned locked instruction anywhere would wait for ever */
static inline void a64_ulock_drop_mine(void) {
    uintptr_t me = (uintptr_t)&a64_ulock_me;
    __atomic_compare_exchange_n(&a64_ulock_v, &me, 0, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

/* ---------------------------------------------------------------- SSE */
static inline float  sse_minf(float a, float b)   { return a < b ? a : b; }     /* x86: the second operand unless a < b */
static inline float  sse_maxf(float a, float b)   { return a > b ? a : b; }
static inline double sse_min(double a, double b)  { return a < b ? a : b; }
static inline double sse_max(double a, double b)  { return a > b ? a : b; }
/* NaN results as x86 makes them: a NaN operand comes back quieted (the first operand's when both are NaN; arm64 would
   prefer a signalling one), and an invalid operation with no NaN operand (inf - inf, 0 * inf, 0 / 0, the root of a
   negative number) gives the "indefinite" NaN with the sign set, where arm64 gives it with the sign clear. The check
   costs one compare: only a NaN result takes the slow path. */
static inline float sse_nanf(float a, float b) {
    uint32_t u; if (a != a) { memcpy(&u, &a, 4); } else if (b != b) { memcpy(&u, &b, 4); } else u = 0xff800000u;
    u |= 0x00400000u; float r; memcpy(&r, &u, 4); return r;
}
static inline double sse_nan(double a, double b) {
    uint64_t u; if (a != a) { memcpy(&u, &a, 8); } else if (b != b) { memcpy(&u, &b, 8); } else u = 0xfff0000000000000ull;
    u |= 0x0008000000000000ull; double r; memcpy(&r, &u, 8); return r;
}
static inline float  sse_fixf(float r, float a, float b)    { return __builtin_expect(r != r, 0) ? sse_nanf(a, b) : r; }
/* FMA: a NaN result takes the first NaN operand in instruction order, else the negative default NaN */
static inline float  fma_fixf(float r, float a, float b, float c) { return __builtin_expect(r != r, 0) ? (a != a ? sse_nanf(a, b) : sse_nanf(b, c)) : r; }
static inline double fma_fixg(double r, double a, double b, double c) { return __builtin_expect(r != r, 0) ? (a != a ? sse_nan(a, b) : sse_nan(b, c)) : r; }
static inline double sse_fix(double r, double a, double b)  { return __builtin_expect(r != r, 0) ? sse_nan(a, b) : r; }
/* x87 fscale: ST(0) * 2^trunc(ST(1)). A NaN operand comes back quieted; 0 * 2^+inf and inf * 2^-inf are invalid; a
   scale past any exponent saturates (the conversion of a huge or NaN ST(1) to int was undefined, and gave 0 on arm64) */
static inline double x87_scale(double x, double y) {
    if (x != x || y != y) return sse_nan(x, y);
    if (isinf(y)) {
        if (y > 0 ? x == 0 : isinf(x)) return sse_nan(0.0, 0.0);
        return y > 0 ? copysign(INFINITY, x) : copysign(0.0, x);
    }
    double t = trunc(y); return ldexp(x, t > 100000 ? 100000 : t < -100000 ? -100000 : (int)t);
}
/* x87 multiply and divide with a denormal result: at 53-bit precision (precision control 2, what Windows programs set)
   the x87 rounds the significand with its own wide exponent, and the store to a double rounds again into the denormal
   range. A double operation rounds once, which can differ by one unit in the last place; scaling the operation into
   the normal range and back rounds twice, as the x87 does. Only a denormal result takes the slow path. */
static inline double x87_mul(uint16_t fcw, double a, double b) {
    double r = a * b;
    if (__builtin_expect(r != 0 && fabs(r) < 0x1p-1022, 0) && (fcw >> 8 & 3) == 2) r = ((a * 0x1p600) * b) * 0x1p-600;
    return r;
}
static inline double x87_div(uint16_t fcw, double a, double b) {
    double r = a / b;
    if (__builtin_expect(r != 0 && fabs(r) < 0x1p-1022, 0) && (fcw >> 8 & 3) == 2) r = ((a * 0x1p600) / b) * 0x1p-600;
    return r;
}
static inline float  sse_sqrtf(float a)  { return sse_fixf(sqrtf(a), a, 0.0f); }
static inline double sse_sqrt(double a)  { return sse_fix(sqrt(a), a, 0.0); }
/* rcp/rsqrt: an input at or below the smallest normal counts as 0 (an infinity of its sign comes back), and a result
   that would be denormal is 0, as on x86 */
static inline float sse_rcp(float a) {
    if (fabsf(a) < 0x1p-126f) return copysignf(INFINITY, a);
    float r = 1.0f / a; return fabsf(r) < 0x1p-126f ? copysignf(0.0f, r) : r;
}
static inline float sse_rsqrt(float a) {
    if (fabsf(a) < 0x1p-126f) return copysignf(INFINITY, a);
    return sse_fixf(1.0f / sqrtf(a), a, 0.0f);
}
/* fprem/fprem1 when the exponents are 64 or more apart: one partial step, as the x87 does it (it reduces the
   exponent difference by D - N with N = 32 + (D - 64) mod 32, measured under Rosetta and the same as QEMU's), C2 = 1
   to say the program must run it again. Returns 0 when the full remainder applies. */
static inline int fprem_partial(double x, double y, double *r) {
    if (x != x || y != y || isinf(x) || isinf(y) || x == 0 || y == 0) return 0;
    int d = ilogb(x) - ilogb(y);
    if (d < 64) return 0;
    *r = fmod(x, ldexp(y, d - (32 + (d - 64) % 32)));   /* exact: fmod is, and the scaling is a power of two */
    return 1;
}
/* fprem/fprem1: the low three bits of the quotient go to C0 (bit 2), C3 (bit 1) and C1 (bit 0); C2 = 0, done */
static inline uint16_t fprem_cc(double x, double y, int nearest) {
    if (x != x || y != y || isinf(x) || y == 0) return 0;
    int q = 0;
    if (nearest) { (void)remquo(x, y, &q); q = q < 0 ? -q : q; }
    else q = (int)trunc(fmod(fabs(x), 8.0 * fabs(y)) / fabs(y));
    return (uint16_t)((q & 4 ? 0x100 : 0) | (q & 2 ? 0x4000 : 0) | (q & 1 ? 0x200 : 0));
}
static inline int32_t cvt_i32(double v, int trunc_, uint32_t mxcsr) {          /* out of range = 0x80000000, as x86 */
    if (!trunc_) { switch ((mxcsr >> 13) & 3) { case 0: v = nearbyint(v); break; case 1: v = floor(v); break; case 2: v = ceil(v); break; default: v = trunc(v); } }
    return v > -2147483649.0 && v < 2147483648.0 ? (int32_t)v : INT32_MIN;
}
static inline int64_t cvt_i64(double v, int trunc_, uint32_t mxcsr) {
    if (!trunc_) { switch ((mxcsr >> 13) & 3) { case 0: v = nearbyint(v); break; case 1: v = floor(v); break; case 2: v = ceil(v); break; default: v = trunc(v); } }
    return v >= -9223372036854775808.0 && v < 9223372036854775808.0 ? (int64_t)v : INT64_MIN;
}
static inline int sse_cmp(int pred, double a, double b) {
    switch (pred & 15) {   /* bit 4 (VEX) only makes the compare signalling */
    case 0: return a == b; case 1: return a < b; case 2: return a <= b; case 3: return isnan(a) || isnan(b);
    case 4: return !(a == b); case 5: return !(a < b); case 6: return !(a <= b); case 7: return !(isnan(a) || isnan(b));
    case 8: return a == b || isnan(a) || isnan(b); case 9: return !(a >= b); case 10: return !(a > b); case 11: return 0;
    case 12: return a < b || a > b; case 13: return a >= b; case 14: return a > b; default: return 1;
    }
}
/* BMI2 pdep/pext, bit by bit over the mask */
static inline uint64_t a64_pdep(uint64_t v, uint64_t m, int w) { uint64_t r = 0; if (w == 32) m &= 0xffffffffu;
    for (uint64_t b = 1; m; b <<= 1) { if (v & b) r |= m & -m; m &= m - 1; } return r; }
static inline uint64_t a64_pext(uint64_t v, uint64_t m, int w) { uint64_t r = 0; if (w == 32) m &= 0xffffffffu;
    for (uint64_t b = 1; m; b <<= 1) { if (v & m & -m) r |= b; m &= m - 1; } return r; }
static inline uint8_t  sat_u8(int v)  { return v < 0 ? 0 : v > 255 ? 255 : (uint8_t)v; }
static inline int8_t   sat_s8(int v)  { return v < -128 ? -128 : v > 127 ? 127 : (int8_t)v; }
static inline int16_t  sat_s16(int v) { return v < -32768 ? -32768 : v > 32767 ? 32767 : (int16_t)v; }
static inline uint16_t sat_u16(int v) { return v < 0 ? 0 : v > 65535 ? 65535 : (uint16_t)v; }
/* roundps/pd/ss/sd: imm bit 2 = use the MXCSR rounding mode, else imm bits 0-1 (nearest even, down, up, toward zero) */
#define sse_round(x, imm, mxcsr) _Generic((x), float: sse_roundf, double: sse_roundd)((x), (imm), (mxcsr))
static inline float  sse_roundf(float x, int imm, uint32_t mx)  { int m = imm & 4 ? (int)(mx >> 13 & 3) : imm & 3;
    return m == 0 ? __builtin_roundevenf(x) : m == 1 ? floorf(x) : m == 2 ? ceilf(x) : truncf(x); }
static inline double sse_roundd(double x, int imm, uint32_t mx) { int m = imm & 4 ? (int)(mx >> 13 & 3) : imm & 3;
    return m == 0 ? __builtin_roundeven(x) : m == 1 ? floor(x) : m == 2 ? ceil(x) : trunc(x); }
