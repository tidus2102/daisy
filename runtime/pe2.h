/* pe2mac runtime: shared declarations. */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>

#ifdef DAISY_W64
#include "../d9compat.h"
#else
/* Address layout (all game-visible memory is below 4 GB; the host binary is linked at 0xA0000000) */
#define PE2_STUBS      0x1f000000u   /* import/native stubs, 32 bytes each */
#define PE2_STUBS_SZ   0x00100000u
#define PE2_HEAP_LO    0x20000000u   /* low heap + VirtualAlloc + stacks + TEBs */
#define PE2_HEAP_HI    0x9f000000u

#ifdef __aarch64__
/* arm64 macOS maps nothing below 4 GB, so guest memory is a 4 GB window at pe2_mem (4 GB aligned: the low 32 bits of
   a pointer into it are the guest address). This binary's own image is aliased into the window at PE2_HOSTALIAS, so a
   pointer to the runtime's static data is guest-visible as it is on x86-64, where the binary is linked there. */
#define PE2_HOSTALIAS 0xa0000000u
extern uint8_t *pe2_mem;
extern uint64_t pe2_img_lo, pe2_img_hi;
uint32_t pe2_a32_bad(const void *p);
#define P(x)   ((void *)(pe2_mem + (uint32_t)(x)))
static inline uint32_t pe2_a32(const void *p) {
    uint64_t a = (uint64_t)(uintptr_t)p;
    if (a - (uint64_t)(uintptr_t)pe2_mem < 0x100000000ull) return (uint32_t)a;
    if (a - pe2_img_lo < pe2_img_hi - pe2_img_lo) return PE2_HOSTALIAS + (uint32_t)(a - pe2_img_lo);
    return p ? pe2_a32_bad(p) : 0;
}
#define A32(p) pe2_a32((const void *)(p))
#else
#define P(x)   ((void *)(uintptr_t)(uint32_t)(x))
#define A32(p) ((uint32_t)(uintptr_t)(p))
#endif
#define d9_p(x) (x)                          /* the 64-bit build's object widening (w64/d9compat.h); 32-bit: as is */
typedef uint32_t gp;                         /* an argument, or an address the program can see */
#define LO32(p) A32(p)
#define CO_REF 1                             /* COM object layout (dword index): vtable, count, implementation, kind */
#define CO_KIND 4
#define CO_RES 2
#define PUTOBJ(pp, v) (*(uint32_t *)P(pp) = (uint32_t)(v))
#define PUTPTR(pp, v) (*(uint32_t *)P(pp) = A32(v))
#define SH_ALLOC(n) lo_alloc((n), 1)
#define RDPTR(p) (*(const uint32_t *)(p))   /* a pointer field inside a program struct */

typedef struct { uint32_t orig, pad; uint64_t neu; } pe2_entry;
typedef struct { uint32_t base, count; const pe2_entry *map, *fix; uint64_t nfix; const pe2_entry *ret; uint64_t nret; } pe2_moddesc;   /* emitted by the rewriter; ret = return sites (DWARF-unwound modules) */
typedef struct { const char *name; const pe2_moddesc *desc; uint32_t size; const char *rel; } pe2_modreg;   /* emitted by the build; rel = its file below the program's folder (bin/engine.dll) */
const char *pe2_module_rel(const char *name);   /* that path with Windows separators, or the name itself */

typedef uint64_t (*pe2_fn)(uint32_t *a);
typedef struct { const char *dll, *name; pe2_fn fn; uint32_t argbytes; uint32_t ordinal; uint32_t flags; } pe2_native;
#define PE2_RET_DOUBLE 1

/* Define a native Windows function. a[0..] are the 32-bit stack arguments. N = stdcall argument count (bytes popped
   = 4*N); use CDECL for caller-cleans. The return value is edx:eax. */
#define PE2_REG(dll, nm, bytes, ord, fl)                                                                         \
    static uint64_t n_##dll##_##nm(uint32_t *a);                                                                 \
    __attribute__((used, section("__DATA,pe2nat"))) static const pe2_native r_##dll##_##nm =                     \
        {#dll ".dll", #nm, n_##dll##_##nm, bytes, ord, fl};                                                      \
    static uint64_t n_##dll##_##nm(uint32_t *a)
/* flags: 2 weak, 4 pops st0 into TEB_ARG0, 8 also st1 into TEB_ARG1, 16 data (the loader takes the address fn returns),
   32 arguments in xmm0/xmm1 and the result back in xmm0 */
#define PE2_ST0  4
#define PE2_ST1  8
#define PE2_DATA 16
#define PE2_SSE  32
#define NATIVE(dll, nm, n)        PE2_REG(dll, nm, 4 * (n), 0, 0)
#define CDECL(dll, nm)            PE2_REG(dll, nm, 0, 0, 0)
#define NATIVE_ORD(dll, nm, o, n) PE2_REG(dll, nm, 4 * (n), o, 0)

/* TEB layout (Windows x86 offsets that game code reads through fs:) */
#define TEB_SEH      0x00
#define TEB_STACKTOP 0x04
#define TEB_STACKLIM 0x08
#define TEB_SELF     0x18
#define TEB_PID      0x20
#define TEB_TID      0x24
#define TEB_TLSPTR   0x2c
#define TEB_PEB      0x30
#define TEB_LASTERR  0x34
#define TEB_TLSSLOTS 0xe10
#define TEB_ARG1     0xfe0     /* x87/SSE arguments the bridge saved for PE2_ST0/ST1/SSE natives */
#define TEB_ARG0     0xfe8
#define TEB_FRET     0xff0     /* double result handed to the bridge (private) */
#define TEB_FRETFLAG 0xff8
#define TEB_ECX      0xffc     /* ecx at the last native call: the object of a thiscall method (steam32.c) */
#define TEB_SIZE     0x2000     /* second page: native/game call chain */

extern __thread uint8_t *pe2_teb;
static inline uint32_t *teb32(uint32_t off) { return (uint32_t *)(pe2_teb + off); }
static inline void set_last_error(uint32_t e) { *teb32(TEB_LASTERR) = e; }
static inline uint64_t ret_double(double d) { memcpy(pe2_teb + TEB_FRET, &d, 8); *teb32(TEB_FRETFLAG) = 1; return 0; }

/* low memory */
void    *lo_alloc(uint32_t size, int zero);
void     lo_free(void *p);
void    *lo_realloc(void *p, uint32_t size, int zero);
uint32_t lo_size(void *p);
uint32_t pages_alloc(uint32_t size);             /* page-aligned, zeroed; 0 on failure */
void     pages_free(uint32_t addr, uint32_t size);
uint32_t pages_alloc_host(uint32_t size);        /* the same, starting and ending on a host page (16 KB on arm64) */
void     pages_zero(uint32_t addr, uint32_t size);  /* zero a range without touching a host page's neighbours */
void     pe2_claim(uint32_t lo, uint32_t hi);
char    *lo_strdup(const char *s);

/* loader */
void     pe2_init(int argc, char **argv);
uint32_t pe2_load_library(const char *name);     /* HMODULE or 0 */
int      pe2_free_library(uint32_t hmod);
uint32_t pe2_get_proc(uint32_t hmod, const char *name, uint32_t ordinal);
uint32_t pe2_module_by_name(const char *name);
const char *pe2_module_name(uint32_t hmod);
uint64_t pe2_callback(uint32_t orig, const uint32_t *args, uint32_t n);
uint32_t pe2_native_addr(const char *dll, const char *name);
pe2_fn   pe2_native_at(uint32_t addr);   /* the C entry behind a native stub address, or 0 */
int      pe2_is_program_code(uint64_t addr);           /* inside a module's rewritten code */
pe2_fn   pe2_native_fn(const char *dll, const char *name);   /* C entry of a registered native, 0 if none */
/* COM: an object in low memory whose first dword points at a vtable of native stubs.
   Methods are natives registered under the interface name (dll "<Iface>.dll"), stdcall with `this` first. */
typedef struct { const char *dll, *name; uint32_t bytes; } pe2_apiarg;   /* sorted by dll, name (tools/build.py) */
extern const pe2_apiarg pe2_api_args[]; extern const uint32_t pe2_napi_args;
int32_t pe2_api_bytes(const char *dll, const char *name);
uint32_t pe2_module_of_host(uint32_t host);   /* the module holding a rewritten-code address, 0 when none */
void    pe2_describe_code(uint64_t host, char *out, size_t cap);   /* "module: N bytes into the rewritten function at X" */   /* -1: not in the table */
uint32_t com_vtable(const char *iface, const char *const *methods, uint32_t n);
void    *com_new(uint32_t vtbl, uint32_t size);   /* zeroed object, [0] = vtbl, [1] = refcount 1 */
#define COM(iface, m, n) NATIVE(iface, m, n)
#define H_WINDOW 20
uint32_t pe2_find_resource(uint32_t hmod, uint32_t name, uint32_t type, uint32_t *size);
uint8_t *pe2_new_teb(uint32_t stack_size);
void     pe2_thread_attach(int attach);
void     pe2_run(const char *exe);
extern const char *pe2_root;      /* host directory that is drive C: */
extern const char *pe2_ro_dir;    /* the program's files inside a portable app (read only), or 0 */
void pe2_cow(const char *host);   /* before writing host: a link into pe2_ro_dir becomes a copy of its own */
extern const char *pe2_program_exe;  /* the program's exe name (generated) */
extern const char *pe2_gamedir_win;  /* e.g. C:\BF2 */

/* strings & paths */
char    *w2u(const uint16_t *w);                 /* malloc'd UTF-8 */
uint32_t u2w(const char *s, uint16_t *out, uint32_t cap);   /* returns chars written excl NUL */
uint32_t wlen(const uint16_t *w);
char    *win2host(const char *winpath);          /* malloc'd host path */
/* The console's device names (any case, also behind \\.\): 1 CONIN$, 2 CONOUT$, 3 CON; 0 for anything else. They
   are the process's own input and output, never a file: Dungeon Crawl reopens its output onto CONOUT$, and as a file
   of that name in the game's folder it swallowed every later line, the crash report too. */
static inline int win_console_name(const char *p) {
    if (!p) return 0;
    if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/') && p[2] == '.' && (p[3] == '\\' || p[3] == '/')) p += 4;
    return !strcasecmp(p, "CONIN$") ? 1 : !strcasecmp(p, "CONOUT$") ? 2 : !strcasecmp(p, "CON") ? 3 : 0;
}
void     host_errno_to_win(void);

/* handles */
enum { H_FILE = 1, H_EVENT, H_MUTEX, H_SEM, H_THREAD, H_FIND, H_CONSOLE, H_PROCESS, H_MAPPING, H_CHANGE };
typedef struct hobj hobj;
uint32_t h_new(int type, void *obj);
void    *h_get(uint32_t h, int type);
int      h_type(uint32_t h);
int      h_close(uint32_t h);
#endif
