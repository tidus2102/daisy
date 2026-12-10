/* pe2mac loader: maps rewritten PE modules at their (rebased) addresses, fills the address map, resolves
   imports against other rewritten modules or native implementations, runs TLS setup and DllMain, and provides
   the native<->game call paths. */
#include <sys/stat.h>
#include "pe2.h"
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include <unistd.h>

uint64_t pe2_call_game(uint64_t, const uint32_t *, uint32_t, uint64_t, uint64_t, uint64_t);
extern char pe2_bridge[], pe2_missing[];
extern const pe2_modreg pe2_modules[];          /* from the generated build file, NULL-terminated */

__thread uint8_t *pe2_teb;
static const pe2_native *g_nat; static uint32_t g_nnat;
uint32_t pe2_argbytes[16384];
static uint32_t g_peb;
const char *pe2_root = ".";
const char *pe2_gamedir_win = "C:\\data";   /* the program's folder: "data" next to the app */
static const char *g_gamedir_host;
static void link_tree(const char *src, const char *dst);

/* ---------------- modules ---------------- */
typedef struct {
    char name[64]; uint32_t base, size, entry_rva, is_dll, tls_index, has_tls;
    uint32_t tls_start, tls_end, tls_zero;
    /* LoadLibrary/FreeLibrary: refs counts loads; when it reaches 0 the DLL is detached, and a later load restores
       the image from `pristine` (data as it was right after imports were bound) and runs DllMain again, as Windows
       does with a fresh mapping. Modules bound as static imports keep a reference and are never unloaded. */
    uint32_t refs, attached; uint8_t *pristine;
} module;
/* VLC loads about 370 plug-in DLLs; at 64 the table overflowed into the variables after it */
#define PE2_MAXMODS 1024
static module g_mods[PE2_MAXMODS]; static uint32_t g_nmods;
static uint32_t g_tls_count;
static char g_missing[4096][96]; static uint32_t g_nmissing;
static pthread_mutex_t g_ldr = PTHREAD_MUTEX_INITIALIZER;

static uint32_t rd32(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t rd16(const void *p) { uint16_t v; memcpy(&v, p, 2); return v; }

/* A mixed .NET and C++ program's PE entry point only jumps to mscoree's _CorExeMain (the .NET runtime), which calls
   the native method the .NET header's entry token names. Returns that method's RVA, or 0. pe2mac/rewrite.py
   clr_native_entry decodes the same function as the entry. */
static uint32_t clr_native_entry(const uint8_t *img, uint32_t opt) {
    uint32_t r = rd32(img + opt + 96 + 14 * 8), n = rd32(img + opt + 96 + 14 * 8 + 4);
    if (!r || n < 72) return 0;
    uint32_t mdr = rd32(img + r + 8), flags = rd32(img + r + 16), ep = rd32(img + r + 20);
    if (flags & 0x10) return ep;
    if (ep >> 24 != 6 || !mdr) return 0;
    const uint8_t *m = img + mdr;
    if (memcmp(m, "BSJB", 4)) return 0;
    const uint8_t *p = m + 16 + rd32(m + 12) + 2, *tab = 0; unsigned ns = rd16(p); p += 2;
    for (unsigned i = 0; i < ns; i++) {
        uint32_t o = rd32(p); p += 8; const char *nm = (const char *)p; size_t l = strlen(nm);
        if (!strcmp(nm, "#~") || !strcmp(nm, "#-")) tab = m + o;
        p = (const uint8_t *)(((uintptr_t)p + l + 4) & ~(uintptr_t)3);
    }
    if (!tab) return 0;
    uint8_t hs = tab[6]; uint64_t valid; memcpy(&valid, tab + 8, 8); const uint8_t *q = tab + 24; uint32_t rows[64] = {0};
    for (int i = 0; i < 64; i++) if (valid >> i & 1) { rows[i] = rd32(q); q += 4; }
    unsigned S = hs & 1 ? 4 : 2, G = hs & 2 ? 4 : 2, B = hs & 4 ? 4 : 2;
#define IX(t) (rows[t] > 0xffff ? 4u : 2u)
    unsigned rs = (rows[0] > rows[26] ? rows[0] : rows[26]); if (rows[35] > rs) rs = rows[35]; if (rows[1] > rs) rs = rows[1];
    unsigned td = rows[2] > rows[1] ? rows[2] : rows[1]; if (rows[27] > td) td = rows[27];
    unsigned RS = rs >= 1u << 14 ? 4 : 2, TD = td >= 1u << 14 ? 4 : 2;
    unsigned sz[6] = { 2 + S + 3 * G, RS + 2 * S, 4 + 2 * S + TD + IX(4) + IX(6), IX(4), 2 + S + B, IX(6) };
    for (int t = 0; t < 6; t++) q += (size_t)sz[t] * rows[t];
    uint32_t k = (ep & 0xffffff) - 1;
    if (k >= rows[6]) return 0;
    const uint8_t *row = q + (size_t)k * (8 + S + B + IX(8));
#undef IX
    uint32_t rva = rd32(row); uint16_t impl = rd16(row + 4);
    return rva && (impl & 3) == 1 ? rva : 0;
}

static void fatal(const char *fmt, const char *a) { fprintf(stderr, "pe2: "); fprintf(stderr, fmt, a); fputc('\n', stderr); exit(70); }

static int g_tracenat = -1;
static __thread uint32_t t_lastnat;   /* the last Windows function this thread called: the crash report names it */
uint64_t pe2_dispatch(uint32_t idx, uint32_t *args) {
    /* PE2_TRACE_NAT=name1,name2: log only natives whose name contains one of them (a full trace of a running
       game writes gigabytes in minutes) */
    static char filt[16][48]; static int nf;
    if (g_tracenat < 0) {
        const char *e = getenv("PE2_TRACE_NAT"); g_tracenat = e != 0;
        while (e && *e && nf < 16) { const char *c = strchr(e, ','); size_t n = c ? (size_t)(c - e) : strlen(e); snprintf(filt[nf++], 48, "%.*s", (int)n, e); e = c ? c + 1 : 0; }
    }
    t_lastnat = idx + 1;
    if (!g_tracenat) return g_nat[idx].fn(args);
    /* PE2_TRACE_FRAMES=from,to: trace only while the client is between those frames ("*" = every native) */
    static long tf0 = -2, tf1; if (tf0 == -2) { const char *e = getenv("PE2_TRACE_FRAMES"); tf0 = -1; if (e) sscanf(e, "%ld,%ld", &tf0, &tf1); }
    if (tf0 >= 0) { extern uint64_t pe2_frame_no(void) __attribute__((weak)); long f = pe2_frame_no ? (long)pe2_frame_no() : 0; if (f < tf0 || f > tf1) return g_nat[idx].fn(args); }
    int hit = 0; for (int i = 0; i < nf && !hit; i++) hit = filt[i][0] == '*' || strstr(g_nat[idx].name, filt[i]) != 0;
    if (!hit) return g_nat[idx].fn(args);
    static int pre = -1; if (pre < 0) pre = getenv("PE2_TRACE_PRE") != 0;   /* also name the call before it runs (a call that crashes) */
    if (pre) fprintf(stderr, "[%u] > %s\n", *teb32(TEB_TID), g_nat[idx].name);
    uint64_t r = g_nat[idx].fn(args);
    fprintf(stderr, "[%u] %s(%#x, %#x, %#x, %#x) = %#llx\n", *teb32(TEB_TID), g_nat[idx].name, args[0], args[1], args[2], args[3], r);
    return r;
}

/* A function DAISY does not have yet. When its argument size is known it returns 0 (E_NOTIMPL for the DirectX
   helper libraries, whose callers test an HRESULT) with ERROR_CALL_NOT_IMPLEMENTED, pops its arguments and the
   program goes on; the log names it the first time. Unknown size: the stack cannot be put right, so it stops. */
static int32_t g_missing_bytes[4096]; static uint8_t g_missing_said[4096];
uint64_t pe2_missing_c(uint32_t idx) {
    const char *nm = idx < g_nmissing ? g_missing[idx] : "?";
    if (idx >= g_nmissing || g_missing_bytes[idx] < 0) {
        fprintf(stderr, "pe2: game called unimplemented %s\n", nm); fflush(stderr); _exit(71);
    }
    set_last_error(120);
    int hr = !strncasecmp(nm, "d3dx", 4) || !strncasecmp(nm, "d3dcompiler", 11) || !strncasecmp(nm, "dxgi", 4) || !strncasecmp(nm, "dinput", 6);
    /* A function that hands back an object answers with an HRESULT: 0 is S_OK, and the caller then calls through an
       out-pointer that was never filled (a stack slot, or a zeroed one whose methods are address 0). E_NOTIMPL makes
       it take its failure path instead. GDI+'s flat functions likewise return Status, where 0 is Ok (6 = NotImplemented). */
    static const char *const objs[] = {"CreateStreamOnHGlobal", "OleGetClipboard", "CoGetObject", "CoGetClassObject", "CoCreateInstanceEx",
        "SHParseDisplayName", "SHCreateShellItem", "SHCreateItemFromParsingName", "SHCreateItemFromIDList", "SHGetMalloc",
        "SHCreateStreamOnFileW", "SHCreateStreamOnFileEx", "SHGetKnownFolderItem", "AccessibleObjectFromWindow", "CreateStdAccessibleObject",
        "OleCreateFromData", "OleCreatePropertyFrame", "CreateBindCtx", "CreateItemMoniker", "CreateFileMoniker", "GetRunningObjectTable",
        "StgCreateDocfile", "StgOpenStorage", "CreateILockBytesOnHGlobal", "StgCreateDocfileOnILockBytes", "DWriteCreateFactory",
        "D2D1CreateFactory", "WICCreateImagingFactory_Proxy", "CreateDXGIFactory", "CreateDXGIFactory1", 0};
    const char *fn = strchr(nm, '!'); fn = fn ? fn + 1 : nm;
    for (int i = 0; objs[i] && !hr; i++) hr = !strcmp(fn, objs[i]);
    uint32_t ret = !strncasecmp(nm, "gdiplus", 7) ? 6u : hr ? 0x80004001u : 0;
    if (!g_missing_said[idx]) { g_missing_said[idx] = 1; fprintf(stderr, "pe2: %s is not implemented yet (returned %#x, the program goes on)\n", nm, ret); fflush(stderr); }
    return (uint64_t)(uint32_t)g_missing_bytes[idx] << 32 | ret;
}
static int32_t api_bytes(const char *dll, const char *name) {
    if (!name) return -1;
    char b[96]; size_t n = strcspn(dll, "."); if (n >= sizeof b) return -1;
    for (size_t i = 0; i < n; i++) b[i] = (char)tolower((unsigned char)dll[i]); b[n] = 0;
    uint32_t lo = 0, hi = pe2_napi_args;
    while (lo < hi) {
        uint32_t k = (lo + hi) / 2; int c = strcmp(pe2_api_args[k].dll, b); if (!c) c = strcmp(pe2_api_args[k].name, name);
        if (!c) return (int32_t)pe2_api_args[k].bytes; if (c < 0) lo = k + 1; else hi = k;
    }
    return -1;
}
/* the real stack argument bytes of a Windows API (the window layer's stubs that ignore their arguments must still pop them) */
int32_t pe2_api_bytes(const char *dll, const char *name) { return api_bytes(dll, name); }

/* import stubs are part of the binary (glue.s), 16 bytes each, below 4 GB like all host code */
#ifdef __aarch64__
/* arm64: an import stub is only an address in the guest's stub range; the dispatcher (runtime/arm64/glue.c) sees a
   branch to it and calls the native directly */
static uint32_t native_stub(uint32_t i) { if (i >= 16384) fatal("%s", "too many native functions"); return PE2_STUBS + 16 * i; }
#else
extern uint8_t pe2_native_tab[], pe2_missing_tab[];
static uint32_t native_stub(uint32_t i) { if (i >= 16384) fatal("%s", "too many native functions"); return A32(pe2_native_tab + 16 * i); }
#endif
/* the rewritten code for an original entry address (module entry points and exports only) */
static uint32_t code_at(uint32_t orig) {
    for (const pe2_modreg *r = pe2_modules; r->name; r++) {
        if (orig - r->desc->base >= r->size) continue;
        uint32_t lo = 0, hi = r->desc->count; const pe2_entry *t = r->desc->map;
#ifdef __aarch64__
        /* lifted code keeps the original addresses: an entry that exists is its own address */
        while (lo < hi) { uint32_t k = (lo + hi) / 2; if (t[k].orig == orig) return orig; if (t[k].orig < orig) lo = k + 1; else hi = k; }
#else
        while (lo < hi) { uint32_t k = (lo + hi) / 2; if (t[k].orig == orig) return (uint32_t)t[k].neu; if (t[k].orig < orig) lo = k + 1; else hi = k; }
        /* a return address the program's unwinder turned back into the original one (pe2_guestify) */
        lo = 0; hi = (uint32_t)r->desc->nret; t = r->desc->ret;
        while (t && lo < hi) { uint32_t k = (lo + hi) / 2; if (t[k].orig == orig) return (uint32_t)t[k].neu; if (t[k].orig < orig) lo = k + 1; else hi = k; }
#endif
    }
    return 0;
}
#ifndef __aarch64__
/* Before a DWARF unwinder (libunwind, libgcc) reads the stack, every return address on it that names rewritten code
   becomes the original address of that return site, as on Windows; ret maps it back (glue: _pe2_fix_r11). */
static const pe2_entry **g_rsite; static uint32_t g_nrsite; static pthread_once_t g_rsite_once = PTHREAD_ONCE_INIT;
static int rsite_cmp(const void *a, const void *b) { uint64_t x = (*(const pe2_entry **)a)->neu, y = (*(const pe2_entry **)b)->neu; return x < y ? -1 : x > y; }
static void rsite_init(void) {
    uint32_t n = 0;
    for (const pe2_modreg *r = pe2_modules; r->name; r++) n += (uint32_t)r->desc->nret;
    g_rsite = malloc(sizeof *g_rsite * (n ? n : 1));
    for (const pe2_modreg *r = pe2_modules; r->name; r++) for (uint64_t i = 0; i < r->desc->nret; i++) g_rsite[g_nrsite++] = r->desc->ret + i;
    qsort(g_rsite, g_nrsite, sizeof *g_rsite, rsite_cmp);
}
void pe2_guestify_c(uint32_t esp) {
    pthread_once(&g_rsite_once, rsite_init);
    if (!g_nrsite) return;
    uint32_t top = rd32(pe2_teb + TEB_STACKTOP), n = 0;
    if (top <= esp || top - esp > (64u << 20)) return;
    for (uint32_t p = esp; p + 4 <= top; p += 4) {
        uint32_t v = rd32(P(p)); if (v < 0xa0000000u) continue;
        uint32_t lo = 0, hi = g_nrsite;
        while (lo < hi) { uint32_t k = (lo + hi) / 2; uint64_t h = g_rsite[k]->neu; if (h == v) { *(uint32_t *)P(p) = g_rsite[k]->orig; n++; break; } if (h < v) lo = k + 1; else hi = k; }
    }
    if (getenv("PE2_TRACE")) fprintf(stderr, "pe2: unwinder: %u return addresses made original\n", n);
}
#endif
static uint64_t g_text_lo, g_text_hi;
/* Modules whose machine code the program reads (it walks a function's bytes to find a call inside, then hooks it).
   Their code pointers in data (vtables) stay the program's own addresses, so what it reads is the real code; calls
   through them take the slower original-address path. Learned at run time into learn/code-read.txt. */
static int keep_code_ptrs(const char *name) {
    static char list[4096]; static int loaded;
    if (!loaded) {
        loaded = 1; char fn[1100]; snprintf(fn, sizeof fn, "%s/learn/code-read.txt", pe2_root ? pe2_root : ".");
        FILE *f = fopen(fn, "r"); if (f) { size_t n = fread(list, 1, sizeof list - 1, f); list[n] = 0; fclose(f); }
    }
    for (const char *l = list; *l; ) {
        size_t n = strcspn(l, "\n");
        if ((n == 1 && *l == '*') || (n == strlen(name) && !strncasecmp(l, name, n))) return 1;   /* "*": every module */
        l += n; if (*l) l++;
    }
    return 0;
}
/* the module whose rewritten code holds host address h */
const char *pe2_code_module(uint64_t h) {
    for (const pe2_modreg *r = pe2_modules; r->name; r++) {
        uint64_t lo = ~0ull, hi = 0;
        for (uint32_t k = 0; k < r->desc->count; k++) { uint64_t v = r->desc->map[k].neu; if (v < lo) lo = v; if (v > hi) hi = v; }
        if (r->desc->count && h >= lo && h < hi + 0x10000) return r->name;
    }
    return 0;
}
int pe2_learn_code_read(const char *name) {
    if (keep_code_ptrs(name)) return 0;
    char fn[1100]; snprintf(fn, sizeof fn, "%s/learn", pe2_root ? pe2_root : "."); mkdir(fn, 0755);
    strlcat(fn, "/code-read.txt", sizeof fn);
    FILE *f = fopen(fn, "a"); if (!f) return 0;
    fprintf(f, "%s\n", name); fclose(f); return 1;
}
const char *pe2_module_rel(const char *name) {
    static char out[64][300]; static int k;
    for (const pe2_modreg *r = pe2_modules; r->name; r++) if (!strcasecmp(r->name, name) && r->rel) {
        char *o = out[k++ & 63]; snprintf(o, 300, "%s", r->rel);
        for (char *c = o; *c; c++) if (*c == '/') *c = '\\';
        return o;
    }
    return name;
}
static uint32_t missing_stub(const char *dll, const char *name) {
    uint32_t i = g_nmissing++;
    if (i >= 4096) fatal("%s", "too many unresolved imports");
    snprintf(g_missing[i], 96, "%s!%s", dll, name);
    g_missing_bytes[i] = api_bytes(dll, name);
#ifdef __aarch64__
    return PE2_STUBS + 0x40000 + 16 * i;
#else
    return A32(pe2_missing_tab + 16 * i);
#endif
}

/* DLL names compare without their extension: winspool.drv is registered as winspool.dll */
/* the C runtime's many names (msvcrt, msvcr70-120 and their debug builds, ucrtbase, api-ms-win-crt-*, vcruntime140)
   are all runtime/crt32.c, registered as msvcrt */
static int crt_family(const char *d) {
    size_t n = strcspn(d, ".");
    if (!strncasecmp(d, "api-ms-win-crt-", 15) || (n >= 8 && !strncasecmp(d, "ucrtbase", 8)) || (n >= 9 && !strncasecmp(d, "vcruntime", 9))) return 1;
    if (n < 6 || strncasecmp(d, "msvcr", 5)) return 0;
    size_t i = 5; if (d[i] == 't' || d[i] == 'T') i++; else while (i < n && d[i] >= '0' && d[i] <= '9') i++;
    if (i < n && (d[i] == 'd' || d[i] == 'D')) i++;
    return i == n;
}
static int dll_cmp(const char *a, const char *b) {
    if (crt_family(a)) a = "msvcrt.dll"; if (crt_family(b)) b = "msvcrt.dll";
    if (!strcasecmp(a, "shfolder.dll")) a = "shell32.dll"; if (!strcasecmp(b, "shfolder.dll")) b = "shell32.dll";   /* SHGetFolderPath lives in both */
    if (!strncasecmp(a, "d3dx9_", 6)) a = "d3dx9.dll"; if (!strncasecmp(b, "d3dx9_", 6)) b = "d3dx9.dll";   /* every D3DX 9 version is runtime/d3dx9.m */

    size_t la = strcspn(a, "."), lb = strcspn(b, ".");
    return la != lb || strncasecmp(a, b, la);
}
static int native_dll_known(const char *dll) {
    if (!strncasecmp(dll, "api-ms-win-core-", 16) || !strncasecmp(dll, "kernelbase", 10)) return 1;   /* served by kernel32, see native_index */
    for (uint32_t i = 0; i < g_nnat; i++) if (!dll_cmp(g_nat[i].dll, dll)) return 1;
    return 0;
}
/* An entry with flag 2 (weak) is a generic one from the 32-bit window layer; a hand-written entry of the same
   name is preferred over it. */
static int native_index_in(const char *dll, const char *name, uint32_t ordinal);
/* kernelbase.dll and the api-ms-win-core-* API sets serve kernel32's functions on Windows: a name not registered
   under them is looked up in kernel32. Never the other way: kernel32 does not export WaitOnAddress, and VLC takes a
   different start-up path (one that fills its condition-variable pointer) only when kernel32 lacks it. */
static int native_index(const char *dll, const char *name, uint32_t ordinal) {
    int i = native_index_in(dll, name, ordinal);
    if (i < 0 && name && (!strncasecmp(dll, "kernelbase", 10) || !strncasecmp(dll, "api-ms-win-core-", 16))) i = native_index_in("kernel32.dll", name, 0);
    return i;
}
static int native_index_in(const char *dll, const char *name, uint32_t ordinal) {
    int weak = -1;
    for (uint32_t i = 0; i < g_nnat; i++) {
        if (dll_cmp(g_nat[i].dll, dll)) continue;
        if (name ? !strcmp(g_nat[i].name, name) : g_nat[i].ordinal == ordinal) {
            if (!(g_nat[i].flags & 2)) return (int)i;
            if (weak < 0) weak = (int)i;
        }
    }
    return weak;
}
static uint32_t crt_cxx(const char *dll, const char *name, uint32_t ordinal);
static uint32_t crt_from(const char *src, const char *name, uint32_t ordinal);
static const pe2_modreg *find_reg(const char *name);
static uint32_t native_lookup(const char *dll, const char *name, uint32_t ordinal) {
    /* setjmp and longjmp come as a pair, and a buffer must never be filled by one pair and read by the other. An
       import from vcruntime140 / ucrt gets Microsoft's own (it also runs the exception handlers between the frames);
       one from an msvcrXX.dll the program ships gets that DLL's; a plain msvcrt import gets ours (runtime/glue.s,
       runtime/arm64/glue.c), even when the build added vcruntime140 for something else (OpenArena: its _setjmp
       found nothing there while its longjmp was taken from vcruntime140) */
    if (name && crt_family(dll) && (!strcmp(name, "_setjmp") || !strcmp(name, "_setjmp3") || !strcmp(name, "longjmp"))) {
        uint32_t own = strncasecmp(dll, "msvcr", 5) ? crt_cxx(dll, name, ordinal) : find_reg(dll) ? crt_from(dll, name, ordinal) : 0;
        if (own) return own;
    }
    int i = native_index(dll, name, ordinal);
    if (i >= 0 && (g_nat[i].flags & PE2_DATA)) return (uint32_t)g_nat[i].fn(0);
    return i < 0 ? 0 : native_stub((uint32_t)i);
}
/* the C entry of a registered native, for runtime code that calls another native directly */
pe2_fn pe2_native_fn(const char *dll, const char *name) {
    int i = native_index(dll, name, 0);
    return i < 0 ? 0 : g_nat[i].fn;
}
/* the C entry behind a native's stub address (a COM method of ours a 32-bit vtable holds), 0 for any other address */
pe2_fn pe2_native_at(uint32_t addr) {
    for (uint32_t i = 0; i < g_nnat; i++) if (native_stub(i) == addr) return (g_nat[i].flags & (PE2_DATA | PE2_ST0 | PE2_ST1 | 32)) ? 0 : g_nat[i].fn;   /* data, x87 and xmm natives need their stub */
    return 0;
}
/* pseudo HMODULEs for native DLLs: unique non-zero values in the stub page that no code is placed at */
static const char *g_natdlls[128]; static uint32_t g_nnatdlls;
static uint32_t native_hmod(const char *dll) {
    for (uint32_t i = 0; i < g_nnatdlls; i++) if (!strcasecmp(g_natdlls[i], dll)) return PE2_STUBS + 0xf0000 + 0x100 * i;
    if (!native_dll_known(dll)) return 0;
    g_natdlls[g_nnatdlls] = strdup(dll);
    return PE2_STUBS + 0xf0000 + 0x100 * g_nnatdlls++;
}

/* LuaJIT writes machine code while it runs, and DAISY only runs code it rewrote ahead of time. LuaJIT asks for that
   memory with MEM_TOP_DOWN; refusing it makes LuaJIT drop the trace and keep running Lua in its interpreter. */
int pe2_has_luajit(void) {
    static int found;
    for (uint32_t i = 0; !found && i < g_nmods; i++) if (memmem(P(g_mods[i].base), g_mods[i].size, "LuaJIT 2.", 9)) found = 1;
    return found;
}
static module *mod_by_base(uint32_t b) { for (uint32_t i = 0; i < g_nmods; i++) if (g_mods[i].base == b) return &g_mods[i]; return 0; }
static const char *base_name(const char *p) { const char *s = strrchr(p, '\\'); if (!s) s = strrchr(p, '/'); return s ? s + 1 : p; }

uint32_t pe2_module_by_name(const char *name) {
    const char *b = base_name(name);
    char tmp[80]; snprintf(tmp, sizeof tmp, "%s", b);
    if (!strchr(tmp, '.')) strlcat(tmp, ".dll", sizeof tmp);
    for (uint32_t i = 0; i < g_nmods; i++) if (!strcasecmp(g_mods[i].name, tmp)) return g_mods[i].base;
    return native_hmod(tmp);
}
const char *pe2_module_name(uint32_t h) {
    module *m = mod_by_base(h);
    if (m) return m->name;
    if (h >= PE2_STUBS + 0xf0000 && (h - PE2_STUBS - 0xf0000) / 0x100 < g_nnatdlls) return g_natdlls[(h - PE2_STUBS - 0xf0000) / 0x100];
    return 0;
}

static uint32_t export_of(uint32_t base, const char *name, uint32_t ordinal) {
    uint8_t *img = P(base);
    uint32_t pe = rd32(img + 0x3c), ed = rd32(img + pe + 24 + 96), esz = rd32(img + pe + 24 + 100);
    if (!ed) return 0;
    uint32_t obase = rd32(img + ed + 16), nf = rd32(img + ed + 20), nn = rd32(img + ed + 24);
    uint32_t af = rd32(img + ed + 28), an = rd32(img + ed + 32), ao = rd32(img + ed + 36);
    uint32_t idx = 0xffffffff;
    if (name) { for (uint32_t i = 0; i < nn; i++) if (!strcmp((char *)img + rd32(img + an + 4 * i), name)) { idx = rd16(img + ao + 2 * i); break; } }
    else if (ordinal >= obase && ordinal - obase < nf) idx = ordinal - obase;
    if (idx == 0xffffffff) return 0;
    uint32_t rva = rd32(img + af + 4 * idx);
    if (rva >= ed && rva < ed + esz) {                     /* forwarder "DLL.Name" */
        char fwd[128]; snprintf(fwd, sizeof fwd, "%s", (char *)img + rva);
        char *dot = strchr(fwd, '.'); if (!dot) return 0; *dot = 0;
        char dll[80]; snprintf(dll, sizeof dll, "%s.dll", fwd);
        uint32_t h = pe2_load_library(dll);
        return h ? pe2_get_proc(h, dot + 1, 0) : 0;
    }
    uint32_t c = code_at(base + rva);                      /* a function: its rewritten code; data stays where it is */
    return c ? c : base + rva;
}

/* C++ exceptions, setjmp and RTTI: Microsoft's own vcruntime140.dll, which the build adds to a program that needs it */
static const pe2_modreg *find_reg(const char *name);
static uint32_t load_module(const char *name);
static uint32_t crt_from(const char *src, const char *name, uint32_t ordinal) {
    /* the C runtime family is also a native DLL, so pe2_load_library can hand back its pseudo handle; the C++
       half has to come from the rewritten module itself */
    uint32_t h = pe2_load_library(src);
    if (h && !mod_by_base(h)) h = load_module(src);
    return h && mod_by_base(h) ? export_of(h, name, ordinal) : 0;
}
static uint32_t crt_cxx(const char *dll, const char *name, uint32_t ordinal) {
    if (!crt_family(dll)) return 0;
    /* a program that ships its own msvcr100/110/120.dll (LOVE 32-bit) gets what runtime/crt32.c lacks from that DLL,
       rewritten with it: C++ exceptions (__CxxFrameHandler3, _CxxThrowException), _except_handler4_common, the
       Concurrency runtime. What crt32 has still comes from crt32, so the program's files and heap stay one. */
    uint32_t a = 0;
    if (!strncasecmp(dll, "msvcr", 5) && find_reg(dll)) a = crt_from(dll, name, ordinal);
    if (!a && find_reg("vcruntime140.dll")) a = crt_from("vcruntime140.dll", name, ordinal);
    if (getenv("PE2_TRACE")) fprintf(stderr, "pe2: crt %s!%s -> %#x (own module %s)\n", dll, name ? name : "#", a, find_reg(dll) ? "yes" : "no");
    return a;
}
uint32_t pe2_get_proc(uint32_t h, const char *name, uint32_t ordinal) {
    if (mod_by_base(h)) return export_of(h, name, ordinal);
    const char *dll = pe2_module_name(h);
    uint32_t a = dll ? native_lookup(dll, name, ordinal) : 0;
    return a || !dll ? a : crt_cxx(dll, name, ordinal);
}

static const pe2_modreg *find_reg(const char *name) {
    for (const pe2_modreg *r = pe2_modules; r->name; r++) if (!strcasecmp(r->name, name)) return r;
    /* a game that ships no msvcrt.dll of its own has the system one served by its (rewritten) msvcr71.dll, which
       exports the same names. One that ships it (Max Payne) gets that one: its C++ half is what the program was built
       against, and vcruntime140's __RTDynamicCast finds no base when source and target are the same class in 1999
       RTTI, so every level-database cast failed */
    if (!strcasecmp(name, "msvcrt.dll")) return find_reg("msvcr71.dll");
    return 0;
}

/* Whether an address is the program's rewritten code. A code pointer the program holds is the address of its
   rewritten code (inside this binary's text, like the runtime's own functions), so the runtime tells the two apart
   by each module's range of rewritten code. */
int pe2_is_program_code(uint64_t a) {
#ifdef __aarch64__
    /* arm64: program code is known by its original address, inside a module's image */
    for (const pe2_modreg *r = pe2_modules; r->name; r++) if (a >= r->desc->base && a < (uint64_t)r->desc->base + r->size) return 1;
    return 0;
#endif
    /* one range per module, as many as were built (VLC: 370; a fixed 64 left its Qt plug-in's window procedure
       looking like a Mac function, called without the program's thread state) */
    static uint64_t *lo, *hi; static volatile int n = -1;
    if (n < 0) {
        int k = 0, cnt = 0;
        for (const pe2_modreg *r = pe2_modules; r->name; r++) cnt++;
        uint64_t *l2 = malloc(sizeof *l2 * (cnt + 1)), *h2 = malloc(sizeof *h2 * (cnt + 1));
        for (const pe2_modreg *r = pe2_modules; r->name; r++, k++) {
            uint64_t l = ~0ull, h = 0;
            for (uint32_t i = 0; i < r->desc->count; i++) { uint64_t v = r->desc->map[i].neu; if (v < l) l = v; if (v > h) h = v; }
            l2[k] = l; h2[k] = h;
        }
        lo = l2; hi = h2; __atomic_store_n(&n, k, __ATOMIC_RELEASE);
    }
    for (int i = 0; i < n; i++) if (a >= lo[i] && a <= hi[i]) return 1;
    return 0;
}

/* address of a native function by (dll, name); unresolved names get a reporting stub so a COM vtable is never 0 */
uint32_t pe2_native_find(const char *dll, const char *name) { return native_lookup(dll, name, 0); }   /* 0 when there is none */
uint32_t pe2_native_addr(const char *dll, const char *name) {
    uint32_t a = native_lookup(dll, name, 0);
    return a ? a : missing_stub(dll, name);
}

static void tls_for_thread(uint8_t *teb);
static uint32_t load_module(const char *name);

static void dll_attach(module *m);
uint32_t pe2_load_library(const char *name) {
    char tmp[80]; snprintf(tmp, sizeof tmp, "%s", base_name(name));
    if (!strchr(tmp, '.')) strlcat(tmp, ".dll", sizeof tmp);
    if (!strcasecmp(tmp, "msvcrt.dll")) snprintf(tmp, sizeof tmp, "msvcr71.dll");
    uint32_t h = pe2_module_by_name(tmp);
    module *m = h ? mod_by_base(h) : 0;
    if (m) {
        if (!m->refs && m->pristine) {                    /* reload after a full FreeLibrary */
            memcpy(P(m->base), m->pristine, m->size);
            if (getenv("PE2_TRACE")) fprintf(stderr, "pe2: reloading %s\n", m->name);
            m->refs = 1; dll_attach(m);
        } else m->refs++;
        return h;
    }
    /* DirectX's helper libraries are not part of Windows; when the game ships Microsoft's own (TrackMania: d3dx9_30.dll
       from its DirectX cabinet, see tools/intake.py), its rewritten copy is complete where runtime/d3dx9.m covers the
       common calls, so it wins. Everything else DAISY provides keeps DAISY's version (a game's d3d9.dll or ddraw.dll
       wrapper must not replace the Mac one). */
    if (h && find_reg(tmp) && (!strncasecmp(tmp, "d3dx", 4) || !strncasecmp(tmp, "d3dcompiler", 11) || !strncasecmp(tmp, "x3daudio", 8)
            || !strncasecmp(tmp, "xactengine", 10))) return load_module(tmp);
    if (h) return h;
    if (!find_reg(tmp)) return 0;
    return load_module(tmp);
}

static char *read_file(const char *path, long *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END); *n = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = malloc(*n);
    if (fread(b, 1, *n, f) != (size_t)*n) { fclose(f); free(b); return 0; }
    fclose(f);
    return b;
}

static uint32_t load_module(const char *name) {
    pthread_mutex_lock(&g_ldr);
    const pe2_modreg *r = find_reg(name);
    if (!r) fatal("no rewritten module %s", name);
    char path[1024]; snprintf(path, sizeof path, "%s/%s", g_gamedir_host, r->rel ? r->rel : r->name);
    long n; uint8_t *b = (uint8_t *)read_file(path, &n);
    if (!b) fatal("cannot read %s", path);
    uint32_t pe = rd32(b + 0x3c), opt = pe + 24;
    uint16_t nsec = rd16(b + pe + 6), optsz = rd16(b + pe + 20), chars = rd16(b + pe + 22);
    uint32_t hbase = rd32(b + opt + 28), size = (rd32(b + opt + 56) + 0xfff) & ~0xfffu, base = r->desc->base;
    /* the range was reserved at startup (pe2_init), before Metal and the GPU driver could map anything there */
    /* SizeOfImage need not be a whole page (Max Payne: 0x4ca56e); the reservation was rounded up the same way */
    if (((r->size + 0xfff) & ~0xfffu) < size) fatal("module %s is larger than its reservation", name);
    uint8_t *img = P(base);
    memcpy(img, b, rd32(b + opt + 60));
    for (int i = 0; i < nsec; i++) {
        const uint8_t *s = b + opt + optsz + 40 * i;
        uint32_t sva = rd32(s + 12), rs = rd32(s + 16), rp = rd32(s + 20);
        if (rs) memcpy(img + sva, b + rp, rs < (uint32_t)(n - rp) ? rs : (uint32_t)(n - rp));
    }
    free(b);
    uint32_t delta = base - hbase;
    if (delta) {                                            /* the rewriter rebased the code; rebase the data */
        uint32_t rr = rd32(img + opt + 136), rs = rd32(img + opt + 140), o = rr;
        while (o < rr + rs) {
            uint32_t page = rd32(img + o), sz = rd32(img + o + 4);
            if (sz < 8) break;
            for (uint32_t k = 0; k < (sz - 8) / 2; k++) {
                uint16_t e = rd16(img + o + 8 + 2 * k);
                if (e >> 12 == 3) { uint32_t *p = (uint32_t *)(img + page + (e & 0xfff)); *p += delta; }
            }
            o += sz;
        }
        memcpy(img + opt + 28, &base, 4);
    }
    if (!keep_code_ptrs(r->name)) for (uint64_t i = 0; i < r->desc->nfix; i++) { uint32_t v = (uint32_t)r->desc->fix[i].neu; memcpy(P(r->desc->fix[i].orig), &v, 4); }
    if (g_nmods >= PE2_MAXMODS) { fprintf(stderr, "pe2: more than %d modules loaded; %s is refused\n", PE2_MAXMODS, r->name); return 0; }
    module *m = &g_mods[g_nmods++];
    snprintf(m->name, sizeof m->name, "%s", r->name);
    m->base = base; m->size = size; m->entry_rva = rd32(img + opt + 16); m->is_dll = (chars & 0x2000) != 0;
    { uint32_t ce = clr_native_entry(img, opt); if (ce) m->entry_rva = ce; }
    pthread_mutex_unlock(&g_ldr);

    /* imports */
    uint32_t m_missing0 = g_nmissing;
    uint32_t imp = rd32(img + opt + 104);
    for (uint32_t d = imp; d && rd32(img + d + 12); d += 20) {
        const char *dll = (char *)img + rd32(img + d + 12);
        uint32_t oft = rd32(img + d), ft = rd32(img + d + 16);
        uint32_t h = find_reg(dll) ? pe2_load_library(dll) : 0;
        if (!strcasecmp(dll, "msvcrt.dll") && !h) h = pe2_load_library("msvcr71.dll");
        if (h) { module *dm = mod_by_base(h); if (dm) dm->refs += 1000000; }   /* static imports are never unloaded */
        for (uint32_t k = 0;; k++) {
            uint32_t e = rd32(img + (oft ? oft : ft) + 4 * k);
            if (!e) break;
            const char *fn = (e & 0x80000000u) ? 0 : (char *)img + e + 2;
            /* h is a real module, or the pseudo handle of a native DLL (VCRUNTIME140 before its module loads: reading
               exports from that handle failed every import crt32 lacks, and Reactive Drop stopped on memset) */
            uint32_t ord = e & 0xffff, addr = h && mod_by_base(h) ? export_of(h, fn, ord) : native_lookup(dll, fn, ord);
            if (!addr) addr = crt_cxx(dll, fn, ord);
            if (!addr) { char o[16]; snprintf(o, sizeof o, "#%u", ord); addr = missing_stub(dll, fn ? fn : o); }
            memcpy(img + ft + 4 * k, &addr, 4);
        }
    }
    /* the log names every Windows function this module imports that DAISY does not have yet (called = it stops) */
    if (g_nmissing > m_missing0) {
        fprintf(stderr, "pe2: %s imports %u functions DAISY does not have yet:", m->name, g_nmissing - m_missing0);
        for (uint32_t i = m_missing0; i < g_nmissing; i++) fprintf(stderr, " %s", g_missing[i]);
        fprintf(stderr, "\n");
    }
    /* static TLS */
    uint32_t tlsd = rd32(img + opt + 96 + 8 * 9);
    if (tlsd) {
        m->has_tls = 1; m->tls_index = g_tls_count++;
        m->tls_start = rd32(img + tlsd); m->tls_end = rd32(img + tlsd + 4); m->tls_zero = rd32(img + tlsd + 16);
        uint32_t *idxp = P(rd32(img + tlsd + 8)); *idxp = m->tls_index;
        tls_for_thread(pe2_teb);
    }
    m->refs = 1;
    if (m->is_dll) { m->pristine = malloc(m->size); memcpy(m->pristine, img, m->size); }
    dll_attach(m);
    if (getenv("PE2_TRACE")) fprintf(stderr, "pe2: loaded %s at %#x\n", m->name, base);
    return base;
}

static void dll_attach(module *m) {
    if (!m->is_dll || !m->entry_rva) return;
    uint32_t args[3] = {m->base, 1 /* DLL_PROCESS_ATTACH */, 0};
    uint32_t ok = (uint32_t)pe2_callback(m->base + m->entry_rva, args, 3);
    if (!ok) fprintf(stderr, "pe2: DllMain of %s returned FALSE\n", m->name);
    m->attached = 1;
}
/* FreeLibrary: the last reference detaches the DLL */
int pe2_free_library(uint32_t h) {
    module *m = mod_by_base(h);
    if (!m) return 1;
    if (m->refs && --m->refs == 0 && m->is_dll && m->attached) {
        if (getenv("PE2_TRACE")) fprintf(stderr, "pe2: unloading %s\n", m->name);
        if (m->entry_rva) { uint32_t args[3] = {m->base, 0 /* DLL_PROCESS_DETACH */, 0}; pe2_callback(m->base + m->entry_rva, args, 3); }
        m->attached = 0;
    }
    return 1;
}
static void tls_for_thread(uint8_t *teb) {
    uint32_t *arr = P(rd32(teb + TEB_TLSPTR));
    for (uint32_t i = 0; i < g_nmods; i++) {
        module *m = &g_mods[i];
        if (!m->has_tls || arr[m->tls_index]) continue;
        uint32_t tsz = m->tls_end - m->tls_start;
        uint8_t *blk = lo_alloc(tsz + m->tls_zero, 1);
        memcpy(blk, P(m->tls_start), tsz);
        arr[m->tls_index] = A32(blk);
    }
}

void pe2_thread_attach(int attach) {
    tls_for_thread(pe2_teb);
    for (uint32_t i = 0; i < g_nmods; i++)
        if (g_mods[i].is_dll && g_mods[i].entry_rva) {
            uint32_t args[3] = {g_mods[i].base, attach ? 2u : 3u, 0};
            pe2_callback(g_mods[i].base + g_mods[i].entry_rva, args, 3);
        }
}

/* ---------------- resources ---------------- */
static uint32_t res_find(uint8_t *img, uint32_t root, uint32_t dir, uint32_t key) {
    uint16_t nnamed = rd16(img + dir + 12), nid = rd16(img + dir + 14);
    for (uint32_t i = 0; i < (uint32_t)nnamed + nid; i++) {
        uint32_t ent = dir + 16 + 8 * i, nm = rd32(img + ent), off = rd32(img + ent + 4);
        int match;
        if (key == 0xffffffff) match = 1;                        /* first entry (language) */
        else if (key >> 16) {                                    /* by name: key is a game pointer to ASCII */
            if (!(nm & 0x80000000)) continue;
            const uint16_t *s = (uint16_t *)(img + root + (nm & 0x7fffffff));
            const char *k = P(key); uint16_t len = s[0]; match = strlen(k) == len;
            for (uint16_t j = 0; match && j < len; j++) match = (s[1 + j] | 0x20) == (k[j] | 0x20);
        } else match = !(nm & 0x80000000) && nm == key;
        if (match) return off;
    }
    return 0;
}
uint32_t pe2_find_resource(uint32_t h, uint32_t name, uint32_t type, uint32_t *size) {
    uint8_t *img = P(h);
    if (!mod_by_base(h)) return 0;
    uint32_t pe = rd32(img + 0x3c), root = rd32(img + pe + 24 + 96 + 8 * 2);
    if (!root) return 0;
    uint32_t o = res_find(img, root, root, type); if (!(o & 0x80000000)) return 0;
    o = res_find(img, root, root + (o & 0x7fffffff), name); if (!(o & 0x80000000)) return 0;
    o = res_find(img, root, root + (o & 0x7fffffff), 0xffffffff); if (!o || (o & 0x80000000)) return 0;
    uint32_t data = root + o;
    if (size) *size = rd32(img + data + 4);
    return h + data;               /* HRSRC = address of the data entry {OffsetToData, Size, CodePage, 0} */
}

/* ---------------- threads, TEB, calls ---------------- */
extern uint32_t pe2_exe_base;
uint8_t *pe2_new_teb(uint32_t stack_size) {
    /* Windows gives a thread at least the program's own stack reserve (its PE header); 1 MB was half of what Dungeon
       Crawl's threads count on */
    uint32_t reserve = 1u << 20;
    if (pe2_exe_base && mod_by_base(pe2_exe_base) && (rd32(P(pe2_exe_base)) & 0xffff) == 0x5a4d) {   /* loaded: its headers are there */
        uint32_t o = rd32(P(pe2_exe_base + 0x3c));
        if (o < 0x1000 && rd32(P(pe2_exe_base + o)) == 0x4550) { uint32_t r = rd32(P(pe2_exe_base + o + 24 + 72)); if (r > reserve && r <= (64u << 20)) reserve = r; }
    }
    stack_size = (stack_size < reserve ? reserve : stack_size + 0xfff) & ~0xfffu;
    uint32_t stack = pages_alloc(stack_size), teb = pages_alloc(TEB_SIZE), tls = pages_alloc(0x1000);
    if (!stack || !teb || !tls) fatal("%s", "out of low memory for a thread");
    uint32_t *t = P(teb);
    t[TEB_SEH / 4] = 0xffffffffu;
    t[TEB_STACKTOP / 4] = stack + stack_size;
    t[TEB_STACKLIM / 4] = stack;
    t[TEB_SELF / 4] = teb;
    t[TEB_PID / 4] = (uint32_t)getpid();
    t[TEB_TID / 4] = (uint32_t)pthread_mach_thread_np(pthread_self());
    t[TEB_TLSPTR / 4] = tls;
    t[TEB_PEB / 4] = g_peb;
    return P(teb);
}

/* Window-procedure thunks a program builds at run time in memory it allocated (Delphi's MakeObjectInstance:
   "call rel32" to "pop ecx; jmp StdWndProc" with the method after the call; ATL: "mov dword [esp+4], this;
   jmp WndProc"). Their x86 bytes cannot run here, so the call they make is made directly: the jump target is
   already rewritten code (the program computed it from the address of its own function). */
static uint32_t thunk_target(uint32_t a, uint32_t *ecx, uint32_t *this_arg) {
    if (a < PE2_HEAP_LO || a >= PE2_HEAP_HI) return 0;
    const uint8_t *p = P(a);
    if (p[0] == 0xe8) {
        uint32_t t = a + 5 + rd32(p + 1); const uint8_t *q = P(t);
        if (t >= PE2_HEAP_LO && t < PE2_HEAP_HI && q[0] == 0x59 && q[1] == 0xe9) { *ecx = a + 5; return t + 6 + rd32(q + 2); }
    }
    if (p[0] == 0xc7 && p[1] == 0x44 && p[2] == 0x24 && p[3] == 0x04 && p[8] == 0xe9) { *this_arg = rd32(p + 4); return a + 13 + rd32(p + 9); }
    return 0;
}
/* the rewritten code for an original address the program branches to indirectly (see glue.s fixtarget) */
static uint32_t thunk_target(uint32_t a, uint32_t *ecx, uint32_t *this_arg);
typedef struct { uint64_t target, ecx; } fixres;   /* ecx: bit 32 set = load the low half into ecx */
/* A rewritten-code address in the program's own terms: the module, and the nearest original entry point at or below
   it (a host address alone cannot be looked up without the build that made it). Used by fatal messages. */
void pe2_describe_code(uint64_t host, char *out, size_t cap) {
    uint32_t near = 0; uint64_t best = 0; const char *mn = 0;
    for (const pe2_modreg *r = pe2_modules; r->name; r++)
        for (uint32_t i = 0; i < r->desc->count; i++) {
            uint64_t n = r->desc->map[i].neu;
            if (n <= host && n > best) { best = n; near = r->desc->map[i].orig; mn = r->name; }
        }
    if (host < 0xa0000000u) snprintf(out, cap, "original address %#llx", (unsigned long long)host);
    else if (!mn || host - best > 0x100000) snprintf(out, cap, "not in a program module");
    else snprintf(out, cap, "%s: %#llx bytes into the rewritten function at %#x", mn, (unsigned long long)(host - best), near);
}
/* The module a rewritten-code address belongs to (its load address), 0 when none. Rewritten code hands the program
   host addresses for its own functions, and programs ask VirtualQuery / GetModuleHandleEx which module holds one
   (VLC finds its plugin folder that way and stops when the answer is no module). Each module's code is one block,
   so the nearest entry point at or below the address names the module. */
uint32_t pe2_module_of_host(uint32_t host) {
    if (host < 0xa0000000u) return 0;
    uint64_t best = 0; uint32_t base = 0;
    for (const pe2_modreg *r = pe2_modules; r->name; r++)
        for (uint32_t i = 0; i < r->desc->count; i++) {
            uint64_t n = r->desc->map[i].neu;
            if (n <= host && n > best) { best = n; base = r->desc->base; }
        }
    return base && host - best < 0x100000 ? base : 0;
}
uint64_t pe2_fixcache[65536] __attribute__((aligned(64)));
fixres pe2_fix_target(uint32_t orig, uint64_t from) {
    uint32_t ecx = 0, self = 0, t = thunk_target(orig, &ecx, &self);
    if (t && !self && ecx) { if (!(t >= g_text_lo && t < g_text_hi)) t = code_at(t); if (t) return (fixres){t, (1ull << 32) | ecx}; }
    uint32_t neu = code_at(orig);
    if (!neu) {
        char where[160]; pe2_describe_code(from, where, sizeof where);
        fprintf(stderr, "pe2: indirect branch to %#x (from %#llx, %s), which has no rewritten code\n", orig, (unsigned long long)from, where);
        fflush(stderr); _exit(73);
    }
    /* entry points never move, so the answer is cached for glue.s (one aligned 64-bit store: safe across threads);
       window-procedure thunks above are not cached, their memory can be reused for another window */
    pe2_fixcache[(orig >> 2) & 0xffff] = (uint64_t)orig << 32 | neu;
    return (fixres){neu, 0};
}
uint64_t pe2_callback(uint32_t orig, const uint32_t *args, uint32_t n) {
    /* one of DAISY's own functions, given to the program and handed back (MFC keeps DefWindowProcA as a window's old
       procedure and calls it through CallWindowProc): call it here, it is not program code */
    if (orig >= PE2_STUBS && orig < PE2_STUBS + PE2_STUBS_SZ) { pe2_fn f = pe2_native_at(orig); if (f) return f((uint32_t *)args); }
    uint32_t neu = orig >= g_text_lo && orig < g_text_hi ? orig : code_at(orig), ecx = 0, self = 0;
    uint32_t a2[16];
    if (!neu && (neu = thunk_target(orig, &ecx, &self)) && self && n >= 1 && n <= 16) { memcpy(a2, args, 4 * n); a2[0] = self; args = a2; }
    if (neu && !(neu >= g_text_lo && neu < g_text_hi)) neu = code_at(neu);
    if (!neu) { fprintf(stderr, "pe2: callback to %#x has no rewritten code\n", orig); _exit(73); }
    volatile char here;
    uint64_t sp = ((uint64_t)(uintptr_t)&here - 512) & ~15ull;
    if (sp >= 0x100000000ull) sp = rd32(pe2_teb + TEB_STACKTOP) - 64;    /* on a native stack: use the thread's */
    return pe2_call_game(neu, args, n, sp, ecx, (uint64_t)(uintptr_t)pe2_teb);
}
/* the same call for code that returns a float or double: x87 st0, which the x86-64 ABI reads as a long double */
#ifdef __aarch64__
long double a64_call_game_fp(uint64_t, const uint32_t *, uint32_t, uint64_t, uint64_t, uint64_t);   /* runtime/arm64/glue.c */
#define pe2_call_game_fp a64_call_game_fp
#else
extern long double pe2_call_game_fp(uint64_t, const uint32_t *, uint32_t, uint64_t, uint64_t, uint64_t) __asm("_pe2_call_game");
#endif
long double pe2_callback_fp(uint32_t orig, const uint32_t *args, uint32_t n) {
    uint32_t neu = orig >= g_text_lo && orig < g_text_hi ? orig : code_at(orig), ecx = 0, self = 0;
    uint32_t a2[16];
    if (!neu && (neu = thunk_target(orig, &ecx, &self)) && self && n >= 1 && n <= 16) { memcpy(a2, args, 4 * n); a2[0] = self; args = a2; }
    if (neu && !(neu >= g_text_lo && neu < g_text_hi)) neu = code_at(neu);
    if (!neu) { fprintf(stderr, "pe2: callback to %#x has no rewritten code\n", orig); _exit(73); }
    volatile char here;
    uint64_t sp = ((uint64_t)(uintptr_t)&here - 512) & ~15ull;
    if (sp >= 0x100000000ull) sp = rd32(pe2_teb + TEB_STACKTOP) - 64;
    return pe2_call_game_fp(neu, args, n, sp, ecx, (uint64_t)(uintptr_t)pe2_teb);
}

#ifdef __aarch64__
void a64_crash_report(int sig, siginfo_t *si, void *uc_);   /* runtime/arm64/glue.c */
static pthread_t g_game_main; static int g_game_main_set;
static void crash(int sig, siginfo_t *si, void *uc_) {
    if (sig == SIGUSR1 && g_game_main_set && !pthread_equal(pthread_self(), g_game_main)) { pthread_kill(g_game_main, SIGUSR1); return; }
    a64_crash_report(sig, si, uc_);
    if (sig == SIGUSR1) return;
    fprintf(stderr, "pe2: on thread %u%s; the last Windows function it called was %s%s%s\n", pe2_teb ? *teb32(TEB_TID) : 0,
            pthread_main_np() ? " (the main thread)" : "", t_lastnat ? g_nat[t_lastnat - 1].dll : "none",
            t_lastnat ? "!" : "", t_lastnat ? g_nat[t_lastnat - 1].name : "");
    _exit(72);
}
#else
static pthread_t g_game_main; static int g_game_main_set;   /* SIGUSR1 lands on any thread: the program's own one prints */
static void crash(int sig, siginfo_t *si, void *uc_) {
    if (sig == SIGUSR1 && g_game_main_set && !pthread_equal(pthread_self(), g_game_main)) { pthread_kill(g_game_main, SIGUSR1); return; }
    _STRUCT_X86_THREAD_STATE64 *s = &((ucontext_t *)uc_)->uc_mcontext->__ss;
    fprintf(stderr, "pe2: signal %d rip=%#llx addr=%p r10=%#llx esp=%#llx ebp=%#llx eax=%#llx ecx=%#llx edx=%#llx\n",
            sig, s->__rip, si->si_addr, s->__r10, s->__rsp, s->__rbp, s->__rax, s->__rcx, s->__rdx);
    fprintf(stderr, "pe2: on thread %u%s; the last Windows function it called was %s%s%s\n", pe2_teb ? *teb32(TEB_TID) : 0,
            pthread_main_np() ? " (the main thread)" : "", t_lastnat ? g_nat[t_lastnat - 1].dll : "none",
            t_lastnat ? "!" : "", t_lastnat ? g_nat[t_lastnat - 1].name : "");
    if (pe2_teb && s->__rsp < 0x100000000ull) {   /* a thread that ran off its stack says so */
        uint32_t lim = *teb32(TEB_STACKLIM), top = *teb32(TEB_STACKTOP);
        fprintf(stderr, "pe2: stack %#x..%#x, esp %#llx%s\n", lim, top, s->__rsp, s->__rsp < (uint64_t)lim + 0x1000 ? " (STACK OVERFLOW: the thread used its whole stack)" : "");
        /* PE2_CRASH_DEREF=-0xbc: the 8 words at the pointer the program keeps at ebp-0xbc (an object it was using) */
        { const char *e = getenv("PE2_CRASH_DEREF"); uint32_t eb = (uint32_t)s->__rbp;
          if (e && eb > 0x10000 && eb < 0xa0000000u) { uint32_t pp = rd32(P(eb + (uint32_t)strtol(e, 0, 0)));
            if (pp > 0x10000 && pp < 0xa0000000u) { fprintf(stderr, "pe2: [ebp%s] = %#x:", e, pp); for (int i = 0; i < 8; i++) fprintf(stderr, " %08x", rd32(P(pp + 4 * i))); fprintf(stderr, "\n"); } } }
    }
    /* the native frames (system code keeps its frame pointers): where in the runtime or the system it stopped */
    { Dl_info di; uint64_t pc = s->__rip, *fp = (uint64_t *)(uintptr_t)s->__rbp;
      for (int i = 0; i < 16 && pc; i++) {
          if (dladdr((void *)(uintptr_t)pc, &di) && di.dli_sname) fprintf(stderr, "pe2:   #%d %#llx %s + %#llx (%s)\n", i, (unsigned long long)pc, di.dli_sname, (unsigned long long)(pc - (uint64_t)(uintptr_t)di.dli_saddr), di.dli_fname ? strrchr(di.dli_fname, '/') ? strrchr(di.dli_fname, '/') + 1 : di.dli_fname : "?");
          else fprintf(stderr, "pe2:   #%d %#llx\n", i, (unsigned long long)pc);
          if ((uint64_t)(uintptr_t)fp < 0x1000 || ((uint64_t)(uintptr_t)fp & 3) || (uint64_t)(uintptr_t)fp < s->__rsp - 0x100000 || (uint64_t)(uintptr_t)fp > s->__rsp + 0x1000000) break;
          /* Past the native's own frames the saved frame pointer is the program's ebp: a 32-bit frame (saved ebp, then
             a 4-byte return address), and often only 4-byte aligned. Reading it as a 64-bit frame is what used to end
             the walk at #1. Walk it as the program's frame, naming the rewritten function each return lands in. */
          /* a native frame's saved rbp is a whole stack address (stacks sit below 4 GB, so its top half is zero); a
             program frame read as 64 bits has its return address in the top half */
          if (!((uintptr_t)fp & 7) && !(fp[0] >> 32)) { pc = fp[1]; fp = (uint64_t *)(uintptr_t)fp[0]; continue; }
          if ((uint64_t)(uintptr_t)fp >= 0x100000000ull) break;
          for (uint32_t *gf = (uint32_t *)(uintptr_t)fp, k = 0; k < 16 && gf && !((uintptr_t)gf & 3) && (uintptr_t)gf >= 0x1000; k++) {
              char where[160]; pe2_describe_code(gf[1], where, sizeof where);
              fprintf(stderr, "pe2:   #%d %#x %s (the program's frame)\n", ++i, gf[1], where);
              if (gf[0] <= (uint32_t)(uintptr_t)gf) break;   /* frames only go up the stack */
              gf = (uint32_t *)(uintptr_t)gf[0];
          }
          break;
      } }
    /* The program may keep no frame pointer at all (MSVC often uses ebp as an ordinary register): list the return
       addresses into rewritten code found on the stack, nearest first, so the caller is named either way. */
    if (s->__rsp < 0x100000000ull) {
        int shown = 0;
        for (uint32_t p = (uint32_t)s->__rsp, end = p + 0x2000; p + 4 <= end && shown < 8; p += 4) {
            uint32_t v = *(uint32_t *)(uintptr_t)p; char where[160];
            if (v < 0xa0000000u || v >= g_text_hi) continue;
            pe2_describe_code(v, where, sizeof where);
            if (!strncmp(where, "not in", 6)) continue;
            fprintf(stderr, "pe2:   on the stack at %08x: return into %s\n", p, where); shown++;
        }
    }
    if (s->__rsp < 0x100000000ull) {
        uint32_t *st = P(s->__rsp);
        fprintf(stderr, "pe2: stack %08x %08x %08x %08x %08x %08x\n", st[0], st[1], st[2], st[3], st[4], st[5]);
        /* strings referenced from the frame: usually the message an assertion or logger was about to print */
        uint32_t lo = (uint32_t)s->__rsp, hi = (uint32_t)s->__rbp + 64 > lo + 1024 ? lo + 1024 : (uint32_t)s->__rbp + 64;
        for (uint32_t p = lo; p + 4 <= hi; p += 4) {
            uint32_t v = *(uint32_t *)(uintptr_t)p;
            const uint8_t *c = (v >= 0x01000000 && v < PE2_HEAP_HI) ? P(v) : (const uint8_t *)(uintptr_t)(p);
            if (c == (const uint8_t *)(uintptr_t)p) continue;
            int n = 0; while (n < 120 && c[n] >= 32 && c[n] < 127) n++;
            if (n >= 8 && c[n] == 0) fprintf(stderr, "pe2:   [%08x] -> \"%.*s\"\n", p, n, c);
        }
    }
    if (sig == SIGUSR1) {   /* what the program is working on: the bytes its source and destination registers point at */
        uint64_t rr[2] = {s->__rsi, s->__rdi}; const char *nm[2] = {"esi", "edi"};
        for (int k = 0; k < 2; k++) if (rr[k] >= 0x10000 && rr[k] < PE2_HEAP_HI) {
            const uint8_t *c = (const uint8_t *)(uintptr_t)rr[k]; char t[97]; int j = 0;
            for (; j < 96; j++) t[j] = c[j] >= 32 && c[j] < 127 ? (char)c[j] : '.';
            t[j] = 0; fprintf(stderr, "pe2:   %s=%#llx: %s\n", nm[k], (unsigned long long)rr[k], t);
        }
        fprintf(stderr, "pe2: (stack printed on request, the program goes on)\n"); return;
    }
    _exit(72);
}
#endif

void pe2_init(int argc, char **argv) {
    (void)argc; g_game_main = pthread_self(); g_game_main_set = 1;
    unsigned long sz = 0;
    g_nat = (const pe2_native *)getsectiondata(&_mh_execute_header, "__DATA", "pe2nat", &sz);
    g_nnat = sz / sizeof(pe2_native);
    if (g_nnat > 16384) fatal("%s", "too many natives");
    /* claim the low regions first: with a 4 KB page zero, the kernel is free to place other mappings below 4 GB */
    lo_free(lo_alloc(16, 0));
#ifndef __aarch64__   /* arm64: the whole guest window is one mapping made before main (runtime/arm64/glue.c) */
    pe2_claim(0x00010000, PE2_STUBS + PE2_STUBS_SZ);    /* module window + stubs */
    vm_address_t a = PE2_STUBS;
    if (vm_allocate(mach_task_self(), &a, PE2_STUBS_SZ, VM_FLAGS_FIXED) != KERN_SUCCESS) fatal("%s", "cannot map stubs");
    /* reserve every module's range now: system frameworks loaded later must not land where a DLL goes */
    for (const pe2_modreg *r = pe2_modules; r->name; r++) {
        uint32_t sz = (r->size + 0xfff) & ~0xfffu; vm_address_t va = r->desc->base;
        pe2_claim(r->desc->base, r->desc->base + sz);
        if (vm_allocate(mach_task_self(), &va, sz, VM_FLAGS_FIXED) != KERN_SUCCESS) fatal("cannot reserve the range of %s", r->name);
    }
#endif
    for (uint32_t i = 0; i < g_nnat; i++) { pe2_argbytes[i] = g_nat[i].argbytes | (g_nat[i].flags & PE2_ST0 ? 1u << 31 : 0)
                                                        | (g_nat[i].flags & PE2_ST1 ? 1u << 30 : 0) | (g_nat[i].flags & PE2_SSE ? 1u << 29 : 0); }
#ifndef __aarch64__
    if ((uint64_t)(uintptr_t)pe2_call_game >= 0x100000000ull) fatal("%s", "host code is above 4 GB (link with -image_base)");
#else
    if (0)
#endif
    { unsigned long tsz = 0; uint8_t *t = getsectiondata(&_mh_execute_header, "__TEXT", "__text", &tsz); g_text_lo = (uint64_t)(uintptr_t)t; g_text_hi = g_text_lo + tsz; }
    g_peb = pages_alloc(0x1000);
    /* PEB->ProcessParameters (+0x10): C runtimes read its flags; an empty RTL_USER_PROCESS_PARAMETERS */
    ((uint32_t *)P(g_peb))[4] = pages_alloc(0x1000);
    pe2_teb = pe2_new_teb(8u << 20);
    const char *root = getenv("PE2_ROOT");
    /* the real path of the executable: a Desktop alias or symlink to the app must still find the game next to it */
    char exe_real[4096]; uint32_t esz = sizeof exe_real; char exe_raw[4096];
    extern int _NSGetExecutablePath(char *, uint32_t *);
    const char *exe_path = argv[0];
    if (_NSGetExecutablePath(exe_raw, &esz) == 0 && realpath(exe_raw, exe_real)) exe_path = exe_real;
    char *exe_dir = strdup(exe_path); char *sl = strrchr(exe_dir, '/'); char carried[1200] = "";
    if (sl) *sl = 0; else strcpy(exe_dir, ".");
    /* inside an app bundle the game folder sits next to the .app: X.app/Contents/MacOS/exe -> dir of X.app */
    size_t el = strlen(exe_dir);
    if (el > 20 && !strcmp(exe_dir + el - 15, "/Contents/MacOS")) {
        /* an installed app names the folder that holds its files in Contents/Resources/daisy-root; an app that was
           not installed keeps them next to itself */
        char rf[1200], line[1024] = ""; snprintf(rf, sizeof rf, "%.*s/Resources/daisy-root", (int)(el - 6), exe_dir);
        FILE *rfp = fopen(rf, "r"); if (rfp) { if (!fgets(line, sizeof line, rfp)) line[0] = 0; fclose(rfp); }
        line[strcspn(line, "\n")] = 0;
        snprintf(carried, sizeof carried, "%.*s/Resources/game", (int)(el - 6), exe_dir);
        /* An app copied to another Mac (or another user) finds no folder at the path it was built with: it exited at
           once, silently. The same place under this user's home is tried. An app that carries the program's files
           (Contents/Resources/game) keeps them: they are read from inside it (pe2_ro_dir, below), and that folder gets
           only what the program writes, so saves stay writable and the app unchanged. */
        if (line[0] && access(line, F_OK)) {
            const char *home = getenv("HOME"), *rel = strstr(line, "/Library/Application Support/");
            char alt[1200] = "", game[1200], data[6000];
            if (home && rel) snprintf(alt, sizeof alt, "%s%s", home, rel);
            snprintf(game, sizeof game, "%.*s/Resources/game", (int)(el - 6), exe_dir);
            if (alt[0] && access(alt, F_OK) && !access(game, F_OK) && !strchr(alt, '\'') && !strchr(game, '\'')) {
                /* what the copy carries beside its files: the shaders learned where it was made (without them the
                   first frames of every new sight stall to compile), the program's settings and its saves */
                snprintf(data, sizeof data, "/bin/mkdir -p '%s/data' && cd '%s/..' && "
                         "{ [ ! -d learn ] || /usr/bin/ditto learn '%s/learn'; } && { [ ! -f registry.txt ] || /bin/cp registry.txt '%s/'; } && "
                         "{ [ ! -d saves ] || /usr/bin/ditto saves '%s/Documents and Settings'; }",
                         alt, game, alt, alt, alt);
                fprintf(stderr, "pe2: first launch on this Mac: the program's settings, saves and shaders go to %s\n", alt);
                if (system(data)) fprintf(stderr, "pe2: could not copy the program's files to %s\n", alt);
            }
            if (alt[0] && !access(alt, F_OK)) snprintf(line, sizeof line, "%s", alt);
        }
        if (line[0]) { free(exe_dir); exe_dir = strdup(line); }
        else { exe_dir[el - 15] = 0; char *b = strrchr(exe_dir, '/'); if (b) *b = 0; else strcpy(exe_dir, "."); }
    }
    char *abs_root = realpath(root ? root : exe_dir, 0);      /* absolute: the game changes the cwd */
    if (!abs_root) fatal("cannot resolve root %s", root ? root : exe_dir);
    pe2_root = abs_root;
    char *gd = malloc(1024); snprintf(gd, 1024, "%s/data", pe2_root); g_gamedir_host = gd;
    /* An app that carries the program's files: data/ is a folder of links to them, made again at each launch (the app
       may have moved), with real folders so that what the program creates lands here, never in the app; a file it
       opens for writing is copied out first (pe2_cow). The 800 MB of a game are not copied to every Mac it runs on. */
    if (carried[0] && !root) { char *c = realpath(carried, 0); if (c) { struct stat cs; if (!stat(c, &cs) && S_ISDIR(cs.st_mode)) { pe2_ro_dir = c; link_tree(c, gd); } else free(c); } }
    { char ld[1100]; snprintf(ld, sizeof ld, "%s/learn", pe2_root);   /* shaders met for the first time are recorded beside the app */
      if (!getenv("PE2_LEARN_DIR") && !access(ld, W_OK)) { strcat(ld, "/d3d9"); mkdir(ld, 0755); setenv("PE2_LEARN_DIR", ld, 1); } }
    struct sigaction sa = {0};
    sa.sa_sigaction = crash; sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    stack_t ss = {.ss_sp = malloc(1 << 16), .ss_size = 1 << 16}; sigaltstack(&ss, 0);
    sigaction(SIGSEGV, &sa, 0); sigaction(SIGBUS, &sa, 0);
    sigaction(SIGUSR1, &sa, 0);   /* kill -USR1 <pid>: where a stuck or spinning program is, printed to its log */
    sigaction(SIGILL, &sa, 0); sigaction(SIGFPE, &sa, 0);
    signal(SIGPIPE, SIG_IGN);
}

/* link_tree(src, dst): dst mirrors src, a real folder for each folder and a link for each file; a real file already in
   dst (written by the program) stays, and a link to a file that is gone is removed */
static void link_tree(const char *src, const char *dst) {
    mkdir(dst, 0755);
    DIR *d = opendir(src); if (!d) return; struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") || !strcmp(e->d_name, ".DS_Store")) continue;
        char s[2048], t[2048], l[2048]; snprintf(s, sizeof s, "%s/%s", src, e->d_name); snprintf(t, sizeof t, "%s/%s", dst, e->d_name);
        struct stat ss, ts; if (stat(s, &ss)) continue; int have = !lstat(t, &ts);
        if (S_ISDIR(ss.st_mode)) { if (have && S_ISLNK(ts.st_mode)) unlink(t); link_tree(s, t); continue; }
        if (have && S_ISLNK(ts.st_mode)) { ssize_t n = readlink(t, l, sizeof l - 1); if (n > 0) { l[n] = 0; if (!strcmp(l, s)) continue; } unlink(t); have = 0; }
        if (!have) symlink(s, t);
    }
    closedir(d);
    /* links into an older place of the app, or to files the app no longer has */
    if ((d = opendir(dst))) { while ((e = readdir(d))) { char t[2048]; struct stat ts, x; snprintf(t, sizeof t, "%s/%s", dst, e->d_name);
        if (!lstat(t, &ts) && S_ISLNK(ts.st_mode) && stat(t, &x)) unlink(t); } closedir(d); }
}

uint32_t pe2_exe_base;
void pe2_run(const char *exe) {
    const pe2_modreg *r = find_reg(exe);
    if (!r) fatal("no rewritten module %s", exe);
    pe2_exe_base = r->desc->base;                   /* GetModuleHandle(NULL) is used while DLLs initialize */
    uint32_t base = load_module(exe);
    module *m = mod_by_base(base);
    uint64_t rc = pe2_call_game(code_at(base + m->entry_rva), 0, 0, rd32(pe2_teb + TEB_STACKTOP) - 64,
                                0, (uint64_t)(uintptr_t)pe2_teb);
    /* the entry point came back (WinMain returned): the process ends with no ExitProcess, so say it */
    if (getenv("PE2_TRACE")) { fprintf(stderr, "pe2: %s's entry point returned %u\n", exe, (uint32_t)rc); fflush(stderr); }
}

/* the program's own module list (EnumProcessModules, GetModuleInformation): MinGW's libunwind finds each module's
   unwind tables through it, and with none listed every C++ exception went uncaught (Luanti: "terminating due to
   uncaught exception" on its first, normally caught, throw) */
uint32_t pe2_module_bases(uint32_t *out, uint32_t max) {
    uint32_t n = 0; for (uint32_t i = 0; i < g_nmods; i++) if (g_mods[i].refs || !g_mods[i].is_dll) { if (n < max) out[n] = g_mods[i].base; n++; }
    return n;
}
int pe2_module_info(uint32_t base, uint32_t *size, uint32_t *entry) {
    module *m = mod_by_base(base); if (!m) return 0; *size = m->size; *entry = m->entry_rva ? m->base + m->entry_rva : 0; return 1;
}
