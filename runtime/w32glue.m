/* 32-bit programs on the 64-bit window layer (w64/user32.m, w64/font.m, built by gui32.m and gui32_font.m).
   - Entry: every W64() function of that layer has a generic 32-bit entry that lands in w32_invoke. It widens the
     program's stack arguments by the parameter types written in the function's definition and converts the
     Windows structures that hold pointers or handles (their 32-bit and 64-bit layouts differ).
   - Messages: a message crossing between the program's window procedures and ours has its structure parameter
     converted by message number, and for control messages by the window's class (WM_NOTIFY bodies by the code and
     the sender's class). A pointer that was converted on the way in is handed back as the original when it comes
     back out (a program procedure that passes its message on to ours), so structures we do not know survive whole.
   - Values: a 32-bit value at or above 0xc0000000 is a small negative number (HWND_TOPMOST, TVI_ROOT,
     LPSTR_TEXTCALLBACK, -1) and is sign-extended; everything the program can point at is below that (low heap and
     stacks end at 0x9f000000, the runtime itself starts at 0xa0000000). */
#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>
#include "pe2.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <ctype.h>
#include <math.h>
#include <wctype.h>
#include <pthread.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#define DAISY_W32 1
#include "../w64/w64.h"

/* a function, not a macro: as a macro it evaluated its argument twice, so W32_PX(pe2_callback(...)) ran every program
   callback twice on x86-64 (WinMerge's PNG stream was read to its end by the first IStream::Read, the second got 0 bytes) */
static inline uint64_t W32_SX(uint32_t v) { return v >= 0xc0000000u ? (uint64_t)(int64_t)(int32_t)v : (uint64_t)v; }
/* A 32-bit value that may be a pointer, widened for the 64-bit layer. On x86-64 guest memory is the low 4 GB, so it
   is W32_SX. On arm64 guest memory is the 4 GB window at pe2_mem (4 GB aligned), so a pointer is pe2_mem | v: its low
   32 bits stay v, so LOWORD/HIWORD and (int) views of a value that was not a pointer still read the same.
   MAKEINTRESOURCE ids (below 64 KB) and negative values (HWND_TOPMOST) stay what they are. */
#ifdef __aarch64__
static inline uint64_t W32_PX(uint32_t v) { return v >= 0xc0000000u ? (uint64_t)(int64_t)(int32_t)v : v < 0x10000u ? v : (uint64_t)(uintptr_t)pe2_mem | v; }
/* a 64-bit value that cannot become 32 bits: above 4 GB, not negative, not in the guest window */
static inline int W32_HI(uint64_t v) { return v >> 32 && (v >> 32) != 0xffffffffu && v - (uint64_t)(uintptr_t)pe2_mem >= 0x100000000ull; }
/* a guest address in either form (a widened pointer comes back as pe2_mem | v) */
static inline uintptr_t W32_G(uintptr_t p) { return p - (uintptr_t)pe2_mem < 0x100000000ull ? (uint32_t)p : p; }
#else
#define W32_PX(v) W32_SX(v)
#define W32_HI(v) ((uint64_t)(v) >> 32 && ((uint64_t)(v) >> 32) != 0xffffffffu)
#define W32_G(p) (p)
#endif
typedef WINAPI64 uint64_t (*fn16)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                                  uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef WINAPI64 int64_t (*wproc64)(void *, uint32_t, uint64_t, int64_t);
#ifdef __aarch64__
/* arm64 has no ms_abi, and its stack arguments are packed by size, so a call with sixteen 8-byte integers reaches a
   function's ninth and later arguments at the wrong offsets once two of them are narrower (StretchBlt, CreateFontA).
   Each window-layer function has a typed invoker made by tools/a64thunks.py --invokers; fn16 is only the fallback. */
typedef struct { void *fn; uint64_t (*inv)(const uint64_t *); } a64_inv;
static const a64_inv *g_inv; static unsigned long g_ninv;
static int inv_cmp(const void *a, const void *b) { uintptr_t x = (uintptr_t)((const a64_inv *)a)->fn, y = (uintptr_t)((const a64_inv *)b)->fn; return x < y ? -1 : x > y; }
static void inv_init(void) {
    extern const struct mach_header_64 _mh_execute_header; unsigned long n;
    const a64_inv *t = (const void *)getsectiondata(&_mh_execute_header, "__DATA", "a64inv", &n);
    a64_inv *s = malloc(n ? n : 1); if (n) memcpy(s, t, n); g_ninv = n / sizeof *t; qsort(s, g_ninv, sizeof *s, inv_cmp); g_inv = s;
}
static uint64_t call16(void *fn, const uint64_t *x) {
    static pthread_once_t once = PTHREAD_ONCE_INIT; pthread_once(&once, inv_init);
    unsigned long lo = 0, hi = g_ninv;
    while (lo < hi) { unsigned long mid = (lo + hi) / 2; if ((uintptr_t)g_inv[mid].fn < (uintptr_t)fn) lo = mid + 1; else hi = mid; }
    if (lo < g_ninv && g_inv[lo].fn == fn) return g_inv[lo].inv(x);
    return ((fn16)fn)(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], x[8], x[9], x[10], x[11], x[12], x[13], x[14], x[15]);
}
#define CALL16(fn, x) call16((fn), (x))
#else
#define CALL16(fn, x) ((fn16)(fn))((x)[0], (x)[1], (x)[2], (x)[3], (x)[4], (x)[5], (x)[6], (x)[7], (x)[8], (x)[9], (x)[10], (x)[11], (x)[12], (x)[13], (x)[14], (x)[15])
#endif

static void once_log(const char *key, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void once_log(const char *key, const char *fmt, ...) {
    static char seen[256][64]; static int n; static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&m); for (int i = 0; i < n; i++) if (!strcmp(seen[i], key)) { pthread_mutex_unlock(&m); return; }
    if (n < 256) snprintf(seen[n++], 64, "%s", key); pthread_mutex_unlock(&m);
    va_list ap; va_start(ap, fmt); fprintf(stderr, "w32: "); vfprintf(stderr, fmt, ap); fputc('\n', stderr); va_end(ap);
}

/* ================= structure layouts =================
   i int, w 16-bit, b byte, u int at any alignment (packed structures), z cbSize (rewritten to the other width's
   size), p pointer/handle/pointer-sized integer, @NAME the structure NAME inside, *NAME a pointer to a NAME
   (converted with it). A count before a letter repeats it (4i = RECT). */
typedef struct lay lay;
typedef struct { uint8_t k; uint16_t o32, o64; const lay *sub; } fld;
struct lay { const char *name, *d; fld f[64]; int n; uint16_t s32, s64, a32, a64; int ready; };
static lay g_lays[] = {
    {"NMHDR", "p p i"},
    {"MSG", "p i p p i i i"},
    {"WNDCLASS", "i p i i p p p p p p"},
    {"WNDCLASSEX", "z i p i i p p p p p p p"},
    {"CREATESTRUCT", "p p p p i i i i i p p i"},
    {"BITMAPDATA", "i i i i p p"},
    {"WINDOWPOS", "p p i i i i i"},
    {"NCCALCSIZE", "12i *WINDOWPOS"},
    {"PAINTSTRUCT", "p i 4i i i 32b"},
    {"DRAWITEM", "i i i i i p p 4i p"},
    {"MEASUREITEM", "i i i i i p"},
    {"DELETEITEM", "i i i p p"},
    {"COMPAREITEM", "i i p i p i p i"},
    {"HELPINFO", "z i i p p 2i"},
    {"COPYDATA", "p i p"},
    {"MENUITEMINFO", "z i i i i p p p p p i p"},
    {"ICONINFO", "i i i p p"},
    {"COMBOBOXINFO", "z 4i 4i i p p p"},
    {"MENUBARINFO", "z 4i p p i"},
    {"TRACKMOUSEEVENT", "z i p i"},
    {"LOGBRUSH", "i i p"},
    {"BITMAP", "i i i i w w p"},
    {"DIBSECTION", "@BITMAP 10i 3i p i"},
    {"EXTLOGPEN", "i i i i p i i"},
    {"IMAGELISTDRAWPARAMS", "z p i p 13i"},
    {"OPENFILENAME", "z p p p p i i p i p i p p i w w p p p p p i i"},
    {"CHOOSEFONT", "z p p p i i i p p p p p w w i i"},
    {"BROWSEINFO", "p p p p i p p i"},
    {"SHELLEXECUTEINFO", "z i p p p p p i p p p p i p p"},
    {"LVITEM", "i i i i i p i i p i i i p p i"},
    {"LVCOLUMN", "i i i p i i i i i i i"},
    {"LVFINDINFO", "i p p i i i"},
    {"NMLISTVIEW", "@NMHDR i i i i i i i p"},
    {"NMITEMACTIVATE", "@NMHDR i i i i i i i p i"},
    {"NMLVDISPINFO", "@NMHDR @LVITEM"},
    {"NMKEYDOWN", "@NMHDR w u"},
    {"TVITEM", "i p i i p i i i i p"},
    {"TVITEMEX", "i p i i p i i i i p i i p i i"},
    {"TVINSERTSTRUCT", "p p @TVITEMEX"},
    {"TVHITTESTINFO", "i i i p"},
    {"TVSORTCB", "p p p"},
    {"TVRECT", "p i i i"},
    {"NMTREEVIEW", "@NMHDR i @TVITEM @TVITEM i i"},
    {"NMTVDISPINFO", "@NMHDR @TVITEM"},
    {"TBBUTTON", "i i b b p p"},
    {"TBADDBITMAP", "p p"},
    {"COMBOBOXEXITEM", "i p p i i i i i p"},
    {"TBREPLACEBITMAP", "p p p p i"},
    {"TBBUTTONINFO", "z i i i b b w p p i"},
    {"NMTOOLBAR", "@NMHDR i @TBBUTTON i p 4i"},
    {"NMTBGETINFOTIP", "@NMHDR p i i p"},
    {"NMTBHOTITEM", "@NMHDR i i i"},
    {"NMMOUSE", "@NMHDR p p i i p"},
    {"NMUPDOWN", "@NMHDR i i"},
    {"NMTTDISPINFO", "@NMHDR p 80w p i p"},
    {"TCITEM", "i i i p i i p"},
    {"HDITEM", "i i p p i i p i i i p i"},
    {"HDLAYOUT", "p *WINDOWPOS"},
    {"NMHEADER", "@NMHDR i i *HDITEM"},
    {"REBARBANDINFO", "z i i i i p i i p i i i p i i i i i p i 4i i"},
    {"TOOLINFO", "z i p p 4i p p p p"},
    {"TTHITTESTINFO", "p i i @TOOLINFO"},
    {"NMRAW", "@NMHDR 16i"},
};
#define NLAY ((int)(sizeof g_lays / sizeof *g_lays))
static const lay *L(const char *name);
static void lay_build(lay *l) {
    if (l->ready) return;
    int o32 = 0, o64 = 0, a32 = 1, a64 = 1; const char *s = l->d;
    while (*s) {
        while (*s == ' ') s++; if (!*s) break;
        int cnt = 0; while (*s >= '0' && *s <= '9') cnt = cnt * 10 + *s++ - '0'; if (!cnt) cnt = 1;
        char k = *s++; const lay *sub = 0;
        if (k == '@' || k == '*') { char nm[40]; int i = 0; while (*s && *s != ' ' && i < 39) nm[i++] = *s++; nm[i] = 0; sub = L(nm); if (!sub) { fprintf(stderr, "w32: layout %s: unknown %s\n", l->name, nm); abort(); } }
        for (int c = 0; c < cnt; c++) {
            int s32, s64, al32, al64;
            switch (k) {
            case 'i': case 'z': s32 = s64 = al32 = al64 = 4; break;
            case 'u': s32 = s64 = 4; al32 = al64 = 1; break;
            case 'w': s32 = s64 = al32 = al64 = 2; break;
            case 'b': s32 = s64 = al32 = al64 = 1; break;
            case 'p': case '*': s32 = al32 = 4; s64 = al64 = 8; break;
            case '@': s32 = sub->s32; s64 = sub->s64; al32 = sub->a32; al64 = sub->a64; break;
            default: fprintf(stderr, "w32: layout %s: bad token %c\n", l->name, k); abort();
            }
            o32 = (o32 + al32 - 1) / al32 * al32; o64 = (o64 + al64 - 1) / al64 * al64;
            if (l->n >= 64) { fprintf(stderr, "w32: layout %s too long\n", l->name); abort(); }
            l->f[l->n++] = (fld){(uint8_t)k, (uint16_t)o32, (uint16_t)o64, sub};
            o32 += s32; o64 += s64; if (al32 > a32) a32 = al32; if (al64 > a64) a64 = al64;
        }
    }
    l->s32 = (uint16_t)((o32 + a32 - 1) / a32 * a32); l->s64 = (uint16_t)((o64 + a64 - 1) / a64 * a64);
    l->a32 = (uint16_t)a32; l->a64 = (uint16_t)a64; l->ready = 1;
}
static const lay *L(const char *name) {
    for (int i = 0; i < NLAY; i++) if (!strcmp(g_lays[i].name, name)) { lay_build(&g_lays[i]); return &g_lays[i]; }
    return 0;
}

/* per-thread scratch for converted copies, released in call order */
static __thread uint8_t *g_ar; static __thread uint32_t g_art;
#define AR_SIZE (1u << 20)
static void *ar_get(uint32_t n) {
    if (!g_ar) { g_ar = lo_alloc(AR_SIZE, 1); if (!g_ar) { fprintf(stderr, "w32: no low memory for conversions\n"); _exit(74); } }
    uint32_t t = (g_art + 15) & ~15u;
    if (t + n > AR_SIZE) { once_log("arena", "conversion scratch full (%u bytes); using the heap", t + n); void *p = lo_alloc(n, 1); return p; }
    g_art = t + n; memset(g_ar + t, 0, n); return g_ar + t;
}

/* Converts one structure. `fresh`: the destination is new (pointed-to structures are allocated and the pointers
   written); otherwise the destination already is the counterpart and pointed-to structures are synced in place.
   `orig_is_src`: which side's cbSize limits the fields (the program's original). */
static void conv(const lay *l, const uint8_t *src, int src64, uint8_t *dst, int fresh, int orig_is_src) {
    int nf = l->n, z = -1;
    for (int i = 0; i < l->n; i++) if (l->f[i].k == 'z') { z = i; break; }
    if (z >= 0) {   /* a smaller cbSize (an older version of the structure): only the fields it covers */
        const uint8_t *o = orig_is_src ? src : dst; int o64 = orig_is_src ? src64 : !src64;
        uint32_t cb; memcpy(&cb, o + (o64 ? l->f[z].o64 : l->f[z].o32), 4);
        uint32_t full = o64 ? l->s64 : l->s32;
        if (cb < full) { nf = 0; while (nf < l->n) { const fld *f = &l->f[nf]; int sz = f->k == 'i' || f->k == 'z' || f->k == 'u' ? 4 : f->k == 'w' ? 2 : f->k == 'b' ? 1 : f->k == '@' ? (o64 ? f->sub->s64 : f->sub->s32) : (o64 ? 8 : 4); if ((o64 ? f->o64 : f->o32) + sz > cb) break; nf++; } }
    }
    for (int i = 0; i < nf; i++) {
        const fld *f = &l->f[i]; const uint8_t *s = src + (src64 ? f->o64 : f->o32); uint8_t *d = dst + (src64 ? f->o32 : f->o64);
        switch (f->k) {
        case 'i': case 'u': memcpy(d, s, 4); break;
        case 'w': memcpy(d, s, 2); break;
        case 'b': *d = *s; break;
        case 'z': if (orig_is_src) {
                uint32_t cb; memcpy(&cb, s, 4);
                uint32_t full = src64 ? l->s64 : l->s32, v;
                if (cb >= full || nf == l->n) v = src64 ? l->s32 : l->s64;
                else v = nf < l->n ? (src64 ? l->f[nf].o32 : l->f[nf].o64) : (src64 ? l->s32 : l->s64);
                memcpy(d, &v, 4);
            } break;   /* syncing back never changes the original's cbSize */
        case 'p': if (src64) { uint64_t v; memcpy(&v, s, 8); uint32_t t = (uint32_t)v;
                if (W32_HI(v)) once_log(l->name, "%s: a pointer field above 4 GB (%#llx) was cut to 32 bits", l->name, (unsigned long long)v);
                memcpy(d, &t, 4); } else { uint32_t t; memcpy(&t, s, 4); uint64_t v = W32_PX(t); memcpy(d, &v, 8); } break;
        case '@': conv(f->sub, s, src64, d, fresh, orig_is_src); break;
        case '*': {
            uint64_t sp = 0, dp = 0; if (src64) memcpy(&sp, s, 8); else { memcpy(&sp, s, 4); sp = sp ? W32_PX((uint32_t)sp) : 0; }
            if (fresh) {
                if (sp) { uint8_t *c = ar_get(src64 ? f->sub->s32 : f->sub->s64); conv(f->sub, (const uint8_t *)(uintptr_t)sp, src64, c, 1, orig_is_src); dp = (uint64_t)(uintptr_t)c; }
                if (src64) { uint32_t t = (uint32_t)dp; memcpy(d, &t, 4); } else memcpy(d, &dp, 8);
            } else {
                if (src64) { memcpy(&dp, d, 4); dp = dp ? W32_PX((uint32_t)dp) : 0; } else memcpy(&dp, d, 8);
                if (sp && dp && sp != dp) conv(f->sub, (const uint8_t *)(uintptr_t)sp, src64, (uint8_t *)(uintptr_t)dp, 0, orig_is_src);
            }
            break; }
        }
    }
}

/* ================= converted pointers in flight =================
   Each conversion is recorded with both of its pointers. A pointer that comes back across the boundary (the
   program passes the message it was given on to our default procedure, or we forward a structure the program gave
   us to its own procedure) maps to its counterpart instead of being converted again. */
typedef struct { uintptr_t p32, p64; const lay *l; int n; } rtent;
static __thread rtent g_rt[128]; static __thread int g_nrt;
static void rt_push(uintptr_t p32, uintptr_t p64, const lay *l, int n) { if (g_nrt < 128) g_rt[g_nrt++] = (rtent){p32, p64, l, n}; else once_log("rt", "too many nested conversions"); }

/* one argument converted for one call */
typedef struct { const lay *l; uint8_t *orig, *copy; int n, to64, back, rev, raw16; } cvone;
typedef struct { cvone c[4]; int n, rt0; uint32_t ar0; } cvset;
static void cv_begin(cvset *s) { s->n = 0; s->rt0 = g_nrt; s->ar0 = g_art; }
/* convert *v (a pointer in the source width) for the other width; returns 1 if it was replaced */
static int cv_ptr(cvset *s, uint64_t *v, const lay *l, int n, int to64, int back) {
    uintptr_t p = (uintptr_t)*v; if (!p || s->n >= 4) return 0;
    if (!to64 && (uint64_t)p >= 0xffffffff00000000ull) return 0;   /* a negative number, not a pointer */
    for (int i = g_nrt - 1; i >= 0; i--) {
        rtent *e = &g_rt[i];
        if ((to64 ? e->p32 : e->p64) == p) {   /* we made this pointer (or its counterpart) earlier: hand back the other */
            uint8_t *other = (uint8_t *)(to64 ? e->p64 : e->p32);
            for (int k = 0; k < e->n; k++) conv(e->l, (uint8_t *)p + k * (to64 ? e->l->s32 : e->l->s64), !to64, other + k * (to64 ? e->l->s64 : e->l->s32), 0, 0);
            s->c[s->n++] = (cvone){e->l, (uint8_t *)p, other, e->n, to64, 1, 1, 0};
            *v = (uint64_t)(uintptr_t)other; return 1;
        }
    }
    if (!l) return 0;
    uint32_t ssz = to64 ? l->s32 : l->s64, dsz = to64 ? l->s64 : l->s32;
    uint8_t *c = ar_get(dsz * (uint32_t)n);
    for (int k = 0; k < n; k++) conv(l, (uint8_t *)p + k * ssz, !to64, c + k * dsz, 1, 1);
    s->c[s->n++] = (cvone){l, (uint8_t *)p, c, n, to64, back, 0, 0};
    if (to64) rt_push(p, (uintptr_t)c, l, n); else rt_push((uintptr_t)c, p, l, n);
    *v = (uint64_t)(uintptr_t)c; return 1;
}
static void cv_end(cvset *s) {
    for (int i = s->n - 1; i >= 0; i--) {
        cvone *c = &s->c[i]; if (!c->back) continue;
        uint32_t csz = c->to64 ? c->l->s64 : c->l->s32, osz = c->to64 ? c->l->s32 : c->l->s64;
        if (c->raw16) { memcpy(c->orig, c->copy, 16); continue; }
        for (int k = 0; k < c->n; k++) conv(c->l, c->copy + k * csz, c->to64, c->orig + k * osz, 0, 0);
    }
    g_nrt = s->rt0; g_art = s->ar0;
}

/* ================= messages ================= */
enum { M_OUT = 1, M_WP = 2, M_ARR = 4, M_WPNZ = 8, M_RAW16 = 16 };
typedef struct { uint32_t lo, hi; const char *cls, *lay; int fl; } mrule;
static const mrule g_mr[] = {
    {0x01, 0x01, 0, "CREATESTRUCT", 0}, {0x81, 0x81, 0, "CREATESTRUCT", 0},
    {0x46, 0x46, 0, "WINDOWPOS", M_OUT}, {0x47, 0x47, 0, "WINDOWPOS", 0},
    {0x83, 0x83, 0, "NCCALCSIZE", M_OUT | M_WPNZ},
    {0x2b, 0x2b, 0, "DRAWITEM", 0}, {0x2c, 0x2c, 0, "MEASUREITEM", M_OUT}, {0x2d, 0x2d, 0, "DELETEITEM", 0},
    {0x39, 0x39, 0, "COMPAREITEM", 0}, {0x53, 0x53, 0, "HELPINFO", 0}, {0x4a, 0x4a, 0, "COPYDATA", 0},
    {0x87, 0x87, 0, "MSG", 0},
    {0x164, 0x164, "ComboBox", "COMBOBOXINFO", M_OUT},
    /* list view */
    {0x1005, 0x1005, "SysListView32", "LVITEM", M_OUT}, {0x104b, 0x104b, "SysListView32", "LVITEM", M_OUT},
    {0x1006, 0x1007, "SysListView32", "LVITEM", 0}, {0x104c, 0x104d, "SysListView32", "LVITEM", 0},
    {0x102b, 0x102b, "SysListView32", "LVITEM", 0}, {0x102d, 0x102d, "SysListView32", "LVITEM", M_OUT}, {0x1073, 0x1073, "SysListView32", "LVITEM", M_OUT},
    {0x102e, 0x102e, "SysListView32", "LVITEM", 0}, {0x1074, 0x1074, "SysListView32", "LVITEM", 0},
    {0x100d, 0x100d, "SysListView32", "LVFINDINFO", 0}, {0x1053, 0x1053, "SysListView32", "LVFINDINFO", 0},
    {0x1019, 0x1019, "SysListView32", "LVCOLUMN", M_OUT}, {0x105f, 0x105f, "SysListView32", "LVCOLUMN", M_OUT},
    {0x101a, 0x101b, "SysListView32", "LVCOLUMN", 0}, {0x1060, 0x1061, "SysListView32", "LVCOLUMN", 0},
    /* tree view */
    {0x1100, 0x1100, "SysTreeView32", "TVINSERTSTRUCT", 0}, {0x1132, 0x1132, "SysTreeView32", "TVINSERTSTRUCT", 0},
    {0x110c, 0x110c, "SysTreeView32", "TVITEMEX", M_OUT}, {0x113e, 0x113e, "SysTreeView32", "TVITEMEX", M_OUT},
    {0x110d, 0x110d, "SysTreeView32", "TVITEMEX", 0}, {0x113f, 0x113f, "SysTreeView32", "TVITEMEX", 0},
    {0x1111, 0x1111, "SysTreeView32", "TVHITTESTINFO", M_OUT}, {0x1115, 0x1115, "SysTreeView32", "TVSORTCB", 0},
    {0x1104, 0x1104, "SysTreeView32", "TVRECT", M_OUT | M_RAW16},
    /* ComboBoxEx: CBEM_INSERTITEMA/W, CBEM_SETITEMA/W */
    {0x401, 0x401, "ComboBoxEx32", "COMBOBOXEXITEM", 0}, {0x40b, 0x40c, "ComboBoxEx32", "COMBOBOXEXITEM", 0}, {0x405, 0x405, "ComboBoxEx32", "COMBOBOXEXITEM", 0},
    /* toolbar */
    {0x414, 0x414, "ToolbarWindow32", "TBBUTTON", M_ARR}, {0x444, 0x444, "ToolbarWindow32", "TBBUTTON", M_ARR},
    {0x415, 0x415, "ToolbarWindow32", "TBBUTTON", 0}, {0x443, 0x443, "ToolbarWindow32", "TBBUTTON", 0},
    {0x417, 0x417, "ToolbarWindow32", "TBBUTTON", M_OUT},
    {0x413, 0x413, "ToolbarWindow32", "TBADDBITMAP", 0}, {0x42e, 0x42e, "ToolbarWindow32", "TBREPLACEBITMAP", 0},
    {0x441, 0x441, "ToolbarWindow32", "TBBUTTONINFO", M_OUT}, {0x43f, 0x43f, "ToolbarWindow32", "TBBUTTONINFO", M_OUT},
    {0x442, 0x442, "ToolbarWindow32", "TBBUTTONINFO", 0}, {0x440, 0x440, "ToolbarWindow32", "TBBUTTONINFO", 0},
    /* tab control */
    {0x1305, 0x1305, "SysTabControl32", "TCITEM", M_OUT}, {0x133c, 0x133c, "SysTabControl32", "TCITEM", M_OUT},
    {0x1306, 0x1307, "SysTabControl32", "TCITEM", 0}, {0x133d, 0x133e, "SysTabControl32", "TCITEM", 0},
    /* header */
    {0x1203, 0x1203, "SysHeader32", "HDITEM", M_OUT}, {0x120b, 0x120b, "SysHeader32", "HDITEM", M_OUT},
    {0x1201, 0x1201, "SysHeader32", "HDITEM", 0}, {0x1204, 0x1204, "SysHeader32", "HDITEM", 0},
    {0x120a, 0x120a, "SysHeader32", "HDITEM", 0}, {0x120c, 0x120c, "SysHeader32", "HDITEM", 0},
    {0x1205, 0x1205, "SysHeader32", "HDLAYOUT", M_OUT},
    /* rebar */
    {0x401, 0x401, "ReBarWindow32", "REBARBANDINFO", 0}, {0x406, 0x406, "ReBarWindow32", "REBARBANDINFO", 0},
    {0x40a, 0x40b, "ReBarWindow32", "REBARBANDINFO", 0}, {0x41c, 0x41d, "ReBarWindow32", "REBARBANDINFO", M_OUT},
    /* tooltips */
    {0x404, 0x406, "tooltips_class32", "TOOLINFO", 0}, {0x408, 0x408, "tooltips_class32", "TOOLINFO", M_OUT},
    {0x409, 0x409, "tooltips_class32", "TOOLINFO", 0}, {0x40a, 0x40a, "tooltips_class32", "TTHITTESTINFO", M_OUT},
    {0x40b, 0x40b, "tooltips_class32", "TOOLINFO", M_OUT}, {0x40c, 0x40c, "tooltips_class32", "TOOLINFO", 0},
    {0x40e, 0x40f, "tooltips_class32", "TOOLINFO", M_OUT},
    {0x432, 0x434, "tooltips_class32", "TOOLINFO", 0}, {0x435, 0x435, "tooltips_class32", "TOOLINFO", M_OUT},
    {0x436, 0x436, "tooltips_class32", "TOOLINFO", 0}, {0x437, 0x437, "tooltips_class32", "TTHITTESTINFO", M_OUT},
    {0x438, 0x438, "tooltips_class32", "TOOLINFO", M_OUT}, {0x439, 0x439, "tooltips_class32", "TOOLINFO", 0},
    {0x43a, 0x43b, "tooltips_class32", "TOOLINFO", M_OUT},
};
/* WM_NOTIFY bodies: code range, sender class (0 = any) */
typedef struct { int lo, hi; const char *cls, *lay; } nrule;
static const nrule g_nr[] = {
    {-6, -2, "SysListView32", "NMITEMACTIVATE"}, {-6, -2, "msctls_statusbar32", "NMMOUSE"}, {-6, -2, "ToolbarWindow32", "NMMOUSE"},
    {-114, -114, 0, "NMITEMACTIVATE"}, {-155, -155, 0, "NMKEYDOWN"},
    {-106, -105, 0, "NMLVDISPINFO"}, {-153, -150, 0, "NMLVDISPINFO"}, {-178, -175, 0, "NMLVDISPINFO"},
    {-199, -100, 0, "NMLISTVIEW"},
    {-412, -412, 0, "NMKEYDOWN"}, {-404, -403, 0, "NMTVDISPINFO"}, {-411, -410, 0, "NMTVDISPINFO"},
    {-453, -452, 0, "NMTVDISPINFO"}, {-460, -459, 0, "NMTVDISPINFO"}, {-499, -400, 0, "NMTREEVIEW"},
    {-550, -550, 0, "NMKEYDOWN"},
    {-710, -710, 0, "NMTOOLBAR"}, {-713, -713, 0, "NMTBHOTITEM"}, {-719, -718, 0, "NMTBGETINFOTIP"},
    {-722, -722, 0, "NMUPDOWN"}, {-530, -520, 0, "NMTTDISPINFO"},
    {-399, -300, 0, "NMHEADER"},
};

static void *nfn(const char *dll, const char *name);
static int cls_of(uint64_t h, char *o, int n) {
    static WINAPI64 int (*gc)(void *, char *, int); if (!gc) gc = nfn("user32.dll", "GetClassNameA");
    o[0] = 0; return h && gc ? gc((void *)(uintptr_t)W32_PX((uint32_t)h), o, n) : 0;
}

/* The built-in control class whose procedure a native procedure is. A program superclasses the controls (VCL's
   "TToolBar" calls the toolbar's procedure for everything it does not handle itself), so the class name of the
   window does not say which messages carry which structures; the procedure does. */
static const char *const g_ctlcls[] = {"SysListView32", "SysTreeView32", "ToolbarWindow32", "SysTabControl32", "SysHeader32", "ReBarWindow32", "tooltips_class32", "ComboBox", 0};
static void *g_ctlproc[16];
static void *wp_native(uintptr_t p);
static const char *proc_class(void *nat) {
    static int done; if (!nat) return 0;
    if (!done) { WINAPI64 int (*gci)(void *, const uint16_t *, void *) = nfn("user32.dll", "GetClassInfoW");
        for (int i = 0; g_ctlcls[i] && gci; i++) { uint16_t w[40]; int k = 0; for (; g_ctlcls[i][k]; k++) w[k] = (uint8_t)g_ctlcls[i][k]; w[k] = 0;
            uint8_t wc[80] = {0}; if (gci(0, w, wc)) { void *pr; memcpy(&pr, wc + 8, 8); g_ctlproc[i] = pr; done = 1; } } }   /* again later if the classes were not registered yet */
    for (int i = 0; g_ctlcls[i]; i++) if (g_ctlproc[i] && (g_ctlproc[i] == nat || wp_native((uintptr_t)g_ctlproc[i]) == nat)) return g_ctlcls[i];
    return 0;
}
/* convert the structure parameter of message m (to64: from the program to us); cls: the control class when the
   procedure is known, else the window's class is asked */
static void msg_conv(cvset *s, int to64, uint64_t h, uint32_t m, uint64_t *wp, uint64_t *lp, const char *cls) {
    if (m == 0x41e && *wp == (to64 ? 20u : 32u)) { *wp = to64 ? 32 : 20; return; }   /* TB_BUTTONSTRUCTSIZE */
    if (!*lp) return;
    if (m == 0x4e) {   /* WM_NOTIFY: by code and the sender's class */
        int code; uint64_t from;
        if (to64) { uint32_t f32; memcpy(&f32, (uint8_t *)(uintptr_t)*lp, 4); from = f32; memcpy(&code, (uint8_t *)(uintptr_t)*lp + 8, 4); }
        else { memcpy(&from, (uint8_t *)(uintptr_t)*lp, 8); memcpy(&code, (uint8_t *)(uintptr_t)*lp + 16, 4); }
        char c[64] = ""; const char *ln = "NMRAW";
        for (size_t i = 0; i < sizeof g_nr / sizeof *g_nr; i++) if (code >= g_nr[i].lo && code <= g_nr[i].hi) {
            if (g_nr[i].cls) { if (!c[0]) cls_of(from, c, 64); if (strcasecmp(c, g_nr[i].cls)) continue; }
            ln = g_nr[i].lay; break; }
        cv_ptr(s, lp, L(ln), 1, to64, 1); return;
    }
    char c[64] = ""; int got = 0;
    if (cls) { snprintf(c, sizeof c, "%s", cls); got = 1; }
    for (size_t i = 0; i < sizeof g_mr / sizeof *g_mr; i++) {
        const mrule *r = &g_mr[i]; if (m < r->lo || m > r->hi) continue;
        if (r->cls) { if (!got) { cls_of(h, c, 64); got = 1; } if (strcasecmp(c, r->cls)) continue; }
        if ((r->fl & M_WPNZ) && !*wp) return;
        int n = (r->fl & M_ARR) ? (int)(uint32_t)*wp : 1; if (n <= 0 || n > 4096) return;
        int k = s->n; cv_ptr(s, lp, L(r->lay), n, to64, (r->fl & M_OUT) != 0);
        if ((r->fl & M_RAW16) && s->n > k && !s->c[k].rev) s->c[k].raw16 = 1;
        return;
    }
    cv_ptr(s, lp, 0, 1, to64, 1);   /* not a structure we know: a pointer we converted earlier still maps back */
}

/* ================= native window procedures handed to the program ================= */
#define NWP 64
static void *g_wpfn[NWP]; static uint32_t g_wpaddr[NWP]; static int g_nwp; static pthread_mutex_t g_wpm = PTHREAD_MUTEX_INITIALIZER;
static uint64_t msg_in(void *fn, uint32_t h, uint32_t m, uint32_t wp, uint32_t lp);
#define WP(k) NATIVE(user32, __wp##k, 4) { return msg_in(g_wpfn[k], a[0], a[1], a[2], a[3]); }
WP(0) WP(1) WP(2) WP(3) WP(4) WP(5) WP(6) WP(7) WP(8) WP(9) WP(10) WP(11) WP(12) WP(13) WP(14) WP(15)
WP(16) WP(17) WP(18) WP(19) WP(20) WP(21) WP(22) WP(23) WP(24) WP(25) WP(26) WP(27) WP(28) WP(29) WP(30) WP(31)
WP(32) WP(33) WP(34) WP(35) WP(36) WP(37) WP(38) WP(39) WP(40) WP(41) WP(42) WP(43) WP(44) WP(45) WP(46) WP(47)
WP(48) WP(49) WP(50) WP(51) WP(52) WP(53) WP(54) WP(55) WP(56) WP(57) WP(58) WP(59) WP(60) WP(61) WP(62) WP(63)
void *w32_proc(void *native) {
    if (!native) return 0;
    pthread_mutex_lock(&g_wpm);
    for (int i = 0; i < g_nwp; i++) if (g_wpfn[i] == native) { pthread_mutex_unlock(&g_wpm); return (void *)(uintptr_t)g_wpaddr[i]; }
    if (g_nwp >= NWP) { pthread_mutex_unlock(&g_wpm); fprintf(stderr, "w32: more than %d window procedures of ours\n", NWP); _exit(74); }
    char nm[16]; snprintf(nm, sizeof nm, "__wp%d", g_nwp);
    uint32_t a = pe2_native_addr("user32.dll", nm); g_wpfn[g_nwp] = native; g_wpaddr[g_nwp++] = a;
    pthread_mutex_unlock(&g_wpm); return (void *)(uintptr_t)a;
}
static void *wp_native(uintptr_t p) { p = W32_G(p); if (p >> 32) return 0; for (int i = 0; i < g_nwp; i++) if (g_wpaddr[i] == (uint32_t)p) return g_wpfn[i]; return 0; }
#ifdef __aarch64__
static int is_stub(uintptr_t p) { return p - PE2_STUBS < 16u * 16384; }   /* on arm64 a native's stub is a guest address */
#else
extern uint8_t pe2_native_tab[];
static int is_stub(uintptr_t p) { return p >= (uintptr_t)pe2_native_tab && p < (uintptr_t)pe2_native_tab + 16 * 16384; }
#endif
/* the program's code (its rewritten code, or an original address below the stub area) or one of its imports (a
   32-bit entry) */
static int is_guest(uintptr_t p) {
    static uint64_t lo, hi; if (!hi) { unsigned long sz = 0; uint8_t *t = getsectiondata(&_mh_execute_header, "__TEXT", "__text", &sz); lo = (uint64_t)(uintptr_t)t; hi = lo + sz; }
    p = W32_G(p); if (!p) return 0;
    if (p >= lo && p < hi) return is_stub(p) || pe2_is_program_code(p);   /* our own functions are the rest of the text */
    return p < 0x100000000ull;   /* original addresses and thunks the program built in its memory */
}

/* a message from the program to one of our procedures (or default procedures) */
static uint64_t msg_in(void *fn, uint32_t h, uint32_t m, uint32_t wp, uint32_t lp) {
    if (!fn) return 0;
    cvset s; cv_begin(&s); uint64_t w = W32_PX(wp), l = W32_PX(lp);
    msg_conv(&s, 1, h, m, &w, &l, proc_class(fn));
    int64_t r = ((wproc64)fn)((void *)(uintptr_t)W32_PX(h), m, w, (int64_t)l);
    cv_end(&s);
    if (W32_HI((uint64_t)r)) once_log("ret", "message %#x returned a value above 4 GB (%#llx)", m, (unsigned long long)r);
    return (uint32_t)r;
}
/* a message from us to one of the program's procedures */
int64_t w32_wcall(void *proc, void *h, uint32_t m, uint64_t wp, int64_t lp) {
    uintptr_t p = (uintptr_t)proc; void *nat = wp_native(p);
    if (nat) return ((wproc64)nat)(h, m, wp, lp);
    if (!is_guest(p)) return ((wproc64)proc)(h, m, wp, lp);
    if (!pe2_teb) { once_log("wcall-main", "message %#x for a program procedure on a thread without one", m); return 0; }
    cvset s; cv_begin(&s); uint64_t w = wp, l = (uint64_t)lp;
    msg_conv(&s, 0, (uint64_t)(uintptr_t)h, m, &w, &l, 0);
    if (W32_HI(l)) once_log("lp", "message %#x: lparam %#llx is above 4 GB", m, (unsigned long long)l);
    uint32_t a[4] = {(uint32_t)(uintptr_t)h, m, (uint32_t)w, (uint32_t)l};
    uint64_t r = pe2_callback((uint32_t)p, a, 4);
    cv_end(&s);
    return (int64_t)W32_PX((uint32_t)r);   /* an LRESULT can be a handle (WM_CTLCOLOR*) */
}
uint64_t w32_gcall(void *fn, int n, const uint64_t *args) {
    uintptr_t p = (uintptr_t)fn;
    if (!is_guest(p)) { once_log("gcall-native", "callback %#lx is not program code", (unsigned long)p); return 0; }
    if (!pe2_teb) { once_log("gcall-main", "a program callback on a thread without one"); return 0; }
    uint32_t a[16]; if (n > 16) n = 16;
    for (int i = 0; i < n; i++) { a[i] = (uint32_t)args[i]; if (W32_HI(args[i])) once_log("gcall-arg", "callback argument %d above 4 GB (%#llx)", i, (unsigned long long)args[i]); }
    /* one of our own natives (a COM method of an object we made: the stream GDI+ reads): call it directly. Through
       pe2_callback its stub ran twice, and the second IStream::Read found the stream already at its end */
    if (is_stub(W32_G(p))) { pe2_fn nf = pe2_native_at((uint32_t)W32_G(p)); if (nf) return W32_PX((uint32_t)nf(a)); }
    return W32_PX(pe2_callback((uint32_t)W32_G(p), a, (uint32_t)n));
}
/* a WH_CBT hook in the program, called with HCBT_CREATEWND: the CREATESTRUCT goes down to its 32-bit layout as for
   WM_NCCREATE, inside a 32-bit CBT_CREATEWND { lpcs, hwndInsertAfter } (MFC attaches its window object here) */
/* a 32-bit value the program stored (a COM vtable entry, say), widened to the 64-bit layer's pointer form */
uint64_t w32_px(uint32_t v) { return W32_PX(v); }
void *w32_low(const void *p, size_t n);
int64_t w32_cbtcall(void *fn, int code, void *h, uint64_t *cs) {
    uintptr_t p = (uintptr_t)fn; if (!is_guest(p) || !pe2_teb) return 0;
    cvset s; cv_begin(&s); uint64_t w = 0, l = (uint64_t)(uintptr_t)cs; msg_conv(&s, 0, (uint64_t)(uintptr_t)h, 0x81, &w, &l, 0);
    uint32_t cc[2] = {(uint32_t)l, 0}; uint32_t *lc = w32_low(cc, sizeof cc);
    uint32_t a[3] = {(uint32_t)code, (uint32_t)(uintptr_t)h, (uint32_t)(uintptr_t)lc};
    uint64_t r = pe2_callback((uint32_t)W32_G(p), a, 3); cv_end(&s); return (int64_t)(int32_t)r;
}
/* a hook given three numbers (WH_KEYBOARD: code, virtual key, key flags; Max Payne's menus read the keys its
   hook queues) */
int64_t w32_hookcall(void *fn, int code, uint64_t wp, int64_t lp) {
    uintptr_t p = (uintptr_t)fn; if (!is_guest(p) || !pe2_teb) return 0;
    uint32_t a[3] = {(uint32_t)code, (uint32_t)wp, (uint32_t)lp};
    return (int64_t)(int32_t)pe2_callback((uint32_t)W32_G(p), a, 3);
}
/* a copy below 4 GB of a buffer a callback reads (only needed when the buffer is on a stack above it) */
void *w32_low(const void *p, size_t n) {
#ifdef __aarch64__
    if ((uintptr_t)p - (uintptr_t)pe2_mem < 0x100000000ull) return (void *)p;
#else
    if ((uintptr_t)p < 0x100000000ull) return (void *)p;
#endif
    static __thread uint8_t *ring[8]; static __thread int k;
    if (n > 4096) { void *c = lo_alloc((uint32_t)n, 0); memcpy(c, p, n); once_log("low", "a %zu-byte callback buffer was copied to the heap", n); return c; }
    int i = k++ & 7; if (!ring[i]) ring[i] = lo_alloc(4096, 0);
    memcpy(ring[i], p, n); return ring[i];
}

/* ================= the generic 32-bit entry ================= */
enum { T_PLAIN, T_SX, T_M8, T_S8, T_M16, T_S16, T_PT, T_PP, T_PX };
typedef struct { const char *fn; int arg; const char *lay; int out; int cnt; } fconv;
static const fconv g_fc[] = {
    {"RegisterClassW", 0, "WNDCLASS", 0}, {"RegisterClassA", 0, "WNDCLASS", 0},
    {"RegisterClassExW", 0, "WNDCLASSEX", 0}, {"RegisterClassExA", 0, "WNDCLASSEX", 0},
    {"GetClassInfoW", 2, "WNDCLASS", 1}, {"GetClassInfoA", 2, "WNDCLASS", 1},
    {"GetClassInfoExW", 2, "WNDCLASSEX", 1}, {"GetClassInfoExA", 2, "WNDCLASSEX", 1},
    {"BeginPaint", 1, "PAINTSTRUCT", 1}, {"EndPaint", 1, "PAINTSTRUCT", 0},
    {"GetMenuItemInfoW", 3, "MENUITEMINFO", 1}, {"GetMenuItemInfoA", 3, "MENUITEMINFO", 1},
    {"SetMenuItemInfoW", 3, "MENUITEMINFO", 0}, {"SetMenuItemInfoA", 3, "MENUITEMINFO", 0},
    {"InsertMenuItemW", 3, "MENUITEMINFO", 0}, {"InsertMenuItemA", 3, "MENUITEMINFO", 0},
    {"CreateIconIndirect", 0, "ICONINFO", 0}, {"GetIconInfo", 1, "ICONINFO", 1},
    {"GetComboBoxInfo", 1, "COMBOBOXINFO", 1}, {"GetMenuBarInfo", 3, "MENUBARINFO", 1},
    {"TrackMouseEvent", 0, "TRACKMOUSEEVENT", 1}, {"_TrackMouseEvent", 0, "TRACKMOUSEEVENT", 1},
    {"CreateBrushIndirect", 0, "LOGBRUSH", 0},
    {"ImageList_DrawIndirect", 0, "IMAGELISTDRAWPARAMS", 0},
    {"GetOpenFileNameW", 0, "OPENFILENAME", 1}, {"GetOpenFileNameA", 0, "OPENFILENAME", 1},
    {"GetSaveFileNameW", 0, "OPENFILENAME", 1}, {"GetSaveFileNameA", 0, "OPENFILENAME", 1},
    {"ChooseFontW", 0, "CHOOSEFONT", 1}, {"ChooseFontA", 0, "CHOOSEFONT", 1},
    {"SHBrowseForFolderW", 0, "BROWSEINFO", 1}, {"SHBrowseForFolderA", 0, "BROWSEINFO", 1},
    {"ShellExecuteExW", 0, "SHELLEXECUTEINFO", 1}, {"ShellExecuteExA", 0, "SHELLEXECUTEINFO", 1},
    {"GdipBitmapLockBits", 4, "BITMAPDATA", 1}, {"GdipBitmapUnlockBits", 1, "BITMAPDATA", 0},
};
/* functions whose POINT argument is passed by value (two 32-bit stack slots, one 64-bit register) */
static const char *const g_ptfn[] = {"WindowFromPoint", "ChildWindowFromPoint", "ChildWindowFromPointEx", "RealChildWindowFromPoint",
    "DragDetect", "MonitorFromPoint", "PtInRect", "MenuItemFromPoint", "LBItemFromPt", "WindowFromPhysicalPoint", 0};
/* pointer-sized arrays: which argument holds the element count */
static const struct { const char *fn; int arg, cnt; } g_ppcnt[] = {{"GetKeyboardLayoutList", 1, 0}, {"MsgWaitForMultipleObjects", 1, 0},
    {"MsgWaitForMultipleObjectsEx", 1, 0}, {"ExtractIconExW", 2, 4}, {"ExtractIconExW", 3, 4}};

struct w32_conv { int np; uint8_t t[16]; int8_t cnt[16]; const lay *sl[16]; uint8_t sout[16]; int rt; };
static struct w32_conv g_cv[4096]; static int g_ncv;
static w32_desc **g_descs; static unsigned long g_ndesc;

static int ptype(const char *s, int n, int is_pt_fn) {
    char t[96]; int k = 0; for (int i = 0; i < n && k < 95; i++) t[k++] = s[i]; t[k] = 0;
    if (strchr(t, '(')) return T_PX;                                     /* a function pointer */
    int e = k; while (e > 0 && (t[e - 1] == ' ')) e--; t[e] = 0;
    int b = e; while (b > 0 && (isalnum((unsigned char)t[b - 1]) || t[b - 1] == '_')) b--;
    if (b > 0) t[b] = 0;                                                  /* drop the parameter's name */
    e = (int)strlen(t); while (e > 0 && t[e - 1] == ' ') t[--e] = 0;
    char *p = t; while (*p == ' ') p++;
    if (!strncmp(p, "const ", 6)) p += 6;
    if (strstr(p, "**") || !strcmp(p, "uint64_t *") || !strcmp(p, "int64_t *")) return T_PP;
    if (strchr(p, '*')) return T_PX;                                     /* pointers: HWND_TOPMOST and MAKEINTRESOURCE values stay what they are */
    if (!strcmp(p, "int64_t") || !strcmp(p, "intptr_t") || !strcmp(p, "long") || !strcmp(p, "ssize_t")) return T_SX;
    if (!strcmp(p, "uint64_t")) return is_pt_fn ? T_PT : T_SX;
    if (!strcmp(p, "uint8_t") || !strcmp(p, "unsigned char") || !strcmp(p, "bool")) return T_M8;
    if (!strcmp(p, "int8_t") || !strcmp(p, "char")) return T_S8;
    if (!strcmp(p, "uint16_t") || !strcmp(p, "unsigned short")) return T_M16;
    if (!strcmp(p, "int16_t") || !strcmp(p, "short")) return T_S16;
    if (!strcmp(p, "float") || !strcmp(p, "double")) { fprintf(stderr, "w32: floating-point argument not supported (%s)\n", s); return T_PLAIN; }
    if (!strcmp(p, "int") || !strcmp(p, "uint32_t") || !strcmp(p, "int32_t") || !strcmp(p, "unsigned") || !strcmp(p, "long long")) return T_PLAIN;
    return T_PX;                                                          /* a typedef'd pointer (wndproc, subp, ...) */
}
static void desc_prepare(w32_desc *d, w32_reg *r) {
    if (g_ncv >= 4096) { fprintf(stderr, "w32: too many window-layer functions\n"); _exit(74); }
    struct w32_conv *c = &g_cv[g_ncv++]; memset(c, 0, sizeof *c); memset(c->cnt, -1, sizeof c->cnt);
    d->conv = c; d->reg = r;
    int slots = 0;
    if (d->sig && d->sig[0] == '#') { c->np = atoi(d->sig + 1); slots = c->np; }
    else if (d->sig && strcmp(d->sig, "void") && d->sig[0]) {
        int ispt = 0; for (int i = 0; g_ptfn[i]; i++) if (!strcmp(d->name, g_ptfn[i])) ispt = 1;
        const char *s = d->sig, *st = s; int depth = 0;
        for (;; s++) {
            if (*s == '(') depth++; else if (*s == ')') depth--;
            if (!*s || (*s == ',' && !depth)) {
                if (c->np >= 16) { fprintf(stderr, "w32: %s has more than 16 arguments\n", d->name); break; }
                int ty = ptype(st, (int)(s - st), ispt);
                if (strstr(st, "msg64 *") && strstr(st, "msg64 *") < s) { c->sl[c->np] = L("MSG"); c->sout[c->np] = 1; }
                c->t[c->np++] = (uint8_t)ty; slots += ty == T_PT ? 2 : 1;
                if (!*s) break; st = s + 1;
            }
        }
    }
    for (size_t i = 0; i < sizeof g_fc / sizeof *g_fc; i++) if (!strcmp(g_fc[i].fn, d->name) && g_fc[i].arg < c->np) { c->sl[g_fc[i].arg] = L(g_fc[i].lay); c->sout[g_fc[i].arg] = (uint8_t)g_fc[i].out; }
    for (size_t i = 0; i < sizeof g_ppcnt / sizeof *g_ppcnt; i++) if (!strcmp(g_ppcnt[i].fn, d->name)) c->cnt[g_ppcnt[i].arg] = (int8_t)g_ppcnt[i].cnt;
    c->rt = !d->ret || !d->ret[0] ? 0 : strchr(d->ret, '*') ? 1 : !strcmp(d->ret, "void") ? 2 : !strcmp(d->ret, "uint16_t") ? 3 : !strcmp(d->ret, "int16_t") ? 4 : 0;
    d->nargs = c->np; r->argbytes = 4u * (uint32_t)slots;
    /* The argument bytes the caller's stdcall expects come from Windows, not from our parameter list: a stub written
       with no parameters (user32.m's NON/YES1: RegisterTouchWindow, ...) popped nothing, and the program's stack
       stayed 8 bytes low. SDL's SetupWindowData then returned through its window height (AssaultCube: "indirect
       branch to 0x438"). */
    int32_t want = d->sig && d->sig[0] != '#' ? pe2_api_bytes(d->dll, d->name) : -1;
    if (want >= 0 && (uint32_t)want != r->argbytes) {
        if (getenv("PE2_TRACE")) fprintf(stderr, "w32: %s!%s pops %d bytes (its parameter list has %u)\n", d->dll, d->name, want, r->argbytes);
        r->argbytes = (uint32_t)want;
    }
}
/* runs before main: the loader reads each entry's argument byte count when it starts */
__attribute__((constructor)) static void w32_prepare_all(void) {
    unsigned long sz = 0; w32_desc **t = (w32_desc **)getsectiondata(&_mh_execute_header, "__DATA", "w32desc", &sz);
    g_descs = t; g_ndesc = sz / (2 * sizeof(void *));
    for (unsigned long i = 0; i < g_ndesc; i++) if (t[2 * i]->sig) desc_prepare(t[2 * i], (w32_reg *)t[2 * i + 1]);
    /* an alias (the same function under a second DLL's name) takes the parameter list of the function it names */
    for (unsigned long i = 0; i < g_ndesc; i++) {
        w32_desc *d = t[2 * i]; if (d->sig) continue;
        for (unsigned long k = 0; k < g_ndesc; k++) { w32_desc *o = t[2 * k]; if (o->sig && o->fn == d->fn) { d->conv = o->conv; d->nargs = o->nargs; d->reg = (w32_reg *)t[2 * i + 1]; d->reg->argbytes = o->reg->argbytes; break; } }
        if (!d->conv) { fprintf(stderr, "w32: alias %s!%s has no parameter list\n", d->dll, d->name); desc_prepare(d, (w32_reg *)t[2 * i + 1]); }
    }
}

static struct { uint64_t base, size, entry, slot; char name[8]; } g_mainmod;
const w64_mod *w64_main = (const w64_mod *)&g_mainmod;
extern uint32_t pe2_exe_base;
uint8_t *w64_teb(void) { return pe2_teb; }

uint64_t w32_invoke(w32_desc *d, uint32_t *a) {
    /* the layer reads the exe's resources through this base when a program passes a null module (LoadStringA(0, ...):
       Road Rash), so it is a host pointer: on arm64 guest memory is the window at pe2_mem, not the low 4 GB */
    if (!g_mainmod.base) g_mainmod.base = (uint64_t)(uintptr_t)P(pe2_exe_base);
    const struct w32_conv *c = d->conv; uint64_t x[16] = {0}; int s = 0, need = 0;
    for (int i = 0; i < c->np; i++) {
        uint32_t v = a[s++];
        switch (c->t[i]) {
        case T_PT: x[i] = v | (uint64_t)a[s++] << 32; break;
        case T_SX: x[i] = W32_SX(v); break;
        case T_PX: case T_PP: x[i] = W32_PX(v); break;
        case T_M8: x[i] = v & 0xff; break; case T_S8: x[i] = (uint32_t)(int32_t)(int8_t)v; break;
        case T_M16: x[i] = v & 0xffff; break; case T_S16: x[i] = (uint32_t)(int32_t)(int16_t)v; break;
        default: x[i] = v; if (c->sl[i]) x[i] = W32_PX(v); break;
        }
        if (c->t[i] == T_PP || c->sl[i]) need = 1;
    }
    if (!need) goto call;
    {
        cvset cs; cv_begin(&cs); uint64_t *pp[16] = {0}; uint32_t *po[16] = {0}; int pn[16] = {0};
        for (int i = 0; i < c->np; i++) {
            if (c->sl[i] && x[i]) cv_ptr(&cs, &x[i], c->sl[i], 1, 1, c->sout[i]);
            if (c->t[i] == T_PP && x[i]) {
                int n = c->cnt[i] >= 0 ? (int)(uint32_t)x[c->cnt[i]] : 1; if (n <= 0) continue; if (n > 4096) n = 4096;
                po[i] = (uint32_t *)(uintptr_t)x[i]; pn[i] = n; pp[i] = ar_get(8u * (uint32_t)n);
                for (int k = 0; k < n; k++) pp[i][k] = W32_PX(po[i][k]);
                x[i] = (uint64_t)(uintptr_t)pp[i];
            }
        }
        uint64_t r = CALL16(d->fn, x);
        for (int i = 0; i < c->np; i++) if (po[i]) for (int k = 0; k < pn[i]; k++) {
            if (W32_HI(pp[i][k])) once_log(d->name, "%s: a returned pointer above 4 GB (%#llx)", d->name, (unsigned long long)pp[i][k]);
            po[i][k] = (uint32_t)pp[i][k]; }
        cv_end(&cs);
        x[0] = r; goto ret;
    }
call:
    x[0] = CALL16(d->fn, x);
ret:
    switch (c->rt) {
    case 1: if (W32_HI(x[0])) once_log(d->name, "%s returned a pointer above 4 GB (%#llx)", d->name, (unsigned long long)x[0]); return (uint32_t)x[0];
    case 2: return 0;
    case 3: return x[0] & 0xffff;
    case 4: return (uint32_t)(int32_t)(int16_t)x[0];
    }
    return (uint32_t)x[0];
}

/* the 64-bit entry of a window-layer function, for code here and for the layer's own calls by name */
static void *nfn(const char *dll, const char *name) {
    for (unsigned long i = 0; i < g_ndesc; i++) { w32_desc *d = g_descs[2 * i]; if (!strcmp(d->name, name) && !strcasecmp(d->dll, dll)) return d->fn; }
    return 0;
}
static WINAPI64 void *k_GlobalAlloc(uint32_t f, uint64_t n) { static pe2_fn g; if (!g) g = pe2_native_fn("kernel32.dll", "GlobalAlloc"); uint32_t a[2] = {f, (uint32_t)n}; return P(g(a)); }
static WINAPI64 void *k_GlobalLock(void *h) { static pe2_fn g; if (!g) g = pe2_native_fn("kernel32.dll", "GlobalLock"); uint32_t a[1] = {A32(h)}; return P(g(a)); }
static WINAPI64 int k_GlobalUnlock(void *h) { static pe2_fn g; if (!g) g = pe2_native_fn("kernel32.dll", "GlobalUnlock"); uint32_t a[1] = {A32(h)}; return (int)g(a); }
static WINAPI64 uint64_t k_GlobalSize(void *h) { static pe2_fn g; if (!g) g = pe2_native_fn("kernel32.dll", "GlobalSize"); uint32_t a[1] = {A32(h)}; return g ? (uint32_t)g(a) : 0; }
static WINAPI64 uint32_t k_WaitForMultipleObjects(uint32_t n, void **h, int all, uint32_t ms) {
    static pe2_fn g; if (!g) g = pe2_native_fn("kernel32.dll", "WaitForMultipleObjects");
    uint32_t hs[64]; if (n > 64) n = 64; for (uint32_t i = 0; i < n; i++) hs[i] = A32(h[i]);
    uint32_t a[4] = {n, A32(hs), (uint32_t)all, ms}; return (uint32_t)g(a);
}
void *w64_native_fn(const char *dll, const char *name) {
    void *f = nfn(dll, name); if (f) return f;
    if (!strcasecmp(dll, "kernel32.dll")) {
        if (!strcmp(name, "GlobalAlloc")) return (void *)k_GlobalAlloc;
        if (!strcmp(name, "GlobalLock")) return (void *)k_GlobalLock;
        if (!strcmp(name, "GlobalUnlock")) return (void *)k_GlobalUnlock;
        if (!strcmp(name, "GlobalSize")) return (void *)k_GlobalSize;
        if (!strcmp(name, "WaitForMultipleObjects")) return (void *)k_WaitForMultipleObjects;
    }
    fprintf(stderr, "w32: the window layer asked for %s!%s, which it does not have\n", dll, name);
    return 0;
}
int w64_hpath(const char *w, char *o, int n) { char *h = win2host(w); if (!h) return 0; snprintf(o, (size_t)n, "%s", h); free(h); return 1; }
int w64_wide(const uint16_t *w, char *o, int n) { if (!w) return 0; char *u = w2u(w); if (!u) return 0; snprintf(o, (size_t)n, "%s", u); free(u); return 1; }
void *w64_game_object(const uint32_t *c) { (void)c; return 0; }
void w64_wake(void) {}   /* waits for messages poll every few milliseconds here */

/* ================= hand-written 32-bit entries ================= */
#define NF(var, dll, name) static void *var; if (!var) var = nfn(dll, name)
NATIVE(user32, SendMessageW, 4) { NF(f, "user32.dll", "SendMessageW"); return msg_in(f, a[0], a[1], a[2], a[3]); }
NATIVE(user32, SendMessageA, 4) { NF(f, "user32.dll", "SendMessageA"); return msg_in(f, a[0], a[1], a[2], a[3]); }
NATIVE(user32, SendNotifyMessageW, 4) { NF(f, "user32.dll", "SendNotifyMessageW"); if (!f) f = nfn("user32.dll", "SendMessageW"); return msg_in(f, a[0], a[1], a[2], a[3]); }
NATIVE(user32, SendMessageTimeoutW, 7) {
    NF(f, "user32.dll", "SendMessageW"); NF(iw, "user32.dll", "IsWindow");
    if (!((WINAPI64 int (*)(void *))iw)(P(a[0]))) { set_last_error(1400); return 0; }
    uint32_t r = (uint32_t)msg_in(f, a[0], a[1], a[2], a[3]); if (a[6]) *(uint32_t *)P(a[6]) = r; return 1;
}
NATIVE(user32, SendMessageTimeoutA, 7) {
    NF(f, "user32.dll", "SendMessageA"); NF(iw, "user32.dll", "IsWindow");
    if (!((WINAPI64 int (*)(void *))iw)(P(a[0]))) { set_last_error(1400); return 0; }
    uint32_t r = (uint32_t)msg_in(f, a[0], a[1], a[2], a[3]); if (a[6]) *(uint32_t *)P(a[6]) = r; return 1;
}
static uint64_t dlgitem_send(const char *sm, uint32_t *a) {
    static WINAPI64 void *(*gi)(void *, int); if (!gi) gi = nfn("user32.dll", "GetDlgItem");
    void *h = gi(P(a[0]), (int)a[1]); if (!h) return 0;
    return msg_in(nfn("user32.dll", sm), A32(h), a[2], a[3], a[4]);
}
NATIVE(user32, SendDlgItemMessageW, 5) { return dlgitem_send("SendMessageW", a); }
NATIVE(user32, SendDlgItemMessageA, 5) { return dlgitem_send("SendMessageA", a); }
NATIVE(user32, DefWindowProcW, 4) { NF(f, "user32.dll", "DefWindowProcW"); return msg_in(f, a[0], a[1], a[2], a[3]); }
NATIVE(user32, DefWindowProcA, 4) { NF(f, "user32.dll", "DefWindowProcA"); return msg_in(f, a[0], a[1], a[2], a[3]); }
NATIVE(user32, DefDlgProcW, 4) { NF(f, "user32.dll", "DefDlgProcW"); return msg_in(f, a[0], a[1], a[2], a[3]); }
NATIVE(user32, DefDlgProcA, 4) { NF(f, "user32.dll", "DefDlgProcA"); return msg_in(f, a[0], a[1], a[2], a[3]); }
/* MDI (w64/mdi.h): the frame's default procedure also takes the client window, so it gets its own conversion */
typedef WINAPI64 int64_t (*fproc64)(void *, void *, uint32_t, uint64_t, int64_t);
static uint64_t frame_in(void *fn, uint32_t h, uint32_t c, uint32_t m, uint32_t wp, uint32_t lp) {
    if (!fn) return 0; cvset s; cv_begin(&s); uint64_t w = W32_PX(wp), l = W32_PX(lp); msg_conv(&s, 1, h, m, &w, &l, 0);
    int64_t r = ((fproc64)fn)((void *)(uintptr_t)W32_PX(h), (void *)(uintptr_t)W32_PX(c), m, w, (int64_t)l); cv_end(&s); return (uint32_t)r;
}
NATIVE(user32, DefFrameProcW, 5) { NF(f, "user32.dll", "DefFrameProcW"); return frame_in(f, a[0], a[1], a[2], a[3], a[4]); }
NATIVE(user32, DefFrameProcA, 5) { NF(f, "user32.dll", "DefFrameProcA"); return frame_in(f, a[0], a[1], a[2], a[3], a[4]); }
NATIVE(user32, DefMDIChildProcW, 4) { NF(f, "user32.dll", "DefMDIChildProcW"); return msg_in(f, a[0], a[1], a[2], a[3]); }
NATIVE(user32, DefMDIChildProcA, 4) { NF(f, "user32.dll", "DefMDIChildProcA"); return msg_in(f, a[0], a[1], a[2], a[3]); }
NATIVE(user32, TranslateMDISysAccel, 2) { return 0; }   /* Ctrl+F4 / Ctrl+F6 reach the program's own accelerators */
static uint64_t callwp(uint32_t *a, int ansi) {
    uintptr_t p = a[0]; if (!p) return 0;
    if (is_guest(p) && !wp_native(p)) return (uint32_t)pe2_callback((uint32_t)p, a + 1, 4);   /* the program's own procedure */
    void *nat = wp_native(p); if (!nat) nat = (void *)p;
    (void)ansi; return msg_in(nat, a[1], a[2], a[3], a[4]);
}
NATIVE(user32, CallWindowProcW, 5) { return callwp(a, 0); }
NATIVE(user32, CallWindowProcA, 5) { return callwp(a, 1); }

/* window and class longs: 32-bit values are zero-extended (handles and procedures sit above 2 GB), and a dialog's
   DWL_MSGRESULT / DWL_DLGPROC / DWL_USER (0, 4, 8) are 0, 8, 16 in the 64-bit layout */
static int is_dialog(uint32_t h) { char c[32]; cls_of(h, c, 32); return !strcmp(c, "#32770"); }
static int dlgidx(uint32_t h, int i) { return i >= 0 && i <= 8 && !(i & 3) && is_dialog(h) ? i * 2 : i; }
static uint64_t gwl(uint32_t *a, const char *nm) { WINAPI64 int64_t (*f)(void *, int) = nfn("user32.dll", nm); return (uint32_t)f(P(a[0]), dlgidx(a[0], (int)a[1])); }
static uint64_t swl(uint32_t *a, const char *nm) {
    WINAPI64 int64_t (*f)(void *, int, int64_t) = nfn("user32.dll", nm); int i = dlgidx(a[0], (int)a[1]);
    int64_t v = i == 0 && is_dialog(a[0]) ? (int64_t)(int32_t)a[2] : (int64_t)(uint64_t)a[2];
    return (uint32_t)f(P(a[0]), i, v);
}
NATIVE(user32, GetWindowLongW, 2) { return gwl(a, "GetWindowLongPtrW"); }
NATIVE(user32, GetWindowLongA, 2) { return gwl(a, "GetWindowLongPtrA"); }
NATIVE(user32, SetWindowLongW, 3) { return swl(a, "SetWindowLongPtrW"); }
NATIVE(user32, SetWindowLongA, 3) { return swl(a, "SetWindowLongPtrA"); }
NATIVE(user32, GetClassLongW, 2) { WINAPI64 int64_t (*f)(void *, int) = nfn("user32.dll", "GetClassLongPtrW"); return (uint32_t)f(P(a[0]), (int)a[1]); }
NATIVE(user32, GetClassLongA, 2) { WINAPI64 int64_t (*f)(void *, int) = nfn("user32.dll", "GetClassLongPtrA"); return (uint32_t)f(P(a[0]), (int)a[1]); }
NATIVE(user32, SetClassLongW, 3) { WINAPI64 int64_t (*f)(void *, int, int64_t) = nfn("user32.dll", "SetClassLongPtrW"); return (uint32_t)f(P(a[0]), (int)a[1], (int64_t)(uint64_t)a[2]); }
NATIVE(user32, SetClassLongA, 3) { WINAPI64 int64_t (*f)(void *, int, int64_t) = nfn("user32.dll", "SetClassLongPtrA"); return (uint32_t)f(P(a[0]), (int)a[1], (int64_t)(uint64_t)a[2]); }

/* GetObject: BITMAP, DIBSECTION, LOGBRUSH and EXTLOGPEN hold pointers or handles; pens, fonts and palettes do not */
static uint64_t getobj(uint32_t *a, const char *nm) {
    WINAPI64 int (*f)(void *, int, void *) = nfn("gdi32.dll", nm); WINAPI64 uint32_t (*ty)(void *) = nfn("gdi32.dll", "GetObjectType");
    void *h = P(a[0]); int n = (int)a[1]; uint8_t *out = P(a[2]); uint32_t t = ty(h); const lay *l = 0;
    if (t == 7) l = n >= L("DIBSECTION")->s32 ? L("DIBSECTION") : L("BITMAP");
    else if (t == 2) l = L("LOGBRUSH");
    else if (t == 11) l = L("EXTLOGPEN");
    if (!l) return (uint32_t)f(h, n, out);
    if (!out) { int r = f(h, 0, 0); return r == L("DIBSECTION")->s64 ? L("DIBSECTION")->s32 : r == L("BITMAP")->s64 ? L("BITMAP")->s32 : r == l->s64 ? l->s32 : (uint32_t)r; }
    uint8_t tmp[256] = {0}; int r = f(h, n >= l->s32 ? l->s64 : n, tmp);
    if (r <= 0) return (uint32_t)r;
    if (t == 7 && r < L("DIBSECTION")->s64) l = L("BITMAP");
    uint8_t full[256]; conv(l, tmp, 1, full, 1, 0); int m = n < l->s32 ? n : l->s32; memcpy(out, full, (size_t)m);
    return (uint32_t)(r >= l->s64 ? l->s32 : m);
}
NATIVE(gdi32, GetObjectW, 3) { return getobj(a, "GetObjectW"); }
NATIVE(gdi32, GetObjectA, 3) { return getobj(a, "GetObjectA"); }

/* ================= Direct3D 9 and the classic runtime's window hooks ================= */
NSView *w64_view(void *h);
void w64_client_size(void *p, int *a, int *b);
CAMetalLayer *pe2_window_layer(uint32_t h) {
    NSView *v = w64_view(P(h)); if (!v) return nil;
    __block CAMetalLayer *ly = nil;
    void (^b)(void) = ^{ if ([v.layer isKindOfClass:[CAMetalLayer class]]) { ly = (CAMetalLayer *)v.layer; return; } ly = [CAMetalLayer layer];
        [CATransaction begin]; [CATransaction setDisableActions:YES]; v.layer = ly; v.wantsLayer = YES; [CATransaction commit]; };
    if (pthread_main_np()) b(); else dispatch_sync(dispatch_get_main_queue(), b);
    return ly;
}
void pe2_window_size(uint32_t h, int *cw, int *ch) { *cw = 800; *ch = 600; if (h && w64_view(P(h))) w64_client_size(P(h), cw, ch); if (*cw <= 0) *cw = 800; if (*ch <= 0) *ch = 600; }
void pe2_set_mode(uint32_t h, int mw, int mh) { (void)h; (void)mw; (void)mh; }
void pe2_pump_events(void) {}
void pe2_autoclick_frame(uint64_t f) { (void)f; }
int pe2_autoclick_pos(int32_t *x, int32_t *y) { (void)x; (void)y; return 0; }
extern void w64_mouse_capture(int on);
void pe2_set_mouse_capture(int on) { w64_mouse_capture(on); }   /* w64/user32.m */
/* DirectInput's keyboard and mouse state (runtime/client_misc.c reads it), fed by the window layer's event pump through
   w64_input_tap (w64/user32.m). It used to stay empty here, so a DirectInput program on this layer read no keys, no
   motion and no clicks (TrackMania's menus) */
uint8_t pe2_dik[256], pe2_vk[256], pe2_mouse_btn[8], pe2_mouse_press[8];
uint32_t pe2_mouse_npress[8];   /* presses so far, per button: each DirectInput read keeps its own count of them */
int32_t pe2_mouse_dx, pe2_mouse_dy, pe2_mouse_dz;
int32_t pe2_mouse_qx, pe2_mouse_qy;   /* a test click's move (W64_CLICK), handed to the game a pixel per read by runtime/client_misc.c */
typedef struct { uint8_t scan, down; uint32_t time, seq; } w32kev;
static w32kev g_w32kb[256]; static uint32_t g_w32kh, g_w32kt, g_w32kseq;
void pe2_dik_event(uint8_t scan, int down) {
    if ((g_w32kt + 1) % 256 == g_w32kh) g_w32kh = (g_w32kh + 1) % 256;
    struct timespec ts; clock_gettime(CLOCK_UPTIME_RAW, &ts);   /* GetTickCount's clock */
    g_w32kb[g_w32kt] = (w32kev){scan, (uint8_t)down, (uint32_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000), g_w32kseq++}; g_w32kt = (g_w32kt + 1) % 256;
}
int pe2_dik_pop(uint8_t *scan, int *down, uint32_t *time, uint32_t *seq) {
    if (g_w32kh == g_w32kt) return 0;
    w32kev e = g_w32kb[g_w32kh]; g_w32kh = (g_w32kh + 1) % 256;
    *scan = e.scan; *down = e.down; *time = e.time; *seq = e.seq; return 1;
}
extern void (*w64_input_tap)(int kind, int a, int b);
static void w32_input_tap(int kind, int a, int b) {
    static int lg = -1; if (lg < 0) lg = getenv("PE2_INPUTLOG") != 0;
    if (lg && kind != 2) fprintf(stderr, "pe2: input %d %d %d\n", kind, a, b);
    if (kind == 0 && a > 0 && a < 256) { pe2_dik[a] = b ? 0x80 : 0; pe2_dik_event((uint8_t)a, b); }
    else if (kind == 1 && a >= 0 && a < 8) { pe2_mouse_btn[a] = b ? 0x80 : 0; if (b) { pe2_mouse_press[a] = 0x80; pe2_mouse_npress[a]++; } }
    else if (kind == 2) { pe2_mouse_dx += a; pe2_mouse_dy += b; }
    else if (kind == 3) pe2_mouse_dz += a;
    else if (kind == 4) { pe2_mouse_qx += a; pe2_mouse_qy += b; }
}
int pe2_mouse_queued(void) { return pe2_mouse_qx != 0 || pe2_mouse_qy != 0; }
__attribute__((constructor)) static void w32_input_init(void) { w64_input_tap = w32_input_tap; }
int pe2_mouse_captured;

/* ================= window-interface functions the 64-bit layer does not have ================= */
#define NFN(ty, var, dll, name) static __typeof__(ty) var; if (!var) var = (__typeof__(ty))nfn(dll, name)
NATIVE(user32, CharLowerBuffW, 2) { uint16_t *s = P(a[0]); for (uint32_t i = 0; i < a[1]; i++) s[i] = (uint16_t)towlower(s[i]); return a[1]; }
NATIVE(user32, CharUpperBuffW, 2) { uint16_t *s = P(a[0]); for (uint32_t i = 0; i < a[1]; i++) s[i] = (uint16_t)towupper(s[i]); return a[1]; }
NATIVE(user32, CharNextW, 1) { const uint16_t *s = P(a[0]); return *s ? a[0] + 2 : a[0]; }
NATIVE(user32, CharPrevW, 2) { return a[1] > a[0] ? a[1] - 2 : a[0]; }
/* one keyboard layout: US English */
NATIVE(user32, ActivateKeyboardLayout, 2) { return 0x04090409; }
NATIVE(user32, LoadKeyboardLayoutW, 2) { return 0x04090409; }
NATIVE(user32, GetKeyboardLayoutNameW, 1) { u2w("00000409", P(a[0]), 9); return 1; }
/* the A and Ex forms SDL 1.2 uses for its key table: the layout argument is ignored (there is one) */
NATIVE(user32, MapVirtualKeyExA, 3) { NFN(WINAPI64 uint32_t (*)(uint32_t, uint32_t), mv, "user32.dll", "MapVirtualKeyW"); return mv(a[0], a[1]); }
/* a key's name (Max Payne names its controls with it); the buffer is the program's */
NATIVE(user32, GetKeyNameTextA, 3) {   /* the window layer has the W form only (asking it for the A form gave a null function) */
    NFN(WINAPI64 int (*)(int32_t, uint16_t *, int), gk, "user32.dll", "GetKeyNameTextW");
    char *o = a[1] ? P(a[1]) : 0; int n = (int)a[2]; if (!o || n <= 0) return 0;
    uint16_t w[64]; int k = gk ? gk((int32_t)a[0], w, 64) : 0, i = 0;
    for (; i < k && i + 1 < n; i++) o[i] = (char)w[i]; o[i] = 0; return (uint32_t)i;
}
NATIVE(user32, MapVirtualKeyExW, 3) { NFN(WINAPI64 uint32_t (*)(uint32_t, uint32_t), mv, "user32.dll", "MapVirtualKeyW"); return mv(a[0], a[1]); }
NATIVE(user32, ToAsciiEx, 6) {   /* letters follow shift and caps lock in the key state, digits and space as they are */
    uint32_t vk = a[0]; const uint8_t *ks = a[2] ? P(a[2]) : 0; int up = ks && (((ks[0x10] & 0x80) != 0) ^ (ks[0x14] & 1)); char c = 0;
    if (vk >= 'A' && vk <= 'Z') c = up ? (char)vk : (char)(vk + 32); else if (vk >= '0' && vk <= '9') c = (char)vk; else if (vk == 0x20) c = ' ';
    else if (vk == 0x0d) c = '\r'; else if (vk == 0x08) c = '\b'; else if (vk == 0x09) c = '\t'; else if (vk == 0x1b) c = 0x1b;
    if (!c) return 0; *(uint16_t *)P(a[3]) = (uint8_t)c; return 1;
}
NATIVE(user32, ToAscii, 5) { uint32_t b[6] = {a[0], a[1], a[2], a[3], a[4], 0}; return n_user32_ToAsciiEx(b); }
/* not inside a message sent from another thread: there is nothing to reply to */
NATIVE(user32, ReplyMessage, 1) { return 0; }
NATIVE(user32, CreateIcon, 7) {
    NFN(WINAPI64 void *(*)(int, int, uint32_t, uint32_t, const void *), cb, "gdi32.dll", "CreateBitmap");
    NFN(WINAPI64 void *(*)(const void *), ci, "user32.dll", "CreateIconIndirect");
    int w = (int)a[1], h = (int)a[2]; uint8_t planes = (uint8_t)a[3], bpp = (uint8_t)a[4];
    void *mask = cb(w, h, 1, 1, P(a[5])), *color = cb(w, h, planes, bpp, P(a[6]));
    uint8_t ii[32] = {0}; uint32_t one = 1; memcpy(ii, &one, 4); memcpy(ii + 16, &mask, 8); memcpy(ii + 24, &color, 8);
    return A32(ci(ii));
}

/* flat scroll bars are drawn as ordinary ones */
NATIVE(comctl32, InitializeFlatSB, 1) { return 1; }
NATIVE(comctl32, UninitializeFlatSB, 1) { return 0; }
NATIVE(comctl32, FlatSB_SetScrollProp, 4) { return 1; }
NATIVE(comctl32, FlatSB_GetScrollInfo, 3) { NFN(WINAPI64 int (*)(void *, int, void *), f, "user32.dll", "GetScrollInfo"); return (uint32_t)f(P(a[0]), (int)a[1], P(a[2])); }
NATIVE(comctl32, FlatSB_SetScrollInfo, 4) { NFN(WINAPI64 int (*)(void *, int, const void *, int), f, "user32.dll", "SetScrollInfo"); return (uint32_t)f(P(a[0]), (int)a[1], P(a[2]), (int)a[3]); }
NATIVE(comctl32, FlatSB_GetScrollPos, 2) { NFN(WINAPI64 int (*)(void *, int), f, "user32.dll", "GetScrollPos"); return (uint32_t)f(P(a[0]), (int)a[1]); }
NATIVE(comctl32, FlatSB_SetScrollPos, 4) { NFN(WINAPI64 int (*)(void *, int, int, int), f, "user32.dll", "SetScrollPos"); return (uint32_t)f(P(a[0]), (int)a[1], (int)a[2], (int)a[3]); }
NATIVE(comctl32, FlatSB_ShowScrollBar, 3) { NFN(WINAPI64 int (*)(void *, int, int), f, "user32.dll", "ShowScrollBar"); return f ? (uint32_t)f(P(a[0]), (int)a[1], (int)a[2]) : 0; }
NATIVE(comctl32, ImageList_GetDragImage, 2) { return 0; }   /* no drag in progress */
/* ImageList_Read: the stream format of comctl32 ("IL" header, then the images as a BMP four cells wide, then a
   1-bit mask BMP when the list is masked), read through the program's IStream */
static int strm_read(uint32_t st, void *dst, uint32_t n) {
    uint8_t *b = n <= 4096 ? ar_get(n) : lo_alloc(n, 0); uint32_t got = 0, *rd = ar_get(4);
    uint32_t vt = *(uint32_t *)P(st), fn = ((uint32_t *)P(vt))[3]; uint32_t args[4] = {st, A32(b), n, A32(rd)};
    uint32_t hr = (uint32_t)pe2_callback(fn, args, 4); got = *rd;
    if (hr == 0 && got == n) memcpy(dst, b, n);
    if (n > 4096) lo_free(b);
    return hr == 0 && got == n;
}
/* one BMP from the stream as top-down 32-bit pixels (0xAARRGGBB); *alpha: whether the image carries alpha */
static uint32_t *strm_bmp(uint32_t st, int *w, int *h, int *alpha) {
    uint8_t fh[14], ih[40]; if (!strm_read(st, fh, 14) || fh[0] != 'B' || fh[1] != 'M' || !strm_read(st, ih, 40)) return 0;
    uint32_t isz; int32_t bw, bh; uint16_t bpp; uint32_t comp, used; memcpy(&isz, ih, 4); memcpy(&bw, ih + 4, 4); memcpy(&bh, ih + 8, 4); memcpy(&bpp, ih + 14, 2); memcpy(&comp, ih + 16, 4); memcpy(&used, ih + 32, 4);
    if (isz > 40) { uint8_t skip[256]; if (isz - 40 > sizeof skip || !strm_read(st, skip, isz - 40)) return 0; }
    if (bw <= 0 || bw > 16384 || !bh || abs(bh) > 16384 || (comp != 0 && comp != 3)) return 0;
    uint32_t np = bpp <= 8 ? (used ? used : 1u << bpp) : comp == 3 ? 3 : 0; uint8_t pal[1024] = {0};
    if (np > 256 || (np && !strm_read(st, pal, 4 * np))) return 0;
    uint32_t stride = ((uint32_t)bw * bpp + 31) / 32 * 4, H = (uint32_t)abs(bh); uint8_t *raw = malloc((size_t)stride * H);
    if (!strm_read(st, raw, stride * H)) { free(raw); return 0; }
    uint32_t *o = malloc(4 * (size_t)bw * H); *alpha = 0;
    for (uint32_t y = 0; y < H; y++) { const uint8_t *r = raw + (size_t)stride * (bh > 0 ? H - 1 - y : y); uint32_t *d = o + (size_t)y * bw;
        for (int x = 0; x < bw; x++) { uint32_t v;
            switch (bpp) {
            case 1: { int i = r[x >> 3] >> (7 - (x & 7)) & 1; v = 0xff000000u | pal[4 * i + 2] << 16 | pal[4 * i + 1] << 8 | pal[4 * i]; break; }
            case 4: { int i = (r[x >> 1] >> (x & 1 ? 0 : 4)) & 15; v = 0xff000000u | pal[4 * i + 2] << 16 | pal[4 * i + 1] << 8 | pal[4 * i]; break; }
            case 8: { int i = r[x]; v = 0xff000000u | pal[4 * i + 2] << 16 | pal[4 * i + 1] << 8 | pal[4 * i]; break; }
            case 16: { uint16_t q = (uint16_t)(r[2 * x] | r[2 * x + 1] << 8); v = 0xff000000u | ((q >> 10 & 31) * 255 / 31) << 16 | ((q >> 5 & 31) * 255 / 31) << 8 | (q & 31) * 255 / 31; break; }
            case 24: v = 0xff000000u | r[3 * x + 2] << 16 | r[3 * x + 1] << 8 | r[3 * x]; break;
            default: v = (uint32_t)r[4 * x + 3] << 24 | r[4 * x + 2] << 16 | r[4 * x + 1] << 8 | r[4 * x]; if (r[4 * x + 3]) *alpha = 1; break;
            }
            d[x] = v; } }
    free(raw); *w = bw; *h = (int)H; return o;
}
NATIVE(comctl32, ImageList_Read, 1) {
    uint8_t hd[28]; if (!strm_read(a[0], hd, 28) || hd[0] != 'I' || hd[1] != 'L') { once_log("ilread", "ImageList_Read: not an image list stream"); return 0; }
    uint16_t cur, mx, grow, cx, cy, fl; memcpy(&cur, hd + 4, 2); memcpy(&mx, hd + 6, 2); memcpy(&grow, hd + 8, 2); memcpy(&cx, hd + 10, 2); memcpy(&cy, hd + 12, 2); memcpy(&fl, hd + 20, 2);
    uint32_t bk; memcpy(&bk, hd + 16, 4);
    int w, h, al, mw = 0, mh = 0, mal; uint32_t *img = strm_bmp(a[0], &w, &h, &al), *msk = 0;
    if (!img) { once_log("ilread", "ImageList_Read: the image bitmap could not be read"); return 0; }
    if (fl & 1) { msk = strm_bmp(a[0], &mw, &mh, &mal); if (!msk) { free(img); once_log("ilread", "ImageList_Read: the mask bitmap could not be read"); return 0; } }
    NFN(WINAPI64 void *(*)(int, int, uint32_t, int, int), mk, "comctl32.dll", "ImageList_Create");
    NFN(WINAPI64 int (*)(void *, void *, void *), add, "comctl32.dll", "ImageList_Add");
    NFN(WINAPI64 void *(*)(int, int, uint32_t, uint32_t, const void *), cb, "gdi32.dll", "CreateBitmap");
    NFN(WINAPI64 int (*)(void *), del, "gdi32.dll", "DeleteObject");
    NFN(WINAPI64 uint32_t (*)(void *, uint32_t), sbk, "comctl32.dll", "ImageList_SetBkColor");
    void *l = mk(cx, cy, fl, mx ? mx : 4, grow ? grow : 4);
    if (l && cur) {
        uint32_t *strip = calloc((size_t)cx * cur * cy, 4); int sw = cx * cur;
        for (int i = 0; i < cur; i++) for (int y = 0; y < cy; y++) for (int x = 0; x < cx; x++) {
            int sx = (i % 4) * cx + x, sy = (i / 4) * cy + y; if (sx >= w || sy >= h) continue;
            uint32_t v = img[(size_t)sy * w + sx];
            if (!al) { int hide = msk && sx < mw && sy < mh && (msk[(size_t)sy * mw + sx] & 0xffffff); v = hide ? 0 : (v | 0xff000000u); }
            strip[(size_t)y * sw + i * cx + x] = v;
        }
        void *bm = cb(sw, cy, 1, 32, strip); add(l, bm, 0); del(bm); free(strip);
    }
    if (l && sbk) sbk(l, bk);
    free(img); free(msk); return A32(l);
}
NATIVE(comctl32, ImageList_Write, 2) { once_log("ilwrite", "ImageList_Write: writing image lists to streams is not supported"); return 0; }

NATIVE(comdlg32, GetFileTitleW, 3) {
    const uint16_t *p = P(a[0]); uint32_t n = wlen(p), s = n; while (s && p[s - 1] != '\\' && p[s - 1] != '/' && p[s - 1] != ':') s--;
    uint32_t k = n - s; if (!a[1]) return k + 1; if (a[2] < k + 1) return k + 1;
    memcpy(P(a[1]), p + s, 2 * k); ((uint16_t *)P(a[1]))[k] = 0; return 0;
}
static uint32_t g_dlgerr;
NATIVE(comdlg32, CommDlgExtendedError, 0) { return g_dlgerr; }
/* the modeless Find and Replace dialogs are not available: creation fails (CDERR_INITIALIZATION) */
NATIVE(comdlg32, FindTextW, 1) { once_log("find", "FindText: the Find dialog is not available"); g_dlgerr = 2; return 0; }
NATIVE(comdlg32, ReplaceTextW, 1) { once_log("find", "ReplaceText: the Replace dialog is not available"); g_dlgerr = 2; return 0; }

/* ---------------- gdi32 ---------------- */
static void polyline(uint32_t dc, const int32_t *p, int n) { NFN(WINAPI64 int (*)(void *, const int32_t *, int), f, "gdi32.dll", "Polyline"); if (n > 1) f(P(dc), p, n); }
static void polygon(uint32_t dc, const int32_t *p, int n) { NFN(WINAPI64 int (*)(void *, const int32_t *, int), f, "gdi32.dll", "Polygon"); if (n > 2) f(P(dc), p, n); }
static void moveto(uint32_t dc, int x, int y) { NFN(WINAPI64 int (*)(void *, int, int, void *), f, "gdi32.dll", "MoveToEx"); f(P(dc), x, y, 0); }
static void lineto(uint32_t dc, int x, int y) { NFN(WINAPI64 int (*)(void *, int, int), f, "gdi32.dll", "LineTo"); f(P(dc), x, y); }
static void curpos(uint32_t dc, int32_t *x, int32_t *y) { NFN(WINAPI64 int (*)(void *, int32_t *), f, "gdi32.dll", "GetCurrentPositionEx"); int32_t p[2] = {0, 0}; if (f) f(P(dc), p); *x = p[0]; *y = p[1]; }
/* points of an elliptical arc in the box, counterclockwise from the start radial to the end radial (GDI's default) */
static int arcpts(int32_t *o, int max, const uint32_t *b, int center) {
    double l = (int32_t)b[0], t = (int32_t)b[1], r = (int32_t)b[2], bt = (int32_t)b[3], cx = (l + r) / 2, cy = (t + bt) / 2, rx = (r - l) / 2, ry = (bt - t) / 2;
    double a0 = atan2(-((int32_t)b[5] - cy), (int32_t)b[4] - cx), a1 = atan2(-((int32_t)b[7] - cy), (int32_t)b[6] - cx);
    if (a1 <= a0) a1 += 2 * M_PI;
    int n = 0; if (center) { o[n++] = (int32_t)lround(cx); o[n++] = (int32_t)lround(cy); }
    int steps = (int)fmax(8, fmin(max / 2 - 2, (a1 - a0) * fmax(rx, ry) / 3));
    for (int i = 0; i <= steps; i++) { double q = a0 + (a1 - a0) * i / steps; o[n++] = (int32_t)lround(cx + rx * cos(q)); o[n++] = (int32_t)lround(cy - ry * sin(q)); }
    return n / 2;
}
NATIVE(gdi32, Arc, 9) { int32_t p[1024]; int n = arcpts(p, 1024, a + 1, 0); polyline(a[0], p, n); return 1; }
NATIVE(gdi32, ArcTo, 9) { int32_t p[1024]; int n = arcpts(p, 1024, a + 1, 0); lineto(a[0], p[0], p[1]); polyline(a[0], p, n); moveto(a[0], p[2 * n - 2], p[2 * n - 1]); return 1; }
NATIVE(gdi32, Pie, 9) { int32_t p[1028]; int n = arcpts(p, 1024, a + 1, 1); polygon(a[0], p, n); return 1; }
NATIVE(gdi32, Chord, 9) { int32_t p[1024]; int n = arcpts(p, 1024, a + 1, 0); polygon(a[0], p, n); return 1; }
NATIVE(gdi32, AngleArc, 6) {
    float s, w; memcpy(&s, &a[4], 4); memcpy(&w, &a[5], 4); int x = (int)a[1], y = (int)a[2]; double r = a[3];
    int32_t p[1024]; int n = 0, steps = (int)fmax(8, fmin(500, fabs(w) * r / 60));
    for (int i = 0; i <= steps; i++) { double q = (s + w * i / steps) * M_PI / 180; p[n++] = (int32_t)lround(x + r * cos(q)); p[n++] = (int32_t)lround(y - r * sin(q)); }
    lineto(a[0], p[0], p[1]); polyline(a[0], p, n / 2); moveto(a[0], p[n - 2], p[n - 1]); return 1;
}
static int bez(int32_t *o, int max, const int32_t *p, int n) {   /* cubic segments flattened, 16 steps each */
    int k = 0; if (n < 1) return 0; o[k++] = p[0]; o[k++] = p[1];
    for (int i = 0; i + 3 < n + 0 && 2 * (i + 3) < 2 * n; i += 3) for (int s = 1; s <= 16 && k + 2 <= max; s++) {
        double t = s / 16.0, u = 1 - t, b0 = u * u * u, b1 = 3 * u * u * t, b2 = 3 * u * t * t, b3 = t * t * t;
        o[k++] = (int32_t)lround(b0 * p[2 * i] + b1 * p[2 * i + 2] + b2 * p[2 * i + 4] + b3 * p[2 * i + 6]);
        o[k++] = (int32_t)lround(b0 * p[2 * i + 1] + b1 * p[2 * i + 3] + b2 * p[2 * i + 5] + b3 * p[2 * i + 7]);
    }
    return k / 2;
}
NATIVE(gdi32, PolyBezier, 3) { int n = (int)a[2]; if (n < 4 || (n - 1) % 3) return 0; int32_t *o = lo_alloc((uint32_t)(n / 3 * 16 + 2) * 8, 0); int k = bez(o, (n / 3 * 16 + 2) * 2, P(a[1]), n); polyline(a[0], o, k); lo_free(o); return 1; }
NATIVE(gdi32, PolyBezierTo, 3) {
    int n = (int)a[2]; if (n < 3 || n % 3) return 0; int32_t *q = lo_alloc((uint32_t)(n + 1) * 8, 0); curpos(a[0], &q[0], &q[1]); memcpy(q + 2, P(a[1]), (size_t)n * 8);
    int32_t *o = lo_alloc((uint32_t)(n / 3 * 16 + 2) * 8, 0); int k = bez(o, (n / 3 * 16 + 2) * 2, q, n + 1); polyline(a[0], o, k); moveto(a[0], q[2 * n], q[2 * n + 1]); lo_free(o); lo_free(q); return 1;
}
NATIVE(gdi32, LineDDA, 6) {   /* each point of the line except the last, to the program's callback */
    int x0 = (int)a[0], y0 = (int)a[1], x1 = (int)a[2], y1 = (int)a[3], dx = abs(x1 - x0), dy = -abs(y1 - y0), sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1, e = dx + dy;
    while (x0 != x1 || y0 != y1) { uint32_t ar[3] = {(uint32_t)x0, (uint32_t)y0, a[5]}; pe2_callback(a[4], ar, 3); int e2 = 2 * e; if (e2 >= dy) { e += dy; x0 += sx; } if (e2 <= dx) { e += dx; y0 += sy; } }
    return 1;
}
NATIVE(gdi32, MaskBlt, 12) {
    if (!a[8]) { NFN(WINAPI64 int (*)(void *, int, int, int, int, void *, int, int, uint32_t), bb, "gdi32.dll", "BitBlt"); return (uint32_t)bb(P(a[0]), (int)a[1], (int)a[2], (int)a[3], (int)a[4], P(a[5]), (int)a[6], (int)a[7], a[11] & 0xffffff); }
    once_log("maskblt", "MaskBlt with a mask is not supported"); return 0;
}
NATIVE(gdi32, ExtFloodFill, 5) { once_log("flood", "ExtFloodFill is not supported"); return 0; }
NATIVE(gdi32, FrameRgn, 5) {
    NFN(WINAPI64 int (*)(void *, int32_t *), gb, "gdi32.dll", "GetRgnBox"); NFN(WINAPI64 int (*)(void *, const int32_t *, void *), fr, "user32.dll", "FrameRect");
    int32_t r[4]; int k = gb(P(a[1]), r); if (!k) return 0; if (k == 3) once_log("framergn", "FrameRgn: a complex region is framed by its bounding box");
    for (int i = 0; i < (int)a[3] || i < (int)a[4]; i++) { int32_t q[4] = {r[0] + i, r[1] + i, r[2] - i, r[3] - i}; if (q[2] <= q[0] || q[3] <= q[1]) break; fr(P(a[0]), q, P(a[2])); if (i + 1 >= (int)a[3] && i + 1 >= (int)a[4]) break; }
    return 1;
}
NATIVE(gdi32, GetBrushOrgEx, 2) { if (a[1]) memset(P(a[1]), 0, 8); return 1; }
NATIVE(gdi32, UnrealizeObject, 1) { return 1; }
NATIVE(gdi32, SetGraphicsMode, 2) { return a[1] == 1 ? 1 : 0; }   /* only GM_COMPATIBLE: world transforms are not available */
NATIVE(gdi32, SetWorldTransform, 2) { return 0; }
NATIVE(gdi32, EnumFontsW, 4) {
    NFN(WINAPI64 int (*)(void *, void *, void *, int64_t, uint32_t), ef, "gdi32.dll", "EnumFontFamiliesExW");
    uint8_t lf[92] = {0}; lf[23] = 1; if (a[1]) { const uint16_t *f = P(a[1]); for (int i = 0; i < 31 && f[i]; i++) memcpy(lf + 28 + 2 * i, &f[i], 2); }
    return (uint32_t)ef(P(a[0]), lf, P(a[2]), (int64_t)(int32_t)a[3], 0);
}
/* palettes: real objects with their entries; the display is true colour, so realizing maps nothing */
typedef struct { int kind; uint32_t n; uint8_t e[256][4]; } gpal;
#define PAL_KIND 77
static gpal *pal_of(uint32_t h) { gpal *p = P(h); return h > 0x10000 && p->kind == PAL_KIND ? p : 0; }
static gpal *pal_new(uint32_t n) { gpal *p = lo_alloc(sizeof *p, 1); p->kind = PAL_KIND; p->n = n > 256 ? 256 : n; return p; }
NATIVE(gdi32, CreatePalette, 1) { const uint16_t *lp = P(a[0]); gpal *p = pal_new(lp[1]); memcpy(p->e, lp + 2, 4 * p->n); return A32(p); }
NATIVE(gdi32, CreateHalftonePalette, 1) {
    gpal *p = pal_new(256); int k = 0;
    for (int r = 0; r < 6; r++) for (int g = 0; g < 6; g++) for (int b = 0; b < 6; b++) { p->e[k][0] = (uint8_t)(r * 51); p->e[k][1] = (uint8_t)(g * 51); p->e[k][2] = (uint8_t)(b * 51); k++; }
    for (; k < 256; k++) { uint8_t v = (uint8_t)((k - 216) * 255 / 39); p->e[k][0] = p->e[k][1] = p->e[k][2] = v; }
    return A32(p);
}
NATIVE(gdi32, GetPaletteEntries, 4) { gpal *p = pal_of(a[0]); if (!p) return 0; if (!a[3]) return p->n; uint32_t s = a[1], n = a[2]; if (s >= p->n) return 0; if (s + n > p->n) n = p->n - s; memcpy(P(a[3]), p->e[s], 4 * n); return n; }
NATIVE(gdi32, SetPaletteEntries, 4) { gpal *p = pal_of(a[0]); if (!p) return 0; uint32_t s = a[1], n = a[2]; if (s >= p->n) return 0; if (s + n > p->n) n = p->n - s; memcpy(p->e[s], P(a[3]), 4 * n); return n; }
NATIVE(gdi32, ResizePalette, 2) { gpal *p = pal_of(a[0]); if (!p || a[1] > 256) return 0; if (a[1] > p->n) memset(p->e[p->n], 0, 4 * (a[1] - p->n)); p->n = a[1]; return 1; }
NATIVE(gdi32, GetNearestPaletteIndex, 2) {
    gpal *p = pal_of(a[0]); if (!p || !p->n) return 0xffffffffu; uint32_t c = a[1], best = 0; int bd = 1 << 30;
    for (uint32_t i = 0; i < p->n; i++) { int dr = p->e[i][0] - (int)(c & 255), dg = p->e[i][1] - (int)(c >> 8 & 255), db = p->e[i][2] - (int)(c >> 16 & 255), d = dr * dr + dg * dg + db * db; if (d < bd) { bd = d; best = i; } }
    return best;
}
static struct { uint32_t dc, pal; } g_dcpal[256];
NATIVE(gdi32, SelectPalette, 3) {
    static uint32_t def; if (!def) { gpal *d = pal_new(20); def = A32(d); }   /* the default palette: the 20 static colours' slots */
    int f = -1; for (int i = 0; i < 256; i++) { if (g_dcpal[i].dc == a[0]) { uint32_t o = g_dcpal[i].pal; g_dcpal[i].pal = a[1]; return o; } if (!g_dcpal[i].dc && f < 0) f = i; }
    if (f >= 0) { g_dcpal[f].dc = a[0]; g_dcpal[f].pal = a[1]; }
    return def;
}
NATIVE(gdi32, RealizePalette, 1) { return 0; }
NATIVE(gdi32, GetSystemPaletteEntries, 4) { return 0; }   /* not a palette device */
/* metafiles and printing are not available: each call fails */
#define NOMF(n, k) NATIVE(gdi32, n, k) { once_log(#n, #n ": metafiles and printing are not supported"); return 0; }
NOMF(CopyEnhMetaFileW, 2) NOMF(GetEnhMetaFileBits, 3) NOMF(GetEnhMetaFileDescriptionW, 3) NOMF(GetEnhMetaFileHeader, 3)
NOMF(GetEnhMetaFilePaletteEntries, 3) NOMF(GetWinMetaFileBits, 5) NOMF(PlayEnhMetaFile, 3) NOMF(SetEnhMetaFileBits, 2) NOMF(SetWinMetaFileBits, 4)
NOMF(StartPage, 1) NOMF(EndPage, 1) NOMF(EndDoc, 1)
NATIVE(gdi32, DeleteEnhMetaFile, 1) { return 0; }
NATIVE(gdi32, StartDocW, 2) { once_log("StartDocW", "StartDoc: printing is not supported"); return 0xffffffffu; }

/* ---------------- shell32 ---------------- */
/* An item list here holds one item: a marker and the Windows path. */
static uint32_t pidl_new(const uint16_t *path) {
    uint32_t n = wlen(path); uint16_t cb = (uint16_t)(2 + 4 + 2 * (n + 1)); uint8_t *p = lo_alloc(cb + 2u, 1);
    memcpy(p, &cb, 2); memcpy(p + 2, "DSY1", 4); memcpy(p + 6, path, 2 * n); return A32(p);
}
NATIVE(shell32, SHGetPathFromIDListW, 2) {
    const uint8_t *p = P(a[0]); if (!p || memcmp(p + 2, "DSY1", 4)) { if (a[1]) *(uint16_t *)P(a[1]) = 0; return 0; }
    uint16_t cb; memcpy(&cb, p, 2); uint32_t n = (cb - 6u) / 2; memcpy(P(a[1]), p + 6, 2 * n); return 1;
}
NATIVE(shell32, SHGetSpecialFolderLocation, 3) {
    pe2_fn f = pe2_native_fn("shell32.dll", "SHGetFolderPathW"); uint16_t *b = lo_alloc(1040, 1);
    uint32_t ar[5] = {a[0], a[1], 0, 0, A32(b)}; uint32_t r = f ? (uint32_t)f(ar) : 0x80004005u;
    if (r) { lo_free(b); *(uint32_t *)P(a[2]) = 0; return r; }
    *(uint32_t *)P(a[2]) = pidl_new(b); lo_free(b); return 0;
}
NATIVE(shell32, ILFree, 1) { if (a[0]) lo_free(P(a[0])); return 0; }
/* IMalloc on the task allocator */
COM(IMalloc, QueryInterface, 3) { *(uint32_t *)P(a[2]) = a[0]; return 0; }
COM(IMalloc, AddRef, 1) { return 1; }
COM(IMalloc, Release, 1) { return 1; }
COM(IMalloc, Alloc, 2) { return A32(lo_alloc(a[1] ? a[1] : 1, 0)); }
COM(IMalloc, Realloc, 3) { return A32(lo_realloc(P(a[1]), a[2] ? a[2] : 1, 0)); }
COM(IMalloc, Free, 2) { if (a[1]) lo_free(P(a[1])); return 0; }
COM(IMalloc, GetSize, 2) { return a[1] ? lo_size(P(a[1])) : 0xffffffffu; }
COM(IMalloc, DidAlloc, 2) { return 0xffffffffu; }
COM(IMalloc, HeapMinimize, 1) { return 0; }
NATIVE(shell32, SHGetMalloc, 1) {
    static uint32_t obj; if (!obj) { static const char *const m[] = {"QueryInterface", "AddRef", "Release", "Alloc", "Realloc", "Free", "GetSize", "DidAlloc", "HeapMinimize"}; obj = A32(com_new(com_vtable("IMalloc", m, 9), 8)); }
    *(uint32_t *)P(a[0]) = obj; return 0;
}
/* SHBrowseForFolder: the Mac folder chooser */
NATIVE(shell32, SHBrowseForFolderW, 1) {
    const uint8_t *bi = P(a[0]); uint32_t title, disp; memcpy(&disp, bi + 8, 4); memcpy(&title, bi + 12, 4);
    NSString *t = title ? [NSString stringWithCharacters:P(title) length:wlen(P(title))] : nil;
    __block NSString *path = nil;
    dispatch_sync(dispatch_get_main_queue(), ^{ @autoreleasepool {
        NSOpenPanel *p = [NSOpenPanel openPanel]; p.canChooseDirectories = YES; p.canChooseFiles = NO; p.allowsMultipleSelection = NO; if (t) p.message = t;
        if ([p runModal] == NSModalResponseOK) path = [p.URL.path copy]; } });
    if (!path) return 0;
    /* the Mac path as the program sees it: below the C: drive if it is inside it, else through the root */
    const char *u = path.UTF8String; size_t rl = strlen(pe2_root); char win[1100];
    if (!strncmp(u, pe2_root, rl) && (u[rl] == '/' || !u[rl])) snprintf(win, sizeof win, "C:%s", u + rl); else snprintf(win, sizeof win, "Z:%s", u);
    for (char *c = win; *c; c++) if (*c == '/') *c = '\\';
    if (win[2] == 0) strcat(win, "\\");
    uint16_t w[1100]; u2w(win, w, 1100);
    if (disp) { const uint16_t *s = w + wlen(w); while (s > w && s[-1] != '\\') s--; u2w("", P(disp), 1); memcpy(P(disp), s, 2 * (wlen(s) + 1)); }
    return pidl_new(w);
}
NATIVE(shell32, ShellExecuteExW, 1) {
    /* the same structure with narrow strings for the A version */
    uint32_t *s = P(a[0]); uint32_t t[15]; memcpy(t, s, 60); char *str[5] = {0};
    for (int i = 0; i < 5; i++) if (s[3 + i] && s[3 + i] > 0xffff) { char *u = w2u(P(s[3 + i])); str[i] = lo_strdup(u); free(u); t[3 + i] = A32(str[i]); }
    pe2_fn f = pe2_native_fn("shell32.dll", "ShellExecuteExA"); uint32_t ar[1] = {A32(t)}; uint32_t r = f ? (uint32_t)f(ar) : 0;
    s[8] = t[8]; s[14] = t[14];
    for (int i = 0; i < 5; i++) if (str[i]) lo_free(str[i]);
    return r;
}
NATIVE(shell32, Shell_NotifyIconW, 2) { once_log("tray", "Shell_NotifyIcon: there is no notification area"); return 0; }
NATIVE(shell32, SHAppBarMessage, 2) {
    uint8_t *d = P(a[1]);
    if (a[0] == 5 && d) {   /* ABM_GETTASKBARPOS: the Dock's strip along the bottom of the screen */
        CGSize sc = w64_screen(); uint32_t edge = 3; int32_t r[4] = {0, (int32_t)sc.height - 40, (int32_t)sc.width, (int32_t)sc.height};
        memcpy(d + 12, &edge, 4); memcpy(d + 16, r, 16); return 1; }
    return 0;
}
NATIVE(shell32, SHAddToRecentDocs, 2) { return 0; }
NATIVE(shell32, SHChangeNotify, 4) { return 0; }
/* files are not dropped onto windows here, so there is never a drop to read */
NATIVE(shell32, DragAcceptFiles, 2) { return 0; }
NATIVE(shell32, DragFinish, 1) { return 0; }
NATIVE(shell32, DragQueryFileW, 4) { return 0; }
NATIVE(shell32, DragQueryPoint, 2) { if (a[1]) memset(P(a[1]), 0, 8); return 0; }

/* ---------------- functions programs load late (delay-load imports, GetProcAddress) ---------------- */
/* DPI: one 96-dpi, DPI-unaware context */
NATIVE(user32, GetSystemMetricsForDpi, 2) { NFN(WINAPI64 int (*)(int), f, "user32.dll", "GetSystemMetrics"); return (uint32_t)f((int)a[0]); }
NATIVE(user32, SystemParametersInfoForDpi, 5) { pe2_fn f = pe2_native_fn("user32.dll", "SystemParametersInfoW"); return f ? f(a) : 0; }
NATIVE(user32, AdjustWindowRectExForDpi, 5) { pe2_fn f = pe2_native_fn("user32.dll", "AdjustWindowRectEx"); return f ? f(a) : 0; }
NATIVE(user32, AreDpiAwarenessContextsEqual, 2) { return a[0] == a[1]; }
NATIVE(user32, GetWindowDpiAwarenessContext, 1) { return 0xffffffffu; }   /* DPI_AWARENESS_CONTEXT_UNAWARE */
NATIVE(user32, GetThreadDpiAwarenessContext, 0) { return 0xffffffffu; }
NATIVE(user32, SetThreadDpiAwarenessContext, 1) { return 0xffffffffu; }   /* the previous context: unaware */
NATIVE(user32, PhysicalToLogicalPoint, 2) { return 1; }                  /* physical and logical are the same at 96 dpi */
NATIVE(user32, LogicalToPhysicalPoint, 2) { return 1; }
/* touch gestures never arrive */
NATIVE(user32, SetGestureConfig, 5) { set_last_error(120); return 0; }
NATIVE(user32, GetGestureInfo, 2) { set_last_error(6); return 0; }
NATIVE(user32, CloseGestureInfoHandle, 1) { set_last_error(6); return 0; }
NATIVE(shcore, GetDpiForMonitor, 4) { if (a[2]) *(uint32_t *)P(a[2]) = 96; if (a[3]) *(uint32_t *)P(a[3]) = 96; return 0; }
NATIVE(shcore, GetProcessDpiAwareness, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return 0; }
NATIVE(shcore, SetProcessDpiAwareness, 1) { return 0x80070005; }   /* E_ACCESSDENIED: already set (unaware) */
NATIVE(shcore, GetScaleFactorForMonitor, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 100; return 0; }
/* visual styles are off: no theme opens, so programs draw the classic look; buffered painting draws straight to
   the target DC */
NATIVE(uxtheme, IsThemeActive, 0) { return 0; }
NATIVE(uxtheme, IsAppThemed, 0) { return 0; }
NATIVE(uxtheme, IsCompositionActive, 0) { return 0; }
NATIVE(uxtheme, OpenThemeData, 2) { set_last_error(1168); return 0; }
NATIVE(uxtheme, OpenThemeDataForDpi, 3) { set_last_error(1168); return 0; }
NATIVE(uxtheme, OpenThemeDataEx, 3) { set_last_error(1168); return 0; }
NATIVE(uxtheme, CloseThemeData, 1) { return 0; }
NATIVE(uxtheme, SetWindowTheme, 3) { return 0; }
NATIVE(uxtheme, GetWindowTheme, 1) { return 0; }
NATIVE(uxtheme, DrawThemeTextEx, 9) { return 0x80070006; }   /* E_HANDLE: there is no theme */
NATIVE(uxtheme, BufferedPaintInit, 0) { return 0; }
NATIVE(uxtheme, BufferedPaintUnInit, 0) { return 0; }
NATIVE(uxtheme, BeginBufferedPaint, 5) { if (a[4]) *(uint32_t *)P(a[4]) = a[0]; return a[0] ? 0x7b0f0000u | (a[0] & 0xffff) : 0; }
NATIVE(uxtheme, EndBufferedPaint, 2) { return 0; }
NATIVE(uxtheme, BufferedPaintSetAlpha, 3) { return 0; }
NATIVE(uxtheme, BufferedPaintClear, 2) { return 0; }
NATIVE(uxtheme, BeginBufferedAnimation, 8) { return 0; }   /* no animation: the caller paints directly */
NATIVE(uxtheme, EndBufferedAnimation, 2) { return 0; }
NATIVE(uxtheme, BufferedPaintRenderAnimation, 2) { return 0; }
NATIVE(uxtheme, BufferedPaintStopAllAnimations, 1) { return 0; }
/* no input method editor */
NATIVE(imm32, ImmGetContext, 1) { return 0; }
NATIVE(imm32, ImmReleaseContext, 2) { return 1; }
NATIVE(imm32, ImmIsIME, 1) { return 0; }
NATIVE(imm32, ImmAssociateContext, 2) { return 0; }
NATIVE(imm32, ImmAssociateContextEx, 3) { return 1; }
NATIVE(imm32, ImmGetConversionStatus, 3) { return 0; }
NATIVE(imm32, ImmSetConversionStatus, 3) { return 0; }
NATIVE(imm32, ImmGetOpenStatus, 1) { return 0; }
NATIVE(imm32, ImmSetOpenStatus, 2) { return 0; }
NATIVE(imm32, ImmSetCompositionWindow, 2) { return 0; }
NATIVE(imm32, ImmSetCompositionFontW, 2) { return 0; }
NATIVE(imm32, ImmGetCompositionStringW, 4) { return 0; }
NATIVE(user32, CharPrevExA, 4) { return a[2] > a[1] ? a[2] - 1 : a[1]; }   /* single-byte code pages only */
NATIVE(imm32, ImmEscapeW, 4) { return 0; }
NATIVE(imm32, ImmNotifyIME, 4) { return 0; }
NATIVE(imm32, ImmSetCandidateWindow, 2) { return 0; }
NATIVE(imm32, ImmSetCompositionStringW, 6) { return 0; }

/* SHGetFileInfo(SHGFI_SYSICONINDEX) returns the system image list as its result, and programs hand that straight to a
   list view (7-Zip's file manager crashed reading through the 1 it got). One empty list per size, made once. */
uint32_t pe2_sys_imagelist(int small) {
    static void *l[2]; NFN(WINAPI64 void *(*)(int, int, uint32_t, int, int), mk, "comctl32.dll", "ImageList_Create");
    int s = small ? 16 : 32; if (!l[!!small] && mk) l[!!small] = mk(s, s, 0x21, 4, 4);   /* ILC_COLOR32 | ILC_MASK */
    return (uint32_t)(uintptr_t)l[!!small];
}
