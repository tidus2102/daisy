/* The C runtime for 32-bit programs that do not ship their own: msvcrt, msvcr70-120, ucrtbase and the api-ms-win-crt
 * family all resolve here (runtime/loader.c maps the names). A program that ships its own msvcr*.dll keeps it.
 * C++ exception handling, setjmp/longjmp and RTTI come from Microsoft's own vcruntime140.dll, which the build adds to
 * such a program and rewrites like the program's other libraries; the loader falls back to it for those names.
 *
 * Windows rules kept here: wchar_t is 16-bit, long is 32-bit, printf's %s in a wide function is wide (legacy) unless
 * the program asks for the ISO rules, text-mode reads turn CR LF into LF, CLOCKS_PER_SEC is 1000, rand() is
 * Microsoft's generator, and every pointer the program sees is below 4 GB (the low heap).
 */
#include "pe2.h"
#include "w32heap.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>
#include <wctype.h>

typedef uint16_t wc;
/* a native under a name that is not a C identifier (C++ names, data) */
#define PE2_REGN(dll, id, str, bytes, fl)                                                                        \
    static uint64_t n_##dll##_##id(uint32_t *a);                                                                 \
    __attribute__((used, section("__DATA,pe2nat"))) static const pe2_native r_##dll##_##id =                     \
        {#dll ".dll", str, n_##dll##_##id, bytes, 0, fl};                                                        \
    static uint64_t n_##dll##_##id(uint32_t *a)
#define CRT(nm) CDECL(msvcrt, nm)
#define CRTN(id, str) PE2_REGN(msvcrt, id, str, 0, 0)
#define THISCALL(id, str, n) PE2_REGN(msvcrt, id, str, 4 * (n), 0)   /* this in ecx, callee pops the rest */
#define DATA(id, str) PE2_REGN(msvcrt, id, str, 0, PE2_DATA)         /* the loader takes the address it returns */
#define CRT_ST0(nm) PE2_REG(msvcrt, nm, 0, 0, PE2_ST0)                /* argument on the x87 stack (_CI*, _ftol) */
#define CRT_ST01(nm) PE2_REG(msvcrt, nm, 0, 0, PE2_ST0 | PE2_ST1)
#define CRT_SSE(nm) PE2_REG(msvcrt, nm, 0, 0, PE2_SSE)                /* arguments and result in xmm0/xmm1 */

#define S(i) ((char *)P(a[i]))
#define WS(i) ((wc *)P(a[i]))
static double D(const uint32_t *a, int i) { double d; memcpy(&d, a + i, 8); return d; }
static float F(uint32_t v) { float f; memcpy(&f, &v, 4); return f; }
static int64_t I64(const uint32_t *a, int i) { return (int64_t)((uint64_t)a[i] | (uint64_t)a[i + 1] << 32); }
static uint64_t RD(double d) { return ret_double(d); }
static double xst(int second) { double d; memcpy(&d, pe2_teb + (second ? TEB_ARG1 : TEB_ARG0), 8); return d; }
static uint64_t RSSE(double d) { memcpy(pe2_teb + TEB_FRET, &d, 8); return 0; }
static uint32_t k32(const char *n, int c, const uint32_t *args) {
    pe2_fn f = pe2_native_fn("kernel32.dll", n); if (!f) { fprintf(stderr, "crt: kernel32 %s missing\n", n); return 0; }
    uint32_t b[8] = {0}; memcpy(b, args, 4 * c); return (uint32_t)f(b);
}
#define K32(n, ...) k32(n, sizeof((uint32_t[]){__VA_ARGS__}) / 4, (uint32_t[]){__VA_ARGS__})
static char *lodup(const char *s) { return lo_strdup(s ? s : ""); }
static wc *lowdup(const wc *s) { uint32_t n = wlen(s) + 1; wc *d = lo_alloc(2 * n, 0); memcpy(d, s, 2 * n); return d; }
/* a few bytes per thread for the results Windows keeps in static storage (localtime, strerror, ctime, ecvt) */
static __thread uint8_t *t_st;
static uint8_t *tstatic(int off) { if (!t_st) t_st = lo_alloc(2048, 1); return t_st + off; }

/* ---------------------------------------------------------------- errno */
static __thread uint32_t *t_err;
static uint32_t *perr(void) { if (!t_err) t_err = lo_alloc(8, 1); return t_err; }
static int werr(int e) {   /* macOS numbering to Windows' */
    switch (e) { case EAGAIN: return 11; case EDEADLK: return 36; case ENAMETOOLONG: return 38; case ENOLCK: return 39;
                 case ENOSYS: return 40; case ENOTEMPTY: return 41; case EILSEQ: return 42; default: return e > 0 && e <= 34 ? e : 22; }
}
static void seterr(int win) { *perr() = (uint32_t)win; }
static uint32_t fail(void) { seterr(werr(errno)); return (uint32_t)-1; }
CRT(_errno) { return A32(perr()); }
CRT(__doserrno) { return A32(perr() + 1); }
CRT(_get_errno) { *(uint32_t *)P(a[0]) = *perr(); return 0; }
CRT(_set_errno) { seterr(a[0]); return 0; }
CRT(_get_doserrno) { *(uint32_t *)P(a[0]) = perr()[1]; return 0; }
CRT(strerror) { char *b = (char *)tstatic(0); snprintf(b, 128, "%s", strerror((int)a[0])); return A32(b); }
CRT(_strerror) { char *b = (char *)tstatic(0); snprintf(b, 128, "%s%s%s\n", a[0] ? S(0) : "", a[0] ? ": " : "", strerror((int)*perr())); return A32(b); }
CRT(strerror_s) { snprintf(S(0), a[1], "%s", strerror((int)a[2])); return 0; }
CRT(_wcserror) { wc *b = (wc *)tstatic(128); u2w(strerror((int)a[0]), b, 120); return A32(b); }
CRT(perror) { fprintf(stderr, "%s%s%s\n", a[0] ? S(0) : "", a[0] ? ": " : "", strerror((int)*perr())); return 0; }

/* ---------------------------------------------------------------- heap */
static uint32_t g_newh, g_newmode;
CRT(malloc) { return A32(w32h_malloc(a[0])); }
CRT(_malloc_crt) { return A32(w32h_malloc(a[0])); }
CRT(calloc) { return A32(w32h_calloc(a[0], a[1])); }
CRT(_calloc_crt) { return A32(w32h_calloc(a[0], a[1])); }
static int heap_ptr(uint32_t *a, const char *how);
CRT(realloc) {
    if (!a[0]) return A32(w32h_malloc(a[1]));
    if (!heap_ptr(a, "realloc")) return 0;
    if (!a[1]) { lo_free(P(a[0])); return 0; }
    return A32(lo_realloc(P(a[0]), a[1], 0));
}
CRT(_realloc_crt) { if (!a[0]) return A32(w32h_malloc(a[1])); return A32(lo_realloc(P(a[0]), a[1] ? a[1] : 1, 0)); }
CRT(_recalloc) {
    uint64_t n = (uint64_t)a[1] * a[2]; if (n >= 0xf0000000u) return 0; uint32_t old = a[0] ? lo_size(P(a[0])) : 0;
    uint8_t *p = a[0] ? lo_realloc(P(a[0]), (uint32_t)n ? (uint32_t)n : 1, 0) : lo_alloc((uint32_t)n ? (uint32_t)n : 1, 1);
    if (p && n > old && a[0]) memset(p + old, 0, (size_t)(n - old)); return A32(p);
}
/* A pointer the C library never handed out is reported with the code that freed it and left alone, instead of the
   heap reading its header out of page zero (Dungeon Crawl: free(0x46), signal 11 in lo_free) */
int lo_owns(const void *p);
static int heap_ptr(uint32_t *a, const char *how) {
    if (lo_owns(P(a[0]))) return 1;
    static int told; if (told++ < 16) { char where[160]; pe2_describe_code(a[-1], where, sizeof where);
        fprintf(stderr, "pe2: %s of a pointer DAISY did not allocate: %#x, from %s\n", how, a[0], where); }
    return 0;
}
CRT(free) { if (a[0] && heap_ptr(a, "free")) lo_free(P(a[0])); return 0; }
CRT(_free_crt) { if (a[0] && heap_ptr(a, "free")) lo_free(P(a[0])); return 0; }
CRT(_msize) { return a[0] && heap_ptr(a, "_msize") ? lo_size(P(a[0])) : (uint32_t)-1; }
CRT(_expand) { return a[0] && a[1] <= lo_size(P(a[0])) ? a[0] : 0; }
CRT(_heapmin) { return 0; }
CRT(_heapchk) { return (uint32_t)-2; }   /* _HEAPOK */
CRT(_get_heap_handle) { return K32("GetProcessHeap", 0); }
/* aligned blocks keep the start of the real block and the size just below the address handed out */
static uint32_t amalloc(uint32_t n, uint32_t al) {
    if (al < 8) al = 8; if (al & (al - 1)) { seterr(22); return 0; }
    uint8_t *raw = lo_alloc(n + al + 8, 0); if (!raw) return 0;
    uint32_t p = (A32(raw) + 8 + al - 1) & ~(al - 1); ((uint32_t *)P(p))[-1] = A32(raw); ((uint32_t *)P(p))[-2] = n; return p;
}
CRT(_aligned_malloc) { return amalloc(a[0], a[1]); }
CRT(_aligned_free) { if (a[0]) lo_free(P(((uint32_t *)P(a[0]))[-1])); return 0; }
CRT(_aligned_realloc) {
    if (!a[0]) return amalloc(a[1], a[2]); if (!a[1]) { lo_free(P(((uint32_t *)P(a[0]))[-1])); return 0; }
    uint32_t n = amalloc(a[1], a[2]), old = ((uint32_t *)P(a[0]))[-2]; if (!n) return 0;
    memcpy(P(n), P(a[0]), old < a[1] ? old : a[1]); lo_free(P(((uint32_t *)P(a[0]))[-1])); return n;
}
CRT(_aligned_msize) { return a[0] ? ((uint32_t *)P(a[0]))[-2] : (uint32_t)-1; }
static uint32_t cxxnew(uint32_t n) {
    for (;;) {
        void *p = w32h_malloc(n ? n : 1); if (p) return A32(p);
        if (!g_newh || !(uint32_t)pe2_callback(g_newh, &n, 1)) { fprintf(stderr, "crt: out of memory (operator new of %u bytes)\n", n); fflush(0); _exit(3); }
    }
}
CRTN(op_new, "??2@YAPAXI@Z") { return cxxnew(a[0]); }
CRTN(op_newa, "??_U@YAPAXI@Z") { return cxxnew(a[0]); }
CRTN(op_newdbg, "??2@YAPAXIHPBDH@Z") { return cxxnew(a[0]); }
CRTN(op_newadbg, "??_U@YAPAXIHPBDH@Z") { return cxxnew(a[0]); }
CRTN(op_del, "??3@YAXPAX@Z") { w32h_free(P(a[0])); return 0; }
CRTN(op_dela, "??_V@YAXPAX@Z") { w32h_free(P(a[0])); return 0; }
CRTN(op_delsz, "??3@YAXPAXI@Z") { w32h_free(P(a[0])); return 0; }
CRTN(op_delasz, "??_V@YAXPAXI@Z") { w32h_free(P(a[0])); return 0; }
CRT(_set_new_handler) { uint32_t o = g_newh; g_newh = a[0]; return o; }
CRTN(set_new_handler_cxx, "?_set_new_handler@@YAP6AHI@ZP6AHI@Z@Z") { uint32_t o = g_newh; g_newh = a[0]; return o; }
CRT(_query_new_handler) { return g_newh; }
CRT(_set_new_mode) { uint32_t o = g_newmode; g_newmode = a[0]; return o; }
CRT(_query_new_mode) { return g_newmode; }
CRT(_callnewh) { uint32_t n = a[0]; return g_newh && (uint32_t)pe2_callback(g_newh, &n, 1) ? 1 : 0; }

/* ---------------------------------------------------------------- memory and narrow strings */
CRT(memchr) { return A32(memchr(P(a[0]), (int)a[1], a[2])); }
CRT(memcmp) { return (uint32_t)memcmp(P(a[0]), P(a[1]), a[2]); }
CRT(memcpy) { memmove(P(a[0]), P(a[1]), a[2]); return a[0]; }
CRT(memmove) { memmove(P(a[0]), P(a[1]), a[2]); return a[0]; }
CRT(memset) { memset(P(a[0]), (int)a[1], a[2]); return a[0]; }
CRT(_memicmp) { return (uint32_t)strncasecmp(S(0), S(1), a[2]); }
CRT(_memccpy) { return A32(memccpy(P(a[0]), P(a[1]), (int)a[2], a[3])); }
CRT(memcpy_s) { if (!a[2]) return 0; if (!a[0] || !a[2] || a[1] < a[3]) { if (a[0]) memset(P(a[0]), 0, a[1]); return 34; } memmove(P(a[0]), P(a[2]), a[3]); return 0; }
CRT(memmove_s) { if (a[1] < a[3]) return 34; memmove(P(a[0]), P(a[2]), a[3]); return 0; }
CRT(strlen) { return (uint32_t)strlen(S(0)); }
CRT(strnlen) { return (uint32_t)strnlen(S(0), a[1]); }
CRT(__strncnt) { return (uint32_t)strnlen(S(0), a[1]); }
CRT(strcpy) { strcpy(S(0), S(1)); return a[0]; }
CRT(strncpy) { strncpy(S(0), S(1), a[2]); return a[0]; }
CRT(strcat) { strcat(S(0), S(1)); return a[0]; }
CRT(strncat) { strncat(S(0), S(1), a[2]); return a[0]; }
CRT(strcmp) { return (uint32_t)strcmp(S(0), S(1)); }
CRT(strncmp) { return (uint32_t)strncmp(S(0), S(1), a[2]); }
CRT(strcoll) { return (uint32_t)strcmp(S(0), S(1)); }
CRT(_stricoll) { return (uint32_t)strcasecmp(S(0), S(1)); }
CRT(_stricmp) { return (uint32_t)strcasecmp(S(0), S(1)); }
CRT(_strcmpi) { return (uint32_t)strcasecmp(S(0), S(1)); }
CRT(_strnicmp) { return (uint32_t)strncasecmp(S(0), S(1), a[2]); }
CRT(_strnicoll) { return (uint32_t)strncasecmp(S(0), S(1), a[2]); }
CRT(strchr) { return A32(strchr(S(0), (int)a[1])); }
CRT(strrchr) { return A32(strrchr(S(0), (int)a[1])); }
CRT(strstr) { return A32(strstr(S(0), S(1))); }
CRT(strspn) { return (uint32_t)strspn(S(0), S(1)); }
CRT(strcspn) { return (uint32_t)strcspn(S(0), S(1)); }
CRT(strpbrk) { return A32(strpbrk(S(0), S(1))); }
CRT(strxfrm) { size_t n = strlen(S(1)); if (a[0] && a[2]) snprintf(S(0), a[2], "%s", S(1)); return (uint32_t)n; }
static __thread char *t_tok;
CRT(strtok) { return A32(strtok_r(a[0] ? S(0) : 0, S(1), &t_tok)); }
CRT(strtok_s) { char *c = P(*(uint32_t *)P(a[2])); char *r = strtok_r(a[0] ? S(0) : 0, S(1), &c); *(uint32_t *)P(a[2]) = A32(c); return A32(r); }
CRT(_strdup) { return a[0] ? A32(lodup(S(0))) : 0; }
CRT(_strlwr) { for (char *s = S(0); *s; s++) *s = (char)tolower((uint8_t)*s); return a[0]; }
CRT(_strupr) { for (char *s = S(0); *s; s++) *s = (char)toupper((uint8_t)*s); return a[0]; }
CRT(_strlwr_s) { for (char *s = S(0); *s; s++) *s = (char)tolower((uint8_t)*s); return 0; }
CRT(_strupr_s) { for (char *s = S(0); *s; s++) *s = (char)toupper((uint8_t)*s); return 0; }
CRT(_strrev) { char *s = S(0); size_t n = strlen(s); for (size_t i = 0; i < n / 2; i++) { char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; } return a[0]; }
CRT(_strset) { for (char *s = S(0); *s; s++) *s = (char)a[1]; return a[0]; }
CRT(_strnset) { char *s = S(0); for (uint32_t i = 0; i < a[2] && s[i]; i++) s[i] = (char)a[1]; return a[0]; }
CRT(strcpy_s) { if (!a[0] || !a[1]) return 22; if (!a[2]) { S(0)[0] = 0; return 22; } size_t n = strlen(S(2)); if (n >= a[1]) { S(0)[0] = 0; return 34; } memmove(S(0), S(2), n + 1); return 0; }
CRT(strcat_s) { if (!a[0] || !a[1]) return 22; size_t d = strnlen(S(0), a[1]), n = strlen(S(2)); if (d == a[1] || d + n >= a[1]) { S(0)[0] = 0; return 34; } memmove(S(0) + d, S(2), n + 1); return 0; }
static uint32_t ncpy_s(char *d, uint32_t size, const char *s, uint32_t cnt, int cat) {
    if (!d || !size) return 22; size_t at = cat ? strnlen(d, size) : 0; if (at == size) { d[0] = 0; return 22; }
    size_t n = s ? strnlen(s, cnt == 0xffffffffu ? (size_t)-1 : cnt) : 0, room = size - at - 1;
    if (n > room) { if (cnt == 0xffffffffu) { memmove(d + at, s, room); d[at + room] = 0; return 80; } d[0] = 0; return 34; }   /* STRUNCATE / ERANGE */
    memmove(d + at, s, n); d[at + n] = 0; return 0;
}
CRT(strncpy_s) { return ncpy_s(S(0), a[1], S(2), a[3], 0); }
CRT(strncat_s) { return ncpy_s(S(0), a[1], S(2), a[3], 1); }
CRT(strnlen_s) { return a[0] ? (uint32_t)strnlen(S(0), a[1]) : 0; }
#define CT(n) CRT(n) { return a[0] < 256 && n((int)a[0]) ? 1 : 0; }
CT(isalnum) CT(isalpha) CT(iscntrl) CT(isdigit) CT(isgraph) CT(islower) CT(isprint) CT(ispunct) CT(isspace) CT(isupper) CT(isxdigit) CT(isblank)
CRT(tolower) { return a[0] < 256 ? (uint32_t)tolower((int)a[0]) : a[0]; }
CRT(toupper) { return a[0] < 256 ? (uint32_t)toupper((int)a[0]) : a[0]; }
CRT(_tolower) { return (uint32_t)tolower((int)a[0]); }
CRT(_toupper) { return (uint32_t)toupper((int)a[0]); }
CRT(__isascii) { return a[0] < 128; }
CRT(__toascii) { return a[0] & 0x7f; }
CRT(isleadbyte) { return 0; }
CRT(_ismbblead) { return 0; }
CRT(_ismbbtrail) { return 0; }
CRT(_mbscmp) { return (uint32_t)strcmp(S(0), S(1)); }
CRT(_mbsicmp) { return (uint32_t)strcasecmp(S(0), S(1)); }
CRT(_mbsnbicmp) { return (uint32_t)strncasecmp(S(0), S(1), a[2]); }
CRT(_mbschr) { return A32(strchr(S(0), (int)a[1])); }
CRT(_mbsrchr) { return A32(strrchr(S(0), (int)a[1])); }
CRT(_mbsstr) { return A32(strstr(S(0), S(1))); }
CRT(_mbslen) { return (uint32_t)strlen(S(0)); }
CRT(_mbsinc) { return a[0] + 1; }
CRT(_mbsdec) { return a[1] > a[0] ? a[1] - 1 : 0; }
CRT(_mbsnbcpy) { strncpy(S(0), S(1), a[2]); return a[0]; }
CRT(_mbsupr) { for (char *s = S(0); *s; s++) *s = (char)toupper((uint8_t)*s); return a[0]; }
CRT(_mbslwr) { for (char *s = S(0); *s; s++) *s = (char)tolower((uint8_t)*s); return a[0]; }
CRT(_getmbcp) { return 0; }
CRT(_setmbcp) { return 0; }

/* Windows character classes, the table _pctype points one entry into (index -1 is EOF) */
static uint16_t *g_ctype; static uint32_t g_pctype_var, g_pwctype_var;
static void mkctype(void) {
    if (g_ctype) return; uint16_t *t = lo_alloc(2 * 257, 1);
    for (int c = 0; c < 256; c++) {
        uint16_t m = 0; if (c < 128) {
            if (isupper(c)) m |= 0x101; if (islower(c)) m |= 0x102; if (isdigit(c)) m |= 4; if (isspace(c)) m |= 8;
            if (ispunct(c)) m |= 0x10; if (iscntrl(c)) m |= 0x20; if (c == ' ') m |= 0x40; if (isxdigit(c)) m |= 0x80;
        }
        t[c + 1] = m;
    }
    g_ctype = t + 1; g_pctype_var = g_pwctype_var = A32(g_ctype);
}
CRT(__pctype_func) { mkctype(); return A32(g_ctype); }
CRT(__pwctype_func) { mkctype(); return A32(g_ctype); }
DATA(d_pctype, "_pctype") { mkctype(); return A32(&g_pctype_var); }
DATA(d_pwctype, "_pwctype") { mkctype(); return A32(&g_pwctype_var); }
CRT(_isctype) { mkctype(); return (int32_t)a[0] >= -1 && (int32_t)a[0] < 256 ? g_ctype[(int32_t)a[0]] & a[1] : 0; }
CRT(_chvalidator) { mkctype(); return a[0] < 256 ? g_ctype[a[0]] & a[1] : 0; }

/* ---------------------------------------------------------------- wide strings (16-bit) */
static int wlower(int c) { return c < 128 ? tolower(c) : (int)towlower((wint_t)c); }
static int wupper(int c) { return c < 128 ? toupper(c) : (int)towupper((wint_t)c); }
CRT(wcslen) { return wlen(WS(0)); }
CRT(wcsnlen) { uint32_t n = 0; const wc *s = WS(0); while (n < a[1] && s[n]) n++; return n; }
CRT(wcscpy) { wc *d = WS(0); const wc *s = WS(1); uint32_t n = wlen(s); memmove(d, s, 2 * (n + 1)); return a[0]; }
CRT(wcsncpy) { wc *d = WS(0); const wc *s = WS(1); uint32_t i = 0; for (; i < a[2] && s[i]; i++) d[i] = s[i]; for (; i < a[2]; i++) d[i] = 0; return a[0]; }
CRT(wcscat) { wc *d = WS(0); const wc *s = WS(1); d += wlen(d); memmove(d, s, 2 * (wlen(s) + 1)); return a[0]; }
CRT(wcsncat) { wc *d = WS(0) + wlen(WS(0)); const wc *s = WS(1); uint32_t i = 0; for (; i < a[2] && s[i]; i++) d[i] = s[i]; d[i] = 0; return a[0]; }
static int wcmp(const wc *x, const wc *y, uint32_t n, int fold) {
    for (uint32_t i = 0; i < n; i++) { int p = x[i], q = y[i]; if (fold) { p = wlower(p); q = wlower(q); } if (p != q) return p - q; if (!p) return 0; }
    return 0;
}
CRT(wcscmp) { return (uint32_t)wcmp(WS(0), WS(1), ~0u, 0); }
CRT(wcsncmp) { return (uint32_t)wcmp(WS(0), WS(1), a[2], 0); }
CRT(wcscoll) { return (uint32_t)wcmp(WS(0), WS(1), ~0u, 0); }
CRT(_wcsicmp) { return (uint32_t)wcmp(WS(0), WS(1), ~0u, 1); }
CRT(_wcsicoll) { return (uint32_t)wcmp(WS(0), WS(1), ~0u, 1); }
CRT(_wcsnicmp) { return (uint32_t)wcmp(WS(0), WS(1), a[2], 1); }
CRT(_wcsnicoll) { return (uint32_t)wcmp(WS(0), WS(1), a[2], 1); }
CRT(wcschr) { const wc *s = WS(0); for (;; s++) { if (*s == (wc)a[1]) return A32(s); if (!*s) return 0; } }
CRT(wcsrchr) { const wc *s = WS(0), *r = 0; for (;; s++) { if (*s == (wc)a[1]) r = s; if (!*s) return A32(r); } }
CRT(wcsstr) {
    const wc *h = WS(0), *n = WS(1); uint32_t ln = wlen(n); if (!ln) return a[0];
    for (; *h; h++) if (!memcmp(h, n, 2 * ln)) return A32(h); return 0;
}
static int win(wc c, const wc *set) { for (; *set; set++) if (*set == c) return 1; return 0; }
CRT(wcsspn) { const wc *s = WS(0); uint32_t n = 0; while (s[n] && win(s[n], WS(1))) n++; return n; }
CRT(wcscspn) { const wc *s = WS(0); uint32_t n = 0; while (s[n] && !win(s[n], WS(1))) n++; return n; }
CRT(wcspbrk) { for (const wc *s = WS(0); *s; s++) if (win(*s, WS(1))) return A32(s); return 0; }
static __thread wc *t_wtok;
static wc *wtok(wc *s, const wc *d, wc **ctx) {
    if (!s) s = *ctx; if (!s) return 0; while (*s && win(*s, d)) s++; if (!*s) { *ctx = s; return 0; }
    wc *b = s; while (*s && !win(*s, d)) s++; if (*s) *s++ = 0; *ctx = s; return b;
}
CRT(wcstok) { return A32(wtok(a[0] ? WS(0) : 0, WS(1), &t_wtok)); }
CRT(wcstok_s) { wc *c = P(*(uint32_t *)P(a[2])); wc *r = wtok(a[0] ? WS(0) : 0, WS(1), &c); *(uint32_t *)P(a[2]) = A32(c); return A32(r); }
CRT(_wcsdup) { return a[0] ? A32(lowdup(WS(0))) : 0; }
CRT(_wcslwr) { for (wc *s = WS(0); *s; s++) *s = (wc)wlower(*s); return a[0]; }
CRT(_wcsupr) { for (wc *s = WS(0); *s; s++) *s = (wc)wupper(*s); return a[0]; }
CRT(_wcslwr_s) { for (wc *s = WS(0); *s; s++) *s = (wc)wlower(*s); return 0; }
CRT(_wcsupr_s) { for (wc *s = WS(0); *s; s++) *s = (wc)wupper(*s); return 0; }
CRT(_wcsrev) { wc *s = WS(0); uint32_t n = wlen(s); for (uint32_t i = 0; i < n / 2; i++) { wc t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; } return a[0]; }
static uint32_t wncpy_s(wc *d, uint32_t size, const wc *s, uint32_t cnt, int cat) {
    if (!d || !size) return 22; uint32_t at = 0; if (cat) { while (at < size && d[at]) at++; if (at == size) { d[0] = 0; return 22; } }
    uint32_t n = 0; if (s) while ((cnt == 0xffffffffu || n < cnt) && s[n]) n++;
    uint32_t room = size - at - 1;
    if (n > room) { if (cnt == 0xffffffffu) { memmove(d + at, s, 2 * room); d[at + room] = 0; return 80; } d[0] = 0; return 34; }
    memmove(d + at, s, 2 * n); d[at + n] = 0; return 0;
}
CRT(wcscpy_s) { return wncpy_s(WS(0), a[1], WS(2), 0xfffffffeu, 0); }
CRT(wcscat_s) { return wncpy_s(WS(0), a[1], WS(2), 0xfffffffeu, 1); }
CRT(wcsncpy_s) { return wncpy_s(WS(0), a[1], WS(2), a[3], 0); }
CRT(wcsncat_s) { return wncpy_s(WS(0), a[1], WS(2), a[3], 1); }
CRT(wcsxfrm) { uint32_t n = wlen(WS(1)); if (a[0] && a[2]) wncpy_s(WS(0), a[2], WS(1), 0xffffffffu, 0); return n; }
#define WT(nm, fn) CRT(nm) { return a[0] < 128 ? fn((int)a[0]) != 0 : fn##_w(a[0]); }
static int isalpha_w(uint32_t c) { return iswalpha(c) != 0; } static int isdigit_w(uint32_t c) { (void)c; return 0; }
static int isspace_w(uint32_t c) { return c == 0x3000 || c == 0xa0 || iswspace(c); } static int isxdigit_w(uint32_t c) { (void)c; return 0; }
static int isprint_w(uint32_t c) { return iswprint(c) != 0; } static int isalnum_w(uint32_t c) { return iswalnum(c) != 0; }
static int ispunct_w(uint32_t c) { return iswpunct(c) != 0; } static int isupper_w(uint32_t c) { return iswupper(c) != 0; }
static int islower_w(uint32_t c) { return iswlower(c) != 0; } static int iscntrl_w(uint32_t c) { return iswcntrl(c) != 0; }
static int isgraph_w(uint32_t c) { return iswgraph(c) != 0; }
WT(iswalpha, isalpha) WT(iswdigit, isdigit) WT(iswspace, isspace) WT(iswxdigit, isxdigit) WT(iswprint, isprint) WT(iswalnum, isalnum)
WT(iswpunct, ispunct) WT(iswupper, isupper) WT(iswlower, islower) WT(iswcntrl, iscntrl) WT(iswgraph, isgraph)
CRT(iswascii) { return a[0] < 128; }
CRT(towlower) { return (uint32_t)wlower((int)(a[0] & 0xffff)); }
CRT(towupper) { return (uint32_t)wupper((int)(a[0] & 0xffff)); }
CRT(iswctype) { mkctype(); uint32_t c = a[0] & 0xffff; if (c < 256) return g_ctype[c] & a[1]; uint32_t m = 0;
    if (iswupper(c)) m |= 0x101; if (iswlower(c)) m |= 0x102; if (iswalpha(c)) m |= 0x100; if (iswspace(c)) m |= 8; if (iswpunct(c)) m |= 0x10; return m & a[1]; }
CRT(is_wctype) { mkctype(); uint32_t c = a[0] & 0xffff; return c < 256 ? g_ctype[c] & a[1] : 0; }
/* the narrow side is one byte per character (code page 1252's Latin-1 range), as MB_CUR_MAX = 1 says */
CRT(mbstowcs) { const uint8_t *s = P(a[1]); size_t n = strlen((const char *)s); if (!a[0]) return (uint32_t)n; wc *d = WS(0); uint32_t i = 0; for (; i < a[2] && s[i]; i++) d[i] = s[i]; if (i < a[2]) d[i] = 0; return i; }
CRT(wcstombs) { const wc *s = WS(1); uint32_t n = wlen(s); if (!a[0]) return n; char *d = S(0); uint32_t i = 0; for (; i < a[2] && s[i]; i++) d[i] = s[i] < 256 ? (char)s[i] : '?'; if (i < a[2]) d[i] = 0; return i; }
CRT(mbstowcs_s) { const uint8_t *s = P(a[3]); uint32_t n = (uint32_t)strnlen((const char *)s, a[4] == 0xffffffffu ? (size_t)-1 : a[4]); if (a[1] && n + 1 > a[2]) n = a[2] ? a[2] - 1 : 0; if (a[1]) { wc *d = WS(1); for (uint32_t i = 0; i < n; i++) d[i] = s[i]; d[n] = 0; } if (a[0]) *(uint32_t *)P(a[0]) = n + 1; return 0; }
CRT(wcstombs_s) { const wc *s = WS(3); uint32_t n = 0; while ((a[4] == 0xffffffffu || n < a[4]) && s[n]) n++; if (a[1] && n + 1 > a[2]) n = a[2] ? a[2] - 1 : 0; if (a[1]) { char *d = S(1); for (uint32_t i = 0; i < n; i++) d[i] = s[i] < 256 ? (char)s[i] : '?'; d[n] = 0; } if (a[0]) *(uint32_t *)P(a[0]) = n + 1; return 0; }
CRT(_mbtowc_l) { if (!a[1]) return 0; uint8_t c = *(uint8_t *)P(a[1]); if (!a[2]) return (uint32_t)-1; if (a[0]) *(wc *)P(a[0]) = c; return c ? 1 : 0; }   /* Luanti */
/* the Visual C++ 2013 runtime's own wrapper (LÖVE's lua51.dll imports it from MSVCR120): a critical section as
   InitializeCriticalSection makes one */
void pe2_cs_init(uint32_t *cs);
CRT(__crtInitializeCriticalSectionEx) { pe2_cs_init(P(a[0])); return 1; }
CRT(mbtowc) { if (!a[1]) return 0; uint8_t c = *(uint8_t *)P(a[1]); if (!a[2]) return (uint32_t)-1; if (a[0]) *(wc *)P(a[0]) = c; return c ? 1 : 0; }
CRT(mbrtowc) { if (!a[1]) return 0; uint8_t c = *(uint8_t *)P(a[1]); if (!a[2]) return (uint32_t)-2; if (a[0]) *(wc *)P(a[0]) = c; return c ? 1 : 0; }
CRT(wctomb) { if (!a[0]) return 0; *S(0) = (a[1] & 0xffff) < 256 ? (char)a[1] : '?'; return 1; }
CRT(wcrtomb) { if (!a[0]) return 1; *S(0) = (a[1] & 0xffff) < 256 ? (char)a[1] : '?'; return 1; }
CRT(wctomb_s) { if (a[1]) *S(1) = (a[3] & 0xffff) < 256 ? (char)a[3] : '?'; if (a[0]) *(uint32_t *)P(a[0]) = 1; return 0; }
CRT(btowc) { return (int32_t)a[0] == -1 ? 0xffff : a[0] & 0xff; }
CRT(wctob) { uint32_t c = a[0] & 0xffff; return c < 256 ? c : (uint32_t)-1; }
CRT(mblen) { return a[0] && *S(0) ? 1 : 0; }
CRT(___mb_cur_max_func) { return 1; }
CRT(___mb_cur_max_l_func) { return 1; }
static uint32_t g_mbmax = 1; DATA(d_mbmax, "__mb_cur_max") { return A32(&g_mbmax); }

/* ---------------------------------------------------------------- numbers from text */
static void narrowize(const wc *s, char *o, size_t cap) { size_t i = 0; for (; s[i] && i + 1 < cap; i++) o[i] = s[i] < 128 ? (char)s[i] : '\x7f'; o[i] = 0; }
CRT(atoi) { return (uint32_t)(int32_t)strtol(S(0), 0, 10); }
CRT(atol) { return (uint32_t)(int32_t)strtol(S(0), 0, 10); }
CRT(atoll) { return (uint64_t)strtoll(S(0), 0, 10); }
CRT(_atoi64) { return (uint64_t)strtoll(S(0), 0, 10); }
CRT(atof) { return RD(strtod(S(0), 0)); }
CRT(_atof_l) { return RD(strtod(S(0), 0)); }
static void setend(uint32_t endp, uint32_t base, const char *s, const char *e) { if (endp) *(uint32_t *)P(endp) = base + (uint32_t)(e - s); }
CRT(strtol) { char *e; errno = 0; long long v = strtoll(S(0), &e, (int)a[2]); setend(a[1], a[0], S(0), e); if (v > INT_MAX) { v = INT_MAX; seterr(34); } if (v < INT_MIN) { v = INT_MIN; seterr(34); } return (uint32_t)(int32_t)v; }
CRT(strtoul) { char *e; unsigned long long v = strtoull(S(0), &e, (int)a[2]); setend(a[1], a[0], S(0), e); if (v > UINT_MAX && v < 0xffffffff00000000ull) { v = UINT_MAX; seterr(34); } return (uint32_t)v; }
CRT(strtoll) { char *e; long long v = strtoll(S(0), &e, (int)a[2]); setend(a[1], a[0], S(0), e); return (uint64_t)v; }
CRT(strtoull) { char *e; unsigned long long v = strtoull(S(0), &e, (int)a[2]); setend(a[1], a[0], S(0), e); return v; }
CRT(_strtoi64) { char *e; long long v = strtoll(S(0), &e, (int)a[2]); setend(a[1], a[0], S(0), e); return (uint64_t)v; }
CRT(_strtoui64) { char *e; unsigned long long v = strtoull(S(0), &e, (int)a[2]); setend(a[1], a[0], S(0), e); return v; }
CRT(strtod) { char *e; double v = strtod(S(0), &e); setend(a[1], a[0], S(0), e); return RD(v); }
CRT(strtof) { char *e; float v = strtof(S(0), &e); setend(a[1], a[0], S(0), e); return RD(v); }
CRT(_strtod_l) { char *e; double v = strtod(S(0), &e); setend(a[1], a[0], S(0), e); return RD(v); }
static void wsetend(uint32_t endp, uint32_t base, const char *s, const char *e) { if (endp) *(uint32_t *)P(endp) = base + 2 * (uint32_t)(e - s); }
#define WNUM(nm, T, conv, ret) CRT(nm) { char t[512]; narrowize(WS(0), t, sizeof t); char *e; T v = conv; wsetend(a[1], a[0], t, e); return ret; }
WNUM(wcstol, long long, strtoll(t, &e, (int)a[2]), (uint32_t)(int32_t)(v > INT_MAX ? INT_MAX : v < INT_MIN ? INT_MIN : v))
WNUM(wcstoul, unsigned long long, strtoull(t, &e, (int)a[2]), (uint32_t)v)
WNUM(_wcstoi64, long long, strtoll(t, &e, (int)a[2]), (uint64_t)v)
WNUM(_wcstoui64, unsigned long long, strtoull(t, &e, (int)a[2]), (uint64_t)v)
WNUM(wcstoll, long long, strtoll(t, &e, (int)a[2]), (uint64_t)v)
WNUM(wcstoull, unsigned long long, strtoull(t, &e, (int)a[2]), (uint64_t)v)
WNUM(wcstod, double, strtod(t, &e), RD(v))
WNUM(wcstof, float, strtof(t, &e), RD(v))
CRT(_wtoi) { char t[128]; narrowize(WS(0), t, sizeof t); return (uint32_t)(int32_t)strtol(t, 0, 10); }
CRT(_wtol) { char t[128]; narrowize(WS(0), t, sizeof t); return (uint32_t)(int32_t)strtol(t, 0, 10); }
CRT(_wtoi64) { char t[128]; narrowize(WS(0), t, sizeof t); return (uint64_t)strtoll(t, 0, 10); }
CRT(_wtof) { char t[256]; narrowize(WS(0), t, sizeof t); return RD(strtod(t, 0)); }
/* numbers to text */
static char *itoa_s(uint64_t v, int neg, char *o, int radix) {
    char t[72]; int n = 0; if (radix < 2 || radix > 36) radix = 10; do { int d = (int)(v % (unsigned)radix); t[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v /= (unsigned)radix; } while (v);
    int k = 0; if (neg) o[k++] = '-'; while (n) o[k++] = t[--n]; o[k] = 0; return o;
}
CRT(_itoa) { int32_t v = (int32_t)a[0]; itoa_s(a[2] == 10 && v < 0 ? (uint64_t)-(int64_t)v : (uint32_t)v, a[2] == 10 && v < 0, S(1), (int)a[2]); return a[1]; }
CRT(_ltoa) { int32_t v = (int32_t)a[0]; itoa_s(a[2] == 10 && v < 0 ? (uint64_t)-(int64_t)v : (uint32_t)v, a[2] == 10 && v < 0, S(1), (int)a[2]); return a[1]; }
CRT(_ultoa) { itoa_s(a[0], 0, S(1), (int)a[2]); return a[1]; }
CRT(_i64toa) { int64_t v = I64(a, 0); itoa_s(a[3] == 10 && v < 0 ? -(uint64_t)v : (uint64_t)v, a[3] == 10 && v < 0, S(2), (int)a[3]); return a[2]; }
CRT(_ui64toa) { itoa_s((uint64_t)I64(a, 0), 0, S(2), (int)a[3]); return a[2]; }
CRT(_itoa_s) { int32_t v = (int32_t)a[0]; char t[40]; itoa_s(a[3] == 10 && v < 0 ? (uint64_t)-(int64_t)v : (uint32_t)v, a[3] == 10 && v < 0, t, (int)a[3]); if (strlen(t) >= a[2]) return 34; strcpy(S(1), t); return 0; }
CRT(_ltoa_s) { int32_t v = (int32_t)a[0]; char t[40]; itoa_s(a[3] == 10 && v < 0 ? (uint64_t)-(int64_t)v : (uint32_t)v, a[3] == 10 && v < 0, t, (int)a[3]); if (strlen(t) >= a[2]) return 34; strcpy(S(1), t); return 0; }
static void widen(const char *s, wc *d) { do *d++ = (uint8_t)*s; while (*s++); }
CRT(_itow) { char t[40]; int32_t v = (int32_t)a[0]; itoa_s(a[2] == 10 && v < 0 ? (uint64_t)-(int64_t)v : (uint32_t)v, a[2] == 10 && v < 0, t, (int)a[2]); widen(t, WS(1)); return a[1]; }
CRT(_ltow) { char t[40]; int32_t v = (int32_t)a[0]; itoa_s(a[2] == 10 && v < 0 ? (uint64_t)-(int64_t)v : (uint32_t)v, a[2] == 10 && v < 0, t, (int)a[2]); widen(t, WS(1)); return a[1]; }
CRT(_ultow) { char t[40]; itoa_s(a[0], 0, t, (int)a[2]); widen(t, WS(1)); return a[1]; }
CRT(_i64tow) { char t[72]; int64_t v = I64(a, 0); itoa_s(a[3] == 10 && v < 0 ? -(uint64_t)v : (uint64_t)v, a[3] == 10 && v < 0, t, (int)a[3]); widen(t, WS(2)); return a[2]; }
CRT(_itow_s) { char t[40]; int32_t v = (int32_t)a[0]; itoa_s(a[3] == 10 && v < 0 ? (uint64_t)-(int64_t)v : (uint32_t)v, a[3] == 10 && v < 0, t, (int)a[3]); if (strlen(t) >= a[2]) return 34; widen(t, WS(1)); return 0; }
/* _ecvt/_fcvt: digits only, the decimal point position and sign returned apart */
static uint32_t cvt(double d, int nd, uint32_t pdec, uint32_t psign, int fixed) {
    char t[400], *o = (char *)tstatic(512); if (nd < 0) nd = 0; if (nd > 300) nd = 300;
    *(uint32_t *)P(psign) = signbit(d) ? 1 : 0; d = fabs(d);
    if (!fixed) {
        snprintf(t, sizeof t, "%.*e", nd > 0 ? nd - 1 : 0, d); char *e = strchr(t, 'e'); int ex = e ? atoi(e + 1) : 0; int k = 0;
        for (char *p = t; p < (e ? e : t + strlen(t)); p++) if (isdigit((uint8_t)*p)) o[k++] = *p; o[k] = 0;
        *(uint32_t *)P(pdec) = (uint32_t)(d == 0 ? 0 : ex + 1); if (!nd) o[0] = 0;
    } else {
        snprintf(t, sizeof t, "%.*f", nd, d); char *dot = strchr(t, '.'); int ip = dot ? (int)(dot - t) : (int)strlen(t), k = 0;
        for (char *p = t; *p; p++) if (isdigit((uint8_t)*p)) o[k++] = *p; o[k] = 0;
        int lz = 0; while (o[lz] == '0' && o[lz + 1]) lz++; if (lz) { memmove(o, o + lz, strlen(o + lz) + 1); ip -= lz; }
        *(uint32_t *)P(pdec) = (uint32_t)ip;
    }
    return A32(o);
}
CRT(_ecvt) { return cvt(D(a, 0), (int)a[2], a[3], a[4], 0); }
CRT(_fcvt) { return cvt(D(a, 0), (int)a[2], a[3], a[4], 1); }
CRT(_gcvt) { snprintf(S(3), 64, "%.*g", (int)a[2], D(a, 0)); return a[3]; }
CRT(_ecvt_s) { uint32_t r = cvt(D(a, 2), (int)a[4], a[5], a[6], 0); snprintf(S(0), a[1], "%s", (char *)P(r)); return 0; }
CRT(_fcvt_s) { uint32_t r = cvt(D(a, 2), (int)a[4], a[5], a[6], 1); snprintf(S(0), a[1], "%s", (char *)P(r)); return 0; }
CRT(_gcvt_s) { snprintf(S(0), a[1], "%.*g", (int)a[4], D(a, 2)); return 0; }

/* ---------------------------------------------------------------- printf with Windows rules */
typedef struct { int w; uint8_t *b; size_t n, cap; } obuf;
static void oput(obuf *o, uint32_t c) {
    if (o->n + 2 >= o->cap) { o->cap = o->cap ? o->cap * 2 : 256; o->b = realloc(o->b, o->cap * o->w); }
    if (o->w == 2) ((wc *)o->b)[o->n++] = (wc)c; else o->b[o->n++] = c < 256 ? (uint8_t)c : '?';
}
static void oputs(obuf *o, const char *s) { while (*s) oput(o, (uint8_t)*s++); }
static void pad(obuf *o, int n, uint32_t c) { while (n-- > 0) oput(o, c); }
#define FC(j) (fw == 2 ? ((const wc *)fp)[j] : ((const uint8_t *)fp)[j])
/* wide = the program's wide function with Microsoft's own specifiers: %s and %c are wide there */
static void fmt(obuf *o, const void *fp, int fw, const uint32_t *ap, int wide) {
    size_t i = 0; int k = 0;
    for (;;) {
        uint32_t c = FC(i); if (!c) break; i++;
        if (c != '%') { oput(o, c); continue; }
        char fl[8]; int nf = 0, left = 0, width = -1, prec = -1;
        for (;;) { c = FC(i); if (c == '-' || c == '+' || c == ' ' || c == '#' || c == '0') { if (nf < 6) fl[nf++] = (char)c; if (c == '-') left = 1; i++; } else break; }
        if (FC(i) == '*') { width = (int32_t)ap[k++]; i++; if (width < 0) { width = -width; left = 1; if (nf < 6) fl[nf++] = '-'; } }
        else { int w = 0, any = 0; while (FC(i) >= '0' && FC(i) <= '9') { w = w * 10 + (int)(FC(i) - '0'); i++; any = 1; } if (any) width = w; }
        fl[nf] = 0;
        if (FC(i) == '.') { i++; prec = 0; if (FC(i) == '*') { prec = (int32_t)ap[k++]; i++; } else while (FC(i) >= '0' && FC(i) <= '9') { prec = prec * 10 + (int)(FC(i) - '0'); i++; } }
        int len = 0;   /* 1 h, 2 hh, 3 l, 4 64-bit, 5 w (wide), 6 L */
        for (;;) {
            c = FC(i);
            if (c == 'h') { len = len == 1 ? 2 : 1; i++; }
            else if (c == 'l') { len = len == 3 ? 4 : 3; i++; }
            else if (c == 'L') { len = 6; i++; }
            else if (c == 'w') { len = 5; i++; }
            else if (c == 'j' || c == 'q') { len = 4; i++; }
            else if (c == 'z' || c == 't') { i++; }
            else if (c == 'I') { if (FC(i + 1) == '6' && FC(i + 2) == '4') { len = 4; i += 3; } else if (FC(i + 1) == '3' && FC(i + 2) == '2') { i += 3; } else i++; }
            else break;
        }
        c = FC(i); if (!c) break; i++;
        char spec[32], t[512]; int n;
        switch (c) {
        case 'd': case 'i': {
            long long v = len == 4 ? (k += 2, I64(ap, k - 2)) : (int32_t)ap[k++]; if (len == 1) v = (short)v; if (len == 2) v = (signed char)v;
            snprintf(spec, sizeof spec, "%%%s%s%.0d%s%.0dlld", fl, width >= 0 ? "" : "", 0, prec >= 0 ? "." : "", 0);
            snprintf(spec, sizeof spec, "%%%s", fl); n = (int)strlen(spec);
            if (width >= 0) n += snprintf(spec + n, sizeof spec - n, "%d", width); if (prec >= 0) n += snprintf(spec + n, sizeof spec - n, ".%d", prec);
            snprintf(spec + n, sizeof spec - n, "lld"); snprintf(t, sizeof t, spec, v); oputs(o, t); break; }
        case 'u': case 'o': case 'x': case 'X': {
            unsigned long long v = len == 4 ? (k += 2, (uint64_t)I64(ap, k - 2)) : ap[k++]; if (len == 1) v = (uint16_t)v; if (len == 2) v = (uint8_t)v;
            snprintf(spec, sizeof spec, "%%%s", fl); n = (int)strlen(spec);
            if (width >= 0) n += snprintf(spec + n, sizeof spec - n, "%d", width); if (prec >= 0) n += snprintf(spec + n, sizeof spec - n, ".%d", prec);
            snprintf(spec + n, sizeof spec - n, "ll%c", (char)c); snprintf(t, sizeof t, spec, v); oputs(o, t); break; }
        case 'e': case 'E': case 'f': case 'F': case 'g': case 'G': case 'a': case 'A': {
            double v = D(ap, k); k += 2;
            snprintf(spec, sizeof spec, "%%%s", fl); n = (int)strlen(spec);
            if (width >= 0) n += snprintf(spec + n, sizeof spec - n, "%d", width); if (prec >= 0) n += snprintf(spec + n, sizeof spec - n, ".%d", prec);
            snprintf(spec + n, sizeof spec - n, "%c", (char)c); snprintf(t, sizeof t, spec, v); oputs(o, t); break; }
        case 'p': snprintf(t, sizeof t, "%08X", ap[k++]); pad(o, left ? 0 : width - 8, ' '); oputs(o, t); pad(o, left ? width - 8 : 0, ' '); break;
        case 'c': case 'C': {
            int w = c == 'C' ? !wide : wide; if (len == 1) w = 0; if (len == 3 || len == 5) w = 1;
            uint32_t ch = ap[k++]; ch = w ? ch & 0xffff : ch & 0xff;
            pad(o, left ? 0 : width - 1, ' '); oput(o, ch); pad(o, left ? width - 1 : 0, ' '); break; }
        case 's': case 'S': case 'Z': {
            int w = c == 'S' ? !wide : wide; if (len == 1) w = 0; if (len == 3 || len == 5) w = 1;
            uint32_t p = ap[k++];
            if (c == 'Z') { if (p) { uint16_t l2 = *(uint16_t *)P(p); uint32_t buf = ((uint32_t *)P(p))[1]; p = buf; if (prec < 0 || prec > (w ? l2 / 2 : l2)) prec = w ? l2 / 2 : l2; } }
            if (!p) { const char *z = w ? "(null)" : "(null)"; int l = (int)strlen(z); if (prec >= 0 && prec < l) l = prec; pad(o, left ? 0 : width - l, ' '); for (int j = 0; j < l; j++) oput(o, (uint8_t)z[j]); pad(o, left ? width - l : 0, ' '); break; }
            int l = 0; if (w) { const wc *s = P(p); while ((prec < 0 || l < prec) && s[l]) l++; } else { const uint8_t *s = P(p); while ((prec < 0 || l < prec) && s[l]) l++; }
            pad(o, left ? 0 : width - l, ' ');
            if (w) { const wc *s = P(p); for (int j = 0; j < l; j++) oput(o, s[j]); } else { const uint8_t *s = P(p); for (int j = 0; j < l; j++) oput(o, s[j]); }
            pad(o, left ? width - l : 0, ' '); break; }
        case 'n': { uint32_t p = ap[k++]; if (p) { if (len == 1) *(uint16_t *)P(p) = (uint16_t)o->n; else *(uint32_t *)P(p) = (uint32_t)o->n; } break; }
        case '%': oput(o, '%'); break;
        default: oput(o, '%'); oput(o, c); break;
        }
    }
}
/* the result copied into the program's buffer under each function's own rules; the return value is theirs too */
static void ocopy(obuf *o, uint32_t dst, size_t n, int nul) {
    memcpy(P(dst), o->b, n * o->w); if (nul) { if (o->w == 2) ((wc *)P(dst))[n] = 0; else ((uint8_t *)P(dst))[n] = 0; }
}
static void oterm(obuf *o, uint32_t dst, size_t at) { if (o->w == 2) ((wc *)P(dst))[at] = 0; else ((uint8_t *)P(dst))[at] = 0; }
static int out_all(obuf *o, uint32_t dst) { if (dst) ocopy(o, dst, o->n, 1); return (int)o->n; }   /* sprintf */
static int out_legacy(obuf *o, uint32_t dst, uint32_t count, int nullterm) {   /* _snprintf */
    if (!dst) return (int)o->n;
    if (o->n < count) { ocopy(o, dst, o->n, 1); return (int)o->n; }
    ocopy(o, dst, count, 0); if (nullterm && count) oterm(o, dst, count - 1);
    return o->n == count && !nullterm ? (int)o->n : -1;
}
static int out_std(obuf *o, uint32_t dst, uint32_t count) {   /* C99 snprintf */
    if (dst && count) { size_t n = o->n < count ? o->n : count - 1; ocopy(o, dst, n, 1); } return (int)o->n;
}
static int out_s(obuf *o, uint32_t dst, uint32_t size) {   /* sprintf_s */
    if (!dst || !size) { seterr(22); return -1; } if (o->n >= size) { oterm(o, dst, 0); seterr(34); return -1; }
    ocopy(o, dst, o->n, 1); return (int)o->n;
}
static int out_ns(obuf *o, uint32_t dst, uint32_t size, uint32_t maxc) {   /* _snprintf_s */
    if (!dst || !size) { seterr(22); return -1; }
    if (o->n < size && (maxc == 0xffffffffu || o->n <= maxc)) { ocopy(o, dst, o->n, 1); return (int)o->n; }
    if (maxc == 0xffffffffu) { ocopy(o, dst, size - 1, 1); return -1; }
    if (maxc < size) { ocopy(o, dst, maxc, 1); return -1; }
    oterm(o, dst, 0); seterr(34); return -1;
}
#define OB(name, w) obuf name = {w, 0, 0, 0}
#define FMTN(fmtarg, ap) OB(o, 1); fmt(&o, P(fmtarg), 1, ap, 0)
#define FMTW(fmtarg, ap, wd) OB(o, 2); fmt(&o, P(fmtarg), 2, ap, wd)
#define DONE(r) do { int _r = (r); free(o.b); return (uint32_t)_r; } while (0)
#define VA(i) ((const uint32_t *)P(a[i]))
CRT(sprintf) { FMTN(a[1], a + 2); DONE(out_all(&o, a[0])); }
CRT(vsprintf) { FMTN(a[1], VA(2)); DONE(out_all(&o, a[0])); }
CRT(_snprintf) { FMTN(a[2], a + 3); DONE(out_legacy(&o, a[0], a[1], 0)); }
CRT(_vsnprintf) { FMTN(a[2], VA(3)); DONE(out_legacy(&o, a[0], a[1], 0)); }
CRT(snprintf) { FMTN(a[2], a + 3); DONE(out_std(&o, a[0], a[1])); }
CRT(vsnprintf) { FMTN(a[2], VA(3)); DONE(out_std(&o, a[0], a[1])); }
CRT(sprintf_s) { FMTN(a[2], a + 3); DONE(out_s(&o, a[0], a[1])); }
CRT(vsprintf_s) { FMTN(a[2], VA(3)); DONE(out_s(&o, a[0], a[1])); }
CRT(_snprintf_s) { FMTN(a[3], a + 4); DONE(out_ns(&o, a[0], a[1], a[2])); }
CRT(_vsnprintf_s) { FMTN(a[3], VA(4)); DONE(out_ns(&o, a[0], a[1], a[2])); }
CRT(_scprintf) { FMTN(a[0], a + 1); DONE((int)o.n); }
CRT(_vscprintf) { FMTN(a[0], VA(1)); DONE((int)o.n); }
CRT(_sprintf_p) { FMTN(a[2], a + 3); DONE(out_s(&o, a[0], a[1])); }
CRT(_vsprintf_p) { FMTN(a[2], VA(3)); DONE(out_s(&o, a[0], a[1])); }
CRT(swprintf) { FMTW(a[1], a + 2, 1); DONE(out_all(&o, a[0])); }     /* the old form, without a count */
CRT(_swprintf) { FMTW(a[1], a + 2, 1); DONE(out_all(&o, a[0])); }
CRT(vswprintf) { FMTW(a[1], VA(2), 1); DONE(out_all(&o, a[0])); }
CRT(_vswprintf) { FMTW(a[1], VA(2), 1); DONE(out_all(&o, a[0])); }
/* user32's wsprintf family is the same formatter (Source's engine builds its paths with it) */
CRT(_assert) { fprintf(stderr, "pe2: assertion failed: %s (%s:%u)\n", (char *)P(a[0]), (char *)P(a[1]), a[2]); fflush(stderr); return 0; }
CRT(_wassert) { char *m = w2u(P(a[0])), *f = w2u(P(a[1])); fprintf(stderr, "pe2: assertion failed: %s (%s:%u)\n", m, f, a[2]); fflush(stderr); free(m); free(f); return 0; }
CDECL(user32, wsprintfA) { FMTN(a[1], a + 2); DONE(out_all(&o, a[0])); }
CDECL(user32, wsprintfW) { FMTW(a[1], a + 2, 1); DONE(out_all(&o, a[0])); }
NATIVE(user32, wvsprintfA, 3) { FMTN(a[1], VA(2)); DONE(out_all(&o, a[0])); }
NATIVE(user32, wvsprintfW, 3) { FMTW(a[1], VA(2), 1); DONE(out_all(&o, a[0])); }
CRT(_snwprintf) { FMTW(a[2], a + 3, 1); DONE(out_legacy(&o, a[0], a[1], 0)); }
CRT(_vsnwprintf) { FMTW(a[2], VA(3), 1); DONE(out_legacy(&o, a[0], a[1], 0)); }
CRT(swprintf_s) { FMTW(a[2], a + 3, 1); DONE(out_s(&o, a[0], a[1])); }
CRT(vswprintf_s) { FMTW(a[2], VA(3), 1); DONE(out_s(&o, a[0], a[1])); }
CRT(_snwprintf_s) { FMTW(a[3], a + 4, 1); DONE(out_ns(&o, a[0], a[1], a[2])); }
CRT(_vsnwprintf_s) { FMTW(a[3], VA(4), 1); DONE(out_ns(&o, a[0], a[1], a[2])); }
CRT(_vswprintf_c_l) { FMTW(a[2], VA(4), 1); DONE(out_std(&o, a[0], a[1])); }
CRT(_vswprintf_c) { FMTW(a[2], VA(3), 1); DONE(out_std(&o, a[0], a[1])); }
CRT(_vswprintf_p) { FMTW(a[2], VA(3), 1); DONE(out_s(&o, a[0], a[1])); }
CRT(_scwprintf) { FMTW(a[0], a + 1, 1); DONE((int)o.n); }
CRT(_vscwprintf) { FMTW(a[0], VA(1), 1); DONE((int)o.n); }
/* the Universal CRT's common entries: options (64-bit), buffer, count, format, locale, va_list */
CRT(__stdio_common_vsprintf) { FMTN(a[4], VA(6)); DONE(a[0] & 2 ? out_std(&o, a[2], a[3]) : out_legacy(&o, a[2], a[3], a[0] & 1)); }
CRT(__stdio_common_vsprintf_s) { FMTN(a[4], VA(6)); DONE(out_s(&o, a[2], a[3])); }
CRT(__stdio_common_vsprintf_p) { FMTN(a[4], VA(6)); DONE(out_std(&o, a[2], a[3])); }
CRT(__stdio_common_vsnprintf_s) { FMTN(a[5], VA(7)); DONE(out_ns(&o, a[2], a[3], a[4])); }
CRT(__stdio_common_vswprintf) { FMTW(a[4], VA(6), (a[0] & 4) != 0); DONE(a[0] & 2 ? out_std(&o, a[2], a[3]) : out_legacy(&o, a[2], a[3], a[0] & 1)); }
CRT(__stdio_common_vswprintf_s) { FMTW(a[4], VA(6), (a[0] & 4) != 0); DONE(out_s(&o, a[2], a[3])); }
CRT(__stdio_common_vswprintf_p) { FMTW(a[4], VA(6), (a[0] & 4) != 0); DONE(out_std(&o, a[2], a[3])); }
CRT(__stdio_common_vsnwprintf_s) { FMTW(a[5], VA(7), (a[0] & 4) != 0); DONE(out_ns(&o, a[2], a[3], a[4])); }

/* ---------------------------------------------------------------- FILE */
/* The program's FILE is the classic 32-byte record in low memory (inline getc/putc macros read _cnt and _ptr; _cnt is
   kept at 0 so every one of them calls _filbuf/_flsbuf). The open file behind it is the Mac's. */
typedef struct { uint32_t ptr, cnt, base, flag, file, charbuf, bufsiz, tmpfname; } wfile;
#define NF 1024
static wfile *g_iob; static FILE *g_hf[NF]; static uint8_t g_text[NF]; static pthread_mutex_t g_fm = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_fmode = 0x4000, g_commode;   /* _O_TEXT */
static pthread_once_t g_io_once = PTHREAD_ONCE_INIT;
static void io_init(void) {
    g_iob = lo_alloc(NF * sizeof(wfile), 1); g_hf[0] = stdin; g_hf[1] = stdout; g_hf[2] = stderr;
    for (int i = 0; i < 3; i++) { g_iob[i].file = (uint32_t)i; g_iob[i].flag = i ? 2 : 1; g_text[i] = 1; }
}
static wfile *iob(void) { pthread_once(&g_io_once, io_init); return g_iob; }
static int fslot(uint32_t s) { wfile *b = iob(); if (s < A32(b) || s >= A32(b + NF) || (s - A32(b)) % sizeof(wfile)) return -1; int i = (int)((s - A32(b)) / sizeof(wfile)); return g_hf[i] ? i : -1; }
static FILE *HF(uint32_t s) { int i = fslot(s); return i < 0 ? 0 : g_hf[i]; }
static uint32_t newf(FILE *h, int text) {
    wfile *b = iob(); pthread_mutex_lock(&g_fm); int i = 3; while (i < NF && g_hf[i]) i++;
    if (i == NF) { pthread_mutex_unlock(&g_fm); fclose(h); seterr(24); return 0; }
    g_hf[i] = h; g_text[i] = (uint8_t)text; memset(&b[i], 0, sizeof *b); b[i].file = (uint32_t)fileno(h); b[i].flag = 3; pthread_mutex_unlock(&g_fm);
    return A32(&b[i]);
}
static void freef(int i) { pthread_mutex_lock(&g_fm); g_hf[i] = 0; memset(&g_iob[i], 0, sizeof *g_iob); pthread_mutex_unlock(&g_fm); }
/* "r", "w+b", "rt, ccs=UTF-8", "rbN" ... to the Mac's mode, and whether reads translate line ends */
static int hmode(const char *m, char *o) {
    int k = 0, text = !(g_fmode & 0x8000), plus = 0; char base = 'r';
    for (const char *p = m; *p && *p != ','; p++) switch (*p) {
        case 'r': case 'w': case 'a': base = *p; break; case '+': plus = 1; break; case 'b': text = 0; break; case 't': text = 1; break; }
    o[k++] = base; if (plus) o[k++] = '+'; o[k] = 0; return text;
}
/* a console name opens the process's own descriptor (/dev/fd/N opens a copy of it); runtime/pe2.h win_console_name */
static char *con_path(int con) { return strdup(con == 1 ? "/dev/fd/0" : "/dev/fd/1"); }
static char *hpath(uint32_t p) { int c = win_console_name(P(p)); return c ? con_path(c) : win2host(P(p)); }
static char *hwpath(uint32_t p) { char *u = w2u(P(p)); int c = win_console_name(u); char *h = c ? con_path(c) : win2host(u); free(u); return h; }
/* freopen of a standard stream onto the console it already is: nothing to do (freopen would close descriptor 0/1/2
   first, and /dev/fd/N then names a closed descriptor) */
/* Reopening the program's stdout or stderr onto a file (SDL 1.2's main makes stdout.txt and stderr.txt) gives the
   program's stream a new file and leaves descriptors 1 and 2 alone: they carry DAISY's own log, and a freopen of the
   host stream sent every later runtime line, crash reports too, into the game's folder (OpenArena went silent). */
static FILE *std_reopen(const char *path, const char *mode, int slot) {
    if (!path) return 0;
    if (strpbrk(mode, "wa+")) pe2_cow(path);
    if (slot < 3 && strncmp(path, "/dev/fd/", 8)) return fopen(path, mode);
    return freopen(path, mode, g_hf[slot]);
}
static int con_same(const char *name, int slot) { int c = win_console_name(name); return c && slot < 3 && (c == 1 ? slot == 0 : slot != 0); }
static void wmode(uint32_t w, char *o) { const wc *s = P(w); int i = 0; for (; s[i] && i < 31; i++) o[i] = (char)s[i]; o[i] = 0; }
static uint32_t do_fopen(char *path, const char *mode) {
    char m[8]; int text = hmode(mode, m); if (path && strpbrk(m, "wa+")) pe2_cow(path); FILE *h = path ? fopen(path, m) : 0; int e = errno; free(path);
    if (!h) { errno = e; fail(); return 0; } return newf(h, text);
}
CRT(fopen) { return do_fopen(hpath(a[0]), S(1)); }
CRT(_fsopen) { return do_fopen(hpath(a[0]), S(1)); }
CRT(_wfopen) { char m[32]; wmode(a[1], m); return do_fopen(hwpath(a[0]), m); }
CRT(_wfsopen) { char m[32]; wmode(a[1], m); return do_fopen(hwpath(a[0]), m); }
CRT(fopen_s) { uint32_t f = do_fopen(hpath(a[1]), S(2)); *(uint32_t *)P(a[0]) = f; return f ? 0 : *perr(); }
CRT(_wfopen_s) { char m[32]; wmode(a[2], m); uint32_t f = do_fopen(hwpath(a[1]), m); *(uint32_t *)P(a[0]) = f; return f ? 0 : *perr(); }
CRT(freopen) { int i = fslot(a[2]); if (i < 0) return 0; char m[8]; int text = hmode(S(1), m); if (con_same(P(a[0]), i)) { g_text[i] = (uint8_t)text; return a[2]; } char *p = hpath(a[0]); FILE *h = std_reopen(p, m, i); free(p); if (!h) { fail(); freef(i); return 0; } g_hf[i] = h; g_text[i] = (uint8_t)text; return a[2]; }
CRT(_wfreopen) { int i = fslot(a[2]); if (i < 0) return 0; char m[32], hm[8]; wmode(a[1], m); int text = hmode(m, hm); { char *u = w2u(P(a[0])); int same = con_same(u, i); free(u); if (same) { g_text[i] = (uint8_t)text; return a[2]; } } char *p = hwpath(a[0]); FILE *h = std_reopen(p, hm, i); free(p); if (!h) { fail(); freef(i); return 0; } g_hf[i] = h; g_text[i] = (uint8_t)text; return a[2]; }
CRT(_fdopen) { char m[8]; int text = hmode(S(1), m); FILE *h = fdopen((int)a[0], m); if (!h) { fail(); return 0; } return newf(h, text); }
CRT(_wfdopen) { char m[32], hm[8]; wmode(a[1], m); int text = hmode(m, hm); FILE *h = fdopen((int)a[0], hm); if (!h) { fail(); return 0; } return newf(h, text); }
CRT(tmpfile) { FILE *h = tmpfile(); if (!h) { fail(); return 0; } return newf(h, 0); }
CRT(tmpfile_s) { FILE *h = tmpfile(); uint32_t f = h ? newf(h, 0) : 0; *(uint32_t *)P(a[0]) = f; return f ? 0 : 13; }
CRT(fclose) { int i = fslot(a[0]); if (i < 0) { seterr(22); return (uint32_t)-1; } if (i < 3) { fflush(g_hf[i]); return 0; } int r = fclose(g_hf[i]); freef(i); return r ? (uint32_t)-1 : 0; }
CRT(_fcloseall) { int n = 0; for (int i = 3; i < NF; i++) if (g_hf[i]) { fclose(g_hf[i]); freef(i); n++; } return (uint32_t)n; }
CRT(_fileno) { int i = fslot(a[0]); return i < 0 ? (uint32_t)-1 : (uint32_t)fileno(g_hf[i]); }
/* reads: text mode turns CR LF into LF */
static int frd(int i) {
    FILE *h = g_hf[i]; int c = getc(h);
    if (c == '\r' && g_text[i]) { int n = getc(h); if (n == '\n') return '\n'; if (n != EOF) ungetc(n, h); }
    return c;
}
CRT(fgetc) { int i = fslot(a[0]); return i < 0 ? (uint32_t)-1 : (uint32_t)frd(i); }
CRT(getc) { int i = fslot(a[0]); return i < 0 ? (uint32_t)-1 : (uint32_t)frd(i); }
CRT(_fgetc_nolock) { int i = fslot(a[0]); return i < 0 ? (uint32_t)-1 : (uint32_t)frd(i); }
CRT(_getc_nolock) { int i = fslot(a[0]); return i < 0 ? (uint32_t)-1 : (uint32_t)frd(i); }
CRT(getchar) { iob(); return (uint32_t)frd(0); }
CRT(_fgetchar) { iob(); return (uint32_t)frd(0); }
CRT(_filbuf) { int i = fslot(a[0]); if (i < 0) return (uint32_t)-1; g_iob[i].cnt = 0; return (uint32_t)frd(i); }
CRT(fgetwc) { int i = fslot(a[0]); if (i < 0) return 0xffff; int c = frd(i); return c == EOF ? 0xffff : (uint32_t)c; }
CRT(getwc) { int i = fslot(a[0]); if (i < 0) return 0xffff; int c = frd(i); return c == EOF ? 0xffff : (uint32_t)c; }
CRT(ungetc) { FILE *h = HF(a[1]); return h && (int32_t)a[0] != -1 ? (uint32_t)ungetc((int)(a[0] & 0xff), h) : (uint32_t)-1; }
CRT(ungetwc) { FILE *h = HF(a[1]); return h && (a[0] & 0xffff) != 0xffff ? (ungetc((int)(a[0] & 0xff), h), a[0] & 0xffff) : 0xffff; }
CRT(_ungetc_nolock) { FILE *h = HF(a[1]); return h ? (uint32_t)ungetc((int)(a[0] & 0xff), h) : (uint32_t)-1; }
CRT(fread) {
    int i = fslot(a[3]); if (i < 0 || !a[1]) return 0; size_t want = (size_t)a[1] * a[2];
    if (!g_text[i]) return (uint32_t)fread(P(a[0]), a[1], a[2], g_hf[i]);
    uint8_t *d = P(a[0]); size_t n = 0; while (n < want) { int c = frd(i); if (c == EOF) break; d[n++] = (uint8_t)c; }
    return (uint32_t)(n / a[1]);
}
CRT(_fread_nolock) { int i = fslot(a[3]); return i < 0 || !a[1] ? 0 : (uint32_t)fread(P(a[0]), a[1], a[2], g_hf[i]); }
CRT(fread_s) { int i = fslot(a[4]); return i < 0 || !a[2] ? 0 : (uint32_t)fread(P(a[0]), a[2], a[3], g_hf[i]); }
CRT(fgets) {
    int i = fslot(a[2]); if (i < 0 || (int32_t)a[1] <= 0) return 0; char *d = S(0); int n = 0;
    while (n < (int32_t)a[1] - 1) { int c = frd(i); if (c == EOF) break; d[n++] = (char)c; if (c == '\n') break; }
    if (!n) return 0; d[n] = 0; return a[0];
}
CRT(fgetws) {
    int i = fslot(a[2]); if (i < 0 || (int32_t)a[1] <= 0) return 0; wc *d = WS(0); int n = 0;
    while (n < (int32_t)a[1] - 1) { int c = frd(i); if (c == EOF) break; d[n++] = (wc)c; if (c == '\n') break; }
    if (!n) return 0; d[n] = 0; return a[0];
}
CRT(fwrite) { FILE *h = HF(a[3]); return h && a[1] ? (uint32_t)fwrite(P(a[0]), a[1], a[2], h) : 0; }
CRT(_fwrite_nolock) { FILE *h = HF(a[3]); return h && a[1] ? (uint32_t)fwrite(P(a[0]), a[1], a[2], h) : 0; }
CRT(fputc) { FILE *h = HF(a[1]); return h ? (uint32_t)fputc((int)a[0], h) : (uint32_t)-1; }
CRT(putc) { FILE *h = HF(a[1]); return h ? (uint32_t)fputc((int)a[0], h) : (uint32_t)-1; }
CRT(_fputc_nolock) { FILE *h = HF(a[1]); return h ? (uint32_t)fputc((int)a[0], h) : (uint32_t)-1; }
CRT(_putc_nolock) { FILE *h = HF(a[1]); return h ? (uint32_t)fputc((int)a[0], h) : (uint32_t)-1; }
CRT(_flsbuf) { int i = fslot(a[1]); if (i < 0) return (uint32_t)-1; g_iob[i].cnt = 0; return (uint32_t)fputc((int)a[0], g_hf[i]); }
CRT(putchar) { return (uint32_t)fputc((int)a[0], stdout); }
CRT(_fputchar) { return (uint32_t)fputc((int)a[0], stdout); }
CRT(fputwc) { FILE *h = HF(a[1]); uint32_t c = a[0] & 0xffff; return h && fputc(c < 256 ? (int)c : '?', h) != EOF ? c : 0xffff; }
CRT(putwc) { FILE *h = HF(a[1]); uint32_t c = a[0] & 0xffff; return h && fputc(c < 256 ? (int)c : '?', h) != EOF ? c : 0xffff; }
CRT(fputs) { FILE *h = HF(a[1]); return h ? (uint32_t)fputs(S(0), h) : (uint32_t)-1; }
CRT(fputws) { FILE *h = HF(a[1]); if (!h) return (uint32_t)-1; for (const wc *s = WS(0); *s; s++) fputc(*s < 256 ? *s : '?', h); return 0; }
CRT(puts) { iob(); fputs(S(0), stdout); fputc('\n', stdout); return 0; }
CRT(_putws) { iob(); for (const wc *s = WS(0); *s; s++) fputc(*s < 256 ? *s : '?', stdout); fputc('\n', stdout); return 0; }
CRT(fflush) { if (!a[0]) { fflush(0); return 0; } FILE *h = HF(a[0]); return h ? (uint32_t)fflush(h) : 0; }
CRT(_fflush_nolock) { FILE *h = HF(a[0]); return h ? (uint32_t)fflush(h) : (uint32_t)fflush(0); }
CRT(_flushall) { fflush(0); return 0; }
CRT(feof) { FILE *h = HF(a[0]); return h ? (uint32_t)(feof(h) ? 0x10 : 0) : 0; }
CRT(ferror) { FILE *h = HF(a[0]); return h ? (uint32_t)(ferror(h) ? 0x20 : 0) : 0; }
CRT(clearerr) { FILE *h = HF(a[0]); if (h) clearerr(h); return 0; }
CRT(clearerr_s) { FILE *h = HF(a[0]); if (h) clearerr(h); return 0; }
CRT(fseek) { FILE *h = HF(a[0]); return h ? (fseeko(h, (int32_t)a[1], (int)a[2]) ? fail() : 0) : (uint32_t)-1; }
CRT(_fseek_nolock) { FILE *h = HF(a[0]); return h ? (fseeko(h, (int32_t)a[1], (int)a[2]) ? fail() : 0) : (uint32_t)-1; }
CRT(_fseeki64) { FILE *h = HF(a[0]); return h ? (fseeko(h, I64(a, 1), (int)a[3]) ? fail() : 0) : (uint32_t)-1; }
CRT(_fseeki64_nolock) { FILE *h = HF(a[0]); return h ? (fseeko(h, I64(a, 1), (int)a[3]) ? fail() : 0) : (uint32_t)-1; }
CRT(ftell) { FILE *h = HF(a[0]); return h ? (uint32_t)ftello(h) : (uint32_t)-1; }
CRT(_ftell_nolock) { FILE *h = HF(a[0]); return h ? (uint32_t)ftello(h) : (uint32_t)-1; }
CRT(_ftelli64) { FILE *h = HF(a[0]); return h ? (uint64_t)ftello(h) : (uint64_t)-1; }
CRT(_ftelli64_nolock) { FILE *h = HF(a[0]); return h ? (uint64_t)ftello(h) : (uint64_t)-1; }
CRT(rewind) { FILE *h = HF(a[0]); if (h) rewind(h); return 0; }
CRT(fgetpos) { FILE *h = HF(a[0]); if (!h) return (uint32_t)-1; int64_t p = ftello(h); memcpy(P(a[1]), &p, 8); return 0; }
CRT(fsetpos) { FILE *h = HF(a[0]); if (!h) return (uint32_t)-1; int64_t p; memcpy(&p, P(a[1]), 8); return fseeko(h, p, SEEK_SET) ? fail() : 0; }
CRT(setvbuf) { FILE *h = HF(a[0]); if (!h) return (uint32_t)-1; int m = a[2] == 4 ? _IONBF : a[2] == 0x40 ? _IOLBF : _IOFBF; return (uint32_t)setvbuf(h, 0, m, a[3] ? a[3] : BUFSIZ); }
CRT(setbuf) { FILE *h = HF(a[0]); if (h) setvbuf(h, 0, a[1] ? _IOFBF : _IONBF, BUFSIZ); return 0; }
CRT(_lock_file) { FILE *h = HF(a[0]); if (h) flockfile(h); return 0; }
CRT(_unlock_file) { FILE *h = HF(a[0]); if (h) funlockfile(h); return 0; }
CRT(__acrt_iob_func) { return A32(&iob()[a[0] < 3 ? a[0] : 0]); }
CRT(__iob_func) { return A32(iob()); }
DATA(d_iob, "_iob") { return A32(iob()); }
CRT(_get_stream_buffer_pointers) {
    int i = fslot(a[0]); if (i < 0) return 22; wfile *f = &g_iob[i]; f->cnt = 0;
    if (a[1]) *(uint32_t *)P(a[1]) = A32(&f->base); if (a[2]) *(uint32_t *)P(a[2]) = A32(&f->ptr); if (a[3]) *(uint32_t *)P(a[3]) = A32(&f->cnt); return 0;
}
CRT(_set_fmode) { g_fmode = a[0]; return 0; }
CRT(_get_fmode) { *(uint32_t *)P(a[0]) = g_fmode; return 0; }
CRT(__p__fmode) { return A32(&g_fmode); }
CRT(__p__commode) { return A32(&g_commode); }
DATA(d_fmode, "_fmode") { return A32(&g_fmode); }
DATA(d_commode, "_commode") { return A32(&g_commode); }
CRT(_setmaxstdio) { return a[0] <= NF ? a[0] : (uint32_t)-1; }
CRT(_getmaxstdio) { return NF; }
/* printing to a FILE */
static uint32_t fput(obuf *o, uint32_t f) {
    FILE *h = HF(f); if (!h) { free(o->b); seterr(22); return (uint32_t)-1; }
    if (o->w == 2) for (size_t j = 0; j < o->n; j++) { wc c = ((wc *)o->b)[j]; fputc(c < 256 ? c : '?', h); }
    else fwrite(o->b, 1, o->n, h);
    int n = (int)o->n; free(o->b); return (uint32_t)n;
}
CRT(fprintf) { FMTN(a[1], a + 2); return fput(&o, a[0]); }
CRT(vfprintf) { FMTN(a[1], VA(2)); return fput(&o, a[0]); }
CRT(fprintf_s) { FMTN(a[1], a + 2); return fput(&o, a[0]); }
CRT(vfprintf_s) { FMTN(a[1], VA(2)); return fput(&o, a[0]); }
CRT(printf) { iob(); FMTN(a[0], a + 1); return fput(&o, A32(&g_iob[1])); }
CRT(vprintf) { iob(); FMTN(a[0], VA(1)); return fput(&o, A32(&g_iob[1])); }
CRT(printf_s) { iob(); FMTN(a[0], a + 1); return fput(&o, A32(&g_iob[1])); }
CRT(fwprintf) { FMTW(a[1], a + 2, 1); return fput(&o, a[0]); }
CRT(vfwprintf) { FMTW(a[1], VA(2), 1); return fput(&o, a[0]); }
CRT(wprintf) { iob(); FMTW(a[0], a + 1, 1); return fput(&o, A32(&g_iob[1])); }
CRT(vwprintf) { iob(); FMTW(a[0], VA(1), 1); return fput(&o, A32(&g_iob[1])); }
CRT(__stdio_common_vfprintf) { FMTN(a[3], VA(5)); return fput(&o, a[2]); }
CRT(__stdio_common_vfprintf_s) { FMTN(a[3], VA(5)); return fput(&o, a[2]); }
CRT(__stdio_common_vfprintf_p) { FMTN(a[3], VA(5)); return fput(&o, a[2]); }
CRT(__stdio_common_vfwprintf) { FMTW(a[3], VA(5), (a[0] & 4) != 0); return fput(&o, a[2]); }
CRT(__stdio_common_vfwprintf_s) { FMTW(a[3], VA(5), (a[0] & 4) != 0); return fput(&o, a[2]); }
CRT(__stdio_common_vfwprintf_p) { FMTW(a[3], VA(5), (a[0] & 4) != 0); return fput(&o, a[2]); }

/* ---------------------------------------------------------------- scanf */
typedef struct { const uint8_t *s; int w; size_t i, lim; int fi; int n; } sin_t;   /* a string (fi < 0) or a FILE slot */
static int sget(sin_t *s) {
    int c;
    if (s->fi >= 0) c = frd(s->fi);
    else { if (s->i >= s->lim) return EOF; c = s->w == 2 ? ((const wc *)s->s)[s->i] : s->s[s->i]; if (!c) return EOF; s->i++; }
    if (c != EOF) s->n++; return c;
}
static void sunget(sin_t *s, int c) { if (c == EOF) return; s->n--; if (s->fi >= 0) ungetc(c & 0xff, g_hf[s->fi]); else s->i--; }
static void sstore(uint32_t p, int len, uint64_t v) { if (!p) return; if (len == 2) *(uint8_t *)P(p) = (uint8_t)v; else if (len == 1) *(uint16_t *)P(p) = (uint16_t)v; else if (len == 4) memcpy(P(p), &v, 8); else *(uint32_t *)P(p) = (uint32_t)v; }
static int scan(sin_t *in, const void *fp, int fw, const uint32_t *ap, int wide, int secure) {
    size_t i = 0; int k = 0, got = 0, conv = 0;
    for (;;) {
        uint32_t c = FC(i); if (!c) break; i++;
        if (c == ' ' || (c >= '\t' && c <= '\r')) { int x; do x = sget(in); while (x != EOF && isspace(x & 0xff) && x < 256); sunget(in, x); continue; }
        if (c != '%' || FC(i) == '%') {
            if (c == '%') { i++; int x; do x = sget(in); while (x != EOF && x < 256 && isspace(x)); if (x != '%') { sunget(in, x); break; } continue; }
            int x = sget(in); if ((uint32_t)x != c) { sunget(in, x); if (x == EOF && !conv) return -1; break; } continue;
        }
        int skip = 0, width = 0, len = 0;
        if (FC(i) == '*') { skip = 1; i++; }
        while (FC(i) >= '0' && FC(i) <= '9') width = width * 10 + (int)(FC(i++) - '0');
        for (;;) {
            uint32_t m = FC(i);
            if (m == 'h') { len = len == 1 ? 2 : 1; i++; } else if (m == 'l') { len = len == 3 ? 4 : 3; i++; } else if (m == 'L') { len = 6; i++; }
            else if (m == 'w') { len = 5; i++; } else if (m == 'j' || m == 'q') { len = 4; i++; } else if (m == 'z' || m == 't') i++;
            else if (m == 'I') { if (FC(i + 1) == '6' && FC(i + 2) == '4') { len = 4; i += 3; } else if (FC(i + 1) == '3' && FC(i + 2) == '2') i += 3; else i++; }
            else break;
        }
        c = FC(i); if (!c) break; i++;
        if (c == 'n') { if (!skip) sstore(ap[k++], len == 4 ? 3 : len, (uint64_t)in->n); continue; }
        if (c != 'c' && c != '[') { int x; do x = sget(in); while (x != EOF && x < 256 && isspace(x)); sunget(in, x); if (x == EOF) { if (!conv) return -1; break; } }
        conv = 1;
        if (c == 'd' || c == 'i' || c == 'u' || c == 'o' || c == 'x' || c == 'X' || c == 'p') {
            char t[80]; int n = 0, lim = width ? width : 79; if (lim > 79) lim = 79;
            int base = c == 'o' ? 8 : c == 'x' || c == 'X' || c == 'p' ? 16 : c == 'i' ? 0 : 10;
            int x = sget(in);
            if ((x == '-' || x == '+') && n < lim) { t[n++] = (char)x; x = sget(in); }
            if (base == 0 || base == 16) { if (x == '0' && n < lim) { t[n++] = '0'; x = sget(in); if ((x == 'x' || x == 'X') && n < lim) { t[n++] = (char)x; x = sget(in); base = 16; } else if (base == 0) base = 8; } else if (base == 0) base = 10; }
            while (x != EOF && n < lim && x < 128 && (base == 16 ? isxdigit(x) : base == 8 ? (x >= '0' && x <= '7') : isdigit(x))) { t[n++] = (char)x; x = sget(in); }
            sunget(in, x); t[n] = 0;
            if (!n || ((t[n - 1] == '-' || t[n - 1] == '+') && n == 1)) break;
            uint64_t v = c == 'd' || c == 'i' ? (uint64_t)strtoll(t, 0, base) : strtoull(t, 0, base);
            if (!skip) { sstore(ap[k++], len == 6 ? 4 : len == 3 ? 0 : len, v); got++; }
        } else if (c == 'e' || c == 'E' || c == 'f' || c == 'F' || c == 'g' || c == 'G' || c == 'a' || c == 'A') {
            char t[128]; int n = 0, lim = width ? width : 127; if (lim > 127) lim = 127; int x = sget(in), dig = 0;
            if ((x == '-' || x == '+') && n < lim) { t[n++] = (char)x; x = sget(in); }
            if (x == 'i' || x == 'I' || x == 'n' || x == 'N') { while (x != EOF && n < lim && x < 128 && isalpha(x)) { t[n++] = (char)x; x = sget(in); } dig = 1; }
            else {
                while (x != EOF && n < lim && x < 128 && isdigit(x)) { t[n++] = (char)x; x = sget(in); dig = 1; }
                if (x == '.' && n < lim) { t[n++] = '.'; x = sget(in); while (x != EOF && n < lim && x < 128 && isdigit(x)) { t[n++] = (char)x; x = sget(in); dig = 1; } }
                if (dig && (x == 'e' || x == 'E') && n < lim) { t[n++] = (char)x; x = sget(in); if ((x == '-' || x == '+') && n < lim) { t[n++] = (char)x; x = sget(in); } while (x != EOF && n < lim && x < 128 && isdigit(x)) { t[n++] = (char)x; x = sget(in); } }
            }
            sunget(in, x); t[n] = 0; if (!dig) break;
            double v = strtod(t, 0);
            if (!skip) { uint32_t p = ap[k++]; if (p) { if (len == 3 || len == 6 || len == 4) memcpy(P(p), &v, 8); else { float f = (float)v; memcpy(P(p), &f, 4); } } got++; }
        } else if (c == 's' || c == 'S' || c == 'c' || c == 'C' || c == '[') {
            int w = c == 'S' || c == 'C' ? !wide : wide; if (len == 1) w = 0; if (len == 3 || len == 5) w = 1;
            uint8_t set[256] = {0}; int neg = 0;
            if (c == '[') {
                if (FC(i) == '^') { neg = 1; i++; }
                if (FC(i) == ']') { set[']'] = 1; i++; }
                while (FC(i) && FC(i) != ']') { uint32_t lo = FC(i++); if (FC(i) == '-' && FC(i + 1) && FC(i + 1) != ']') { uint32_t hi = FC(i + 1); i += 2; for (uint32_t z = lo; z <= hi && z < 256; z++) set[z] = 1; } else if (lo < 256) set[lo] = 1; }
                if (FC(i) == ']') i++;
            }
            uint32_t p = skip ? 0 : ap[k++], cap = 0xffffffffu; if (!skip && secure) cap = ap[k++];
            int lim = width ? width : (c == 'c' || c == 'C') ? 1 : 0x7fffffff, n = 0, x = 0;
            while (n < lim) {
                x = sget(in); if (x == EOF) break;
                if (c == 's' || c == 'S') { if (x < 256 && isspace(x)) { sunget(in, x); break; } }
                else if (c == '[') { int in_set = x < 256 && set[x]; if (in_set == neg) { sunget(in, x); break; } }
                if (p && (uint32_t)n + (c == 'c' || c == 'C' ? 0u : 1u) < cap) { if (w) ((wc *)P(p))[n] = (wc)x; else ((uint8_t *)P(p))[n] = x < 256 ? (uint8_t)x : '?'; }
                n++;
            }
            if (!n) break;
            if (p && c != 'c' && c != 'C') { uint32_t at = (uint32_t)n < cap ? (uint32_t)n : cap - 1; if (w) ((wc *)P(p))[at] = 0; else ((uint8_t *)P(p))[at] = 0; }
            if (!skip) got++;
        } else break;
    }
    return got;
}
static uint32_t sscan_n(uint32_t buf, uint32_t lim, uint32_t f, const uint32_t *ap, int sec) { sin_t s = {P(buf), 1, 0, lim, -1, 0}; return (uint32_t)scan(&s, P(f), 1, ap, 0, sec); }
static uint32_t sscan_w(uint32_t buf, uint32_t lim, uint32_t f, const uint32_t *ap, int wide, int sec) { sin_t s = {P(buf), 2, 0, lim, -1, 0}; return (uint32_t)scan(&s, P(f), 2, ap, wide, sec); }
static uint32_t fscan(uint32_t file, uint32_t f, int fw, const uint32_t *ap, int wide, int sec) { int i = fslot(file); if (i < 0) return (uint32_t)-1; sin_t s = {0, 1, 0, 0, i, 0}; return (uint32_t)scan(&s, P(f), fw, ap, wide, sec); }
CRT(sscanf) { return sscan_n(a[0], ~0u, a[1], a + 2, 0); }
CRT(sscanf_s) { return sscan_n(a[0], ~0u, a[1], a + 2, 1); }
CRT(_snscanf) { return sscan_n(a[0], a[1], a[2], a + 3, 0); }
CRT(_snscanf_s) { return sscan_n(a[0], a[1], a[2], a + 3, 1); }
CRT(vsscanf) { return sscan_n(a[0], ~0u, a[1], VA(2), 0); }
CRT(swscanf) { return sscan_w(a[0], ~0u, a[1], a + 2, 1, 0); }
CRT(swscanf_s) { return sscan_w(a[0], ~0u, a[1], a + 2, 1, 1); }
CRT(vswscanf) { return sscan_w(a[0], ~0u, a[1], VA(2), 1, 0); }
CRT(fscanf) { return fscan(a[0], a[1], 1, a + 2, 0, 0); }
CRT(fscanf_s) { return fscan(a[0], a[1], 1, a + 2, 0, 1); }
CRT(fwscanf) { return fscan(a[0], a[1], 2, a + 2, 1, 0); }
CRT(scanf) { iob(); return fscan(A32(&g_iob[0]), a[0], 1, a + 1, 0, 0); }
CRT(scanf_s) { iob(); return fscan(A32(&g_iob[0]), a[0], 1, a + 1, 0, 1); }
CRT(__stdio_common_vsscanf) { return sscan_n(a[2], a[3], a[4], VA(6), a[0] & 1); }
CRT(__stdio_common_vswscanf) { return sscan_w(a[2], a[3], a[4], VA(6), (a[0] & 2) != 0, a[0] & 1); }
CRT(__stdio_common_vfscanf) { return fscan(a[2], a[3], 1, VA(5), 0, a[0] & 1); }
CRT(__stdio_common_vfwscanf) { return fscan(a[2], a[3], 2, VA(5), (a[0] & 2) != 0, a[0] & 1); }

/* ---------------------------------------------------------------- files by descriptor, paths, directories */
extern uint32_t pe2_fd_handle(int fd); extern int file_fd(uint32_t h);
static int hflags(uint32_t f) {
    int o = (f & 3) == 1 ? O_WRONLY : (f & 3) == 2 ? O_RDWR : O_RDONLY;
    if (f & 8) o |= O_APPEND; if (f & 0x100) o |= O_CREAT; if (f & 0x200) o |= O_TRUNC; if (f & 0x400) o |= O_EXCL; return o;
}
static uint32_t do_open(char *p, uint32_t fl, uint32_t mode) { if (p && (fl & 0x203)) pe2_cow(p); int fd = p ? open(p, hflags(fl), (mode & 0x80) ? 0644 : 0444) : -1; int e = errno; free(p); if (fd < 0) { errno = e; return fail(); } return (uint32_t)fd; }
CRT(_open) { return do_open(hpath(a[0]), a[1], a[2]); }
CRT(_wopen) { return do_open(hwpath(a[0]), a[1], a[2]); }
CRTN(wopen_cxx, "?_wopen@@YAHPB_WHH@Z") { return do_open(hwpath(a[0]), a[1], a[2]); }
CRTN(open_cxx, "?_open@@YAHPBDHH@Z") { return do_open(hpath(a[0]), a[1], a[2]); }
CRT(_sopen) { return do_open(hpath(a[0]), a[1], a[3]); }
CRT(_wsopen) { return do_open(hwpath(a[0]), a[1], a[3]); }
CRT(_sopen_s) { uint32_t fd = do_open(hpath(a[1]), a[2], a[4]); *(uint32_t *)P(a[0]) = fd; return fd == (uint32_t)-1 ? *perr() : 0; }
CRT(_wsopen_s) { uint32_t fd = do_open(hwpath(a[1]), a[2], a[4]); *(uint32_t *)P(a[0]) = fd; return fd == (uint32_t)-1 ? *perr() : 0; }
CRT(_creat) { return do_open(hpath(a[0]), 0x301, a[1]); }
CRT(_wcreat) { return do_open(hwpath(a[0]), 0x301, a[1]); }
CRT(_close) { return close((int)a[0]) ? fail() : 0; }
CRT(_read) { ssize_t n = read((int)a[0], P(a[1]), a[2]); return n < 0 ? fail() : (uint32_t)n; }
CRT(_write) { ssize_t n = write((int)a[0], P(a[1]), a[2]); return n < 0 ? fail() : (uint32_t)n; }
CRT(_lseek) { off_t r = lseek((int)a[0], (int32_t)a[1], (int)a[2]); return r < 0 ? fail() : (uint32_t)r; }
CRT(_lseeki64) { off_t r = lseek((int)a[0], I64(a, 1), (int)a[3]); return r < 0 ? (fail(), (uint64_t)-1) : (uint64_t)r; }
CRT(_tell) { return (uint32_t)lseek((int)a[0], 0, SEEK_CUR); }
CRT(_telli64) { return (uint64_t)lseek((int)a[0], 0, SEEK_CUR); }
CRT(_eof) { int fd = (int)a[0]; off_t c = lseek(fd, 0, SEEK_CUR), e = lseek(fd, 0, SEEK_END); lseek(fd, c, SEEK_SET); return c < 0 ? fail() : c >= e; }
CRT(_filelength) { struct stat s; return fstat((int)a[0], &s) ? fail() : (uint32_t)s.st_size; }
CRT(_filelengthi64) { struct stat s; return fstat((int)a[0], &s) ? (fail(), (uint64_t)-1) : (uint64_t)s.st_size; }
CRT(_commit) { return fsync((int)a[0]) ? fail() : 0; }
CRT(_chsize) { return ftruncate((int)a[0], a[1]) ? fail() : 0; }
CRT(_chsize_s) { return ftruncate((int)a[0], I64(a, 1)) ? (uint32_t)werr(errno) : 0; }
/* a pipe between two descriptors of this process (VLC's interrupt and spawn code); _O_NOINHERIT keeps it from children */
CRT(_pipe) {
    int p[2]; if (pipe(p)) return fail();
    if (a[2] & 0x80) { fcntl(p[0], F_SETFD, FD_CLOEXEC); fcntl(p[1], F_SETFD, FD_CLOEXEC); }
    ((uint32_t *)P(a[0]))[0] = (uint32_t)p[0]; ((uint32_t *)P(a[0]))[1] = (uint32_t)p[1]; return 0;
}
CRT(_dup) { int r = dup((int)a[0]); return r < 0 ? fail() : (uint32_t)r; }
CRT(_dup2) { return dup2((int)a[0], (int)a[1]) < 0 ? fail() : 0; }
CRT(_isatty) { return isatty((int)a[0]) ? 0x40 : 0; }
CRT(_setmode) { return 0x4000; }   /* the previous mode: text */
CRT(_locking) { return 0; }
CRT(_umask) { return 022; }
CRT(_umask_s) { if (a[1]) *(uint32_t *)P(a[1]) = 022; return 0; }
CRT(_get_osfhandle) { return pe2_fd_handle((int)a[0]); }
CRT(_open_osfhandle) { int fd = file_fd(a[0]); return fd < 0 ? (seterr(9), (uint32_t)-1) : (uint32_t)fd; }
static uint32_t pcall(char *p, int (*fn)(const char *)) { int r = p ? fn(p) : -1; int e = errno; free(p); if (r) { errno = e; return fail(); } return 0; }
static int mkdir1(const char *p) { return mkdir(p, 0755); }
CRT(_mkdir) { return pcall(hpath(a[0]), mkdir1); }
CRT(_wmkdir) { return pcall(hwpath(a[0]), mkdir1); }
CRT(_rmdir) { return pcall(hpath(a[0]), rmdir); }
CRT(_wrmdir) { return pcall(hwpath(a[0]), rmdir); }
CRT(remove) { return pcall(hpath(a[0]), unlink); }
CRT(_unlink) { return pcall(hpath(a[0]), unlink); }
CRT(_wremove) { return pcall(hwpath(a[0]), unlink); }
CRT(_wunlink) { return pcall(hwpath(a[0]), unlink); }
CRT(rename) { char *x = hpath(a[0]), *y = hpath(a[1]); int r = x && y ? rename(x, y) : -1; int e = errno; free(x); free(y); if (r) { errno = e; return fail(); } return 0; }
CRT(_wrename) { char *x = hwpath(a[0]), *y = hwpath(a[1]); int r = x && y ? rename(x, y) : -1; int e = errno; free(x); free(y); if (r) { errno = e; return fail(); } return 0; }
CRT(_chdir) { return K32("SetCurrentDirectoryA", a[0]) ? 0 : (seterr(2), (uint32_t)-1); }
CRT(_wchdir) { return K32("SetCurrentDirectoryW", a[0]) ? 0 : (seterr(2), (uint32_t)-1); }
CRT(_chmod) { return 0; }
CRT(_wchmod) { return 0; }
static int acc(const char *p) { return access(p, F_OK); }
static __thread int t_accmode;
static int accm(const char *p) { return access(p, (t_accmode & 2 ? W_OK : 0) | (t_accmode & 4 ? R_OK : 0) | F_OK); }
CRT(_access) { t_accmode = (int)a[1]; return pcall(hpath(a[0]), a[1] ? accm : acc); }
CRT(_waccess) { t_accmode = (int)a[1]; return pcall(hwpath(a[0]), a[1] ? accm : acc); }
CRT(_access_s) { t_accmode = (int)a[1]; return pcall(hpath(a[0]), a[1] ? accm : acc) ? *perr() : 0; }
CRT(_waccess_s) { t_accmode = (int)a[1]; return pcall(hwpath(a[0]), a[1] ? accm : acc) ? *perr() : 0; }
CRT(_getcwd) {
    uint32_t n = K32("GetCurrentDirectoryA", 0, 0); uint32_t buf = a[0], cap = a[1];
    if (!buf) { cap = cap > n ? cap : n; buf = A32(lo_alloc(cap + 1, 1)); } else if (n > cap) { seterr(34); return 0; }
    K32("GetCurrentDirectoryA", cap, buf); return buf;
}
CRT(_wgetcwd) {
    uint32_t n = K32("GetCurrentDirectoryW", 0, 0); uint32_t buf = a[0], cap = a[1];
    if (!buf) { cap = cap > n ? cap : n; buf = A32(lo_alloc(2 * (cap + 1), 1)); } else if (n > cap) { seterr(34); return 0; }
    K32("GetCurrentDirectoryW", cap, buf); return buf;
}
CRT(_getdcwd) { uint32_t b[2] = {a[1], a[2]}; return n_msvcrt__getcwd(b); }
CRT(_wgetdcwd) { uint32_t b[2] = {a[1], a[2]}; return n_msvcrt__wgetcwd(b); }
CRT(_getdrive) { return 3; }
CRT(_fullpath) {
    uint32_t cap = a[0] ? a[2] : 1024, buf = a[0] ? a[0] : A32(lo_alloc(1024, 1));
    uint32_t n = K32("GetFullPathNameA", a[1], cap, buf, 0); return n && n < cap ? buf : 0;
}
CRT(_wfullpath) {
    uint32_t cap = a[0] ? a[2] : 1024, buf = a[0] ? a[0] : A32(lo_alloc(2048, 1));
    uint32_t n = K32("GetFullPathNameW", a[1], cap, buf, 0); return n && n < cap ? buf : 0;
}
/* _splitpath / _makepath on Windows paths */
static void splitp(const char *p, char *dr, char *di, char *fn, char *ex) {
    const char *s = p; if (dr) dr[0] = 0; if (p[0] && p[1] == ':') { if (dr) { dr[0] = p[0]; dr[1] = ':'; dr[2] = 0; } s = p + 2; }
    const char *sl = 0, *dot = 0; for (const char *q = s; *q; q++) { if (*q == '\\' || *q == '/') { sl = q; dot = 0; } else if (*q == '.') dot = q; }
    const char *f = sl ? sl + 1 : s; if (di) { size_t n = (size_t)(f - s); memcpy(di, s, n); di[n] = 0; }
    const char *e = dot ? dot : f + strlen(f); if (fn) { memcpy(fn, f, (size_t)(e - f)); fn[e - f] = 0; } if (ex) strcpy(ex, dot ? dot : "");
}
CRT(_splitpath) { splitp(S(0), a[1] ? S(1) : 0, a[2] ? S(2) : 0, a[3] ? S(3) : 0, a[4] ? S(4) : 0); return 0; }
CRT(_splitpath_s) { splitp(S(0), a[1] ? S(1) : 0, a[3] ? S(3) : 0, a[5] ? S(5) : 0, a[7] ? S(7) : 0); return 0; }
static void wsplit(uint32_t *a, int stride) {
    char *u = w2u(WS(0)), dr[8], di[1024], fn[512], ex[256]; splitp(u, dr, di, fn, ex); free(u);
    char *parts[4] = {dr, di, fn, ex}; for (int i = 0; i < 4; i++) { uint32_t d = a[1 + i * stride]; if (d) u2w(parts[i], P(d), stride == 2 ? a[2 + i * 2] : 512); }
}
CRT(_wsplitpath) { wsplit(a, 1); return 0; }
CRT(_wsplitpath_s) { wsplit(a, 2); return 0; }
static void makep(char *o, const char *dr, const char *di, const char *fn, const char *ex) {
    o[0] = 0; if (dr && *dr) { o[0] = dr[0]; o[1] = ':'; o[2] = 0; }
    if (di && *di) { strcat(o, di); char l = di[strlen(di) - 1]; if (l != '\\' && l != '/') strcat(o, "\\"); }
    if (fn) strcat(o, fn); if (ex && *ex) { if (*ex != '.') strcat(o, "."); strcat(o, ex); }
}
CRT(_makepath) { makep(S(0), a[1] ? S(1) : 0, a[2] ? S(2) : 0, a[3] ? S(3) : 0, a[4] ? S(4) : 0); return 0; }
CRT(_makepath_s) { char t[2048]; makep(t, a[2] ? S(2) : 0, a[3] ? S(3) : 0, a[4] ? S(4) : 0, a[5] ? S(5) : 0); snprintf(S(0), a[1], "%s", t); return 0; }
CRT(_wmakepath) {
    char *p[4] = {0}; for (int i = 0; i < 4; i++) p[i] = a[1 + i] ? w2u(WS(1 + i)) : 0;
    char t[2048]; makep(t, p[0], p[1], p[2], p[3]); for (int i = 0; i < 4; i++) free(p[i]); u2w(t, WS(0), 1024); return 0;
}
/* _stat: the layouts differ by the widths of the size and the times */
static void fill_stat(uint8_t *o, const struct stat *s, int kind) {
    uint16_t m = S_ISDIR(s->st_mode) ? 0x4000 | 0x40 : 0x8000; m |= 0x100; if (s->st_mode & S_IWUSR) m |= 0x80; m |= (m & 0x1c0) >> 3 | (m & 0x1c0) >> 6;
    uint32_t dev = 2; uint16_t one = 1;
    if (kind == 0) { memset(o, 0, 36); memcpy(o, &dev, 4); memcpy(o + 6, &m, 2); memcpy(o + 8, &one, 2); memcpy(o + 16, &dev, 4);   /* _stat32 */
        uint32_t sz = (uint32_t)s->st_size, t1 = (uint32_t)s->st_atime, t2 = (uint32_t)s->st_mtime, t3 = (uint32_t)s->st_ctime; memcpy(o + 20, &sz, 4); memcpy(o + 24, &t1, 4); memcpy(o + 28, &t2, 4); memcpy(o + 32, &t3, 4); }
    else if (kind == 1) { memset(o, 0, 48); memcpy(o, &dev, 4); memcpy(o + 6, &m, 2); memcpy(o + 8, &one, 2); memcpy(o + 16, &dev, 4);   /* _stat64i32 */
        uint32_t sz = (uint32_t)s->st_size; int64_t t1 = s->st_atime, t2 = s->st_mtime, t3 = s->st_ctime; memcpy(o + 20, &sz, 4); memcpy(o + 24, &t1, 8); memcpy(o + 32, &t2, 8); memcpy(o + 40, &t3, 8); }
    else if (kind == 2) { memset(o, 0, 56); memcpy(o, &dev, 4); memcpy(o + 6, &m, 2); memcpy(o + 8, &one, 2); memcpy(o + 16, &dev, 4);   /* _stat64 */
        int64_t sz = s->st_size, t1 = s->st_atime, t2 = s->st_mtime, t3 = s->st_ctime; memcpy(o + 24, &sz, 8); memcpy(o + 32, &t1, 8); memcpy(o + 40, &t2, 8); memcpy(o + 48, &t3, 8); }
    else { memset(o, 0, 48); memcpy(o, &dev, 4); memcpy(o + 6, &m, 2); memcpy(o + 8, &one, 2); memcpy(o + 16, &dev, 4);   /* _stat32i64 */
        int64_t sz = s->st_size; uint32_t t1 = (uint32_t)s->st_atime, t2 = (uint32_t)s->st_mtime, t3 = (uint32_t)s->st_ctime; memcpy(o + 24, &sz, 8); memcpy(o + 32, &t1, 4); memcpy(o + 36, &t2, 4); memcpy(o + 40, &t3, 4); }
}
static uint32_t pstat(char *p, uint32_t out, int kind) {
    struct stat s; if (p) { size_t n = strlen(p); while (n > 1 && p[n - 1] == '/') p[--n] = 0; }
    int r = p ? stat(p, &s) : -1; int e = errno; free(p); if (r) { errno = e; return fail(); } fill_stat(P(out), &s, kind); return 0;
}
static uint32_t fdstat(uint32_t fd, uint32_t out, int kind) { struct stat s; if (fstat((int)fd, &s)) return fail(); fill_stat(P(out), &s, kind); return 0; }
CRT(_stat) { return pstat(hpath(a[0]), a[1], 0); }
CRT(_stat32) { return pstat(hpath(a[0]), a[1], 0); }
CRT(_stat64i32) { return pstat(hpath(a[0]), a[1], 1); }
CRT(_stat64) { return pstat(hpath(a[0]), a[1], 2); }
CRT(_stati64) { return pstat(hpath(a[0]), a[1], 3); }
CRT(_stat32i64) { return pstat(hpath(a[0]), a[1], 3); }
CRT(_wstat) { return pstat(hwpath(a[0]), a[1], 0); }
CRT(_wstat32) { return pstat(hwpath(a[0]), a[1], 0); }
CRT(_wstat64i32) { return pstat(hwpath(a[0]), a[1], 1); }
CRT(_wstat64) { return pstat(hwpath(a[0]), a[1], 2); }
CRT(_wstati64) { return pstat(hwpath(a[0]), a[1], 3); }
CRT(_wstat32i64) { return pstat(hwpath(a[0]), a[1], 3); }
CRT(_fstat) { return fdstat(a[0], a[1], 0); }
CRT(_fstat32) { return fdstat(a[0], a[1], 0); }
CRT(_fstat64i32) { return fdstat(a[0], a[1], 1); }
CRT(_fstat64) { return fdstat(a[0], a[1], 2); }
CRT(_fstati64) { return fdstat(a[0], a[1], 3); }
CRT(_fstat32i64) { return fdstat(a[0], a[1], 3); }
/* _findfirst: kernel32's own directory search, its record copied into each CRT layout */
static int64_t ft2t(const uint8_t *ft) { uint64_t v; memcpy(&v, ft, 8); return v ? (int64_t)((v - 116444736000000000ull) / 10000000ull) : -1; }
static void fdout(const uint8_t *fd, uint8_t *o, int kind, int wide) {
    uint32_t at; memcpy(&at, fd, 4); int64_t tc = ft2t(fd + 4), ta = ft2t(fd + 12), tw = ft2t(fd + 20); uint32_t hi, lo; memcpy(&hi, fd + 28, 4); memcpy(&lo, fd + 32, 4);
    int64_t sz = (int64_t)((uint64_t)hi << 32 | lo); int name;
    memcpy(o, &at, 4);
    if (kind == 0) { uint32_t t[4] = {(uint32_t)tc, (uint32_t)ta, (uint32_t)tw, (uint32_t)sz}; memcpy(o + 4, t, 16); name = 20; }   /* _finddata32_t */
    else if (kind == 1) { memcpy(o + 8, &tc, 8); memcpy(o + 16, &ta, 8); memcpy(o + 24, &tw, 8); uint32_t s32 = (uint32_t)sz; memcpy(o + 32, &s32, 4); name = 36; }   /* 64i32 */
    else if (kind == 2) { memcpy(o + 8, &tc, 8); memcpy(o + 16, &ta, 8); memcpy(o + 24, &tw, 8); memcpy(o + 32, &sz, 8); name = 40; }   /* 64 */
    else { uint32_t t[3] = {(uint32_t)tc, (uint32_t)ta, (uint32_t)tw}; memcpy(o + 4, t, 12); memcpy(o + 16, &sz, 8); name = 24; }   /* 32i64 */
    if (wide) memcpy(o + name, fd + 44, 520); else memcpy(o + name, fd + 44, 260);
}
static __thread uint8_t *t_fd;
static uint8_t *fdbuf(void) { if (!t_fd) t_fd = lo_alloc(600, 1); return t_fd; }
static uint32_t ffirst(uint32_t spec, uint32_t out, int kind, int wide) {
    uint8_t *b = fdbuf(); uint32_t h = K32(wide ? "FindFirstFileW" : "FindFirstFileA", spec, A32(b));
    if (h == 0xffffffffu || !h) { seterr(2); return (uint32_t)-1; } fdout(b, P(out), kind, wide); return h;
}
static uint32_t fnext(uint32_t h, uint32_t out, int kind, int wide) {
    uint8_t *b = fdbuf(); if (!K32(wide ? "FindNextFileW" : "FindNextFileA", h, A32(b))) { seterr(2); return (uint32_t)-1; } fdout(b, P(out), kind, wide); return 0;
}
CRT(_findfirst) { return ffirst(a[0], a[1], 0, 0); }
CRT(_findfirst32) { return ffirst(a[0], a[1], 0, 0); }
CRT(_findfirst64i32) { return ffirst(a[0], a[1], 1, 0); }
CRT(_findfirst64) { return ffirst(a[0], a[1], 2, 0); }
CRT(_findfirsti64) { return ffirst(a[0], a[1], 3, 0); }
CRT(_findfirst32i64) { return ffirst(a[0], a[1], 3, 0); }
CRT(_findnext) { return fnext(a[0], a[1], 0, 0); }
CRT(_findnext32) { return fnext(a[0], a[1], 0, 0); }
CRT(_findnext64i32) { return fnext(a[0], a[1], 1, 0); }
CRT(_findnext64) { return fnext(a[0], a[1], 2, 0); }
CRT(_findnexti64) { return fnext(a[0], a[1], 3, 0); }
CRT(_findnext32i64) { return fnext(a[0], a[1], 3, 0); }
CRT(_wfindfirst) { return ffirst(a[0], a[1], 0, 1); }
CRT(_wfindfirst32) { return ffirst(a[0], a[1], 0, 1); }
CRT(_wfindfirst64i32) { return ffirst(a[0], a[1], 1, 1); }
CRT(_wfindfirst64) { return ffirst(a[0], a[1], 2, 1); }
CRT(_wfindfirsti64) { return ffirst(a[0], a[1], 3, 1); }
CRT(_wfindnext) { return fnext(a[0], a[1], 0, 1); }
CRT(_wfindnext32) { return fnext(a[0], a[1], 0, 1); }
CRT(_wfindnext64i32) { return fnext(a[0], a[1], 1, 1); }
CRT(_wfindnext64) { return fnext(a[0], a[1], 2, 1); }
CRT(_wfindnexti64) { return fnext(a[0], a[1], 3, 1); }
CRT(_findclose) { return K32("FindClose", a[0]) ? 0 : (uint32_t)-1; }

/* ---------------------------------------------------------------- time */
static uint32_t tmout(const struct tm *t, uint32_t dst) {
    int32_t *o = dst ? P(dst) : (int32_t *)tstatic(1024);
    o[0] = t->tm_sec; o[1] = t->tm_min; o[2] = t->tm_hour; o[3] = t->tm_mday; o[4] = t->tm_mon; o[5] = t->tm_year; o[6] = t->tm_wday; o[7] = t->tm_yday; o[8] = t->tm_isdst;
    return A32(o);
}
static void tmin(uint32_t src, struct tm *t) {
    const int32_t *o = P(src); memset(t, 0, sizeof *t);
    t->tm_sec = o[0]; t->tm_min = o[1]; t->tm_hour = o[2]; t->tm_mday = o[3]; t->tm_mon = o[4]; t->tm_year = o[5]; t->tm_wday = o[6]; t->tm_yday = o[7]; t->tm_isdst = o[8];
}
static time_t t32(uint32_t p) { return (time_t)*(int32_t *)P(p); }
static time_t t64(uint32_t p) { int64_t v; memcpy(&v, P(p), 8); return (time_t)v; }
CRT(time) { time_t t = time(0); if (a[0]) *(int32_t *)P(a[0]) = (int32_t)t; return (uint32_t)t; }
CRT(_time32) { time_t t = time(0); if (a[0]) *(int32_t *)P(a[0]) = (int32_t)t; return (uint32_t)t; }
CRT(_time64) { int64_t t = time(0); if (a[0]) memcpy(P(a[0]), &t, 8); return (uint64_t)t; }
#define TMF(nm, conv, rd) CRT(nm) { struct tm r; time_t t = rd(a[0]); if (!conv(&t, &r)) return 0; return tmout(&r, 0); }
TMF(localtime, localtime_r, t32) TMF(_localtime32, localtime_r, t32) TMF(_localtime64, localtime_r, t64)
TMF(gmtime, gmtime_r, t32) TMF(_gmtime32, gmtime_r, t32) TMF(_gmtime64, gmtime_r, t64)
#define TMFS(nm, conv, rd) CRT(nm) { struct tm r; time_t t = rd(a[1]); if (!conv(&t, &r)) return 22; tmout(&r, a[0]); return 0; }
TMFS(_localtime32_s, localtime_r, t32) TMFS(_localtime64_s, localtime_r, t64) TMFS(_gmtime32_s, gmtime_r, t32) TMFS(_gmtime64_s, gmtime_r, t64)
CRT(localtime_s) { struct tm r; time_t t = t64(a[1]); if (!localtime_r(&t, &r)) return 22; tmout(&r, a[0]); return 0; }
CRT(gmtime_s) { struct tm r; time_t t = t64(a[1]); if (!gmtime_r(&t, &r)) return 22; tmout(&r, a[0]); return 0; }
CRT(mktime) { struct tm t; tmin(a[0], &t); time_t r = mktime(&t); tmout(&t, a[0]); return (uint32_t)r; }
CRT(_mktime32) { struct tm t; tmin(a[0], &t); time_t r = mktime(&t); tmout(&t, a[0]); return (uint32_t)r; }
CRT(_mktime64) { struct tm t; tmin(a[0], &t); time_t r = mktime(&t); tmout(&t, a[0]); return (uint64_t)r; }
CRT(_mkgmtime64) { struct tm t; tmin(a[0], &t); time_t r = timegm(&t); tmout(&t, a[0]); return (uint64_t)r; }
CRT(_mkgmtime32) { struct tm t; tmin(a[0], &t); time_t r = timegm(&t); tmout(&t, a[0]); return (uint32_t)r; }
CRT(_mkgmtime) { struct tm t; tmin(a[0], &t); time_t r = timegm(&t); tmout(&t, a[0]); return (uint32_t)r; }
static uint32_t ctm(time_t t) { struct tm r; if (!localtime_r(&t, &r)) return 0; char *o = (char *)tstatic(1100); strftime(o, 32, "%a %b %d %H:%M:%S %Y\n", &r); return A32(o); }
static uint32_t wctm(time_t t) { uint32_t n = ctm(t); if (!n) return 0; wc *o = (wc *)tstatic(1200); widen(P(n), o); return A32(o); }
CRT(ctime) { return ctm(t32(a[0])); }
CRT(_ctime32) { return ctm(t32(a[0])); }
CRT(_ctime64) { return ctm(t64(a[0])); }
CRT(_wctime) { return wctm(t32(a[0])); }
CRT(_wctime32) { return wctm(t32(a[0])); }
CRT(_wctime64) { return wctm(t64(a[0])); }
CRT(asctime) { struct tm t; tmin(a[0], &t); char *o = (char *)tstatic(1100); strftime(o, 32, "%a %b %d %H:%M:%S %Y\n", &t); return A32(o); }
CRT(_wasctime) { struct tm t; tmin(a[0], &t); char b[32]; strftime(b, 32, "%a %b %d %H:%M:%S %Y\n", &t); wc *o = (wc *)tstatic(1200); widen(b, o); return A32(o); }
CRT(strftime) { struct tm t; tmin(a[3], &t); return (uint32_t)strftime(S(0), a[1], S(2), &t); }
CRT(_strftime_l) { struct tm t; tmin(a[3], &t); return (uint32_t)strftime(S(0), a[1], S(2), &t); }
CRT(wcsftime) {
    struct tm t; tmin(a[3], &t); char f[512], o[1024]; narrowize(WS(2), f, sizeof f); size_t n = strftime(o, sizeof o, f, &t);
    if (n >= a[1]) return 0; widen(o, WS(0)); return (uint32_t)n;
}
CRT(difftime) { return RD(difftime((time_t)(int32_t)a[0], (time_t)(int32_t)a[1])); }
CRT(_difftime32) { return RD(difftime((time_t)(int32_t)a[0], (time_t)(int32_t)a[1])); }
CRT(_difftime64) { return RD(difftime((time_t)I64(a, 0), (time_t)I64(a, 2))); }
static uint64_t g_t0;
__attribute__((constructor)) static void crt_t0(void) { struct timeval v; gettimeofday(&v, 0); g_t0 = (uint64_t)v.tv_sec * 1000 + v.tv_usec / 1000; }
CRT(clock) { struct timeval v; gettimeofday(&v, 0); return (uint32_t)((uint64_t)v.tv_sec * 1000 + v.tv_usec / 1000 - g_t0); }   /* CLOCKS_PER_SEC = 1000 */
static void ftimeb(uint32_t p, int wide64) {
    struct timeval v; gettimeofday(&v, 0); uint8_t *o = P(p); int16_t ms = (int16_t)(v.tv_usec / 1000), tz = 0, dst = 0;
    if (wide64) { int64_t s = v.tv_sec; memcpy(o, &s, 8); memcpy(o + 8, &ms, 2); memcpy(o + 10, &tz, 2); memcpy(o + 12, &dst, 2); }
    else { int32_t s = (int32_t)v.tv_sec; memcpy(o, &s, 4); memcpy(o + 4, &ms, 2); memcpy(o + 6, &tz, 2); memcpy(o + 8, &dst, 2); }
}
CRT(_ftime) { ftimeb(a[0], 0); return 0; }
CRT(_ftime32) { ftimeb(a[0], 0); return 0; }
CRT(_ftime64) { ftimeb(a[0], 1); return 0; }
CRT(_ftime32_s) { ftimeb(a[0], 0); return 0; }
CRT(_ftime64_s) { ftimeb(a[0], 1); return 0; }
CRT(_ftime_s) { ftimeb(a[0], 0); return 0; }
static int32_t g_daylight, g_timezone; static uint32_t g_tzname[2];
CRT(_tzset) { tzset(); g_daylight = daylight; g_timezone = (int32_t)timezone; return 0; }
DATA(d_daylight, "_daylight") { return A32(&g_daylight); }
DATA(d_timezone, "_timezone") { return A32(&g_timezone); }
/* the C library's error texts, a table of 43 strings as Microsoft's has (_sys_nerr entries) */
static uint32_t g_errlist[43];
DATA(d_sys_errlist, "_sys_errlist") { if (!g_errlist[0]) for (int i = 0; i < 43; i++) g_errlist[i] = A32(lodup(strerror(i))); return A32(g_errlist); }
DATA(d_tzname, "_tzname") { if (!g_tzname[0]) { g_tzname[0] = A32(lodup(tzname[0])); g_tzname[1] = A32(lodup(tzname[1])); } return A32(g_tzname); }
/* the ucrt forms are functions that return the same variables' addresses */
CRT(__tzname) { if (!g_tzname[0]) { g_tzname[0] = A32(lodup(tzname[0])); g_tzname[1] = A32(lodup(tzname[1])); } return A32(g_tzname); }
CRT(__daylight) { return A32(&g_daylight); }
CRT(__timezone) { return A32(&g_timezone); }
CRT(_get_daylight) { *(int32_t *)P(a[0]) = g_daylight; return 0; }
CRT(_get_timezone) { *(int32_t *)P(a[0]) = g_timezone; return 0; }
static void datestr(char *o, int date) { time_t t = time(0); struct tm r; localtime_r(&t, &r); strftime(o, 16, date ? "%m/%d/%y" : "%H:%M:%S", &r); }
CRT(_strdate) { datestr(S(0), 1); return a[0]; }
CRT(_strtime) { datestr(S(0), 0); return a[0]; }
CRT(_strdate_s) { if (a[1] < 9) return 34; datestr(S(0), 1); return 0; }
CRT(_strtime_s) { if (a[1] < 9) return 34; datestr(S(0), 0); return 0; }
CRT(_wstrdate) { char t[16]; datestr(t, 1); widen(t, WS(0)); return a[0]; }
CRT(_wstrtime) { char t[16]; datestr(t, 0); widen(t, WS(0)); return a[0]; }
CRT(_wstrdate_s) { if (a[1] < 9) return 34; char t[16]; datestr(t, 1); widen(t, WS(0)); return 0; }
CRT(_wstrtime_s) { if (a[1] < 9) return 34; char t[16]; datestr(t, 0); widen(t, WS(0)); return 0; }
static uint32_t do_utime(char *p, uint32_t tb, int wide64) {
    struct utimbuf u, *up = 0;
    if (tb) { if (wide64) { int64_t x[2]; memcpy(x, P(tb), 16); u.actime = (time_t)x[0]; u.modtime = (time_t)x[1]; } else { int32_t x[2]; memcpy(x, P(tb), 8); u.actime = x[0]; u.modtime = x[1]; } up = &u; }
    int r = p ? utime(p, up) : -1; int e = errno; free(p); if (r) { errno = e; return fail(); } return 0;
}
CRT(_utime) { return do_utime(hpath(a[0]), a[1], 0); }
CRT(_utime32) { return do_utime(hpath(a[0]), a[1], 0); }
CRT(_utime64) { return do_utime(hpath(a[0]), a[1], 1); }
CRT(_wutime) { return do_utime(hwpath(a[0]), a[1], 0); }
CRT(_wutime32) { return do_utime(hwpath(a[0]), a[1], 0); }
CRT(_wutime64) { return do_utime(hwpath(a[0]), a[1], 1); }
CRT(_futime64) { return 0; }
CRT(_futime) { return 0; }

/* ---------------------------------------------------------------- environment, arguments */
static pthread_mutex_t g_envm = PTHREAD_MUTEX_INITIALIZER;
static struct { char name[64]; uint32_t val; int wide; } g_envc[256]; static int g_nenvc;
static uint32_t envget(const char *name, int wide) {
    char nb[64]; snprintf(nb, sizeof nb, "%s", name); uint32_t nlo = A32(lodup(nb)), wn = 0;
    if (wide) { wn = A32(lo_alloc(2 * 64, 1)); u2w(nb, P(wn), 63); }
    uint32_t need = wide ? K32("GetEnvironmentVariableW", wn, 0, 0) : K32("GetEnvironmentVariableA", nlo, 0, 0);
    uint32_t r = 0;
    if (need) {
        uint32_t buf = A32(lo_alloc(need * (wide ? 2 : 1) + 2, 1));
        if (wide) K32("GetEnvironmentVariableW", wn, buf, need); else K32("GetEnvironmentVariableA", nlo, buf, need);
        pthread_mutex_lock(&g_envm);   /* one copy per name: the pointer stays valid as Windows' does */
        int i = 0; for (; i < g_nenvc; i++) if (g_envc[i].wide == wide && !strcasecmp(g_envc[i].name, nb)) break;
        if (i == g_nenvc && g_nenvc < 256) { snprintf(g_envc[i].name, 64, "%s", nb); g_envc[i].wide = wide; g_nenvc++; }
        if (i < 256) { uint32_t old = g_envc[i].val; if (old && !(wide ? wcmp(P(old), P(buf), ~0u, 0) : strcmp(P(old), P(buf)))) { lo_free(P(buf)); buf = old; } else g_envc[i].val = buf; }
        pthread_mutex_unlock(&g_envm); r = buf;
    }
    lo_free(P(nlo)); if (wn) lo_free(P(wn)); return r;
}
CRT(getenv) { return a[0] ? envget(S(0), 0) : 0; }
CRT(_wgetenv) { if (!a[0]) return 0; char *u = w2u(WS(0)); uint32_t r = envget(u, 1); free(u); return r; }
CRT(getenv_s) { uint32_t v = envget(S(3), 0); uint32_t n = v ? (uint32_t)strlen(P(v)) + 1 : 0; *(uint32_t *)P(a[0]) = n; if (!v) { if (a[1] && a[2]) S(1)[0] = 0; return 0; } if (n > a[2]) return 34; memcpy(S(1), P(v), n); return 0; }
CRT(_wgetenv_s) { char *u = w2u(WS(3)); uint32_t v = envget(u, 1); free(u); uint32_t n = v ? wlen(P(v)) + 1 : 0; *(uint32_t *)P(a[0]) = n; if (!v) { if (a[1] && a[2]) WS(1)[0] = 0; return 0; } if (n > a[2]) return 34; memcpy(WS(1), P(v), 2 * n); return 0; }
CRT(_dupenv_s) { uint32_t v = envget(S(2), 0); *(uint32_t *)P(a[0]) = v ? A32(lodup(P(v))) : 0; if (a[1]) *(uint32_t *)P(a[1]) = v ? (uint32_t)strlen(P(v)) + 1 : 0; return 0; }
CRT(_wdupenv_s) { char *u = w2u(WS(2)); uint32_t v = envget(u, 1); free(u); *(uint32_t *)P(a[0]) = v ? A32(lowdup(P(v))) : 0; if (a[1]) *(uint32_t *)P(a[1]) = v ? wlen(P(v)) + 1 : 0; return 0; }
static uint32_t putenv1(const char *s) {
    const char *eq = strchr(s, '='); if (!eq) return (uint32_t)-1; char n[256]; size_t l = (size_t)(eq - s); if (l >= sizeof n) return (uint32_t)-1; memcpy(n, s, l); n[l] = 0;
    char *nl = lodup(n), *vl = lodup(eq + 1); uint32_t r = K32("SetEnvironmentVariableA", A32(nl), eq[1] ? A32(vl) : 0); lo_free(nl); lo_free(vl); return r ? 0 : (uint32_t)-1;
}
CRT(_putenv) { return putenv1(S(0)); }
CRT(_wputenv) { char *u = w2u(WS(0)); uint32_t r = putenv1(u); free(u); return r; }
CRT(_putenv_s) { char t[1024]; snprintf(t, sizeof t, "%s=%s", S(0), S(1)); return putenv1(t) ? 22 : 0; }
CRT(_wputenv_s) { char *n = w2u(WS(0)), *v = w2u(WS(1)); char t[1024]; snprintf(t, sizeof t, "%s=%s", n, v); free(n); free(v); return putenv1(t) ? 22 : 0; }
/* argv the Windows way: quotes group, backslashes before a quote escape it */
static uint32_t g_argc, g_argv, g_wargv, g_env, g_wenv, g_acmd, g_wcmd, g_pgm, g_wpgm;
static pthread_once_t g_args_once = PTHREAD_ONCE_INIT;
static void parse_args(void) {
    const char *cl = P(K32("GetCommandLineA", 0)); char *buf = lo_alloc((uint32_t)strlen(cl) + 2, 1);
    uint32_t *av = lo_alloc(4 * (uint32_t)(strlen(cl) / 2 + 3), 1), n = 0; const char *s = cl; char *d = buf;
    for (;;) {
        while (*s == ' ' || *s == '\t') s++; if (!*s) break; av[n++] = A32(d); int q = 0;
        for (; *s; ) {
            if (*s == '\\') { int bs = 0; while (*s == '\\') { bs++; s++; } if (*s == '"') { for (int i = 0; i < bs / 2; i++) *d++ = '\\'; if (bs & 1) { *d++ = '"'; s++; } } else for (int i = 0; i < bs; i++) *d++ = '\\'; continue; }
            if (*s == '"') { if (q && s[1] == '"') { *d++ = '"'; s += 2; continue; } q = !q; s++; continue; }
            if (!q && (*s == ' ' || *s == '\t')) break; *d++ = *s++;
        }
        *d++ = 0;
    }
    av[n] = 0; g_argc = n; g_argv = A32(av);
    uint32_t *wv = lo_alloc(4 * (n + 1), 1); for (uint32_t i = 0; i < n; i++) { const char *x = P(av[i]); wc *w = lo_alloc(2 * ((uint32_t)strlen(x) + 1), 0); widen(x, w); wv[i] = A32(w); } g_wargv = A32(wv);
    g_acmd = K32("GetCommandLineA", 0); g_wcmd = K32("GetCommandLineW", 0); g_pgm = n ? av[0] : A32(lodup("")); g_wpgm = n ? wv[0] : A32(lowdup((const wc *)u"\0"));
    /* the environment block, as pointer arrays */
    const char *eb = P(K32("GetEnvironmentStrings", 0)); uint32_t cnt = 0; for (const char *p = eb; p && *p; p += strlen(p) + 1) cnt++;
    uint32_t *ev = lo_alloc(4 * (cnt + 1), 1), *wev = lo_alloc(4 * (cnt + 1), 1); uint32_t k = 0;
    for (const char *p = eb; p && *p; p += strlen(p) + 1) { if (*p == '=') continue; ev[k] = A32(lodup(p)); wc *w = lo_alloc(2 * ((uint32_t)strlen(p) + 1), 0); widen(p, w); wev[k] = A32(w); k++; }
    g_env = A32(ev); g_wenv = A32(wev);
}
static void args(void) { pthread_once(&g_args_once, parse_args); }
CRT(__getmainargs) { args(); *(uint32_t *)P(a[0]) = g_argc; *(uint32_t *)P(a[1]) = g_argv; *(uint32_t *)P(a[2]) = g_env; return 0; }
CRT(__wgetmainargs) { args(); *(uint32_t *)P(a[0]) = g_argc; *(uint32_t *)P(a[1]) = g_wargv; *(uint32_t *)P(a[2]) = g_wenv; return 0; }
CRT(__p___argc) { args(); return A32(&g_argc); }
CRT(__p___argv) { args(); return A32(&g_argv); }
CRT(__p___wargv) { args(); return A32(&g_wargv); }
CRT(__p__environ) { args(); return A32(&g_env); }
CRT(__p___initenv) { args(); return A32(&g_env); }   /* the environment main() was given (Julius reads it at start) */
CRT(__p__wenviron) { args(); return A32(&g_wenv); }
CRT(__p__acmdln) { args(); return A32(&g_acmd); }
CRT(__p__wcmdln) { args(); return A32(&g_wcmd); }
CRT(__p__pgmptr) { args(); return A32(&g_pgm); }
DATA(d_argc, "__argc") { args(); return A32(&g_argc); }
DATA(d_argv, "__argv") { args(); return A32(&g_argv); }
DATA(d_wargv, "__wargv") { args(); return A32(&g_wargv); }
DATA(d_environ, "_environ") { args(); return A32(&g_env); }
DATA(d_wenviron, "_wenviron") { args(); return A32(&g_wenv); }
DATA(d_initenv, "__initenv") { args(); return A32(&g_env); }
DATA(d_winitenv, "__winitenv") { args(); return A32(&g_wenv); }
DATA(d_acmdln, "_acmdln") { args(); return A32(&g_acmd); }
DATA(d_wcmdln, "_wcmdln") { args(); return A32(&g_wcmd); }
DATA(d_pgmptr, "_pgmptr") { args(); return A32(&g_pgm); }
DATA(d_wpgmptr, "_wpgmptr") { args(); return A32(&g_wpgm); }
CRT(_get_pgmptr) { args(); *(uint32_t *)P(a[0]) = g_pgm; return 0; }
CRT(_get_wpgmptr) { args(); *(uint32_t *)P(a[0]) = g_wpgm; return 0; }
CRT(_configure_narrow_argv) { args(); return 0; }
CRT(_configure_wide_argv) { args(); return 0; }
CRT(_initialize_narrow_environment) { args(); return 0; }
CRT(_initialize_wide_environment) { args(); return 0; }
CRT(_get_initial_narrow_environment) { args(); return g_env; }
CRT(_get_initial_wide_environment) { args(); return g_wenv; }
static uint32_t skip_prog(uint32_t cl, int wide) {   /* the command line after the program's name */
    uint32_t i = 0; int q = 0;
#define CH(j) (wide ? ((const wc *)P(cl))[j] : ((const uint8_t *)P(cl))[j])
    while (CH(i) && (q || (CH(i) != ' ' && CH(i) != '\t'))) { if (CH(i) == '"') q = !q; i++; }
    while (CH(i) == ' ' || CH(i) == '\t') i++;
    return cl + i * (wide ? 2 : 1);
#undef CH
}
CRT(_get_narrow_winmain_command_line) { args(); return skip_prog(g_acmd, 0); }
CRT(_get_wide_winmain_command_line) { args(); return skip_prog(g_wcmd, 1); }
static uint32_t g_osver = 7601, g_winver = 0x601, g_winmajor = 6, g_winminor = 1;
DATA(d_osver, "_osver") { return A32(&g_osver); }
DATA(d_winver, "_winver") { return A32(&g_winver); }
DATA(d_winmajor, "_winmajor") { return A32(&g_winmajor); }
DATA(d_winminor, "_winminor") { return A32(&g_winminor); }
CRT(_get_osver) { *(uint32_t *)P(a[0]) = g_osver; return 0; }
CRT(_get_winver) { *(uint32_t *)P(a[0]) = g_winver; return 0; }
CRT(_get_winmajor) { *(uint32_t *)P(a[0]) = g_winmajor; return 0; }
CRT(_get_winminor) { *(uint32_t *)P(a[0]) = g_winminor; return 0; }

/* ---------------------------------------------------------------- start-up and exit */
/* _initterm runs a table of the program's constructors; _initterm_e stops at the first that fails */
CRT(_initterm) { uint32_t z = 0; for (uint32_t p = a[0]; p < a[1]; p += 4) { uint32_t f = *(uint32_t *)P(p); if (f) pe2_callback(f, &z, 0); } return 0; }
CRT(_initterm_e) { uint32_t z = 0; for (uint32_t p = a[0]; p < a[1]; p += 4) { uint32_t f = *(uint32_t *)P(p); if (f) { uint32_t r = (uint32_t)pe2_callback(f, &z, 0); if (r) return r; } } return 0; }
static pthread_mutex_t g_exm = PTHREAD_MUTEX_INITIALIZER;
static uint32_t *g_atexit; static int g_natexit, g_capatexit, g_exiting;
static uint32_t *g_quick; static int g_nquick, g_capquick;
static void push(uint32_t **v, int *n, int *cap, uint32_t f) {
    pthread_mutex_lock(&g_exm); if (*n == *cap) { *cap = *cap ? *cap * 2 : 64; *v = realloc(*v, 4 * (size_t)*cap); } (*v)[(*n)++] = f; pthread_mutex_unlock(&g_exm);
}
static void run_list(uint32_t **v, int *n) {
    uint32_t z = 0;
    for (;;) { pthread_mutex_lock(&g_exm); if (!*n) { pthread_mutex_unlock(&g_exm); break; } uint32_t f = (*v)[--(*n)]; pthread_mutex_unlock(&g_exm); if (f) pe2_callback(f, &z, 0); }
}
static void run_atexit(void) { if (__sync_lock_test_and_set(&g_exiting, 1)) return; run_list(&g_atexit, &g_natexit); fflush(0); }
CRT(atexit) { push(&g_atexit, &g_natexit, &g_capatexit, a[0]); return 0; }
CRT(_onexit) { push(&g_atexit, &g_natexit, &g_capatexit, a[0]); return a[0]; }
CRT(_crt_atexit) { push(&g_atexit, &g_natexit, &g_capatexit, a[0]); return 0; }
CRT(_crt_at_quick_exit) { push(&g_quick, &g_nquick, &g_capquick, a[0]); return 0; }
CRT(at_quick_exit) { push(&g_quick, &g_nquick, &g_capquick, a[0]); return 0; }
/* a DLL's own table (its begin and end pointers, as VS 2005-2013 runtimes pass them) */
CRT(__dllonexit) {
    uint32_t *pb = P(a[1]), *pe = P(a[2]); uint32_t b = *pb, e = *pe, n = b ? (e - b) / 4 : 0, cap = b ? lo_size(P(b)) / 4 : 0;
    if (n + 1 > cap) { uint32_t nc = cap ? cap * 2 : 32; uint8_t *nb = b ? lo_realloc(P(b), 4 * nc, 0) : lo_alloc(4 * nc, 1); if (!nb) return 0; b = A32(nb); }
    ((uint32_t *)P(b))[n] = a[0]; *pb = b; *pe = b + 4 * (n + 1); return a[0];
}
/* the Universal CRT's tables: {first, last, end} */
CRT(_initialize_onexit_table) { if (!a[0]) return (uint32_t)-1; uint32_t *t = P(a[0]); if (!t[0]) t[0] = t[1] = t[2] = 0; return 0; }
CRT(_register_onexit_function) {
    uint32_t *t = P(a[0]); if (!t) return (uint32_t)-1; pthread_mutex_lock(&g_exm);
    if (t[1] == t[2]) { uint32_t n = t[0] ? (t[2] - t[0]) / 4 : 0, nc = n ? n * 2 : 32; uint8_t *nb = t[0] ? lo_realloc(P(t[0]), 4 * nc, 0) : lo_alloc(4 * nc, 1); if (!nb) { pthread_mutex_unlock(&g_exm); return (uint32_t)-1; } uint32_t used = t[0] ? t[1] - t[0] : 0; t[0] = A32(nb); t[1] = t[0] + used; t[2] = t[0] + 4 * nc; }
    *(uint32_t *)P(t[1]) = a[1]; t[1] += 4; pthread_mutex_unlock(&g_exm); return 0;
}
CRT(_execute_onexit_table) {
    uint32_t *t = P(a[0]); if (!t) return (uint32_t)-1; pthread_mutex_lock(&g_exm); uint32_t f = t[0], l = t[1]; t[0] = t[1] = t[2] = 0; pthread_mutex_unlock(&g_exm);
    uint32_t z = 0; for (uint32_t p = l; f && p > f; ) { p -= 4; uint32_t fn = *(uint32_t *)P(p); if (fn) pe2_callback(fn, &z, 0); }
    if (f) lo_free(P(f)); return 0;
}
static void die(uint32_t code) { fflush(0); K32("ExitProcess", code); _exit((int)code); }
/* with PE2_TRACE, which code called exit (runtime/k32_core.c ExitProcess then says only the code) */
extern __thread int pe2_exit_named;
static void exit_from(const char *how, uint32_t *a) {
    if (!getenv("PE2_TRACE")) return;
    char where[160]; pe2_describe_code(a[-1], where, sizeof where);
    fprintf(stderr, "crt: %s(%u) called from %s\n", how, a[0], where); pe2_exit_named = 1;
}
CRT(exit) { exit_from("exit", a); run_atexit(); die(a[0]); return 0; }
CRT(_exit) { exit_from("_exit", a); die(a[0]); return 0; }
CRT(_Exit) { exit_from("_Exit", a); die(a[0]); return 0; }
CRT(quick_exit) { exit_from("quick_exit", a); run_list(&g_quick, &g_nquick); die(a[0]); return 0; }
CRT(_cexit) { run_atexit(); return 0; }
CRT(_c_exit) { fflush(0); return 0; }
CRT(abort) {   /* a[-1] is the caller's return address: which of a program's many abort() calls it was */
    char where[160]; pe2_describe_code(a[-1], where, sizeof where);
    fprintf(stderr, "crt: abort() - the program stopped itself (abnormal program termination), called from %s\n", where); die(3); return 0;
}
CRT(terminate) { fprintf(stderr, "crt: terminate() - an exception was not caught\n"); die(3); return 0; }
CRTN(terminate_cxx, "?terminate@@YAXXZ") { fprintf(stderr, "crt: terminate() - an exception was not caught\n"); die(3); return 0; }
CRT(_purecall) { fprintf(stderr, "crt: pure virtual function call\n"); die(3); return 0; }
CRT(_amsg_exit) { fprintf(stderr, "crt: runtime error R60%02u\n", a[0]); die(255); return 0; }
CRT(_invalid_parameter_noinfo) { static int once; if (!once++) fprintf(stderr, "crt: a C runtime function was given an invalid parameter (continuing, as Windows does)\n"); return 0; }
CRT(_invalid_parameter) { static int once; if (!once++) fprintf(stderr, "crt: a C runtime function was given an invalid parameter (continuing)\n"); return 0; }
CRT(_invalid_parameter_noinfo_noreturn) { fprintf(stderr, "crt: invalid parameter (the program stops here)\n"); die(0xc0000417u); return 0; }
CRT(_invoke_watson) { fprintf(stderr, "crt: invalid parameter (the program stops here)\n"); die(0xc0000417u); return 0; }
static uint32_t g_iph, g_pch;
CRT(_set_invalid_parameter_handler) { uint32_t o = g_iph; g_iph = a[0]; return o; }
CRT(_get_invalid_parameter_handler) { return g_iph; }
CRT(_set_thread_local_invalid_parameter_handler) { uint32_t o = g_iph; g_iph = a[0]; return o; }
CRT(_set_purecall_handler) { uint32_t o = g_pch; g_pch = a[0]; return o; }
CRT(_get_purecall_handler) { return g_pch; }
CRT(_set_abort_behavior) { return 0; }
CRT(_set_error_mode) { return 0; }
CRT(_crt_debugger_hook) { return 0; }
CRT(__crtSetUnhandledExceptionFilter) { return 0; }
CRT(__set_app_type) { return 0; }
CRT(_set_app_type) { return 0; }
CRT(__setusermatherr) { return 0; }
CRT(__lconv_init) { return 0; }
CRT(_register_thread_local_exe_atexit_callback) { return 0; }
CRT(__clean_type_info_names_internal) { return 0; }
CRT(_seh_filter_exe) { return 0; }   /* EXCEPTION_CONTINUE_SEARCH: the program's own handlers decide */
CRT(_seh_filter_dll) { return 0; }
CRT(_XcptFilter) { return 0; }
CRT(__CppXcptFilter) { return 0; }
CRT(_encode_pointer) { return a[0]; }
CRT(_decode_pointer) { return a[0]; }
CRT(_encoded_null) { return 0; }
CRT(_set_controlfp) { return 0; }
CRT(__security_init_cookie) { return 0; }
CRT(_except1) { return RD(D(a, 3)); }   /* hands back the result the math routine computed */
static uint32_t g_adjust_fdiv, g_sys_nerr = 43, g_ioinfo_ptrs[64]; static double g_huge = HUGE_VAL;
DATA(d_adjust_fdiv, "_adjust_fdiv") { return A32(&g_adjust_fdiv); }
DATA(d_sys_nerr, "__sys_nerr") { return A32(&g_sys_nerr); }
DATA(d_sys_nerr2, "_sys_nerr") { return A32(&g_sys_nerr); }
DATA(d_huge, "_HUGE") { return A32(&g_huge); }
DATA(d_pioinfo, "__pioinfo") { if (!g_ioinfo_ptrs[0]) { uint8_t *z = lo_alloc(64 * 32, 1); for (int i = 0; i < 64; i++) g_ioinfo_ptrs[i] = A32(z); } return A32(g_ioinfo_ptrs); }
DATA(d_badioinfo, "__badioinfo") { static uint8_t *z; if (!z) z = lo_alloc(64, 1); return A32(z); }
/* the runtime's own numbered locks */
static pthread_mutex_t g_locks[64]; static pthread_once_t g_lk_once = PTHREAD_ONCE_INIT;
static void lk_init(void) { pthread_mutexattr_t at; pthread_mutexattr_init(&at); pthread_mutexattr_settype(&at, PTHREAD_MUTEX_RECURSIVE); for (int i = 0; i < 64; i++) pthread_mutex_init(&g_locks[i], &at); }
CRT(_lock) { pthread_once(&g_lk_once, lk_init); pthread_mutex_lock(&g_locks[a[0] & 63]); return 0; }
CRT(_unlock) { pthread_once(&g_lk_once, lk_init); pthread_mutex_unlock(&g_locks[a[0] & 63]); return 0; }
CRT(_lock_locales) { return 0; }
CRT(_unlock_locales) { return 0; }

/* ---------------------------------------------------------------- threads and processes */
CRT(_beginthreadex) { return K32("CreateThread", a[0], a[1], a[2], a[3], a[4], a[5]); }
CRT(_beginthread) { uint32_t h = K32("CreateThread", 0, a[1], a[0], a[2], 0, 0); return h ? h : (uint32_t)-1; }
CRT(_endthreadex) { K32("ExitThread", a[0]); return 0; }
CRT(_endthread) { K32("ExitThread", 0); return 0; }
CRT(_getpid) { return (uint32_t)getpid(); }
CRT(system) { return a[0] ? (seterr(2), (uint32_t)-1) : 0; }
CRT(_wsystem) { return a[0] ? (seterr(2), (uint32_t)-1) : 0; }
CRT(_popen) { seterr(2); return 0; }
CRT(_wpopen) { seterr(2); return 0; }
CRT(_pclose) { return (uint32_t)-1; }
#define NOPROC(nm) CRT(nm) { seterr(2); return (uint32_t)-1; }
NOPROC(_spawnl) NOPROC(_spawnlp) NOPROC(_spawnv) NOPROC(_spawnvp) NOPROC(_spawnve) NOPROC(_wspawnl) NOPROC(_wspawnv) NOPROC(_wspawnvp)
NOPROC(_execl) NOPROC(_execlp) NOPROC(_execv) NOPROC(_execvp) NOPROC(_wexecv) NOPROC(_wexecl) NOPROC(_wexecvp) NOPROC(_cwait)
CRT(signal) { return 0; }   /* SIG_DFL */
CRT(raise) { if (a[0] == 22) { fprintf(stderr, "crt: raise(SIGABRT)\n"); die(3); } return 0; }
CRT(_getch) { return (uint32_t)getchar(); }
CRT(_getche) { return (uint32_t)getchar(); }
CRT(_kbhit) { return 0; }
CRT(_cputs) { fputs(S(0), stdout); return 0; }
CRT(_cprintf) { FMTN(a[0], a + 1); fwrite(o.b, 1, o.n, stdout); DONE((int)o.n); }
CRT(_getpid_) { return (uint32_t)getpid(); }

/* ---------------------------------------------------------------- sorting, searching, random */
static uint32_t g_cmp;
static int cmpcall(uint32_t f, uint32_t x, uint32_t y) { uint32_t ar[2] = {x, y}; return (int)(int32_t)pe2_callback(f, ar, 2); }
static void swapb(uint8_t *x, uint8_t *y, uint32_t n) { while (n--) { uint8_t t = *x; *x++ = *y; *y++ = t; } }
/* an in-place quicksort: the program's comparison only ever sees pointers into its own array */
static void qs(uint8_t *b, uint32_t n, uint32_t w, uint32_t f) {
    while (n > 1) {
        if (n < 12) { for (uint32_t i = 1; i < n; i++) for (uint32_t j = i; j > 0 && cmpcall(f, A32(b + (j - 1) * w), A32(b + j * w)) > 0; j--) swapb(b + (j - 1) * w, b + j * w, w); return; }
        uint32_t m = n / 2, l = n - 1;
        if (cmpcall(f, A32(b), A32(b + m * w)) > 0) swapb(b, b + m * w, w);
        if (cmpcall(f, A32(b + m * w), A32(b + l * w)) > 0) swapb(b + m * w, b + l * w, w);
        if (cmpcall(f, A32(b), A32(b + m * w)) > 0) swapb(b, b + m * w, w);
        swapb(b + m * w, b + l * w, w);   /* the pivot waits at the end */
        uint32_t s = 0; for (uint32_t i = 0; i < l; i++) if (cmpcall(f, A32(b + i * w), A32(b + l * w)) < 0) { if (i != s) swapb(b + i * w, b + s * w, w); s++; }
        swapb(b + s * w, b + l * w, w);
        if (s < n - 1 - s) { qs(b, s, w, f); b += (s + 1) * w; n = n - s - 1; } else { qs(b + (s + 1) * w, n - s - 1, w, f); n = s; }
    }
}
CRT(qsort) { (void)g_cmp; if (a[1] > 1 && a[2]) qs(P(a[0]), a[1], a[2], a[3]); return 0; }
static int cmpcall_s(uint32_t f, uint32_t ctx, uint32_t x, uint32_t y) { uint32_t ar[3] = {ctx, x, y}; return (int)(int32_t)pe2_callback(f, ar, 3); }
CRT(qsort_s) {   /* the context comes first in the comparison's arguments */
    uint8_t *b = P(a[0]); uint32_t n = a[1], w = a[2], f = a[3], c = a[4];
    for (uint32_t i = 1; i < n; i++) for (uint32_t j = i; j > 0 && cmpcall_s(f, c, A32(b + (j - 1) * w), A32(b + j * w)) > 0; j--) swapb(b + (j - 1) * w, b + j * w, w);
    return 0;
}
CRT(bsearch) {
    uint32_t lo = 0, hi = a[2]; while (lo < hi) { uint32_t m = (lo + hi) / 2, p = a[1] + m * a[3]; int r = cmpcall(a[4], a[0], p); if (!r) return p; if (r < 0) hi = m; else lo = m + 1; }
    return 0;
}
CRT(_lfind) { uint32_t n = *(uint32_t *)P(a[2]); for (uint32_t i = 0; i < n; i++) { uint32_t p = a[1] + i * a[3]; if (!cmpcall(a[4], a[0], p)) return p; } return 0; }
static __thread uint32_t t_rand = 1;
CRT(rand) { t_rand = t_rand * 214013u + 2531011u; return (t_rand >> 16) & 0x7fff; }   /* Microsoft's generator */
CRT(srand) { t_rand = a[0]; return 0; }
CRT(rand_s) { *(uint32_t *)P(a[0]) = arc4random(); return 0; }
CRT(abs) { int32_t v = (int32_t)a[0]; return (uint32_t)(v < 0 ? -v : v); }
CRT(labs) { int32_t v = (int32_t)a[0]; return (uint32_t)(v < 0 ? -v : v); }
CRT(llabs) { int64_t v = I64(a, 0); return (uint64_t)(v < 0 ? -v : v); }
CRT(_abs64) { int64_t v = I64(a, 0); return (uint64_t)(v < 0 ? -v : v); }
CRT(div) { int32_t x = (int32_t)a[0], y = (int32_t)a[1]; return (uint32_t)(x / y) | (uint64_t)(uint32_t)(x % y) << 32; }
CRT(ldiv) { int32_t x = (int32_t)a[0], y = (int32_t)a[1]; return (uint32_t)(x / y) | (uint64_t)(uint32_t)(x % y) << 32; }
CRT(_rotl) { uint32_t v = a[0], s = a[1] & 31; return s ? v << s | v >> (32 - s) : v; }
CRT(_rotr) { uint32_t v = a[0], s = a[1] & 31; return s ? v >> s | v << (32 - s) : v; }
CRT(_lrotl) { uint32_t v = a[0], s = a[1] & 31; return s ? v << s | v >> (32 - s) : v; }
CRT(_lrotr) { uint32_t v = a[0], s = a[1] & 31; return s ? v >> s | v << (32 - s) : v; }
CRT(_byteswap_ulong) { return __builtin_bswap32(a[0]); }
CRT(_byteswap_ushort) { return __builtin_bswap16((uint16_t)a[0]); }
CRT(_byteswap_uint64) { return __builtin_bswap64((uint64_t)I64(a, 0)); }
CRT(_swab) { uint8_t *s = P(a[0]), *d = P(a[1]); for (uint32_t i = 0; i + 1 < a[2]; i += 2) { uint8_t t = s[i]; d[i] = s[i + 1]; d[i + 1] = t; } return 0; }

/* ---------------------------------------------------------------- math */
#define M1(nm, fn) CRT(nm) { return RD(fn(D(a, 0))); }
#define M2(nm, fn) CRT(nm) { return RD(fn(D(a, 0), D(a, 2))); }
#define MF1(nm, fn) CRT(nm) { return RD(fn(F(a[0]))); }
#define MF2(nm, fn) CRT(nm) { return RD(fn(F(a[0]), F(a[1]))); }
M1(sqrt, sqrt) M1(sin, sin) M1(cos, cos) M1(tan, tan) M1(asin, asin) M1(acos, acos) M1(atan, atan) M1(sinh, sinh) M1(cosh, cosh) M1(tanh, tanh)
M1(exp, exp) M1(log, log) M1(log10, log10) M1(log2, log2) M1(exp2, exp2) M1(floor, floor) M1(ceil, ceil) M1(fabs, fabs) M1(round, round) M1(trunc, trunc)
M1(rint, rint) M1(nearbyint, nearbyint) M1(cbrt, cbrt) M1(expm1, expm1) M1(log1p, log1p) M1(asinh, asinh) M1(acosh, acosh) M1(atanh, atanh) M1(erf, erf) M1(erfc, erfc)
M1(tgamma, tgamma) M1(lgamma, lgamma) M1(_logb, logb) M1(logb, logb)
M2(atan2, atan2) M2(pow, pow) M2(fmod, fmod) M2(_hypot, hypot) M2(hypot, hypot) M2(_copysign, copysign) M2(copysign, copysign) M2(fmin, fmin) M2(fmax, fmax)
M2(remainder, remainder) M2(nextafter, nextafter) M2(_nextafter, nextafter) M2(fdim, fdim)
MF1(sqrtf, sqrtf) MF1(sinf, sinf) MF1(cosf, cosf) MF1(tanf, tanf) MF1(asinf, asinf) MF1(acosf, acosf) MF1(atanf, atanf) MF1(expf, expf) MF1(logf, logf)
MF1(log10f, log10f) MF1(log2f, log2f) MF1(floorf, floorf) MF1(ceilf, ceilf) MF1(fabsf, fabsf) MF1(roundf, roundf) MF1(truncf, truncf) MF1(sinhf, sinhf) MF1(coshf, coshf)
MF1(tanhf, tanhf) MF1(cbrtf, cbrtf) MF1(rintf, rintf) MF1(exp2f, exp2f)
MF2(atan2f, atan2f) MF2(powf, powf) MF2(fmodf, fmodf) MF2(copysignf, copysignf) MF2(_copysignf, copysignf) MF2(hypotf, hypotf) MF2(_hypotf, hypotf) MF2(fminf, fminf) MF2(fmaxf, fmaxf)
CRT(_chgsign) { return RD(-D(a, 0)); }
CRT(ldexp) { return RD(ldexp(D(a, 0), (int)a[2])); }
CRT(_scalb) { return RD(scalbn(D(a, 0), (int)a[2])); }
CRT(scalbn) { return RD(scalbn(D(a, 0), (int)a[2])); }
CRT(frexp) { int e; double r = frexp(D(a, 0), &e); *(int32_t *)P(a[2]) = e; return RD(r); }
CRT(modf) { double ip, r = modf(D(a, 0), &ip); memcpy(P(a[2]), &ip, 8); return RD(r); }
CRT(modff) { float ip, r = modff(F(a[0]), &ip); memcpy(P(a[1]), &ip, 4); return RD(r); }
CRT(frexpf) { int e; float r = frexpf(F(a[0]), &e); *(int32_t *)P(a[1]) = e; return RD(r); }
CRT(ldexpf) { return RD(ldexpf(F(a[0]), (int)a[1])); }
CRT(lround) { return (uint32_t)(int32_t)lround(D(a, 0)); }
CRT(lroundf) { return (uint32_t)(int32_t)lroundf(F(a[0])); }
CRT(llround) { return (uint64_t)llround(D(a, 0)); }
CRT(lrint) { return (uint32_t)(int32_t)lrint(D(a, 0)); }
CRT(lrintf) { return (uint32_t)(int32_t)lrintf(F(a[0])); }
CRT(llrint) { return (uint64_t)llrint(D(a, 0)); }
CRT(_isnan) { return isnan(D(a, 0)) ? 1 : 0; }
CRT(_isnanf) { return isnan(F(a[0])) ? 1 : 0; }
CRT(_finite) { return isfinite(D(a, 0)) ? 1 : 0; }
CRT(_finitef) { return isfinite(F(a[0])) ? 1 : 0; }
CRT(_fpclass) {
    double d = D(a, 0); int neg = signbit(d) != 0;
    switch (fpclassify(d)) { case FP_NAN: return 2; case FP_INFINITE: return neg ? 4 : 0x200; case FP_ZERO: return neg ? 0x20 : 0x40;
                             case FP_SUBNORMAL: return neg ? 0x10 : 0x80; default: return neg ? 8 : 0x100; }
}
CRT(_dclass) { switch (fpclassify(D(a, 0))) { case FP_NAN: return 2; case FP_INFINITE: return 1; case FP_ZERO: return 0; case FP_SUBNORMAL: return (uint32_t)-2; default: return (uint32_t)-1; } }
CRT(_ldclass) { switch (fpclassify(D(a, 0))) { case FP_NAN: return 2; case FP_INFINITE: return 1; case FP_ZERO: return 0; case FP_SUBNORMAL: return (uint32_t)-2; default: return (uint32_t)-1; } }
CRT(_fdclass) { switch (fpclassify(F(a[0]))) { case FP_NAN: return 2; case FP_INFINITE: return 1; case FP_ZERO: return 0; case FP_SUBNORMAL: return (uint32_t)-2; default: return (uint32_t)-1; } }
CRT(_dsign) { return signbit(D(a, 0)) ? 0x8000 : 0; }
CRT(_ldsign) { return signbit(D(a, 0)) ? 0x8000 : 0; }
CRT(_fdsign) { return signbit(F(a[0])) ? 0x8000 : 0; }
CRT(_dtest) { double d; memcpy(&d, P(a[0]), 8); switch (fpclassify(d)) { case FP_NAN: return 2; case FP_INFINITE: return 1; case FP_ZERO: return 0; case FP_SUBNORMAL: return (uint32_t)-2; default: return (uint32_t)-1; } }
CRT(nan) { return RD(NAN); }
/* the floating-point unit's settings: the default x86 control word, abstract bits */
CRT(_controlfp) { return 0x9001f; }
CRT(_control87) { return 0x9001f; }
CRT(__control87_2) { if (a[2]) *(uint32_t *)P(a[2]) = 0x9001f; if (a[3]) *(uint32_t *)P(a[3]) = 0x9001f; return 1; }
CRT(_controlfp_s) { if (a[0]) *(uint32_t *)P(a[0]) = 0x9001f; return 0; }
CRT(_clearfp) { return 0; }
CRT(_statusfp) { return 0; }
CRT(_statusfp2) { if (a[0]) *(uint32_t *)P(a[0]) = 0; if (a[1]) *(uint32_t *)P(a[1]) = 0; return 0; }
CRT(_fpreset) { return 0; }
CRT(_set_SSE2_enable) { return 1; }
CRT(__fpecode) { static uint32_t *e; if (!e) e = lo_alloc(4, 1); return A32(e); }
CRT(_get_FMA3_enable) { return 0; }
CRT(_set_FMA3_enable) { return 0; }
/* the compiler's x87 helpers: the argument arrives on the x87 stack and the result goes back on it */
#define CI1(nm, fn) CRT_ST0(nm) { return RD(fn(xst(0))); }
#define CI2(nm, fn) CRT_ST01(nm) { return RD(fn(xst(1), xst(0))); }   /* st1 = first argument, st0 = second */
CI1(_CIsqrt, sqrt) CI1(_CIsin, sin) CI1(_CIcos, cos) CI1(_CItan, tan) CI1(_CIasin, asin) CI1(_CIacos, acos) CI1(_CIatan, atan)
CI1(_CIexp, exp) CI1(_CIlog, log) CI1(_CIlog10, log10) CI1(_CIsinh, sinh) CI1(_CIcosh, cosh) CI1(_CItanh, tanh)
CI2(_CIatan2, atan2) CI2(_CIpow, pow) CI2(_CIfmod, fmod)
CRT_ST0(_ftol) { return (uint64_t)(int64_t)xst(0); }
CRT_ST0(_ftol2) { return (uint64_t)(int64_t)xst(0); }
CRT_ST0(_ftol2_sse) { return (uint64_t)(int64_t)xst(0); }
CRT_ST0(_ftoul2_legacy) { double d = xst(0); return d >= 9223372036854775808.0 ? (uint64_t)(int64_t)(d - 9223372036854775808.0) + 0x8000000000000000ull : (uint64_t)(int64_t)d; }
/* the SSE2 forms: argument and result in xmm0 (and the second argument in xmm1) */
#define SS1(nm, fn) CRT_SSE(nm) { return RSSE(fn(xst(0))); }
#define SS2(nm, fn) CRT_SSE(nm) { return RSSE(fn(xst(0), xst(1))); }
SS1(_libm_sse2_sqrt_precise, sqrt) SS1(_libm_sse2_exp_precise, exp) SS1(_libm_sse2_log_precise, log) SS1(_libm_sse2_log10_precise, log10)
SS1(_libm_sse2_sin_precise, sin) SS1(_libm_sse2_cos_precise, cos) SS1(_libm_sse2_tan_precise, tan) SS1(_libm_sse2_atan_precise, atan)
SS1(_libm_sse2_asin_precise, asin) SS1(_libm_sse2_acos_precise, acos)
SS2(_libm_sse2_pow_precise, pow) SS2(_libm_sse2_atan2_precise, atan2)

/* ---------------------------------------------------------------- locale: the "C" locale, as the program first sees it */
static uint32_t g_lc_names[6], g_lconv; static uint32_t g_lc_cp, g_lc_collate;
CRT(___lc_locale_name_func) { return A32(g_lc_names); }
CRT(___lc_codepage_func) { return g_lc_cp; }
CRT(___lc_collate_cp_func) { return g_lc_collate; }
CRT(___lc_handle_func) { static uint32_t z[6]; return A32(z); }
CRT(___setlc_active_func) { return 0; }
CRT(___unguarded_readlc_active_add_func) { static uint32_t *z; if (!z) z = lo_alloc(4, 1); return A32(z); }
DATA(d_lc_codepage, "__lc_codepage") { return A32(&g_lc_cp); }
DATA(d_lc_collate, "__lc_collate_cp") { return A32(&g_lc_collate); }
CRT(_configthreadlocale) { return 2; }
CRT(setlocale) { static char *c; if (!c) c = lodup("C"); return A32(c); }
CRT(_wsetlocale) { static wc *c; if (!c) { c = lo_alloc(4, 1); c[0] = 'C'; } return A32(c); }
CRT(_create_locale) { return A32(lo_alloc(64, 1)); }
CRT(_wcreate_locale) { return A32(lo_alloc(64, 1)); }
CRT(_free_locale) { return 0; }
CRT(_get_current_locale) { return A32(lo_alloc(64, 1)); }
CRT(localeconv) {
    if (!g_lconv) {
        uint32_t *l = lo_alloc(30 * 4, 1); uint32_t dot = A32(lodup(".")), nil = A32(lodup(""));
        l[0] = dot; for (int i = 1; i < 10; i++) l[i] = nil;
        memset((uint8_t *)(l + 10), 0x7f, 8);   /* int_frac_digits ... n_sign_posn: CHAR_MAX */
        wc *wd = lo_alloc(4, 1); wd[0] = '.'; wc *wn = lo_alloc(2, 1); l[12] = A32(wd); for (int i = 13; i < 22; i++) l[i] = A32(wn);
        g_lconv = A32(l);
    }
    return g_lconv;
}
/* month and day names for the C++ library's time facets */
static const char *DAYS[] = {"Sun", "Sunday", "Mon", "Monday", "Tue", "Tuesday", "Wed", "Wednesday", "Thu", "Thursday", "Fri", "Friday", "Sat", "Saturday"};
static const char *MONS[] = {"Jan", "January", "Feb", "February", "Mar", "March", "Apr", "April", "May", "May", "Jun", "June", "Jul", "July",
                             "Aug", "August", "Sep", "September", "Oct", "October", "Nov", "November", "Dec", "December"};
static uint32_t names_list(const char **v, int n, int wide) {
    char t[512] = ""; for (int i = 0; i < n; i++) { strcat(t, ":"); strcat(t, v[i]); }
    if (!wide) return A32(lodup(t)); wc *w = lo_alloc(2 * ((uint32_t)strlen(t) + 1), 0); widen(t, w); return A32(w);
}
CRT(_Getdays) { return names_list(DAYS, 14, 0); }
CRT(_Getmonths) { return names_list(MONS, 24, 0); }
CRT(_W_Getdays) { return names_list(DAYS, 14, 1); }
CRT(_W_Getmonths) { return names_list(MONS, 24, 1); }
/* __lc_time_data: narrow names, formats, lcid and refcount, then the same names wide and a locale name */
static uint32_t lctime(void) {
    uint32_t *t = lo_alloc(4 * 100, 1), k = 0; const char *ab[7] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}, *fu[7] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
    const char *mab[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}, *mfu[12] = {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"};
    const char *ap[2] = {"AM", "PM"}, *fm[3] = {"MM/dd/yy", "dddd, MMMM dd, yyyy", "HH:mm:ss"};
    for (int w = 0; w < 2; w++) {
#define PUTS(s) do { if (!w) t[k++] = A32(lodup(s)); else { wc *x = lo_alloc(2 * ((uint32_t)strlen(s) + 1), 0); widen(s, x); t[k++] = A32(x); } } while (0)
        for (int i = 0; i < 7; i++) PUTS(ab[i]); for (int i = 0; i < 7; i++) PUTS(fu[i]); for (int i = 0; i < 12; i++) PUTS(mab[i]); for (int i = 0; i < 12; i++) PUTS(mfu[i]);
        for (int i = 0; i < 2; i++) PUTS(ap[i]); for (int i = 0; i < 3; i++) PUTS(fm[i]);
        if (!w) { t[k++] = 0x409; t[k++] = 1; } else PUTS("en-US");
#undef PUTS
    }
    return A32(t);
}
CRT(_Gettnames) { return lctime(); }
CRT(_W_Gettnames) { return lctime(); }
CRT(_Strftime) { struct tm t; tmin(a[3], &t); return (uint32_t)strftime(S(0), a[1], S(2), &t); }
CRT(_Wcsftime) { struct tm t; tmin(a[3], &t); char f[512], o[1024]; narrowize(WS(2), f, sizeof f); size_t n = strftime(o, sizeof o, f, &t); if (n >= a[1]) return 0; widen(o, WS(0)); return (uint32_t)n; }

/* ---------------------------------------------------------------- std::exception and type_info (older runtimes export them) */
/* exception = {vtable, what, owns}; type_info = {vtable, undecorated name, decorated name...} */
static uint32_t g_exc_vt, g_ti_vt;
static uint32_t ecx(void) { return *teb32(TEB_ECX); }
static uint32_t exc_vt(void) {
    if (!g_exc_vt) { uint32_t *v = lo_alloc(12, 1); v[0] = 0; v[1] = pe2_native_addr("msvcrt.dll", "??_Gexception@std@@UAEPAXI@Z"); v[2] = pe2_native_addr("msvcrt.dll", "?what@exception@std@@UBEPBDXZ"); g_exc_vt = A32(v + 1); }
    return g_exc_vt;
}
static void exc_set(uint32_t self, const char *what, int copy) { uint32_t *e = P(self); e[0] = exc_vt(); e[1] = what ? (copy ? A32(lodup(what)) : A32(what)) : 0; e[2] = what && copy; }
static void exc_free(uint32_t self) { uint32_t *e = P(self); if (e[2] && e[1]) lo_free(P(e[1])); e[1] = 0; e[2] = 0; }
THISCALL(exc_ctor0, "??0exception@std@@QAE@XZ", 0) { exc_set(ecx(), 0, 0); return ecx(); }
THISCALL(exc_ctor1, "??0exception@std@@QAE@ABQBD@Z", 1) { const char *w = P(*(uint32_t *)P(a[0])); exc_set(ecx(), w, 1); return ecx(); }
THISCALL(exc_ctor2, "??0exception@std@@QAE@ABQBDH@Z", 2) { const char *w = P(*(uint32_t *)P(a[0])); exc_set(ecx(), w, 0); return ecx(); }
THISCALL(exc_copy, "??0exception@std@@QAE@ABV01@@Z", 1) { uint32_t *o = P(a[0]); exc_set(ecx(), o[1] ? P(o[1]) : 0, (int)o[2]); return ecx(); }
THISCALL(exc_assign, "??4exception@std@@QAEAAV01@ABV01@@Z", 1) { if (a[0] != ecx()) { uint32_t *o = P(a[0]); exc_free(ecx()); uint32_t vt = ((uint32_t *)P(ecx()))[0]; exc_set(ecx(), o[1] ? P(o[1]) : 0, (int)o[2]); ((uint32_t *)P(ecx()))[0] = vt; } return ecx(); }
THISCALL(exc_dtor, "??1exception@std@@UAE@XZ", 0) { exc_free(ecx()); return 0; }
THISCALL(exc_sdel, "??_Gexception@std@@UAEPAXI@Z", 1) { uint32_t s = ecx(); exc_free(s); if (a[0] & 1) w32h_free(P(s)); return s; }
THISCALL(exc_what, "?what@exception@std@@UBEPBDXZ", 0) { static char *u; if (!u) u = lodup("Unknown exception"); uint32_t *e = P(ecx()); return e[1] ? e[1] : A32(u); }
DATA(d_exc_vt, "??_7exception@std@@6B@") { return exc_vt(); }
static uint32_t ti_vt(void) { if (!g_ti_vt) { uint32_t *v = lo_alloc(8, 1); v[1] = pe2_native_addr("msvcrt.dll", "??_Gtype_info@@UAEPAXI@Z"); g_ti_vt = A32(v + 1); } return g_ti_vt; }
DATA(d_ti_vt, "??_7type_info@@6B@") { return ti_vt(); }
THISCALL(ti_dtor, "??1type_info@@UAE@XZ", 0) { return 0; }
THISCALL(ti_sdel, "??_Gtype_info@@UAEPAXI@Z", 1) { return ecx(); }
THISCALL(ti_dtorm, "?_type_info_dtor_internal_method@type_info@@QAEXXZ", 0) { return 0; }
THISCALL(ti_name, "?name@type_info@@QBEPBDXZ", 0) { return ecx() + 9; }   /* the decorated name past its '.' */
THISCALL(ti_name2, "?name@type_info@@QBEPBDPAU__type_info_node@@@Z", 1) { return ecx() + 9; }
THISCALL(ti_raw, "?raw_name@type_info@@QBEPBDXZ", 0) { return ecx() + 8; }
THISCALL(ti_eq, "??8type_info@@QBE_NABV0@@Z", 1) { return strcmp((char *)P(ecx() + 8), (char *)P(a[0] + 8)) == 0; }
THISCALL(ti_eq2, "??8type_info@@QBEHABV0@@Z", 1) { return strcmp((char *)P(ecx() + 8), (char *)P(a[0] + 8)) == 0; }
THISCALL(ti_ne, "??9type_info@@QBE_NABV0@@Z", 1) { return strcmp((char *)P(ecx() + 8), (char *)P(a[0] + 8)) != 0; }
THISCALL(ti_ne2, "??9type_info@@QBEHABV0@@Z", 1) { return strcmp((char *)P(ecx() + 8), (char *)P(a[0] + 8)) != 0; }
THISCALL(ti_before, "?before@type_info@@QBEHABV1@@Z", 1) { return strcmp((char *)P(ecx() + 8), (char *)P(a[0] + 8)) < 0; }
THISCALL(ti_before2, "?before@type_info@@QBE_NABV1@@Z", 1) { return strcmp((char *)P(ecx() + 8), (char *)P(a[0] + 8)) < 0; }

#ifndef __aarch64__
/* setjmp/longjmp: runtime/glue.s, called straight from the program's code (data imports: the import table gets the
   glue's own address). The arm64 pair lives in runtime/arm64/glue.c, which can reach the emulated registers. */
void pe2_setjmp32(void), pe2_longjmp32(void);
PE2_REG(msvcrt, _setjmp, 0, 0, PE2_DATA) { return (uint32_t)(uintptr_t)pe2_setjmp32; }
PE2_REG(msvcrt, _setjmp3, 0, 0, PE2_DATA) { return (uint32_t)(uintptr_t)pe2_setjmp32; }
PE2_REG(msvcrt, longjmp, 0, 0, PE2_DATA) { return (uint32_t)(uintptr_t)pe2_longjmp32; }
#endif
