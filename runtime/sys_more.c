/* kernel32, advapi32 (security), ole32, oleaut32 (BSTR, SAFEARRAY, VARIANT), version, winspool, wtsapi32 and msvcrt
   functions that programs with a window interface use (the Inno Setup compiler, Delphi VCL programs). A function
   that cannot do what Windows does fails the way Windows reports it (an error code), never pretends. */
#include "pe2.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern uint32_t pe2_exe_base;
static void wput(const char *s, uint32_t out, uint32_t cap, uint32_t *n) { uint32_t k = u2w(s, P(out), cap); if (n) *n = k; }
static uint32_t wcopy_ret(const char *s, uint32_t out, uint32_t cap) {   /* GetXxxDirectoryW convention */
    uint32_t need = (uint32_t)strlen(s) + 1; if (!out || cap < need) return need;
    u2w(s, P(out), cap); return need - 1;
}
static uint64_t ft_of(struct timespec t) { return (uint64_t)t.tv_sec * 10000000 + (uint64_t)t.tv_nsec / 100 + 116444736000000000ull; }

/* ---------------- version: the window-interface API reports Windows 7 SP1 (programs of that era and later check
   for at least Vista or 7; the A functions keep reporting XP for the old games) ---------------- */
#define WV_MAJ 6
#define WV_MIN 1
#define WV_BUILD 7601
NATIVE(kernel32, GetVersionExW, 1) {
    uint8_t *v = P(a[0]); uint32_t sz; memcpy(&sz, v, 4);
    if (sz != 276 && sz != 284) { set_last_error(122); return 0; }
    uint32_t f[4] = {WV_MAJ, WV_MIN, WV_BUILD, 2}; memcpy(v + 4, f, 16); memset(v + 20, 0, 256); u2w("Service Pack 1", (uint16_t *)(v + 20), 128);
    if (sz == 284) { uint16_t x[3] = {1, 0, 0x100}; memcpy(v + 276, x, 6); v[282] = 1; v[283] = 0; }
    return 1;
}
/* VerSetConditionMask(ULONGLONG mask, DWORD type, BYTE cond): three bits per field, the field's bit index * 3 */
NATIVE(kernel32, VerSetConditionMask, 4) {
    uint64_t m = a[0] | (uint64_t)a[1] << 32; uint32_t t = a[2], c = a[3] & 7;
    for (int i = 0; i < 8; i++) if (t & (1u << i)) m |= (uint64_t)c << (3 * i);
    return m;
}
static int vcmp(uint64_t have, uint64_t want, int c) {
    switch (c) { case 1: return have == want; case 2: return have > want; case 3: return have >= want; case 4: return have < want; case 5: return have <= want; }
    return 0;
}
NATIVE(kernel32, VerifyVersionInfoW, 4) {
    const uint8_t *v = P(a[0]); uint32_t t = a[1]; uint64_t m = a[2] | (uint64_t)a[3] << 32;
    uint32_t maj, min, build, plat; uint16_t spmaj, spmin; uint8_t prod;
    memcpy(&maj, v + 4, 4); memcpy(&min, v + 8, 4); memcpy(&build, v + 12, 4); memcpy(&plat, v + 16, 4);
    memcpy(&spmaj, v + 276, 2); memcpy(&spmin, v + 278, 2); prod = v[282];
    if (!t) { set_last_error(87); return 0; }
    /* major, minor, service pack major, minor compare as one number with the first given field's condition */
    static const uint32_t hb[4] = {2, 1, 0x20, 0x10}; uint64_t hv = 0, wv = 0; int cond = 0, any = 0;
    uint64_t mine[4] = {WV_MAJ, WV_MIN, 1, 0}, theirs[4] = {maj, min, spmaj, spmin};
    for (int i = 0; i < 4; i++) { hv <<= 16; wv <<= 16; if (t & hb[i]) { int bi = __builtin_ctz(hb[i]); if (!any) cond = (int)(m >> (3 * bi)) & 7; any = 1; hv |= mine[i]; wv |= theirs[i]; } }
    int ok = !any || vcmp(hv, wv, cond);
    if (ok && (t & 4)) ok = vcmp(WV_BUILD, build, (int)(m >> 6) & 7);
    if (ok && (t & 8)) ok = vcmp(2, plat, (int)(m >> 9) & 7);
    if (ok && (t & 0x80)) ok = vcmp(1, prod, (int)(m >> 21) & 7);
    if (!ok) set_last_error(1150);   /* ERROR_OLD_WIN_VERSION */
    return ok;
}
NATIVE(kernel32, GetSystemDefaultUILanguage, 0) { return 0x409; }
NATIVE(kernel32, GetUserDefaultUILanguage, 0) { return 0x409; }
NATIVE(kernel32, SetThreadLocale, 1) { return a[0] == 0x409 || a[0] == 0x400 || a[0] == 0x800 || a[0] == 0; }
NATIVE(kernel32, GetSystemDirectoryW, 2) { return wcopy_ret("C:\\WINDOWS\\system32", a[0], a[1]); }
NATIVE(kernel32, GetSystemWindowsDirectoryW, 2) { return wcopy_ret("C:\\WINDOWS", a[0], a[1]); }
NATIVE(kernel32, GetCPInfoExW, 3) {
    uint32_t cp = a[0] == 0 || a[0] == 3 ? 1252 : a[0] == 1 ? 437 : a[0]; uint8_t *o = P(a[2]);
    if (cp != 1252 && cp != 437 && cp != 65001 && cp != 28591 && cp != 20127) { set_last_error(87); return 0; }
    memset(o, 0, 4 + 2 + 12 + 2 + 4 + 520);
    uint32_t mx = cp == 65001 ? 4 : 1; memcpy(o, &mx, 4); o[4] = '?';
    uint16_t ud = cp == 65001 ? 0xfffd : '?'; memcpy(o + 18, &ud, 2); memcpy(o + 20, &cp, 4);
    char nm[64]; snprintf(nm, sizeof nm, "%u (%s)", cp, cp == 1252 ? "ANSI - Latin I" : cp == 437 ? "OEM - United States" : cp == 65001 ? "UTF-8" : "ISO 8859-1 Latin I");
    u2w(nm, (uint16_t *)(o + 24), 260); return 1;
}
NATIVE(kernel32, MulDiv, 3) {
    int32_t x = (int32_t)a[0], y = (int32_t)a[1], z = (int32_t)a[2]; if (!z) return 0xffffffffu;
    int64_t p = (int64_t)x * y, r = ((p < 0) != (z < 0)) ? (p - z / 2) / z : (p + z / 2) / z;
    if (r > INT32_MAX || r < INT32_MIN) return 0xffffffffu;
    return (uint32_t)(int32_t)r;
}

/* ---------------- dates and files ---------------- */
NATIVE(kernel32, CompareFileTime, 2) {
    uint64_t x, y; memcpy(&x, P(a[0]), 8); memcpy(&y, P(a[1]), 8);
    return x < y ? 0xffffffffu : x > y;
}
NATIVE(kernel32, FileTimeToDosDateTime, 3) {
    uint64_t ft; memcpy(&ft, P(a[0]), 8);
    time_t t = (time_t)((ft - 116444736000000000ull) / 10000000); struct tm tm; gmtime_r(&t, &tm);
    if (tm.tm_year < 80 || tm.tm_year > 207) { set_last_error(87); return 0; }
    uint16_t d = (uint16_t)((tm.tm_year - 80) << 9 | (tm.tm_mon + 1) << 5 | tm.tm_mday), ti = (uint16_t)(tm.tm_hour << 11 | tm.tm_min << 5 | tm.tm_sec / 2);
    if (a[1]) memcpy(P(a[1]), &d, 2); if (a[2]) memcpy(P(a[2]), &ti, 2);
    return 1;
}
NATIVE(kernel32, GetDateFormatW, 6) {
    static pe2_fn f; if (!f) f = pe2_native_fn("kernel32.dll", "GetDateFormatA");
    char t[64]; uint32_t b[6] = {a[0], a[1], a[2], 0, A32(t), sizeof t};
    char *lt = lo_alloc(64, 1); b[4] = A32(lt); uint32_t k = (uint32_t)f(b); snprintf(t, sizeof t, "%s", lt); lo_free(lt);
    if (!k) return 0;
    uint32_t need = (uint32_t)strlen(t) + 1; if (!a[5]) return need; if (a[5] < need) { set_last_error(122); return 0; }
    u2w(t, P(a[4]), a[5]); return need;
}
int file_fd(uint32_t h);
NATIVE(kernel32, GetFileSizeEx, 2) {
    struct stat s; int fd = file_fd(a[0]); if (fd < 0 || fstat(fd, &s)) { set_last_error(6); return 0; }
    int64_t v = s.st_size; memcpy(P(a[1]), &v, 8); return 1;
}
NATIVE(kernel32, SetFilePointerEx, 5) {
    int fd = file_fd(a[0]); if (fd < 0) { set_last_error(6); return 0; }
    int64_t off = (int64_t)(a[1] | (uint64_t)a[2] << 32);
    off_t r = lseek(fd, off, a[4] == 0 ? SEEK_SET : a[4] == 1 ? SEEK_CUR : SEEK_END);
    if (r < 0) { host_errno_to_win(); return 0; }
    if (a[3]) { int64_t v = r; memcpy(P(a[3]), &v, 8); }
    return 1;
}
NATIVE(kernel32, GetFileTime, 4) {
    struct stat s; int fd = file_fd(a[0]); if (fd < 0 || fstat(fd, &s)) { set_last_error(6); return 0; }
    uint64_t c = ft_of(s.st_birthtimespec), x = ft_of(s.st_atimespec), w = ft_of(s.st_mtimespec);
    if (a[1]) memcpy(P(a[1]), &c, 8); if (a[2]) memcpy(P(a[2]), &x, 8); if (a[3]) memcpy(P(a[3]), &w, 8);
    return 1;
}
static char *hostw(uint32_t w) { char *u = w2u(P(w)); if (!u) return 0; char *h = win2host(u); free(u); return h; }
NATIVE(kernel32, DeleteFileW, 1) { char *h = hostw(a[0]); if (!h) { set_last_error(2); return 0; } int r = unlink(h); free(h); if (r) { host_errno_to_win(); return 0; } return 1; }
NATIVE(kernel32, DeleteFileA, 1) { char *h = win2host(P(a[0])); int r = unlink(h); free(h); if (r) { host_errno_to_win(); return 0; } return 1; }
NATIVE(kernel32, RemoveDirectoryW, 1) { char *h = hostw(a[0]); if (!h) { set_last_error(3); return 0; } int r = rmdir(h); free(h); if (r) { host_errno_to_win(); return 0; } return 1; }
NATIVE(kernel32, RemoveDirectoryA, 1) { char *h = win2host(P(a[0])); int r = rmdir(h); free(h); if (r) { host_errno_to_win(); return 0; } return 1; }
NATIVE(kernel32, GetDiskFreeSpaceW, 5) { static pe2_fn f; if (!f) f = pe2_native_fn("kernel32.dll", "GetDiskFreeSpaceA"); uint32_t t[4]; uint32_t b[5] = {0, A32(&t[0]), A32(&t[1]), A32(&t[2]), A32(&t[3])}; uint32_t r = (uint32_t)f(b); for (int i = 0; i < 4; i++) if (a[i + 1]) *(uint32_t *)P(a[i + 1]) = t[i]; return r; }
static uint32_t tempname(char *dir, char *pre, uint32_t unique, char *win);
NATIVE(kernel32, GetTempFileNameW, 4) { char win[600]; uint32_t r = tempname(w2u(P(a[0])), a[1] ? w2u(P(a[1])) : strdup(""), a[2], win); if (r) u2w(win, P(a[3]), 260); return r; }
NATIVE(kernel32, GetTempFileNameA, 4) {   /* TrackMania Nations' installer */
    char win[600]; uint32_t r = tempname(strdup(P(a[0])), strdup(a[1] ? (char *)P(a[1]) : ""), a[2], win);
    if (r) { strncpy(P(a[3]), win, 259); ((char *)P(a[3]))[259] = 0; } return r;
}
static uint32_t tempname(char *dir, char *pre, uint32_t unique, char *win) {   /* frees dir and pre; win: 600 bytes */
    if (!pre) pre = strdup("");
    if (!dir) { free(pre); set_last_error(267); return 0; }
    if (strlen(pre) > 3) pre[3] = 0;
    uint32_t u = unique & 0xffff, r = 0;
    size_t dl = strlen(dir); const char *sep = dl && (dir[dl - 1] == '\\' || dir[dl - 1] == '/') ? "" : "\\";
    if (u) { snprintf(win, 600, "%s%s%s%X.tmp", dir, sep, pre, u); r = u; }
    else for (int tries = 0; tries < 65535 && !r; tries++) {
        uint32_t n = (arc4random() & 0xffff) | 1; snprintf(win, 600, "%s%s%s%X.tmp", dir, sep, pre, n);
        char *h = win2host(win); int fd = open(h, O_CREAT | O_EXCL | O_WRONLY, 0644); free(h);
        if (fd >= 0) { close(fd); r = n; } else if (errno != EEXIST) { host_errno_to_win(); break; }
    }
    free(dir); free(pre);
    return r;
}
/* in place for a string, or one character in the low word (a pointer's high word is never zero here) */
NATIVE(user32, CharUpperA, 1) { if (a[0] >> 16) { for (char *c = P(a[0]); *c; c++) *c = toupper((unsigned char)*c); return a[0]; } return (uint32_t)toupper(a[0] & 0xff); }
NATIVE(user32, CharLowerA, 1) { if (a[0] >> 16) { for (char *c = P(a[0]); *c; c++) *c = tolower((unsigned char)*c); return a[0]; } return (uint32_t)tolower(a[0] & 0xff); }
NATIVE(kernel32, LoadLibraryExW, 3) {
    char *n = w2u(P(a[0])); if (!n) { set_last_error(87); return 0; }
    uint32_t h = pe2_load_library(n); if (!h) { fprintf(stderr, "pe2: LoadLibraryExW(%s) failed\n", n); set_last_error(126); }
    free(n); return h;
}
NATIVE(kernel32, GlobalSize, 1) { return a[0] ? lo_size(P(a[0])) : 0; }
NATIVE(kernel32, VirtualQueryEx, 4) { static pe2_fn f; if (!f) f = pe2_native_fn("kernel32.dll", "VirtualQuery"); return f(a + 1); }
NATIVE(kernel32, WaitForMultipleObjectsEx, 5) { int pe2_apc_run(void); if (a[4] && pe2_apc_run()) return 0xc0; static pe2_fn f; if (!f) f = pe2_native_fn("kernel32.dll", "WaitForMultipleObjects"); return f(a); }
/* only the Gregorian calendar exists here; it has no era names to enumerate */
NATIVE(kernel32, EnumCalendarInfoW, 4) { return 1; }

/* FormatMessage: system messages for the common codes; a given format string is copied with %1..%9 filled from
   an argument array of strings */
static const struct { uint32_t c; const char *t; } g_msgs[] = {
    {0, "The operation completed successfully."}, {1, "Incorrect function."}, {2, "The system cannot find the file specified."},
    {3, "The system cannot find the path specified."}, {5, "Access is denied."}, {6, "The handle is invalid."},
    {8, "Not enough memory resources are available to process this command."}, {32, "The process cannot access the file because it is being used by another process."},
    {80, "The file exists."}, {87, "The parameter is incorrect."}, {122, "The data area passed to a system call is too small."},
    {123, "The filename, directory name, or volume label syntax is incorrect."}, {126, "The specified module could not be found."},
    {183, "Cannot create a file when that file already exists."}, {1400, "Invalid window handle."}, {1150, "The specified program requires a newer version of Windows."},
};
NATIVE(kernel32, FormatMessageW, 7) {
    uint32_t fl = a[0]; char t[2048] = "";
    if (fl & 0x1000) {   /* FROM_SYSTEM */
        const char *m = 0; for (size_t i = 0; i < sizeof g_msgs / sizeof *g_msgs; i++) if (g_msgs[i].c == a[2]) m = g_msgs[i].t;
        if (m) snprintf(t, sizeof t, "%s\r\n", m); else snprintf(t, sizeof t, "Error %u.\r\n", a[2]);
    } else if (fl & 0x400) {   /* FROM_STRING */
        char *f = w2u(P(a[1])); if (!f) { set_last_error(87); return 0; }
        size_t k = 0; for (const char *p = f; *p && k + 1 < sizeof t; p++) {
            if (*p == '%' && p[1] >= '1' && p[1] <= '9' && !(fl & 0x200) && (fl & 0x2000) && a[6]) {
                uint32_t s = ((uint32_t *)P(a[6]))[p[1] - '1']; char *u = s ? w2u(P(s)) : 0; if (u) { k += (size_t)snprintf(t + k, sizeof t - k, "%s", u); free(u); }
                p++; if (p[1] == '!') { const char *e = strchr(p + 2, '!'); if (e) p = e; }
                if (k >= sizeof t) k = sizeof t - 1;
            } else if (*p == '%' && p[1] == 'n') { t[k++] = '\r'; if (k + 1 < sizeof t) t[k++] = '\n'; p++; }
            else t[k++] = *p;
        }
        t[k] = 0; free(f);
    } else { set_last_error(87); return 0; }
    uint32_t n = (uint32_t)strlen(t);
    if (fl & 0x100) { uint16_t *b = lo_alloc(2 * n + 2, 1); u2w(t, b, n + 1); *(uint32_t *)P(a[4]) = A32(b); return wlen(b); }
    if (!a[4] || a[5] <= n) { set_last_error(122); return 0; }
    u2w(t, P(a[4]), a[5]); return wlen(P(a[4]));
}

/* ---------------- resources by enumeration ---------------- */
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t resroot(const uint8_t *img) { uint32_t pe = rd32(img + 0x3c); int dd = rd16(img + pe + 24) == 0x10b ? 96 : 112; return rd32(img + pe + 24 + dd + 16); }
static int wkeq(const uint8_t *img, uint32_t root, uint32_t nm, const uint16_t *w) {   /* resource name entry vs a wide string, ignoring case */
    const uint8_t *s = img + root + (nm & 0x7fffffff); uint16_t n = rd16(s);
    for (uint16_t i = 0; i < n; i++) { uint16_t c = rd16(s + 2 + 2 * i), d = w[i]; if (!d) return 0; if (c < 128) c = (uint16_t)tolower(c); if (d < 128) d = (uint16_t)tolower(d); if (c != d) return 0; }
    return w[n] == 0;
}
static uint32_t resdir_find(const uint8_t *img, uint32_t root, uint32_t dir, uint32_t key) {
    uint16_t n = (uint16_t)(rd16(img + dir + 12) + rd16(img + dir + 14));
    for (uint16_t i = 0; i < n; i++) {
        uint32_t e = dir + 16 + 8 * i, nm = rd32(img + e), off = rd32(img + e + 4);
        if (key == 0xffffffffu) return off;
        if (key >> 16) { if ((nm & 0x80000000) && wkeq(img, root, nm, P(key))) return off; }
        else if (!(nm & 0x80000000) && nm == key) return off;
    }
    return 0;
}
NATIVE(kernel32, EnumResourceNamesW, 4) {
    uint32_t h = a[0] ? a[0] : pe2_exe_base; const uint8_t *img = P(h); uint32_t root = resroot(img);
    uint32_t t = root ? resdir_find(img, root, root, a[1]) : 0;
    if (!(t & 0x80000000)) { set_last_error(1813); return 0; }
    uint32_t dir = root + (t & 0x7fffffff); uint16_t n = (uint16_t)(rd16(img + dir + 12) + rd16(img + dir + 14));
    for (uint16_t i = 0; i < n; i++) {
        uint32_t nm = rd32(img + dir + 16 + 8 * i), name = nm; uint16_t *ws = 0;
        if (nm & 0x80000000) { const uint8_t *s = img + root + (nm & 0x7fffffff); uint16_t k = rd16(s); ws = lo_alloc(2u * k + 2, 1); memcpy(ws, s + 2, 2u * k); name = A32(ws); }
        uint32_t args[4] = {h, a[1], name, a[3]};
        uint32_t r = (uint32_t)pe2_callback(a[2], args, 4); if (ws) lo_free(ws);
        if (!r) break;
    }
    return 1;
}

/* ---------------- atoms (VCL names its window properties with them) ---------------- */
static struct { char n[256]; uint32_t refs; } g_atom[4096]; static pthread_mutex_t g_am = PTHREAD_MUTEX_INITIALIZER;
static uint32_t atom_of(uint32_t p, int add, int del) {
    if (!(p >> 16)) return p;   /* an integer atom */
    char *u = w2u(P(p)); if (!u) return 0;
    if (u[0] == '#' && isdigit((unsigned char)u[1])) { uint32_t v = (uint32_t)atoi(u + 1); free(u); return v < 0xc000 ? v : 0; }
    pthread_mutex_lock(&g_am); uint32_t r = 0, fr = 0xffffffffu;
    for (uint32_t i = 0; i < 4096; i++) { if (g_atom[i].refs && !strcasecmp(g_atom[i].n, u)) { r = 0xc000 + i; if (add) g_atom[i].refs++; break; } if (!g_atom[i].refs && fr == 0xffffffffu) fr = i; }
    if (!r && add && fr != 0xffffffffu) { snprintf(g_atom[fr].n, 256, "%s", u); g_atom[fr].refs = 1; r = 0xc000 + fr; }
    (void)del; pthread_mutex_unlock(&g_am); free(u);
    if (!r) set_last_error(add ? 8 : 2);
    return r;
}
NATIVE(kernel32, GlobalAddAtomW, 1) { return atom_of(a[0], 1, 0); }
NATIVE(kernel32, GlobalFindAtomW, 1) { return atom_of(a[0], 0, 0); }
NATIVE(kernel32, AddAtomW, 1) { return atom_of(a[0], 1, 0); }
NATIVE(kernel32, FindAtomW, 1) { return atom_of(a[0], 0, 0); }
static uint32_t atom_del(uint32_t at) {
    if (at < 0xc000) return 0; uint32_t i = at - 0xc000; if (i >= 4096) { set_last_error(6); return at; }
    pthread_mutex_lock(&g_am); if (g_atom[i].refs) g_atom[i].refs--; pthread_mutex_unlock(&g_am); return 0;
}
NATIVE(kernel32, GlobalDeleteAtom, 1) { return atom_del(a[0] & 0xffff); }
NATIVE(kernel32, DeleteAtom, 1) { return atom_del(a[0] & 0xffff); }
/* the ANSI forms (MinGW's gcc 3.4 shared-pointer runtime keeps its state in atoms: OpenArena stopped when
   GetAtomNameA failed) go through the same table */
static uint32_t atom_a(uint32_t p, int add) {
    if (!(p >> 16)) return p;
    const char *s = P(p); size_t n = strlen(s); uint16_t *w = lo_alloc((uint32_t)(2 * n + 2), 1); if (!w) return 0;
    u2w(s, w, (uint32_t)n + 1); uint32_t r = atom_of(A32(w), add, 0); lo_free(w); return r;
}
NATIVE(kernel32, GlobalAddAtomA, 1) { return atom_a(a[0], 1); }
NATIVE(kernel32, GlobalFindAtomA, 1) { return atom_a(a[0], 0); }
NATIVE(kernel32, AddAtomA, 1) { return atom_a(a[0], 1); }
NATIVE(kernel32, FindAtomA, 1) { return atom_a(a[0], 0); }
static uint32_t atom_name(uint32_t at, char *t, size_t cap) {
    at &= 0xffff;
    if (at < 0xc000) snprintf(t, cap, "#%u", at); else if (at - 0xc000 < 4096 && g_atom[at - 0xc000].refs) snprintf(t, cap, "%s", g_atom[at - 0xc000].n); else { set_last_error(6); return 0; }
    return 1;
}
static uint32_t atom_name_a(uint32_t at, char *out, uint32_t cap) {
    char t[260]; if (!atom_name(at, t, sizeof t) || !cap) return 0;
    uint32_t n = (uint32_t)strlen(t); if (n >= cap) n = cap - 1; memcpy(out, t, n); out[n] = 0; return n;
}
NATIVE(kernel32, GlobalGetAtomNameA, 3) { return atom_name_a(a[0], P(a[1]), a[2]); }
NATIVE(kernel32, GetAtomNameA, 3) { return atom_name_a(a[0], P(a[1]), a[2]); }
NATIVE(kernel32, GetAtomNameW, 3) { char t[260]; if (!atom_name(a[0], t, sizeof t)) return 0; uint32_t n; wput(t, a[1], a[2], &n); return n; }
NATIVE(kernel32, GlobalGetAtomNameW, 3) {
    uint32_t at = a[0] & 0xffff; char t[260];
    if (at < 0xc000) snprintf(t, sizeof t, "#%u", at); else if (at - 0xc000 < 4096 && g_atom[at - 0xc000].refs) snprintf(t, sizeof t, "%s", g_atom[at - 0xc000].n); else { set_last_error(6); return 0; }
    uint32_t n; wput(t, a[1], a[2], &n); return n;
}

/* ---------------- advapi32: the program runs as a normal (not administrator) user ---------------- */
NATIVE(advapi32, AllocateAndInitializeSid, 11) {
    uint32_t n = a[1] & 0xff; if (n > 8) { set_last_error(87); return 0; }
    uint8_t *s = lo_alloc(8 + 4 * n, 1); s[0] = 1; s[1] = (uint8_t)n; memcpy(s + 2, P(a[0]), 6);
    for (uint32_t i = 0; i < n; i++) memcpy(s + 8 + 4 * i, &a[2 + i], 4);
    *(uint32_t *)P(a[10]) = A32(s); return 1;
}
NATIVE(advapi32, FreeSid, 1) { if (a[0]) lo_free(P(a[0])); return 0; }
NATIVE(advapi32, EqualSid, 2) { const uint8_t *x = P(a[0]), *y = P(a[1]); if (!x || !y || x[1] != y[1]) return 0; return !memcmp(x, y, 8 + 4u * x[1]); }
NATIVE(advapi32, GetLengthSid, 1) { const uint8_t *x = P(a[0]); return x ? 8 + 4u * x[1] : 0; }
NATIVE(advapi32, OpenThreadToken, 4) { set_last_error(1008); return 0; }   /* ERROR_NO_TOKEN: callers fall back to the process token */
NATIVE(advapi32, GetTokenInformation, 5) {
    uint32_t cls = a[1], len = a[3]; uint8_t *o = P(a[2]); uint32_t need;
    switch (cls) {
    case 2: {   /* TokenGroups: one group, BUILTIN\Users (S-1-5-32-545), enabled */
        need = 4 + 8 + 16; if (a[4]) *(uint32_t *)P(a[4]) = need;
        if (len < need || !o) { set_last_error(122); return 0; }
        uint32_t one = 1, at = 7; memcpy(o, &one, 4); uint32_t sid = a[2] + 12; memcpy(o + 4, &sid, 4); memcpy(o + 8, &at, 4);
        uint8_t s[16] = {1, 2, 0, 0, 0, 0, 0, 5}; uint32_t r1 = 32, r2 = 545; memcpy(s + 8, &r1, 4); memcpy(s + 12, &r2, 4); memcpy(o + 12, s, 16);
        return 1; }
    case 18: case 20: {   /* TokenElevationType: default; TokenElevation: not elevated */
        need = 4; if (a[4]) *(uint32_t *)P(a[4]) = need; if (len < need || !o) { set_last_error(122); return 0; }
        uint32_t v = cls == 18 ? 1 : 0; memcpy(o, &v, 4); return 1; }
    }
    set_last_error(87); return 0;
}
NATIVE(advapi32, InitializeSecurityDescriptor, 2) { if (a[1] != 1) { set_last_error(1338); return 0; } memset(P(a[0]), 0, 20); ((uint8_t *)P(a[0]))[0] = 1; return 1; }
NATIVE(advapi32, SetSecurityDescriptorDacl, 4) {
    uint8_t *sd = P(a[0]); uint16_t ctl; memcpy(&ctl, sd + 2, 2);
    ctl = (uint16_t)((ctl & ~0xcu) | (a[1] ? 4 : 0) | (a[3] ? 8 : 0)); memcpy(sd + 2, &ctl, 2); memcpy(sd + 16, &a[2], 4); return 1;
}

/* ---------------- ole32 ---------------- */
NATIVE(ole32, CoCreateGuid, 1) { uint8_t *g = P(a[0]); arc4random_buf(g, 16); g[7] = (uint8_t)((g[7] & 0x0f) | 0x40); g[8] = (uint8_t)((g[8] & 0x3f) | 0x80); return 0; }
NATIVE(ole32, CoDisconnectObject, 2) { return 0; }
NATIVE(ole32, CoTaskMemAlloc, 1) { return A32(lo_alloc(a[0] ? a[0] : 1, 0)); }
NATIVE(ole32, CoTaskMemRealloc, 2) { return A32(lo_realloc(P(a[0]), a[1] ? a[1] : 1, 0)); }
NATIVE(ole32, CoTaskMemFree, 1) { if (a[0]) lo_free(P(a[0])); return 0; }
NATIVE(ole32, IsEqualGUID, 2) { return !memcmp(P(a[0]), P(a[1]), 16); }
NATIVE(ole32, OleInitialize, 1) { return 0; }
NATIVE(ole32, OleUninitialize, 0) { return 0; }
NATIVE(ole32, StringFromCLSID, 2) {
    const uint8_t *g = P(a[0]); uint32_t d1; uint16_t d2, d3; memcpy(&d1, g, 4); memcpy(&d2, g + 4, 2); memcpy(&d3, g + 6, 2);
    char t[40]; snprintf(t, sizeof t, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    uint16_t *w = lo_alloc(80, 1); u2w(t, w, 40); *(uint32_t *)P(a[1]) = A32(w); return 0;
}

/* ---------------- oleaut32: BSTR = length prefix (bytes) + UTF-16 + NUL ---------------- */
static uint32_t bstr_new(const uint16_t *s, uint32_t n) {
    uint8_t *b = lo_alloc(4 + 2 * n + 2, 0); if (!b) return 0;
    uint32_t bytes = 2 * n; memcpy(b, &bytes, 4); if (s) memmove(b + 4, s, 2 * n); else memset(b + 4, 0, 2 * n);
    b[4 + 2 * n] = b[5 + 2 * n] = 0; return A32(b) + 4;
}
static void bstr_free(uint32_t b) { if (b) lo_free((uint8_t *)P(b) - 4); }
NATIVE_ORD(oleaut32, SysAllocStringLen, 4, 2) { return bstr_new(P(a[0]), a[1]); }
NATIVE_ORD(oleaut32, SysAllocString, 2, 1) { return a[0] ? bstr_new(P(a[0]), wlen(P(a[0]))) : 0; }
NATIVE_ORD(oleaut32, SysAllocStringByteLen, 150, 2) { uint8_t *b = lo_alloc(4 + a[1] + 2, 1); if (!b) return 0; memcpy(b, &a[1], 4); if (a[0]) memcpy(b + 4, P(a[0]), a[1]); return A32(b) + 4; }
NATIVE_ORD(oleaut32, SysFreeString, 6, 1) { bstr_free(a[0]); return 0; }
NATIVE_ORD(oleaut32, SysStringLen, 7, 1) { return a[0] ? *(uint32_t *)((uint8_t *)P(a[0]) - 4) / 2 : 0; }
NATIVE_ORD(oleaut32, SysStringByteLen, 149, 1) { return a[0] ? *(uint32_t *)((uint8_t *)P(a[0]) - 4) : 0; }
NATIVE_ORD(oleaut32, SysReAllocStringLen, 5, 3) {
    uint32_t *pb = P(a[0]); uint32_t nb = bstr_new(P(a[1]), a[2]); if (!nb) return 0;   /* the source may be the old string itself */
    bstr_free(*pb); *pb = nb; return 1;
}
NATIVE_ORD(oleaut32, SysReAllocString, 3, 2) { uint32_t *pb = P(a[0]); uint32_t nb = a[1] ? bstr_new(P(a[1]), wlen(P(a[1]))) : 0; bstr_free(*pb); *pb = nb; return 1; }
NATIVE_ORD(oleaut32, GetErrorInfo, 200, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return 1; }   /* S_FALSE: no error object */
NATIVE_ORD(oleaut32, SetErrorInfo, 201, 2) { return 0; }

/* VARIANT: vt (2), 6 reserved bytes, 8 bytes of value */
enum { VT_EMPTY, VT_NULL, VT_I2, VT_I4, VT_R4, VT_R8, VT_CY, VT_DATE, VT_BSTR, VT_DISPATCH, VT_ERROR, VT_BOOL, VT_VARIANT, VT_UNKNOWN, VT_DECIMAL,
       VT_I1 = 16, VT_UI1, VT_UI2, VT_UI4, VT_I8, VT_UI8, VT_INT, VT_UINT };
static void com_addref(uint32_t o) { if (!o) return; uint32_t vt = *(uint32_t *)P(o), fn = ((uint32_t *)P(vt))[1]; uint32_t args[1] = {o}; pe2_callback(fn, args, 1); }
static void com_release(uint32_t o) { if (!o) return; uint32_t vt = *(uint32_t *)P(o), fn = ((uint32_t *)P(vt))[2]; uint32_t args[1] = {o}; pe2_callback(fn, args, 1); }
static uint32_t var_clear(uint8_t *v) {
    uint16_t vt; memcpy(&vt, v, 2); uint32_t x; memcpy(&x, v + 8, 4);
    if (vt == VT_BSTR) bstr_free(x); else if (vt == VT_DISPATCH || vt == VT_UNKNOWN) com_release(x);
    else if (vt & 0x2000) { if (!(vt & 0x4000)) { extern uint64_t sa_destroy(uint32_t); sa_destroy(x); } }
    memset(v, 0, 16); return 0;
}
NATIVE_ORD(oleaut32, VariantCopy, 10, 2) {
    uint8_t *d = P(a[0]), *s = P(a[1]); if (d == s) return 0;
    uint8_t t[16]; memcpy(t, s, 16); var_clear(d); memcpy(d, t, 16);
    uint16_t vt; memcpy(&vt, d, 2); uint32_t x; memcpy(&x, d + 8, 4);
    if (vt == VT_BSTR && x) { uint32_t n = *(uint32_t *)((uint8_t *)P(x) - 4) / 2, b = bstr_new(P(x), n); memcpy(d + 8, &b, 4); }
    else if (vt == VT_DISPATCH || vt == VT_UNKNOWN) com_addref(x);
    else if ((vt & 0x2000) && !(vt & 0x4000)) { memset(d, 0, 16); return 0x80020005; }   /* copying a SAFEARRAY value is not supported */
    return 0;
}
static int var_num(const uint8_t *s, double *out) {
    uint16_t vt; memcpy(&vt, s, 2); const uint8_t *v = s + 8;
    switch (vt & 0xfff) {
    case VT_EMPTY: *out = 0; return 1;
    case VT_I1: *out = (int8_t)v[0]; return 1; case VT_UI1: *out = v[0]; return 1;
    case VT_I2: { int16_t x; memcpy(&x, v, 2); *out = x; return 1; } case VT_UI2: { uint16_t x; memcpy(&x, v, 2); *out = x; return 1; }
    case VT_BOOL: { int16_t x; memcpy(&x, v, 2); *out = x ? -1 : 0; return 1; }
    case VT_I4: case VT_INT: case VT_ERROR: { int32_t x; memcpy(&x, v, 4); *out = x; return 1; }
    case VT_UI4: case VT_UINT: { uint32_t x; memcpy(&x, v, 4); *out = x; return 1; }
    case VT_I8: { int64_t x; memcpy(&x, v, 8); *out = (double)x; return 1; } case VT_UI8: { uint64_t x; memcpy(&x, v, 8); *out = (double)x; return 1; }
    case VT_R4: { float x; memcpy(&x, v, 4); *out = x; return 1; } case VT_R8: case VT_DATE: { memcpy(out, v, 8); return 1; }
    case VT_CY: { int64_t x; memcpy(&x, v, 8); *out = x / 10000.0; return 1; }
    case VT_BSTR: { uint32_t b; memcpy(&b, v, 4); char *u = b ? w2u(P(b)) : strdup(""); char *e; *out = strtod(u, &e); int ok = *u && !*e; free(u); return ok; }
    }
    return 0;
}
NATIVE_ORD(oleaut32, VariantChangeType, 12, 4) {
    uint8_t *d = P(a[0]), *s = P(a[1]); uint16_t want = (uint16_t)a[3], vt; memcpy(&vt, s, 2);
    uint8_t r[16] = {0};
    if (vt == want) { if (d != s) { static pe2_fn cp; if (!cp) cp = pe2_native_fn("oleaut32.dll", "VariantCopy"); uint32_t b[2] = {a[0], a[1]}; return cp(b); } return 0; }
    if (want == VT_BSTR) {
        double x; if (!var_num(s, &x)) return 0x80020005;
        char t[64]; if (vt == VT_BOOL) snprintf(t, sizeof t, "%s", x ? "True" : "False"); else snprintf(t, sizeof t, "%.15g", x);
        uint16_t w[64]; uint32_t n = u2w(t, w, 64), b = bstr_new(w, n); memcpy(r + 8, &b, 4);
    } else {
        double x; if (!var_num(s, &x)) return 0x80020005;
        switch (want) {
        case VT_I2: { if (x < -32768 || x > 32767) return 0x8002000a; int16_t v = (int16_t)x; memcpy(r + 8, &v, 2); break; }
        case VT_I4: case VT_INT: { if (x < -2147483648.0 || x > 2147483647.0) return 0x8002000a; int32_t v = (int32_t)(x < 0 ? x - 0.5 : x + 0.5); memcpy(r + 8, &v, 4); break; }
        case VT_UI4: case VT_UINT: { if (x < 0 || x > 4294967295.0) return 0x8002000a; uint32_t v = (uint32_t)(x + 0.5); memcpy(r + 8, &v, 4); break; }
        case VT_UI1: { if (x < 0 || x > 255) return 0x8002000a; r[8] = (uint8_t)x; break; }
        case VT_BOOL: { int16_t v = x != 0 ? -1 : 0; memcpy(r + 8, &v, 2); break; }
        case VT_R8: case VT_DATE: memcpy(r + 8, &x, 8); break;
        case VT_R4: { float f = (float)x; memcpy(r + 8, &f, 4); break; }
        case VT_I8: { int64_t v = (int64_t)x; memcpy(r + 8, &v, 8); break; }
        default: return 0x80020005;   /* DISP_E_TYPEMISMATCH */
        }
    }
    memcpy(r, &want, 2); if (d != s) var_clear(d); else var_clear(s); memcpy(d, r, 16); return 0;
}

/* SAFEARRAY: cDims (2), fFeatures (2), cbElements (4), cLocks (4), pvData (4), then {cElements, lLbound} per
   dimension, stored rightmost dimension first (index arrays use the same order) */
static uint32_t vt_size(uint16_t vt) {
    switch (vt) { case VT_I1: case VT_UI1: return 1; case VT_I2: case VT_UI2: case VT_BOOL: return 2; case VT_R8: case VT_CY: case VT_DATE: case VT_I8: case VT_UI8: return 8; case VT_VARIANT: return 16; case VT_DECIMAL: return 16; }
    return 4;
}
NATIVE_ORD(oleaut32, SafeArrayCreate, 15, 3) {
    uint16_t vt = (uint16_t)a[0]; uint32_t nd = a[1]; const uint32_t *bd = P(a[2]); if (!nd || nd > 64) return 0;
    uint8_t *sa = lo_alloc(16 + 8 * nd, 1); uint16_t c = (uint16_t)nd, ff = vt == VT_BSTR ? 0x100 : vt == VT_VARIANT ? 0x800 : vt == VT_UNKNOWN ? 0x200 : vt == VT_DISPATCH ? 0x400 : 0;
    uint32_t es = vt_size(vt); memcpy(sa, &c, 2); memcpy(sa + 2, &ff, 2); memcpy(sa + 4, &es, 4);
    uint64_t total = 1; for (uint32_t i = 0; i < nd; i++) { memcpy(sa + 16 + 8 * (nd - 1 - i), bd + 2 * i, 8); total *= bd[2 * i]; }
    if (total * es > 0x40000000) { lo_free(sa); set_last_error(8); return 0; }
    uint32_t data = A32(lo_alloc((uint32_t)(total * es) + 1, 1)); memcpy(sa + 12, &data, 4);
    return A32(sa);
}
static uint32_t sa_count(const uint8_t *sa) { uint16_t nd; memcpy(&nd, sa, 2); uint64_t n = 1; for (int i = 0; i < nd; i++) n *= rd32(sa + 16 + 8 * i); return (uint32_t)n; }
uint64_t sa_destroy(uint32_t p) {
    if (!p) return 0; uint8_t *sa = P(p); uint16_t ff; memcpy(&ff, sa + 2, 2); uint32_t es = rd32(sa + 4), data = rd32(sa + 12), n = sa_count(sa);
    for (uint32_t i = 0; data && i < n; i++) {
        uint8_t *e = (uint8_t *)P(data) + i * es;
        if (ff & 0x100) bstr_free(rd32(e)); else if (ff & 0x800) var_clear(e); else if (ff & 0x600) com_release(rd32(e));
    }
    if (data) lo_free(P(data)); lo_free(sa); return 0;
}
NATIVE_ORD(oleaut32, SafeArrayDestroy, 16, 1) { return sa_destroy(a[0]); }
static int sa_off(const uint8_t *sa, const int32_t *idx, uint32_t *off) {
    uint16_t nd; memcpy(&nd, sa, 2); uint64_t o = 0, st = 1;
    for (int d = 0; d < nd; d++) { uint32_t n = rd32(sa + 16 + 8 * d); int32_t lb = (int32_t)rd32(sa + 20 + 8 * d); int64_t k = (int64_t)idx[d] - lb; if (k < 0 || k >= n) return 0; o += (uint64_t)k * st; st *= n; }
    *off = (uint32_t)o * rd32(sa + 4); return 1;
}
NATIVE_ORD(oleaut32, SafeArrayPtrOfIndex, 148, 3) { uint8_t *sa = P(a[0]); uint32_t off; if (!sa || !sa_off(sa, P(a[1]), &off)) return 0x8002000b; *(uint32_t *)P(a[2]) = rd32(sa + 12) + off; return 0; }
NATIVE_ORD(oleaut32, SafeArrayGetLBound, 20, 3) { uint8_t *sa = P(a[0]); uint16_t nd; memcpy(&nd, sa, 2); if (a[1] < 1 || a[1] > nd) return 0x8002000b; *(int32_t *)P(a[2]) = (int32_t)rd32(sa + 20 + 8 * (nd - a[1])); return 0; }
NATIVE_ORD(oleaut32, SafeArrayGetUBound, 19, 3) { uint8_t *sa = P(a[0]); uint16_t nd; memcpy(&nd, sa, 2); if (a[1] < 1 || a[1] > nd) return 0x8002000b; *(int32_t *)P(a[2]) = (int32_t)rd32(sa + 20 + 8 * (nd - a[1])) + (int32_t)rd32(sa + 16 + 8 * (nd - a[1])) - 1; return 0; }
NATIVE_ORD(oleaut32, SafeArrayGetDim, 17, 1) { uint16_t nd; memcpy(&nd, P(a[0]), 2); return nd; }
NATIVE_ORD(oleaut32, SafeArrayGetElemsize, 18, 1) { return rd32((uint8_t *)P(a[0]) + 4); }
NATIVE_ORD(oleaut32, SafeArrayAccessData, 23, 2) { uint8_t *sa = P(a[0]); uint32_t l = rd32(sa + 8) + 1; memcpy(sa + 8, &l, 4); *(uint32_t *)P(a[1]) = rd32(sa + 12); return 0; }
NATIVE_ORD(oleaut32, SafeArrayUnaccessData, 24, 1) { uint8_t *sa = P(a[0]); uint32_t l = rd32(sa + 8); if (!l) return 0x8000ffff; l--; memcpy(sa + 8, &l, 4); return 0; }
NATIVE_ORD(oleaut32, SafeArrayGetElement, 25, 3) {
    uint8_t *sa = P(a[0]); uint32_t off; if (!sa || !sa_off(sa, P(a[1]), &off)) return 0x8002000b;
    uint16_t ff; memcpy(&ff, sa + 2, 2); uint32_t es = rd32(sa + 4); uint8_t *e = (uint8_t *)P(rd32(sa + 12)) + off, *o = P(a[2]);
    if (ff & 0x100) { uint32_t b = rd32(e), c = b ? bstr_new(P(b), *(uint32_t *)((uint8_t *)P(b) - 4) / 2) : 0; memcpy(o, &c, 4); return 0; }
    if (ff & 0x800) { memset(o, 0, 16); static pe2_fn cp; if (!cp) cp = pe2_native_fn("oleaut32.dll", "VariantCopy"); uint32_t b[2] = {a[2], A32(e)}; return cp(b); }
    memcpy(o, e, es); if (ff & 0x600) com_addref(rd32(e)); return 0;
}
NATIVE_ORD(oleaut32, SafeArrayPutElement, 26, 3) {
    uint8_t *sa = P(a[0]); uint32_t off; if (!sa || !sa_off(sa, P(a[1]), &off)) return 0x8002000b;
    uint16_t ff; memcpy(&ff, sa + 2, 2); uint32_t es = rd32(sa + 4); uint8_t *e = (uint8_t *)P(rd32(sa + 12)) + off;
    if (ff & 0x100) { bstr_free(rd32(e)); uint32_t b = a[2], c = b ? bstr_new(P(b), *(uint32_t *)((uint8_t *)P(b) - 4) / 2) : 0; memcpy(e, &c, 4); return 0; }
    if (ff & 0x800) { static pe2_fn cp; if (!cp) cp = pe2_native_fn("oleaut32.dll", "VariantCopy"); uint32_t b[2] = {A32(e), a[2]}; return cp(b); }
    if (ff & 0x600) { com_release(rd32(e)); com_addref(a[2]); memcpy(e, &a[2], 4); return 0; }
    memcpy(e, P(a[2]), es); return 0;
}

/* ---------------- version.dll: the program's own modules (and PE files on disk) by their version resource ---------------- */
static uint8_t *file_image(const char *host, uint32_t *isz) {   /* a PE file laid out at its section addresses, for reading resources */
    FILE *f = fopen(host, "rb"); if (!f) return 0;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET); if (n < 0x200 || n > (256 << 20)) { fclose(f); return 0; }
    uint8_t *b = malloc((size_t)n); if (fread(b, 1, (size_t)n, f) != (size_t)n) { fclose(f); free(b); return 0; } fclose(f);
    uint32_t pe = rd32(b + 0x3c); if (b[0] != 'M' || b[1] != 'Z' || pe + 0x200 > (uint32_t)n || rd32(b + pe) != 0x4550) { free(b); return 0; }
    uint16_t ns = rd16(b + pe + 6), oh = rd16(b + pe + 20); uint32_t size = rd32(b + pe + 24 + 56); if (size > (256u << 20)) { free(b); return 0; }
    uint8_t *img = calloc(1, size); uint32_t hs = rd32(b + pe + 24 + 60); memcpy(img, b, hs < (uint32_t)n && hs < size ? hs : 0x400);
    for (uint16_t i = 0; i < ns; i++) {
        const uint8_t *s = b + pe + 24 + oh + 40 * i; uint32_t va = rd32(s + 12), rs = rd32(s + 16), ro = rd32(s + 20);
        if (va < size && ro < (uint32_t)n) { uint32_t k = rs; if (ro + k > (uint32_t)n) k = (uint32_t)n - ro; if (va + k > size) k = size - va; memcpy(img + va, b + ro, k); }
    }
    free(b); *isz = size; return img;
}
static uint8_t *verres_u(char *u, uint32_t *size);
static uint8_t *verres(uint32_t name, uint32_t *size) { char *u = w2u(P(name)); return u ? verres_u(u, size) : 0; }
static uint8_t *verres_u(char *u, uint32_t *size) {   /* malloc'd copy of the RT_VERSION resource; frees u */
    const char *base = strrchr(u, '\\'); base = base ? base + 1 : u;
    uint32_t h = pe2_module_by_name(base); uint8_t *img = 0, *own = 0; uint32_t isz = 0;
    if (h) img = P(h); else { char *hp = win2host(u); img = own = file_image(hp, &isz); free(hp); }
    if (!img && (base == u || strcasestr(u, "\\windows\\"))) {   /* a system DLL the program names (luanti reads kernel32.dll's): a plain one saying 10.0 */
        static uint8_t fk[92]; uint16_t *w = (uint16_t *)fk; const char *k = "VS_VERSION_INFO"; w[0] = 92; w[1] = 52; for (int i = 0; k[i]; i++) w[3 + i] = (uint16_t)k[i];
        uint32_t *f = (uint32_t *)(fk + 40); f[0] = 0xfeef04bd; f[1] = 0x10000; f[2] = f[4] = 10 << 16; f[3] = f[5] = (19041u << 16) | 1; f[6] = 0x3f; f[8] = 0x40004; f[9] = 2;
        free(u); uint8_t *o = malloc(sizeof fk); memcpy(o, fk, sizeof fk); *size = sizeof fk; return o;
    }
    free(u); if (!img) return 0;
    uint8_t *out = 0; uint32_t root = resroot(img), t = root ? resdir_find(img, root, root, 16) : 0;
    if (t & 0x80000000) { uint32_t nn = resdir_find(img, root, root + (t & 0x7fffffff), 0xffffffffu);
        if (nn & 0x80000000) { uint32_t l = resdir_find(img, root, root + (nn & 0x7fffffff), 0xffffffffu);
            if (l && !(l & 0x80000000)) { uint32_t de = root + l, rva = rd32(img + de), sz = rd32(img + de + 4); if (!own || (uint64_t)rva + sz <= isz) { out = malloc(sz); memcpy(out, img + rva, sz); *size = sz; } } } }
    free(own); return out;
}
NATIVE(version, GetFileVersionInfoSizeW, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; uint32_t sz = 0; uint8_t *r = verres(a[0], &sz); if (!r) { set_last_error(1813); return 0; } free(r); return sz; }
NATIVE(version, GetFileVersionInfoW, 4) {
    uint32_t sz = 0; uint8_t *r = verres(a[0], &sz); if (!r) { set_last_error(1813); return 0; }
    memcpy(P(a[3]), r, sz < a[2] ? sz : a[2]); free(r); return 1;
}
/* the A forms (Cave Story reads its own version): the same resource. VerQueryValueA answers the binary values (the
   root VS_FIXEDFILEINFO and \\VarFileInfo\\Translation through the W walk); a string value would need an ANSI copy of
   the block, which Windows appends and this does not, so those report not found */
NATIVE(version, GetFileVersionInfoSizeA, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; uint32_t sz = 0; uint8_t *r = verres_u(strdup(P(a[0])), &sz); if (!r) { set_last_error(1813); return 0; } free(r); return sz; }
NATIVE(version, GetFileVersionInfoA, 4) {
    uint32_t sz = 0; uint8_t *r = verres_u(strdup(P(a[0])), &sz); if (!r) { set_last_error(1813); return 0; }
    memcpy(P(a[3]), r, sz < a[2] ? sz : a[2]); free(r); return 1;
}
/* VS_VERSIONINFO nodes: wLength, wValueLength, wType, szKey, padding, value, padding, children */
static uint32_t al4(uint32_t x) { return (x + 3) & ~3u; }
static uint64_t verq(uint32_t *a, char *path) {   /* frees path */
    const uint8_t *blk = P(a[0]); if (!path) return 0;
    uint32_t node = 0, total = rd16(blk);
    char *save = 0; char *seg = strtok_r(path, "\\", &save);
    while (seg) {
        uint16_t len = rd16(blk + node); uint32_t k = node + 6, kl = 0; while (rd16(blk + k + 2 * kl)) kl++;
        uint16_t vl = rd16(blk + node + 2), ty = rd16(blk + node + 4);
        uint32_t val = al4(k + 2 * kl + 2), kid = al4(val + (ty == 1 ? 2u * vl : vl)), end = node + len, found = 0;
        while (kid + 6 < end && kid < total) {
            uint16_t cl = rd16(blk + kid); if (!cl) break;
            char key[128]; uint32_t i = 0; for (; i < 127 && rd16(blk + kid + 6 + 2 * i); i++) key[i] = (char)rd16(blk + kid + 6 + 2 * i); key[i] = 0;
            if (!strcasecmp(key, seg)) { found = 1; break; }
            kid = al4(kid + cl);
        }
        if (!found) { free(path); set_last_error(1813); return 0; }
        node = kid; seg = strtok_r(0, "\\", &save);
    }
    free(path);
    uint32_t k = node + 6, kl = 0; while (rd16(blk + k + 2 * kl)) kl++;
    uint16_t vl = rd16(blk + node + 2), ty = rd16(blk + node + 4);
    if (!vl) { set_last_error(1813); return 0; }
    *(uint32_t *)P(a[2]) = A32(blk) + al4(k + 2 * kl + 2); *(uint32_t *)P(a[3]) = ty == 1 ? vl : vl;
    return 1;
}
NATIVE(version, VerQueryValueW, 4) { return verq(a, w2u(P(a[1]))); }
NATIVE(version, VerQueryValueA, 4) { return verq(a, strdup(P(a[1]))); }

/* ---------------- printing and sessions: there are no printers here ---------------- */
NATIVE(winspool, EnumPrintersW, 7) { if (a[5]) *(uint32_t *)P(a[5]) = 0; if (a[6]) *(uint32_t *)P(a[6]) = 0; return 1; }
NATIVE(winspool, GetDefaultPrinterW, 2) { set_last_error(2); return 0; }
NATIVE(winspool, OpenPrinterW, 3) { set_last_error(1801); return 0; }   /* ERROR_INVALID_PRINTER_NAME */
NATIVE(winspool, ClosePrinter, 1) { set_last_error(6); return 0; }
NATIVE(winspool, DocumentPropertiesW, 6) { set_last_error(1801); return 0xffffffffu; }
NATIVE(wtsapi32, WTSRegisterSessionNotification, 2) { return 1; }   /* there are no session changes to report */
NATIVE(wtsapi32, WTSUnRegisterSessionNotification, 1) { return 1; }

/* the C runtime (msvcrt, msvcr70-120, ucrtbase, api-ms-win-crt-*) is runtime/crt32.c */

/* ---------------- loaded late (delay-load imports) ---------------- */
NATIVE(kernel32, IsWow64Process, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return 1; }   /* reported as a 32-bit system, like PROCESSOR_ARCHITECTURE */
NATIVE(kernel32, ProcessIdToSessionId, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 1; return 1; }
NATIVE(kernel32, GetLogicalProcessorInformation, 2) {
    /* one entry per logical processor: RelationProcessorCore, {ProcessorMask, Relationship, 16 bytes} */
    long n = sysconf(_SC_NPROCESSORS_ONLN); if (n < 1) n = 1; if (n > 32) n = 32;
    uint32_t need = (uint32_t)n * 24, *len = P(a[1]);
    if (!a[0] || *len < need) { *len = need; set_last_error(122); return 0; }
    uint8_t *o = P(a[0]); memset(o, 0, need);
    for (long i = 0; i < n; i++) { uint32_t m = 1u << i; memcpy(o + 24 * i, &m, 4); }
    *len = need; return 1;
}
NATIVE(kernel32, GetFinalPathNameByHandleW, 4) { set_last_error(1); return 0; }
NATIVE(advapi32, RegDeleteKeyExW, 4) { pe2_fn f = pe2_native_fn("advapi32.dll", "RegDeleteKeyW"); return f ? f(a) : 2; }

/* ---------------- bcrypt: ECDSA P-256 signature checks (the Inno Setup tools verify their own files with them)
   on the system's Security framework; random numbers; key generation and signing are not available ---------------- */
#include <Security/Security.h>
typedef struct { uint32_t magic, kind; SecKeyRef key; uint8_t blob[72]; } bkey;   /* kind: 1 algorithm provider (ECDSA P-256), 2 RNG, 3 public key */
#define BMAGIC 0x42435259u
static bkey *bk(uint32_t h, uint32_t kind) { bkey *k = P(h); return h >= PE2_HEAP_LO && h < PE2_HEAP_HI && k->magic == BMAGIC && (!kind || k->kind == kind) ? k : 0; }
NATIVE(bcrypt, BCryptOpenAlgorithmProvider, 4) {
    char *alg = w2u(P(a[1])); uint32_t kind = !alg ? 0 : !strcmp(alg, "ECDSA_P256") ? 1 : !strcmp(alg, "RNG") ? 2 : 0;
    if (!kind) { fprintf(stderr, "pe2: bcrypt algorithm %s is not available\n", alg ? alg : "?"); free(alg); return 0xc00000bbu; }   /* STATUS_NOT_SUPPORTED */
    free(alg); bkey *k = lo_alloc(sizeof *k, 1); k->magic = BMAGIC; k->kind = kind; *(uint32_t *)P(a[0]) = A32(k); return 0;
}
NATIVE(bcrypt, BCryptCloseAlgorithmProvider, 2) { bkey *k = bk(a[0], 0); if (!k) return 0xc0000008u; k->magic = 0; lo_free(k); return 0; }
NATIVE(bcrypt, BCryptGenRandom, 4) { arc4random_buf(P(a[1]), a[2]); return 0; }
NATIVE(bcrypt, BCryptImportKeyPair, 7) {
    if (!bk(a[0], 1)) return 0xc0000008u;   /* STATUS_INVALID_HANDLE */
    char *ty = w2u(P(a[2])); int pub = ty && !strcmp(ty, "ECCPUBLICBLOB"); free(ty);
    const uint8_t *b = P(a[4]); uint32_t magic, cb; memcpy(&magic, b, 4); memcpy(&cb, b + 4, 4);
    if (!pub || magic != 0x31534345u || cb != 32 || a[5] < 72) return 0xc00000bbu;   /* BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32-byte coordinates */
    uint8_t x963[65]; x963[0] = 4; memcpy(x963 + 1, b + 8, 64);
    CFDataRef d = CFDataCreate(0, x963, 65);
    const void *ks[] = {kSecAttrKeyType, kSecAttrKeyClass}, *vs[] = {kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPublic};
    CFDictionaryRef at = CFDictionaryCreate(0, ks, vs, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    SecKeyRef key = SecKeyCreateWithData(d, at, 0); CFRelease(d); CFRelease(at);
    if (!key) return 0xc000000du;   /* STATUS_INVALID_PARAMETER */
    bkey *k = lo_alloc(sizeof *k, 1); k->magic = BMAGIC; k->kind = 3; k->key = key; memcpy(k->blob, b, 72); *(uint32_t *)P(a[3]) = A32(k); return 0;
}
NATIVE(bcrypt, BCryptVerifySignature, 7) {
    bkey *k = bk(a[0], 3); if (!k) return 0xc0000008u;
    CFDataRef h = CFDataCreate(0, P(a[2]), a[3]), s = CFDataCreate(0, P(a[4]), a[5]);   /* raw r || s, as RFC 4754 */
    Boolean ok = SecKeyVerifySignature(k->key, kSecKeyAlgorithmECDSASignatureDigestRFC4754, h, s, 0);
    CFRelease(h); CFRelease(s); return ok ? 0 : 0xc000a000u;   /* STATUS_INVALID_SIGNATURE */
}
NATIVE(bcrypt, BCryptDestroyKey, 1) { bkey *k = bk(a[0], 3); if (!k) return 0xc0000008u; CFRelease(k->key); k->magic = 0; lo_free(k); return 0; }
#define BNO(n, k) NATIVE(bcrypt, n, k) { fprintf(stderr, "pe2: bcrypt " #n " (key generation and signing) is not available\n"); return 0xc00000bbu; }
BNO(BCryptGenerateKeyPair, 4) BNO(BCryptFinalizeKeyPair, 2) BNO(BCryptSignHash, 8)
/* only an imported public key exports, as the same ECCPUBLICBLOB */
NATIVE(bcrypt, BCryptExportKey, 7) {
    bkey *k = bk(a[0], 3); if (!k) return 0xc0000008u;
    char *ty = w2u(P(a[2])); int pub = ty && !strcmp(ty, "ECCPUBLICBLOB"); free(ty);
    if (!pub) { fprintf(stderr, "pe2: bcrypt BCryptExportKey: only public keys export here\n"); return 0xc00000bbu; }
    if (a[5]) *(uint32_t *)P(a[5]) = 72;
    if (!a[3]) return 0;
    if (a[4] < 72) return 0xc0000023u;   /* STATUS_BUFFER_TOO_SMALL */
    memcpy(P(a[3]), k->blob, 72); return 0;
}

/* ---------------- what C runtimes (MSVC) and helper DLLs use ---------------- */
static uint64_t callnat(const char *dll, const char *name, uint32_t *args) {
    pe2_fn f = pe2_native_fn(dll, name);
    if (!f) { fprintf(stderr, "pe2: %s!%s is needed by another function and is missing\n", dll, name); set_last_error(120); return 0; }
    return f(args);
}
#define CALLK(name, ...) callnat("kernel32.dll", #name, (uint32_t[]){__VA_ARGS__})
NATIVE(kernel32, InitializeCriticalSectionEx, 3) { CALLK(InitializeCriticalSection, a[0]); return 1; }
/* fiber-local storage on thread-local slots (the per-thread destructor callback is not run) */
NATIVE(kernel32, EncodePointer, 1) { return a[0]; }
NATIVE(kernel32, DecodePointer, 1) { return a[0]; }
NATIVE(kernel32, EncodeSystemPointer, 1) { return a[0]; }
NATIVE(kernel32, DecodeSystemPointer, 1) { return a[0]; }
NATIVE(kernel32, InitializeSListHead, 1) { memset(P(a[0]), 0, 8); return 0; }
NATIVE(kernel32, InterlockedFlushSList, 1) { return __atomic_exchange_n((uint32_t *)P(a[0]), 0, __ATOMIC_SEQ_CST); }
NATIVE(kernel32, InterlockedPushEntrySList, 2) {
    uint32_t *h = P(a[0]), *e = P(a[1]), old;
    do { old = __atomic_load_n(h, __ATOMIC_SEQ_CST); *e = old; } while (!__atomic_compare_exchange_n(h, &old, a[1], 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST));
    return old;
}
NATIVE(kernel32, InterlockedPopEntrySList, 1) {
    static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER; pthread_mutex_lock(&m);   /* a lock, not a tagged pointer: no ABA */
    uint32_t *h = P(a[0]), top = *h; if (top) *h = *(uint32_t *)P(top); pthread_mutex_unlock(&m); return top;
}
/* slim reader/writer locks: the lock word is 0 (free), 1 (exclusive) or 2 * readers */
NATIVE(kernel32, InitializeSRWLock, 1) { *(uint32_t *)P(a[0]) = 0; return 0; }
NATIVE(kernel32, AcquireSRWLockExclusive, 1) { uint32_t *l = P(a[0]), z; for (int n = 0;; n++) { z = 0; if (__atomic_compare_exchange_n(l, &z, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0; if (n > 64) sched_yield(); } }
NATIVE(kernel32, TryAcquireSRWLockExclusive, 1) { uint32_t z = 0; return __atomic_compare_exchange_n((uint32_t *)P(a[0]), &z, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED); }
NATIVE(kernel32, ReleaseSRWLockExclusive, 1) { __atomic_store_n((uint32_t *)P(a[0]), 0, __ATOMIC_RELEASE); return 0; }
NATIVE(kernel32, AcquireSRWLockShared, 1) { uint32_t *l = P(a[0]); for (int n = 0;; n++) { uint32_t v = __atomic_load_n(l, __ATOMIC_RELAXED); if (!(v & 1) && __atomic_compare_exchange_n(l, &v, v + 2, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0; if (n > 64) sched_yield(); } }
NATIVE(kernel32, TryAcquireSRWLockShared, 1) { uint32_t *l = P(a[0]), v = __atomic_load_n(l, __ATOMIC_RELAXED); return !(v & 1) && __atomic_compare_exchange_n(l, &v, v + 2, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED); }
NATIVE(kernel32, ReleaseSRWLockShared, 1) { __atomic_fetch_sub((uint32_t *)P(a[0]), 2, __ATOMIC_RELEASE); return 0; }
/* condition variables: one process-wide condition and a generation count per variable */
static pthread_mutex_t g_cvm = PTHREAD_MUTEX_INITIALIZER; static pthread_cond_t g_cvc = PTHREAD_COND_INITIALIZER;
NATIVE(kernel32, InitializeConditionVariable, 1) { *(uint32_t *)P(a[0]) = 0; return 0; }
NATIVE(kernel32, WakeConditionVariable, 1) { pthread_mutex_lock(&g_cvm); (*(uint32_t *)P(a[0]))++; pthread_cond_broadcast(&g_cvc); pthread_mutex_unlock(&g_cvm); return 0; }
NATIVE(kernel32, WakeAllConditionVariable, 1) { pthread_mutex_lock(&g_cvm); (*(uint32_t *)P(a[0]))++; pthread_cond_broadcast(&g_cvc); pthread_mutex_unlock(&g_cvm); return 0; }
static uint32_t cv_wait(uint32_t cv, uint32_t ms, void (*unlock)(uint32_t), void (*lock)(uint32_t), uint32_t l) {
    pthread_mutex_lock(&g_cvm); uint32_t gen = *(uint32_t *)P(cv); unlock(l);
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); uint64_t ns = (uint64_t)ts.tv_nsec + (uint64_t)(ms == 0xffffffffu ? 0 : ms) * 1000000ull; ts.tv_sec += ns / 1000000000ull; ts.tv_nsec = (long)(ns % 1000000000ull);
    int to = 0; while (*(uint32_t *)P(cv) == gen && !to) to = ms == 0xffffffffu ? (pthread_cond_wait(&g_cvc, &g_cvm), 0) : pthread_cond_timedwait(&g_cvc, &g_cvm, &ts) != 0;
    pthread_mutex_unlock(&g_cvm); lock(l);
    if (to) { set_last_error(1460); return 0; }   /* ERROR_TIMEOUT */
    return 1;
}
static void srw_un(uint32_t l) { uint32_t b[1] = {l}; static pe2_fn f; if (!f) f = pe2_native_fn("kernel32.dll", "ReleaseSRWLockExclusive"); f(b); }
static void srw_lk(uint32_t l) { uint32_t b[1] = {l}; static pe2_fn f; if (!f) f = pe2_native_fn("kernel32.dll", "AcquireSRWLockExclusive"); f(b); }
static void srws_un(uint32_t l) { uint32_t b[1] = {l}; static pe2_fn f; if (!f) f = pe2_native_fn("kernel32.dll", "ReleaseSRWLockShared"); f(b); }
static void srws_lk(uint32_t l) { uint32_t b[1] = {l}; static pe2_fn f; if (!f) f = pe2_native_fn("kernel32.dll", "AcquireSRWLockShared"); f(b); }
static void cs_un(uint32_t l) { CALLK(LeaveCriticalSection, l); }
static void cs_lk(uint32_t l) { CALLK(EnterCriticalSection, l); }
NATIVE(kernel32, SleepConditionVariableSRW, 4) { return a[3] & 1 ? cv_wait(a[0], a[2], srws_un, srws_lk, a[1]) : cv_wait(a[0], a[2], srw_un, srw_lk, a[1]); }
NATIVE(kernel32, SleepConditionVariableCS, 3) { return cv_wait(a[0], a[2], cs_un, cs_lk, a[1]); }
/* one-time initialization: 0 not started, 1 running, 2 done */
NATIVE(kernel32, InitOnceBeginInitialize, 4) {
    uint32_t *o = P(a[0]);
    for (;;) { uint32_t z = 0; if (__atomic_compare_exchange_n(o, &z, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { *(uint32_t *)P(a[2]) = 1; return 1; }
        if (z == 2) { *(uint32_t *)P(a[2]) = 0; return 1; } if (a[1] & 2) { set_last_error(31); return 0; } sched_yield(); }
}
NATIVE(kernel32, InitOnceComplete, 3) { __atomic_store_n((uint32_t *)P(a[0]), a[1] & 4 ? 0 : 2, __ATOMIC_RELEASE); return 1; }
NATIVE(kernel32, InitOnceInitialize, 1) { *(uint32_t *)P(a[0]) = 0; return 0; }
NATIVE(kernel32, LCMapStringEx, 9) { return (uint32_t)CALLK(LCMapStringW, 0x409, a[1], a[2], a[3], a[4], a[5]); }
NATIVE(kernel32, CompareStringEx, 9) { return (uint32_t)CALLK(CompareStringW, 0x409, a[1], a[2], a[3], a[4], a[5]); }
NATIVE(kernel32, GetEnvironmentVariableW, 3) {
    char *n = w2u(P(a[0])); if (!n) return 0; char *ln = lo_strdup(n); free(n); char *b = lo_alloc(32768, 1);
    uint32_t r = (uint32_t)CALLK(GetEnvironmentVariableA, A32(ln), A32(b), 32768); lo_free(ln);
    if (!r) { lo_free(b); return 0; }
    uint16_t *w = malloc(2 * (r + 2)); uint32_t k = u2w(b, w, r + 2); lo_free(b);
    if (a[2] <= k) { free(w); return k + 1; }
    memcpy(P(a[1]), w, 2 * k); ((uint16_t *)P(a[1]))[k] = 0; free(w); return k;
}
void pe2_temp_ready(void);
NATIVE(kernel32, GetTempPathW, 2) { pe2_temp_ready(); return wcopy_ret("C:\\TEMP\\", a[1], a[0]); }
NATIVE(kernel32, GetLogicalDriveStringsW, 2) { if (a[0] < 5) return 4; uint16_t *o = P(a[1]); o[0] = 'C'; o[1] = ':'; o[2] = '\\'; o[3] = 0; o[4] = 0; return 4; }
NATIVE(kernel32, QueryDosDeviceW, 3) { set_last_error(2); return 0; }
NATIVE(kernel32, SetHandleInformation, 3) { return 1; }
NATIVE(kernel32, GetFileAttributesExW, 3) {
    char *h = hostw(a[0]); if (!h) { set_last_error(2); return 0; }
    struct stat s; int r = stat(h, &s); free(h); if (r) { host_errno_to_win(); return 0; }
    uint8_t *o = P(a[2]); uint32_t at = S_ISDIR(s.st_mode) ? 0x10 : 0x20; if (!(s.st_mode & 0200)) at |= 1;
    uint64_t c = ft_of(s.st_birthtimespec), x = ft_of(s.st_atimespec), w = ft_of(s.st_mtimespec); uint32_t hi = (uint32_t)((uint64_t)s.st_size >> 32), lo = (uint32_t)s.st_size;
    memcpy(o, &at, 4); memcpy(o + 4, &c, 8); memcpy(o + 12, &x, 8); memcpy(o + 20, &w, 8); memcpy(o + 28, &hi, 4); memcpy(o + 32, &lo, 4);
    return 1;
}
NATIVE(kernel32, FindFirstFileExW, 6) { return (uint32_t)CALLK(FindFirstFileW, a[0], a[2]); }
NATIVE(kernel32, CreateSemaphoreW, 4) { return (uint32_t)CALLK(CreateSemaphoreA, a[0], a[1], a[2], 0); }
NATIVE(kernel32, GetVolumeInformationW, 8) {
    char *nb = a[1] ? lo_alloc(a[2] * 3 + 1, 1) : 0, *fb = a[6] ? lo_alloc(a[7] * 3 + 1, 1) : 0;
    uint32_t r = (uint32_t)CALLK(GetVolumeInformationA, 0, A32(nb), a[2] * 3, a[3], a[4], a[5], A32(fb), a[7] * 3);
    if (r && nb) u2w(nb, P(a[1]), a[2]); if (r && fb) u2w(fb, P(a[6]), a[7]);
    if (nb) lo_free(nb); if (fb) lo_free(fb); return r;
}
NATIVE(kernel32, DosDateTimeToFileTime, 3) {
    uint16_t d = (uint16_t)a[0], t = (uint16_t)a[1]; struct tm tm = {0};
    tm.tm_year = (d >> 9) + 80; tm.tm_mon = ((d >> 5) & 15) - 1; tm.tm_mday = d & 31; tm.tm_hour = t >> 11; tm.tm_min = (t >> 5) & 63; tm.tm_sec = (t & 31) * 2;
    uint64_t ft = (uint64_t)timegm(&tm) * 10000000ull + 116444736000000000ull; memcpy(P(a[2]), &ft, 8); return 1;
}
NATIVE(kernel32, FreeLibraryAndExitThread, 2) { CALLK(FreeLibrary, a[0]); CALLK(ExitThread, a[1]); return 0; }
NATIVE(kernel32, GetModuleHandleExW, 3) {
    uint32_t h = 0;
    if (a[0] & 4) {   /* FROM_ADDRESS: the module whose image holds the address (rewritten code counts as the main program) */
        uint32_t x = a[1]; extern const pe2_modreg pe2_modules[];
        for (const pe2_modreg *r = pe2_modules; r->name; r++) if (x - r->desc->base < r->size) h = r->desc->base;
        if (!h) h = pe2_module_of_host(x);
        if (!h && pe2_is_program_code(x)) h = pe2_exe_base;
    } else h = (uint32_t)CALLK(GetModuleHandleW, a[1]);
    if (a[2]) *(uint32_t *)P(a[2]) = h;
    if (!h) set_last_error(126); return h != 0;
}
/* the A form: only the name differs (LuaJIT's require looks its own module up by address to find built-in bytecode) */
NATIVE(kernel32, GetModuleHandleExA, 3) {
    uint32_t h = 0;
    if (a[0] & 4) {
        uint32_t x = a[1]; extern const pe2_modreg pe2_modules[];
        for (const pe2_modreg *r = pe2_modules; r->name; r++) if (x - r->desc->base < r->size) h = r->desc->base;
        if (!h) h = pe2_module_of_host(x);
        if (!h && pe2_is_program_code(x)) h = pe2_exe_base;
    } else h = (uint32_t)CALLK(GetModuleHandleA, a[1]);
    if (a[2]) *(uint32_t *)P(a[2]) = h;
    if (!h) set_last_error(126); return h != 0;
}
NATIVE(kernel32, SearchPathW, 6) {
    char *f = w2u(P(a[1])), *e = a[2] ? w2u(P(a[2])) : strdup(""), *pp = a[0] ? w2u(P(a[0])) : 0; char name[700];
    snprintf(name, sizeof name, "%s%s", f ? f : "", f && strchr(f, '.') ? "" : e);
    /* a full path is checked as it is; otherwise each directory of the given list (';'), the program's, system32 */
    int full = name[0] == '\\' || (name[0] && name[1] == ':');
    char *dirs[66] = {0}; int nd = 0; char *pc = pp ? strdup(pp) : 0;
    if (full) dirs[nd++] = "";
    else { for (char *t = pc ? strtok(pc, ";") : 0; t && nd < 64; t = strtok(0, ";")) dirs[nd++] = t; dirs[nd++] = (char *)pe2_gamedir_win; dirs[nd++] = "C:\\WINDOWS\\system32"; }
    uint32_t r = 0;
    for (int i = 0; i < nd && !r; i++) { char win[1400]; if (full) snprintf(win, sizeof win, "%s", name); else snprintf(win, sizeof win, "%s%s%s", dirs[i], dirs[i][0] && dirs[i][strlen(dirs[i]) - 1] != '\\' ? "\\" : "", name); char *h = win2host(win); struct stat s;
        if (!stat(h, &s)) { uint16_t w[1400]; uint32_t n = u2w(win, w, 1400); r = n; if (a[3] > n) { memcpy(P(a[4]), w, 2 * n + 2); if (a[5]) { uint32_t k = n; while (k && w[k - 1] != '\\') k--; *(uint32_t *)P(a[5]) = a[4] + 2 * k; } } else r = n + 1; }
        free(h); }
    free(f); free(e); free(pp); free(pc); if (!r) set_last_error(2); return r;
}
/* file mappings: the file's pages mapped at a low address the program can see */
typedef struct { int fd; uint32_t size, prot; } fmap;
NATIVE(kernel32, CreateFileMappingW, 6) {
    int fd = a[0] == 0xffffffffu ? -1 : file_fd(a[0]); uint32_t prot = a[2] & 0xff;
    uint64_t sz = (uint64_t)a[3] << 32 | a[4];
    if (fd >= 0) { struct stat s; if (fstat(fd, &s)) { set_last_error(6); return 0; }
        if (!sz) sz = (uint64_t)s.st_size;
        /* Windows grows a file to a writable mapping's size; mapped pages past a file's end fault here (SIGBUS) */
        else if (sz > (uint64_t)s.st_size && ((a[2] & 0xff) == 4 || (a[2] & 0xff) == 0x40) && ftruncate(fd, (off_t)sz)) { set_last_error(5); return 0; } }
    if (!sz || sz > 0x40000000) { set_last_error(sz ? 8 : 1006); return 0; }
    fmap *m = calloc(1, sizeof *m); m->fd = fd >= 0 ? dup(fd) : -1; m->size = (uint32_t)sz; m->prot = prot; return h_new(H_MAPPING, m);
}
NATIVE(kernel32, CreateFileMappingA, 6) { return n_kernel32_CreateFileMappingW(a); }
#include <sys/mman.h>
static struct { uint32_t addr, size; } g_views[256]; static pthread_mutex_t g_vm = PTHREAD_MUTEX_INITIALIZER;
NATIVE(kernel32, MapViewOfFile, 5) {
    fmap *m = h_get(a[0], H_MAPPING); if (!m) { set_last_error(6); return 0; }
    /* (mapping, access, offset high, offset low, bytes). The offset was read from (access, high): FILE_MAP_READ made
       every view start 16 GB into the file, past its end, so a view read as zeros (WinMerge showed NULs for text) */
    uint64_t off = (uint64_t)a[2] << 32 | a[3]; if (off >= m->size && m->size) { set_last_error(5); return 0; } uint32_t n = a[4] ? a[4] : m->size - (uint32_t)off;
    /* whole host pages: the kernel maps a file in 16 KB pages on Apple silicon (pages_alloc_host) */
    uint32_t hp = (uint32_t)getpagesize(), sz = (n + hp - 1) & ~(hp - 1), addr = pages_alloc_host(sz); if (!addr) { set_last_error(8); return 0; }
    int prot = PROT_READ | ((m->prot == 4 || m->prot == 8 || m->prot == 0x40) ? PROT_WRITE : 0) | (m->prot >= 0x10 ? PROT_EXEC : 0);
    if (m->fd >= 0) {
        /* only the pages the file really has come from the file: on macOS a mapped page past a file's end faults
           (SIGBUS, TrackMania Nations Forever reading resource.pak). Past it stays zero memory, as Windows gives. */
        struct stat st; uint64_t fsz = fstat(m->fd, &st) ? 0 : (uint64_t)st.st_size;
        uint32_t fpart = fsz <= off ? 0 : (uint32_t)(((fsz - off) + hp - 1) & ~(uint64_t)(hp - 1)); if (fpart > sz) fpart = sz;
        if (fpart) {
            void *r = mmap(P(addr), fpart, prot, MAP_FIXED | (m->prot == 8 ? MAP_PRIVATE : MAP_SHARED), m->fd, (off_t)off);
            if (r == MAP_FAILED) { host_errno_to_win(); pages_free(addr, sz); return 0; }
        }
        if (fpart < sz && !(prot & PROT_WRITE)) mprotect(P(addr + fpart), sz - fpart, prot);
    }
    pthread_mutex_lock(&g_vm); for (int i = 0; i < 256; i++) if (!g_views[i].addr) { g_views[i].addr = addr; g_views[i].size = sz; break; } pthread_mutex_unlock(&g_vm);
    return addr;
}
/* a mapped view holding addr: its base and size, for VirtualQuery (a view used to read as a single page, and
   TrackMania's reader of a mapped file stopped 3 or 4 bytes into the second page, logging that forever) */
int pe2_view_find(uint32_t addr, uint32_t *base, uint32_t *size) {
    int ok = 0; pthread_mutex_lock(&g_vm);
    for (int i = 0; i < 256; i++) if (g_views[i].addr && addr - g_views[i].addr < g_views[i].size) { *base = g_views[i].addr; *size = g_views[i].size; ok = 1; break; }
    pthread_mutex_unlock(&g_vm); return ok;
}
NATIVE(kernel32, UnmapViewOfFile, 1) {
    pthread_mutex_lock(&g_vm); uint32_t sz = 0; for (int i = 0; i < 256; i++) if (g_views[i].addr == a[0]) { sz = g_views[i].size; g_views[i].addr = 0; break; } pthread_mutex_unlock(&g_vm);
    if (!sz) { set_last_error(487); return 0; }
    mmap(P(a[0]), sz, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0); pages_free(a[0], sz); return 1;
}
NATIVE(kernel32, FlushViewOfFile, 2) { return msync(P(a[0] & ~0xfffu), (a[1] ? a[1] : 4096) + (a[0] & 0xfff), MS_SYNC) == 0; }
/* thread-pool work runs at once on the submitting thread */
typedef struct { uint32_t cb, ctx; } tpw;
NATIVE(kernel32, CreateThreadpoolWork, 3) { tpw *w = lo_alloc(sizeof *w, 1); w->cb = a[0]; w->ctx = a[1]; return A32(w); }
NATIVE(kernel32, SubmitThreadpoolWork, 1) { tpw *w = P(a[0]); uint32_t args[3] = {0, w->ctx, a[0]}; pe2_callback(w->cb, args, 3); return 0; }
NATIVE(kernel32, WaitForThreadpoolWorkCallbacks, 2) { return 0; }
NATIVE(kernel32, CloseThreadpoolWork, 1) { lo_free(P(a[0])); return 0; }
NATIVE(kernel32, FreeLibraryWhenCallbackReturns, 2) { return 0; }
/* Microsoft's concurrency runtime (linked into WinMerge) looks these Vista functions up with GetProcAddress once it
   sees a Vista-or-later version, and later calls the pointers without checking them: a missing one is a jump to
   address 0. */
NATIVE(kernel32, InitOnceExecuteOnce, 4) {   /* (once, fn, param, context): fn(once, param, context) runs one time */
    static pe2_fn beg; if (!beg) beg = pe2_native_fn("kernel32.dll", "InitOnceBeginInitialize");
    uint32_t *pp = lo_alloc(4, 1), b[4] = {a[0], 0, A32(pp), 0};   /* fPending lives in low memory, where P() reaches */
    if (!beg(b)) { lo_free(pp); return 0; }
    uint32_t run = *pp; lo_free(pp);
    if (!run) return 1;
    uint32_t args[3] = {a[0], a[2], a[3]};
    uint32_t ok = (uint32_t)pe2_callback(a[1], args, 3);
    __atomic_store_n((uint32_t *)P(a[0]), ok ? 2 : 0, __ATOMIC_RELEASE);
    if (!ok) set_last_error(31);
    return ok != 0;
}
NATIVE(kernel32, CreateEventExW, 4) { return (uint32_t)CALLK(CreateEventW, a[0], (a[2] & 1) != 0, (a[2] & 2) != 0, a[1]); }
NATIVE(kernel32, CreateEventExA, 4) { return (uint32_t)CALLK(CreateEventA, a[0], (a[2] & 1) != 0, (a[2] & 2) != 0, a[1]); }
NATIVE(kernel32, CreateSemaphoreExW, 6) { return (uint32_t)CALLK(CreateSemaphoreA, a[0], a[1], a[2], 0); }
NATIVE(kernel32, FlushProcessWriteBuffers, 0) { __atomic_thread_fence(__ATOMIC_SEQ_CST); return 0; }
NATIVE(kernel32, GetCurrentProcessorNumber, 0) { return 0; }
NATIVE(kernel32, GetCurrentProcessorNumberEx, 1) { if (a[0]) memset(P(a[0]), 0, 4); return 0; }   /* group 0, processor 0 */
NATIVE(kernel32, GetSystemTimePreciseAsFileTime, 1) { return CALLK(GetSystemTimeAsFileTime, a[0]); }
NATIVE(kernel32, GetCurrentPackageId, 2) { return 15700; }        /* APPMODEL_ERROR_NO_PACKAGE: not a packaged app */
NATIVE(kernel32, GetCurrentPackageFullName, 2) { return 15700; }
NATIVE(kernel32, CreateSymbolicLinkW, 3) { set_last_error(1314); return 0; }   /* the privilege a plain user lacks */
/* OLE's message filter only matters for cross-apartment calls, which never happen here: accept it, no previous filter */
NATIVE(ole32, CoRegisterMessageFilter, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return 0; }
NATIVE(kernel32, GetLocaleInfoEx, 4) { return (uint32_t)CALLK(GetLocaleInfoW, 0x409, a[1], a[2], a[3]); }
/* WaitOnAddress / WakeByAddress (Windows 8): one process-wide condition variable. A wake wakes every waiter, which
   then compares its address again; Windows allows such spurious returns.
   They live in KernelBase and the synch API set, NOT kernel32: VLC asks kernel32 for them, and finding them there
   sent it down the path that never fills its InitializeConditionVariable pointer (a call to 0 in libvlccore). */
static pthread_mutex_t g_woa_l = PTHREAD_MUTEX_INITIALIZER; static pthread_cond_t g_woa_c = PTHREAD_COND_INITIALIZER;
NATIVE(kernelbase, WaitOnAddress, 4) {   /* (address, compare address, size 1/2/4/8, ms) */
    uint32_t sz = a[2]; if (sz != 1 && sz != 2 && sz != 4 && sz != 8) { set_last_error(87); return 0; }
    pthread_mutex_lock(&g_woa_l);
    int same = !memcmp(P(a[0]), P(a[1]), sz), r = 0;
    if (same) {
        if (a[3] == 0xffffffffu) r = pthread_cond_wait(&g_woa_c, &g_woa_l);
        else { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); uint64_t ns = (uint64_t)ts.tv_nsec + (uint64_t)a[3] * 1000000ull;
               ts.tv_sec += (time_t)(ns / 1000000000ull); ts.tv_nsec = (long)(ns % 1000000000ull); r = pthread_cond_timedwait(&g_woa_c, &g_woa_l, &ts); }
    }
    pthread_mutex_unlock(&g_woa_l);
    if (r) { set_last_error(1460); return 0; }   /* ERROR_TIMEOUT */
    return 1;
}
NATIVE(kernelbase, WakeByAddressSingle, 1) { pthread_mutex_lock(&g_woa_l); pthread_cond_broadcast(&g_woa_c); pthread_mutex_unlock(&g_woa_l); return 0; }
NATIVE(kernelbase, WakeByAddressAll, 1) { pthread_mutex_lock(&g_woa_l); pthread_cond_broadcast(&g_woa_c); pthread_mutex_unlock(&g_woa_l); return 0; }
#define SYNCH_SET(nm, bytes) __attribute__((used, section("__DATA,pe2nat"))) static const pe2_native r_synch_##nm = \
    {"api-ms-win-core-synch-l1-2-0.dll", #nm, n_kernelbase_##nm, bytes, 0, 0};
SYNCH_SET(WaitOnAddress, 16) SYNCH_SET(WakeByAddressSingle, 4) SYNCH_SET(WakeByAddressAll, 4)
/* thread-pool timers and waits: a host thread with its own TEB calls the program back, like CreateTimerQueueTimer */
typedef struct { uint32_t cb, ctx, self, gen, period, h, busy; int64_t due; uint8_t *teb; } tpt;
typedef struct { tpt *t; uint32_t gen; } tpt_go;
static void *tpt_main(void *x) {
    tpt_go *g = x; tpt *t = g->t; uint32_t gen = g->gen; free(g);
    pe2_teb = t->teb; *teb32(TEB_TID) = (uint32_t)pthread_mach_thread_np(pthread_self()); pe2_thread_attach(1);
    int64_t d = t->due; uint64_t wait;
    if (d == INT64_MIN) wait = 0;                     /* a wait with no timeout */
    else if (d < 0) wait = (uint64_t)(-d) * 100;
    else { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); int64_t now = (int64_t)ts.tv_sec * 10000000 + ts.tv_nsec / 100 + 116444736000000000ll; wait = d > now ? (uint64_t)(d - now) * 100 : 0; }
    for (;;) {
        if (t->h) {   /* a wait object: the handle, with the due time as its timeout (-1 = none) */
            uint32_t ms = t->due == INT64_MIN ? 0xffffffffu : (uint32_t)(wait / 1000000ull);
            uint32_t r = (uint32_t)CALLK(WaitForSingleObject, t->h, ms);
            if (__atomic_load_n(&t->gen, __ATOMIC_ACQUIRE) != gen) break;
            __atomic_store_n(&t->busy, 1, __ATOMIC_RELEASE);
            uint32_t args[4] = {0, t->ctx, t->self, r == 0 ? 0 : 0x102}; pe2_callback(t->cb, args, 4);
            __atomic_store_n(&t->busy, 0, __ATOMIC_RELEASE); break;
        }
        struct timespec s = {(time_t)(wait / 1000000000ull), (long)(wait % 1000000000ull)}; nanosleep(&s, 0);
        if (__atomic_load_n(&t->gen, __ATOMIC_ACQUIRE) != gen) break;
        __atomic_store_n(&t->busy, 1, __ATOMIC_RELEASE);
        uint32_t args[3] = {0, t->ctx, t->self}; pe2_callback(t->cb, args, 3);
        __atomic_store_n(&t->busy, 0, __ATOMIC_RELEASE);
        if (!t->period || __atomic_load_n(&t->gen, __ATOMIC_ACQUIRE) != gen) break;
        wait = (uint64_t)t->period * 1000000ull;
    }
    return 0;
}
static uint32_t tpt_new(uint32_t cb, uint32_t ctx) {
    tpt *t = lo_alloc(sizeof *t, 1); if (!t) { set_last_error(8); return 0; }
    t->cb = cb; t->ctx = ctx; t->self = A32(t); t->teb = pe2_new_teb(256 << 10); return t->self;
}
static void tpt_arm(tpt *t) {
    tpt_go *g = malloc(sizeof *g); g->t = t; g->gen = __atomic_add_fetch(&t->gen, 1, __ATOMIC_ACQ_REL);
    pthread_t th; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setstacksize(&at, 1 << 20); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &at, tpt_main, g)) free(g);
}
static void tpt_quiet(tpt *t) { while (__atomic_load_n(&t->busy, __ATOMIC_ACQUIRE)) sched_yield(); }
NATIVE(kernel32, CreateThreadpoolTimer, 3) { return tpt_new(a[0], a[1]); }
NATIVE(kernel32, SetThreadpoolTimer, 4) {   /* (timer, due FILETIME* or 0 to cancel, period ms, window) */
    tpt *t = P(a[0]); __atomic_add_fetch(&t->gen, 1, __ATOMIC_ACQ_REL);
    if (!a[1]) return 0;
    memcpy(&t->due, P(a[1]), 8); t->period = a[2]; t->h = 0; tpt_arm(t); return 0;
}
NATIVE(kernel32, IsThreadpoolTimerSet, 1) { return 0; }
NATIVE(kernel32, WaitForThreadpoolTimerCallbacks, 2) { tpt *t = P(a[0]); if (a[1]) __atomic_add_fetch(&t->gen, 1, __ATOMIC_ACQ_REL); tpt_quiet(t); return 0; }
NATIVE(kernel32, CloseThreadpoolTimer, 1) { tpt *t = P(a[0]); __atomic_add_fetch(&t->gen, 1, __ATOMIC_ACQ_REL); tpt_quiet(t); return 0; }   /* the TEB and the record stay: a late thread may still read them */
NATIVE(kernel32, CreateThreadpoolWait, 3) { return tpt_new(a[0], a[1]); }
NATIVE(kernel32, SetThreadpoolWait, 3) {   /* (wait, handle or 0 to cancel, timeout FILETIME* or 0 = forever) */
    tpt *t = P(a[0]); __atomic_add_fetch(&t->gen, 1, __ATOMIC_ACQ_REL);
    if (!a[1]) return 0;
    t->h = a[1]; t->period = 0; if (a[2]) memcpy(&t->due, P(a[2]), 8); else t->due = INT64_MIN;
    tpt_arm(t); return 0;
}
NATIVE(kernel32, WaitForThreadpoolWaitCallbacks, 2) { tpt *t = P(a[0]); if (a[1]) __atomic_add_fetch(&t->gen, 1, __ATOMIC_ACQ_REL); tpt_quiet(t); return 0; }
NATIVE(kernel32, CloseThreadpoolWait, 1) { tpt *t = P(a[0]); __atomic_add_fetch(&t->gen, 1, __ATOMIC_ACQ_REL); tpt_quiet(t); return 0; }
/* waitable timers: an event set by a host thread when the time comes */
uint64_t pe2_set_event_native(uint32_t h);
typedef struct { uint32_t ev; int64_t due100ns; uint32_t period, gen; } wtimer;
static void *wt_run(void *p) {
    wtimer *t = p; uint32_t g = t->gen; int64_t d = t->due100ns;
    uint64_t wait = d < 0 ? (uint64_t)(-d) * 100 : 0;
    if (d > 0) { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); int64_t now = (int64_t)ts.tv_sec * 10000000 + ts.tv_nsec / 100 + 116444736000000000ll; wait = d > now ? (uint64_t)(d - now) * 100 : 0; }
    for (;;) { struct timespec s = {(time_t)(wait / 1000000000ull), (long)(wait % 1000000000ull)}; nanosleep(&s, 0); if (t->gen != g) return 0; pe2_set_event_native(t->ev); if (!t->period) return 0; wait = (uint64_t)t->period * 1000000ull; }
}
static wtimer *g_wt[256];
NATIVE(kernel32, CreateWaitableTimerW, 3) { return (uint32_t)CALLK(CreateEventA, a[0], a[1], 0, 0); }
static wtimer *wt_of(uint32_t ev, int make) { for (int i = 0; i < 256; i++) if (g_wt[i] && g_wt[i]->ev == ev) return g_wt[i]; if (!make) return 0; for (int i = 0; i < 256; i++) if (!g_wt[i]) { g_wt[i] = calloc(1, sizeof(wtimer)); g_wt[i]->ev = ev; return g_wt[i]; } return 0; }
NATIVE(kernel32, SetWaitableTimer, 6) {
    wtimer *t = wt_of(a[0], 1); if (!t) { set_last_error(8); return 0; }
    CALLK(ResetEvent, a[0]); t->gen++; memcpy(&t->due100ns, P(a[1]), 8); t->period = a[2];
    pthread_t th; pthread_create(&th, 0, wt_run, t); pthread_detach(th); return 1;
}
NATIVE(kernel32, CancelWaitableTimer, 1) { wtimer *t = wt_of(a[0], 0); if (t) t->gen++; return 1; }
/* editing another program's resources is not available */
NATIVE(kernel32, BeginUpdateResourceW, 2) { fprintf(stderr, "pe2: BeginUpdateResource: changing resources of an .exe is not available\n"); set_last_error(120); return 0; }
NATIVE(kernel32, UpdateResourceW, 6) { set_last_error(6); return 0; }
NATIVE(kernel32, EndUpdateResourceW, 2) { set_last_error(6); return 0; }
NATIVE(kernel32, EnumResourceLanguagesW, 5) {
    uint32_t h = a[0] ? a[0] : pe2_exe_base; const uint8_t *img = P(h); uint32_t root = resroot(img);
    uint32_t t = root ? resdir_find(img, root, root, a[1]) : 0; if (!(t & 0x80000000)) { set_last_error(1813); return 0; }
    uint32_t n = resdir_find(img, root, root + (t & 0x7fffffff), a[2]); if (!(n & 0x80000000)) { set_last_error(1814); return 0; }
    uint32_t dir = root + (n & 0x7fffffff); uint16_t c = (uint16_t)(rd16(img + dir + 12) + rd16(img + dir + 14));
    for (uint16_t i = 0; i < c; i++) { uint32_t args[5] = {h, a[1], a[2], rd32(img + dir + 16 + 8 * i) & 0xffff, a[4]}; if (!pe2_callback(a[3], args, 5)) break; }
    return 1;
}
NATIVE(kernel32, EnumSystemLocalesW, 2) { uint16_t *s = lo_alloc(32, 1); u2w("00000409", s, 9); uint32_t args[1] = {A32(s)}; pe2_callback(a[0], args, 1); lo_free(s); return 1; }
/* a plain INI file: [section] then key=value lines */
static int prof_lookup(const char *sec, const char *key, const char *fn, char *out, size_t cap) {
    int found = 0;
    if (fn && sec && key) { char win[700]; snprintf(win, sizeof win, "%s%s", strchr(fn, '\\') || strchr(fn, ':') ? "" : "C:\\WINDOWS\\", fn); char *h = win2host(win); FILE *f = fopen(h, "r"); free(h);
        if (f) { char line[4096]; int in = 0; while (fgets(line, sizeof line, f)) { char *l = line; while (*l == ' ' || *l == '\t') l++; l[strcspn(l, "\r\n")] = 0;
            if (*l == '[') { char *e = strchr(l, ']'); if (e) *e = 0; in = !strcasecmp(l + 1, sec); continue; }
            char *eq = strchr(l, '='); if (!in || !eq) continue; *eq = 0; char *k = l, *ke = eq; while (ke > k && (ke[-1] == ' ' || ke[-1] == '\t')) *--ke = 0;
            if (!strcasecmp(k, key)) { char *v = eq + 1; while (*v == ' ') v++; snprintf(out, cap, "%s", v); found = 1; break; } } fclose(f); } }
    return found;
}
NATIVE(kernel32, GetPrivateProfileStringW, 6) {
    char *sec = a[0] ? w2u(P(a[0])) : 0, *key = a[1] ? w2u(P(a[1])) : 0, *def = a[2] ? w2u(P(a[2])) : strdup(""), *fn = w2u(P(a[5]));
    char out[4096] = "";
    if (!prof_lookup(sec, key, fn, out, sizeof out)) snprintf(out, sizeof out, "%s", def);
    free(sec); free(key); free(def); free(fn);
    if (!a[4]) return 0; uint16_t w[4096]; uint32_t n = u2w(out, w, 4096); if (n >= a[4]) n = a[4] - 1;
    memcpy(P(a[3]), w, 2 * n); ((uint16_t *)P(a[3]))[n] = 0; return n;
}
/* the ANSI pair (TrackMania reads its settings with them; a missing one answered 0 and left the caller's buffer as it was) */
NATIVE(kernel32, GetPrivateProfileStringA, 6) {
    const char *sec = a[0] ? P(a[0]) : 0, *key = a[1] ? P(a[1]) : 0, *def = a[2] ? P(a[2]) : "", *fn = a[5] ? P(a[5]) : 0;
    char out[4096] = "";
    if (!prof_lookup(sec, key, fn, out, sizeof out)) snprintf(out, sizeof out, "%s", def);
    if (!a[4]) return 0; uint32_t n = (uint32_t)strlen(out); if (n >= a[4]) n = a[4] - 1;
    memcpy(P(a[3]), out, n); ((char *)P(a[3]))[n] = 0; return n;
}
NATIVE(kernel32, GetPrivateProfileIntA, 4) {
    char out[64] = "", *end;
    if (!prof_lookup(a[0] ? P(a[0]) : 0, a[1] ? P(a[1]) : 0, a[3] ? P(a[3]) : 0, out, sizeof out)) return a[2];
    long v = strtol(out, &end, 10); return end != out ? (uint32_t)v : a[2];
}
/* the old CryptoAPI: random numbers only */
NATIVE(advapi32, CryptAcquireContextA, 5) { *(uint32_t *)P(a[0]) = 0x00c0ffee; return 1; }
NATIVE(advapi32, CryptAcquireContextW, 5) { *(uint32_t *)P(a[0]) = 0x00c0ffee; return 1; }
NATIVE(advapi32, CryptReleaseContext, 2) { return 1; }
NATIVE(advapi32, CryptGenRandom, 3) { arc4random_buf(P(a[2]), a[1]); return 1; }
/* RtlGenRandom, what the C runtime's rand_s calls; without it rand_s fails and the runtime aborts (Reactive Drop's
   server.dll stopped with exit code 3 right after its device came up) */
/* shell32 #680 IsUserAnAdmin: a Mac user is never a Windows administrator */
NATIVE_ORD(shell32, IsUserAnAdmin, 680, 0) { return 0; }
NATIVE(advapi32, SystemFunction036, 2) { arc4random_buf(P(a[0]), a[1]); return 1; }
/* COM classes by name are not registered; drag and drop never starts here */
NATIVE(ole32, CLSIDFromProgID, 2) { return 0x800401f3u; }   /* CO_E_CLASSSTRING */
NATIVE(ole32, DoDragDrop, 4) { if (a[3]) *(uint32_t *)P(a[3]) = 0; return 0x00040101u; }   /* DRAGDROP_S_CANCEL */
NATIVE(ole32, RegisterDragDrop, 2) { return 0; }
NATIVE(ole32, RevokeDragDrop, 1) { return 0; }
NATIVE(ole32, ReleaseStgMedium, 1) { uint32_t *m = P(a[0]); if (m[0] == 1 && m[1]) lo_free(P(m[1])); if (m[2]) com_release(m[2]); memset(m, 0, 12); return 0; }

/* ---------------- console colours and size: a terminal is a console of its window size; a pipe or file is not
   a console (ERROR_INVALID_HANDLE, as Windows reports for a redirected handle) ---------------- */
#include <sys/ioctl.h>
NATIVE(kernel32, GetConsoleScreenBufferInfo, 2) {
    int fd = file_fd(a[0]); struct winsize ws;
    if (fd < 0 || !isatty(fd) || ioctl(fd, TIOCGWINSZ, &ws) || !ws.ws_col) { set_last_error(6); return 0; }
    int16_t *o = P(a[1]); memset(o, 0, 22);
    extern int pe2_con_x, pe2_con_y;
    o[0] = (int16_t)ws.ws_col; o[1] = (int16_t)ws.ws_row; o[2] = (int16_t)pe2_con_x; o[3] = (int16_t)pe2_con_y; o[4] = 7;   /* size, cursor, light grey */
    o[5] = 0; o[6] = 0; o[7] = (int16_t)(ws.ws_col - 1); o[8] = (int16_t)(ws.ws_row - 1); o[9] = (int16_t)ws.ws_col; o[10] = (int16_t)ws.ws_row;
    return 1;
}
NATIVE(kernel32, SetConsoleTextAttribute, 2) {
    int fd = file_fd(a[0]); if (fd < 0 || !isatty(fd)) { set_last_error(6); return 0; }
    static const int map[8] = {0, 4, 2, 6, 1, 5, 3, 7};   /* Windows BGR bits to ANSI colour numbers */
    uint32_t at = a[1]; char s[32]; int n = snprintf(s, sizeof s, "\033[0;%s3%dm", at & 8 ? "1;" : "", map[at & 7]);
    if (write(fd, s, (size_t)n) < 0) { host_errno_to_win(); return 0; }
    return 1;
}
/* WritePrivateProfileString: a plain INI file rewritten whole (sections and keys kept in order) */
NATIVE(kernel32, WritePrivateProfileStringW, 4) {
    char *sec = a[0] ? w2u(P(a[0])) : 0, *key = a[1] ? w2u(P(a[1])) : 0, *val = a[2] ? w2u(P(a[2])) : 0, *fn = a[3] ? w2u(P(a[3])) : 0;
    if (!sec || !fn) { free(sec); free(key); free(val); free(fn); set_last_error(87); return 0; }
    char win[700]; snprintf(win, sizeof win, "%s%s", strchr(fn, '\\') || strchr(fn, ':') ? "" : "C:\\WINDOWS\\", fn); char *h = win2host(win);
    FILE *f = fopen(h, "r"); size_t cap = 1 << 16, len = 0; char *out = malloc(cap); out[0] = 0;
#define EMIT(...) do { int k_ = snprintf(0, 0, __VA_ARGS__); while (len + k_ + 1 > cap) out = realloc(out, cap *= 2); snprintf(out + len, cap - len, __VA_ARGS__); len += k_; } while (0)
    int in = 0, done = 0, seen = 0; char line[4096];
    while (f && fgets(line, sizeof line, f)) {
        char t[4096]; snprintf(t, sizeof t, "%s", line); t[strcspn(t, "\r\n")] = 0; char *l = t; while (*l == ' ' || *l == '\t') l++;
        if (*l == '[') { if (in && !done && key && val) { EMIT("%s=%s\r\n", key, val); done = 1; } char *e = strchr(l, ']'); if (e) *e = 0; in = !strcasecmp(l + 1, sec); seen |= in; if (in && !key) continue; EMIT("%s", line); continue; }
        if (in) { if (!key) continue; char *eq = strchr(l, '='); if (eq) { char k[4096]; snprintf(k, sizeof k, "%.*s", (int)(eq - l), l); size_t kl = strlen(k); while (kl && (k[kl - 1] == ' ' || k[kl - 1] == '\t')) k[--kl] = 0;
            if (!strcasecmp(k, key)) { if (val && !done) { EMIT("%s=%s\r\n", key, val); done = 1; } continue; } } }
        EMIT("%s", line);
    }
    if (f) fclose(f);
    if (key && val && !done && len && out[len - 1] != '\n') EMIT("\r\n");   /* a last line without its line end */
    if (key && val && !done) { if (!seen || !in) EMIT("[%s]\r\n", sec); EMIT("%s=%s\r\n", key, val); }
#undef EMIT
    char tmp[1100]; snprintf(tmp, sizeof tmp, "%s.tmp", h); FILE *o = fopen(tmp, "w"); int ok = o && fwrite(out, 1, len, o) == len; if (o) fclose(o);
    if (ok) ok = rename(tmp, h) == 0; if (!ok) host_errno_to_win();
    free(out); free(h); free(sec); free(key); free(val); free(fn); return ok;
}

/* The ANSI form: the same check on the wide layout (the service-pack string is 128 bytes here, 256 there) */
NATIVE(kernel32, VerifyVersionInfoA, 4) {
    static uint8_t *w; if (!w) w = lo_alloc(284, 1);
    const uint8_t *s = P(a[0]); memset(w, 0, 284); memcpy(w, s, 20); memcpy(w + 276, s + 148, 8); uint32_t sz = 284; memcpy(w, &sz, 4);
    uint32_t b[4] = {A32(w), a[1], a[2], a[3]}; return pe2_native_fn("kernel32.dll", "VerifyVersionInfoW")(b);
}
/* Thread contexts: debugger-style register access. Programs use it for hardware breakpoints and stack sampling;
   the context reads as empty and setting one changes nothing. */
NATIVE(kernel32, GetThreadContext, 2) { uint8_t *c = P(a[1]); uint32_t fl; memcpy(&fl, c, 4); memset(c + 4, 0, 712); return 1; }
NATIVE(kernel32, SetThreadContext, 2) { return 1; }
NATIVE(kernel32, OpenThread, 3) { return 0xfffffffeu; }       /* the calling thread's pseudo handle */
NATIVE(kernel32, DeviceIoControl, 8) { if (a[6]) *(uint32_t *)P(a[6]) = 0; set_last_error(1); return 0; }   /* no device drivers */
NATIVE(kernel32, OpenEventA, 3) { set_last_error(2); return 0; }
NATIVE(kernel32, OpenEventW, 3) { set_last_error(2); return 0; }
NATIVE(kernel32, SetDefaultDllDirectories, 1) { return 1; }
NATIVE(kernel32, GetUserDefaultLocaleName, 2) {
    static const char s[] = "en-US"; uint16_t *o = P(a[0]); if (!o || a[1] < 6) { set_last_error(122); return 0; }
    for (int i = 0; i < 6; i++) o[i] = (uint8_t)s[i]; return 6;
}

/* DDE: wxWidgets programs open a DDE server for single-instance checks and file opening from the shell. There is no
   other DDE program here, so the server starts and nothing ever connects to it. */
NATIVE(user32, DdeInitializeW, 4) { *(uint32_t *)P(a[0]) = 1; return 0; }
NATIVE(user32, DdeUninitialize, 1) { return 1; }
NATIVE(user32, DdeCreateStringHandleW, 3) { return 1; }
NATIVE(user32, DdeFreeStringHandle, 2) { return 1; }
NATIVE(user32, DdeQueryStringW, 5) { if (a[2] && a[3]) *(uint16_t *)P(a[2]) = 0; return 0; }
NATIVE(user32, DdeNameService, 4) { return 1; }
NATIVE(user32, DdeConnect, 4) { return 0; }
NATIVE(user32, DdeDisconnect, 1) { return 1; }
NATIVE(user32, DdeClientTransaction, 8) { return 0; }
NATIVE(user32, DdeCreateDataHandle, 7) { return 0; }
NATIVE(user32, DdeFreeDataHandle, 1) { return 1; }
NATIVE(user32, DdeGetData, 4) { return 0; }
NATIVE(user32, DdePostAdvise, 3) { return 1; }
NATIVE(user32, DdeGetLastError, 1) { return 0x400a; }   /* DMLERR_NO_CONV_ESTABLISHED */
NATIVE(user32, ExitWindowsEx, 2) { return 0; }
NATIVE(user32, WaitForInputIdle, 2) { return 0; }

NATIVE(kernel32, ExpandEnvironmentStringsW, 3) {
    /* %NAME% expands from the environment, anything else is copied */
    char *s = w2u(P(a[0])), out[4096]; size_t o = 0;
    for (const char *p = s; *p && o < sizeof out - 1; ) {
        const char *e = *p == '%' ? strchr(p + 1, '%') : 0;
        if (e && e > p + 1) { char nm[256]; size_t n = (size_t)(e - p - 1); if (n >= sizeof nm) n = sizeof nm - 1;
            memcpy(nm, p + 1, n); nm[n] = 0; const char *v = getenv(nm);
            if (v) { size_t k = strlen(v); if (k > sizeof out - 1 - o) k = sizeof out - 1 - o; memcpy(out + o, v, k); o += k; p = e + 1; continue; } }
        out[o++] = *p++;
    }
    out[o] = 0; free(s);
    uint32_t need = (uint32_t)o + 1;
    if (a[1] && a[2] >= need) u2w(out, P(a[1]), a[2]);
    return need;
}
NATIVE(kernel32, GetComputerNameW, 2) { uint32_t n = u2w("MAC", P(a[0]), *(uint32_t *)P(a[1])); *(uint32_t *)P(a[1]) = n; return 1; }
NATIVE(kernel32, GetWindowsDirectoryW, 2) { const char *s = "C:\\WINDOWS"; if (a[1] <= strlen(s)) return strlen(s) + 1; return u2w(s, P(a[0]), a[1]); }
/* a path's short (8.3) name: the path itself, as on a disk without 8.3 names (Max Payne threw at an empty answer) */
NATIVE(kernel32, GetShortPathNameA, 3) {
    const char *s = P(a[0]); uint32_t n = (uint32_t)strlen(s);
    if (!a[1] || a[2] <= n) return n + 1;
    memmove(P(a[1]), s, n + 1); return n;
}
NATIVE(kernel32, GetShortPathNameW, 3) {
    char *s = w2u(P(a[0])); uint32_t need = (uint32_t)strlen(s) + 1, r = need;
    if (a[1] && a[2] >= need) r = u2w(s, P(a[1]), a[2]);
    free(s); return r;
}
/* win.ini has nothing in it: the caller's default comes back */
NATIVE(kernel32, GetProfileStringW, 5) {
    if (!a[3] || !a[4]) return 0;
    char *d = a[2] ? w2u(P(a[2])) : strdup("");
    uint32_t n = u2w(d, P(a[3]), a[4]); free(d); return n;
}
NATIVE(kernel32, GetSystemPowerStatus, 1) {   /* on mains power, no battery */
    uint8_t *p = P(a[0]); p[0] = 1; p[1] = 128; p[2] = 255; p[3] = 0;
    *(uint32_t *)(p + 4) = 0xffffffff; *(uint32_t *)(p + 8) = 0xffffffff; return 1;
}
NATIVE(kernel32, IsBadStringPtrA, 2) { return a[0] == 0; }
NATIVE(kernel32, SetNamedPipeHandleState, 4) { return 1; }
NATIVE(advapi32, GetUserNameW, 2) { uint32_t cap = *(uint32_t *)P(a[1]); if (cap < 7) { *(uint32_t *)P(a[1]) = 7; return 0; }
    u2w("Player", P(a[0]), cap); *(uint32_t *)P(a[1]) = 7; return 1; }
NATIVE(advapi32, LookupPrivilegeValueW, 3) { memset(P(a[2]), 0, 8); return 1; }
NATIVE(advapi32, RegEnumKeyW, 4) { return 259; }        /* ERROR_NO_MORE_ITEMS, as RegEnumKeyExA */
NATIVE(advapi32, RegEnumValueW, 8) { return 259; }
NATIVE(kernel32, AreFileApisANSI, 0) { return 1; }

/* RPC UUIDs (Source games make one per player session); strings are in low memory the program can read */
NATIVE(rpcrt4, UuidCreate, 1) {
    uint8_t *u = P(a[0]); arc4random_buf(u, 16);
    u[7] = (uint8_t)((u[7] & 0x0f) | 0x40); u[8] = (uint8_t)((u[8] & 0x3f) | 0x80);   /* version 4, RFC 4122 variant */
    return 0;
}
NATIVE(rpcrt4, UuidToStringA, 2) {
    const uint8_t *u = P(a[0]); uint32_t d1; uint16_t d2, d3; memcpy(&d1, u, 4); memcpy(&d2, u + 4, 2); memcpy(&d3, u + 6, 2);
    char s[40]; snprintf(s, sizeof s, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", d1, d2, d3, u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    *(uint32_t *)P(a[1]) = A32(lo_strdup(s)); return 0;
}
NATIVE(rpcrt4, UuidFromStringA, 2) {
    uint8_t *u = P(a[1]); if (!a[0]) { memset(u, 0, 16); return 0; }
    unsigned d1, d2, d3, b[8];
    if (sscanf((const char *)P(a[0]), "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x", &d1, &d2, &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]) != 11) return 1709;   /* RPC_S_INVALID_STRING_UUID */
    uint16_t w2 = (uint16_t)d2, w3 = (uint16_t)d3; memcpy(u, &d1, 4); memcpy(u + 4, &w2, 2); memcpy(u + 6, &w3, 2);
    for (int i = 0; i < 8; i++) u[8 + i] = (uint8_t)b[i];
    return 0;
}
NATIVE(rpcrt4, RpcStringFreeA, 1) { uint32_t *p = P(a[0]); if (*p) lo_free(P(*p)); *p = 0; return 0; }
/* named mappings shared between programs: there is no other program to share with, so none exists yet */
NATIVE(kernel32, OpenFileMappingW, 3) { set_last_error(2); return 0; }
NATIVE(kernel32, OpenFileMappingA, 3) { set_last_error(2); return 0; }

/* MPC-HC's start (EnumFontFamiliesW, GetTextCharsetInfo, SetDllDirectoryW, PathFileExistsW) */
NATIVE(gdi32, EnumFontFamiliesW, 4) {   /* (dc, family or 0, proc, lparam): the Ex form with a LOGFONTW naming it */
    uint16_t *lf = lo_alloc(92, 1); if (!lf) return 0;
    ((uint8_t *)lf)[23] = 1;            /* lfCharSet = DEFAULT_CHARSET */
    if (a[1]) { const uint16_t *s = P(a[1]); for (int i = 0; i < 31 && s[i]; i++) lf[14 + i] = s[i]; }
    uint32_t r = (uint32_t)callnat("gdi32.dll", "EnumFontFamiliesExW", (uint32_t[]){a[0], A32(lf), a[2], a[3], 0});
    lo_free(lf); return r;
}
NATIVE(gdi32, EnumFontFamiliesA, 4) {
    uint8_t *lf = lo_alloc(60, 1); if (!lf) return 0; lf[23] = 1;
    if (a[1]) snprintf((char *)lf + 28, 32, "%s", (const char *)P(a[1]));
    uint32_t r = (uint32_t)callnat("gdi32.dll", "EnumFontFamiliesExA", (uint32_t[]){a[0], A32(lf), a[2], a[3], 0});
    lo_free(lf); return r;
}
/* One desktop, named "Default" (UOI_NAME = 2) */
NATIVE(user32, GetThreadDesktop, 1) { return 0x1d0; }
/* activation contexts (side-by-side manifests): one context, the program's own, always active. MFC calls
   DeactivateActCtx through GetProcAddress without checking it */
NATIVE(kernel32, CreateActCtxW, 1) { return 0xac70; }
NATIVE(kernel32, CreateActCtxA, 1) { return 0xac70; }
NATIVE(kernel32, ActivateActCtx, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 1; return 1; }
NATIVE(kernel32, DeactivateActCtx, 2) { return 1; }
NATIVE(kernel32, ReleaseActCtx, 1) { return 0; }
NATIVE(kernel32, AddRefActCtx, 1) { return 0; }
NATIVE(kernel32, GetCurrentActCtx, 1) { if (a[0]) *(uint32_t *)P(a[0]) = 0; return 1; }
NATIVE(kernel32, QueryActCtxW, 7) {
    if (a[3] != 1) { set_last_error(1168); return 0; }
    if (a[6]) *(uint32_t *)P(a[6]) = 8;
    if (a[5] < 8 || !a[4]) { set_last_error(122); return 0; }
    memset(P(a[4]), 0, 8); return 1;
}
/* no context holds redirection sections: the caller uses the plain name (ERROR_SXS_KEY_NOT_FOUND) */
NATIVE(kernel32, FindActCtxSectionStringW, 5) { set_last_error(14007); return 0; }
NATIVE(kernel32, FindActCtxSectionStringA, 5) { set_last_error(14007); return 0; }
NATIVE(kernel32, FindActCtxSectionGuid, 5) { set_last_error(14007); return 0; }
NATIVE(kernel32, lstrcpynW, 3) {
    uint16_t *d = P(a[0]); const uint16_t *s = P(a[1]); uint32_t n = a[2], i = 0;
    if (!n) return a[0];
    for (; i + 1 < n && s[i]; i++) d[i] = s[i];
    d[i] = 0; return a[0];
}
/* The long form of a path is the path itself (no 8.3 names here), and like Windows the file must exist. Returns the
   length without the NUL, or the size needed with it when the buffer is too small. */
static uint32_t longpath(const char *s, char *out, uint32_t cap) {
    char *h = win2host(s); struct stat st; int ok = h && stat(h, &st) == 0; free(h);
    if (!ok) { set_last_error(2); return 0; }
    uint32_t n = (uint32_t)strlen(s); if (!out || cap <= n) return n + 1;
    if (out != s) memmove(out, s, n + 1);
    return n;
}
NATIVE(kernel32, GetLongPathNameA, 3) { if (!a[0]) { set_last_error(87); return 0; } return longpath(P(a[0]), a[1] ? P(a[1]) : 0, a[2]); }
NATIVE(kernel32, GetLongPathNameW, 3) {
    if (!a[0]) { set_last_error(87); return 0; }
    char *s = w2u(P(a[0])); uint32_t n = s ? longpath(s, 0, 0) : 0;   /* the size needed with the NUL, or 0 */
    if (n && a[1] && a[2] >= n) n = u2w(s, P(a[1]), a[2]);
    free(s); return n;
}
/* Files carry no Windows access lists here. A query gets an empty self-relative descriptor (revision 1, no owner,
   group or lists: everyone has access), a change is accepted, and account lookups find no such account. */
NATIVE(advapi32, GetFileSecurityW, 5) {
    if (a[4]) *(uint32_t *)P(a[4]) = 20;
    if (!a[2] || a[3] < 20) { set_last_error(122); return 0; }
    uint8_t *d = P(a[2]); memset(d, 0, 20); d[0] = 1; d[3] = 0x80;   /* Control = SE_SELF_RELATIVE */
    return 1;
}
NATIVE(advapi32, GetFileSecurityA, 5) { return n_advapi32_GetFileSecurityW(a); }
NATIVE(advapi32, SetFileSecurityW, 3) { return 1; }
NATIVE(advapi32, SetFileSecurityA, 3) { return 1; }
NATIVE(advapi32, LookupAccountNameW, 7) { set_last_error(1332); return 0; }   /* ERROR_NONE_MAPPED */
NATIVE(advapi32, LookupAccountNameA, 7) { set_last_error(1332); return 0; }
NATIVE(kernel32, CopyFileExW, 6) { return (uint32_t)CALLK(CopyFileW, a[0], a[1], (a[5] & 1) != 0); }   /* COPY_FILE_FAIL_IF_EXISTS; no progress calls */
/* alternate data streams do not exist on this file system: none to list (ERROR_HANDLE_EOF, as for a file with none) */
NATIVE(kernel32, FindFirstStreamW, 4) { set_last_error(38); return 0xffffffffu; }
NATIVE(kernel32, FindNextStreamW, 2) { set_last_error(38); return 0; }
NATIVE(kernel32, ExpandEnvironmentStringsA, 3) {
    /* %NAME% expands from the environment, anything else is copied; returns the size with the NUL */
    const char *s = P(a[0]); char out[4096]; size_t o = 0;
    for (const char *p = s; *p && o < sizeof out - 1; ) {
        const char *e = *p == '%' ? strchr(p + 1, '%') : 0;
        if (e && e > p + 1) { char nm[256]; size_t n = (size_t)(e - p - 1); if (n >= sizeof nm) n = sizeof nm - 1;
            memcpy(nm, p + 1, n); nm[n] = 0; const char *v = getenv(nm);
            if (v) { size_t k = strlen(v); if (k > sizeof out - 1 - o) k = sizeof out - 1 - o; memcpy(out + o, v, k); o += k; p = e + 1; continue; } }
        out[o++] = *p++;
    }
    out[o] = 0;
    if (a[1] && a[2] > o) memcpy(P(a[1]), out, o + 1);
    return (uint32_t)o + 1;
}
/* VLC hardens itself with these at start and checks only that they exist */
NATIVE(kernel32, SetProcessMitigationPolicy, 3) { return 1; }
NATIVE(kernel32, GetProcessMitigationPolicy, 4) { if (a[2]) memset(P(a[2]), 0, a[3]); return 1; }
NATIVE(kernel32, GetProcessWorkingSetSize, 3) { *(uint32_t *)P(a[1]) = 200 << 10; *(uint32_t *)P(a[2]) = 1380 << 10; return 1; }   /* Windows' defaults */
/* No asynchronous procedure calls: waits here are never alertable, so a queued call would never run. VLC queues one
   only to wake a thread it cancels, and its cancel flag is already set before. */
NATIVE(kernel32, EnumResourceLanguagesA, 5) {
    /* names that are strings are widened for the W form; numeric ids pass as they are */
    uint32_t t = a[1], n = a[2], tw = 0, nw = 0;
    if (t >> 16) { size_t k = strlen(P(t)) + 1; uint16_t *w = lo_alloc(2 * k, 1); u2w(P(t), w, (uint32_t)k); tw = t = A32(w); }
    if (n >> 16) { size_t k = strlen(P(n)) + 1; uint16_t *w = lo_alloc(2 * k, 1); u2w(P(n), w, (uint32_t)k); nw = n = A32(w); }
    uint32_t b[5] = {a[0], t, n, a[3], a[4]}; uint32_t r = (uint32_t)n_kernel32_EnumResourceLanguagesW(b);
    if (tw) lo_free(P(tw)); if (nw) lo_free(P(nw)); return r;
}
/* one US keyboard, a static system palette (gdi32), and no clipboard viewers or other window stations */
NATIVE(user32, GetKeyboardLayoutNameA, 1) { strcpy(P(a[0]), "00000409"); return 1; }
NATIVE(gdi32, GetSystemPaletteUse, 1) { return 1; }      /* SYSPAL_STATIC */
NATIVE(gdi32, SetSystemPaletteUse, 2) { return 1; }      /* the previous use */
NATIVE(user32, GetClipboardViewer, 0) { return 0; }
NATIVE(user32, GetOpenClipboardWindow, 0) { return 0; }
NATIVE(user32, GetInputState, 0) { return 0; }
NATIVE(user32, GetProcessWindowStation, 0) { return 0x7e570010u; }
NATIVE(user32, GetUserObjectInformationW, 5) {
    static const uint16_t nm[] = {'D','e','f','a','u','l','t',0};
    if (a[1] != 2) { if (a[4]) *(uint32_t *)P(a[4]) = 0; return 0; }
    if (a[4]) *(uint32_t *)P(a[4]) = sizeof nm;
    if (!a[2] || a[3] < sizeof nm) return 0;
    memcpy(P(a[2]), nm, sizeof nm); return 1;
}
NATIVE_ORD(oleaut32, LoadTypeLib, 161, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return 0x80029C4Au; }   /* no type libraries: TYPE_E_CANTLOADLIBRARY */
NATIVE(gdi32, GetTextCharsetInfo, 3) { if (a[1]) memset(P(a[1]), 0, 24); return 0; }   /* ANSI_CHARSET, no signature */
NATIVE(gdi32, GetTextCharset, 1) { return 0; }
NATIVE(kernel32, SetDllDirectoryW, 1) { return 1; }   /* the program's libraries are already linked in */
NATIVE(kernel32, SetDllDirectoryA, 1) { return 1; }
static uint32_t exists_host(char *w) { char *h = win2host(w); int r = h && access(h, F_OK) == 0; free(h); return r; }
NATIVE(shlwapi, PathFileExistsW, 1) { if (!a[0]) return 0; char *w = w2u(P(a[0])); uint32_t r = exists_host(w); free(w); return r; }
NATIVE(shlwapi, PathFileExistsA, 1) { if (!a[0]) return 0; char *w = strdup(P(a[0])); uint32_t r = exists_host(w); free(w); return r; }

/* ---------------- secur32: Windows' security packages (Schannel TLS, NTLM, Kerberos). There are none here: each
   call answers "unsupported" or "no packages", so a program's TLS or sign-in fails cleanly. InitSecurityInterface
   still hands back a real table of them, because libcurl's start (luanti) stops when it gets none */
#define SEC_NO 0x80090302u   /* SEC_E_UNSUPPORTED_FUNCTION */
NATIVE(secur32, EnumerateSecurityPackagesA, 2) { if (a[0]) *(uint32_t *)P(a[0]) = 0; if (a[1]) *(uint32_t *)P(a[1]) = 0; return 0; }
NATIVE(secur32, EnumerateSecurityPackagesW, 2) { if (a[0]) *(uint32_t *)P(a[0]) = 0; if (a[1]) *(uint32_t *)P(a[1]) = 0; return 0; }
NATIVE(secur32, QueryCredentialsAttributesA, 3) { return SEC_NO; }
NATIVE(secur32, QueryCredentialsAttributesW, 3) { return SEC_NO; }
NATIVE(secur32, AcquireCredentialsHandleA, 9) { return 0x80090305u; }   /* SEC_E_SECPKG_NOT_FOUND */
NATIVE(secur32, AcquireCredentialsHandleW, 9) { return 0x80090305u; }
NATIVE(secur32, FreeCredentialsHandle, 1) { return 0; }
NATIVE(secur32, InitializeSecurityContextA, 12) { return SEC_NO; }
NATIVE(secur32, InitializeSecurityContextW, 12) { return SEC_NO; }
NATIVE(secur32, AcceptSecurityContext, 9) { return SEC_NO; }
NATIVE(secur32, CompleteAuthToken, 2) { return SEC_NO; }
NATIVE(secur32, DeleteSecurityContext, 1) { return 0; }
NATIVE(secur32, ApplyControlToken, 2) { return SEC_NO; }
NATIVE(secur32, QueryContextAttributesA, 3) { return SEC_NO; }
NATIVE(secur32, QueryContextAttributesW, 3) { return SEC_NO; }
NATIVE(secur32, ImpersonateSecurityContext, 1) { return SEC_NO; }
NATIVE(secur32, RevertSecurityContext, 1) { return SEC_NO; }
NATIVE(secur32, MakeSignature, 4) { return SEC_NO; }
NATIVE(secur32, VerifySignature, 4) { return SEC_NO; }
NATIVE(secur32, FreeContextBuffer, 1) { return 0; }
NATIVE(secur32, QuerySecurityPackageInfoA, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return 0x80090305u; }
NATIVE(secur32, QuerySecurityPackageInfoW, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return 0x80090305u; }
NATIVE(secur32, ExportSecurityContext, 4) { return SEC_NO; }
NATIVE(secur32, ImportSecurityContextA, 4) { return SEC_NO; }
NATIVE(secur32, ImportSecurityContextW, 4) { return SEC_NO; }
NATIVE(secur32, AddCredentialsA, 8) { return SEC_NO; }
NATIVE(secur32, AddCredentialsW, 8) { return SEC_NO; }
NATIVE(secur32, QuerySecurityContextToken, 2) { return SEC_NO; }
NATIVE(secur32, EncryptMessage, 4) { return SEC_NO; }
NATIVE(secur32, DecryptMessage, 4) { return SEC_NO; }
NATIVE(secur32, SetContextAttributesA, 4) { return SEC_NO; }
NATIVE(secur32, SetContextAttributesW, 4) { return SEC_NO; }
NATIVE(secur32, SetCredentialsAttributesA, 4) { return SEC_NO; }
NATIVE(secur32, SetCredentialsAttributesW, 4) { return SEC_NO; }
NATIVE(secur32, ChangeAccountPasswordA, 8) { return SEC_NO; }
NATIVE(secur32, ChangeAccountPasswordW, 8) { return SEC_NO; }
NATIVE(secur32, QueryContextAttributesExA, 4) { return SEC_NO; }
NATIVE(secur32, QueryContextAttributesExW, 4) { return SEC_NO; }
NATIVE(secur32, QueryCredentialsAttributesExA, 4) { return SEC_NO; }
NATIVE(secur32, QueryCredentialsAttributesExW, 4) { return SEC_NO; }
uint32_t pe2_native_find(const char *dll, const char *name);   /* runtime/loader.c */
/* SecurityFunctionTableA/W, version 4: dwVersion, then 31 entries in this order (0 = a reserved slot) */
static uint32_t sec_table(int w) {
    static uint32_t t[2];
    if (t[w]) return t[w];
    static const char *const n[31] = {"EnumerateSecurityPackages*", "QueryCredentialsAttributes*", "AcquireCredentialsHandle*", "FreeCredentialsHandle", 0,
        "InitializeSecurityContext*", "AcceptSecurityContext", "CompleteAuthToken", "DeleteSecurityContext", "ApplyControlToken", "QueryContextAttributes*",
        "ImpersonateSecurityContext", "RevertSecurityContext", "MakeSignature", "VerifySignature", "FreeContextBuffer", "QuerySecurityPackageInfo*", 0, 0,
        "ExportSecurityContext", "ImportSecurityContext*", "AddCredentials*", 0, "QuerySecurityContextToken", "EncryptMessage", "DecryptMessage",
        "SetContextAttributes*", "SetCredentialsAttributes*", "ChangeAccountPassword*", "QueryContextAttributesEx*", "QueryCredentialsAttributesEx*"};
    uint32_t *g = lo_alloc(4 * 32, 1); if (!g) return 0;
    g[0] = 4;
    for (int i = 0; i < 31; i++) {
        if (!n[i]) continue;
        char b[64]; snprintf(b, sizeof b, "%s", n[i]); char *s = strchr(b, '*'); if (s) { s[0] = w ? 'W' : 'A'; s[1] = 0; }
        g[1 + i] = pe2_native_find("secur32.dll", b);
    }
    return t[w] = A32(g);
}
NATIVE(secur32, InitSecurityInterfaceA, 0) { return sec_table(0); }
NATIVE(secur32, InitSecurityInterfaceW, 0) { return sec_table(1); }
NATIVE(sspicli, InitSecurityInterfaceA, 0) { return sec_table(0); }
NATIVE(sspicli, InitSecurityInterfaceW, 0) { return sec_table(1); }
/* shlwapi PathAppend: join with one backslash; false when the result would not fit MAX_PATH */
NATIVE(shlwapi, PathAppendA, 2) {
    if (!a[0] || !a[1]) return 0; char *p = P(a[0]); const char *m = P(a[1]); while (*m == '\\') m++;
    size_t n = strlen(p); int sep = n && p[n - 1] != '\\' && *m; if (n + sep + strlen(m) >= 260) return 0;
    if (sep) p[n++] = '\\'; strcpy(p + n, m); return 1;
}
NATIVE(shlwapi, PathAppendW, 2) {
    if (!a[0] || !a[1]) return 0; uint16_t *p = P(a[0]); const uint16_t *m = P(a[1]); while (*m == '\\') m++;
    size_t n = 0, k = 0; while (p[n]) n++; while (m[k]) k++; int sep = n && p[n - 1] != '\\' && k; if (n + sep + k >= 260) return 0;
    if (sep) p[n++] = '\\'; memcpy(p + n, m, 2 * (k + 1)); return 1;
}

/* ---- a memory IStream for 32-bit programs: SHCreateMemStream (WinMerge reads its PNG resources through one) and
   CreateStreamOnHGlobal. The stream owns a growing copy; an HGLOBAL passed in is copied, not shared. */
typedef struct { uint32_t vtbl, ref; uint8_t *p; uint64_t n, cap, pos; } mstrm32;
static const char *IST_M[] = {"QueryInterface", "AddRef", "Release", "Read", "Write", "Seek", "SetSize", "CopyTo", "Commit", "Revert",
                              "LockRegion", "UnlockRegion", "Stat", "Clone"};
static uint32_t g_ist_vt;
static int ms32_grow(mstrm32 *m, uint64_t need) { if (need <= m->cap) return 1; uint64_t c = m->cap ? m->cap : 256; while (c < need) c *= 2; uint8_t *q = realloc(m->p, c); if (!q) return 0; memset(q + m->cap, 0, c - m->cap); m->p = q; m->cap = c; return 1; }
static uint32_t ms32_new(const void *b, uint64_t n) {
    if (!g_ist_vt) g_ist_vt = com_vtable("IStream", IST_M, 14);
    mstrm32 *m = com_new(g_ist_vt, sizeof *m); if (n && !ms32_grow(m, n)) { lo_free(m); return 0; } if (n) memcpy(m->p, b, n); m->n = n; return A32(m);
}
COM(IStream, QueryInterface, 3) { uint32_t d = *(const uint32_t *)P(a[1]); if (d == 0 || d == 0xc || d == 0x0c733a30) { ((mstrm32 *)P(a[0]))->ref++; PUTOBJ(a[2], a[0]); return 0; } PUTOBJ(a[2], 0); return 0x80004002u; }
COM(IStream, AddRef, 1) { return ++((mstrm32 *)P(a[0]))->ref; }
COM(IStream, Release, 1) { mstrm32 *m = P(a[0]); if (--m->ref) return m->ref; free(m->p); lo_free(m); return 0; }
COM(IStream, Read, 4) { mstrm32 *m = P(a[0]); uint64_t k = m->pos < m->n ? m->n - m->pos : 0; if (k > a[2]) k = a[2]; memcpy(P(a[1]), m->p + m->pos, k); m->pos += k; if (a[3]) *(uint32_t *)P(a[3]) = (uint32_t)k; return k < a[2] ? 1 : 0; }
COM(IStream, Write, 4) { mstrm32 *m = P(a[0]); if (!ms32_grow(m, m->pos + a[2])) return 0x8007000eu; memcpy(m->p + m->pos, P(a[1]), a[2]); m->pos += a[2]; if (m->pos > m->n) m->n = m->pos; if (a[3]) *(uint32_t *)P(a[3]) = a[2]; return 0; }
COM(IStream, Seek, 5) {   /* LARGE_INTEGER move (two dwords), origin, ULARGE_INTEGER *new position */
    mstrm32 *m = P(a[0]); int64_t off = (int64_t)((uint64_t)a[2] << 32 | a[1]); int64_t base = a[3] == 0 ? 0 : a[3] == 1 ? (int64_t)m->pos : a[3] == 2 ? (int64_t)m->n : -1;
    if (base < 0) return 0x80030001u; if (base + off < 0) return 0x80030019u; m->pos = (uint64_t)(base + off); if (a[4]) memcpy(P(a[4]), &m->pos, 8); return 0;
}
COM(IStream, SetSize, 3) { mstrm32 *m = P(a[0]); uint64_t n = (uint64_t)a[2] << 32 | a[1]; if (!ms32_grow(m, n)) return 0x8007000eu; if (n < m->n) memset(m->p + n, 0, m->n - n); m->n = n; return 0; }
COM(IStream, CopyTo, 6) { return 0x80004001u; }
COM(IStream, Commit, 2) { return 0; }
COM(IStream, Revert, 1) { return 0; }
COM(IStream, LockRegion, 6) { return 0x80030100u; }
COM(IStream, UnlockRegion, 6) { return 0x80030100u; }
COM(IStream, Stat, 3) { mstrm32 *m = P(a[0]); uint8_t *st = P(a[1]); memset(st, 0, 72); *(uint32_t *)(st + 4) = 2; memcpy(st + 8, &m->n, 8); *(uint32_t *)(st + 40) = 2; return 0; }   /* STATSTG (32-bit): STGTY_STREAM, size, STGM_READWRITE */
COM(IStream, Clone, 2) { mstrm32 *m = P(a[0]); uint32_t c = ms32_new(m->p, m->n); if (!c) return 0x8007000eu; ((mstrm32 *)P(c))->pos = m->pos; PUTOBJ(a[1], c); return 0; }
NATIVE_ORD(shlwapi, SHCreateMemStream, 12, 2) { return ms32_new(a[0] ? P(a[0]) : 0, a[0] ? a[1] : 0); }
NATIVE(ole32, CreateStreamOnHGlobal, 3) { uint32_t s = a[0] ? ms32_new(P(a[0]), lo_size(P(a[0]))) : ms32_new(0, 0); if (!s) return 0x8007000eu; PUTOBJ(a[2], s); return 0; }

/* ---- small kernel32 / SHLWAPI / advapi32 pieces 32-bit WinMerge imports. lstrcmpW answering 0 ("equal") for every
   pair is what sent its compare down a wrong path. */
static int w16cmp(const uint16_t *x, const uint16_t *y, int ci) {
    for (;; x++, y++) { uint32_t c = *x, d = *y; if (ci) { if (c < 128) c = (uint32_t)tolower((int)c); if (d < 128) d = (uint32_t)tolower((int)d); } if (c != d) return c < d ? -1 : 1; if (!c) return 0; }
}
NATIVE(kernel32, lstrcmpW, 2) { if (!a[0] || !a[1]) return a[0] ? 1 : a[1] ? 0xffffffffu : 0; return (uint32_t)w16cmp(P(a[0]), P(a[1]), 0); }
NATIVE(kernel32, lstrcmpiW, 2) { if (!a[0] || !a[1]) return a[0] ? 1 : a[1] ? 0xffffffffu : 0; return (uint32_t)w16cmp(P(a[0]), P(a[1]), 1); }
NATIVE(shlwapi, StrSpnA, 2) { return (uint32_t)strspn(P(a[0]), P(a[1])); }
NATIVE(shlwapi, StrCSpnA, 2) { return (uint32_t)strcspn(P(a[0]), P(a[1])); }
NATIVE(shlwapi, PathAddBackslashA, 1) { char *p = P(a[0]); size_t n = strlen(p); if (n + 1 >= 260) return 0; if (!n || p[n - 1] != '\\') { p[n++] = '\\'; p[n] = 0; } return a[0] + (uint32_t)n; }
NATIVE(shlwapi, PathIsUNCW, 1) { const uint16_t *p = P(a[0]); return p && p[0] == '\\' && p[1] == '\\' && p[2] != '?'; }
NATIVE(shlwapi, SHStrDupW, 2) {
    const uint16_t *s = P(a[0]); if (!s) { PUTOBJ(a[1], 0); return 0x80070057u; } uint32_t n = 0; while (s[n]) n++;
    uint16_t *d = lo_alloc(2 * (n + 1), 0); if (!d) { PUTOBJ(a[1], 0); return 0x8007000eu; } memcpy(d, s, 2 * (n + 1)); PUTPTR(a[1], d); return 0;
}
NATIVE(shlwapi, SHDeleteKeyW, 2) { return 2; }   /* ERROR_FILE_NOT_FOUND: nothing is written to the registry, so nothing is there to delete */
/* the old registry forms, over RegOpenKeyExW / RegQueryValueExW: the value of a key is its unnamed value */
NATIVE(advapi32, RegQueryValueW, 4) {
    static pe2_fn op, qv, cl; if (!op) { op = pe2_native_fn("advapi32.dll", "RegOpenKeyExW"); qv = pe2_native_fn("advapi32.dll", "RegQueryValueExW"); cl = pe2_native_fn("advapi32.dll", "RegCloseKey"); }
    if (!op || !qv || !cl) return 2; uint32_t *t = lo_alloc(12, 0); uint32_t h = a[0]; int opened = 0;
    if (a[1] && *(const uint16_t *)P(a[1])) { uint32_t b[5] = {a[0], a[1], 0, 0x20019, A32(t)}; uint32_t r = (uint32_t)op(b); if (r) { lo_free(t); return r; } h = t[0]; opened = 1; }
    t[1] = a[3] ? *(uint32_t *)P(a[3]) : 0; uint32_t q[6] = {h, 0, 0, A32(t + 2), a[2], a[3] ? A32(t + 1) : 0}; uint32_t r = (uint32_t)qv(q);
    if (a[3]) *(uint32_t *)P(a[3]) = t[1]; if (opened) { uint32_t c[1] = {h}; cl(c); } lo_free(t); return r;
}
NATIVE(advapi32, RegSetValueW, 5) { return 5; }   /* ERROR_ACCESS_DENIED, as RegCreateKeyExW answers */
NATIVE(kernel32, GetPrivateProfileIntW, 4) {
    static pe2_fn gs; if (!gs) gs = pe2_native_fn("kernel32.dll", "GetPrivateProfileStringW"); if (!gs) return a[2];
    uint16_t *buf = lo_alloc(2 * 64, 0); static const uint16_t empty[1] = {0}; uint16_t *e = lo_alloc(2, 0); e[0] = empty[0];
    uint32_t b[6] = {a[0], a[1], A32(e), A32(buf), 64, a[3]}; uint32_t n = (uint32_t)gs(b); uint32_t r = a[2];
    if (n) { char c[64]; uint32_t i = 0; for (; i < n && i < 63; i++) c[i] = (char)buf[i]; c[i] = 0; char *end; long v = strtol(c, &end, 10); if (end != c) r = (uint32_t)v; }
    lo_free(buf); lo_free(e); return r;
}

/* ---- OLEAUT32 dates and the rest WinMerge imports by ordinal (the same answers as w64/more.m, in 32-bit layouts).
   DATE: days since 1899-12-30, the fraction the time of day. */
#include <math.h>
#include <time.h>
static int64_t ole_days_civil(int64_t y, unsigned m, unsigned d) { y -= m <= 2; int64_t era = (y >= 0 ? y : y - 399) / 400; unsigned yoe = (unsigned)(y - era * 400), doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; return era * 146097 + (int64_t)doe - 719468; }
static void ole_civil_days(int64_t z, int *y, int *m, int *d) { z += 719468; int64_t era = (z >= 0 ? z : z - 146096) / 146097; unsigned doe = (unsigned)(z - era * 146097), yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365, doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153; *d = (int)(doy - (153 * mp + 2) / 5 + 1); *m = (int)(mp < 10 ? mp + 3 : mp - 9); *y = (int)((int64_t)yoe + era * 400 + (*m <= 2)); }
static int ole_st2vt(const uint16_t *st, double *o) {
    if (!st || !o || st[1] < 1 || st[1] > 12 || st[3] < 1 || st[3] > 31) return 0; double day = (double)(ole_days_civil(st[0], st[1], st[3]) + 25569), t = (st[4] * 3600 + st[5] * 60 + st[6]) / 86400.0;
    *o = day >= 0 ? day + t : day - t; return 1;   /* before 1899 the time still counts forward from the day's start */
}
NATIVE_ORD(oleaut32, SystemTimeToVariantTime, 184, 2) { double v; if (!ole_st2vt(P(a[0]), &v)) return 0; memcpy(P(a[1]), &v, 8); return 1; }
NATIVE_ORD(oleaut32, VariantTimeToSystemTime, 185, 3) {   /* the DATE is passed by value: two stack slots */
    double v; uint32_t w[2] = {a[0], a[1]}; memcpy(&v, w, 8); uint16_t *st = P(a[2]); if (!st) return 0;
    double di = v >= 0 ? floor(v) : ceil(v), fr = fabs(v - di); int64_t secs = llround(fr * 86400); if (secs >= 86400) { secs -= 86400; di += v >= 0 ? 1 : -1; }
    int y, m, d; int64_t z = (int64_t)di - 25569; ole_civil_days(z, &y, &m, &d); st[0] = (uint16_t)y; st[1] = (uint16_t)m; st[2] = (uint16_t)(((z % 7) + 11) % 7); st[3] = (uint16_t)d; st[4] = (uint16_t)(secs / 3600); st[5] = (uint16_t)(secs / 60 % 60); st[6] = (uint16_t)(secs % 60); st[7] = 0; return 1;
}
NATIVE_ORD(oleaut32, VarDateFromStr, 94, 4) {
    const uint16_t *s = P(a[0]); if (!s || !a[3]) return 0x80070057u; char t8[128]; int k = 0; for (; s[k] && k < 127; k++) t8[k] = s[k] < 128 ? (char)s[k] : ' '; t8[k] = 0;
    static const char *fm[] = {"%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y", "%H:%M:%S", 0};
    for (int i = 0; fm[i]; i++) { struct tm t = {0}; const char *e = strptime(t8, fm[i], &t); if (!e) continue; while (*e == ' ') e++; if (*e) continue;
        uint16_t st[8] = {(uint16_t)(t.tm_year ? t.tm_year + 1900 : 1899), (uint16_t)(t.tm_year ? t.tm_mon + 1 : 12), 0, (uint16_t)(t.tm_year ? t.tm_mday : 30), (uint16_t)t.tm_hour, (uint16_t)t.tm_min, (uint16_t)t.tm_sec, 0};
        double v; if (!ole_st2vt(st, &v)) return 0x80020005u; memcpy(P(a[3]), &v, 8); return 0; }
    return 0x80020005u;   /* DISP_E_TYPEMISMATCH */
}
/* VARIANT (16 bytes): vt at 0, value at 8. A VT_BYREF one is copied as what it points at. */
NATIVE_ORD(oleaut32, VariantCopyInd, 11, 2) {
    static pe2_fn cp; if (!cp) cp = pe2_native_fn("oleaut32.dll", "VariantCopy"); if (!cp || !a[0] || !a[1]) return 0x80070057u;
    const uint8_t *s = P(a[1]); uint16_t vt; memcpy(&vt, s, 2); if (!(vt & 0x4000)) { uint32_t b[2] = {a[0], a[1]}; return (uint32_t)cp(b); }
    uint16_t base = vt & ~0x4000; uint32_t ref = rd32(s + 8); if (!ref) return 0x80070057u;
    uint8_t *tmp = lo_alloc(16, 0); memset(tmp, 0, 16); memcpy(tmp, &base, 2);
    uint32_t sz = base == 5 || base == 7 || base == 6 || base == 20 || base == 21 ? 8 : base == 2 || base == 11 || base == 18 ? 2 : base == 16 || base == 17 ? 1 : base == 12 ? 16 : 4;
    if (base == 12) memcpy(tmp, P(ref), 16); else memcpy(tmp + 8, P(ref), sz);
    uint32_t b[2] = {a[0], A32(tmp)}; uint32_t r = (uint32_t)cp(b); lo_free(tmp); return r;
}
/* SAFEARRAY (32-bit): cDims, fFeatures, cbElements, cLocks, pvData at 12, bounds from 16 stored rightmost first */
NATIVE_ORD(oleaut32, SafeArrayRedim, 40, 2) {
    if (!a[0] || !a[1]) return 0x80070057u; uint8_t *sa = P(a[0]); uint16_t nd; memcpy(&nd, sa, 2); if (!nd) return 0x80070057u; if (rd32(sa + 8)) return 0x8002000du;   /* DISP_E_ARRAYISLOCKED */
    uint32_t es = rd32(sa + 4), oldn = 1, newn; for (int i = 0; i < nd; i++) oldn *= rd32(sa + 16 + 8 * i);
    uint32_t c0 = rd32(sa + 16); newn = c0 ? oldn / c0 * rd32(P(a[1])) : rd32(P(a[1])); for (int i = 1; i < nd && !c0; i++) newn *= rd32(sa + 16 + 8 * i);
    if ((uint64_t)newn * es > 0x40000000) return 0x8007000eu;
    uint8_t *nw = lo_alloc(newn * es + 1, 1); uint32_t old = rd32(sa + 12); if (old) { memcpy(nw, P(old), (newn < oldn ? newn : oldn) * es); lo_free(P(old)); }
    uint32_t np = A32(nw); memcpy(sa + 12, &np, 4); memcpy(sa + 16, P(a[1]), 8); return 0;
}
NATIVE_ORD(oleaut32, CreateErrorInfo, 202, 1) { if (a[0]) PUTOBJ(a[0], 0); return 0x80004001u; }   /* E_NOTIMPL: callers fall back to their plain error text */
/* StrIsIntlEqual(case-sensitive, a, b, n): the first n characters equal (n < 0: the whole strings) */
NATIVE(shlwapi, StrIsIntlEqualA, 4) { const char *x = P(a[1]), *y = P(a[2]); int n = (int)a[3]; return a[0] ? (n < 0 ? !strcmp(x, y) : !strncmp(x, y, (size_t)n)) : (n < 0 ? !strcasecmp(x, y) : !strncasecmp(x, y, (size_t)n)); }
NATIVE(shlwapi, StrIsIntlEqualW, 4) {
    const uint16_t *x = P(a[1]), *y = P(a[2]); int n = (int)a[3];
    for (int i = 0; n < 0 || i < n; i++) { uint32_t c = x[i], d = y[i]; if (!a[0]) { if (c < 128) c = (uint32_t)tolower((int)c); if (d < 128) d = (uint32_t)tolower((int)d); } if (c != d) return 0; if (!c) return 1; }
    return 1;
}
NATIVE(shlwapi, StrSpnW, 2) { const uint16_t *s = P(a[0]), *set = P(a[1]); uint32_t n = 0; for (; s[n]; n++) { const uint16_t *q = set; while (*q && *q != s[n]) q++; if (!*q) break; } return n; }
NATIVE(shlwapi, StrCSpnW, 2) { const uint16_t *s = P(a[0]), *set = P(a[1]); uint32_t n = 0; for (; s[n]; n++) { const uint16_t *q = set; while (*q && *q != s[n]) q++; if (*q) break; } return n; }
NATIVE(shlwapi, SHGetValueA, 6) { return 2; }   /* ERROR_FILE_NOT_FOUND: no registry value is set */
NATIVE(gdi32, SetMapMode, 2) { return 1; }      /* one mapping mode, MM_TEXT; the previous one is MM_TEXT too */

/* network adapters are not listed: ERROR_NO_DATA (the old missing-function answer, 0, meant "done" with the caller's
   buffer untouched; TrackMania's network check walks that buffer) */
NATIVE(iphlpapi, GetAdaptersInfo, 2) { return 232; }
