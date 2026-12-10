/* kernel32: files, directories, find, console. */
#include "pe2.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#include <ctype.h>
#include <poll.h>

typedef struct { int fd; int isdir; char *path; char *wpath; } fobj;   /* wpath: the full Windows name it was opened by */
static uint32_t g_std[3];
static int trace(void) { static int t = -1; if (t < 0) t = getenv("PE2_TRACE") != 0; return t; }

int file_fd(uint32_t h) { fobj *f = h_get(h, H_FILE); return f ? f->fd : -1; }
void file_close(uint32_t h) { fobj *f = h_get(h, H_FILE); if (f && f->fd > 2) close(f->fd); }
static uint32_t std_handle(int i) {
    if (!g_std[i]) { fobj *f = calloc(1, sizeof *f); f->fd = i; g_std[i] = h_new(H_FILE, f); }
    return g_std[i];
}
/* the handle behind a C runtime descriptor (_get_osfhandle) */
uint32_t pe2_fd_handle(int fd) {
    if (fd >= 0 && fd <= 2) return std_handle(fd);
    if (fd < 0) return 0xffffffff;
    fobj *f = calloc(1, sizeof *f); f->fd = fd; return h_new(H_FILE, f);
}
NATIVE(kernel32, GetStdHandle, 1) { int32_t n = a[0]; if (n < -12 || n > -10) return 0xffffffff; return std_handle(-10 - n); }
NATIVE(kernel32, SetStdHandle, 2) { return 1; }
NATIVE(kernel32, GetFileType, 1) {
    fobj *f = h_get(a[0], H_FILE); if (!f) return 0;
    struct stat s; if (fstat(f->fd, &s)) return 0;
    return S_ISREG(s.st_mode) || S_ISDIR(s.st_mode) ? 1 : S_ISFIFO(s.st_mode) || S_ISSOCK(s.st_mode) ? 3 : 2;
}

/* --- win cwd: the Windows view of the current directory; the host cwd always matches it --- */
static char g_cwd[1024] = "C:\\data";
static void norm_win(const char *in, char *out, size_t cap) {
    char tmp[2048];
    /* "C:name" (no separator after the colon) is relative to the current directory of that drive: Source asks for
       the full path of "C:." to find its base folder, and "C:\\" sent it looking for its files one level too high */
    if (isalpha((unsigned char)in[0]) && in[1] == ':' && in[2] != '\\' && in[2] != '/' && toupper((unsigned char)in[0]) == toupper((unsigned char)g_cwd[0]))
        snprintf(tmp, sizeof tmp, "%s\\%s", g_cwd, in + 2);
    else if (isalpha((unsigned char)in[0]) && in[1] == ':') snprintf(tmp, sizeof tmp, "%s", in);
    else if (in[0] == '\\' || in[0] == '/') snprintf(tmp, sizeof tmp, "%.2s%s", g_cwd, in);
    else snprintf(tmp, sizeof tmp, "%s\\%s", g_cwd, in);
    for (char *p = tmp; *p; p++) if (*p == '/') *p = '\\';
    /* resolve . and .. components */
    char *parts[256]; int np = 0; char drive[3] = {tmp[0], ':', 0};
    char *s = tmp + 2;
    for (char *tok = strtok(s, "\\"); tok; tok = strtok(0, "\\")) {
        if (!strcmp(tok, ".")) continue;
        if (!strcmp(tok, "..")) { if (np) np--; continue; }
        if (np < 256) parts[np++] = tok;
    }
    size_t k = snprintf(out, cap, "%s", drive);
    for (int i = 0; i < np && k < cap; i++) k += snprintf(out + k, cap - k, "\\%s", parts[i]);
    if (np == 0 && k < cap) snprintf(out + k, cap - k, "\\");
    if (in[0] && (in[strlen(in) - 1] == '\\' || in[strlen(in) - 1] == '/') && np && k + 1 < cap) strcat(out, "\\");
}
void pe2_set_cwd_win(const char *w) { snprintf(g_cwd, sizeof g_cwd, "%s", w); char *h = win2host(w); if (chdir(h)) perror(h); free(h); }
NATIVE(kernel32, GetCurrentDirectoryA, 2) { uint32_t n = strlen(g_cwd); if (a[0] <= n) return n + 1; strcpy(P(a[1]), g_cwd); return n; }
NATIVE(kernel32, GetCurrentDirectoryW, 2) { uint32_t n = strlen(g_cwd); if (a[0] <= n) return n + 1; return u2w(g_cwd, P(a[1]), a[0]); }
static uint32_t setcwd(const char *p) {
    char full[1024]; norm_win(p, full, sizeof full);
    size_t l = strlen(full); if (l > 3 && full[l - 1] == '\\') full[l - 1] = 0;
    char *h = win2host(full); int r = chdir(h); free(h);
    if (r) { host_errno_to_win(); return 0; }
    snprintf(g_cwd, sizeof g_cwd, "%s", full); return 1;
}
NATIVE(kernel32, SetCurrentDirectoryA, 1) { return setcwd(P(a[0])); }
NATIVE(kernel32, SetCurrentDirectoryW, 1) { char *p = w2u(P(a[0])); uint32_t r = setcwd(p); free(p); return r; }
static uint32_t fullpath(const char *in, char *out, uint32_t cap, uint32_t filepart) {
    char full[1024]; norm_win(in, full, sizeof full);
    uint32_t n = strlen(full);
    if (cap <= n) return n + 1;
    strcpy(out, full);
    if (filepart) { char *b = strrchr(out, '\\'); *(uint32_t *)P(filepart) = b && b[1] ? A32(b + 1) : 0; }
    return n;
}
NATIVE(kernel32, GetFullPathNameA, 4) { return fullpath(P(a[0]), P(a[2]), a[1], a[3]); }
NATIVE(kernel32, GetFullPathNameW, 4) {
    char *in = w2u(P(a[0])); char out[1024]; uint32_t n = fullpath(in, out, sizeof out, 0); free(in);
    if (n >= sizeof out || a[1] <= n) return n + 1;
    u2w(out, P(a[2]), a[1]);
    if (a[3]) { uint16_t *w = P(a[2]); uint32_t last = 0; for (uint32_t i = 0; w[i]; i++) if (w[i] == '\\') last = i; *(uint32_t *)P(a[3]) = A32(w + last + 1); }
    return n;
}
NATIVE(kernel32, GetSystemDirectoryA, 2) { const char *s = "C:\\WINDOWS\\system32"; if (a[1] <= strlen(s)) return strlen(s) + 1; strcpy(P(a[0]), s); return strlen(s); }
NATIVE(kernel32, GetWindowsDirectoryA, 2) { const char *s = "C:\\WINDOWS"; if (a[1] <= strlen(s)) return strlen(s) + 1; strcpy(P(a[0]), s); return strlen(s); }
/* The temporary folder a program is told about must exist: a Clickteam Fusion game unpacks its runtime there at
   start and quits without a word when it cannot (C:\TEMP maps into the game's own folder, made on first use). */
void pe2_temp_ready(void) { static int done; if (done) return; char *h = win2host("C:\\TEMP"); if (h) { mkdir(h, 0755); free(h); } done = 1; }
NATIVE(kernel32, GetTempPathA, 2) { pe2_temp_ready(); const char *s = "C:\\TEMP\\"; if (a[0] <= strlen(s)) return strlen(s) + 1; strcpy(P(a[1]), s); return strlen(s); }

/* --- create / open --- */
static uint32_t create_file(const char *wp, uint32_t access, uint32_t disp, uint32_t flags) {
    int con = win_console_name(wp);   /* the console: the process's own standard input or output (pe2.h) */
    if (con) return std_handle(con == 1 || (con == 3 && !(access & 0x40000006u)) ? 0 : 1);
    char *h = win2host(wp);
    struct stat st; int exists = stat(h, &st) == 0, isdir = exists && S_ISDIR(st.st_mode);
    int fl = (access & 0x40000000) || (access & 0x10000000) ? ((access & 0x80000000) || (access & 0x10000000) ? O_RDWR : O_WRONLY) : O_RDONLY;
    if (access & 2) fl = O_RDWR;    /* FILE_WRITE_DATA */
    switch (disp) {
    case 1: if (exists) { free(h); set_last_error(80); return 0xffffffff; } fl |= O_CREAT; break;
    case 2: fl |= O_CREAT | O_TRUNC; break;
    case 3: break;
    case 4: fl |= O_CREAT; break;
    case 5: fl |= O_TRUNC; break;
    }
    if (!isdir && (fl & (O_WRONLY | O_RDWR | O_TRUNC))) pe2_cow(h);   /* never write into a portable app's own files */
    int fd = isdir ? open(h, O_RDONLY) : open(h, fl, 0644);
    if (trace()) fprintf(stderr, "pe2: CreateFile %s -> %s fd=%d\n", wp, h, fd);
    if (fd < 0) { host_errno_to_win(); free(h); return 0xffffffff; }
    (void)flags;
    fobj *f = calloc(1, sizeof *f); f->fd = fd; f->isdir = isdir; f->path = h;
    { char full[1024];   /* a relative name is relative to the current folder, like Windows' own record of it */
      if (wp[0] && wp[1] == ':') snprintf(full, sizeof full, "%s", wp);
      else if (wp[0] == '\\' || wp[0] == '/') snprintf(full, sizeof full, "C:%s", wp);
      else snprintf(full, sizeof full, "%s%s%s", g_cwd, g_cwd[0] && g_cwd[strlen(g_cwd) - 1] == '\\' ? "" : "\\", wp);
      for (char *c = full; *c; c++) if (*c == '/') *c = '\\';
      f->wpath = strdup(full); }
    set_last_error(exists && (disp == 2 || disp == 4) ? 183 : 0);
    return h_new(H_FILE, f);
}
NATIVE(kernel32, CreateFileA, 7) { return create_file(P(a[0]), a[1], a[4], a[5]); }
/* The 16-bit era file functions (HFILE: the same handles, -1 = HFILE_ERROR). Mega Man X4 loads its sound effects
   with OpenFile/_hread and its key settings with _lopen/_lread; they returned 0 and nothing was read. */
static int64_t rw_all(int fd, void *buf, uint32_t n, int64_t at, int wr);
static uint32_t of_access(uint32_t mode) { return (mode & 3) == 1 ? 0x40000000u : (mode & 3) == 2 ? 0xC0000000u : 0x80000000u; }
NATIVE(kernel32, _lopen, 2) { uint32_t h = create_file(P(a[0]), of_access(a[1]), 3, 0); return h ? h : 0xffffffff; }
NATIVE(kernel32, _lcreat, 2) { uint32_t h = create_file(P(a[0]), 0xC0000000u, 2, 0); return h ? h : 0xffffffff; }
NATIVE(kernel32, _lclose, 1) { file_close(a[0]); return h_close(a[0]) ? 0 : 0xffffffff; }
static uint32_t l_rw(uint32_t h, uint32_t buf, uint32_t n, int wr) {
    fobj *f = h_get(h, H_FILE); if (!f) return 0xffffffff;
    int64_t r = rw_all(f->fd, P(buf), n, -1, wr); return r < 0 ? 0xffffffff : (uint32_t)r;
}
NATIVE(kernel32, _lread, 3) { return l_rw(a[0], a[1], a[2], 0); }
NATIVE(kernel32, _hread, 3) { return l_rw(a[0], a[1], a[2], 0); }
NATIVE(kernel32, _lwrite, 3) { return l_rw(a[0], a[1], a[2], 1); }
NATIVE(kernel32, _hwrite, 3) { return l_rw(a[0], a[1], a[2], 1); }
NATIVE(kernel32, _llseek, 3) {
    fobj *f = h_get(a[0], H_FILE); if (!f) return 0xffffffff;
    off_t r = lseek(f->fd, (int32_t)a[1], a[2] == 0 ? SEEK_SET : a[2] == 1 ? SEEK_CUR : SEEK_END);
    return r < 0 ? 0xffffffff : (uint32_t)r;
}
/* OpenFile(name, OFSTRUCT *, style): OF_READ/WRITE/READWRITE in the low bits, OF_CREATE 0x1000, OF_EXIST 0x4000,
   OF_DELETE 0x200, OF_PARSE 0x100. OFSTRUCT: cBytes, fFixedDisk, nErrCode, 4 reserved bytes, szPathName[128]. */
NATIVE(kernel32, OpenFile, 3) {
    const char *nm = P(a[0]); uint8_t *of = a[1] ? P(a[1]) : 0; uint32_t st = a[2];
    if (of) { memset(of, 0, 136); of[0] = 136; of[1] = 1; snprintf((char *)of + 8, 128, "%s", nm); }
    if (st & 0x100) return 0;                                       /* OF_PARSE: the name only */
    if (st & 0x200) { char *h = win2host(nm); int r = unlink(h); free(h); if (r && of) *(uint16_t *)(of + 2) = 2; return r ? 0xffffffff : 1; }
    uint32_t h = create_file(nm, of_access(st), (st & 0x1000) ? 2 : 3, 0);
    if (!h || h == 0xffffffff) { if (of) *(uint16_t *)(of + 2) = 2; return 0xffffffff; }   /* ERROR_FILE_NOT_FOUND */
    if (st & 0x4000) { file_close(h); h_close(h); return 1; }       /* OF_EXIST: opened and closed again */
    return h;
}
NATIVE(kernel32, CreateFileW, 7) { char *p = w2u(P(a[0])); uint32_t r = create_file(p, a[1], a[4], a[5]); free(p); return r; }
/* Reads and writes, plain or overlapped. An OVERLAPPED call is done at once at the offset it names (Windows allows
   a file request to complete synchronously): the count goes in InternalHigh, Internal = STATUS_SUCCESS, its event is
   set and GetOverlappedResult reads the count back. Before this, an overlapped read ran at the file's current position
   and its result was never reported, so Source's file system failed every async read ("failed to read N bytes").
   Regular files are read until the count or end of file: one read() may return less. */
uint64_t pe2_set_event_native(uint32_t h);
static int64_t rw_all(int fd, void *buf, uint32_t n, int64_t at, int wr) {
    uint32_t done = 0;
    while (done < n) {
        ssize_t r = wr ? (at >= 0 ? pwrite(fd, (char *)buf + done, n - done, at + done) : write(fd, (char *)buf + done, n - done))
                       : (at >= 0 ? pread(fd, (char *)buf + done, n - done, at + done) : read(fd, (char *)buf + done, n - done));
        if (r < 0) { if (errno == EINTR) continue; if (!done) return -1; break; }
        if (r == 0) break;
        done += (uint32_t)r;
        if (!wr && at < 0 && done < n) { struct stat st; if (fstat(fd, &st) || !S_ISREG(st.st_mode)) break; }   /* pipes, consoles: what came */
    }
    return done;
}
static uint64_t file_rw(const uint32_t *a, int wr) {
    fobj *f = h_get(a[0], H_FILE); if (!f) { set_last_error(6); return 0; }
    uint32_t *ov = a[4] ? P(a[4]) : 0;
    int64_t at = ov ? ((int64_t)ov[3] << 32 | ov[2]) : -1;
    int64_t n = rw_all(f->fd, P(a[1]), a[2], at, wr);
    if (n < 0) { host_errno_to_win(); if (ov) ov[0] = 0xc0000185; return 0; }
    if (a[3]) *(uint32_t *)P(a[3]) = (uint32_t)n;
    if (ov) {
        if (at >= 0) lseek(f->fd, at + n, SEEK_SET);
        ov[0] = (!wr && n == 0 && a[2]) ? 0xc0000011 : 0; ov[1] = (uint32_t)n;   /* STATUS_END_OF_FILE for a read past the end */
        if (ov[4] & ~1u) pe2_set_event_native(ov[4] & ~1u);
        if (ov[0]) { set_last_error(38); return 0; }   /* ERROR_HANDLE_EOF */
    }
    return 1;
}
NATIVE(kernel32, ReadFile, 5) { return file_rw(a, 0); }
NATIVE(kernel32, WriteFile, 5) { return file_rw(a, 1); }
/* ReadFileEx/WriteFileEx (handle, buffer, size, overlapped, completion): done now at the overlapped offset; the completion
   (error, bytes, overlapped) is queued and runs at the thread's next alertable wait, as Windows does it */
static uint64_t file_rw_ex(const uint32_t *a, int wr) {
    int pe2_apc_queue(uint32_t fn, const uint32_t *arg, uint32_t n);
    if (!a[3] || !h_get(a[0], H_FILE)) { set_last_error(6); return 0; }
    uint32_t b[5] = {a[0], a[1], a[2], 0, a[3]}, *ov = P(a[3]);
    uint32_t ev = ov[4]; ov[4] = 0;              /* hEvent is the program's own field here: never signalled, kept as it was */
    file_rw(b, wr); ov[4] = ev;
    uint32_t err = ov[0] == 0xc0000011 ? 38 : ov[0] ? 23 : 0, arg[3] = {err, ov[1], a[3]};
    if (err == 23) return 0;                     /* a failed request queues nothing */
    set_last_error(0);
    return a[4] ? pe2_apc_queue(a[4], arg, 3) : 1;
}
NATIVE(kernel32, ReadFileEx, 5) { return file_rw_ex(a, 0); }
NATIVE(kernel32, WriteFileEx, 5) { return file_rw_ex(a, 1); }
NATIVE(kernel32, SetFilePointer, 4) {
    fobj *f = h_get(a[0], H_FILE); if (!f) { set_last_error(6); return 0xffffffff; }
    int64_t off = a[2] ? ((int64_t)*(int32_t *)P(a[2]) << 32) | a[1] : (int64_t)(int32_t)a[1];
    off_t r = lseek(f->fd, off, a[3] == 0 ? SEEK_SET : a[3] == 1 ? SEEK_CUR : SEEK_END);
    if (r < 0) { host_errno_to_win(); return 0xffffffff; }
    if (a[2]) *(uint32_t *)P(a[2]) = (uint32_t)(r >> 32);
    set_last_error(0);
    return (uint32_t)r;
}
NATIVE(kernel32, SetEndOfFile, 1) { fobj *f = h_get(a[0], H_FILE); if (!f) return 0; return ftruncate(f->fd, lseek(f->fd, 0, SEEK_CUR)) == 0; }
NATIVE(kernel32, FlushFileBuffers, 1) { fobj *f = h_get(a[0], H_FILE); if (f) fsync(f->fd); return 1; }
NATIVE(kernel32, GetFileSize, 2) {
    fobj *f = h_get(a[0], H_FILE); struct stat s; if (!f || fstat(f->fd, &s)) { set_last_error(6); return 0xffffffff; }
    if (a[1]) *(uint32_t *)P(a[1]) = (uint32_t)(s.st_size >> 32);
    return (uint32_t)s.st_size;
}
static uint64_t ft_of(struct timespec t) { return (uint64_t)t.tv_sec * 10000000 + t.tv_nsec / 100 + 116444736000000000ull; }
static uint32_t attrs_of(struct stat *s, const char *name) {
    uint32_t r = S_ISDIR(s->st_mode) ? 0x10 : 0x20;
    if (!(s->st_mode & S_IWUSR)) r |= 1;
    if (name && name[0] == '.' && name[1] && name[1] != '.') r |= 2;
    return r;
}
NATIVE(kernel32, GetFileInformationByHandle, 2) {
    fobj *f = h_get(a[0], H_FILE); struct stat s; if (!f || fstat(f->fd, &s)) return 0;
    uint32_t *o = P(a[1]); memset(o, 0, 52);
    o[0] = attrs_of(&s, 0);
    uint64_t c = ft_of(s.st_birthtimespec), ac = ft_of(s.st_atimespec), m = ft_of(s.st_mtimespec);
    memcpy(o + 1, &c, 8); memcpy(o + 3, &ac, 8); memcpy(o + 5, &m, 8);
    o[7] = (uint32_t)s.st_dev; o[8] = (uint32_t)(s.st_size >> 32); o[9] = (uint32_t)s.st_size; o[10] = s.st_nlink;
    o[11] = (uint32_t)(s.st_ino >> 32); o[12] = (uint32_t)s.st_ino;
    return 1;
}
/* LOVE asks for the basic and standard records of its own program file; the other classes programs commonly ask for
   are here too. Anything else fails with ERROR_INVALID_PARAMETER, as on Windows for a class the file system lacks. */
NATIVE(kernel32, GetFileInformationByHandleEx, 4) {
    fobj *f = h_get(a[0], H_FILE); struct stat s; if (!f || fstat(f->fd, &s)) { set_last_error(6); return 0; }
    uint8_t *o = P(a[2]); uint32_t n = a[3];
    uint64_t c = ft_of(s.st_birthtimespec), ac = ft_of(s.st_atimespec), m = ft_of(s.st_mtimespec), ch = ft_of(s.st_ctimespec);
    switch (a[1]) {
    case 0:   /* FileBasicInfo: four times, then the attributes */
        if (n < 40) break; memset(o, 0, 40);
        memcpy(o, &c, 8); memcpy(o + 8, &ac, 8); memcpy(o + 16, &m, 8); memcpy(o + 24, &ch, 8);
        *(uint32_t *)(o + 32) = attrs_of(&s, 0); return 1;
    case 1: { /* FileStandardInfo: allocation size, end of file, links, delete pending, directory */
        if (n < 24) break; memset(o, 0, 24);
        uint64_t sz = S_ISDIR(s.st_mode) ? 0 : (uint64_t)s.st_size, al = (uint64_t)s.st_blocks * 512;
        memcpy(o, &al, 8); memcpy(o + 8, &sz, 8); *(uint32_t *)(o + 16) = s.st_nlink; o[21] = S_ISDIR(s.st_mode) ? 1 : 0;
        return 1; }
    case 2: { /* FileNameInfo: the name without its drive, length in bytes, not terminated */
        if (n < 4) break; const char *w = f->wpath ? f->wpath : "\\"; if (w[0] && w[1] == ':') w += 2;
        uint32_t len = (uint32_t)strlen(w), cap = (n - 4) / 2; *(uint32_t *)o = 2 * len;
        uint16_t *d = (uint16_t *)(o + 4); for (uint32_t i = 0; i < len && i < cap; i++) d[i] = (uint8_t)w[i];
        if (cap < len) { set_last_error(234); return 0; }
        return 1; }
    case 9:   /* FileAttributeTagInfo: attributes, reparse tag */
        if (n < 8) break; *(uint32_t *)o = attrs_of(&s, 0); *(uint32_t *)(o + 4) = 0; return 1;
    case 0x12: { /* FileIdInfo: volume serial, then a 128-bit file id */
        if (n < 24) break; memset(o, 0, 24); uint64_t dev = (uint64_t)s.st_dev, ino = (uint64_t)s.st_ino;
        memcpy(o, &dev, 8); memcpy(o + 8, &ino, 8); return 1; }
    default: set_last_error(87); return 0;
    }
    set_last_error(24); return 0;   /* ERROR_BAD_LENGTH: the buffer is too small for the class */
}
NATIVE(kernel32, SetFileTime, 4) { return 1; }
NATIVE(kernel32, LockFile, 5) { return 1; }
NATIVE(kernel32, UnlockFile, 5) { return 1; }
static uint32_t get_attrs(const char *wp) {
    char *h = win2host(wp); struct stat s; int r = stat(h, &s);
    if (trace()) fprintf(stderr, "pe2: GetFileAttributes %s -> %s %d\n", wp, h, r);
    free(h);
    if (r) { host_errno_to_win(); return 0xffffffff; }
    return attrs_of(&s, 0);
}
NATIVE(kernel32, GetFileAttributesA, 1) { return get_attrs(P(a[0])); }
NATIVE(kernel32, GetFileAttributesW, 1) { char *p = w2u(P(a[0])); uint32_t r = get_attrs(p); free(p); return r; }
NATIVE(kernel32, SetFileAttributesA, 2) { return 1; }
NATIVE(kernel32, SetFileAttributesW, 2) { return 1; }
#define PATHOP(nameA, nameW, expr)                                                          \
    static uint32_t op_##nameA(const char *wp) { char *h = win2host(wp); int r = (expr); free(h); if (r) { host_errno_to_win(); return 0; } return 1; } \
    NATIVE(kernel32, nameA, 1) { return op_##nameA(P(a[0])); }                               \
    NATIVE(kernel32, nameW, 1) { char *p = w2u(P(a[0])); uint32_t r = op_##nameA(p); free(p); return r; }
PATHOP(DeleteFileA, DeleteFileW, unlink(h))
PATHOP(RemoveDirectoryA, RemoveDirectoryW, rmdir(h))
static uint32_t mkdir_w(const char *wp) { char *h = win2host(wp); int r = mkdir(h, 0755); free(h); if (r) { host_errno_to_win(); if (errno == EEXIST) set_last_error(183); return 0; } return 1; }
NATIVE(kernel32, CreateDirectoryA, 2) { return mkdir_w(P(a[0])); }
NATIVE(kernel32, CreateDirectoryW, 2) { char *p = w2u(P(a[0])); uint32_t r = mkdir_w(p); free(p); return r; }
static uint32_t move_w(const char *x, const char *y) { char *a = win2host(x), *b = win2host(y); int r = rename(a, b); free(a); free(b); if (r) { host_errno_to_win(); return 0; } return 1; }
NATIVE(kernel32, MoveFileA, 2) { return move_w(P(a[0]), P(a[1])); }
NATIVE(kernel32, MoveFileW, 2) { char *x = w2u(P(a[0])), *y = w2u(P(a[1])); uint32_t r = move_w(x, y); free(x); free(y); return r; }
NATIVE(kernel32, CopyFileW, 3) {
    char *x = w2u(P(a[0])), *y = w2u(P(a[1])); char *hx = win2host(x), *hy = win2host(y);
    pe2_cow(hy); int in = open(hx, O_RDONLY), out = in >= 0 ? open(hy, O_WRONLY | O_CREAT | (a[2] ? O_EXCL : O_TRUNC), 0644) : -1;
    char buf[65536]; ssize_t n; int ok = in >= 0 && out >= 0;
    while (ok && (n = read(in, buf, sizeof buf)) > 0) ok = write(out, buf, n) == n;
    if (in >= 0) close(in); if (out >= 0) close(out);
    free(x); free(y); free(hx); free(hy);
    if (!ok) host_errno_to_win();
    return ok;
}
NATIVE(kernel32, GetDiskFreeSpaceA, 5) {
    struct statvfs v; statvfs(pe2_root, &v);
    uint64_t clusters = (uint64_t)v.f_bavail * v.f_frsize / 4096; if (clusters > 0x7fffffff) clusters = 0x7fffffff;
    *(uint32_t *)P(a[1]) = 8; *(uint32_t *)P(a[2]) = 512; *(uint32_t *)P(a[3]) = clusters; *(uint32_t *)P(a[4]) = clusters * 2;
    return 1;
}
/* C: is a fixed disk and D: a CD-ROM drive, as on most Windows PCs (D: is <root>/drive_d, like any other letter).
   Games of the CD era scan A: to Z: for a CD-ROM drive and stop when there is none: Road Rash (its no-CD copy only
   needs the drive to exist) said "Could not find any CD-ROM drive". */
static uint32_t drive_type(uint32_t c) { return (c | 0x20) == 'd' ? 5 : 3; }
NATIVE(kernel32, GetDriveTypeA, 1) { const char *r = a[0] ? P(a[0]) : 0; return r && isalpha((unsigned char)r[0]) && r[1] == ':' ? drive_type((uint8_t)r[0]) : 3; }
NATIVE(kernel32, GetDriveTypeW, 1) { const uint16_t *r = a[0] ? P(a[0]) : 0; return r && r[0] < 128 && isalpha(r[0]) && r[1] == ':' ? drive_type(r[0]) : 3; }
NATIVE(kernel32, GetLogicalDrives, 0) { return 4 | 8; }
NATIVE(kernel32, GetVolumeInformationA, 8) {
    if (a[1]) strcpy(P(a[1]), "MAC"); if (a[3]) *(uint32_t *)P(a[3]) = 0x12345678;
    if (a[4]) *(uint32_t *)P(a[4]) = 255; if (a[5]) *(uint32_t *)P(a[5]) = 0x3; if (a[6]) strcpy(P(a[6]), "NTFS");
    return 1;
}

/* --- find --- */
typedef struct { DIR *d; char *dir; char pat[260]; } findobj;
static int wild(const char *p, const char *s) {
    if (!strcmp(p, "*.*") || !strcmp(p, "*")) return 1;
    for (; *p; p++, s++) {
        if (*p == '*') { for (const char *t = s;; t++) { if (wild(p + 1, t)) return 1; if (!*t) return 0; } }
        if (!*s) return !strcmp(p, ".") || !strcmp(p, ".*");
        if (*p != '?' && tolower((unsigned char)*p) != tolower((unsigned char)*s)) return 0;
    }
    return !*s;
}
static int find_next(findobj *fo, uint8_t *out, int wide) {
    struct dirent *e;
    while ((e = readdir(fo->d))) {
        if (!wild(fo->pat, e->d_name)) continue;
        char full[2048]; snprintf(full, sizeof full, "%s/%s", fo->dir, e->d_name);
        struct stat s; if (stat(full, &s)) continue;
        uint32_t *o = (uint32_t *)out; memset(out, 0, wide ? 592 : 320);
        o[0] = attrs_of(&s, e->d_name);
        uint64_t c = ft_of(s.st_birthtimespec), ac = ft_of(s.st_atimespec), m = ft_of(s.st_mtimespec);
        memcpy(o + 1, &c, 8); memcpy(o + 3, &ac, 8); memcpy(o + 5, &m, 8);
        o[7] = (uint32_t)(s.st_size >> 32); o[8] = (uint32_t)s.st_size;
        if (wide) u2w(e->d_name, (uint16_t *)(out + 44), 260); else snprintf((char *)out + 44, 260, "%s", e->d_name);
        return 1;
    }
    return 0;
}
static uint32_t find_first(const char *wp, uint8_t *out, int wide) {
    char *h = win2host(wp); char *sl = strrchr(h, '/');
    findobj *fo = calloc(1, sizeof *fo);
    if (sl) { *sl = 0; fo->dir = strdup(*h ? h : "/"); snprintf(fo->pat, sizeof fo->pat, "%s", sl + 1); }
    else { fo->dir = strdup("."); snprintf(fo->pat, sizeof fo->pat, "%s", h); }
    free(h);
    fo->d = opendir(fo->dir);
    if (trace()) fprintf(stderr, "pe2: FindFirstFile %s -> dir %s pat %s %s\n", wp, fo->dir, fo->pat, fo->d ? "" : "(no dir)");
    if (!fo->d) { host_errno_to_win(); free(fo->dir); free(fo); return 0xffffffff; }
    if (!find_next(fo, out, wide)) { closedir(fo->d); free(fo->dir); free(fo); set_last_error(2); return 0xffffffff; }
    return h_new(H_FIND, fo);
}
NATIVE(kernel32, FindFirstFileA, 2) { return find_first(P(a[0]), P(a[1]), 0); }
NATIVE(kernel32, FindFirstFileExA, 6) { return find_first(P(a[0]), P(a[2]), 0); }   /* (name, level, data, op, filter, flags) */
NATIVE(kernel32, FindFirstFileW, 2) { char *p = w2u(P(a[0])); uint32_t r = find_first(p, P(a[1]), 1); free(p); return r; }
NATIVE(kernel32, FindNextFileA, 2) { findobj *f = h_get(a[0], H_FIND); if (!f || !find_next(f, P(a[1]), 0)) { set_last_error(18); return 0; } return 1; }
NATIVE(kernel32, FindNextFileW, 2) { findobj *f = h_get(a[0], H_FIND); if (!f || !find_next(f, P(a[1]), 1)) { set_last_error(18); return 0; } return 1; }
NATIVE(kernel32, FindClose, 1) { findobj *f = h_get(a[0], H_FIND); if (!f) return 0; closedir(f->d); free(f->dir); free(f); h_close(a[0]); return 1; }
NATIVE(kernel32, FindFirstChangeNotificationA, 3) { return h_new(H_CHANGE, 0); }
NATIVE(kernel32, FindNextChangeNotification, 1) { return 1; }
NATIVE(kernel32, FindCloseChangeNotification, 1) { h_close(a[0]); return 1; }

/* --- console: output goes to stdout; the input side reports no events --- */
NATIVE(kernel32, AllocConsole, 0) { return 1; }
NATIVE(kernel32, FreeConsole, 0) { return 1; }
NATIVE(kernel32, GetConsoleMode, 2) { *(uint32_t *)P(a[1]) = 3; return 1; }
NATIVE(kernel32, SetConsoleMode, 2) { return 1; }
NATIVE(kernel32, GetConsoleCP, 0) { return 437; }
NATIVE(kernel32, GetConsoleOutputCP, 0) { return 437; }
NATIVE(kernel32, SetConsoleCtrlHandler, 2) { return 1; }
NATIVE(kernel32, SetConsoleScreenBufferSize, 2) { return 1; }
NATIVE(kernel32, SetConsoleWindowInfo, 3) { return 1; }
/* --- a full-screen console program (Crawl) on a terminal: the screen buffer is the terminal, drawn with escape
   codes; keys come from the terminal in raw mode, turned into KEY_EVENT records with Windows key codes. */
#include <termios.h>
int pe2_con_x, pe2_con_y;                        /* cursor, for GetConsoleScreenBufferInfo */
static uint16_t g_con_title[256];
static void con_out(const char *s, size_t n) { while (n) { ssize_t k = write(1, s, n); if (k <= 0) return; s += k; n -= (size_t)k; } }
static void con_put(char **o, uint32_t c) {        /* one UTF-16 unit as UTF-8 (a lone surrogate prints as ?) */
    char *p = *o;
    if (c < 32) c = c ? '?' : ' ';
    if (c >= 0xd800 && c < 0xe000) c = '?';
    if (c < 0x80) *p++ = (char)c;
    else if (c < 0x800) { *p++ = (char)(0xc0 | c >> 6); *p++ = (char)(0x80 | (c & 63)); }
    else { *p++ = (char)(0xe0 | c >> 12); *p++ = (char)(0x80 | (c >> 6 & 63)); *p++ = (char)(0x80 | (c & 63)); }
    *o = p;
}
static char *con_attr(char *p, uint16_t at) {      /* Windows BGRI foreground/background to ANSI */
    static const int m[8] = {0, 4, 2, 6, 1, 5, 3, 7};
    return p + sprintf(p, "\033[0;%d;%dm", (at & 8 ? 90 : 30) + m[at & 7], (at & 128 ? 100 : 40) + m[at >> 4 & 7]);
}
/* CHAR_INFO cells {char, attributes}, 4 bytes each; COORD arguments arrive packed in one dword (X low, Y high) */
static uint32_t con_write_cells(uint32_t *a, int wide) {
    if (!isatty(1)) return 1;
    const uint8_t *buf = P(a[1]); int sx = (int16_t)(a[2] & 0xffff), bx = (int16_t)(a[3] & 0xffff), by = (int16_t)(a[3] >> 16);
    int16_t *r = P(a[4]); int L = r[0], T = r[1], R = r[2], B = r[3];
    if (R < L || B < T || sx <= 0) return 1;
    char *out = malloc((size_t)(R - L + 1) * (B - T + 1) * 24 + 64), *p = out; int last = -1;
    for (int y = T; y <= B; y++) {
        p += sprintf(p, "\033[%d;%dH", y + 1, L + 1);
        for (int x = L; x <= R; x++) {
            const uint8_t *c = buf + 4 * ((by + y - T) * sx + bx + x - L);
            uint16_t ch = wide ? (uint16_t)(c[0] | c[1] << 8) : c[0], at = (uint16_t)(c[2] | c[3] << 8);
            if (at != last) { p = con_attr(p, at); last = at; }
            con_put(&p, ch);
        }
    }
    p += sprintf(p, "\033[0m\033[%d;%dH", pe2_con_y + 1, pe2_con_x + 1);
    con_out(out, (size_t)(p - out)); free(out); return 1;
}
NATIVE(kernel32, WriteConsoleOutputW, 5) { return con_write_cells(a, 1); }
NATIVE(kernel32, WriteConsoleOutputA, 5) { return con_write_cells(a, 0); }
NATIVE(kernel32, SetConsoleCursorPosition, 2) {
    pe2_con_x = (int16_t)(a[1] & 0xffff); pe2_con_y = (int16_t)(a[1] >> 16);
    if (isatty(1)) { char b[32]; int n = snprintf(b, sizeof b, "\033[%d;%dH", pe2_con_y + 1, pe2_con_x + 1); con_out(b, (size_t)n); }
    return 1;
}
static uint32_t g_cursor[2] = {25, 1};
NATIVE(kernel32, GetConsoleCursorInfo, 2) { memcpy(P(a[1]), g_cursor, 8); return 1; }
NATIVE(kernel32, SetConsoleCursorInfo, 2) {
    memcpy(g_cursor, P(a[1]), 8); if (isatty(1)) con_out(g_cursor[1] ? "\033[?25h" : "\033[?25l", 6); return 1;
}
/* one screen: a second buffer is the same terminal */
NATIVE(kernel32, CreateConsoleScreenBuffer, 5) { return std_handle(1); }
NATIVE(kernel32, SetConsoleActiveScreenBuffer, 1) { return 1; }
NATIVE(kernel32, SetConsoleCP, 1) { return 1; }
NATIVE(kernel32, SetConsoleOutputCP, 1) { return 1; }
static void con_title(void) {
    if (!isatty(1)) return; char *u = w2u(g_con_title); char b[600]; int n = snprintf(b, sizeof b, "\033]0;%s\007", u); free(u);
    con_out(b, (size_t)(n < (int)sizeof b ? n : (int)sizeof b - 1));
}
NATIVE(kernel32, SetConsoleTitleW, 1) { const uint16_t *t = P(a[0]); int i = 0; for (; i < 255 && t[i]; i++) g_con_title[i] = t[i]; g_con_title[i] = 0; con_title(); return 1; }
NATIVE(kernel32, SetConsoleTitleA, 1) { const uint8_t *t = P(a[0]); int i = 0; for (; i < 255 && t[i]; i++) g_con_title[i] = t[i]; g_con_title[i] = 0; con_title(); return 1; }
NATIVE(kernel32, GetConsoleTitleW, 2) {
    uint16_t *o = P(a[0]); uint32_t i = 0; if (!a[1]) return 0;
    for (; i + 1 < a[1] && g_con_title[i]; i++) o[i] = g_con_title[i]; o[i] = 0; return i;
}
/* input: raw terminal bytes decoded into key records (down only; Windows' key-up records carry nothing a game reads) */
typedef struct { uint16_t vk; uint16_t ch; } conkey;
static conkey g_kq[256]; static int g_kh, g_kt; static int g_raw;
static void con_raw(void) {
    if (g_raw || !isatty(0)) return; g_raw = 1;
    struct termios t; if (tcgetattr(0, &t)) return;
    t.c_lflag &= ~(tcflag_t)(ICANON | ECHO | IEXTEN); t.c_iflag &= ~(tcflag_t)(ICRNL | IXON); t.c_cc[VMIN] = 1; t.c_cc[VTIME] = 0;
    tcsetattr(0, TCSANOW, &t);
}
static void kq_push(uint16_t vk, uint16_t ch) { int n = (g_kt + 1) & 255; if (n == g_kh) return; g_kq[g_kt] = (conkey){vk, ch}; g_kt = n; }
static void con_decode(const unsigned char *b, int n) {
    for (int i = 0; i < n; i++) {
        unsigned c = b[i];
        if (c == 27 && i + 2 < n && (b[i + 1] == '[' || b[i + 1] == 'O')) {
            unsigned k = b[i + 2]; int used = 2; uint16_t vk = 0;
            switch (k) { case 'A': vk = 0x26; break; case 'B': vk = 0x28; break; case 'C': vk = 0x27; break; case 'D': vk = 0x25; break;
                         case 'H': vk = 0x24; break; case 'F': vk = 0x23; break; }
            if (!vk && k >= '1' && k <= '6' && i + 3 < n && b[i + 3] == '~') {
                static const uint16_t t[7] = {0, 0x24, 0x2d, 0x2e, 0x23, 0x21, 0x22}; vk = t[k - '0']; used = 3; }
            if (vk) { kq_push(vk, 0); i += used; continue; }
        }
        if (c == 27) kq_push(0x1b, 27);
        else if (c == '\r' || c == '\n') kq_push(0x0d, 13);
        else if (c == 127 || c == 8) kq_push(0x08, 8);
        else if (c == 9) kq_push(0x09, 9);
        else if (c >= 'a' && c <= 'z') kq_push((uint16_t)(c - 32), (uint16_t)c);
        else if (c >= 'A' && c <= 'Z') kq_push((uint16_t)c, (uint16_t)c);
        else if (c >= '0' && c <= '9') kq_push((uint16_t)c, (uint16_t)c);
        else if (c < 32) kq_push((uint16_t)(c + 64), (uint16_t)c);   /* Ctrl-letter */
        else if (c < 128) kq_push(0, (uint16_t)c);
        else if (c >= 0xc0) {                                         /* a UTF-8 character: its code point */
            int len = c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : 2; uint32_t u = c & (0x3f >> (len - 1));
            for (int k = 1; k < len && i + 1 < n; k++) u = u << 6 | (b[++i] & 63);
            kq_push(0, u < 0x10000 ? (uint16_t)u : '?');
        }
    }
}
static void con_fill(int wait) {
    con_raw(); struct pollfd p = {0, POLLIN, 0};
    if (g_kh != g_kt || poll(&p, 1, wait ? -1 : 0) <= 0) return;
    unsigned char b[64]; ssize_t n = read(0, b, sizeof b); if (n > 0) con_decode(b, (int)n);
}
static int kq_count(void) { return (g_kt - g_kh) & 255; }
static void key_record(uint8_t *r, conkey k) {
    memset(r, 0, 20); r[0] = 1; *(uint32_t *)(r + 4) = 1; *(uint16_t *)(r + 8) = 1; *(uint16_t *)(r + 10) = k.vk;
    *(uint16_t *)(r + 14) = k.ch;
}
static uint32_t peek_or_read(uint32_t *a, int take) {
    con_fill(take); uint32_t n = 0;
    for (int i = g_kh; n < a[2] && i != g_kt; i = (i + 1) & 255) key_record((uint8_t *)P(a[1]) + 20 * n++, g_kq[i]);
    if (take) g_kh = (g_kh + (int)n) & 255;
    *(uint32_t *)P(a[3]) = n; return 1;
}
NATIVE(kernel32, GetNumberOfConsoleInputEvents, 2) { con_fill(0); *(uint32_t *)P(a[1]) = (uint32_t)kq_count(); return 1; }
NATIVE(kernel32, PeekConsoleInputA, 4) { return peek_or_read(a, 0); }
NATIVE(kernel32, PeekConsoleInputW, 4) { return peek_or_read(a, 0); }
NATIVE(kernel32, ReadConsoleInputA, 4) { return peek_or_read(a, 1); }
NATIVE(kernel32, ReadConsoleInputW, 4) { return peek_or_read(a, 1); }
NATIVE(kernel32, FlushConsoleInputBuffer, 1) { if (isatty(0)) tcflush(0, TCIFLUSH); g_kh = g_kt; return 1; }
#ifndef PE2_GUI32   /* the window layer has its own */
NATIVE(kernel32, DebugBreak, 0) { fprintf(stderr, "pe2: DebugBreak (the program goes on)\n"); return 0; }
#endif
NATIVE(kernel32, ReadConsoleA, 5) { ssize_t n = read(0, P(a[1]), a[2]); *(uint32_t *)P(a[3]) = n > 0 ? n : 0; return 1; }
NATIVE(kernel32, ReadConsoleW, 5) {
    char tmp[1024]; ssize_t n = read(0, tmp, a[2] < sizeof tmp - 1 ? a[2] : sizeof tmp - 1); if (n < 0) n = 0; tmp[n] = 0;
    *(uint32_t *)P(a[3]) = u2w(tmp, P(a[1]), a[2] + 1); return 1;
}
NATIVE(kernel32, WriteConsoleA, 5) { ssize_t n = write(1, P(a[1]), a[2]); if (a[3]) *(uint32_t *)P(a[3]) = n > 0 ? n : 0; return 1; }
NATIVE(kernel32, WriteConsoleW, 5) {
    uint16_t *w = P(a[1]); uint16_t *t = malloc((a[2] + 1) * 2); memcpy(t, w, a[2] * 2); t[a[2]] = 0;
    char *u = w2u(t); ssize_t r = write(1, u, strlen(u)); (void)r; free(u); free(t);
    if (a[3]) *(uint32_t *)P(a[3]) = a[2]; return 1;
}
NATIVE(kernel32, WriteConsoleOutputCharacterA, 5) { if (a[4]) *(uint32_t *)P(a[4]) = a[1]; return 1; }
