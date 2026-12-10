/* Handles, waitable objects, strings and path mapping shared by the native Windows functions. */
#include "pe2.h"
#include <copyfile.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>

typedef struct { int type; void *obj; } hslot;
static hslot g_h[65536]; static uint32_t g_hnext = 1;
static pthread_mutex_t g_hl = PTHREAD_MUTEX_INITIALIZER;

/* handle values are 4*index + 0x1000 so they never look like pseudo handles (-1, -2) or small ints */
uint32_t h_new(int type, void *obj) {
    pthread_mutex_lock(&g_hl);
    uint32_t i = 0;
    for (uint32_t k = 0; k < 65535; k++) { uint32_t c = (g_hnext + k) % 65536; if (c && !g_h[c].type) { i = c; break; } }
    if (i) { g_h[i].type = type; g_h[i].obj = obj; g_hnext = i + 1; }
    pthread_mutex_unlock(&g_hl);
    return i ? 0x1000 + 4 * i : 0;
}
static hslot *slot(uint32_t h) { if (h < 0x1000 || (h - 0x1000) % 4) return 0; uint32_t i = (h - 0x1000) / 4; return i < 65536 && g_h[i].type ? &g_h[i] : 0; }
void *h_get(uint32_t h, int type) { hslot *s = slot(h); return s && (!type || s->type == type) ? s->obj : 0; }
int h_type(uint32_t h) { hslot *s = slot(h); return s ? s->type : 0; }
int h_close(uint32_t h) { hslot *s = slot(h); if (!s) return 0; s->type = 0; s->obj = 0; return 1; }

/* ---- strings ---- */
uint32_t wlen(const uint16_t *w) { uint32_t n = 0; while (w[n]) n++; return n; }
char *w2u(const uint16_t *w) {
    if (!w) return 0;
    uint32_t n = wlen(w); char *o = malloc(n * 3 + 1), *p = o;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = w[i];
        if (c >= 0xd800 && c < 0xdc00 && i + 1 < n) { c = 0x10000 + ((c - 0xd800) << 10) + (w[++i] - 0xdc00); }
        if (c < 0x80) *p++ = c;
        else if (c < 0x800) { *p++ = 0xc0 | c >> 6; *p++ = 0x80 | (c & 63); }
        else if (c < 0x10000) { *p++ = 0xe0 | c >> 12; *p++ = 0x80 | (c >> 6 & 63); *p++ = 0x80 | (c & 63); }
        else { o = realloc(o, n * 4 + 8); *p++ = 0xf0 | c >> 18; *p++ = 0x80 | (c >> 12 & 63); *p++ = 0x80 | (c >> 6 & 63); *p++ = 0x80 | (c & 63); }
    }
    *p = 0; return o;
}
uint32_t u2w(const char *s, uint16_t *out, uint32_t cap) {
    uint32_t n = 0; const uint8_t *p = (const uint8_t *)s;
    while (*p && n + 1 < cap) {
        uint32_t c = *p++;
        if (c >= 0xf0 && p[0] && p[1] && p[2]) { c = (c & 7) << 18 | (p[0] & 63) << 12 | (p[1] & 63) << 6 | (p[2] & 63); p += 3; }
        else if (c >= 0xe0 && p[0] && p[1]) { c = (c & 15) << 12 | (p[0] & 63) << 6 | (p[1] & 63); p += 2; }
        else if (c >= 0xc0 && p[0]) { c = (c & 31) << 6 | (p[0] & 63); p += 1; }
        if (c >= 0x10000) { if (n + 2 >= cap) break; c -= 0x10000; out[n++] = 0xd800 + (c >> 10); out[n++] = 0xdc00 + (c & 1023); }
        else out[n++] = c;
    }
    if (cap) out[n] = 0;
    return n;
}

/* An app that carries the program's files (loader.c link_tree): the folder inside it they are read from, and pe2_cow,
   called before a file is opened for writing or changed, which turns a link to one of them into a copy of its own, so
   a write never reaches the app (it would break its signature) */
const char *pe2_ro_dir;
void pe2_cow(const char *h) {
    struct stat ls; char t[2048], tmp[2100]; size_t rl;
    if (!pe2_ro_dir || !h || lstat(h, &ls) || !S_ISLNK(ls.st_mode)) return;
    ssize_t n = readlink(h, t, sizeof t - 1); if (n <= 0) return; t[n] = 0;
    rl = strlen(pe2_ro_dir); if (strncmp(t, pe2_ro_dir, rl) || t[rl] != '/') return;
    snprintf(tmp, sizeof tmp, "%s.daisy-copy", h);
    if (copyfile(t, tmp, 0, COPYFILE_DATA) == 0) { chmod(tmp, 0644); if (rename(tmp, h)) unlink(tmp); }
    else unlink(tmp);
}

/* ---- paths: drive C: is pe2_root on the host; '\' becomes '/'; relative paths stay relative to the cwd ---- */
char *win2host(const char *w) {
    char *o = malloc(strlen(w) + strlen(pe2_root) + 16), *p = o;
    if (!strncmp(w, "\\\\?\\", 4)) w += 4;
    if (isalpha((unsigned char)w[0]) && w[1] == ':') {
        if (tolower((unsigned char)w[0]) == 'c') p += sprintf(p, "%s", pe2_root);
        else p += sprintf(p, "%s/drive_%c", pe2_root, tolower((unsigned char)w[0]));
        w += 2;
        if (*w != '\\' && *w != '/') *p++ = '/';
    } else if (w[0] == '\\' || (w[0] == '/' && strncmp(w, pe2_root, strlen(pe2_root)))) {
        p += sprintf(p, "%s", pe2_root);
    }
    for (; *w; w++) *p++ = *w == '\\' ? '/' : *w;
    *p = 0;
    /* collapse "//" so "C:\" + "\x" does not matter */
    for (char *q = o; *q; q++) while (q[0] == '/' && q[1] == '/') memmove(q, q + 1, strlen(q));
    return o;
}

void host_errno_to_win(void) {
    uint32_t e;
    switch (errno) {
    case ENOENT: e = 2; break; case ENOTDIR: e = 3; break; case EACCES: case EPERM: e = 5; break;
    case EEXIST: e = 80; break; case ENOSPC: e = 112; break; case EBADF: e = 6; break; case ENOTEMPTY: e = 145; break;
    default: e = 31;
    }
    set_last_error(e);
}
