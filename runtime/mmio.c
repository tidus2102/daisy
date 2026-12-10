/* winmm multimedia file I/O (mmio*): buffered reading and writing of RIFF files (WAV), on disk or in memory.
   Mega Man X4 reads its background music (RIFF WAVE files in BGM\) this way; without it the music never loaded.

   Each open file keeps a buffer in memory the program can see, described by an MMIOINFO in the Windows layout,
   because programs read and write that buffer directly (mmioGetInfo / mmioAdvance / mmioSetInfo):
     MMIOINFO (72 bytes): 0 dwFlags, 4 fccIOProc, 8 pIOProc, 12 wErrorRet, 16 htask, 20 cchBuffer, 24 pchBuffer,
       28 pchNext, 32 pchEndRead, 36 pchEndWrite, 40 lBufOffset, 44 lDiskOffset, 48 adwInfo[3], 60 dwReserved1,
       64 dwReserved2, 68 hmmio
     MMCKINFO (20 bytes): ckid, cksize, fccType, dwDataOffset, dwFlags
   The file position is lBufOffset + (pchNext - pchBuffer). A memory file (fccIOProc 'MEM ') is its own buffer. */
#include "pe2.h"
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { I_FLAGS = 0, I_FCC = 1, I_ERR = 3, I_CCH = 5, I_BUF = 6, I_NEXT = 7, I_ENDR = 8, I_ENDW = 9, I_BUFOFF = 10, I_DISKOFF = 11, I_HMMIO = 17 };
#define MMIO_RWMODE 3
#define MMIO_CREATE 0x1000
#define MMIO_ALLOCBUF 0x10000
#define MMIO_EXIST 0x4000
#define MMIO_DELETE 0x200
#define MMIO_PARSE 0x100
#define MMIO_DIRTY 0x10000000u
#define MMIO_FINDCHUNK 0x10
#define MMIO_FINDRIFF 0x20
#define MMIO_FINDLIST 0x40
#define FOURCC_MEM 0x204D454Du
#define FOURCC_RIFF 0x46464952u
#define FOURCC_LIST 0x5453494Cu
#define MMIOERR_CHUNKNOTFOUND 265
#define MMIOERR_CANNOTOPEN 257
#define MMIOERR_CANNOTREAD 259
#define MMIOERR_CANNOTWRITE 260
#define MMIOERR_CANNOTSEEK 261

typedef struct { int used, fd, mem, ownbuf; uint32_t info[18]; uint32_t hi; uint32_t memsize; } mmf;
static mmf g_mm[64]; static pthread_mutex_t g_mml = PTHREAD_MUTEX_INITIALIZER;
static mmf *M(uint32_t h) { return h >= 1 && h <= 64 && g_mm[h - 1].used ? &g_mm[h - 1] : 0; }
static uint32_t pos_of(mmf *m) { return m->info[I_BUFOFF] + (m->info[I_NEXT] - m->info[I_BUF]); }

/* write what the program put in the buffer (pchBuffer up to the highest point written) at lBufOffset */
static int flush(mmf *m) {
    if (m->mem || !(m->info[I_FLAGS] & MMIO_DIRTY)) return 0;
    uint32_t end = m->hi > m->info[I_NEXT] ? m->hi : m->info[I_NEXT], n = end - m->info[I_BUF];
    m->info[I_FLAGS] &= ~MMIO_DIRTY; m->hi = 0;
    if (n && pwrite(m->fd, P(m->info[I_BUF]), n, m->info[I_BUFOFF]) != (ssize_t)n) return MMIOERR_CANNOTWRITE;
    return 0;
}
/* the buffer begins at 'at': read from the file (fill) or left empty for writing */
static int refill(mmf *m, uint32_t at, int fill) {
    int r = flush(m); if (m->mem) return r;
    m->info[I_BUFOFF] = at; m->info[I_NEXT] = m->info[I_BUF]; m->info[I_ENDW] = m->info[I_BUF] + m->info[I_CCH];
    ssize_t got = fill ? pread(m->fd, P(m->info[I_BUF]), m->info[I_CCH], at) : 0; if (got < 0) got = 0;
    m->info[I_ENDR] = m->info[I_BUF] + (uint32_t)got; m->info[I_DISKOFF] = at + (uint32_t)got;
    return r;
}
static uint32_t file_size(mmf *m) {
    if (m->mem) return m->memsize;
    struct stat st; uint32_t s = fstat(m->fd, &st) ? 0 : (uint32_t)st.st_size;
    uint32_t b = m->info[I_BUFOFF] + ((m->hi > m->info[I_ENDR] ? m->hi : m->info[I_ENDR]) - m->info[I_BUF]);
    return s > b ? s : b;
}
static int32_t seek(mmf *m, int32_t off, int origin) {
    int64_t to = origin == 0 ? off : origin == 1 ? (int64_t)pos_of(m) + off : (int64_t)file_size(m) + off;
    if (to < 0) return -1;
    uint32_t b = m->info[I_BUFOFF], have = m->info[I_ENDR] - m->info[I_BUF];
    if (m->mem) { if (to > m->memsize) return -1; m->info[I_NEXT] = m->info[I_BUF] + (uint32_t)to; return (int32_t)to; }
    if (to >= b && to <= b + have) { m->info[I_NEXT] = m->info[I_BUF] + (uint32_t)(to - b); return (int32_t)to; }
    refill(m, (uint32_t)to, 0); return (int32_t)to;
}
static int32_t rd(mmf *m, uint8_t *dst, int32_t n) {
    int32_t done = 0;
    while (done < n) {
        uint32_t avail = m->info[I_ENDR] - m->info[I_NEXT];
        if (!avail) { if (m->mem) break; refill(m, pos_of(m), 1); avail = m->info[I_ENDR] - m->info[I_NEXT]; if (!avail) break; }
        uint32_t k = (uint32_t)(n - done) < avail ? (uint32_t)(n - done) : avail;
        memcpy(dst + done, P(m->info[I_NEXT]), k); m->info[I_NEXT] += k; done += (int32_t)k;
    }
    return done;
}
static int32_t wr(mmf *m, const uint8_t *src, int32_t n) {
    int32_t done = 0;
    while (done < n) {
        uint32_t space = m->info[I_ENDW] - m->info[I_NEXT];
        if (!space) { if (m->mem) break; refill(m, pos_of(m), 0); space = m->info[I_ENDW] - m->info[I_NEXT]; if (!space) break; }
        uint32_t k = (uint32_t)(n - done) < space ? (uint32_t)(n - done) : space;
        memcpy(P(m->info[I_NEXT]), src + done, k); m->info[I_NEXT] += k; done += (int32_t)k;
        m->info[I_FLAGS] |= MMIO_DIRTY; if (m->info[I_NEXT] > m->hi) m->hi = m->info[I_NEXT];
        if (m->info[I_ENDR] < m->info[I_NEXT]) m->info[I_ENDR] = m->info[I_NEXT];
    }
    return done;
}

/* mmioOpenA(name, MMIOINFO *, flags) */
NATIVE(winmm, mmioOpenA, 3) {
    uint32_t *ui = a[1] ? P(a[1]) : 0, fl = a[2];
    if (ui) ui[I_ERR] = 0;
    int mem = ui && ui[I_FCC] == FOURCC_MEM;
    if (!mem && !a[0]) { if (ui) ui[I_ERR] = MMIOERR_CANNOTOPEN; return 0; }
    char *host = mem ? 0 : win2host(P(a[0]));
    if (fl & MMIO_PARSE) { free(host); return 1; }
    if (fl & MMIO_DELETE) { int r = host ? unlink(host) : -1; free(host); return r ? 0 : 1; }
    if (fl & MMIO_EXIST) { struct stat st; int r = host ? stat(host, &st) : -1; free(host); if (r && ui) ui[I_ERR] = MMIOERR_CANNOTOPEN; return r ? 0 : 1; }
    int fd = -1;
    if (!mem) {
        int m = fl & MMIO_RWMODE, of = m == 1 ? O_WRONLY : m == 2 ? O_RDWR : O_RDONLY;
        if (fl & MMIO_CREATE) of |= O_CREAT | O_TRUNC;
        if (of & O_WRONLY) of = (of & ~O_WRONLY) | O_RDWR;   /* the buffer may be read back after a seek */
        if (of & (O_RDWR | O_TRUNC)) pe2_cow(host);
        fd = open(host, of, 0644);
        if (getenv("PE2_TRACE")) fprintf(stderr, "pe2: mmioOpen %s -> %s fd=%d\n", (char *)P(a[0]), host, fd);
        free(host);
        if (fd < 0) { if (ui) ui[I_ERR] = MMIOERR_CANNOTOPEN; return 0; }
    }
    pthread_mutex_lock(&g_mml);
    int i = 0; while (i < 64 && g_mm[i].used) i++;
    if (i == 64) { pthread_mutex_unlock(&g_mml); if (fd >= 0) close(fd); if (ui) ui[I_ERR] = MMIOERR_CANNOTOPEN; return 0; }
    mmf *m = &g_mm[i]; memset(m, 0, sizeof *m); m->used = 1;
    pthread_mutex_unlock(&g_mml);
    m->fd = fd; m->mem = mem;
    uint32_t cch = ui ? ui[I_CCH] : 0, buf = ui ? ui[I_BUF] : 0;
    if (mem) { m->memsize = cch; }
    else { if (!cch) cch = 8192; if (!buf) { buf = A32(lo_alloc(cch, 1)); m->ownbuf = 1; } }
    m->info[I_FLAGS] = fl & ~(MMIO_CREATE | MMIO_ALLOCBUF); m->info[I_FCC] = mem ? FOURCC_MEM : 0x20534F44u;   /* 'DOS ' */
    m->info[I_CCH] = cch; m->info[I_BUF] = buf; m->info[I_NEXT] = buf; m->info[I_BUFOFF] = 0;
    m->info[I_ENDR] = mem ? buf + cch : buf; m->info[I_ENDW] = buf + cch; m->info[I_HMMIO] = (uint32_t)(i + 1);
    if (ui) ui[I_HMMIO] = (uint32_t)(i + 1);
    return (uint32_t)(i + 1);
}
NATIVE(winmm, mmioOpenW, 3) {
    char *n = a[0] ? w2u(P(a[0])) : 0; char *g = n ? lo_strdup(n) : 0; free(n);
    uint32_t b[3] = {A32(g), a[1], a[2]}; uint32_t r = (uint32_t)n_winmm_mmioOpenA(b); if (g) lo_free(g); return r;
}
NATIVE(winmm, mmioClose, 2) {
    mmf *m = M(a[0]); if (!m) return 5;
    int r = flush(m); if (m->fd >= 0) close(m->fd); if (m->ownbuf) lo_free(P(m->info[I_BUF]));
    m->used = 0; return (uint32_t)r;
}
NATIVE(winmm, mmioRead, 3) { mmf *m = M(a[0]); if (!m) return 0xffffffff; return (uint32_t)rd(m, P(a[1]), (int32_t)a[2]); }
NATIVE(winmm, mmioWrite, 3) { mmf *m = M(a[0]); if (!m) return 0xffffffff; return (uint32_t)wr(m, P(a[1]), (int32_t)a[2]); }
NATIVE(winmm, mmioSeek, 3) { mmf *m = M(a[0]); if (!m) return 0xffffffff; return (uint32_t)seek(m, (int32_t)a[1], (int)a[2]); }
NATIVE(winmm, mmioFlush, 2) { mmf *m = M(a[0]); if (!m) return 5; return (uint32_t)flush(m); }
NATIVE(winmm, mmioGetInfo, 3) { mmf *m = M(a[0]); if (!m || !a[1]) return 5; memcpy(P(a[1]), m->info, 72); return 0; }
/* the program's view of the buffer back: how far it read or wrote, and whether it wrote */
static void take_info(mmf *m, const uint32_t *ui) {
    m->info[I_NEXT] = ui[I_NEXT]; if (!m->mem && ui[I_ENDR] > m->info[I_ENDR]) m->info[I_ENDR] = ui[I_ENDR];
    if (ui[I_FLAGS] & MMIO_DIRTY) { m->info[I_FLAGS] |= MMIO_DIRTY; if (ui[I_NEXT] > m->hi) m->hi = ui[I_NEXT]; }
}
NATIVE(winmm, mmioSetInfo, 3) { mmf *m = M(a[0]); if (!m || !a[1]) return 5; take_info(m, P(a[1])); return 0; }
/* mmioAdvance(h, MMIOINFO *, MMIO_READ 0 / MMIO_WRITE 1): the next buffer of the file */
NATIVE(winmm, mmioAdvance, 3) {
    mmf *m = M(a[0]); if (!m) return 5;
    if (a[1]) take_info(m, P(a[1]));
    int r = 0;
    if (!m->mem) r = refill(m, pos_of(m), !(a[2] & 1));
    if (a[1]) memcpy(P(a[1]), m->info, 72);
    if (!r && !(a[2] & 1) && m->info[I_ENDR] == m->info[I_NEXT] && !m->mem) r = 0;   /* end of file: an empty buffer, as Windows gives */
    return (uint32_t)r;
}
NATIVE(winmm, mmioSetBuffer, 4) { return 0; }
NATIVE(winmm, mmioStringToFOURCCA, 2) {
    const char *s = P(a[0]); uint8_t c[4] = {' ', ' ', ' ', ' '};
    for (int i = 0; i < 4 && s[i]; i++) c[i] = (a[1] & 0x10) && s[i] >= 'a' && s[i] <= 'z' ? (uint8_t)(s[i] - 32) : (uint8_t)s[i];
    return (uint32_t)c[0] | c[1] << 8 | c[2] << 16 | (uint32_t)c[3] << 24;
}
/* mmioDescend(h, MMCKINFO *ck, const MMCKINFO *parent, flags) */
NATIVE(winmm, mmioDescend, 4) {
    mmf *m = M(a[0]); if (!m || !a[1]) return 5;
    uint32_t *ck = P(a[1]), *par = a[2] ? P(a[2]) : 0, fl = a[3], want = ck[0], wtype = ck[2];
    uint32_t limit = par ? par[3] + par[1] : 0xffffffffu;
    for (;;) {
        uint32_t at = pos_of(m), h[3] = {0};
        if (at + 8 > limit || rd(m, (uint8_t *)h, 8) != 8) return MMIOERR_CHUNKNOTFOUND;
        int list = h[0] == FOURCC_RIFF || h[0] == FOURCC_LIST;
        if (list && rd(m, (uint8_t *)&h[2], 4) != 4) return MMIOERR_CHUNKNOTFOUND;
        int hit = (fl & MMIO_FINDCHUNK) ? h[0] == want : (fl & MMIO_FINDRIFF) ? h[0] == FOURCC_RIFF && h[2] == wtype
                : (fl & MMIO_FINDLIST) ? h[0] == FOURCC_LIST && h[2] == wtype : 1;
        if (hit) { ck[0] = h[0]; ck[1] = h[1]; ck[2] = list ? h[2] : 0; ck[3] = at + 8; ck[4] = 0; return 0; }
        if (seek(m, (int32_t)(at + 8 + h[1] + (h[1] & 1)), 0) < 0) return MMIOERR_CHUNKNOTFOUND;
    }
}
/* mmioAscend(h, MMCKINFO *ck, 0): past the chunk's end; a chunk written with mmioCreateChunk gets its size */
NATIVE(winmm, mmioAscend, 3) {
    mmf *m = M(a[0]); if (!m || !a[1]) return 5;
    uint32_t *ck = P(a[1]);
    if (ck[4] & MMIO_DIRTY) {
        uint32_t end = pos_of(m), size = end - ck[3];
        if (size & 1) { uint8_t z = 0; wr(m, &z, 1); }
        if (size != ck[1]) {
            uint32_t back = pos_of(m); ck[1] = size;
            seek(m, (int32_t)(ck[3] - 4), 0); wr(m, (uint8_t *)&size, 4); seek(m, (int32_t)back, 0);
        }
        ck[4] &= ~MMIO_DIRTY;
        return 0;
    }
    return seek(m, (int32_t)(ck[3] + ck[1] + (ck[1] & 1)), 0) < 0 ? MMIOERR_CANNOTSEEK : 0;
}
/* mmioCreateChunk(h, MMCKINFO *ck, MMIO_CREATERIFF 0x20 / MMIO_CREATELIST 0x40) */
NATIVE(winmm, mmioCreateChunk, 3) {
    mmf *m = M(a[0]); if (!m || !a[1]) return 5;
    uint32_t *ck = P(a[1]);
    if (a[2] & 0x20) ck[0] = FOURCC_RIFF; else if (a[2] & 0x40) ck[0] = FOURCC_LIST;
    uint32_t h[3] = {ck[0], ck[1], ck[2]}; int n = (a[2] & 0x60) ? 12 : 8;
    ck[3] = pos_of(m) + 8;
    if (wr(m, (uint8_t *)h, n) != n) return MMIOERR_CANNOTWRITE;
    ck[4] = MMIO_DIRTY; return 0;
}
