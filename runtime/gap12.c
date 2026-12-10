/* Windows functions the 1.2 test programs import that the 32-bit runtime did not have, ranked by how many programs
   use each (tools: the conversion logs' "functions DAISY does not have yet" lists, 41 programs). Behaviour follows
   Microsoft's documentation for each function. */
#include "pe2.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wchar.h>
#include <spawn.h>
#include <sys/mount.h>
#include <CommonCrypto/CommonDigest.h>

extern char **environ;

/* ---- files ---- */
/* MoveFileEx: rename replaces an existing target, as MOVEFILE_REPLACE_EXISTING asks; a NULL target is "delete at
   restart", which a program uses for its own cleanup: there is no restart to wait for, so it succeeds */
static uint32_t mv(const char *x, const char *y) {
    if (!y) return 1;
    char *a = win2host(x), *b = win2host(y); int r = rename(a, b); int e = errno; free(a); free(b);
    if (r) { set_last_error(e == ENOENT ? 2 : e == EACCES || e == EPERM ? 5 : e == EXDEV ? 17 : 183); return 0; }
    return 1;
}
NATIVE(kernel32, MoveFileExW, 3) { char *x = w2u(P(a[0])), *y = a[1] ? w2u(P(a[1])) : 0; uint32_t r = mv(x, y); free(x); free(y); return r; }
NATIVE(kernel32, MoveFileExA, 3) { return mv(P(a[0]), a[1] ? P(a[1]) : 0); }
NATIVE(kernel32, CopyFileA, 3) {
    char *hx = win2host(P(a[0])), *hy = win2host(P(a[1]));
    pe2_cow(hy); int in = open(hx, O_RDONLY), out = in >= 0 ? open(hy, O_WRONLY | O_CREAT | (a[2] ? O_EXCL : O_TRUNC), 0644) : -1;
    char buf[65536]; ssize_t n; int ok = in >= 0 && out >= 0;
    while (ok && (n = read(in, buf, sizeof buf)) > 0) if (write(out, buf, (size_t)n) != n) ok = 0;
    if (in >= 0) close(in); if (out >= 0) close(out);
    if (!ok) set_last_error(in < 0 ? 2 : 80);
    free(hx); free(hy); return ok;
}
NATIVE(kernel32, CreateHardLinkW, 3) {
    char *x = w2u(P(a[0])), *y = w2u(P(a[1])), *hx = win2host(x), *hy = win2host(y);
    int r = link(hy, hx); free(x); free(y); free(hx); free(hy);
    if (r) { set_last_error(errno == EEXIST ? 183 : 5); return 0; } return 1;
}
static uint32_t dfree(const char *w, uint32_t pa, uint32_t pt, uint32_t pf) {
    char *h = win2host(w && *w ? w : "C:\\"); struct statfs s; int r = statfs(h, &s); free(h);
    if (r) { set_last_error(3); return 0; }
    uint64_t av = (uint64_t)s.f_bavail * s.f_bsize, tot = (uint64_t)s.f_blocks * s.f_bsize, fr = (uint64_t)s.f_bfree * s.f_bsize;
    if (pa) memcpy(P(pa), &av, 8); if (pt) memcpy(P(pt), &tot, 8); if (pf) memcpy(P(pf), &fr, 8);
    return 1;
}
NATIVE(kernel32, GetDiskFreeSpaceExW, 4) { char *w = a[0] ? w2u(P(a[0])) : 0; uint32_t r = dfree(w, a[1], a[2], a[3]); free(w); return r; }
NATIVE(kernel32, GetDiskFreeSpaceExA, 4) { return dfree(a[0] ? P(a[0]) : 0, a[1], a[2], a[3]); }

/* ---- process and system settings with nothing to change on a Mac: Windows' success values ---- */
NATIVE(kernel32, HeapSetInformation, 4) { return 1; }
NATIVE(kernel32, SetThreadPriorityBoost, 2) { return 1; }
NATIVE(kernel32, SetSearchPathMode, 1) { return 1; }
NATIVE(kernel32, SetProcessDEPPolicy, 1) { return 1; }
NATIVE(kernel32, FlushInstructionCache, 3) { return 1; }
NATIVE(kernel32, SetThreadExecutionState, 1) { return 0x80000000u; }   /* the previous state: ES_CONTINUOUS */
NATIVE(kernel32, AttachConsole, 1) { set_last_error(6); return 0; }     /* a program started from the Mac has no parent console */
/* win.ini: none exists, so every value is the caller's default */
NATIVE(kernel32, GetProfileIntA, 3) { return a[2]; }
NATIVE(kernel32, GetProfileIntW, 3) { return a[2]; }
NATIVE(kernel32, GetProfileStringA, 5) {
    const char *d = a[2] ? (const char *)P(a[2]) : ""; uint32_t n = a[4]; char *o = P(a[3]);
    if (!n) return 0; uint32_t k = (uint32_t)strlen(d); if (k >= n) k = n - 1; memcpy(o, d, k); o[k] = 0; return k;
}
NATIVE(kernel32, lstrcpyW, 2) {
    uint16_t *d = P(a[0]); const uint16_t *s = P(a[1]); uint32_t i = 0; do d[i] = s[i]; while (s[i++]); return a[0];
}

/* ---- shell ---- */
/* ShellExecuteW: a web or mail link opens in the Mac's own handler (what the program asked Windows for); anything else
   is "file not found" (2), which programs show as a failed open rather than wait on */
NATIVE(shell32, ShellExecuteW, 6) {
    if (!a[2]) return 2;
    char *f = w2u(P(a[2])); int web = !strncasecmp(f, "http://", 7) || !strncasecmp(f, "https://", 8) || !strncasecmp(f, "mailto:", 7);
    uint32_t r = 2;
    if (web) { pid_t p; char *av[] = {"/usr/bin/open", f, 0}; if (!posix_spawn(&p, av[0], 0, 0, av, environ)) r = 42; }
    free(f); return r;
}
NATIVE(shlwapi, PathRemoveFileSpecW, 1) {
    uint16_t *p = P(a[0]); if (!p) return 0; int n = 0; while (p[n]) n++;
    int k = n - 1; while (k >= 0 && p[k] != '\\' && p[k] != '/') k--;
    if (k < 0) { if (n) { p[0] = 0; return 1; } return 0; }
    if (k == 2 && p[1] == ':') k = 3;   /* "C:\file" keeps "C:\" */
    else if (k == 0) k = 1;             /* "\file" keeps "\" */
    if (k >= n) return 0;
    p[k] = 0; return 1;
}

/* ---- COM ---- */
NATIVE(ole32, PropVariantClear, 1) { if (a[0]) memset(P(a[0]), 0, 16); return 0; }
NATIVE(ole32, CoInitializeSecurity, 9) { return 0; }
/* CLSIDFromString: "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" into a GUID */
NATIVE(ole32, CLSIDFromString, 2) {
    const uint16_t *s = P(a[0]); uint8_t *g = P(a[1]); char t[40]; int i = 0;
    if (!s || !g) return 0x80070057u;
    for (; i < 38 && s[i]; i++) t[i] = s[i] < 128 ? (char)s[i] : '?';
    t[i] = 0; unsigned v[11];
    if (i != 38 || sscanf(t, "{%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x}", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9], &v[10]) != 11) {
        memset(g, 0, 16); return 0x800401f3u;   /* CO_E_CLASSSTRING */
    }
    uint32_t d1 = v[0]; uint16_t d2 = (uint16_t)v[1], d3 = (uint16_t)v[2];
    memcpy(g, &d1, 4); memcpy(g + 4, &d2, 2); memcpy(g + 6, &d3, 2); for (int k = 0; k < 8; k++) g[8 + k] = (uint8_t)v[3 + k];
    return 0;
}

/* ---- sound input: this Mac offers the program no Windows recording devices (0 devices, so it never opens one) ---- */
NATIVE(winmm, waveInGetNumDevs, 0) { return 0; }
NATIVE(winmm, waveInOpen, 6) { return 2; }   /* MMSYSERR_BADDEVICEID */
NATIVE(winmm, waveInClose, 1) { return 5; }  /* MMSYSERR_INVALHANDLE: nothing was opened */
NATIVE(winmm, waveInStart, 1) { return 5; }
NATIVE(winmm, waveInStop, 1) { return 5; }
NATIVE(winmm, waveInReset, 1) { return 5; }
NATIVE(winmm, waveInPrepareHeader, 3) { return 5; }
NATIVE(winmm, waveInUnprepareHeader, 3) { return 5; }
NATIVE(winmm, waveInAddBuffer, 3) { return 5; }
NATIVE(winmm, waveInGetDevCapsA, 3) { return 2; }
NATIVE(winmm, waveInGetDevCapsW, 3) { return 2; }
NATIVE(winmm, mixerGetNumDevs, 0) { return 0; }
NATIVE(winmm, joyGetNumDevs, 0) { return 0; }
/* no joystick is plugged in (JOYERR_UNPLUGGED): SDL 1.2 asks each slot at start and skips the empty ones */
NATIVE(winmm, joyGetDevCapsA, 3) { return 167; }
NATIVE(winmm, joyGetDevCapsW, 3) { return 167; }
NATIVE(winmm, joyGetPos, 2) { return 167; }
NATIVE(winmm, joyGetPosEx, 2) { return 167; }

/* ---- input method: no IME on the Windows side ---- */
NATIVE(imm32, ImmGetIMEFileNameA, 3) { return 0; }
NATIVE(imm32, ImmGetCandidateListW, 4) { return 0; }
NATIVE(user32, LoadKeyboardLayoutA, 2) { return 0x04090409u; }   /* en-US */
NATIVE(gdi32, GetICMProfileW, 3) { set_last_error(1); return 0; }
NATIVE(d3d9, D3DPERF_SetOptions, 1) { return 0; }

/* ---- C runtime (ucrt names) ---- */
CDECL(msvcrt, mbrlen) { mbstate_t st; memset(&st, 0, sizeof st); return (uint32_t)mbrlen(P(a[0]), a[1], &st); }

/* ---- hashes (CryptCreateHash over CommonCrypto): MD5, SHA-1, SHA-256 ---- */
typedef struct { uint32_t alg, used; union { CC_MD5_CTX m; CC_SHA1_CTX s1; CC_SHA256_CTX s2; } c; uint8_t out[32]; int done; } cryh;
static cryh g_h[64];
NATIVE(advapi32, CryptCreateHash, 5) {
    uint32_t alg = a[1];
    if (alg != 0x8003 && alg != 0x8004 && alg != 0x800c) { set_last_error(0x80090008u); return 0; }   /* NTE_BAD_ALGID */
    for (int i = 0; i < 64; i++) if (!g_h[i].used) {
        cryh *h = &g_h[i]; memset(h, 0, sizeof *h); h->used = 1; h->alg = alg;
        if (alg == 0x8003) CC_MD5_Init(&h->c.m); else if (alg == 0x8004) CC_SHA1_Init(&h->c.s1); else CC_SHA256_Init(&h->c.s2);
        *(uint32_t *)P(a[4]) = 0x4a500000u + (uint32_t)i; return 1;
    }
    set_last_error(8); return 0;
}
static cryh *hget(uint32_t v) { uint32_t i = v - 0x4a500000u; return i < 64 && g_h[i].used ? &g_h[i] : 0; }
NATIVE(advapi32, CryptHashData, 4) {
    cryh *h = hget(a[0]); if (!h || h->done) { set_last_error(6); return 0; }
    const void *p = P(a[1]); uint32_t n = a[2];
    if (h->alg == 0x8003) CC_MD5_Update(&h->c.m, p, n); else if (h->alg == 0x8004) CC_SHA1_Update(&h->c.s1, p, n); else CC_SHA256_Update(&h->c.s2, p, n);
    return 1;
}
NATIVE(advapi32, CryptGetHashParam, 5) {
    cryh *h = hget(a[0]); if (!h) { set_last_error(6); return 0; }
    uint32_t len = h->alg == 0x8003 ? 16 : h->alg == 0x8004 ? 20 : 32, *pn = P(a[3]);
    if (a[1] == 4) { if (*pn < 4) { *pn = 4; set_last_error(234); return 0; } if (a[2]) *(uint32_t *)P(a[2]) = len; *pn = 4; return 1; }   /* HP_HASHSIZE */
    if (a[1] == 1) { if (*pn < 4) { *pn = 4; set_last_error(234); return 0; } if (a[2]) *(uint32_t *)P(a[2]) = h->alg; *pn = 4; return 1; }   /* HP_ALGID */
    if (a[1] != 2) { set_last_error(0x80090009u); return 0; }   /* NTE_BAD_FLAGS */
    if (!a[2]) { *pn = len; return 1; }
    if (*pn < len) { *pn = len; set_last_error(234); return 0; }   /* ERROR_MORE_DATA */
    if (!h->done) { if (h->alg == 0x8003) CC_MD5_Final(h->out, &h->c.m); else if (h->alg == 0x8004) CC_SHA1_Final(h->out, &h->c.s1); else CC_SHA256_Final(h->out, &h->c.s2); h->done = 1; }
    memcpy(P(a[2]), h->out, len); *pn = len; return 1;
}
NATIVE(advapi32, CryptDestroyHash, 1) { cryh *h = hget(a[0]); if (!h) { set_last_error(6); return 0; } h->used = 0; return 1; }

/* ---- display gamma: a straight ramp; a game's brightness slider "succeeds" and leaves the Mac's display as it is ---- */
NATIVE(gdi32, GetDeviceGammaRamp, 2) { uint16_t *r = P(a[1]); for (int c = 0; c < 3; c++) for (int i = 0; i < 256; i++) r[c * 256 + i] = (uint16_t)(i * 257); return 1; }
NATIVE(gdi32, SetDeviceGammaRamp, 2) { return 1; }

/* ---- local memory: LocalAlloc's blocks come from the low heap, so resizing is the low heap's (LMEM_ZEROINIT 0x40) */
NATIVE(kernel32, LocalReAlloc, 3) { void *p = lo_realloc(P(a[0]), a[1] ? a[1] : 1, a[2] & 0x40); if (!p) set_last_error(8); return A32(p); }
/* Local and global handles are the memory itself (LocalAlloc, GlobalLock): locking hands it back, nothing is moveable */
NATIVE(kernel32, LocalLock, 1) { return a[0]; }
NATIVE(kernel32, LocalUnlock, 1) { return 0; }
NATIVE(kernel32, LocalHandle, 1) { return a[0]; }
NATIVE(kernel32, LocalFlags, 1) { return 0; }
NATIVE(kernel32, GlobalFlags, 1) { return 0; }
NATIVE(kernel32, GlobalReAlloc, 3) {
    if (a[2] & 0x80) return a[0];   /* GMEM_MODIFY: only the flags change */
    void *p = lo_realloc(P(a[0]), a[1] ? a[1] : 1, a[2] & 0x40); if (!p) set_last_error(8); return A32(p);
}
/* the Windows version the program was built for (its PE header's subsystem version); MFC turns on Windows 4 features from it */
extern uint32_t pe2_exe_base;
NATIVE(kernel32, GetProcessVersion, 1) {
    const uint8_t *b = P(pe2_exe_base); uint32_t pe = *(const uint32_t *)(b + 0x3c);
    return (uint32_t)*(const uint16_t *)(b + pe + 24 + 48) << 16 | *(const uint16_t *)(b + pe + 24 + 50);
}
NATIVE(kernel32, LocalSize, 1) { return a[0] ? lo_size(P(a[0])) : 0; }
/* one program per process: a range lock has nobody to exclude, as LockFile already answers */
NATIVE(kernel32, LockFileEx, 6) { return 1; }
NATIVE(kernel32, UnlockFileEx, 5) { return 1; }

/* ---- CommandLineToArgvW (VLC): Microsoft's rules. The program name ends at the first space, or is quoted; after it,
   2n backslashes and a quote are n backslashes and a quote toggle, 2n+1 and a quote are n backslashes and a literal
   quote, other backslashes are literal. One LocalAlloc'd block: the pointer array, then the strings. */
NATIVE(shell32, CommandLineToArgvW, 2) {
    const uint16_t *s = P(a[0]); uint32_t *argc = P(a[1]);
    if (!s) { set_last_error(87); return 0; }
    size_t n = 0; while (s && s[n]) n++;
    uint16_t *buf = calloc(n + 2, 2), *o = buf; uint32_t starts[512]; uint32_t k = 0; size_t i = 0;
    if (!buf) return 0;
    /* the program name */
    starts[k++] = 0;
    if (s[i] == '"') { i++; while (i < n && s[i] != '"') *o++ = s[i++]; if (i < n) i++; }
    else while (i < n && s[i] != ' ' && s[i] != '\t') *o++ = s[i++];
    *o++ = 0;
    for (;;) {
        while (i < n && (s[i] == ' ' || s[i] == '\t')) i++;
        if (i >= n || k >= 511) break;
        starts[k++] = (uint32_t)(o - buf); int q = 0;
        while (i < n && (q || (s[i] != ' ' && s[i] != '\t'))) {
            if (s[i] == '\\') {
                size_t b = 0; while (i < n && s[i] == '\\') { b++; i++; }
                if (i < n && s[i] == '"') { for (size_t j = 0; j < b / 2; j++) *o++ = '\\'; if (b & 1) *o++ = s[i++]; }
                else for (size_t j = 0; j < b; j++) *o++ = '\\';
            } else if (s[i] == '"') {
                i++; if (q && i < n && s[i] == '"') { *o++ = s[i++]; } else q = !q;   /* "" inside quotes is a quote */
            } else *o++ = s[i++];
        }
        *o++ = 0;
    }
    uint32_t chars = (uint32_t)(o - buf), bytes = 4 * k + 2 * chars;
    uint8_t *blk = lo_alloc(bytes, 1); if (!blk) { free(buf); set_last_error(8); return 0; }
    uint32_t *ptrs = (uint32_t *)blk; uint16_t *str = (uint16_t *)(blk + 4 * k);
    memcpy(str, buf, 2 * chars); for (uint32_t j = 0; j < k; j++) ptrs[j] = A32(str + starts[j]);
    free(buf); if (argc) *argc = k; return A32(blk);
}

/* path pieces (Notepad++, WinMerge, MPC-HC): the pointer returned is into the caller's own string */
static int psep(uint32_t c) { return c == '\\' || c == '/'; }
NATIVE(shlwapi, PathFindFileNameW, 1) { if (!a[0]) return 0; const uint16_t *p = P(a[0]), *r = p;
    for (const uint16_t *q = p; *q; q++) if ((psep(*q) || *q == ':') && q[1] && !psep(q[1])) r = q + 1; return a[0] + 2 * (uint32_t)(r - p); }
NATIVE(shlwapi, PathFindFileNameA, 1) { if (!a[0]) return 0; const char *p = P(a[0]), *r = p;
    for (const char *q = p; *q; q++) if ((psep((uint8_t)*q) || *q == ':') && q[1] && !psep((uint8_t)q[1])) r = q + 1; return a[0] + (uint32_t)(r - p); }
NATIVE(shlwapi, PathFindExtensionW, 1) { if (!a[0]) return 0; const uint16_t *p = P(a[0]), *q = p, *d = 0;
    for (; *q; q++) { if (psep(*q) || *q == ' ') d = 0; else if (*q == '.') d = q; } return a[0] + 2 * (uint32_t)((d ? d : q) - p); }
NATIVE(shlwapi, PathFindExtensionA, 1) { if (!a[0]) return 0; const char *p = P(a[0]), *q = p, *d = 0;
    for (; *q; q++) { if (psep((uint8_t)*q) || *q == ' ') d = 0; else if (*q == '.') d = q; } return a[0] + (uint32_t)((d ? d : q) - p); }
/* the module list a program asks for itself (luanti): the main program only */
extern uint32_t pe2_exe_base;
uint32_t pe2_k32_enummods(const uint32_t *a) {   /* (process, modules, bytes, bytes needed) */
    uint32_t pe2_module_bases(uint32_t *, uint32_t); uint32_t b[64], n = pe2_module_bases(b, 64);
    if (a[3]) *(uint32_t *)P(a[3]) = 4 * n; if (a[1]) for (uint32_t i = 0; i < n && 4 * (i + 1) <= a[2]; i++) ((uint32_t *)P(a[1]))[i] = b[i];
    return 1; }
uint32_t pe2_k32_modinfo(const uint32_t *a) {      /* (process, module, MODULEINFO {base, size, entry}, cb) */
    int pe2_module_info(uint32_t, uint32_t *, uint32_t *); uint32_t sz, en, h = a[1] ? a[1] : pe2_exe_base;
    if (a[3] < 12 || !pe2_module_info(h, &sz, &en)) { set_last_error(6); return 0; }
    uint32_t *o = P(a[2]); o[0] = h; o[1] = sz; o[2] = en; return 1; }
NATIVE(kernel32, K32EnumProcessModules, 4) { return pe2_k32_enummods(a); }
NATIVE(kernel32, K32EnumProcessModulesEx, 5) { return pe2_k32_enummods(a); }
NATIVE(kernel32, K32GetModuleInformation, 4) { return pe2_k32_modinfo(a); }
/* local security policy (7-Zip asks for the large-pages right): no policy store here, access denied like a normal user */
NATIVE(advapi32, LsaOpenPolicy, 4) { if (a[3]) *(uint32_t *)P(a[3]) = 0; return 0xC0000022; }
NATIVE(advapi32, LsaClose, 1) { return 0; }
NATIVE(advapi32, LsaAddAccountRights, 4) { return 0xC0000022; }
NATIVE(advapi32, LsaNtStatusToWinError, 1) { return a[0] == 0xC0000022 ? 5 : a[0] ? 317 : 0; }
NATIVE(advapi32, LsaFreeMemory, 1) { return 0; }

/* sndPlaySound / PlaySound with a file name (SND_FILENAME, or a plain name for sndPlaySound): the system sound
   player, which plays a .wav once without blocking. A resource or alias name plays nothing. */
#include <AudioToolbox/AudioToolbox.h>
static uint32_t play_file(char *u) {
    char *h = win2host(u); free(u); if (!h) return 0;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(0, (const UInt8 *)h, (CFIndex)strlen(h), false); free(h);
    if (!url) return 0; SystemSoundID id = 0; OSStatus e = AudioServicesCreateSystemSoundID(url, &id); CFRelease(url);
    if (e) return 0;
    AudioServicesPlaySystemSoundWithCompletion(id, ^{ AudioServicesDisposeSystemSoundID(id); });
    return 1;
}
NATIVE(winmm, sndPlaySoundW, 2) { return a[0] && !(a[1] & 4) ? play_file(w2u(P(a[0]))) : 1; }   /* 4 = SND_MEMORY */
NATIVE(winmm, sndPlaySoundA, 2) { return a[0] && !(a[1] & 4) ? play_file(strdup(P(a[0]))) : 1; }
NATIVE(winmm, PlaySoundW, 3) { return a[0] && (a[2] & 0x20000) ? play_file(w2u(P(a[0]))) : 1; }  /* SND_FILENAME */
NATIVE(winmm, PlaySoundA, 3) { return a[0] && (a[2] & 0x20000) ? play_file(strdup(P(a[0]))) : 1; }
