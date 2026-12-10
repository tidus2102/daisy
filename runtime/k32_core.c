/* kernel32: memory, threads, synchronization, process, environment, modules, exceptions, time, locale. */
#include "pe2.h"
#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/mach_vm.h>
#include <mach-o/dyld.h>
#include <crt_externs.h>
#include <mach-o/getsect.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>
#include <ctype.h>
#include <strings.h>

#define TRUE_ 1
static int trace(void) { static int t = -1; if (t < 0) t = getenv("PE2_TRACE") != 0; return t; }

/* ---------------- heap / virtual memory ---------------- */
NATIVE(kernel32, HeapCreate, 3) { return 0x00150000; }
NATIVE(kernel32, HeapDestroy, 1) { return 1; }
NATIVE(kernel32, GetProcessHeap, 0) { return 0x00150000; }
NATIVE(kernel32, HeapAlloc, 3) { void *p = lo_alloc(a[2], a[1] & 8); if (!p) set_last_error(8); return A32(p); }
NATIVE(kernel32, HeapFree, 3) { lo_free(P(a[2])); return 1; }
NATIVE(kernel32, HeapReAlloc, 4) {
    if (a[1] & 0x10) { if (a[3] <= lo_size(P(a[2]))) return a[2]; set_last_error(8); return 0; }   /* in place only */
    return A32(lo_realloc(P(a[2]), a[3], a[1] & 8));
}
NATIVE(kernel32, HeapSize, 3) { return lo_size(P(a[2])); }
NATIVE(kernel32, HeapValidate, 3) { return 1; }
NATIVE(kernel32, HeapCompact, 2) { return 0x100000; }
NATIVE(kernel32, HeapWalk, 2) { set_last_error(259); return 0; }
NATIVE(kernel32, LocalAlloc, 2) { return A32(lo_alloc(a[1], a[0] & 0x40)); }
NATIVE(kernel32, LocalFree, 1) { lo_free(P(a[0])); return 0; }
NATIVE(kernel32, GlobalAlloc, 2) { return A32(lo_alloc(a[1], a[0] & 0x40)); }
NATIVE(kernel32, GlobalFree, 1) { lo_free(P(a[0])); return 0; }
NATIVE(kernel32, GlobalLock, 1) { return a[0]; }
NATIVE(kernel32, GlobalUnlock, 1) { return 1; }
NATIVE(kernel32, GlobalHandle, 1) { return a[0]; }   /* a global handle is its memory (GlobalLock returns it as is) */

typedef struct { uint32_t base, size; } resv;
static resv g_resv[16384]; static uint32_t g_nresv;
static pthread_mutex_t g_vl = PTHREAD_MUTEX_INITIALIZER;
static resv *resv_find(uint32_t addr) {
    for (uint32_t i = 0; i < g_nresv; i++) if (addr >= g_resv[i].base && addr < g_resv[i].base + g_resv[i].size) return &g_resv[i];
    return 0;
}
NATIVE(kernel32, VirtualAlloc, 4) {
    if (a[1] == 0 || a[1] > 0x7fff0000u) { set_last_error(8); return 0; }
    int pe2_has_luajit(void);
    if ((a[2] & 0x100000) && pe2_has_luajit()) {
        static int once; if (!once++) fprintf(stderr, "pe2: LuaJIT found: its compiler stays off and Lua runs in its interpreter\n");
        set_last_error(8); return 0;
    }
    uint32_t addr = a[0], size = (a[1] + 0xfff) & ~0xfffu;
    pthread_mutex_lock(&g_vl);
    resv *r = addr ? resv_find(addr) : 0;
    pthread_mutex_unlock(&g_vl);
    if (addr) {
        if (r) return addr & ~0xfffu;            /* commit inside a reservation: memory is already there and zero */
        set_last_error(487); return 0;           /* cannot place at an arbitrary address */
    }
    uint32_t base = pages_alloc(size);
    if (!base) { set_last_error(8); return 0; }
    pthread_mutex_lock(&g_vl);
    if (g_nresv < 16384) g_resv[g_nresv++] = (resv){base, size};
    pthread_mutex_unlock(&g_vl);
    return base;
}
NATIVE(kernel32, VirtualFree, 3) {
    pthread_mutex_lock(&g_vl);
    resv *r = resv_find(a[0]);
    if (!r) { pthread_mutex_unlock(&g_vl); set_last_error(487); return 0; }
    if (a[2] & 0x8000) {                                    /* MEM_RELEASE */
        resv v = *r; *r = g_resv[--g_nresv];
        pthread_mutex_unlock(&g_vl);
        pages_free(v.base, v.size);
        return 1;
    }
    pthread_mutex_unlock(&g_vl);
    uint32_t s = a[0] & ~0xfffu, n = (a[1] + (a[0] & 0xfff) + 0xfff) & ~0xfffu;   /* MEM_DECOMMIT: zero it */
    pages_zero(s, n);
    return 1;
}
/* A program that hooks another module patches its machine code: make 4 bytes writable, write a jump, restore the
   protection. When the target is DAISY's rewritten code (a vtable entry leads there, so the program even parsed
   x86-64 bytes as its own: Reactive Drop's client.dll redirecting a call inside engine.dll), the patch is
   meaningless and the page is read-only. The page gets a private writable copy, the bytes are saved, and the
   restoring call puts them back: the target runs unhooked instead of the program crashing. */
static uintptr_t g_txt_lo, g_txt_hi;
static struct { uint32_t addr, len; uint8_t *saved; } g_cp[16]; static pthread_mutex_t g_cpl = PTHREAD_MUTEX_INITIALIZER;
static int in_own_code(uint32_t a, uint32_t n) {
    if (!g_txt_hi) {
        const struct mach_header_64 *h = (const struct mach_header_64 *)_dyld_get_image_header(0); unsigned long sz = 0;
        uint8_t *t = getsegmentdata(h, "__TEXT", &sz); g_txt_lo = (uintptr_t)t; g_txt_hi = (uintptr_t)t + sz;
    }
    return a >= g_txt_lo && (uintptr_t)a + n <= g_txt_hi;
}
NATIVE(kernel32, VirtualProtect, 4) {
    uint32_t addr = a[0], len = a[1], np = a[2];
    if (len && len <= 0x10000 && in_own_code(addr, len)) {
        uint32_t lo = addr & ~0xfffu, hi = (addr + len + 0xfff) & ~0xfffu;
        int wr = (np & 0xcc) != 0;   /* PAGE_READWRITE, WRITECOPY, EXECUTE_READWRITE, EXECUTE_WRITECOPY */
        pthread_mutex_lock(&g_cpl);
        int i; for (i = 0; i < 16 && !(g_cp[i].saved && g_cp[i].addr == addr && g_cp[i].len == len); i++) ;
        if (wr && i == 16) {
            /* the patch was computed from rewritten bytes, so it and every address the program derived from them
               are wrong: record the module, so its code pointers stay the program's own, and start again */
            extern const char *pe2_code_module(uint64_t); extern int pe2_learn_code_read(const char *);
            const char *mod = pe2_code_module(addr); const char *rs = getenv("PE2_CODE_READ_RESTARTS");
            /* a program that walks one module's code walks others without patching them (Reactive Drop reads a console
               command handler's bytes for a global's address), so the whole program keeps original code pointers */
            if (mod && (!rs || atoi(rs) < 8) && pe2_learn_code_read("*")) {
                char n[8]; snprintf(n, sizeof n, "%d", rs ? atoi(rs) + 1 : 1); setenv("PE2_CODE_READ_RESTARTS", n, 1);
                char exe[4096]; uint32_t el = sizeof exe;
                fprintf(stderr, "pe2: the program reads the machine code of %s; restarting with that module's code pointers left as the program's own\n", mod);
                fflush(0);
                if (!_NSGetExecutablePath(exe, &el)) execv(exe, *_NSGetArgv());
            }
            for (i = 0; i < 16 && g_cp[i].saved; i++) ;
            if (i < 16 && (g_cp[i].saved = malloc(len))) {
                memcpy(g_cp[i].saved, (void *)(uintptr_t)addr, len); g_cp[i].addr = addr; g_cp[i].len = len;
                kern_return_t kr = mach_vm_protect(mach_task_self(), lo, hi - lo, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE | VM_PROT_COPY);
                static int once; if (!once++) fprintf(stderr, "pe2: the program patches code at %#x, which is DAISY's own; the patch is undone when it restores the protection (kr %d)\n", addr, kr);
            }
        } else if (!wr && i < 16) {
            memcpy((void *)(uintptr_t)addr, g_cp[i].saved, len); free(g_cp[i].saved); g_cp[i].saved = 0;
            mach_vm_protect(mach_task_self(), lo, hi - lo, 0, VM_PROT_READ | VM_PROT_EXECUTE);
        }
        pthread_mutex_unlock(&g_cpl);
        if (a[3]) *(uint32_t *)P(a[3]) = wr ? 0x20 : 0x40;   /* old: EXECUTE_READ before, EXECUTE_READWRITE while patched */
        return 1;
    }
    if (a[3]) *(uint32_t *)P(a[3]) = 4; return 1;
}
NATIVE(kernel32, VirtualQuery, 3) {
    uint32_t *m = P(a[1]); uint32_t page = a[0] & ~0xfffu;
    pthread_mutex_lock(&g_vl); resv *r = resv_find(a[0]); pthread_mutex_unlock(&g_vl);
    m[0] = page; m[1] = r ? r->base : page; m[2] = 4;
    m[3] = r ? r->base + r->size - page : 0x1000; m[4] = 0x1000; m[5] = 4; m[6] = 0x20000;
    { int pe2_view_find(uint32_t addr, uint32_t *base, uint32_t *size); uint32_t vb, vs;
      if (!r && pe2_view_find(a[0], &vb, &vs)) { m[1] = vb; m[3] = vb + vs - page; m[6] = 0x40000; } }   /* MEM_MAPPED */
    /* inside a module image: its allocation base is the module handle (Delphi finds a class's module this way) */
    extern const pe2_modreg pe2_modules[];
    for (const pe2_modreg *mr = pe2_modules; mr->name; mr++)
        if (a[0] - mr->desc->base < mr->size) { m[1] = mr->desc->base; m[2] = 0x80; m[3] = ((mr->desc->base + mr->size + 0xfff) & ~0xfffu) - page; m[5] = 0x80; m[6] = 0x1000000; break; }
    { uint32_t hb = r ? 0 : pe2_module_of_host(a[0]);   /* rewritten code: reported as part of its module's image */
      if (hb) { m[1] = hb; m[2] = 0x80; m[3] = 0x1000; m[5] = 0x20; m[6] = 0x1000000; } }
    return 28;
}
NATIVE(kernel32, VirtualLock, 2) { return 1; }
NATIVE(kernel32, IsBadReadPtr, 2) { return a[0] == 0; }
NATIVE(kernel32, IsBadWritePtr, 2) { return a[0] == 0; }
NATIVE(kernel32, IsBadCodePtr, 1) { return a[0] == 0; }

NATIVE(kernel32, GetSystemInfo, 1) {
    uint32_t *s = P(a[0]); int n = 1; size_t l = sizeof n; sysctlbyname("hw.logicalcpu", &n, &l, 0, 0);
    s[0] = 0; s[1] = 0x1000; s[2] = 0x10000; s[3] = 0x7ffeffff; s[4] = n >= 32 ? 0xffffffffu : (1u << n) - 1;
    s[5] = n; s[6] = 586; s[7] = 0x10000; s[8] = 6 | (0x0f00 << 16);
    return 0;
}
NATIVE(kernel32, GlobalMemoryStatus, 1) {
    uint32_t *m = P(a[0]);
    m[0] = 32; m[1] = 30; m[2] = 0x7fff0000; m[3] = 0x60000000; m[4] = 0x7fff0000; m[5] = 0x60000000; m[6] = 0x7ffe0000; m[7] = 0x60000000;
    return 0;
}

/* ---------------- TLS ---------------- */
/* Windows has 64 TLS slots in the TEB plus 1024 expansion slots, and a separate FLS table of 4080. FLS used to share
   the 64: every DLL with its own C runtime takes an FLS slot, and Reactive Drop's ~60 Source DLLs ran out, so
   missionchooser.dll's C runtime refused to start (FlsAlloc = -1, DllMain FALSE). Expansion and FLS values live in
   per-thread arrays; slots below 64 stay in the TEB, where code may read them directly. */
#define NTLS (64 + 1024)
#define NFLS 4080
static uint8_t g_tlsused[NTLS], g_flsused[NFLS]; static pthread_mutex_t g_tl = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local uint32_t *t_tlsx, *t_fls;
static uint32_t slot_alloc(uint8_t *used, uint32_t n) {
    pthread_mutex_lock(&g_tl);
    for (uint32_t i = 0; i < n; i++) if (!used[i]) { used[i] = 1; pthread_mutex_unlock(&g_tl); return i; }
    pthread_mutex_unlock(&g_tl); set_last_error(8); return 0xffffffff;   /* ERROR_NOT_ENOUGH_MEMORY */
}
static uint32_t *slot_ref(uint32_t **arr, uint32_t n, uint32_t i, int make) {
    if (!*arr) { if (!make) return 0; *arr = calloc(n, 4); if (!*arr) return 0; }
    return *arr + i;
}
NATIVE(kernel32, TlsAlloc, 0) { return slot_alloc(g_tlsused, NTLS); }
NATIVE(kernel32, TlsFree, 1) { if (a[0] >= NTLS) return 0; pthread_mutex_lock(&g_tl); g_tlsused[a[0]] = 0; pthread_mutex_unlock(&g_tl); return 1; }
NATIVE(kernel32, TlsGetValue, 1) {
    set_last_error(0);
    if (a[0] < 64) return *teb32(TEB_TLSSLOTS + 4 * a[0]);
    uint32_t *v = a[0] < NTLS ? slot_ref(&t_tlsx, NTLS - 64, a[0] - 64, 0) : 0; return v ? *v : 0;
}
NATIVE(kernel32, TlsSetValue, 2) {
    if (a[0] < 64) { *teb32(TEB_TLSSLOTS + 4 * a[0]) = a[1]; return 1; }
    uint32_t *v = a[0] < NTLS ? slot_ref(&t_tlsx, NTLS - 64, a[0] - 64, 1) : 0; if (!v) return 0; *v = a[1]; return 1;
}
/* FLS callbacks (run at thread exit) are not called, as before */
NATIVE(kernel32, FlsAlloc, 1) { return slot_alloc(g_flsused, NFLS); }
NATIVE(kernel32, FlsFree, 1) { if (a[0] >= NFLS) return 0; pthread_mutex_lock(&g_tl); g_flsused[a[0]] = 0; pthread_mutex_unlock(&g_tl); return 1; }
NATIVE(kernel32, FlsGetValue, 1) { set_last_error(0); uint32_t *v = a[0] < NFLS ? slot_ref(&t_fls, NFLS, a[0], 0) : 0; return v ? *v : 0; }
NATIVE(kernel32, FlsSetValue, 2) { uint32_t *v = a[0] < NFLS ? slot_ref(&t_fls, NFLS, a[0], 1) : 0; if (!v) return 0; *v = a[1]; return 1; }

/* ---------------- interlocked ---------------- */
NATIVE(kernel32, InterlockedIncrement, 1) { return (uint32_t)atomic_fetch_add((_Atomic int32_t *)P(a[0]), 1) + 1; }
NATIVE(kernel32, InterlockedDecrement, 1) { return (uint32_t)atomic_fetch_sub((_Atomic int32_t *)P(a[0]), 1) - 1; }
NATIVE(kernel32, InterlockedExchange, 2) { return (uint32_t)atomic_exchange((_Atomic int32_t *)P(a[0]), (int32_t)a[1]); }
NATIVE(kernel32, InterlockedExchangeAdd, 2) { return (uint32_t)atomic_fetch_add((_Atomic int32_t *)P(a[0]), (int32_t)a[1]); }
NATIVE(kernel32, InterlockedCompareExchange, 3) {
    int32_t exp = a[2]; atomic_compare_exchange_strong((_Atomic int32_t *)P(a[0]), &exp, (int32_t)a[1]); return (uint32_t)exp;
}

/* ---------------- critical sections: struct {DebugInfo, LockCount, RecursionCount, OwningThread, LockSemaphore, SpinCount} ---------------- */
/* cs[4] (LockSemaphore) holds 0x80000000 | index of a native recursive mutex; deleted indices are reused */
#define MAXCS (1u << 20)
static pthread_mutex_t **g_cs; static uint32_t g_ncs, *g_csfree, g_ncsfree; static pthread_mutex_t g_csl = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t *cs_mutex(uint32_t *cs) {
    if (!cs[4]) {
        pthread_mutex_lock(&g_csl);
        if (!cs[4]) {
            if (!g_cs) { g_cs = calloc(MAXCS, sizeof *g_cs); g_csfree = malloc(MAXCS * sizeof *g_csfree); }
            uint32_t idx;
            if (g_ncsfree) idx = g_csfree[--g_ncsfree];
            else {
                if (g_ncs + 1 >= MAXCS) { fprintf(stderr, "pe2: too many critical sections\n"); exit(70); }
                idx = ++g_ncs;
                pthread_mutex_t *m = malloc(sizeof *m); pthread_mutexattr_t at; pthread_mutexattr_init(&at);
                pthread_mutexattr_settype(&at, PTHREAD_MUTEX_RECURSIVE); pthread_mutex_init(m, &at);
                g_cs[idx] = m;
            }
            cs[4] = idx | 0x80000000u;
        }
        pthread_mutex_unlock(&g_csl);
    }
    return g_cs[cs[4] & 0x7fffffff];
}
NATIVE(kernel32, InitializeCriticalSection, 1) { uint32_t *cs = P(a[0]); memset(cs, 0, 24); cs[1] = 0xffffffff; cs_mutex(cs); return 0; }
void pe2_cs_init(uint32_t *cs) { memset(cs, 0, 24); cs[1] = 0xffffffff; cs_mutex(cs); }   /* for the C runtime's own wrapper (crt32.c) */
NATIVE(kernel32, InitializeCriticalSectionAndSpinCount, 2) { uint32_t *cs = P(a[0]); memset(cs, 0, 24); cs[1] = 0xffffffff; cs_mutex(cs); return 1; }
NATIVE(kernel32, DeleteCriticalSection, 1) {
    uint32_t *cs = P(a[0]);
    if (cs[4] & 0x80000000u) {
        pthread_mutex_lock(&g_csl); g_csfree[g_ncsfree++] = cs[4] & 0x7fffffff; pthread_mutex_unlock(&g_csl);
        cs[4] = 0;
    }
    return 0;
}
NATIVE(kernel32, EnterCriticalSection, 1) {
    uint32_t *cs = P(a[0]); pthread_mutex_lock(cs_mutex(cs));
    cs[3] = *teb32(TEB_TID); cs[2]++; cs[1]++; return 0;
}
NATIVE(kernel32, TryEnterCriticalSection, 1) {
    uint32_t *cs = P(a[0]); if (pthread_mutex_trylock(cs_mutex(cs))) return 0;
    cs[3] = *teb32(TEB_TID); cs[2]++; cs[1]++; return 1;
}
NATIVE(kernel32, LeaveCriticalSection, 1) {
    uint32_t *cs = P(a[0]); cs[1]--; if (--cs[2] == 0) cs[3] = 0; pthread_mutex_unlock(cs_mutex(cs)); return 0;
}

/* ---------------- waitable objects ---------------- */
typedef struct { int manual, signaled; int32_t count, max; uint32_t owner; int rec; uint32_t exitcode; pthread_t th;
                 uint32_t start, param, suspended; uint8_t *teb; } wobj;
static pthread_mutex_t g_wl = PTHREAD_MUTEX_INITIALIZER; static pthread_cond_t g_wc = PTHREAD_COND_INITIALIZER;
static void wake(void) { pthread_cond_broadcast(&g_wc); }

NATIVE(kernel32, CreateEventA, 4) { wobj *o = calloc(1, sizeof *o); o->manual = a[1]; o->signaled = a[2]; set_last_error(0); return h_new(H_EVENT, o); }
NATIVE(kernel32, CreateEventW, 4) { wobj *o = calloc(1, sizeof *o); o->manual = a[1]; o->signaled = a[2]; set_last_error(0); return h_new(H_EVENT, o); }
NATIVE(kernel32, SetEvent, 1) { wobj *o = h_get(a[0], H_EVENT); if (!o) return 0; pthread_mutex_lock(&g_wl); o->signaled = 1; wake(); pthread_mutex_unlock(&g_wl); return 1; }
uint64_t pe2_set_event_native(uint32_t h) { uint32_t a[1] = {h}; return n_kernel32_SetEvent(a); }
NATIVE(kernel32, ResetEvent, 1) { wobj *o = h_get(a[0], H_EVENT); if (!o) return 0; pthread_mutex_lock(&g_wl); o->signaled = 0; pthread_mutex_unlock(&g_wl); return 1; }
NATIVE(kernel32, PulseEvent, 1) { wobj *o = h_get(a[0], H_EVENT); if (!o) return 0; pthread_mutex_lock(&g_wl); o->signaled = 1; wake(); pthread_mutex_unlock(&g_wl); return 1; }
NATIVE(kernel32, CreateSemaphoreA, 4) { wobj *o = calloc(1, sizeof *o); o->count = a[1]; o->max = a[2]; set_last_error(0); return h_new(H_SEM, o); }
NATIVE(kernel32, ReleaseSemaphore, 3) {
    wobj *o = h_get(a[0], H_SEM); if (!o) return 0;
    pthread_mutex_lock(&g_wl);
    if (a[2]) *(uint32_t *)P(a[2]) = o->count;
    if (o->count + (int32_t)a[1] > o->max) { pthread_mutex_unlock(&g_wl); set_last_error(298); return 0; }
    o->count += a[1]; wake(); pthread_mutex_unlock(&g_wl); return 1;
}
static uint32_t mutex_create(uint32_t initial) {
    wobj *o = calloc(1, sizeof *o);
    if (initial) { o->owner = *teb32(TEB_TID); o->rec = 1; }
    set_last_error(0); return h_new(H_MUTEX, o);
}
NATIVE(kernel32, CreateMutexA, 3) { return mutex_create(a[1]); }
NATIVE(kernel32, CreateMutexW, 3) { return mutex_create(a[1]); }
NATIVE(kernel32, ReleaseMutex, 1) {
    wobj *o = h_get(a[0], H_MUTEX); if (!o) return 0;
    pthread_mutex_lock(&g_wl);
    if (o->owner != *teb32(TEB_TID)) { pthread_mutex_unlock(&g_wl); set_last_error(288); return 0; }
    if (--o->rec == 0) { o->owner = 0; wake(); }
    pthread_mutex_unlock(&g_wl); return 1;
}

static int try_take(uint32_t h, int consume) {
    int t = h_type(h); wobj *o = h_get(h, 0); uint32_t me = *teb32(TEB_TID);
    switch (t) {
    case H_EVENT: if (!o->signaled) return 0; if (consume && !o->manual) o->signaled = 0; return 1;
    case H_SEM: if (o->count <= 0) return 0; if (consume) o->count--; return 1;
    case H_MUTEX: if (o->owner && o->owner != me) return 0; if (consume) { o->owner = me; o->rec++; } return 1;
    case H_THREAD: return o->signaled;
    case H_CHANGE: return 0;
    default: return 1;
    }
}
static uint32_t wait_many(uint32_t n, const uint32_t *hs, int all, uint32_t ms) {
    struct timespec dl; clock_gettime(CLOCK_REALTIME, &dl);
    uint64_t ns = (uint64_t)dl.tv_nsec + (uint64_t)(ms % 1000) * 1000000; dl.tv_sec += ms / 1000 + ns / 1000000000; dl.tv_nsec = ns % 1000000000;
    pthread_mutex_lock(&g_wl);
    for (;;) {
        if (all) {
            int ok = 1; for (uint32_t i = 0; i < n; i++) ok &= try_take(hs[i], 0);
            if (ok) { for (uint32_t i = 0; i < n; i++) try_take(hs[i], 1); pthread_mutex_unlock(&g_wl); return 0; }
        } else for (uint32_t i = 0; i < n; i++) if (try_take(hs[i], 1)) { pthread_mutex_unlock(&g_wl); return i; }
        if (ms == 0) break;
        if (ms == 0xffffffff) pthread_cond_wait(&g_wc, &g_wl);
        else if (pthread_cond_timedwait(&g_wc, &g_wl, &dl) == ETIMEDOUT) break;
    }
    pthread_mutex_unlock(&g_wl);
    return 0x102;
}
NATIVE(kernel32, WaitForSingleObject, 2) {
    if (a[0] == 0xffffffff || a[0] == 0xfffffffe) { if (a[1]) usleep(a[1] == 0xffffffff ? 1000000 : a[1] * 1000); return 0x102; }
    if (!h_type(a[0])) { set_last_error(6); return 0xffffffff; }
    if (h_type(a[0]) == H_FILE) {               /* console input: signaled when stdin has data */
        extern int file_fd(uint32_t); int fd = file_fd(a[0]);
        if (fd == 0) { struct pollfd p = {0, POLLIN, 0}; return poll(&p, 1, a[1] == 0xffffffff ? -1 : (int)a[1]) > 0 ? 0 : 0x102; }
        return 0;
    }
    return wait_many(1, &a[0], 0, a[1]);
}
NATIVE(kernel32, WaitForMultipleObjects, 4) { return wait_many(a[0], P(a[1]), a[2], a[3]); }

/* ---------------- threads ---------------- */
static void *thread_main(void *arg) {
    wobj *o = arg;
    pe2_teb = o->teb;
    *teb32(TEB_TID) = (uint32_t)pthread_mach_thread_np(pthread_self());
    pthread_mutex_lock(&g_wl);
    while (o->suspended) pthread_cond_wait(&g_wc, &g_wl);
    pthread_mutex_unlock(&g_wl);
    pe2_thread_attach(1);
    uint32_t r = (uint32_t)pe2_callback(o->start, &o->param, 1);
    pthread_mutex_lock(&g_wl); o->exitcode = r; o->signaled = 1; wake(); pthread_mutex_unlock(&g_wl);
    return 0;
}
static __thread wobj *t_self;
NATIVE(kernel32, CreateThread, 6) {
    wobj *o = calloc(1, sizeof *o);
    o->start = a[2]; o->param = a[3]; o->suspended = (a[4] & 4) != 0; o->exitcode = 259;
    o->teb = pe2_new_teb(a[1]);
    uint32_t h = h_new(H_THREAD, o);
    pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setstacksize(&at, 1 << 20);
    if (pthread_create(&o->th, &at, thread_main, o)) { h_close(h); set_last_error(8); return 0; }
    pthread_detach(o->th);
    uint32_t tid = (uint32_t)pthread_mach_thread_np(o->th);
    ((uint32_t *)o->teb)[TEB_TID / 4] = tid;
    if (a[5]) *(uint32_t *)P(a[5]) = tid;
    if (trace()) fprintf(stderr, "pe2: CreateThread start=%#x tid=%u\n", a[2], tid);
    return h;
}
/* Suspend counts as Windows keeps them: both calls return the previous count. A thread that suspends itself waits
   here until another resumes it; another thread is only counted (it cannot be stopped mid-instruction), which is
   what pool code relies on: a worker parks itself, then the main thread loops on SuspendThread until it reports the
   worker already suspended (Source's thread pool spun forever when this always returned 0). */
static wobj *thread_obj(uint32_t h) {
    if (h == 0xfffffffe) { for (uint32_t i = 0x1000; i < 0x1000 + 4 * 65536; i += 4) { wobj *o = h_get(i, H_THREAD); if (o && o->teb == pe2_teb) return o; } return 0; }
    return h_get(h, H_THREAD);
}
NATIVE(kernel32, ResumeThread, 1) {
    wobj *o = thread_obj(a[0]); if (!o) return 0xffffffff;
    pthread_mutex_lock(&g_wl); uint32_t prev = o->suspended; if (prev) o->suspended--; if (!o->suspended) wake(); pthread_mutex_unlock(&g_wl);
    return prev;
}
NATIVE(kernel32, SuspendThread, 1) {
    wobj *o = thread_obj(a[0]); if (!o) return 0xffffffff;
    pthread_mutex_lock(&g_wl); uint32_t prev = o->suspended++;
    if (o->teb == pe2_teb) while (o->suspended) pthread_cond_wait(&g_wc, &g_wl);
    pthread_mutex_unlock(&g_wl);
    return prev;
}
NATIVE(kernel32, ExitThread, 1) {
    (void)t_self; pe2_thread_attach(0);
    /* the thread object is found through the TEB: mark every thread handle whose TEB is ours */
    pthread_mutex_lock(&g_wl);
    for (uint32_t h = 0x1000; h < 0x1000 + 4 * 65536; h += 4) {
        wobj *o = h_type(h) == H_THREAD ? h_get(h, H_THREAD) : 0;
        if (o && o->teb == pe2_teb) { o->exitcode = a[0]; o->signaled = 1; }
    }
    wake(); pthread_mutex_unlock(&g_wl);
    pthread_exit(0);
}
NATIVE(kernel32, TerminateThread, 2) { fprintf(stderr, "pe2: TerminateThread not supported\n"); return 0; }
NATIVE(kernel32, GetExitCodeThread, 2) { wobj *o = h_get(a[0], H_THREAD); if (!o) return 0; *(uint32_t *)P(a[1]) = o->signaled ? o->exitcode : 259; return 1; }
NATIVE(kernel32, SetThreadPriority, 2) { return 1; }
NATIVE(kernel32, GetThreadPriority, 1) { return 0; }
NATIVE(kernel32, GetCurrentThread, 0) { return 0xfffffffe; }
NATIVE(kernel32, GetCurrentThreadId, 0) { return *teb32(TEB_TID); }
NATIVE(kernel32, GetThreadId, 1) { if (a[0] == 0xfffffffeu) return *teb32(TEB_TID); wobj *o = h_get(a[0], H_THREAD); return o && o->teb ? ((uint32_t *)o->teb)[TEB_TID / 4] : 0; }
NATIVE(kernel32, GetCurrentProcess, 0) { return 0xffffffff; }
NATIVE(kernel32, GetCurrentProcessId, 0) { return (uint32_t)getpid(); }
NATIVE(kernel32, Sleep, 1) { if (a[0] == 0) sched_yield(); else usleep(a[0] * 1000); return 0; }
/* APCs: a routine queued for this thread (ReadFileEx/WriteFileEx completions, QueueUserAPC on itself) runs when the
   thread next waits alertably, as on Windows. TrackMania Nations Forever reads its packs with ReadFileEx and waits in
   SleepEx; without these its completion never came and it logged "ReadAll failed" forever. */
static __thread struct { uint32_t fn, arg[3], n; } t_apc[256]; static __thread uint32_t t_napc;
int pe2_apc_queue(uint32_t fn, const uint32_t *arg, uint32_t n) {
    if (t_napc >= 256) return 0;
    t_apc[t_napc].fn = fn; t_apc[t_napc].n = n; for (uint32_t i = 0; i < n && i < 3; i++) t_apc[t_napc].arg[i] = arg[i];
    t_napc++; return 1;
}
int pe2_apc_run(void) {          /* runs every queued routine; 1 when any ran (the wait then returns WAIT_IO_COMPLETION) */
    if (!t_napc) return 0;
    while (t_napc) {
        uint32_t fn = t_apc[0].fn, n = t_apc[0].n, arg[3]; memcpy(arg, t_apc[0].arg, sizeof arg);
        memmove(&t_apc[0], &t_apc[1], (t_napc - 1) * sizeof t_apc[0]); t_napc--;
        pe2_callback(fn, arg, n);   /* a routine may queue more: the loop runs those too */
    }
    return 1;
}
NATIVE(kernel32, SleepEx, 2) {
    if (a[1] && pe2_apc_run()) return 0xc0;
    if (a[0] == 0) sched_yield(); else if (a[0] != 0xffffffffu || !a[1]) usleep(a[0] == 0xffffffffu ? 1000000 : a[0] * 1000);
    else while (!pe2_apc_run()) usleep(1000);   /* INFINITE and alertable: until a routine runs */
    return a[1] && pe2_apc_run() ? 0xc0 : 0;
}
NATIVE(kernel32, QueueUserAPC, 3) {   /* (fn, thread, data): this thread only; another thread's queue is not reachable here */
    if (a[1] != 0xfffffffeu && n_kernel32_GetThreadId((uint32_t[]){a[1]}) != *teb32(TEB_TID)) { set_last_error(50); return 0; }
    return pe2_apc_queue(a[0], &a[2], 1);
}
NATIVE(kernel32, SwitchToThread, 0) { sched_yield(); return 1; }
NATIVE(kernel32, DuplicateHandle, 7) {
    uint32_t src = a[1];
    if (src == 0xfffffffe) { wobj *o = calloc(1, sizeof *o); o->teb = pe2_teb; o->exitcode = 259; src = h_new(H_THREAD, o); }
    if (a[3]) *(uint32_t *)P(a[3]) = src;
    return 1;
}
NATIVE(kernel32, CloseHandle, 1) {
    int t = h_type(a[0]);
    if (t == H_FILE) { extern void file_close(uint32_t); file_close(a[0]); }
    if (!h_close(a[0])) { set_last_error(6); return 0; }
    return 1;
}

/* ---------------- process ---------------- */
/* A program that quits on its own says nothing; with PE2_TRACE each way out names the code that took it (a[-1] is
   the caller's return address). The C library's exit() names its own caller and sets this first. */
__thread int pe2_exit_named;
static void exit_said(const char *how, uint32_t code, uint32_t ret) {
    if (!trace()) return;
    if (pe2_exit_named) { fprintf(stderr, "pe2: %s(%u)\n", how, code); return; }
    char where[160]; pe2_describe_code(ret, where, sizeof where);
    fprintf(stderr, "pe2: %s(%u) called from %s\n", how, code, where);
}
NATIVE(kernel32, ExitProcess, 1) { fflush(0); exit_said("ExitProcess", a[0], a[-1]); fflush(0); _exit(a[0]); }
NATIVE(kernel32, TerminateProcess, 2) { fflush(0); if (a[0] == 0xffffffff) { exit_said("TerminateProcess", a[1], a[-1]); fflush(0); _exit(a[1]); } return 0; }
NATIVE(kernel32, CreateProcessA, 10) { set_last_error(2); return 0; }
NATIVE(kernel32, CreateProcessW, 10) { set_last_error(2); return 0; }
NATIVE(kernel32, OpenProcess, 3) { if (a[2] == (uint32_t)getpid()) return 0xffffffffu; set_last_error(5); return 0; }   /* this process: steam_api.dll checks "Steam" is alive this way */
NATIVE(kernel32, GetExitCodeProcess, 2) { *(uint32_t *)P(a[1]) = 259; return 1; }
NATIVE(kernel32, SetPriorityClass, 2) { return 1; }
NATIVE(kernel32, GetPriorityClass, 1) { return 0x20; }
NATIVE(kernel32, GetProcessAffinityMask, 3) { *(uint32_t *)P(a[1]) = 0xff; *(uint32_t *)P(a[2]) = 0xff; return 1; }
NATIVE(kernel32, SetProcessAffinityMask, 2) { return 1; }
NATIVE(kernel32, SetProcessWorkingSetSize, 3) { return 1; }
NATIVE(kernel32, GetProcessTimes, 5) { for (int i = 1; i < 5; i++) memset(P(a[i]), 0, 8); return 1; }
NATIVE(kernel32, GetThreadTimes, 5) { for (int i = 1; i < 5; i++) memset(P(a[i]), 0, 8); return 1; }
NATIVE(kernel32, CreatePipe, 4) { set_last_error(120); return 0; }
NATIVE(kernel32, PeekNamedPipe, 6) { set_last_error(120); return 0; }
/* the I/O already finished when it was asked for (k32_files.c), so the result is in the OVERLAPPED */
static uint64_t ov_result(uint32_t pov, uint32_t pn) {
    uint32_t *ov = pov ? P(pov) : 0; if (!ov) { set_last_error(87); return 0; }
    if (pn) *(uint32_t *)P(pn) = ov[1];
    if (ov[0] == 0xc0000011) { set_last_error(38); return 0; }
    if (ov[0]) { set_last_error(ov[0] == 0x103 ? 996 : 31); return 0; }
    return 1;
}
NATIVE(kernel32, GetOverlappedResult, 4) { return ov_result(a[1], a[2]); }
NATIVE(kernel32, GetOverlappedResultEx, 5) { return ov_result(a[1], a[2]); }
NATIVE(kernel32, CancelIo, 1) { return 1; }
NATIVE(kernel32, CancelIoEx, 2) { set_last_error(1168); return 0; }   /* ERROR_NOT_FOUND: nothing is pending */
NATIVE(kernel32, GetLastError, 0) { return *teb32(TEB_LASTERR); }
NATIVE(kernel32, SetLastError, 1) { set_last_error(a[0]); return 0; }
NATIVE(kernel32, SetErrorMode, 1) { return 0; }
NATIVE(kernel32, SetHandleCount, 1) { return a[0]; }
NATIVE(kernel32, IsDebuggerPresent, 0) { return 0; }
NATIVE(kernel32, Beep, 2) { return 1; }
NATIVE(kernel32, OutputDebugStringA, 1) { if (trace()) fprintf(stderr, "dbg: %s", (char *)P(a[0])); return 0; }
NATIVE(kernel32, GetVersion, 0) { return 0x0a280105; }    /* Windows XP, build 2600 */
NATIVE(kernel32, GetVersionExA, 1) {
    uint32_t *v = P(a[0]); uint32_t sz = v[0];
    v[1] = 5; v[2] = 1; v[3] = 2600; v[4] = 2; strcpy((char *)&v[5], "Service Pack 2");
    if (sz >= 156) { uint16_t *x = (uint16_t *)((char *)v + 148); x[0] = 2; x[1] = 0; x[2] = 0x100; }
    return 1;
}
NATIVE(kernel32, GetComputerNameA, 2) { strcpy(P(a[0]), "MAC"); *(uint32_t *)P(a[1]) = 3; return 1; }

/* ---------------- environment / command line ---------------- */
static const char *g_env[64] = {"ALLUSERSPROFILE=C:\\Documents and Settings\\All Users", "COMPUTERNAME=MAC",
    "NUMBER_OF_PROCESSORS=4", "OS=Windows_NT", "PATH=C:\\WINDOWS\\system32;C:\\WINDOWS", "PROCESSOR_ARCHITECTURE=x86",
    "SystemDrive=C:", "SystemRoot=C:\\WINDOWS", "TEMP=C:\\TEMP", "TMP=C:\\TEMP", "USERNAME=Player",
    "USERPROFILE=C:\\Documents and Settings\\Player", "windir=C:\\WINDOWS",
    /* every Windows session has these, and programs use them without checking: LOVE turns getenv("APPDATA") straight
       into a string and read a null pointer. Same folders SHGetFolderPath gives (runtime/win_misc.c). */
    "APPDATA=C:\\Documents and Settings\\Player\\Application Data",
    "LOCALAPPDATA=C:\\Documents and Settings\\Player\\Local Settings\\Application Data",
    "HOMEDRIVE=C:", "HOMEPATH=\\Documents and Settings\\Player", "ProgramFiles=C:\\Program Files",
    "CommonProgramFiles=C:\\Program Files\\Common Files", "PUBLIC=C:\\Documents and Settings\\All Users",
    "ProgramData=C:\\Documents and Settings\\All Users\\Application Data", "ComSpec=C:\\WINDOWS\\system32\\cmd.exe",
    "PATHEXT=.COM;.EXE;.BAT;.CMD", 0};
static int env_find(const char *k) {
    size_t n = strlen(k);
    for (int i = 0; g_env[i]; i++) if (!strncasecmp(g_env[i], k, n) && g_env[i][n] == '=') return i;
    return -1;
}
NATIVE(kernel32, GetEnvironmentStrings, 0) {
    size_t tot = 1; for (int i = 0; g_env[i]; i++) tot += strlen(g_env[i]) + 1;
    char *b = lo_alloc(tot, 1), *p = b;
    for (int i = 0; g_env[i]; i++) { strcpy(p, g_env[i]); p += strlen(p) + 1; }
    return A32(b);
}
NATIVE(kernel32, GetEnvironmentStringsW, 0) {
    size_t tot = 1; for (int i = 0; g_env[i]; i++) tot += strlen(g_env[i]) + 1;
    uint16_t *b = lo_alloc(tot * 2, 1), *p = b;
    for (int i = 0; g_env[i]; i++) p += u2w(g_env[i], p, 1024) + 1;
    return A32(b);
}
NATIVE(kernel32, FreeEnvironmentStringsA, 1) { lo_free(P(a[0])); return 1; }
NATIVE(kernel32, FreeEnvironmentStringsW, 1) { lo_free(P(a[0])); return 1; }
NATIVE(kernel32, GetEnvironmentVariableA, 3) {
    int i = env_find(P(a[0])); if (i < 0) { set_last_error(203); return 0; }
    const char *v = strchr(g_env[i], '=') + 1; uint32_t n = strlen(v);
    if (n + 1 > a[2]) return n + 1;
    strcpy(P(a[1]), v); return n;
}
static void env_set(const char *k, const char *v) {
    int i = env_find(k);
    char *e = 0; if (v) { e = malloc(strlen(k) + strlen(v) + 2); sprintf(e, "%s=%s", k, v); }
    if (i >= 0) { if (e) g_env[i] = e; else { while (g_env[i]) { g_env[i] = g_env[i + 1]; i++; } } }
    else if (e) { int n = 0; while (g_env[n]) n++; if (n < 63) { g_env[n] = e; g_env[n + 1] = 0; } }
}
NATIVE(kernel32, SetEnvironmentVariableA, 2) { env_set(P(a[0]), a[1] ? P(a[1]) : 0); return 1; }
NATIVE(kernel32, SetEnvironmentVariableW, 2) { char *k = w2u(P(a[0])), *v = a[1] ? w2u(P(a[1])) : 0; env_set(k, v); return 1; }

static char *g_cmdline; static uint16_t *g_cmdlinew;
void pe2_set_cmdline(const char *exe_win, int argc, char **argv) {
    size_t n = strlen(exe_win) + 4; for (int i = 0; i < argc; i++) n += strlen(argv[i]) + 3;
    char *c = malloc(n), *p = c; p += sprintf(p, "\"%s\"", exe_win);
    for (int i = 0; i < argc; i++) p += sprintf(p, strchr(argv[i], ' ') ? " \"%s\"" : " %s", argv[i]);
    g_cmdline = lo_strdup(c); g_cmdlinew = lo_alloc(n * 2 + 2, 1); u2w(c, g_cmdlinew, n + 1); free(c);
}
NATIVE(kernel32, GetCommandLineA, 0) { return A32(g_cmdline); }
NATIVE(kernel32, GetCommandLineW, 0) { return A32(g_cmdlinew); }
NATIVE(kernel32, GetStartupInfoA, 1) { memset(P(a[0]), 0, 68); *(uint32_t *)P(a[0]) = 68; return 0; }
NATIVE(kernel32, GetStartupInfoW, 1) { memset(P(a[0]), 0, 68); *(uint32_t *)P(a[0]) = 68; return 0; }

/* ---------------- modules ---------------- */
extern uint32_t pe2_exe_base;
NATIVE(kernel32, GetModuleHandleA, 1) {
    if (!a[0]) return pe2_exe_base;
    uint32_t h = pe2_module_by_name(P(a[0])); if (!h) set_last_error(126); return h;
}
NATIVE(kernel32, GetModuleHandleW, 1) {
    if (!a[0]) return pe2_exe_base;
    char *n = w2u(P(a[0])); uint32_t h = pe2_module_by_name(n); free(n); if (!h) set_last_error(126); return h;
}
static uint32_t modfilename(uint32_t h, char *out, uint32_t cap) {
    const char *n = pe2_module_name(h ? h : pe2_exe_base);
    if (!n) { set_last_error(126); return 0; }
    char tmp[300]; int k = snprintf(tmp, sizeof tmp, "%s\\%s", pe2_gamedir_win, pe2_module_rel(n));
    if (strcasecmp(n + strlen(n) - 4, ".exe") && strcasecmp(n + strlen(n) - 4, ".dll")) k = snprintf(tmp, sizeof tmp, "C:\\WINDOWS\\system32\\%s", n);
    if (!cap) return 0;
    snprintf(out, cap, "%s", tmp);
    return (uint32_t)k < cap ? (uint32_t)k : cap;
}
NATIVE(kernel32, GetModuleFileNameA, 3) { return modfilename(a[0], P(a[1]), a[2]); }
NATIVE(kernel32, GetModuleFileNameW, 3) { char t[300]; uint32_t n = modfilename(a[0], t, sizeof t); if (!n) return 0; return u2w(t, P(a[1]), a[2]); }
NATIVE(kernel32, LoadLibraryA, 1) {
    uint32_t h = pe2_load_library(P(a[0]));
    if (trace() || !h) fprintf(stderr, "pe2: LoadLibrary(%s) = %#x\n", (char *)P(a[0]), h);
    if (!h) set_last_error(126);
    return h;
}
NATIVE(kernel32, LoadLibraryExA, 3) { uint32_t h = pe2_load_library(P(a[0])); if (!h) { fprintf(stderr, "pe2: LoadLibraryEx(%s) failed\n", (char *)P(a[0])); set_last_error(126); } return h; }
NATIVE(kernel32, LoadLibraryW, 1) { char *n = w2u(P(a[0])); uint32_t h = n && *n ? pe2_load_library(n) : 0; if (!h) { fprintf(stderr, "pe2: LoadLibraryW(%s) failed\n", n ? n : ""); set_last_error(n && *n ? 126 : 87); } free(n); return h; }
NATIVE(kernel32, FreeLibrary, 1) { return pe2_free_library(a[0]); }
NATIVE(kernel32, DisableThreadLibraryCalls, 1) { return 1; }
NATIVE(kernel32, GetProcAddress, 2) {
    uint32_t r = a[1] >> 16 ? pe2_get_proc(a[0], P(a[1]), 0) : pe2_get_proc(a[0], 0, a[1]);
    if (!r) {
        if (trace() || 1) fprintf(stderr, "pe2: GetProcAddress(%s, %s) = 0\n", pe2_module_name(a[0]) ? pe2_module_name(a[0]) : "?", a[1] >> 16 ? (char *)P(a[1]) : "#ord");
        set_last_error(127);
    }
    return r;
}
NATIVE(kernel32, FindResourceA, 3) { uint32_t r = pe2_find_resource(a[0] ? a[0] : pe2_exe_base, a[1], a[2], 0); if (!r) set_last_error(1813); return r; }
NATIVE(kernel32, LoadResource, 2) { return a[1] ? (a[0] ? a[0] : pe2_exe_base) + *(uint32_t *)P(a[1]) : 0; }
NATIVE(kernel32, SizeofResource, 2) { return a[1] ? ((uint32_t *)P(a[1]))[1] : 0; }
NATIVE(kernel32, LockResource, 1) { return a[0]; }
NATIVE(kernel32, FreeResource, 1) { return 0; }
NATIVE(kernel32, FormatMessageA, 7) {
    char tmp[64]; snprintf(tmp, sizeof tmp, "Error %u.\r\n", a[2]);
    if (a[0] & 0x100) { char *b = lo_strdup(tmp); *(uint32_t *)P(a[4]) = A32(b); return strlen(tmp); }
    if (!a[5]) return 0; snprintf(P(a[4]), a[5], "%s", tmp); return strlen(P(a[4]));
}

/* ---------------- structured exceptions (x86 SEH chain at fs:[0]) ---------------- */
/* vectored handlers see an exception before the frame chain (CrashRpt, which MPC-HC starts with, refused to start
   when it could not add one) */
static uint32_t g_veh32[16]; static int g_nveh32; static pthread_mutex_t g_veh32_m = PTHREAD_MUTEX_INITIALIZER;
NATIVE(kernel32, AddVectoredExceptionHandler, 2) {
    pthread_mutex_lock(&g_veh32_m); uint32_t r = 0;
    if (g_nveh32 < 16 && a[1]) { if (a[0]) { memmove(g_veh32 + 1, g_veh32, 4 * g_nveh32); g_veh32[0] = a[1]; } else g_veh32[g_nveh32] = a[1]; g_nveh32++; r = a[1]; }
    pthread_mutex_unlock(&g_veh32_m); return r;
}
NATIVE(kernel32, RemoveVectoredExceptionHandler, 1) {
    pthread_mutex_lock(&g_veh32_m); uint32_t r = 0;
    for (int i = 0; i < g_nveh32; i++) if (g_veh32[i] == a[0]) { memmove(g_veh32 + i, g_veh32 + i + 1, 4 * (g_nveh32 - i - 1)); g_nveh32--; r = 1; break; }
    pthread_mutex_unlock(&g_veh32_m); return r;
}
NATIVE(kernel32, AddVectoredContinueHandler, 2) { return a[1]; }
NATIVE(kernel32, RemoveVectoredContinueHandler, 1) { return 1; }
NATIVE(user32, DisableProcessWindowsGhosting, 0) { return 0; }
/* The records a handler is given (exception record, context, dispatcher context) must be in memory the program can
   address. On Windows they sit on the thread's stack; here a native's own stack is outside the program's 4 GB window
   on arm64 (a handler read them at a host address, raised again and never returned). Each thread has a small ring of
   slots in low memory: nested exceptions each get their own, and a handler that unwinds past this call (a C++ catch)
   leaves nothing behind. Slot: record [0..19], EXCEPTION_POINTERS [20..21], dispatcher context [22], context [24..203]. */
static uint32_t *exc_slot(void) {
    static __thread uint32_t *ring; static __thread unsigned k;
    if (!ring) ring = lo_alloc(16 * 1024, 1);
    uint32_t *p = ring + (k++ % 16) * 256; memset(p, 0, 1024); return p;
}
NATIVE(kernel32, RaiseException, 4) {
    uint32_t *sl = exc_slot(), *rec = sl, *ctx = sl + 24, *ptrs = sl + 20, *disp = sl + 22;
    rec[0] = a[0]; rec[1] = a[1] & 1; rec[4] = a[2] > 15 ? 15 : a[2];
    for (uint32_t i = 0; i < rec[4]; i++) rec[5 + i] = ((uint32_t *)P(a[3]))[i];
    ctx[0] = 0x10007;
    if (trace()) fprintf(stderr, "pe2: RaiseException %#x\n", a[0]);
    /* a C++ throw (MSVC: params magic, object, ThrowInfo): name the thrown type and show text the object holds */
    if (trace() && a[0] == 0xe06d7363 && rec[4] >= 3 && rec[7]) {
        const uint32_t *ti = P(rec[7]), *cta = ti[3] ? P(ti[3]) : 0;
        if (cta && cta[0] && cta[1]) { const uint32_t *ct = P(cta[1]); if (ct[1]) fprintf(stderr, "pe2:   C++ %s\n", (const char *)P(ct[1] + 8)); }
        if (rec[6]) { const uint32_t *o = P(rec[6]); for (int i = 0; i < 4; i++) { uint32_t q = o[i]; if (q > 0x10000 && q < 0x80000000u) { const char *t = P(q); int k = 0; while (k < 120 && t[k] >= 32 && t[k] < 127) k++; if (k > 3) fprintf(stderr, "pe2:   object +%d: \"%.*s\"\n", 4 * i, k, t); } } }
    }
    uint32_t veh[16]; pthread_mutex_lock(&g_veh32_m); int nv = g_nveh32; memcpy(veh, g_veh32, sizeof veh); pthread_mutex_unlock(&g_veh32_m);
    for (int i = 0; i < nv; i++) {   /* EXCEPTION_POINTERS; -1 = EXCEPTION_CONTINUE_EXECUTION */
        ptrs[0] = A32(rec); ptrs[1] = A32(ctx); uint32_t arg = A32(ptrs);
        if ((int32_t)(uint32_t)pe2_callback(veh[i], &arg, 1) == -1) return 0;
    }
    for (uint32_t f = *teb32(TEB_SEH); f != 0xffffffff && f; f = ((uint32_t *)P(f))[0]) {
        uint32_t args[4] = {A32(rec), f, A32(ctx), A32(disp)};
        uint32_t r = (uint32_t)pe2_callback(((uint32_t *)P(f))[1], args, 4);
        if (r == 0) return 0;           /* ExceptionContinueExecution */
        if (r != 1) break;              /* nested / collided: give up */
    }
    fprintf(stderr, "pe2: unhandled exception %#x (params %u: %#x %#x %#x)\n", a[0], rec[4], rec[5], rec[6], rec[7]);
    fflush(0); _exit(74);
}
NATIVE(kernel32, RtlUnwind, 4) {
    uint32_t *sl = exc_slot(), *ctx = sl + 24, *disp = sl + 22;
    uint32_t *rec = a[2] ? P(a[2]) : sl;
    if (!a[2]) rec[0] = 0xc0000027;
    rec[1] |= a[0] ? 2 : 6;            /* EXCEPTION_UNWINDING (| EXIT_UNWIND) */
    uint32_t f = *teb32(TEB_SEH);
    while (f != 0xffffffff && f && f != a[0]) {
        uint32_t args[4] = {A32(rec), f, A32(ctx), A32(disp)};
        pe2_callback(((uint32_t *)P(f))[1], args, 4);
        f = ((uint32_t *)P(f))[0];
        *teb32(TEB_SEH) = f;
    }
    return a[3];                        /* as on Windows: eax = ReturnValue when RtlUnwind comes back */
}
NATIVE(kernel32, SetUnhandledExceptionFilter, 1) { return 0; }
NATIVE(kernel32, UnhandledExceptionFilter, 1) { return 1; }

/* ---------------- time ---------------- */
static uint64_t now_ns(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static uint64_t mono_ns(void) { struct timespec t; clock_gettime(CLOCK_UPTIME_RAW, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static uint64_t unix_to_ft(uint64_t ns) { return ns / 100 + 116444736000000000ull; }
static void put64(uint32_t p, uint64_t v) { memcpy(P(p), &v, 8); }
static uint64_t get64(uint32_t p) { uint64_t v; memcpy(&v, P(p), 8); return v; }
NATIVE(kernel32, GetTickCount, 0) { return (uint32_t)(mono_ns() / 1000000); }
NATIVE(kernel32, QueryPerformanceFrequency, 1) { put64(a[0], 10000000); return 1; }
NATIVE(kernel32, QueryPerformanceCounter, 1) { put64(a[0], mono_ns() / 100); return 1; }
NATIVE(kernel32, GetSystemTimeAsFileTime, 1) { put64(a[0], unix_to_ft(now_ns())); return 0; }
static void tm_to_st(struct tm *t, uint32_t ms, uint16_t *s) {
    s[0] = t->tm_year + 1900; s[1] = t->tm_mon + 1; s[2] = t->tm_wday; s[3] = t->tm_mday;
    s[4] = t->tm_hour; s[5] = t->tm_min; s[6] = t->tm_sec; s[7] = ms;
}
NATIVE(kernel32, GetLocalTime, 1) { uint64_t n = now_ns(); time_t s = n / 1000000000; struct tm t; localtime_r(&s, &t); tm_to_st(&t, n / 1000000 % 1000, P(a[0])); return 0; }
NATIVE(kernel32, GetSystemTime, 1) { uint64_t n = now_ns(); time_t s = n / 1000000000; struct tm t; gmtime_r(&s, &t); tm_to_st(&t, n / 1000000 % 1000, P(a[0])); return 0; }
NATIVE(kernel32, SetLocalTime, 1) { set_last_error(5); return 0; }
NATIVE(kernel32, FileTimeToSystemTime, 2) {
    uint64_t ft = get64(a[0]); if (ft < 116444736000000000ull) ft = 116444736000000000ull;
    uint64_t ns = (ft - 116444736000000000ull) * 100; time_t s = ns / 1000000000; struct tm t; gmtime_r(&s, &t);
    tm_to_st(&t, ns / 1000000 % 1000, P(a[1])); return 1;
}
NATIVE(kernel32, SystemTimeToFileTime, 2) {
    uint16_t *s = P(a[0]); struct tm t = {0};
    t.tm_year = s[0] - 1900; t.tm_mon = s[1] - 1; t.tm_mday = s[3]; t.tm_hour = s[4]; t.tm_min = s[5]; t.tm_sec = s[6];
    put64(a[1], unix_to_ft((uint64_t)timegm(&t) * 1000000000ull + s[7] * 1000000ull)); return 1;
}
static int64_t tz_off_100ns(void) { time_t n = time(0); struct tm t; localtime_r(&n, &t); return (int64_t)t.tm_gmtoff * 10000000; }
NATIVE(kernel32, FileTimeToLocalFileTime, 2) { put64(a[1], get64(a[0]) + tz_off_100ns()); return 1; }
NATIVE(kernel32, LocalFileTimeToFileTime, 2) { put64(a[1], get64(a[0]) - tz_off_100ns()); return 1; }
NATIVE(kernel32, SystemTimeToTzSpecificLocalTime, 3) {
    uint64_t ft; uint32_t tmp[2]; uint32_t in[1] = {a[1]}; (void)in;
    uint16_t *s = P(a[1]); struct tm t = {0};
    t.tm_year = s[0] - 1900; t.tm_mon = s[1] - 1; t.tm_mday = s[3]; t.tm_hour = s[4]; t.tm_min = s[5]; t.tm_sec = s[6];
    time_t u = timegm(&t); struct tm l; localtime_r(&u, &l); tm_to_st(&l, s[7], P(a[2])); (void)ft; (void)tmp; return 1;
}
NATIVE(kernel32, GetTimeZoneInformation, 1) {
    uint8_t *z = P(a[0]); memset(z, 0, 172);
    int32_t bias = (int32_t)(-tz_off_100ns() / 600000000); memcpy(z, &bias, 4);
    u2w("Pacific Standard Time", (uint16_t *)(z + 4), 32);
    return 0;
}

/* ---------------- locale and character conversion (code page 1252 treated as Latin-1) ---------------- */
NATIVE(kernel32, GetACP, 0) { return 1252; }
NATIVE(kernel32, GetOEMCP, 0) { return 437; }
NATIVE(kernel32, IsValidCodePage, 1) { return 1; }
NATIVE(kernel32, IsValidLocale, 2) { return 1; }
NATIVE(kernel32, GetUserDefaultLCID, 0) { return 0x409; }
NATIVE(kernel32, GetUserDefaultLangID, 0) { return 0x409; }
NATIVE(kernel32, GetSystemDefaultLangID, 0) { return 0x409; }
NATIVE(kernel32, GetThreadLocale, 0) { return 0x409; }
NATIVE(kernel32, EnumSystemLocalesA, 2) { return 1; }
NATIVE(kernel32, IsDBCSLeadByteEx, 2) { return 0; }
NATIVE(kernel32, IsDBCSLeadByte, 1) { return 0; }
NATIVE(kernel32, GetCPInfo, 2) { uint8_t *c = P(a[1]); memset(c, 0, 20); c[0] = 1; c[4] = '?'; return 1; }
static const char *locale_str(uint32_t t) {
    switch (t & 0xffff) {
    case 0x1: return "0409"; case 0x3: return "ENU"; case 0x5: return "1"; case 0x7: return "USA";
    case 0xb: return "437"; case 0x1004: return "1252"; case 0x1001: return "English"; case 0x1002: return "United States";
    case 0xe: return "."; case 0xf: return ","; case 0x14: return "$"; case 0x1f: return "M/d/yyyy"; case 0x23: return "0";
    case 0x24: return "2"; case 0x25: return "0"; case 0x1003: return "h:mm:ss tt"; case 0x28: return "AM"; case 0x29: return "PM";
    case 0x4: return "English"; case 0x6: return "United States"; case 0x59: return "en"; case 0x5a: return "US";
    default: return "";
    }
}
NATIVE(kernel32, GetLocaleInfoA, 4) { const char *s = locale_str(a[1]); uint32_t n = strlen(s) + 1; if (!a[3]) return n; if (a[3] < n) { set_last_error(122); return 0; } memcpy(P(a[2]), s, n); return n; }
NATIVE(kernel32, GetLocaleInfoW, 4) { const char *s = locale_str(a[1]); uint32_t n = strlen(s) + 1; if (!a[3]) return n; if (a[3] < n) { set_last_error(122); return 0; } u2w(s, P(a[2]), n); return n; }
NATIVE(kernel32, MultiByteToWideChar, 6) {
    const uint8_t *s = P(a[2]); int32_t n = a[3]; uint16_t *d = P(a[4]); uint32_t cap = a[5];
    if (n == -1) n = strlen((const char *)s) + 1;
    if (a[0] == 65001) {                                     /* UTF-8 */
        char *tmp = malloc(n + 1); memcpy(tmp, s, n); tmp[n] = 0;
        uint16_t *w = malloc((n + 1) * 2); uint32_t k = u2w(tmp, w, n + 1);
        if (n && s[n - 1] == 0) k++;
        if (cap) { if (k > cap) { free(tmp); free(w); set_last_error(122); return 0; } memcpy(d, w, k * 2); }
        free(tmp); free(w); return k;
    }
    if (!cap) return n;
    if ((uint32_t)n > cap) { set_last_error(122); return 0; }
    for (int32_t i = 0; i < n; i++) d[i] = s[i];
    return n;
}
NATIVE(kernel32, WideCharToMultiByte, 8) {
    const uint16_t *s = P(a[2]); int32_t n = a[3]; uint8_t *d = P(a[4]); uint32_t cap = a[5];
    if (n == -1) n = wlen(s) + 1;
    if (a[0] == 65001) {
        uint16_t *tmp = malloc((n + 1) * 2); memcpy(tmp, s, n * 2); tmp[n] = 0;
        char *u = w2u(tmp); uint32_t k = strlen(u) + (n && s[n - 1] == 0 ? 1 : 0);
        if (cap) { if (k > cap) { free(tmp); free(u); set_last_error(122); return 0; } memcpy(d, u, k); }
        free(tmp); free(u); return k;
    }
    if (!cap) return n;
    if ((uint32_t)n > cap) { set_last_error(122); return 0; }
    for (int32_t i = 0; i < n; i++) d[i] = s[i] < 256 ? s[i] : '?';
    if (a[7]) *(uint32_t *)P(a[7]) = 0;
    return n;
}
static int cmp_flags(int c, uint32_t fl) { return (fl & 1) ? tolower(c) : c; }   /* NORM_IGNORECASE */
static int sgn(int v) { return v < 0 ? 1 : v > 0 ? 3 : 2; }
NATIVE(kernel32, CompareStringA, 6) {
    const uint8_t *x = P(a[2]), *y = P(a[4]); int32_t nx = a[3], ny = a[5];
    if (nx < 0) nx = strlen((const char *)x); if (ny < 0) ny = strlen((const char *)y);
    for (int32_t i = 0; i < nx && i < ny; i++) { int c = cmp_flags(x[i], a[1]) - cmp_flags(y[i], a[1]); if (c) return sgn(c); }
    return sgn(nx - ny);
}
NATIVE(kernel32, CompareStringW, 6) {
    const uint16_t *x = P(a[2]), *y = P(a[4]); int32_t nx = a[3], ny = a[5];
    if (nx < 0) nx = wlen(x); if (ny < 0) ny = wlen(y);
    for (int32_t i = 0; i < nx && i < ny; i++) { int c = cmp_flags(x[i], a[1]) - cmp_flags(y[i], a[1]); if (c) return sgn(c); }
    return sgn(nx - ny);
}
NATIVE(kernel32, LCMapStringA, 6) {
    const uint8_t *s = P(a[2]); int32_t n = a[3]; uint8_t *d = P(a[4]);
    if (n < 0) n = strlen((const char *)s) + 1;
    if (!a[5]) return n;
    for (int32_t i = 0; i < n && (uint32_t)i < a[5]; i++) d[i] = a[1] & 0x100 ? tolower(s[i]) : a[1] & 0x200 ? toupper(s[i]) : s[i];
    return n;
}
NATIVE(kernel32, LCMapStringW, 6) {
    const uint16_t *s = P(a[2]); int32_t n = a[3]; uint16_t *d = P(a[4]);
    if (n < 0) n = wlen(s) + 1;
    if (!a[5]) return n;
    for (int32_t i = 0; i < n && (uint32_t)i < a[5]; i++) d[i] = s[i] < 128 ? (a[1] & 0x100 ? tolower(s[i]) : a[1] & 0x200 ? toupper(s[i]) : s[i]) : s[i];
    return n;
}
static uint16_t ctype1(uint32_t c) {
    uint16_t r = 0;
    if (c < 256) {
        if (isupper(c)) r |= 1; if (islower(c)) r |= 2; if (isdigit(c)) r |= 4; if (isspace(c)) r |= 8;
        if (ispunct(c)) r |= 0x10; if (iscntrl(c)) r |= 0x20; if (c == ' ' || c == '\t') r |= 0x40; if (isxdigit(c)) r |= 0x80;
        if (isalpha(c)) r |= 0x100;
    } else r = 0x100;
    return r;
}
NATIVE(kernel32, GetStringTypeA, 5) {
    const uint8_t *s = P(a[2]); int32_t n = a[3]; uint16_t *o = P(a[4]);
    if (n < 0) n = strlen((const char *)s) + 1;
    for (int32_t i = 0; i < n; i++) o[i] = a[1] == 1 ? ctype1(s[i]) : 0;
    return 1;
}
NATIVE(kernel32, GetStringTypeW, 4) {
    const uint16_t *s = P(a[1]); int32_t n = a[2]; uint16_t *o = P(a[3]);
    if (n < 0) n = wlen(s) + 1;
    for (int32_t i = 0; i < n; i++) o[i] = a[0] == 1 ? ctype1(s[i]) : 0;
    return 1;
}
NATIVE(kernel32, GetDateFormatA, 6) {
    uint16_t st[8]; if (a[2]) memcpy(st, P(a[2]), 16); else { uint32_t p[1] = {A32(st)}; n_kernel32_GetLocalTime(p); }
    char t[32]; int k = snprintf(t, sizeof t, "%u/%u/%u", st[1], st[3], st[0]) + 1;
    if (!a[5]) return k; snprintf(P(a[4]), a[5], "%s", t); return k;
}
NATIVE(kernel32, GetTimeFormatA, 6) {
    uint16_t st[8]; if (a[2]) memcpy(st, P(a[2]), 16); else { uint32_t p[1] = {A32(st)}; n_kernel32_GetLocalTime(p); }
    char t[32]; int k = snprintf(t, sizeof t, "%02u:%02u:%02u", st[4], st[5], st[6]) + 1;
    if (!a[5]) return k; snprintf(P(a[4]), a[5], "%s", t); return k;
}

/* ---------------- smaller kernel32 pieces ---------------- */
NATIVE(kernel32, IsProcessorFeaturePresent, 1) {
    switch (a[0]) { case 2: case 3: case 6: case 8: case 10: case 13: return 1; default: return 0; }   /* cx8, MMX, SSE, rdtsc, SSE2, SSE3 */
}
NATIVE(kernel32, SetThreadAffinityMask, 2) { return 0xff; }
NATIVE(kernel32, SetThreadIdealProcessor, 2) { return 0; }
NATIVE(kernel32, GetNativeSystemInfo, 1) { return n_kernel32_GetSystemInfo(a); }
NATIVE(kernel32, GlobalMemoryStatusEx, 1) {
    uint32_t *m = P(a[0]); memset(m + 1, 0, 60); m[0] = 64; m[1] = 30;
    uint64_t tot = 2ull << 30, av = 1536ull << 20, virt = 2ull << 30;
    memcpy(m + 2, &tot, 8); memcpy(m + 4, &av, 8); memcpy(m + 6, &tot, 8); memcpy(m + 8, &av, 8); memcpy(m + 10, &virt, 8); memcpy(m + 12, &av, 8);
    return 1;
}
NATIVE(kernel32, lstrlenA, 1) { return a[0] ? strlen(P(a[0])) : 0; }
NATIVE(kernel32, lstrlenW, 1) { return a[0] ? wlen(P(a[0])) : 0; }
NATIVE(kernel32, lstrcpyA, 2) { strcpy(P(a[0]), P(a[1])); return a[0]; }
NATIVE(kernel32, lstrcpynA, 3) { if (a[2]) { strncpy(P(a[0]), P(a[1]), a[2] - 1); ((char *)P(a[0]))[a[2] - 1] = 0; } return a[0]; }
NATIVE(kernel32, lstrcatA, 2) { strcat(P(a[0]), P(a[1])); return a[0]; }
NATIVE(kernel32, lstrcmpA, 2) { int r = strcmp(P(a[0]), P(a[1])); return r < 0 ? 0xffffffff : r > 0; }
NATIVE(kernel32, lstrcmpiA, 2) { int r = strcasecmp(P(a[0]), P(a[1])); return r < 0 ? 0xffffffff : r > 0; }
/* Qt sends its fatal messages here when the program has no console: without them an abort() says nothing */
NATIVE(kernel32, OutputDebugStringW, 1) {
    if (!a[0] || !trace()) return 0;
    char *u = w2u(P(a[0])); if (u) { fprintf(stderr, "dbg: %s%s", u, *u && u[strlen(u) - 1] == '\n' ? "" : "\n"); free(u); }
    return 0;
}
NATIVE(kernel32, GetTickCount64, 0) { return mono_ns() / 1000000; }
NATIVE(kernel32, QueryDepthSList, 1) { return 0; }

/* ---------------- multimedia timers (winmm): one thread per timer calls the program's procedure
   (id, 0, dwUser, 0, 0), every `delay` ms when periodic, or sets/pulses an event (TIME_CALLBACK_EVENT_SET/PULSE).
   Cave Story drives its frame clock with timeSetEvent. */
typedef struct mmt { uint32_t id, delay, fn, user, flags; volatile int stop; uint8_t *teb; struct mmt *next; } mmt;
static pthread_mutex_t g_mmt_l = PTHREAD_MUTEX_INITIALIZER; static mmt *g_mmt; static uint32_t g_mmt_id;
static void *mmt_main(void *x) {
    mmt *t = x; pe2_teb = t->teb; *teb32(TEB_TID) = (uint32_t)pthread_mach_thread_np(pthread_self()); pe2_thread_attach(1);
    uint64_t next = mono_ns();
    do {
        next += (uint64_t)(t->delay ? t->delay : 1) * 1000000ull;
        for (uint64_t now; !t->stop && (now = mono_ns()) < next; ) { struct timespec d = {0, (long)(next - now)}; if (d.tv_nsec > 999999999) { d.tv_sec = d.tv_nsec / 1000000000; d.tv_nsec %= 1000000000; } nanosleep(&d, 0); }
        if (t->stop) break;
        if (t->flags & 0x30) { wobj *o = h_get(t->fn, H_EVENT); if (o) { pthread_mutex_lock(&g_wl); o->signaled = 1; wake(); pthread_mutex_unlock(&g_wl); } }
        else { uint32_t ar[5] = {t->id, 0, t->user, 0, 0}; pe2_callback(t->fn, ar, 5); }
    } while ((t->flags & 1) && !t->stop);
    return 0;   /* the record stays on the list: timeKillEvent may still name it */
}
NATIVE(winmm, timeSetEvent, 5) {
    mmt *t = calloc(1, sizeof *t); if (!t) return 0;
    t->delay = a[0]; t->fn = a[2]; t->user = a[3]; t->flags = a[4]; t->teb = pe2_new_teb(64 << 10);
    pthread_mutex_lock(&g_mmt_l); t->id = ++g_mmt_id; t->next = g_mmt; g_mmt = t; pthread_mutex_unlock(&g_mmt_l);
    pthread_t th; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setstacksize(&at, 1 << 20); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &at, mmt_main, t)) { t->stop = 1; return 0; }
    return t->id;
}
NATIVE(winmm, timeKillEvent, 1) {
    pthread_mutex_lock(&g_mmt_l); mmt *t = g_mmt; while (t && t->id != a[0]) t = t->next; if (t) t->stop = 1; pthread_mutex_unlock(&g_mmt_l);
    return t ? 0 : 97;   /* TIMERR_NOERROR / MMSYSERR_INVALPARAM; the thread ends at its next wake (never joined: the call can come from the timer's own procedure) */
}
NATIVE(winmm, timeGetDevCaps, 2) { if (a[1] < 8) return 97; uint32_t *c = P(a[0]); c[0] = 1; c[1] = 1000000; return 0; }

/* no other copy of the program is running: a named mutex it opens does not exist */
NATIVE(kernel32, OpenMutexA, 3) { set_last_error(2); return 0; }
NATIVE(kernel32, OpenMutexW, 3) { set_last_error(2); return 0; }
/* nothing is ever dropped on a window (the W forms are in the window layer, w32glue.m) */
NATIVE(shell32, DragQueryFileA, 4) { return 0; }
NATIVE(shlwapi, PathRemoveFileSpecA, 1) {
    char *s = P(a[0]), *e = strrchr(s, '\\'), *f = strrchr(s, '/'); if (f > e) e = f;
    if (!e) { int ch = *s != 0; *s = 0; return ch; }
    if (e == s || (e == s + 2 && s[1] == ':')) { if (e[1]) { e[1] = 0; return 1; } return 0; }   /* keep the root's separator */
    *e = 0; return 1;
}

/* ---- the Ex waits (alertable: queued APCs run first and the wait returns WAIT_IO_COMPLETION) and timer queues ---- */
NATIVE(kernel32, WaitForSingleObjectEx, 3) { if (a[2] && pe2_apc_run()) return 0xc0; return n_kernel32_WaitForSingleObject(a); }
NATIVE(kernel32, WaitForMultipleObjectsEx, 5) { if (a[4] && pe2_apc_run()) return 0xc0; return wait_many(a[0], P(a[1]), a[2], a[3]); }
/* CreateTimerQueueTimer: a thread per timer, as timeSetEvent does: due time, then the period (0 = once). The callback is
   WAITORTIMERCALLBACK(param, TRUE). */
static void *tq_main(void *x) {
    mmt *t = x; pe2_teb = t->teb; *teb32(TEB_TID) = (uint32_t)pthread_mach_thread_np(pthread_self()); pe2_thread_attach(1);
    uint64_t next = mono_ns() + (uint64_t)t->flags * 1000000ull;   /* flags holds the due time here */
    for (;;) {
        for (uint64_t now; !t->stop && (now = mono_ns()) < next; ) { uint64_t w = next - now; struct timespec d = {(time_t)(w / 1000000000), (long)(w % 1000000000)}; nanosleep(&d, 0); }
        if (t->stop) break;
        uint32_t ar[2] = {t->user, 1}; pe2_callback(t->fn, ar, 2);
        if (!t->delay) break;
        next += (uint64_t)t->delay * 1000000ull;
    }
    return 0;
}
NATIVE(kernel32, CreateTimerQueue, 0) { return 0x7e570001; }
NATIVE(kernel32, DeleteTimerQueue, 1) { return 1; }
NATIVE(kernel32, DeleteTimerQueueEx, 2) { return 1; }
NATIVE(kernel32, CreateTimerQueueTimer, 7) {
    mmt *t = calloc(1, sizeof *t); if (!t) { set_last_error(8); return 0; }
    t->fn = a[2]; t->user = a[3]; t->flags = a[4]; t->delay = a[5]; t->teb = pe2_new_teb(64 << 10);
    pthread_mutex_lock(&g_mmt_l); t->id = ++g_mmt_id | 0x7e000000u; t->next = g_mmt; g_mmt = t; pthread_mutex_unlock(&g_mmt_l);
    pthread_t th; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setstacksize(&at, 1 << 20); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &at, tq_main, t)) { t->stop = 1; set_last_error(8); return 0; }
    *(uint32_t *)P(a[0]) = t->id; return 1;
}
NATIVE(kernel32, ChangeTimerQueueTimer, 4) {
    pthread_mutex_lock(&g_mmt_l); mmt *t = g_mmt; while (t && t->id != a[1]) t = t->next; if (t) t->delay = a[3]; pthread_mutex_unlock(&g_mmt_l);
    return t != 0;
}
NATIVE(kernel32, DeleteTimerQueueTimer, 3) {
    pthread_mutex_lock(&g_mmt_l); mmt *t = g_mmt; while (t && t->id != a[1]) t = t->next; if (t) t->stop = 1; pthread_mutex_unlock(&g_mmt_l);
    return t != 0;
}
