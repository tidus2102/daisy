/* Windows, messages, keyboard, mouse and raw input of 64-bit programs, on Cocoa. The program's main thread is the Mac main thread. */
#include "w64.h"
#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
typedef WINAPI64 int64_t (*wndproc)(void *, uint32_t, uint64_t, int64_t);
typedef struct { void *h; uint32_t m, pad; uint64_t w; int64_t l; uint32_t t; int32_t x, y; } msg64;
typedef struct { int min, max, page, pos, track, drag; } sbar; struct gobj; struct gdc;
typedef struct w64win { uint32_t magic; NSWindow *win; wndproc proc; int lcw, lch, lcset;   /* lc*: the client size the last WM_SIZE said */ uint32_t style, ex, cs; char cls[64]; int shown; uint32_t tid; int msgonly; struct w64win *parent, *owner, *kid, *next, *lastf; int rx, ry, rw, rh; uint16_t *t16; uint64_t id; void *inst; uint8_t *xb; int nx, klass, ansi; int64_t ud; struct gobj *br; struct gobj *font; struct gdc *ownDC; int dirty, erase, ncdirty, whole, dying, clear, trk, extra, cblis; int32_t dr[4]; sbar sb[2]; int sbon[2]; void *ctl; struct hm *menu; void *subs, *subold; int gframe; /* given a title bar by w64_game_frame */ } w64win;
#define NWIN 8192
#include <wctype.h>
#include <ctype.h>
void *w64_native_fn(const char *, const char *); extern const w64_mod *w64_main; static const uint8_t *w_base(void) { return (const uint8_t *)(w64_main ? w64_main->base : 0); }
static w64win *g_w[NWIN]; static int g_nw; static msg64 g_q[4096]; static uint32_t g_qr, g_qw; static pthread_mutex_t g_m = PTHREAD_MUTEX_INITIALIZER; static int g_quit = -1; static uint8_t g_key[256], g_kreal[256], g_kalias[256]; static double g_mx, g_my; static int g_hide, g_raw; static w64win *g_focus;
static struct { int32_t dx, dy; uint32_t btn, wheel, vk, scan, up, kind; } g_rawq[256]; static uint32_t g_rawn;
#define U(n, r, ...) W64(user32, n, r, __VA_ARGS__)
#define BOTH(n, r, args, body) W64(user32, n##A, r, args) body W64(user32, n##W, r, args) body
extern int w64_plugin_mode;   /* plugwin.h */
static uint32_t g_qt[4096]; static pthread_cond_t g_qc = PTHREAD_COND_INITIALIZER; static uint32_t g_quit_t;
static uint32_t self(void) { uint8_t *t = w64_teb(); return t ? *(uint32_t *)(t + DAISY_W32_TID) : 0; }
/* Cocoa lives on the Mac main thread; the program runs on its own threads */
static void on_main(void (^b)(void)) { if (pthread_main_np()) b(); else dispatch_sync(dispatch_get_main_queue(), b); }
static void postt(uint32_t tid, w64win *w, uint32_t m, uint64_t wp, int64_t lp) { pthread_mutex_lock(&g_m); if (g_qw - g_qr < 4096) { g_qt[g_qw % 4096] = tid; msg64 *x = &g_q[g_qw++ % 4096]; x->h = w; x->m = m; x->w = wp; x->l = lp; x->t = (uint32_t)(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000); x->x = (int)g_mx; x->y = (int)g_my; } else fprintf(stderr, "user32: message queue full\n"); pthread_cond_broadcast(&g_qc); pthread_mutex_unlock(&g_m); void w64_wake(void); w64_wake(); }
static void post(w64win *w, uint32_t m, uint64_t wp, int64_t lp) { if (w && m == 0x200) { pthread_mutex_lock(&g_m); for (uint32_t i = g_qr; i != g_qw; i++) { msg64 *x = &g_q[i % 4096]; if (x->h == w && x->m == m && (i + 1 == g_qw)) { x->w = wp; x->l = lp; x->x = (int)g_mx; x->y = (int)g_my; pthread_mutex_unlock(&g_m); return; } } pthread_mutex_unlock(&g_m); } postt(w ? w->tid : self(), w, m, wp, lp); }
/* a message sent to another thread's window runs on that thread, when it next looks at its messages */
typedef struct sreq { struct sreq *next; w64win *w; uint32_t m; uint64_t wp; int64_t lp, res; int done; } sreq; static sreq *g_sr;
static void drain(void) { uint32_t me = self(); for (;;) { pthread_mutex_lock(&g_m); sreq **p = &g_sr; while (*p && (*p)->w->tid != me) p = &(*p)->next; sreq *q = *p; if (q) *p = q->next; pthread_mutex_unlock(&g_m); if (!q) return; q->res = q->w->proc ? WCALL(q->w->proc, q->w, q->m, q->wp, q->lp) : 0; pthread_mutex_lock(&g_m); q->done = 1; pthread_cond_broadcast(&g_qc); pthread_mutex_unlock(&g_m); } }
static void qwait(int ms) { struct timespec ts = {0, ms * 1000000}; pthread_cond_timedwait_relative_np(&g_qc, &g_m, &ts); }
static int64_t wsend(w64win *w, uint32_t m, uint64_t wp, int64_t lp) { if (!w || !w->proc) return 0; uint32_t me = self(); if (!w->tid || w->tid == me) return WCALL(w->proc, w, m, wp, lp); if (!me) { postt(w->tid, w, m, wp, lp); return 0; }
    sreq q = {0, w, m, wp, lp}; pthread_mutex_lock(&g_m); sreq **p = &g_sr; while (*p) p = &(*p)->next; *p = &q; pthread_cond_broadcast(&g_qc); while (!q.done) { pthread_mutex_unlock(&g_m); drain(); pthread_mutex_lock(&g_m); if (!q.done) qwait(10); } pthread_mutex_unlock(&g_m); return q.res; }
@interface W64View : NSView @end
@implementation W64View
- (BOOL)acceptsFirstResponder { return YES; }
- (BOOL)acceptsFirstMouse:(NSEvent *)e { return YES; }
- (void)keyDown:(NSEvent *)e {}
@end
@interface W64Win : NSWindow @end
@implementation W64Win
- (BOOL)canBecomeKeyWindow { return YES; }
- (BOOL)canBecomeMainWindow { return YES; }
@end
@interface W64Del : NSObject <NSWindowDelegate> { @public w64win *w; } @end
@implementation W64Del
- (BOOL)windowShouldClose:(id)s { post(w, 0x10, 0, 0);
    /* a game's window that had no close button on Windows (w64_game_frame): told to close mid-race, Road Rash let
       its window go and played on without it, so the app hid and never quit. A program still running with its
       window gone a moment later is ended; one that keeps its window open (a question first) is left to answer. */
    if (w->gframe) { NSWindow *nw = w->win; dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1500 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        if (!nw.isVisible && !nw.isMiniaturized) { fprintf(stderr, "w64: the program closed its window and kept running; it is ended\n"); fflush(stderr); _exit(0); } }); }
    return NO; }
- (void)windowDidBecomeKey:(id)n { void w64_bar(w64win *); w64_bar(w); post(w, 0x7fe0, 0, 0); }
- (void)quitw:(id)s { post(w, 0x10, 0, 0); }
- (void)windowDidResignKey:(id)n { memset(g_key, 0, 256); memset(g_kreal, 0, 256); post(w, 6, 0, 0); if (![NSApp isActive]) post(w, 0x1c, 0, 0); }
- (void)moved { NSRect c = [w->win contentRectForFrameRect:w->win.frame]; int x = c.origin.x, y = w64_screen().height - c.origin.y - c.size.height; post(w, 0x7fe1, (uint64_t)(uint32_t)x << 32 | (uint32_t)y, (int64_t)((uint64_t)(uint32_t)(int)c.size.width << 32 | (uint32_t)(int)c.size.height)); }
- (void)windowDidResize:(id)n { [self moved]; }
- (void)windowDidMove:(id)n { [self moved]; }
@end
/* Mac key code -> {virtual key, scan code}; scan bit 0x100 = extended */
static void alias_key(uint32_t vk, int down); extern void (*w64_input_tap)(int kind, int a, int b);
static const uint16_t km[128][2] = {[0]={'A',0x1e},[1]={'S',0x1f},[2]={'D',0x20},[3]={'F',0x21},[4]={'H',0x23},[5]={'G',0x22},[6]={'Z',0x2c},[7]={'X',0x2d},[8]={'C',0x2e},[9]={'V',0x2f},[11]={'B',0x30},[12]={'Q',0x10},[13]={'W',0x11},[14]={'E',0x12},[15]={'R',0x13},[16]={'Y',0x15},[17]={'T',0x14},[18]={'1',2},[19]={'2',3},[20]={'3',4},[21]={'4',5},[22]={'6',7},[23]={'5',6},[24]={0xbb,0xd},[25]={'9',0xa},[26]={'7',8},[27]={0xbd,0xc},[28]={'8',9},[29]={'0',0xb},[30]={0xdd,0x1b},[31]={'O',0x18},[32]={'U',0x16},[33]={0xdb,0x1a},[34]={'I',0x17},[35]={'P',0x19},[36]={0xd,0x1c},[37]={'L',0x26},[38]={'J',0x24},[39]={0xde,0x28},[40]={'K',0x25},[41]={0xba,0x27},[42]={0xdc,0x2b},[43]={0xbc,0x33},[44]={0xbf,0x35},[45]={'N',0x31},[46]={'M',0x32},[47]={0xbe,0x34},[48]={9,0xf},[49]={0x20,0x39},[50]={0xc0,0x29},[51]={8,0xe},[53]={0x1b,1},[54]={0x5c,0x15c},[55]={0x5b,0x15b},[56]={0xa0,0x2a},[57]={0x14,0x3a},[58]={0xa4,0x38},[59]={0xa2,0x1d},[60]={0xa1,0x36},[61]={0xa5,0x138},[62]={0xa3,0x11d},[65]={0x6e,0x53},[67]={0x6a,0x37},[69]={0x6b,0x4e},[75]={0x6f,0x135},[76]={0xd,0x11c},[78]={0x6d,0x4a},[82]={0x60,0x52},[83]={0x61,0x4f},[84]={0x62,0x50},[85]={0x63,0x51},[86]={0x64,0x4b},[87]={0x65,0x4c},[88]={0x66,0x4d},[89]={0x67,0x47},[91]={0x68,0x48},[92]={0x69,0x49},[96]={0x74,0x3f},[97]={0x75,0x40},[98]={0x76,0x41},[99]={0x72,0x3d},[100]={0x77,0x42},[101]={0x78,0x43},[103]={0x7a,0x57},[109]={0x79,0x44},[111]={0x7b,0x58},[114]={0x2d,0x152},[115]={0x24,0x147},[116]={0x21,0x149},[117]={0x2e,0x153},[118]={0x73,0x3e},[119]={0x23,0x14f},[120]={0x71,0x3c},[121]={0x22,0x151},[122]={0x70,0x3b},[123]={0x25,0x14b},[124]={0x27,0x14d},[125]={0x28,0x150},[126]={0x26,0x148}};
/* DAISY_KEYS="W=Up,X=Space,C=Enter": while the first key is held, the game also sees the second one held, in the
   keyboard state it polls (GetKeyboardState, GetAsyncKeyState, GetKeyState) and in DirectInput. Its own key messages
   stay the first key's, so typing is unchanged. Road Rash's controls (Space punch, Enter kick, Up throttle) on keys
   beside each other; a converted app sets it in its Info.plist (LSEnvironment). Names: a letter or digit, Up, Down,
   Left, Right, Space, Enter, Esc, Tab, Shift, Ctrl, Alt, Backspace, F1-F12, or a virtual-key code (0x26). */
static uint32_t key_named(const char *n, int len) {
    static const struct { const char *n; uint32_t vk; } t[] = {{"up", 0x26}, {"down", 0x28}, {"left", 0x25}, {"right", 0x27}, {"space", 0x20},
        {"enter", 0x0d}, {"return", 0x0d}, {"esc", 0x1b}, {"escape", 0x1b}, {"tab", 0x09}, {"shift", 0x10}, {"ctrl", 0x11}, {"control", 0x11},
        {"alt", 0x12}, {"backspace", 0x08}};
    if (len == 1 && isalnum((unsigned char)n[0])) return (uint32_t)toupper((unsigned char)n[0]);
    if (len > 2 && n[0] == '0' && (n[1] | 0x20) == 'x') return (uint32_t)strtoul(n, 0, 16) & 255;
    if ((n[0] | 0x20) == 'f' && len <= 3 && isdigit((unsigned char)n[1])) { int k = atoi(n + 1); if (k >= 1 && k <= 12) return 0x6f + (uint32_t)k; }
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) if ((int)strlen(t[i].n) == len && !strncasecmp(n, t[i].n, (size_t)len)) return t[i].vk;
    return 0;
}
static int alias_init(void) {
    static int done, any; if (done) return any; done = 1; const char *e = getenv("DAISY_KEYS"); if (!e) return 0;
    while (*e) { const char *c = strchr(e, ','), *q = strchr(e, '='); size_t n = c ? (size_t)(c - e) : strlen(e);
        if (q && q < e + n) { uint32_t s = key_named(e, (int)(q - e)), d = key_named(q + 1, (int)(e + n - q - 1)); if (s && d && s != d) { g_kalias[s] = (uint8_t)d; any = 1; } else fprintf(stderr, "w64: DAISY_KEYS: cannot read \"%.*s\"\n", (int)n, e); }
        e += n; if (*e == ',') e++; }
    return any;
}
static void alias_key(uint32_t vk, int down) {
    if (!alias_init()) return; vk &= 255; g_kreal[vk] = (uint8_t)down;
    uint32_t d = g_kalias[vk] ? g_kalias[vk] : vk; int held = g_kreal[d]; for (int s = 0; s < 256 && !held; s++) held = g_kalias[s] == d && g_kreal[s];
    if (d == vk && !held && !down) return;   /* a key no alias names */
    int was = g_key[d] != 0; g_key[d] = held ? 0x80 : 0;
    if (d != vk && was != held && w64_input_tap) for (int i = 0; i < 128; i++) if (km[i][0] == d) { uint32_t sc = km[i][1]; w64_input_tap(0, (int)((sc & 0xff) | (sc > 0xff ? 0x80 : 0)), held); break; }
}
static void rawpush(int kind, int dx, int dy, uint32_t btn, uint32_t wheel, uint32_t vk, uint32_t sc, int up) { if (!(g_raw & (kind ? 2 : 1))) return; uint32_t i = g_rawn++ % 256; g_rawq[i].kind = kind; g_rawq[i].dx = dx; g_rawq[i].dy = dy; g_rawq[i].btn = btn; g_rawq[i].wheel = wheel; g_rawq[i].vk = vk; g_rawq[i].scan = sc; g_rawq[i].up = up; post(g_focus, 0xff, 0, 0x1000 + i); }
/* every key, button, motion and wheel step, for a DirectInput that keeps its own state (a 32-bit program on this window
   layer, runtime/w32glue.m: TrackMania's menus read the mouse buttons through DirectInput and saw no click). kind 0 key
   (a = DirectInput key code, b = down), 1 button (a = 0 left, 1 right, 2 middle; b = down), 2 motion (a, b = dx, dy),
   3 wheel (a = delta) */
void (*w64_input_tap)(int kind, int a, int b);
static uint8_t g_code[256]; static void keyev(w64win *w, int code, int down, int rep) { uint32_t vk = km[code & 127][0], sc = km[code & 127][1]; if (!vk) return; if (w64_input_tap) w64_input_tap(0, (int)((sc & 0xff) | (sc > 0xff ? 0x80 : 0)), down); g_code[vk & 255] = code & 127; uint32_t g = vk >= 0xa0 && vk <= 0xa1 ? 0x10 : vk >= 0xa2 && vk <= 0xa3 ? 0x11 : vk >= 0xa4 && vk <= 0xa5 ? 0x12 : vk; g_key[vk] = g_key[g] = down ? 0x80 : 0; alias_key(vk, down); if (g != vk) alias_key(g, down); int sys = g == 0x12 || (g_key[0x12] && g != 0x11); rawpush(1, 0, 0, 0, 0, g, sc, !down); post(w, (sys ? 0x104 : 0x100) + !down, g, 1 | (int64_t)(sc & 0xff) << 16 | (int64_t)(sc >> 8) << 24 | (rep ? 1ll << 30 : 0) | (down ? 0 : 3ll << 30)); }
static void mouse(w64win *w, uint32_t m, int vk, int down, uint32_t rbtn, uint64_t extra) { if (vk) g_key[vk] = down ? 0x80 : 0; if (vk && w64_input_tap) w64_input_tap(1, vk == 1 ? 0 : vk == 2 ? 1 : 2, down); uint64_t k = (g_key[1] ? 1 : 0) | (g_key[2] ? 2 : 0) | (g_key[0x10] ? 4 : 0) | (g_key[0x11] ? 8 : 0) | (g_key[4] ? 16 : 0); post(w, m, k | extra, ((int64_t)(int)g_my & 0xffff) << 16 | ((int)g_mx & 0xffff)); if (rbtn) rawpush(0, 0, 0, rbtn, (uint32_t)(extra >> 16), 0, 0, 0); }
static void poschanged(w64win *w) { uint8_t b[40] = {0}; memcpy(b, &w, 8); int32_t v[5] = {w->rx, w->ry, w->rw, w->rh, 3}; memcpy(b + 16, v, 20); wsend(w, 0x47, 0, (int64_t)b); }
static w64win *of(NSWindow *n) { for (int i = 0; i < g_nw; i++) if (g_w[i] && g_w[i]->win == n) return g_w[i]; return 0; }
static int g_app; static unichar g_chars; static uint16_t g_typed[128];
/* W64_CLICK="secs:x,y secs:x,y": clicks in the window's client area, for test runs */
__attribute__((weak)) int pe2_mouse_queued(void);
static const char *g_ac_c, *g_ak_c; static double g_ac_t0, g_ak_t0; static int g_ac_new, g_ak_new;
/* W64_CTL=<file>: while the program runs, a file written there is read and removed; "click <W64_CLICK list>" or
   "keys <W64_KEYS list>" starts that list, its times counted from then (a test steps through a game as it goes) */
static void autoctl(void) {
    static const char *f; static int init; static double next; if (!init) { init = 1; f = getenv("W64_CTL"); } if (!f) return;
    double now = CFAbsoluteTimeGetCurrent(); if (now < next) return; next = now + .25;
    FILE *fp = fopen(f, "r"); if (!fp) return; static char buf[4096]; size_t n = fread(buf, 1, sizeof buf - 1, fp); fclose(fp); unlink(f); buf[n] = 0;
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == ' ')) buf[--n] = 0;
    char *b = strdup(buf);   /* kept: the list is read as it goes */
    if (!strncmp(b, "click ", 6)) { g_ac_c = b + 6; g_ac_t0 = now; g_ac_new = 1; } else if (!strncmp(b, "keys ", 5)) { g_ak_c = b + 5; g_ak_t0 = now; g_ak_new = 1; }
}
static void autoclick(void) { static int init; if (!init) { init = 1; g_ac_c = getenv("W64_CLICK"); g_ac_t0 = CFAbsoluteTimeGetCurrent(); }
    const char *c = g_ac_c; double t0 = g_ac_t0; if (!c || !*c) return;
    /* "w5:468,25": a plain window click, without the game-cursor motion below (a dialog, whose event loop is slow) */
    int win = *c == 'w', mv = *c == 'm', s, x, y, n = 0; if (sscanf(c + (win | mv), "%d:%d,%d %n", &s, &x, &y, &n) != 3) { g_ac_c = 0; return; } n += win | mv; double t = CFAbsoluteTimeGetCurrent() - t0; w64win *w = g_focus;
    /* the newest visible window: a modal dialog over a hidden frame (Max Payne's start-up box) is what a person clicks */
    for (int i = g_nw; i-- > 0;) if (g_w[i] && g_w[i]->win && g_w[i]->win.isVisible) { w = g_w[i]; break; }
    static int st; static double tn; if (g_ac_new) { g_ac_new = 0; st = 0; tn = 0; }
    if (t < s || !w || !w->win) return; if (t < tn) return;
    NSRect f = w->win.contentView.bounds; NSPoint p = {x, f.size.height - y}, g = [w->win convertPointToScreen:p]; CGPoint q = {g.x, w64_screen().height - g.y}; NSEventType ty[4] = {NSEventTypeMouseMoved, NSEventTypeMouseMoved, NSEventTypeLeftMouseDown, NSEventTypeLeftMouseUp};
    if (!st) CGWarpMouseCursorPosition(q);
    /* a game that follows DirectInput motion (Max Payne's menu cursor) gets it too, in separate frames: far up and left
       to pin its cursor in the corner, then over to (x, y) in its own pixels */
    if (w64_input_tap && st < 2 && !win) {
        /* queued in the DirectInput layer, which hands the game one pixel of it each read (kind 4), so no read is a
           big, accelerated move; the click waits for it to arrive */
        if (!st) { w64_input_tap(2, -4000, -4000); w64_input_tap(4, x, y); }
        else if (pe2_mouse_queued && pe2_mouse_queued()) { tn = t + .05; return; }
    }
    [NSApp postEvent:[NSEvent mouseEventWithType:ty[st] location:p modifierFlags:0 timestamp:0 windowNumber:w->win.windowNumber context:nil eventNumber:0 clickCount:1 pressure:1] atStart:NO];
    tn = t + .3; if (++st == (mv ? 2 : 4)) { st = 0; g_ac_c = c + n; } }   /* "m": moves there, no click (a hover) */
/* W64_KEYS="secs:key secs:key": presses and releases a key in the newest visible window, for test runs. A key is a
   Mac key code or one of the names below; "key*2.5" holds it 2.5 seconds; the events go through the queue as a person's typing does. */
static void autokeys(void) {
    static int init, st; static double tn; if (!init) { init = 1; g_ak_c = getenv("W64_KEYS"); g_ak_t0 = CFAbsoluteTimeGetCurrent(); }
    if (g_ak_new) { g_ak_new = 0; st = 0; tn = 0; }
    const char *c = g_ak_c; double t0 = g_ak_t0; if (!c || !*c) return;
    double s, hold = .15; char k[16]; int n = 0; if (sscanf(c, "%lf:%15[^ *]%n", &s, k, &n) != 2) { g_ak_c = 0; return; }
    { int m = 0; if (c[n] == '*' && sscanf(c + n + 1, "%lf%n", &hold, &m) == 1) n += 1 + m; while (c[n] == ' ') n++; }   /* key*seconds: held that long */
    double t = CFAbsoluteTimeGetCurrent() - t0; if (t < s || t < tn) return;
    w64win *w = g_focus; for (int i = g_nw; i-- > 0;) if (g_w[i] && g_w[i]->win && g_w[i]->win.isVisible) { w = g_w[i]; break; }
    if (!w || !w->win) return;
    static const struct { const char *n; uint16_t code; } names[] = {{"enter", 36}, {"esc", 53}, {"space", 49}, {"tab", 48}, {"up", 126}, {"down", 125},
        {"left", 123}, {"right", 124}, {"w", 13}, {"a", 0}, {"s", 1}, {"d", 2}, {"e", 14}, {"r", 15}, {"f1", 122}, {"f5", 96}, {"f9", 101}};
    uint16_t code = (uint16_t)atoi(k); for (size_t i = 0; i < sizeof names / sizeof *names; i++) if (!strcmp(k, names[i].n)) code = names[i].code;
    NSEvent *e = [NSEvent keyEventWithType:st ? NSEventTypeKeyUp : NSEventTypeKeyDown location:NSZeroPoint modifierFlags:0 timestamp:0 windowNumber:w->win.windowNumber
                                   context:nil characters:@"" charactersIgnoringModifiers:@"" isARepeat:NO keyCode:code];
    [NSApp postEvent:e atStart:NO];
    tn = t + (st ? .15 : hold); if (++st == 2) { st = 0; g_ak_c = c + n; }
}
/* The mouse is the game's only while it is the active app and the player has not reached for Command, as with a Mac
   game: switching away (Cmd-Tab, a click on another app) or holding Command gives the pointer back, and a click in the
   game's window takes it again. Games re-centre the pointer every frame, which otherwise froze it for the whole Mac. */
static int g_clip, g_letgo, g_cursor_hidden, g_dicap; static volatile int g_owned = 1;
/* A program's hidden cursor (ShowCursor(FALSE)) is hidden over its window's picture only: a game shown in a window
   (w64_game_frame) hid the pointer over its title bar and the whole desktop, so it could not be moved or closed.
   A pointer the game holds (ClipCursor) stays hidden wherever it is. Main thread; checked with every event batch. */
static void cursor_track(int own) {
    int in = g_clip || g_dicap; if (!in) { NSWindow *kw = NSApp.keyWindow; if (kw && of(kw)) in = NSPointInRect([NSEvent mouseLocation], [kw contentRectForFrameRect:kw.frame]); }
    int hide = own && (g_hide || g_dicap) && in; if (hide != g_cursor_hidden) { if (hide) [NSCursor hide]; else [NSCursor unhide]; g_cursor_hidden = hide; }
}
static void mouse_apply(void) {   /* main thread */
    int own = NSApp.isActive && !g_letgo; if (own != g_owned && getenv("W64_TRACE")) fprintf(stderr, "w64: mouse %s\n", own ? "taken by the game" : "given back"); g_owned = own;
    CGAssociateMouseAndMouseCursorPosition(!(own && (g_clip || g_dicap)));
    cursor_track(own);
}
/* DirectInput's mouse taken exclusively (runtime/client_misc.c Acquire): on Windows the pointer disappears and only
   the game's own cursor moves, by the motion it reads. Max Payne's menu cursor and the Mac pointer drifted apart,
   both shown. Held as a ClipCursor is: hidden, kept still, given back with Command or when the app is left. */
void w64_mouse_capture(int on) { on = on != 0; if (on == g_dicap) return; g_dicap = on; on_main(^{ mouse_apply(); }); }
static void mouse_watch(void) {   /* main thread, once */
    static int once; if (once) return; once = 1; NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserverForName:NSApplicationDidResignActiveNotification object:nil queue:nil usingBlock:^(NSNotification *n) { (void)n; mouse_apply(); }];
    [nc addObserverForName:NSApplicationDidBecomeActiveNotification object:nil queue:nil usingBlock:^(NSNotification *n) { (void)n; g_letgo = 0; mouse_apply(); }];
}
static void events(int wait) {
    @autoreleasepool { autoctl(); autoclick(); autokeys(); mouse_watch(); cursor_track(g_owned); NSEvent *e; NSDate *until = wait ? [NSDate dateWithTimeIntervalSinceNow:0.5] : nil;
    while ((e = [NSApp nextEventMatchingMask:NSEventMaskAny untilDate:until inMode:NSDefaultRunLoopMode dequeue:YES])) { until = nil; w64win *w = of(e.window); if (!w) w = g_focus; int fwd = 1;
        if (w) { NSPoint p = e.window == w->win ? e.locationInWindow : [w->win convertPointFromScreen:[NSEvent mouseLocation]]; double H = w->win.contentView.bounds.size.height;
            switch (e.type) {
            case NSEventTypeKeyDown: { int cmd = (e.modifierFlags & NSEventModifierFlagCommand) != 0, desk = w->kid || w->menu || w->owner; if (cmd && desk && e.keyCode != 12 && e.keyCode != 4) { g_key[0x11] = 0x80; keyev(w, e.keyCode, 1, e.isARepeat); keyev(w, e.keyCode, 0, 0); fwd = 0; } else if (!cmd) { keyev(w, e.keyCode, 1, e.isARepeat); g_chars = e.characters.length ? [e.characters characterAtIndex:0] : 0; if (desk && g_chars >= 32 && g_chars < 0xf700 && g_chars != 127 && !(e.modifierFlags & NSEventModifierFlagControl)) g_typed[e.keyCode & 127] = (uint16_t)g_chars; else g_typed[e.keyCode & 127] = 0; fwd = 0; } break; }
            case NSEventTypeKeyUp: keyev(w, e.keyCode, 0, 0); fwd = 0; break;
            case NSEventTypeFlagsChanged: if ((e.modifierFlags & NSEventModifierFlagCommand) && (g_clip || g_hide || g_dicap) && !g_letgo) { g_letgo = 1; mouse_apply(); }   /* Command gives the pointer back */
                { uint32_t vk = km[e.keyCode & 127][0]; if ((vk == 0x5b || vk == 0x5c) && (w->kid || w->menu || w->owner)) { int dn = (e.modifierFlags & NSEventModifierFlagCommand) != 0; g_key[0x11] = g_key[0xa2] = dn ? 0x80 : 0; post(w, dn ? 0x100 : 0x101, 0x11, 1 | 0x1dll << 16 | (dn ? 0 : 3ll << 30)); } else if (vk) {
                    /* a modifier is down as its own left or right bit of the flags says (IOKit's NX_DEVICE* masks): it was
                       flipped at each change, so an Option held as the app opened, its press never seen, read as held from
                       its release on (Max Payne's console took Enter as Alt+Enter); Caps Lock still flips at each press */
                    static const struct { uint8_t code; uint32_t m; } dm[] = {{0x38, 0x2}, {0x3C, 0x4}, {0x3B, 0x1}, {0x3E, 0x2000}, {0x3A, 0x20}, {0x3D, 0x40}, {0x37, 0x8}, {0x36, 0x10}};
                    int dn = !g_key[vk]; for (size_t i = 0; i < sizeof dm / sizeof *dm; i++) if (dm[i].code == e.keyCode) { dn = (e.modifierFlags & dm[i].m) != 0; break; }
                    if (dn != (g_key[vk] != 0)) keyev(w, e.keyCode, dn, 0); }
                break; }
            case NSEventTypeMouseMoved: case NSEventTypeLeftMouseDragged: case NSEventTypeRightMouseDragged: case NSEventTypeOtherMouseDragged: g_mx = p.x; g_my = H - p.y; { static double fx, fy; fx += e.deltaX; fy += e.deltaY; int ix = (int)fx, iy = (int)fy; fx -= ix; fy -= iy; if (ix || iy) { rawpush(0, ix, iy, 0, 0, 0, 0, 0); if (w64_input_tap) w64_input_tap(2, ix, iy); } } mouse(w, 0x200, 0, 0, 0, 0); break;
            case NSEventTypeLeftMouseDown: if (g_letgo) { g_letgo = 0; mouse_apply(); }   /* a click in the game takes it again */
                if (getenv("PE2_INPUTLOG")) fprintf(stderr, "w64: left down in window %p (ours %d) at %.0f,%.0f\n", (void *)e.window, of(e.window) != 0, p.x, H - p.y);
                g_mx = p.x; g_my = H - p.y; mouse(w, e.clickCount == 2 ? 0x203 : 0x201, 1, 1, 1, 0); break; case NSEventTypeLeftMouseUp: g_mx = p.x; g_my = H - p.y; mouse(w, 0x202, 1, 0, 2, 0); break;
            case NSEventTypeRightMouseDown: g_mx = p.x; g_my = H - p.y; mouse(w, 0x204, 2, 1, 4, 0); break; case NSEventTypeRightMouseUp: mouse(w, 0x205, 2, 0, 8, 0); break; case NSEventTypeOtherMouseDown: mouse(w, 0x207, 4, 1, 0x10, 0); break; case NSEventTypeOtherMouseUp: mouse(w, 0x208, 4, 0, 0x20, 0); break;
            case NSEventTypeScrollWheel: { int d = (int)(e.hasPreciseScrollingDeltas ? e.scrollingDeltaY * 12 : e.scrollingDeltaY * 120); g_mx = p.x; g_my = H - p.y; if (d) { mouse(w, 0x20a, 0, 0, 0x400, (uint64_t)(uint16_t)d << 16); if (w64_input_tap) w64_input_tap(3, d, 0); } break; }
            default: break; } }
        else if (getenv("PE2_INPUTLOG") && (e.type == NSEventTypeLeftMouseDown || e.type == NSEventTypeKeyDown)) fprintf(stderr, "w64: event %d with no window of ours\n", (int)e.type);
        if (fwd) [NSApp sendEvent:e]; } } }
/* Core Animation sends the main thread's layer changes to the screen when the run loop goes to sleep; this loop polls for
   events and may never sleep, so it flushes them itself. Without it a Metal layer added for a game never reached the
   screen and every frame presented into it was dropped (presentedTime 0). */
void w64_main_loop(void) { for (;;) @autoreleasepool { if (g_app) events(1); else CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.2, true); [CATransaction flush]; } }
static void plug_wait_hook(void);   /* plugwin.h */
static void pump(int wait) { drain(); if (wait) { pthread_mutex_lock(&g_m); qwait(10); pthread_mutex_unlock(&g_m); plug_wait_hook(); drain(); } }
typedef struct { w64win *w; uint64_t id; uint32_t ms, tid; uint64_t due; void *f; } tmr; static tmr g_tm[256]; static uint64_t g_tid = 1000;
static uint64_t nowms(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000; }
static int due(msg64 *o, w64win *w) { uint32_t me = self(); uint64_t t = nowms(); for (int i = 0; i < 256; i++) if (g_tm[i].ms && g_tm[i].tid == me && (!w || g_tm[i].w == w) && t >= g_tm[i].due) { g_tm[i].due = t + g_tm[i].ms; memset(o, 0, sizeof *o); o->h = g_tm[i].w; o->m = 0x113; o->w = g_tm[i].id; o->l = (int64_t)g_tm[i].f; o->t = (uint32_t)t; return 1; } return 0; }
static const char *nrw(const uint16_t *w, char *b, int n) { int i = 0; for (; w && w[i] && i < n - 1; i++) b[i] = (char)w[i]; b[i] = 0; return b; }
#define CX1 ((int)w64_screen().width)
#define CY1 ((int)w64_screen().height)
static int mine(void) { uint32_t me = self(); int r = 0; pthread_mutex_lock(&g_m); for (uint32_t i = g_qr; i != g_qw; i++) if (!g_qt[i % 4096] || g_qt[i % 4096] == me) { r = 1; break; } if (g_quit >= 0 && g_quit_t == me) r = 1; for (sreq *q = g_sr; q; q = q->next) if (q->w->tid == me) r = 1; uint64_t t = nowms(); for (int i = 0; i < 256; i++) if (g_tm[i].ms && g_tm[i].tid == me && t >= g_tm[i].due) r = 1; pthread_mutex_unlock(&g_m); return r; }
U(TranslateMessage, int, msg64 *m) { if (m->m != 0x100 || (g_key[0x11] && !(g_key[0x12]))) { if (m->m == 0x100 && g_key[0x11] && m->w >= 'A' && m->w <= 'Z') post(m->h, 0x102, m->w - 64, m->l); return m->m == 0x100; } { uint16_t ty = g_typed[g_code[m->w & 255]]; if (ty) { post(m->h, 0x102, ty, m->l); return 1; } } uint32_t k = (uint32_t)m->w; int sh = g_key[0x10] != 0; uint32_t c = k >= 'A' && k <= 'Z' ? (sh ? k : k + 32) : k >= '0' && k <= '9' ? (sh ? ")!@#$%^&*("[k - '0'] : k) : k == 0x20 || k == 8 || k == 13 || k == 27 || k == 9 ? k : 0; if (!c) { static const char *t = "\xba;:\xbb=+\xbc,<\xbd-_\xbe.>\xbf/?\xc0`~\xdb[{\xdc\\|\xdd]}\xde'\""; for (int i = 0; t[i]; i += 3) if ((uint8_t)t[i] == k) c = t[i + 1 + sh]; } if (c) post(m->h, 0x102, c, m->l); return c != 0; }
static void *w_user32_CopyImage_(void *b, int x, int y) { WINAPI64 void *(*f)(void *, uint32_t, int, int, uint32_t) = w64_native_fn("user32.dll", "CopyImage"); return f(b, 0, x, y, 0); }
static WINAPI64 void *w_user32_SetCursor(void *);
/* WH_CBT hooks. MFC's CWnd::CreateEx attaches its C++ object to the new window from HCBT_CREATEWND; when the hook
   never runs, AfxUnhookWindowCreate fails and MFC deletes the frame it just made while CreateEx still says yes
   (WinMerge then called through the freed frame's vtable). The newest hook for the thread is called; CallNextHookEx
   is the end of the chain. The 32-bit build keeps no hooks: its CREATESTRUCT is not this layout. */
#ifndef DAISY_W32
static struct { int id; void *f; uint32_t tid; uint64_t seq; } g_hk[64]; static uint64_t g_hkseq; static pthread_mutex_t g_hkm = PTHREAD_MUTEX_INITIALIZER;
static int64_t cbt(int code, uint64_t wp, int64_t lp) {
    uint32_t me = self(); WINAPI64 int64_t (*f)(int, uint64_t, int64_t) = 0; uint64_t best = 0;
    pthread_mutex_lock(&g_hkm); for (int i = 0; i < 64; i++) if (g_hk[i].f && g_hk[i].id == 5 && (!g_hk[i].tid || g_hk[i].tid == me) && g_hk[i].seq > best) { best = g_hk[i].seq; f = g_hk[i].f; } pthread_mutex_unlock(&g_hkm);
    return f ? GCALL(int64_t, f, 3, (uint64_t)(int64_t)code, wp, lp) : 0;
}
static void *kbhook_fn(void) {   /* the newest WH_KEYBOARD hook of this thread */
    uint32_t me = self(); void *f = 0; uint64_t best = 0;
    pthread_mutex_lock(&g_hkm); for (int i = 0; i < 64; i++) if (g_hk[i].f && g_hk[i].id == 2 && (!g_hk[i].tid || g_hk[i].tid == me) && g_hk[i].seq > best) { best = g_hk[i].seq; f = g_hk[i].f; } pthread_mutex_unlock(&g_hkm);
    return f;
}
static int64_t kbhook(uint64_t vk, int64_t lp) { void *f = kbhook_fn(); return f ? GCALL(int64_t, (WINAPI64 int64_t (*)(int, uint64_t, int64_t))f, 3, 0, vk, lp) : 0; }
#else
/* 32-bit: the same hook table; the call goes through the glue, which builds the 32-bit CREATESTRUCT */
static struct { int id; void *f; uint32_t tid; uint64_t seq; } g_hk[64]; static uint64_t g_hkseq; static pthread_mutex_t g_hkm = PTHREAD_MUTEX_INITIALIZER;
int64_t w32_cbtcall(void *fn, int code, void *h, uint64_t *cs);
static int64_t cbt(int code, uint64_t wp, int64_t lp) {
    uint32_t me = self(); void *f = 0; uint64_t best = 0;
    pthread_mutex_lock(&g_hkm); for (int i = 0; i < 64; i++) if (g_hk[i].f && g_hk[i].id == 5 && (!g_hk[i].tid || g_hk[i].tid == me) && g_hk[i].seq > best) { best = g_hk[i].seq; f = g_hk[i].f; } pthread_mutex_unlock(&g_hkm);
    return f ? w32_cbtcall(f, code, (void *)wp, *(uint64_t **)lp) : 0;
}
int64_t w32_hookcall(void *fn, int code, uint64_t wp, int64_t lp);
static int64_t kbhook(uint64_t vk, int64_t lp) {
    uint32_t me = self(); void *f = 0; uint64_t best = 0;
    pthread_mutex_lock(&g_hkm); for (int i = 0; i < 64; i++) if (g_hk[i].f && g_hk[i].id == 2 && (!g_hk[i].tid || g_hk[i].tid == me) && g_hk[i].seq > best) { best = g_hk[i].seq; f = g_hk[i].f; } pthread_mutex_unlock(&g_hkm);
    return f ? w32_hookcall(f, 0, vk, lp) : 0;
}
#endif
#include "win.h"
void w64_bar(w64win *w) { showbar(w); }
/* Windows activates a window when its program shows it; macOS may delay or refuse focus, and then no key event arrives */
U(PostQuitMessage, void, int c) { g_quit_t = self(); g_quit = c; }
U(GetAsyncKeyState, int16_t, int k) { pump(0); return g_key[k & 255] ? (int16_t)0x8000 : 0; }
U(GetKeyState, int16_t, int k) { return g_key[k & 255] ? (int16_t)0x8000 : 0; }
U(GetKeyboardState, int, uint8_t *o) { memcpy(o, g_key, 256); return 1; }
U(GetCursorPos, int, int32_t *p) { NSPoint m = [NSEvent mouseLocation]; p[0] = m.x; p[1] = w64_screen().height - m.y; return 1; }
U(SetCursorPos, int, int x, int y) { { static int n; if (getenv("W64_TRACE") && n++ < 3) fprintf(stderr, "w64: SetCursorPos %d,%d owned %d\n", x, y, g_owned); } if (!g_owned) return 1; CGWarpMouseCursorPosition(CGPointMake(x, y)); return 1; }
U(ShowCursor, int, int s) { static int c; c += s ? 1 : -1; int h = c < 0; if (h != g_hide) { g_hide = h; on_main(^{ mouse_apply(); }); } return c; }
U(ClipCursor, int, const int32_t *r) { int k = r != 0; if (k != g_clip) { g_clip = k; on_main(^{ mouse_apply(); }); } return 1; }
U(GetDesktopWindow, void *, void) { return &g_desk; }
/* Windows' 96-dpi defaults. Frame, border, caption and edge sizes stay 0: a DAISY window has no Windows frame
   (AdjustWindowRect adds nothing), so a program sizing its window from them gets the client size it asked for. Every
   other size was 0 too, and Qt sized its tray icon from SM_CXSMICON: a 0x0 icon, so the tray icon was never added. */
U(GetSystemMetrics, int, int i) {
    NSSize s = w64_screen();
    switch (i) {
    case 0: case 16: case 78: return s.width;                         /* screen, full-screen client, virtual screen */
    case 1: case 17: case 79: return s.height;
    case 2: case 3: case 9: case 10: case 20: case 21: return 17;      /* scroll bar width/height, thumb */
    case 11: case 12: case 13: case 14: return 32;                     /* icon, cursor */
    case 15: return 20;                                                /* menu bar */
    case 19: case 75: case 80: case 81: return 1;                      /* mouse, wheel, one monitor, same format */
    case 28: case 34: return 136; case 29: case 35: return 39;         /* minimum window */
    case 36: case 37: case 68: case 69: return 4;                      /* double-click and drag rectangles */
    case 38: case 39: return 75;                                       /* icon spacing */
    case 43: return 3;                                                 /* mouse buttons */
    case 49: case 50: return 16;                                       /* small icon */
    case 54: case 55: return 19; case 71: case 72: return 13;          /* menu bar button, menu check mark */
    case 59: return (int)s.width + 12; case 60: return (int)s.height + 12;   /* maximum tracking size */
    case 61: return s.width; case 62: return s.height;                 /* maximized */
    case 83: case 84: return 1;                                        /* focus border */
    default: return 0;
    }
}
U(RegisterRawInputDevices, int, const uint8_t *d, uint32_t n, uint32_t sz) { for (uint32_t i = 0; i < n; i++, d += sz) { uint16_t u = *(uint16_t *)(d + 2); uint32_t rm = *(uint32_t *)(d + 4) & 1; int b = u == 2 ? 1 : u == 6 ? 2 : 0; if (rm) g_raw &= ~b; else g_raw |= b; } return 1; }
U(GetRawInputData, uint32_t, uint64_t h, uint32_t cmd, uint8_t *o, uint32_t *n, uint32_t hs) { uint32_t i = (uint32_t)(h - 0x1000) & 255, k = g_rawq[i].kind, need = cmd == 0x10000005 ? 24 : k ? 40 : 48; if (!o) { *n = need; return 0; } if (*n < need) return ~0u; memset(o, 0, need); uint32_t hd[2] = {k ? 1 : 0, k ? 40 : 48}; memcpy(o, hd, 8); o[8] = 1; if (need == 24) return 24;
    if (k) { uint16_t v[4] = {g_rawq[i].scan & 0xff, (g_rawq[i].up ? 1 : 0) | (g_rawq[i].scan >> 8 ? 2 : 0), 0, g_rawq[i].vk}; memcpy(o + 24, v, 8); uint32_t m = g_rawq[i].up ? 0x101 : 0x100; memcpy(o + 32, &m, 4); } else { uint16_t f[2] = {g_rawq[i].btn, g_rawq[i].wheel}; memcpy(o + 28, f, 4); memcpy(o + 36, &g_rawq[i].dx, 4); memcpy(o + 40, &g_rawq[i].dy, 4); } return need; }
/* ---- second group: displays, properties, cursors, clipboard, timers */
U(EnumDisplayMonitors, int, void *dc, void *clip, WINAPI64 int (*f)(void *, void *, int32_t *, int64_t), int64_t l) { int32_t r[4] = {0, 0, CX1, CY1}; return GCALL(int, f, 4, (void *)0x77, (void *)0, W32_LOW(r, 16), l); }
static void minfo(uint8_t *o, int wide) { int32_t r[4] = {0, 0, CX1, CY1}; memcpy(o + 4, r, 16); memcpy(o + 20, r, 16); uint32_t one = 1; memcpy(o + 36, &one, 4); uint32_t n; memcpy(&n, o, 4); if (wide && n >= 104) { const char *s = "\\\\.\\DISPLAY1"; uint16_t *d = (uint16_t *)(o + 40); while ((*d++ = *s++)) ; } else if (!wide && n >= 72) strcpy((char *)o + 40, "\\\\.\\DISPLAY1"); }
U(GetMonitorInfoW, int, void *m, uint8_t *o) { minfo(o, 1); return 1; }
U(GetMonitorInfoA, int, void *m, uint8_t *o) { minfo(o, 0); return 1; }
U(MonitorFromWindow, void *, void *w, uint32_t f) { return (void *)0x77; }
U(MonitorFromPoint, void *, uint64_t p, uint32_t f) { return (void *)0x77; }
U(MonitorFromRect, void *, void *r, uint32_t f) { return (void *)0x77; }
U(EnumDisplayDevicesW, int, const void *d, uint32_t i, uint8_t *o, uint32_t f) { if (i) return 0; memset(o + 4, 0, 836); const char *s = "\\\\.\\DISPLAY1"; for (int k = 0; s[k]; k++) ((uint16_t *)(o + 4))[k] = s[k]; s = "Mac display"; for (int k = 0; s[k]; k++) ((uint16_t *)(o + 68))[k] = s[k]; uint32_t st = 5; memcpy(o + 324, &st, 4); return 1; }
static int devmode(uint32_t i, uint8_t *o) { static const int m[][2] = {{0, 0}, {640, 480}, {800, 600}, {1024, 768}, {1280, 720}, {1280, 1024}, {1600, 900}, {1920, 1080}}; int w = CX1, h = CY1; if (i < 0xfffffffe && i) { if (i > 7) return 0; w = m[i][0]; h = m[i][1]; } memset(o, 0, 220); uint16_t z = 220; memcpy(o + 68, &z, 2); uint32_t fl = 0x5c0000; memcpy(o + 72, &fl, 4); uint32_t v[5] = {32, (uint32_t)w, (uint32_t)h, 0, 60}; memcpy(o + 168, v, 20); return 1; }
U(EnumDisplaySettingsW, int, const void *d, uint32_t i, uint8_t *o) { return devmode(i, o); }
U(EnumDisplaySettingsExW, int, const void *d, uint32_t i, uint8_t *o, uint32_t f) { return devmode(i, o); }
U(ChangeDisplaySettingsExW, int, const void *d, void *m, void *w, uint32_t f, void *l) { return 0; }
#if DAISY_W32   /* 32-bit programs with a window: the A forms (64-bit programs get them from gap.c). A mode change always
                  "succeeds": the game runs in a window or fills the screen as it is */
U(ChangeDisplaySettingsA, int, void *m, uint32_t f) { return 0; }
U(ChangeDisplaySettingsExA, int, const char *d, void *m, void *w, uint32_t f, void *l) { return 0; }
U(EnumDisplaySettingsA, int, const char *d, uint32_t i, uint8_t *m) {
    uint8_t w[220] = {0}; *(uint16_t *)(w + 68) = 220; if (!devmode(i, w)) return 0;
    for (int k = 0; k < 32; k++) m[k] = (uint8_t)((uint16_t *)w)[k]; memcpy(m + 32, w + 64, 38);
    for (int k = 0; k < 32; k++) m[70 + k] = (uint8_t)((uint16_t *)(w + 102))[k]; memcpy(m + 102, w + 166, 54); *(uint16_t *)(m + 36) = 156; return 1; }
#endif
/* window properties: an atom (a value below 0x10000, as VCL programs use) is named "#<atom>"; the table grows as
   needed (a program with many windows set more than the 64 it used to hold) */
typedef struct { void *w; char n[48]; void *v; } wprop; static wprop *g_prop; static int g_nprop, g_cprop; static pthread_mutex_t g_pm = PTHREAD_MUTEX_INITIALIZER;
static void propname(const uint16_t *n, char *b) { if ((uintptr_t)n < 0x10000) snprintf(b, 48, "#%u", (unsigned)(uintptr_t)n); else nrw(n, b, 48); }
static int propfind(void *w, const char *b) { for (int i = 0; i < g_nprop; i++) if (g_prop[i].w == w && !strcmp(g_prop[i].n, b)) return i; return -1; }
U(SetPropW, int, void *w, const uint16_t *n, void *v) { char b[48]; propname(n, b); pthread_mutex_lock(&g_pm); int i = propfind(w, b);
    if (i < 0) { for (i = 0; i < g_nprop && g_prop[i].w; i++) {} if (i == g_nprop) { if (g_nprop == g_cprop) { int c = g_cprop ? 2 * g_cprop : 256; wprop *q = realloc(g_prop, c * sizeof *q); if (!q) { pthread_mutex_unlock(&g_pm); return 0; } g_prop = q; g_cprop = c; } g_nprop++; } g_prop[i].w = w; strcpy(g_prop[i].n, b); }
    g_prop[i].v = v; pthread_mutex_unlock(&g_pm); return 1; }
U(GetPropW, void *, void *w, const uint16_t *n) { char b[48]; propname(n, b); pthread_mutex_lock(&g_pm); int i = propfind(w, b); void *v = i < 0 ? 0 : g_prop[i].v; pthread_mutex_unlock(&g_pm); return v; }
U(RemovePropW, void *, void *w, const uint16_t *n) { char b[48]; propname(n, b); pthread_mutex_lock(&g_pm); int i = propfind(w, b); void *v = 0; if (i >= 0) { g_prop[i].w = 0; v = g_prop[i].v; } pthread_mutex_unlock(&g_pm); return v; }
U(MapVirtualKeyW, uint32_t, uint32_t c, uint32_t t) { for (int i = 0; i < 128; i++) { if (t == 0 && km[i][0] == c) return km[i][1] & 0xff; if ((t == 1 || t == 3) && (km[i][1] & 0xff) == c && !(km[i][1] >> 8)) return km[i][0]; } return t == 2 ? c : 0; }
U(GetKeyboardLayout, void *, uint32_t t) { return (void *)0x4090409; }
U(ToUnicode, int, uint32_t k, uint32_t s, void *st, uint16_t *o, int n, uint32_t f) { if (n < 1) return 0; if (k >= 'A' && k <= 'Z') o[0] = k + 32; else if (k >= '0' && k <= '9') o[0] = k; else { o[0] = 0; return 0; } return 1; }
static void lfont(uint8_t *l) { memset(l, 0, 92); int32_t v[5] = {-12, 0, 0, 0, 400}; memcpy(l, v, 20); l[27] = 0x22; static const char a[] = "Arial"; for (int i = 0; i < 5; i++) l[28 + 2 * i] = a[i]; }
U(SystemParametersInfoW, int, uint32_t a, uint32_t b, uint8_t *p, uint32_t f) { if (!p) return 0; int32_t w = w64_screen().width, h = w64_screen().height; switch (a) { case 0x30: { int32_t r[4] = {0, 25, w, h}; memcpy(p, r, 16); return 1; } case 0x1f: lfont(p); return 1; case 0x29: { int32_t v[6] = {504, 1, 17, 17, 36, 22}; uint32_t n; memcpy(&n, p, 4); if (n < 500) return 0; memset(p + 4, 0, n - 4); memcpy(p + 4, v + 1, 20); int32_t sm[2] = {22, 22}; memcpy(p + 116, sm, 8); memcpy(p + 216, sm, 8); lfont(p + 24); lfont(p + 124); lfont(p + 224); lfont(p + 316); lfont(p + 408); return 1; } case 0x68: { uint32_t v = 3; memcpy(p, &v, 4); return 1; } case 0x46: case 0x42: return 0; } return 0; }
static uint32_t regmsg(const char *n) { static char *t[512]; static int k; pthread_mutex_lock(&g_m); int i = 0; for (; i < k; i++) if (!strcmp(t[i], n)) break; if (i == k && k < 512) t[k++] = strdup(n); pthread_mutex_unlock(&g_m); return 0xc100 + i; }
U(RegisterWindowMessageA, uint32_t, const char *n) { return regmsg(n); }
U(RegisterWindowMessageW, uint32_t, const uint16_t *n) { char b[256]; return regmsg(nrw(n, b, 256)); }
U(GetCaretBlinkTime, uint32_t, void) { return 530; }
U(GetKeyboardLayoutList, int, int n, void **o) { if (n > 0) o[0] = (void *)0x04090409; return 1; }
#define NON(n) U(n, uint64_t, void) { return 0; }
#define YES1(n) U(n, uint64_t, void) { return 1; }
 NON(SetClipboardViewer) NON(ChangeClipboardChain)                NON(IsHungAppWindow) NON(IsTouchWindow) NON(RegisterTouchWindow) NON(UnregisterTouchWindow) NON(GetTouchInputInfo) NON(CloseTouchInputHandle) NON(RegisterPowerSettingNotification) NON(UnregisterPowerSettingNotification)  NON(GetCursorInfo)   NON(FindWindowA)   NON(ToAscii) 
     YES1(ChangeWindowMessageFilterEx) YES1(CreateCursor)
void *w64_native_fn(const char *, const char *);
U(SystemParametersInfoA, int, uint32_t a, uint32_t b, void *p, uint32_t f) { WINAPI64 int (*g)(uint32_t, uint32_t, void *, uint32_t) = (void *)w64_native_fn("USER32.dll", "SystemParametersInfoW"); return g && a != 0x29 && a != 0x73 && a != 0x1f ? g(a, b, p, f) : 0; }
U(RegisterDeviceNotificationW, void *, void *w, void *f, uint32_t n) { return (void *)1; }
U(UnregisterDeviceNotification, int, void *h) { return 1; }
U(GetWindowThreadProcessId, uint32_t, w64win *w, uint32_t *p) { if (p) *p = getpid(); return w ? w->tid : 0; }
U(AttachThreadInput, int, uint32_t a, uint32_t b, int c) { return 1; }
U(GetMessageTime, int, void) { return (int)(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000); }
U(GetMessageExtraInfo, int64_t, void) { return 0; }
U(GetDoubleClickTime, uint32_t, void) { return 500; }
U(GetClipboardSequenceNumber, uint32_t, void) { return (uint32_t)[NSPasteboard generalPasteboard].changeCount; }
U(SetTimer, uint64_t, w64win *w, uint64_t i, uint32_t ms, void *f) { pthread_mutex_lock(&g_m); int k = -1; for (int j = 0; j < 256; j++) { if (g_tm[j].ms && w && g_tm[j].w == w && g_tm[j].id == i) { k = j; break; } if (!g_tm[j].ms && k < 0) k = j; } if (k < 0) { pthread_mutex_unlock(&g_m); return 0; } if (!w) i = ++g_tid; if (ms < 10) ms = 10; g_tm[k].w = w; g_tm[k].id = i; g_tm[k].tid = w ? w->tid : self(); g_tm[k].f = f; g_tm[k].due = nowms() + ms; g_tm[k].ms = ms; pthread_mutex_unlock(&g_m); return i ? i : 1; }
/* Qt's window timers (Qt 6 imports it directly): answering 0 left every QTimer unarmed, so Audacity's start-up
   waited in an idle event loop. The tolerance only lets Windows batch wakeups; a plain timer keeps the period. */
U(SetCoalescableTimer, uint64_t, w64win *w, uint64_t i, uint32_t ms, void *f, uint32_t tol) { return w_user32_SetTimer(w, i, ms, f); }
U(KillTimer, int, w64win *w, uint64_t i) { pthread_mutex_lock(&g_m); int n = 0; for (int j = 0; j < 256; j++) if (g_tm[j].ms && g_tm[j].w == w && g_tm[j].id == i) { g_tm[j].ms = 0; n = 1; } pthread_mutex_unlock(&g_m); return n; }
U(GetClipCursor, int, int32_t *r) { r[0] = r[1] = 0; r[2] = CX1; r[3] = CY1; return 1; }
U(PtInRect, int, const int32_t *r, uint64_t p) { int x = (int)p, y = (int)(p >> 32); return x >= r[0] && x < r[2] && y >= r[1] && y < r[3]; }
U(IntersectRect, int, int32_t *o, const int32_t *a, const int32_t *b) { o[0] = a[0] > b[0] ? a[0] : b[0]; o[1] = a[1] > b[1] ? a[1] : b[1]; o[2] = a[2] < b[2] ? a[2] : b[2]; o[3] = a[3] < b[3] ? a[3] : b[3]; return o[0] < o[2] && o[1] < o[3]; }
U(SetWindowsHookExW, void *, int i, void *f, void *m, uint32_t t) {
    (void)m; if ((i != 5 && i != 2) || !f) return (void *)1;   /* WH_CBT and WH_KEYBOARD are kept; others are accepted and never called */
    pthread_mutex_lock(&g_hkm); void *h = (void *)1; for (int k = 0; k < 64; k++) if (!g_hk[k].f) { g_hk[k].id = i; g_hk[k].f = f; g_hk[k].tid = t; g_hk[k].seq = ++g_hkseq; h = (void *)(uintptr_t)(0x4b00 + k); break; } pthread_mutex_unlock(&g_hkm);
    return h;
}
/* MFC42 (Max Payne) hooks with the A form: the same hooks */
U(SetWindowsHookExA, void *, int i, void *f, void *m, uint32_t t) { return w_user32_SetWindowsHookExW(i, f, m, t); }
U(UnhookWindowsHookEx, int, void *h) { uintptr_t k = (uintptr_t)h - 0x4b00; if (k < 64) { pthread_mutex_lock(&g_hkm); g_hk[k].f = 0; pthread_mutex_unlock(&g_hkm); } return 1; }
U(CallNextHookEx, int64_t, void *h, int c, uint64_t w, int64_t l) { return 0; }
U(GetRawInputDeviceList, uint32_t, void *l, uint32_t *n, uint32_t s) { *n = 0; return 0; }
U(DestroyCursor, int, void *i) { return 1; }
U(SetLayeredWindowAttributes, int, w64win *w, uint32_t c, uint8_t a, uint32_t f) { if (f & 2) on_main(^{ w->win.alphaValue = a / 255.0; }); return 1; }
/* A layered window's whole picture handed over at once (Qt: translucent windows and tool tips; Qt refuses to start
   when user32 lacks it). The position and size are applied, the source picture is copied into the window, and the
   blend's constant alpha becomes the window's. */
U(UpdateLayeredWindow, int, w64win *w, void *dst, const int32_t *pt, const int32_t *sz, void *srcdc, const int32_t *spt, uint32_t key, const uint8_t *blend, uint32_t f) {
    if (!w) return 0;
    if (pt || sz) w_user32_SetWindowPos(w, 0, pt ? pt[0] : 0, pt ? pt[1] : 0, sz ? sz[0] : 0, sz ? sz[1] : 0, 0x14 | (pt ? 0 : 2) | (sz ? 0 : 1));
    if (srcdc && sz) {
        void *dc = w_user32_GetDC(w);
        WINAPI64 int (*blt)(void *, int, int, int, int, void *, int, int, uint32_t) = (WINAPI64 int (*)(void *, int, int, int, int, void *, int, int, uint32_t))w64_native_fn("gdi32.dll", "BitBlt");
        if (dc && blt) blt(dc, 0, 0, sz[0], sz[1], srcdc, spt ? spt[0] : 0, spt ? spt[1] : 0, 0xcc0020);
        if (dc) w_user32_ReleaseDC(w, dc);
    }
    if (blend && (f & 2) == 0) { uint8_t al = blend[2]; on_main(^{ w->win.alphaValue = al / 255.0; }); }
    return 1;
}
/* UPDATELAYEREDWINDOWINFO: cbSize, hdcDst, pptDst, psize, hdcSrc, pptSrc, crKey, pblend, dwFlags, prcDirty (Qt splash screens) */
U(UpdateLayeredWindowIndirect, int, w64win *w, const uint8_t *i) {
    if (!i) return 0;
#define F(o, T) (*(T const *)(i + (o)))
    return w_user32_UpdateLayeredWindow(w, F(8, void *), F(16, const int32_t *), F(24, const int32_t *), F(32, void *), F(40, const int32_t *), F(48, uint32_t), F(56, const uint8_t *), F(64, uint32_t) & ~4u);
#undef F
}
U(SetWindowRgn, int, void *w, void *r, int d) { return 1; }
U(FlashWindowEx, int, void *i) { return 0; }
static uint32_t msgwait(uint32_t n, void **h, int all, uint32_t ms) { void *w64_native_fn(const char *, const char *); WINAPI64 uint32_t (*wf)(uint32_t, void **, int, uint32_t) = w64_native_fn("KERNEL32.dll", "WaitForMultipleObjects"); uint64_t t = ms == ~0u ? ~0ull : nowms() + ms; for (;;) { if (mine()) return n; if (n) { uint32_t r = wf(n, h, all, 5); if (r != 258) return r; } else { pthread_mutex_lock(&g_m); qwait(5); pthread_mutex_unlock(&g_m); } plug_wait_hook(); if (nowms() >= t) return mine() ? n : 258; } }
U(MsgWaitForMultipleObjects, uint32_t, uint32_t n, void **h, int a, uint32_t ms, uint32_t m) { return msgwait(n, h, a, ms); }
U(MsgWaitForMultipleObjectsEx, uint32_t, uint32_t n, void **h, uint32_t ms, uint32_t m, uint32_t f) { return msgwait(n, h, f & 1, ms); }
U(GetQueueStatus, uint32_t, uint32_t f) { return mine() ? f << 16 | f : 0; }
U(PostThreadMessageW, int, uint32_t t, uint32_t m, uint64_t a, int64_t b) { postt(t, 0, m, a, b); return 1; }
U(PostThreadMessageA, int, uint32_t t, uint32_t m, uint64_t a, int64_t b) { postt(t, 0, m, a, b); return 1; }
U(IsWindowUnicode, int, void *w) { return 1; }
U(SetCursorA, int, void *c) { return 0; }

U(GetWindowPlacement, int, w64win *w, uint8_t *o) { memset(o + 4, 0, 40); o[8] = 1; int32_t q[4]; w_user32_GetWindowRect(w, q); memcpy(o + 28, q, 16); return 1; }
U(SetWindowPlacement, int, w64win *w, const uint8_t *p) { int32_t sc, q[4]; memcpy(&sc, p + 8, 4); memcpy(q, p + 28, 16); if (q[2] > q[0] && q[3] > q[1]) w_user32_SetWindowPos(w, 0, q[0], q[1], q[2] - q[0], q[3] - q[1], 4); w_user32_ShowWindow(w, sc); return 1; }
U(SetRect, int, int32_t *r, int a, int b, int c, int d) { r[0] = a; r[1] = b; r[2] = c; r[3] = d; return 1; }
U(SetRectEmpty, int, int32_t *r) { memset(r, 0, 16); return 1; }
U(IsRectEmpty, int, const int32_t *r) { return r[2] <= r[0] || r[3] <= r[1]; }
U(SetProcessDPIAware, int, void) { return 1; }
U(GetDpiForWindow, uint32_t, void *w) { return 96; }
U(GetDpiForSystem, uint32_t, void) { return 96; }
U(MapVirtualKeyA, uint32_t, uint32_t c, uint32_t t) { return w_user32_MapVirtualKeyW(c, t); }
U(MessageBeep, int, uint32_t t) { return 1; }
#include "mdi.h"

/* ---- the screen as a picture. A BitBlt from the screen DC (GetDC(NULL), the desktop window) copies what is on the
   display, in Windows screen coordinates (points, top-left origin): Qt's QScreen::grabWindow, so Flameshot and every
   screenshot or colour-picker tool, read it this way and got nothing. ScreenCaptureKit is found at run time (macOS 14
   has the one-shot capture; 13 falls back to CGDisplayCreateImage), so nothing more is linked. macOS asks the user
   for Screen Recording permission the first time; without it the picture holds only the desktop background. */
#include <dlfcn.h>
@protocol W64SCContent - (NSArray *)displays; @end
@protocol W64SCDisplay - (uint32_t)displayID; @end
@protocol W64SCFilter - (id)initWithDisplay:(id)d excludingWindows:(NSArray *)w; @end
@protocol W64SCConfig - (void)setWidth:(size_t)w; - (void)setHeight:(size_t)h; - (void)setShowsCursor:(BOOL)b; @end
@protocol W64SCShots + (void)captureImageWithFilter:(id)f configuration:(id)c completionHandler:(void (^)(CGImageRef, NSError *))h; @end
@protocol W64SCList + (void)getShareableContentWithCompletionHandler:(void (^)(id, NSError *))h; @end
static CGImageRef screen_image(int W, int H) {
    __block CGImageRef img = 0;
    Class mgr = NSClassFromString(@"SCScreenshotManager");
    if (!mgr) { dlopen("/System/Library/Frameworks/ScreenCaptureKit.framework/ScreenCaptureKit", RTLD_LAZY); mgr = NSClassFromString(@"SCScreenshotManager"); }
    Class list = NSClassFromString(@"SCShareableContent");
    if (mgr && list) {
        dispatch_semaphore_t sem = dispatch_semaphore_create(0); __block id disp = nil; uint32_t main = CGMainDisplayID();
        [(Class<W64SCList>)list getShareableContentWithCompletionHandler:^(id c, NSError *e) {
            for (id d in [(id<W64SCContent>)c displays]) if (!disp || [(id<W64SCDisplay>)d displayID] == main) disp = d;
            [disp retain]; dispatch_semaphore_signal(sem); }];
        if (!dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC)) && disp) {
            id f = [(id<W64SCFilter>)[NSClassFromString(@"SCContentFilter") alloc] initWithDisplay:disp excludingWindows:@[]];
            id cf = [NSClassFromString(@"SCStreamConfiguration") new];
            [(id<W64SCConfig>)cf setWidth:(size_t)W]; [(id<W64SCConfig>)cf setHeight:(size_t)H]; [(id<W64SCConfig>)cf setShowsCursor:NO];
            [(Class<W64SCShots>)mgr captureImageWithFilter:f configuration:cf completionHandler:^(CGImageRef i, NSError *e) { if (i) img = CGImageRetain(i); dispatch_semaphore_signal(sem); }];
            dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC));
            [f release]; [cf release];
        }
        [disp release]; dispatch_release(sem);
    }
    if (!img) { CGImageRef (*cdi)(uint32_t) = (CGImageRef (*)(uint32_t))dlsym(RTLD_DEFAULT, "CGDisplayCreateImage"); if (cdi) img = cdi(CGMainDisplayID()); }
    return img;
}
/* one picture serves the BitBlts of one grab (a program copies the screen in pieces); 150 ms later it is taken again */
int w64_screen_pixels(uint32_t **px, int *W, int *H) {
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER; static uint32_t *buf; static int bw, bh; static uint64_t at;
    NSSize sz = w64_screen(); int w = (int)sz.width, h = (int)sz.height; if (w <= 0 || h <= 0) return 0;
    pthread_mutex_lock(&mu);
    uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    if (!buf || bw != w || bh != h || now - at > 150000000ull) {
        CGImageRef img = screen_image(w, h);
        if (!img) { pthread_mutex_unlock(&mu); return 0; }
        if (bw != w || bh != h) { free(buf); buf = calloc((size_t)w * h, 4); bw = w; bh = h; }
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef cx = CGBitmapContextCreate(buf, w, h, 8, (size_t)w * 4, cs, kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little);
        if (cx) { CGContextDrawImage(cx, CGRectMake(0, 0, w, h), img); CGContextRelease(cx); }
        CGColorSpaceRelease(cs); CGImageRelease(img);
        for (size_t i = 0; i < (size_t)w * h; i++) buf[i] |= 0xff000000u;
        at = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    }
    *px = buf; *W = bw; *H = bh; pthread_mutex_unlock(&mu); return 1;
}

#ifndef DAISY_W32
/* ---- notification-area ("tray") icons become menu-bar items. A tray-only program (Flameshot, sync and clipboard
   tools) had no way in at all: Shell_NotifyIcon answered yes and showed nothing. A click is sent back to the
   program's window as the callback message it asked for, in the form its NIM_SETVERSION chose (version 4: the event
   in lParam's low word, the icon id in its high word, the pointer position in wParam; older: id in wParam, the
   mouse message in lParam), so the program opens its own menu or window as it does on Windows. */
@interface W64Tray : NSObject { @public w64win *w; uint32_t uid, msg, ver; NSStatusItem *si; } @end
@implementation W64Tray
- (void)post:(uint32_t)ev at:(const int32_t *)p {
    if (!W(w) || !msg) return;
    if (ver >= 4) w_user32_PostMessageW(w, msg, (uint64_t)(uint16_t)p[0] | (uint64_t)(uint16_t)p[1] << 16, (int64_t)(ev | uid << 16));
    else w_user32_PostMessageW(w, msg, uid, ev);
}
- (void)click:(id)sender {
    NSEvent *e = NSApp.currentEvent; int32_t p[2]; w_user32_GetCursorPos(p);
    int right = e.type == NSEventTypeRightMouseUp || e.type == NSEventTypeRightMouseDown || (e.modifierFlags & NSEventModifierFlagControl);
    if (right) { [self post:0x204 at:p]; [self post:0x205 at:p]; if (ver >= 3) [self post:0x7B at:p]; }   /* R down, R up, WM_CONTEXTMENU */
    else { [self post:0x201 at:p]; [self post:0x202 at:p]; if (ver >= 4) [self post:0x400 at:p]; }        /* L down, L up, NIN_SELECT */
}
@end
static W64Tray *g_tray[32];
static NSImage *tray_img(gobj *ic) {
    if ((uint64_t)ic <= 0x10000 || (uint64_t)ic >= 0xffff800000000000ull || ic->kind != 8 || !ic->px || ic->w <= 0 || ic->h <= 0) return nil;
    int w = ic->w, h = ic->h;
    NSBitmapImageRep *r = [[NSBitmapImageRep alloc] initWithBitmapDataPlanes:0 pixelsWide:w pixelsHigh:h bitsPerSample:8 samplesPerPixel:4 hasAlpha:YES isPlanar:NO colorSpaceName:NSDeviceRGBColorSpace bytesPerRow:w * 4 bitsPerPixel:32];
    uint8_t *d = r.bitmapData; for (int i = 0; i < w * h; i++) { uint32_t v = ic->px[i]; d[4*i] = v >> 16; d[4*i+1] = v >> 8; d[4*i+2] = v; d[4*i+3] = v >> 24; }
    NSImage *im = [[NSImage alloc] initWithSize:NSMakeSize(18, 18)]; [im addRepresentation:r]; return im;
}
W64(shell32, Shell_NotifyIconW, int, uint32_t m, const uint8_t *d) {
    if (!d) return 0;
    uint32_t cb, uid, fl, cbm; w64win *w; gobj *ic; memcpy(&cb, d, 4); memcpy(&w, d + 8, 8); memcpy(&uid, d + 16, 4); memcpy(&fl, d + 20, 4); memcpy(&cbm, d + 24, 4); memcpy(&ic, d + 32, 8);
    if (getenv("W64_TRACE")) fprintf(stderr, "w64: Shell_NotifyIcon %u id %u flags %#x icon %p\n", m, uid, fl, (void *)ic);
    __block int ok = 0;
    on_main(^{
        int k = -1, fr = -1;
        for (int i = 0; i < 32; i++) { if (g_tray[i] && g_tray[i]->w == w && g_tray[i]->uid == uid) k = i; if (!g_tray[i] && fr < 0) fr = i; }
        if (m == 0 && k < 0) {                                         /* NIM_ADD */
            if (fr < 0) return;
            W64Tray *t = [W64Tray new]; t->w = w; t->uid = uid; t->si = [[[NSStatusBar systemStatusBar] statusItemWithLength:NSSquareStatusItemLength] retain];   /* the bar does not keep it */
            t->si.button.target = t; t->si.button.action = @selector(click:); [t->si.button sendActionOn:NSEventMaskLeftMouseUp | NSEventMaskRightMouseUp];
            t->si.button.imageScaling = NSImageScaleProportionallyUpOrDown; g_tray[fr] = t; k = fr;
        } else if (m == 0) return;                                     /* already there: Windows refuses a second add */
        if (k < 0) return;
        W64Tray *t = g_tray[k];
        if (m == 2) { [[NSStatusBar systemStatusBar] removeStatusItem:t->si]; [t->si release]; [t release]; g_tray[k] = nil; ok = 1; return; }   /* NIM_DELETE */
        if (m == 4) { uint32_t v = 0; if (cb > 820) memcpy(&v, d + 816, 4); t->ver = v; ok = 1; return; }          /* NIM_SETVERSION */
        if (m == 3) { ok = 1; return; }                                /* NIM_SETFOCUS */
        if (fl & 1) t->msg = cbm;                                      /* NIF_MESSAGE */
        if (fl & 2) { NSImage *im = tray_img(ic); if (im) t->si.button.image = im; else if (!t->si.button.image) t->si.button.title = @"●"; }   /* NIF_ICON */
        if (fl & 4) { uint16_t tip[129]; memcpy(tip, d + 40, 256); tip[128] = 0; int n = 0; while (n < 128 && tip[n]) n++; t->si.button.toolTip = [NSString stringWithCharacters:tip length:n]; }
        if (fl & 8) { uint32_t st, sm; memcpy(&st, d + 296, 4); memcpy(&sm, d + 300, 4); if (sm & 1) t->si.visible = !(st & 1); }   /* NIS_HIDDEN */
        ok = 1;
    });
    return ok;
}
#endif

