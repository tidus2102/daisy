/* user32 on Cocoa: windows, the message queue, keyboard/mouse translation, cursor, display modes. The game's main
   thread is the process main thread, so Cocoa runs on it directly; events are pumped inside PeekMessage. */
#import <Cocoa/Cocoa.h>
#import <QuartzCore/CAMetalLayer.h>
#import <Metal/Metal.h>
#include "pe2.h"
#include "input.h"
#include <stdio.h>

uint8_t pe2_dik[256], pe2_vk[256], pe2_mouse_btn[8];
int32_t pe2_mouse_dx, pe2_mouse_dy, pe2_mouse_dz;
int32_t pe2_mouse_qx, pe2_mouse_qy;   /* filled by the window layer's test clicks only (runtime/w32glue.m) */
uint8_t pe2_mouse_press[8]; uint32_t pe2_mouse_npress[8];          /* pressed since the last DInput read: a click shorter than one frame is not lost */
static uint8_t g_vk_press[8];        /* the same for GetAsyncKeyState */
static double g_rx, g_ry;            /* sub-pixel motion not yet reported */
static double g_cx, g_cy;            /* cursor in client pixels while the system cursor is decoupled */
int pe2_mouse_captured;

typedef struct { uint32_t hwnd, wndproc, style, exstyle, userdata, cls; int w, h, visible, fs;
                 NSWindow *win; NSView *view; CAMetalLayer *layer; } wnd;
static wnd g_w[64]; static uint32_t g_nw;
#define HWND_BASE 0x00010010u
#define HWND_DESKTOP 0x00010000u
static wnd *W(uint32_t h) { if (h < HWND_BASE || (h - HWND_BASE) % 4) return 0; uint32_t i = (h - HWND_BASE) / 4; return i < g_nw && g_w[i].hwnd ? &g_w[i] : 0; }
CAMetalLayer *pe2_window_layer(uint32_t h) { wnd *w = W(h); return w ? w->layer : nil; }
/* GetDC answers one value for every window here: OpenGL draws on the newest window (runtime/gl32.m) */
NSView *pe2_dc_view(uint32_t dc);
NSView *pe2_hwnd_view(uint32_t h) { wnd *w = W(h); return w ? w->view : pe2_dc_view(0); }   /* DirectDraw: runtime/ddraw.m */
NSView *pe2_dc_view(uint32_t dc) { for (int i = (int)g_nw - 1; i >= 0; i--) if (g_w[i].hwnd && g_w[i].view) return g_w[i].view; return nil; }
void pe2_window_size(uint32_t h, int *cw, int *ch) { wnd *w = W(h); *cw = w ? w->w : 800; *ch = w ? w->h : 600; }

typedef struct { char name[64]; uint32_t wndproc, style, cursor; } wclass;
static wclass g_cls[32]; static uint32_t g_ncls;

/* ---- message queue ---- */
typedef struct { uint32_t hwnd, msg, wp, lp, time, x, y; } MSG32;
static MSG32 g_q[1024]; static uint32_t g_qh, g_qt;
static uint32_t now_ms(void) { return (uint32_t)(CACurrentMediaTime() * 1000.0); }
static void post(uint32_t h, uint32_t m, uint32_t wp, uint32_t lp) {
    if ((g_qt + 1) % 1024 == g_qh) return;
    g_q[g_qt] = (MSG32){h, m, wp, lp, now_ms(), 0, 0}; g_qt = (g_qt + 1) % 1024;
}
static uint32_t wsend(uint32_t h, uint32_t m, uint32_t wp, uint32_t lp) {
    wnd *w = W(h); if (!w || !w->wndproc) return 0;
    uint32_t args[4] = {h, m, wp, lp};
    return (uint32_t)pe2_callback(w->wndproc, args, 4);
}

/* ---- keys: mac virtual keycode -> PC scancode (DIK) and Windows VK ---- */
static const struct { uint8_t mac, scan, vk; } K[] = {
 {0x00,30,'A'},{0x01,31,'S'},{0x02,32,'D'},{0x03,33,'F'},{0x04,35,'H'},{0x05,34,'G'},{0x06,44,'Z'},{0x07,45,'X'},
 {0x08,46,'C'},{0x09,47,'V'},{0x0B,48,'B'},{0x0C,16,'Q'},{0x0D,17,'W'},{0x0E,18,'E'},{0x0F,19,'R'},{0x10,21,'Y'},
 {0x11,20,'T'},{0x12,2,'1'},{0x13,3,'2'},{0x14,4,'3'},{0x15,5,'4'},{0x16,7,'6'},{0x17,6,'5'},{0x18,13,0xBB},
 {0x19,10,'9'},{0x1A,8,'7'},{0x1B,12,0xBD},{0x1C,9,'8'},{0x1D,11,'0'},{0x1E,27,0xDD},{0x1F,24,'O'},{0x20,22,'U'},
 {0x21,26,0xDB},{0x22,23,'I'},{0x23,25,'P'},{0x24,28,0x0D},{0x25,38,'L'},{0x26,36,'J'},{0x27,40,0xDE},{0x28,37,'K'},
 {0x29,39,0xBA},{0x2A,43,0xDC},{0x2B,51,0xBC},{0x2C,53,0xBF},{0x2D,49,'N'},{0x2E,50,'M'},{0x2F,52,0xBE},{0x30,15,0x09},
 {0x31,57,0x20},{0x32,41,0xC0},{0x33,14,0x08},{0x35,1,0x1B},{0x37,0xDB,0x5B},{0x36,0xDC,0x5C},{0x38,42,0xA0},
 {0x39,58,0x14},{0x3A,56,0xA4},{0x3B,29,0xA2},{0x3C,54,0xA1},{0x3D,0xB8,0xA5},{0x3E,0x9D,0xA3},
 {0x41,83,0x6E},{0x43,55,0x6A},{0x45,78,0x6B},{0x4B,0xB5,0x6F},{0x4C,0x9C,0x0D},{0x4E,74,0x6D},{0x52,82,0x60},
 {0x53,79,0x61},{0x54,80,0x62},{0x55,81,0x63},{0x56,75,0x64},{0x57,76,0x65},{0x58,77,0x66},{0x59,71,0x67},
 {0x5B,72,0x68},{0x5C,73,0x69},{0x60,63,0x74},{0x61,64,0x75},{0x62,65,0x76},{0x63,61,0x72},{0x64,66,0x77},
 {0x65,67,0x78},{0x67,87,0x7A},{0x6D,68,0x79},{0x6F,88,0x7B},{0x72,0xD2,0x2D},{0x73,0xC7,0x24},{0x74,0xC9,0x21},
 {0x75,0xD3,0x2E},{0x76,62,0x73},{0x77,0xCF,0x23},{0x78,60,0x71},{0x79,0xD1,0x22},{0x7A,59,0x70},{0x7B,0xCB,0x25},
 {0x7C,0xCD,0x27},{0x7D,0xD0,0x28},{0x7E,0xC8,0x26}};
static int key_lookup(uint16_t mac, uint8_t *scan, uint8_t *vk) {
    for (size_t i = 0; i < sizeof K / sizeof *K; i++) if (K[i].mac == mac) { *scan = K[i].scan; *vk = K[i].vk; return 1; }
    return 0;
}
static uint8_t vk_generic(uint8_t vk) {   /* the left/right variants also set the generic VK */
    return vk == 0xA0 || vk == 0xA1 ? 0x10 : vk == 0xA2 || vk == 0xA3 ? 0x11 : vk == 0xA4 || vk == 0xA5 ? 0x12 : 0;
}
static void key(uint32_t h, uint16_t mac, int down, int repeat) {
    uint8_t scan, vk; if (!key_lookup(mac, &scan, &vk)) return;
    if (!repeat) pe2_dik_event(scan, down);
    pe2_dik[scan] = down ? 0x80 : 0;
    pe2_vk[vk] = down ? 0x80 : 0; uint8_t g = vk_generic(vk); if (g) pe2_vk[g] = down ? 0x80 : 0;
    uint32_t lp = 1 | (scan & 0x7f) << 16 | (scan & 0x80 ? 1u << 24 : 0) | (repeat ? 1u << 30 : 0) | (down ? 0 : 3u << 30);
    post(h, down ? 0x100 : 0x101, g ? g : vk, lp);
}

/* ---- DInput keyboard buffer ---- */
typedef struct { uint8_t scan; uint8_t down; uint32_t time, seq; } kev;
static kev g_kb[256]; static uint32_t g_kh, g_kt, g_kseq;
void pe2_dik_event(uint8_t scan, int down) {
    if ((g_kt + 1) % 256 == g_kh) g_kh = (g_kh + 1) % 256;
    g_kb[g_kt] = (kev){scan, (uint8_t)down, now_ms(), g_kseq++}; g_kt = (g_kt + 1) % 256;
}
int pe2_dik_pop(uint8_t *scan, int *down, uint32_t *time, uint32_t *seq) {
    if (g_kh == g_kt) return 0;
    kev e = g_kb[g_kh]; g_kh = (g_kh + 1) % 256;
    *scan = e.scan; *down = e.down; *time = e.time; *seq = e.seq; return 1;
}

@interface PE2View : NSView
@end
@implementation PE2View
- (BOOL)wantsUpdateLayer { return YES; }
- (CALayer *)makeBackingLayer { CAMetalLayer *l = [CAMetalLayer layer]; l.contentsScale = 1.0; return l; }
- (BOOL)acceptsFirstResponder { return YES; }
- (void)keyDown:(NSEvent *)e { (void)e; }      /* handled in the pump; this stops the system beep */
- (void)keyUp:(NSEvent *)e { (void)e; }
@end

/* borderless windows cannot take keyboard focus unless they say so */
@interface PE2Window : NSWindow
@end
@implementation PE2Window
- (BOOL)canBecomeKeyWindow { return YES; }
- (BOOL)canBecomeMainWindow { return YES; }
@end

@interface PE2Delegate : NSObject <NSWindowDelegate>
@property uint32_t hwnd;
@end
@implementation PE2Delegate
- (BOOL)windowShouldClose:(NSWindow *)s { (void)s; post(self.hwnd, 0x10, 0, 0); return NO; }   /* WM_CLOSE */
- (void)windowDidBecomeKey:(NSNotification *)n { (void)n; if (pe2_mouse_captured) { CGAssociateMouseAndMouseCursorPosition(false); [NSCursor hide]; } post(self.hwnd, 0x1C, 1, 0); post(self.hwnd, 6, 1, 0); post(self.hwnd, 7, 0, 0); }
- (void)windowDidResignKey:(NSNotification *)n {
    (void)n; if (pe2_mouse_captured) { CGAssociateMouseAndMouseCursorPosition(true); [NSCursor unhide]; }   /* never leave the desktop without a mouse */
    post(self.hwnd, 8, 0, 0); post(self.hwnd, 6, 0, 0); post(self.hwnd, 0x1C, 0, 0);
    memset(pe2_dik, 0, 256); memset(pe2_vk, 0, 256); memset(pe2_mouse_btn, 0, 8); memset(pe2_mouse_press, 0, 8); memset(g_vk_press, 0, 8);
}
@end

static int g_app;
static void app_init(void) {
    if (g_app) return; g_app = 1;
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    [NSApp finishLaunching];
    [NSApp activateIgnoringOtherApps:YES];
}

static uint32_t focus_hwnd(void) { for (uint32_t i = 0; i < g_nw; i++) if (g_w[i].hwnd && g_w[i].win.isKeyWindow) return g_w[i].hwnd; return g_nw ? g_w[0].hwnd : 0; }
/* A fullscreen game runs in its own display mode (800x600, say) that the layer scales and letterboxes onto the screen;
   everything the game sees must be in mode pixels. A windowed view has scale 1 and no bars. */
static double view_scale(wnd *w) {
    NSSize v = w->view.bounds.size;
    double s = fmin(v.width / w->w, v.height / w->h);
    return s > 0 ? s : 1;
}
static void view_to_client(wnd *w, double vx, double vy, double *x, double *y) {   /* vy measured from the top */
    NSSize v = w->view.bounds.size; double s = w->fs ? view_scale(w) : 1;
    double ox = w->fs ? (v.width - w->w * s) / 2 : 0, oy = w->fs ? (v.height - w->h * s) / 2 : 0;
    *x = (vx - ox) / s; *y = (vy - oy) / s;
    if (w->fs) { *x = fmax(0, fmin(w->w - 1, *x)); *y = fmax(0, fmin(w->h - 1, *y)); }
}
/* the display mode a fullscreen D3D device set */
void pe2_set_mode(uint32_t h, int mw, int mh) { wnd *w = W(h); if (w && w->fs && mw > 0 && mh > 0) { w->w = mw; w->h = mh; } }
static NSSize mode_size(void) {
    for (uint32_t i = 0; i < g_nw; i++) if (g_w[i].hwnd && g_w[i].fs) return NSMakeSize(g_w[i].w, g_w[i].h);
    return NSScreen.mainScreen.frame.size;
}
static void mouse_moved(wnd *w, double dx, double dy) {
    g_rx += dx; g_ry += dy;
    int32_t ix = (int32_t)g_rx, iy = (int32_t)g_ry; g_rx -= ix; g_ry -= iy;
    pe2_mouse_dx += ix; pe2_mouse_dy += iy;
    if (w && pe2_mouse_captured) {
        double s = w->fs ? view_scale(w) : 1;
        g_cx = fmax(0, fmin(w->w - 1, g_cx + dx / s)); g_cy = fmax(0, fmin(w->h - 1, g_cy + dy / s));
    }
}
static uint32_t mk_flags(void) { return (pe2_mouse_btn[0] ? 1 : 0) | (pe2_mouse_btn[1] ? 2 : 0) | (pe2_mouse_btn[2] ? 16 : 0); }
static void client_point(wnd *w, NSEvent *e, int32_t *x, int32_t *y) {
    double cx, cy;
    if (pe2_mouse_captured) { cx = g_cx; cy = g_cy; }       /* the system cursor is frozen: use the integrated one */
    else {
        NSPoint p = [w->view convertPoint:e.locationInWindow fromView:nil];
        view_to_client(w, p.x, w->view.bounds.size.height - p.y, &cx, &cy);
        g_cx = cx; g_cy = cy;
    }
    *x = (int32_t)cx; *y = (int32_t)cy;
}

void pe2_set_mouse_capture(int on) {
    if (on == pe2_mouse_captured) return;
    pe2_mouse_captured = on;
    if (getenv("PE2_INPUTLOG")) fprintf(stderr, "pe2: mouse capture %d\n", on);
    CGAssociateMouseAndMouseCursorPosition(on ? false : true);
    if (on) [NSCursor hide]; else [NSCursor unhide];
}

void pe2_pump_events(void) {
    if (!g_app) return;
    @autoreleasepool {
        NSEvent *e;
        while ((e = [NSApp nextEventMatchingMask:NSEventMaskAny untilDate:[NSDate distantPast] inMode:NSDefaultRunLoopMode dequeue:YES])) {
            uint32_t h = focus_hwnd(); wnd *w = W(h);
            int32_t x = 0, y = 0;
            switch (e.type) {
            case NSEventTypeKeyDown: key(h, e.keyCode, 1, e.isARepeat); if (e.modifierFlags & NSEventModifierFlagCommand) [NSApp sendEvent:e]; continue;
            case NSEventTypeKeyUp: key(h, e.keyCode, 0, 0); continue;
            case NSEventTypeFlagsChanged: {
                static NSEventModifierFlags last;
                NSEventModifierFlags f = e.modifierFlags, ch = f ^ last; last = f;
                NSEventModifierFlags bit = e.keyCode == 0x38 || e.keyCode == 0x3C ? NSEventModifierFlagShift :
                                           e.keyCode == 0x3B || e.keyCode == 0x3E ? NSEventModifierFlagControl :
                                           e.keyCode == 0x3A || e.keyCode == 0x3D ? NSEventModifierFlagOption :
                                           e.keyCode == 0x37 || e.keyCode == 0x36 ? NSEventModifierFlagCommand :
                                           e.keyCode == 0x39 ? NSEventModifierFlagCapsLock : 0;
                if (bit && (ch & bit)) key(h, e.keyCode, (f & bit) != 0, 0);
                continue;
            }
            case NSEventTypeMouseMoved: case NSEventTypeLeftMouseDragged: case NSEventTypeRightMouseDragged: case NSEventTypeOtherMouseDragged:
                mouse_moved(w, e.deltaX, e.deltaY);
                if (w) { client_point(w, e, &x, &y); post(h, 0x200, mk_flags(), (uint16_t)x | (uint32_t)(uint16_t)y << 16); }
                break;
            case NSEventTypeLeftMouseDown: case NSEventTypeLeftMouseUp: case NSEventTypeRightMouseDown: case NSEventTypeRightMouseUp:
            case NSEventTypeOtherMouseDown: case NSEventTypeOtherMouseUp: {
                int down = e.type == NSEventTypeLeftMouseDown || e.type == NSEventTypeRightMouseDown || e.type == NSEventTypeOtherMouseDown;
                int b = e.type == NSEventTypeLeftMouseDown || e.type == NSEventTypeLeftMouseUp ? 0 :
                        e.type == NSEventTypeRightMouseDown || e.type == NSEventTypeRightMouseUp ? 1 : (int)(e.buttonNumber > 7 ? 7 : e.buttonNumber);
                pe2_mouse_btn[b] = down ? 0x80 : 0; if (down) { pe2_mouse_press[b] = 0x80; pe2_mouse_npress[b]++; }
                uint8_t vk = b == 0 ? 1 : b == 1 ? 2 : 4; pe2_vk[vk] = down ? 0x80 : 0; if (down) g_vk_press[vk] = 1;
                if (w) {
                    client_point(w, e, &x, &y);
                    uint32_t m = b == 0 ? (down ? 0x201 : 0x202) : b == 1 ? (down ? 0x204 : 0x205) : (down ? 0x207 : 0x208);
                    if (getenv("PE2_INPUTLOG")) fprintf(stderr, "pe2: button %d %s at client (%d,%d) captured %d mode %dx%d\n", b, down ? "down" : "up", x, y, pe2_mouse_captured, w->w, w->h);
                    post(h, m, mk_flags(), (uint16_t)x | (uint32_t)(uint16_t)y << 16);
                }
                break;
            }
            case NSEventTypeScrollWheel: {
                int d = (int)(e.scrollingDeltaY * (e.hasPreciseScrollingDeltas ? 4 : 120));
                pe2_mouse_dz += d; post(h, 0x20A, (uint32_t)(uint16_t)d << 16, 0);
                break;
            }
            default: break;
            }
            [NSApp sendEvent:e];
        }
        [NSApp updateWindows];
    }
}

/* ---- classes and windows ---- */
static uint32_t register_class(const char *name, uint32_t proc, uint32_t style, uint32_t cursor) {
    if (g_ncls >= 32) return 0;
    wclass *c = &g_cls[g_ncls++]; snprintf(c->name, sizeof c->name, "%s", name); c->wndproc = proc; c->style = style; c->cursor = cursor;
    return 0xC000 + g_ncls;
}
static const char *class_name(uint32_t p) { static char tmp[16]; if (p >> 16) return P(p); snprintf(tmp, sizeof tmp, "#%u", p); return tmp; }
NATIVE(user32, RegisterClassA, 1) { uint32_t *c = P(a[0]); return register_class(class_name(c[9]), c[1], c[0], c[6]); }
NATIVE(user32, RegisterClassExA, 1) { uint32_t *c = P(a[0]); return register_class(class_name(c[10]), c[2], c[1], c[7]); }
NATIVE(user32, UnregisterClassA, 2) { return 1; }
static wclass *find_class(const char *n) {
    for (uint32_t i = 0; i < g_ncls; i++) if (!strcasecmp(g_cls[i].name, n)) return &g_cls[i];
    if (n[0] == '#') { uint32_t k = atoi(n + 1) - 0xC000; if (k >= 1 && k <= g_ncls) return &g_cls[k - 1]; }
    return 0;
}
NATIVE(user32, CreateWindowExA, 12) {
    app_init();
    const char *cn = class_name(a[1]); wclass *c = find_class(cn);
    if (!c) { fprintf(stderr, "pe2: CreateWindowEx: unknown class %s\n", cn); set_last_error(1407); return 0; }
    if (g_nw >= 64) return 0;
    wnd *w = &g_w[g_nw]; memset(w, 0, sizeof *w);
    w->hwnd = HWND_BASE + 4 * g_nw++; w->wndproc = c->wndproc; w->style = a[3]; w->exstyle = a[0];
    int cw = (int32_t)a[6] > 0 ? (int32_t)a[6] : 800, ch = (int32_t)a[7] > 0 ? (int32_t)a[7] : 600;
    if (cw > 4096) cw = 800; if (ch > 4096) ch = 600;
    w->w = cw; w->h = ch;
    NSRect r = NSMakeRect(100, 100, cw, ch);
    NSRect scr = NSScreen.mainScreen.frame;
    /* a popup with no caption as large as the screen is a game's fullscreen window: borderless, covering the screen,
       menu bar and Dock hidden; the 4:3 back buffer is letterboxed by the layer */
    int fullscreen = (a[3] & 0x80000000u) && !(a[3] & 0x00C00000u) && cw >= scr.size.width * 0.9 && !getenv("PE2_WINDOWED");
    if (fullscreen) {
        r = scr;
        w->win = [[PE2Window alloc] initWithContentRect:r styleMask:NSWindowStyleMaskBorderless backing:NSBackingStoreBuffered defer:NO];
        w->win.level = NSMainMenuWindowLevel + 1;
        [NSApp setPresentationOptions:NSApplicationPresentationHideDock | NSApplicationPresentationHideMenuBar];
    } else
        w->win = [[PE2Window alloc] initWithContentRect:r styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable
                                               backing:NSBackingStoreBuffered defer:NO];
    w->view = [[PE2View alloc] initWithFrame:NSMakeRect(0, 0, cw, ch)];
    w->view.wantsLayer = YES;
    w->win.contentView = w->view;
    w->layer = (CAMetalLayer *)w->view.layer;
    w->layer.drawableSize = CGSizeMake(cw, ch);
    w->layer.contentsGravity = kCAGravityResizeAspect;
    w->layer.backgroundColor = CGColorGetConstantColor(kCGColorBlack);
    w->win.title = [NSString stringWithUTF8String:a[2] ? (char *)P(a[2]) : pe2_program_exe];
    w->win.acceptsMouseMovedEvents = YES;
    PE2Delegate *d = [PE2Delegate new]; d.hwnd = w->hwnd; w->win.delegate = d;
    w->fs = fullscreen;
    if (!fullscreen) [w->win center];
    if (getenv("PE2_TRACE")) fprintf(stderr, "pe2: CreateWindowEx %s %dx%d style %#x -> %#x\n", cn, cw, ch, a[3], w->hwnd);
    /* WM_NCCREATE / WM_CREATE get a CREATESTRUCTA */
    uint32_t *cs = lo_alloc(48, 1);
    cs[0] = a[11]; cs[1] = a[10]; cs[2] = a[9]; cs[3] = a[8]; cs[4] = ch; cs[5] = cw; cs[6] = a[5]; cs[7] = a[4]; cs[8] = a[3]; cs[9] = a[2]; cs[10] = a[1]; cs[11] = a[0];
    wsend(w->hwnd, 0x81, 0, A32(cs));
    wsend(w->hwnd, 0x01, 0, A32(cs));
    lo_free(cs);
    if (a[3] & 0x10000000) { [w->win makeKeyAndOrderFront:nil]; w->visible = 1; }
    wsend(w->hwnd, 0x05, 0, (uint16_t)cw | (uint32_t)ch << 16);
    return w->hwnd;
}
NATIVE(user32, DestroyWindow, 1) { wnd *w = W(a[0]); if (!w) return 0; wsend(a[0], 2, 0, 0); [w->win orderOut:nil]; w->hwnd = 0; return 1; }
NATIVE(user32, ShowWindow, 2) {
    wnd *w = W(a[0]); if (!w) return 0; int was = w->visible;
    if (a[1]) { [w->win makeKeyAndOrderFront:nil]; [NSApp activateIgnoringOtherApps:YES]; w->visible = 1; } else { [w->win orderOut:nil]; w->visible = 0; }
    return was;
}
NATIVE(user32, UpdateWindow, 1) { return 1; }
NATIVE(user32, IsWindowVisible, 1) { wnd *w = W(a[0]); return w && w->visible; }
NATIVE(user32, SetWindowPos, 7) {
    wnd *w = W(a[0]); if (!w) return 0;
    if (!w->fs && !(a[6] & 1) && (int32_t)a[4] > 0 && (int32_t)a[5] > 0) {     /* SWP_NOSIZE not set; fullscreen stays */
        NSRect cr = [w->win contentRectForFrameRect:w->win.frame];
        int nw = a[4], nh = a[5];
        if (!(w->style & 0x00C00000)) { cr.size = NSMakeSize(nw, nh); }   /* popup: size is the client size */
        else { NSRect fr = [w->win frameRectForContentRect:NSMakeRect(0, 0, 1, 1)]; cr.size = NSMakeSize(nw - (fr.size.width - 1) > 64 ? nw - (fr.size.width - 1) : nw, nh); }
        [w->win setContentSize:cr.size];
        w->w = cr.size.width; w->h = cr.size.height; w->layer.drawableSize = CGSizeMake(w->w, w->h);
        [w->win center];
    }
    if (a[6] & 0x40) { [w->win makeKeyAndOrderFront:nil]; w->visible = 1; }
    return 1;
}
NATIVE(user32, GetClientRect, 2) { wnd *w = W(a[0]); int32_t *r = P(a[1]); r[0] = r[1] = 0; r[2] = w ? w->w : 1920; r[3] = w ? w->h : 1080; return 1; }
NATIVE(user32, GetWindowRect, 2) {
    wnd *w = W(a[0]); int32_t *r = P(a[1]);
    if (!w) { r[0] = r[1] = 0; NSRect s = NSScreen.mainScreen.frame; r[2] = s.size.width; r[3] = s.size.height; return 1; }
    if (w->fs) { r[0] = r[1] = 0; r[2] = w->w; r[3] = w->h; return 1; }
    NSRect f = w->win.frame, s = NSScreen.mainScreen.frame;
    r[0] = f.origin.x; r[1] = s.size.height - (f.origin.y + f.size.height); r[2] = r[0] + f.size.width; r[3] = r[1] + f.size.height; return 1;
}
NATIVE(user32, GetWindowInfo, 2) {
    uint32_t *i = P(a[1]); uint32_t r[4]; uint32_t args[2] = {a[0], A32(r)}; (void)args;
    memset(i + 1, 0, 56); wnd *w = W(a[0]);
    if (w) { i[5] = 0; i[6] = 0; i[7] = w->w; i[8] = w->h; i[9] = w->style; i[10] = w->exstyle; i[11] = 1; }
    return 1;
}
NATIVE(user32, ClientToScreen, 2) {
    wnd *w = W(a[0]); int32_t *p = P(a[1]); if (!w || w->fs) return 1;
    NSRect c = [w->win contentRectForFrameRect:w->win.frame], s = NSScreen.mainScreen.frame;
    p[0] += c.origin.x; p[1] += s.size.height - (c.origin.y + c.size.height); return 1;
}
NATIVE(user32, ScreenToClient, 2) {
    wnd *w = W(a[0]); int32_t *p = P(a[1]); if (!w || w->fs) return 1;
    NSRect c = [w->win contentRectForFrameRect:w->win.frame], s = NSScreen.mainScreen.frame;
    p[0] -= c.origin.x; p[1] -= s.size.height - (c.origin.y + c.size.height); return 1;
}
static uint64_t n_user32_ClientToScreen(uint32_t *a);
int pe2_autoclick_pos(int32_t *x, int32_t *y);
NATIVE(user32, GetCursorPos, 1) {
    int32_t *p = P(a[0]);
    if (pe2_autoclick_pos(&p[0], &p[1])) { uint32_t b[2] = {focus_hwnd(), a[0]}; n_user32_ClientToScreen(b); return 1; }
    wnd *fw = W(focus_hwnd());
    if (fw && fw->fs) {
        double x = g_cx, y = g_cy;
        if (!pe2_mouse_captured) { NSPoint m = NSEvent.mouseLocation; NSRect f = fw->win.frame; view_to_client(fw, m.x - f.origin.x, f.origin.y + f.size.height - m.y, &x, &y); }
        p[0] = (int32_t)x; p[1] = (int32_t)y; return 1;
    }
    NSPoint m = NSEvent.mouseLocation; NSRect s = NSScreen.mainScreen.frame;
    p[0] = m.x; p[1] = s.size.height - m.y; return 1;
}
NATIVE(user32, SetCursorPos, 2) {
    wnd *fw = W(focus_hwnd());
    if (fw && fw->fs) {
        g_cx = (int32_t)a[0]; g_cy = (int32_t)a[1];
        NSSize v = fw->view.bounds.size; double s = view_scale(fw);
        CGWarpMouseCursorPosition(CGPointMake((v.width - fw->w * s) / 2 + g_cx * s, (v.height - fw->h * s) / 2 + g_cy * s));
        return 1;
    }
    CGWarpMouseCursorPosition(CGPointMake((int32_t)a[0], (int32_t)a[1])); return 1; }
static uint32_t g_wl_user;
NATIVE(user32, GetWindowLongA, 2) {
    wnd *w = W(a[0]); if (!w) return 0;
    switch ((int32_t)a[1]) { case -4: return w->wndproc; case -16: return w->style; case -20: return w->exstyle; case -21: return w->userdata; case -6: return 0x400000; default: return 0; }
}
NATIVE(user32, SetWindowLongA, 3) {
    wnd *w = W(a[0]); if (!w) return 0; uint32_t old = 0;
    switch ((int32_t)a[1]) {
    case -4: old = w->wndproc; w->wndproc = a[2]; break;
    case -16: old = w->style; w->style = a[2]; break;
    case -20: old = w->exstyle; w->exstyle = a[2]; break;
    case -21: old = w->userdata; w->userdata = a[2]; break;
    }
    (void)g_wl_user; return old;
}
NATIVE(user32, GetClassLongA, 2) { return 0; }
NATIVE(user32, DefWindowProcA, 4) {
    switch (a[1]) {
    case 0x10: { uint32_t x[1] = {a[0]}; n_user32_DestroyWindow(x); return 0; }   /* WM_CLOSE */
    case 0x81: return 1;                                                           /* WM_NCCREATE */
    case 0x20: return 0;
    default: return 0;
    }
}
NATIVE(user32, PeekMessageA, 5) {
    pe2_pump_events();
    for (uint32_t i = g_qh; i != g_qt; i = (i + 1) % 1024) {
        MSG32 *m = &g_q[i];
        if (a[1] && m->hwnd != a[1]) continue;
        if ((a[2] || a[3]) && (m->msg < a[2] || m->msg > a[3])) continue;
        memcpy(P(a[0]), m, 28);
        if (a[4] & 1) {                         /* PM_REMOVE: close the gap */
            for (uint32_t j = i; (j + 1) % 1024 != g_qt; j = (j + 1) % 1024) g_q[j] = g_q[(j + 1) % 1024];
            g_qt = (g_qt + 1023) % 1024;
        }
        return 1;
    }
    return 0;
}
NATIVE(user32, GetMessageA, 4) {
    for (;;) { uint32_t b[5] = {a[0], a[1], a[2], a[3], 1}; if (n_user32_PeekMessageA(b)) return ((uint32_t *)P(a[0]))[1] != 0x12; usleep(2000); }
}
NATIVE(user32, TranslateMessage, 1) {
    uint32_t *m = P(a[0]);
    if (m[1] != 0x100) return 0;
    uint32_t vk = m[2]; char c = 0; int shift = (pe2_vk[0x10] & 0x80) != 0;
    if (vk >= 'A' && vk <= 'Z') c = shift ? vk : vk + 32;
    else if (vk >= '0' && vk <= '9') c = shift ? ")!@#$%^&*("[vk - '0'] : vk;
    else if (vk == 0x20 || vk == 0x0D || vk == 0x08 || vk == 0x09 || vk == 0x1B) c = vk;
    else { const char *k = "\xBA;:\xBB=+\xBC,<\xBD-_\xBE.>\xBF/?\xC0`~\xDB[{\xDC\\|\xDD]}\xDE'\""; for (const char *p = k; *p; p += 3) if ((uint8_t)*p == vk) c = shift ? p[2] : p[1]; }
    if (c) post(m[0], 0x102, (uint8_t)c, m[3]);
    return 1;
}
NATIVE(user32, DispatchMessageA, 1) { uint32_t *m = P(a[0]); return wsend(m[0], m[1], m[2], m[3]); }
NATIVE(user32, PostQuitMessage, 1) { post(0, 0x12, a[0], 0); return 0; }
NATIVE(user32, PostMessageA, 4) { post(a[0], a[1], a[2], a[3]); return 1; }
NATIVE(user32, SendMessageA, 4) { return wsend(a[0], a[1], a[2], a[3]); }
NATIVE(user32, MessageBoxW, 4) {
    char *t = a[2] ? w2u(P(a[2])) : strdup(""), *m = a[1] ? w2u(P(a[1])) : strdup("");
    fprintf(stderr, "pe2: MessageBox [%s] %s\n", t, m); free(t); free(m); return 1;
}
NATIVE(user32, FindWindowA, 2) { return 0; }   /* no other program's window to find */
NATIVE(user32, FindWindowW, 2) { return 0; }
NATIVE(user32, MessageBoxA, 4) { fprintf(stderr, "pe2: MessageBox [%s] %s\n", a[2] ? (char *)P(a[2]) : "", a[1] ? (char *)P(a[1]) : ""); return 1; }
NATIVE(user32, GetDesktopWindow, 0) { return HWND_DESKTOP; }
NATIVE(user32, GetForegroundWindow, 0) { return focus_hwnd(); }
NATIVE(user32, GetActiveWindow, 0) { return focus_hwnd(); }
NATIVE(user32, GetFocus, 0) { return focus_hwnd(); }
NATIVE(user32, SetFocus, 1) { return focus_hwnd(); }
NATIVE(user32, SetForegroundWindow, 1) { wnd *w = W(a[0]); if (w) { [w->win makeKeyAndOrderFront:nil]; [NSApp activateIgnoringOtherApps:YES]; } return 1; }
NATIVE(user32, GetTopWindow, 1) { return focus_hwnd(); }
NATIVE(user32, GetWindow, 2) { return 0; }
NATIVE(user32, GetWindowThreadProcessId, 2) { if (a[1]) *(uint32_t *)P(a[1]) = getpid(); return 1; }
NATIVE(user32, GetSystemMetrics, 1) {
    NSRect s = {.size = mode_size()};
    switch (a[0]) { case 0: case 16: case 78: return s.size.width; case 1: case 17: case 79: return s.size.height; case 4: return 22; case 5: case 6: return 1; case 7: case 8: return 3; case 32: case 33: return 4; case 43: return 3; default: return 0; }
}
NATIVE(user32, SystemParametersInfoA, 4) { if (a[2]) memset(P(a[2]), 0, 4); return 1; }
NATIVE(user32, ChangeDisplaySettingsA, 2) { return 0; }
static const uint32_t MODES[][2] = {{640,480},{800,600},{1024,768},{1152,864},{1280,720},{1280,768},{1280,800},{1280,960},{1280,1024},{1360,768},{1440,900},{1600,900},{1600,1200},{1680,1050},{1920,1080}};
NATIVE(user32, EnumDisplaySettingsA, 3) {
    uint8_t *d = P(a[2]); uint32_t i = a[1];
    NSRect s = NSScreen.mainScreen.frame;
    uint32_t w, h;
    if (i == 0xffffffff || i == 0xfffffffe) { w = s.size.width; h = s.size.height; }
    else if (i < sizeof MODES / sizeof *MODES) { w = MODES[i][0]; h = MODES[i][1]; }
    else return 0;
    *(uint16_t *)(d + 36) = 156; *(uint32_t *)(d + 40) = 0x5c0000;
    *(uint32_t *)(d + 104) = 32; *(uint32_t *)(d + 108) = w; *(uint32_t *)(d + 112) = h; *(uint32_t *)(d + 120) = 60;
    return 1;
}
NATIVE(user32, GetDC, 1) { return 0x00020000; }
NATIVE(user32, ReleaseDC, 2) { return 1; }
NATIVE(user32, BeginPaint, 2) { memset(P(a[1]), 0, 64); *(uint32_t *)P(a[1]) = 0x00020000; return 0x00020000; }
NATIVE(user32, EndPaint, 2) { return 1; }
NATIVE(user32, LoadCursorA, 2) { return 0x00030000 + (a[1] & 0xffff); }
NATIVE(user32, LoadCursorFromFileA, 1) { return 0x00030001; }
NATIVE(user32, LoadIconA, 2) { return 0x00040000; }
NATIVE(user32, LoadImageA, 6) { return 0x00040001; }
NATIVE(user32, SetCursor, 1) { return 0x00030000; }
static int g_cursor_count;
NATIVE(user32, ShowCursor, 1) {
    int was = g_cursor_count >= 0; g_cursor_count += a[0] ? 1 : -1; int now = g_cursor_count >= 0;
    if (was && !now) [NSCursor hide]; else if (!was && now) [NSCursor unhide];
    return (uint32_t)g_cursor_count;
}
NATIVE(user32, GetAsyncKeyState, 1) {
    uint32_t k = a[0] & 0xff; int hit = k < 8 && g_vk_press[k]; if (k < 8) g_vk_press[k] = 0;
    return (pe2_vk[k] || hit ? 0x8000 : 0) | (hit ? 1 : 0);
}
NATIVE(user32, GetKeyState, 1) { return pe2_vk[a[0] & 0xff] ? 0xff80 : 0; }
NATIVE(user32, GetKeyboardState, 1) { memcpy(P(a[0]), pe2_vk, 256); return 1; }
NATIVE(user32, GetKeyboardLayout, 1) { return 0x04090409; }
NATIVE(user32, MapVirtualKeyExA, 3) {
    uint32_t code = a[0], type = a[1];
    for (size_t i = 0; i < sizeof K / sizeof *K; i++) {
        if ((type == 0 || type == 3) && K[i].vk == code) return K[i].scan & 0x7f;     /* VK -> scan */
        if ((type == 1 || type == 3) && (K[i].scan & 0x7f) == code) return K[i].vk;   /* scan -> VK */
        if (type == 2 && K[i].vk == code) return code >= 'A' && code <= 'Z' ? code : code < 0x80 ? code : 0;
    }
    return 0;
}
NATIVE(user32, MapVirtualKeyA, 2) { uint32_t b[3] = {a[0], a[1], 0}; return n_user32_MapVirtualKeyExA(b); }
NATIVE(user32, ToAsciiEx, 6) {
    uint32_t vk = a[0]; uint8_t *ks = P(a[2]); int shift = ks && (ks[0x10] & 0x80); char c = 0;
    if (vk >= 'A' && vk <= 'Z') c = shift ? vk : vk + 32; else if (vk >= '0' && vk <= '9') c = vk; else if (vk == 0x20) c = ' ';
    if (!c) return 0; *(uint16_t *)P(a[3]) = (uint8_t)c; return 1;
}
NATIVE(user32, SendInput, 3) { return a[0]; }
NATIVE(user32, InflateRect, 3) { int32_t *r = P(a[0]); r[0] -= a[1]; r[1] -= a[2]; r[2] += a[1]; r[3] += a[2]; return 1; }
NATIVE(user32, SetRect, 5) { int32_t *r = P(a[0]); r[0] = a[1]; r[1] = a[2]; r[2] = a[3]; r[3] = a[4]; return 1; }
NATIVE(user32, AdjustWindowRect, 3) { return 1; }
NATIVE(user32, AdjustWindowRectEx, 4) { return 1; }
NATIVE(user32, ClipCursor, 1) { return 1; }
NATIVE(user32, SetCapture, 1) { return 0; }
NATIVE(user32, ReleaseCapture, 0) { return 1; }
NATIVE(user32, MonitorFromWindow, 2) { return 0x00050000; }

/* Test input: PE2_AUTOCLICK="x,y,frame;x,y,frame..." clicks client point (x,y) at that frame. The cursor is driven
   both ways a game may read it: window messages / GetCursorPos, and DirectInput deltas (pushed to the top-left corner
   first, then across to the point), so menus with their own software cursor follow too. */
static int g_ac_x = -1, g_ac_y = -1;
void pe2_autoclick_frame(uint64_t f) {
    static int parsed; static struct { int x, y; uint64_t at; } ev[32]; static int nev;
    if (!parsed) {
        parsed = 1; const char *s = getenv("PE2_AUTOCLICK");
        while (s && *s && nev < 32) { if (sscanf(s, "%d,%d,%llu", &ev[nev].x, &ev[nev].y, &ev[nev].at) == 3) nev++; s = strchr(s, ';'); if (s) s++; }
    }
    uint32_t h = focus_hwnd();
    /* PE2_AUTOCLICK_EV=1: go through the real NSEvent path instead, exactly as a user's mouse does, with a click
       whose press and release land in the same pump. */
    static int evmode = -1; if (evmode < 0) evmode = getenv("PE2_AUTOCLICK_EV") != 0;
    if (evmode) {
        wnd *w = W(h); if (!w) return;
        double s = view_scale(w); NSSize v = w->view.bounds.size; if (!w->fs) s = 1;
        for (int i = 0; i < nev; i++) {
            int64_t d = (int64_t)f - (int64_t)ev[i].at;
            if (d != 0 && d != 3 && d != 20) continue;
            CGPoint pt = CGPointMake((v.width - w->w * s) / 2 + ev[i].x * s, (v.height - w->h * s) / 2 + ev[i].y * s);
            CGEventType seq[2] = {d == 20 ? kCGEventLeftMouseDown : kCGEventMouseMoved, kCGEventLeftMouseUp};
            for (int k = 0; k < (d == 20 ? 2 : 1); k++) {
                CGEventRef ce = CGEventCreateMouseEvent(NULL, seq[k], pt, kCGMouseButtonLeft);
                if (d != 20) {
                    CGEventSetDoubleValueField(ce, kCGMouseEventDeltaX, d == 0 ? -8000 : ev[i].x * (pe2_mouse_captured ? s : 1));
                    CGEventSetDoubleValueField(ce, kCGMouseEventDeltaY, d == 0 ? -8000 : ev[i].y * (pe2_mouse_captured ? s : 1));
                }
                [NSApp postEvent:[NSEvent eventWithCGEvent:ce] atStart:NO]; CFRelease(ce);
            }
        }
        return;
    }
    for (int i = 0; i < nev; i++) {
        int64_t d = (int64_t)f - (int64_t)ev[i].at;
        if (d == 0) { pe2_mouse_dx -= 4000; pe2_mouse_dy -= 4000; }
        if (d == 3) { pe2_mouse_dx += ev[i].x; pe2_mouse_dy += ev[i].y; g_ac_x = ev[i].x; g_ac_y = ev[i].y; post(h, 0x200, 0, (uint16_t)ev[i].x | (uint32_t)(uint16_t)ev[i].y << 16); }
        if (d == 8) { pe2_mouse_btn[0] = 0x80; pe2_vk[1] = 0x80; post(h, 0x201, 1, (uint16_t)ev[i].x | (uint32_t)(uint16_t)ev[i].y << 16); fprintf(stderr, "pe2: autoclick (%d,%d) at frame %llu\n", ev[i].x, ev[i].y, f); }
        if (d == 12) { pe2_mouse_btn[0] = 0; pe2_vk[1] = 0; post(h, 0x202, 0, (uint16_t)ev[i].x | (uint32_t)(uint16_t)ev[i].y << 16); }
    }
}
int pe2_autoclick_pos(int32_t *x, int32_t *y) { if (g_ac_x < 0) return 0; *x = g_ac_x; *y = g_ac_y; return 1; }
