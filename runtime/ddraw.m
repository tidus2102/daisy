/* DirectDraw 1, 2, 4 and 7 for 32-bit programs, in software.

   Every surface's pixels live in low memory, so a game can Lock one and write it directly; Blt and BltFast copy,
   stretch, fill and colour-key between them here. The primary surface is shown on the game's window the way the
   Direct3D and OpenGL layers show frames: converted to BGRA in an IOSurface set as a layer's contents (w64/d9glue.m
   explains why a layer's own drawables are not used). A fullscreen game's primary is the display mode it set; a
   windowed game's primary is the desktop, and the part under its window's client area is what is shown.

   One implementation object stands behind each version of an interface (IDirectDraw, 2, 4, 7; IDirectDrawSurface,
   2, 3, 4, 7): QueryInterface hands back the same object through that version's method table. Direct3D's interfaces
   (IDirect3D through 7) are not here, so QueryInterface for them fails and a game that can draw without them does. */
#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>
#import <IOSurface/IOSurface.h>
#import <ImageIO/ImageIO.h>
#include "pe2.h"
#include "w32heap.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <mach/mach_time.h>

pe2_fn pe2_native_fn(const char *dll, const char *name);
uint32_t com_vtable(const char *iface, const char *const *methods, uint32_t n);
void *com_new(uint32_t vtbl, uint32_t size);
#ifdef PE2_GUI32
NSView *w64_view(void *h);
void w64_game_frame(void *h);
static NSView *hwnd_view(uint32_t h) { return h ? w64_view(P(h)) : nil; }   /* a guest handle: P() on arm64, as w32glue.m does */
#else
NSView *pe2_hwnd_view(uint32_t h);
static NSView *hwnd_view(uint32_t h) { return pe2_hwnd_view(h); }
#endif

#define DD_OK 0
#define DDERR_GENERIC 0x80004005u
#define DDERR_UNSUPPORTED 0x80004001u
#define DDERR_NOINTERFACE 0x80004002u
#define DDERR_INVALIDPARAMS 0x80070057u
#define DDERR_OUTOFMEMORY 0x8007000Eu
#define DDERR_INVALIDMODE 0x88760078u
#define DDERR_NOTFOUND 0x887600FFu
#define DDERR_NOPALETTEATTACHED 0x88760083u
#define DDERR_NOCLIPPERATTACHED 0x88760082u
#define DDERR_NOCLIPLIST 0x887600CDu
#define DDERR_NOTLOCKED 0x887601A4u   /* (unused: an Unlock of an unlocked surface succeeds) */
#define DDERR_CANTCREATEDC 0x887601CAu

static int g_mode_w, g_mode_h, g_mode_bpp;   /* the display mode set (pe2_display_mode, below) */
static int dd_trace(void) { static int t = -1; if (t < 0) t = getenv("DAISY_DD_TRACE") != 0; return t; }
#define TR(...) do { if (dd_trace()) fprintf(stderr, "ddraw: " __VA_ARGS__); } while (0)

/* ---------------- method tables ---------------- */
static const char *DD_M[] = {"QueryInterface", "AddRef", "Release", "Compact", "CreateClipper", "CreatePalette", "CreateSurface",
    "DuplicateSurface", "EnumDisplayModes", "EnumSurfaces", "FlipToGDISurface", "GetCaps", "GetDisplayMode", "GetFourCCCodes",
    "GetGDISurface", "GetMonitorFrequency", "GetScanLine", "GetVerticalBlankStatus", "Initialize", "RestoreDisplayMode",
    "SetCooperativeLevel", "SetDisplayMode", "WaitForVerticalBlank", "GetAvailableVidMem", "GetSurfaceFromDC",
    "RestoreAllSurfaces", "TestCooperativeLevel", "GetDeviceIdentifier", "StartModeTest", "EvaluateMode"};
static const char *DD1_M[] = {"QueryInterface", "AddRef", "Release", "Compact", "CreateClipper", "CreatePalette", "CreateSurface",
    "DuplicateSurface", "EnumDisplayModes", "EnumSurfaces", "FlipToGDISurface", "GetCaps", "GetDisplayMode", "GetFourCCCodes",
    "GetGDISurface", "GetMonitorFrequency", "GetScanLine", "GetVerticalBlankStatus", "Initialize", "RestoreDisplayMode",
    "SetCooperativeLevel", "SetDisplayMode1", "WaitForVerticalBlank"};
static const char *S_M[] = {"QueryInterface", "AddRef", "Release", "AddAttachedSurface", "AddOverlayDirtyRect", "Blt", "BltBatch",
    "BltFast", "DeleteAttachedSurface", "EnumAttachedSurfaces", "EnumOverlayZOrders", "Flip", "GetAttachedSurface", "GetBltStatus",
    "GetCaps", "GetClipper", "GetColorKey", "GetDC", "GetFlipStatus", "GetOverlayPosition", "GetPalette", "GetPixelFormat",
    "GetSurfaceDesc", "Initialize", "IsLost", "Lock", "ReleaseDC", "Restore", "SetClipper", "SetColorKey", "SetOverlayPosition",
    "SetPalette", "Unlock", "UpdateOverlay", "UpdateOverlayDisplay", "UpdateOverlayZOrder", "GetDDInterface", "PageLock",
    "PageUnlock", "SetSurfaceDesc", "SetPrivateData", "GetPrivateData", "FreePrivateData", "GetUniquenessValue",
    "ChangeUniquenessValue", "SetPriority", "GetPriority", "SetLOD", "GetLOD"};
static const char *P_M[] = {"QueryInterface", "AddRef", "Release", "GetCaps", "GetEntries", "Initialize", "SetEntries"};
static const char *C_M[] = {"QueryInterface", "AddRef", "Release", "GetClipList", "GetHWnd", "Initialize", "IsClipListChanged",
    "SetClipList", "SetHWnd"};
static const int DD_N[4] = {23, 24, 28, 30};          /* IDirectDraw, 2, 4, 7 */
static const int S_N[5] = {36, 39, 40, 45, 49};       /* IDirectDrawSurface, 2, 3, 4, 7 */
static uint32_t vt_dd[4], vt_s[5], vt_p, vt_c;
static void tables(void) {
    if (vt_p) return;
    vt_dd[0] = com_vtable("ddimpl", DD1_M, DD_N[0]);
    for (int i = 1; i < 4; i++) vt_dd[i] = com_vtable("ddimpl", DD_M, DD_N[i]);
    for (int i = 0; i < 5; i++) vt_s[i] = com_vtable("ddsimpl", S_M, S_N[i]);
    vt_p = com_vtable("ddpimpl", P_M, 7); vt_c = com_vtable("ddcimpl", C_M, 9);
}

/* ---------------- objects ---------------- */
typedef struct ddobj { int ref; uint32_t ifc[5]; } ddobj;   /* the wrapper handed out for each interface version */
typedef struct ddpal { ddobj o; uint32_t bgra[256]; uint8_t raw[256 * 4]; uint32_t caps; } ddpal;
typedef struct ddclip { ddobj o; uint32_t hwnd; } ddclip;
struct dddev;
typedef struct ddsurf {
    ddobj o; struct dddev *dd;
    int w, h, bpp, pitch; uint32_t caps; uint8_t *px;
    uint32_t rmask, gmask, bmask, amask;
    int has_srckey, has_dstkey; uint32_t srckey_lo, srckey_hi, dstkey_lo, dstkey_hi;
    ddpal *pal; ddclip *clip;
    struct ddsurf *back;          /* the flip chain (the primary's first back buffer), or an attached z-buffer */
    struct ddsurf *zbuf;
    int primary, chain_n; struct ddsurf **chain;   /* the primary owns its chain: [0] = front */
    uint32_t dc, dcbmp; uint8_t *dcbits;            /* GetDC */
    uint32_t uniq;
} ddsurf;
typedef struct dddev {
    ddobj o; uint32_t hwnd, coop; int mw, mh, mbpp, mode_set;
    ddsurf *primary;
    /* showing frames */
    CALayer *ly; NSView *view; IOSurfaceRef ring[3]; int rw, rh, rcur; uint64_t last_show; int dirty;
    dispatch_source_t timer; pthread_mutex_t mu;
} dddev;

static void *IMPL(uint32_t obj) { uint64_t p; memcpy(&p, (uint32_t *)P(obj) + CO_RES, 8); return (void *)(uintptr_t)p; }
static int VER(uint32_t obj) { return (int)((uint32_t *)P(obj))[CO_KIND]; }
static uint32_t ifc(ddobj *o, uint32_t vt, int slot) {
    if (!o->ifc[slot]) { uint32_t *w = com_new(vt, 32); uint64_t p = (uint64_t)(uintptr_t)o; memcpy(w + CO_RES, &p, 8); w[CO_KIND] = (uint32_t)slot; o->ifc[slot] = A32(w); }
    return o->ifc[slot];
}
static uint32_t dd_ifc(dddev *d, int slot) { return ifc(&d->o, vt_dd[slot], slot); }
static uint32_t s_ifc(ddsurf *s, int slot) { return ifc(&s->o, vt_s[slot], slot); }

/* interface versions by the first 32 bits of their IIDs */
static int dd_slot_of(uint32_t d1) { switch (d1) { case 0x6C14DB80: return 0; case 0xB3A6F3E0: return 1; case 0x9C59509A: return 2; case 0x15E65EC0: return 3; } return -1; }
static int s_slot_of(uint32_t d1) { switch (d1) { case 0x6C14DB81: return 0; case 0x57805885: return 1; case 0xDA044E00: return 2; case 0x0B2B8630: return 3; case 0x06675A80: return 4; } return -1; }

/* ---------------- pixels ---------------- */
static void set_format(ddsurf *s, int bpp, uint32_t r, uint32_t g, uint32_t b, uint32_t a) {
    s->bpp = bpp; s->rmask = r; s->gmask = g; s->bmask = b; s->amask = a;
    if (!r && bpp == 16) { s->rmask = 0xF800; s->gmask = 0x07E0; s->bmask = 0x001F; }
    if (!r && bpp == 32) { s->rmask = 0xFF0000; s->gmask = 0xFF00; s->bmask = 0xFF; }
}
static int alloc_px(ddsurf *s) {
    s->pitch = ((s->w * (s->bpp / 8)) + 3) & ~3;
    s->px = lo_alloc((uint32_t)(s->pitch * s->h ? s->pitch * s->h : 4), 1);
    return s->px != 0;
}
static uint32_t get_px(const ddsurf *s, int x, int y) {
    const uint8_t *r = s->px + y * s->pitch;
    switch (s->bpp) { case 8: return r[x]; case 16: return ((const uint16_t *)r)[x]; case 24: return r[3 * x] | r[3 * x + 1] << 8 | r[3 * x + 2] << 16; default: return ((const uint32_t *)r)[x]; }
}
static void put_px(ddsurf *s, int x, int y, uint32_t v) {
    uint8_t *r = s->px + y * s->pitch;
    switch (s->bpp) { case 8: r[x] = (uint8_t)v; break; case 16: ((uint16_t *)r)[x] = (uint16_t)v; break;
                      case 24: r[3 * x] = (uint8_t)v; r[3 * x + 1] = (uint8_t)(v >> 8); r[3 * x + 2] = (uint8_t)(v >> 16); break;
                      default: ((uint32_t *)r)[x] = v; }
}
static uint32_t chan(uint32_t v, uint32_t m) {    /* the channel under mask m, widened to 8 bits */
    if (!m) return 0; int sh = __builtin_ctz(m); uint32_t bits = 32 - __builtin_clz(m >> sh), c = (v & m) >> sh;
    return bits >= 8 ? c >> (bits - 8) : (c << (8 - bits)) | (bits ? c >> (2 * bits - 8 > 0 ? 2 * bits - 8 : 0) : 0);
}
static ddpal *pal_of(const ddsurf *s) { return s->pal ? s->pal : s->dd && s->dd->primary && s->dd->primary->pal ? s->dd->primary->pal : 0; }
static uint32_t to_bgra(const ddsurf *s, uint32_t v) {
    if (s->bpp == 8) { ddpal *p = pal_of(s); return p ? p->bgra[v & 255] : 0xFF000000u | v * 0x010101u; }
    return 0xFF000000u | chan(v, s->rmask) << 16 | chan(v, s->gmask) << 8 | chan(v, s->bmask);
}
static uint32_t from_bgra(const ddsurf *s, uint32_t c) {
    if (s->bpp == 8) {   /* the nearest palette entry */
        ddpal *p = pal_of(s); if (!p) return (c & 0xFF);
        int best = 0, bd = 1 << 30;
        for (int i = 0; i < 256; i++) { int dr = (int)((p->bgra[i] >> 16) & 255) - (int)((c >> 16) & 255), dg = (int)((p->bgra[i] >> 8) & 255) - (int)((c >> 8) & 255), db = (int)(p->bgra[i] & 255) - (int)(c & 255);
            int dd = dr * dr + dg * dg + db * db; if (dd < bd) { bd = dd; best = i; if (!dd) break; } }
        return (uint32_t)best;
    }
    uint32_t r = (c >> 16) & 255, g = (c >> 8) & 255, b = c & 255, v = 0;
    #define PUT(x, m) if (m) { int sh = __builtin_ctz(m); uint32_t bits = 32 - __builtin_clz((m) >> sh); v |= ((bits >= 8 ? (x) << (bits - 8) : (x) >> (8 - bits)) << sh) & (m); }
    PUT(r, s->rmask) PUT(g, s->gmask) PUT(b, s->bmask)
    #undef PUT
    return v | s->amask;
}

/* ---------------- showing the primary ---------------- */
static void client_origin(uint32_t hwnd, int *x, int *y) {
    *x = *y = 0; static pe2_fn c2s; if (!c2s) c2s = pe2_native_fn("user32.dll", "ClientToScreen");
    if (!c2s || !hwnd) return;
    int32_t *pt = lo_alloc(8, 1); uint32_t a[2] = {hwnd, A32(pt)}; c2s(a); *x = pt[0]; *y = pt[1]; lo_free(pt);
}
static void attach_layer(dddev *d) {
    NSView *v = hwnd_view(d->hwnd);
    if (!v || v == d->view) return;
    d->view = v; CALayer *ly = [CALayer layer]; [ly retain];
    CALayer *old = d->ly; d->ly = ly;
    void (^at)(void) = ^{
        [CATransaction begin]; [CATransaction setDisableActions:YES];
        if (old) { [old removeFromSuperlayer]; [old release]; }
        v.wantsLayer = YES; ly.frame = v.layer.bounds; ly.autoresizingMask = kCALayerWidthSizable | kCALayerHeightSizable;
        ly.contentsGravity = kCAGravityResizeAspect; ly.opaque = YES; ly.backgroundColor = CGColorGetConstantColor(kCGColorBlack);
        ly.magnificationFilter = kCAFilterNearest;   /* old games' pixels stay sharp when scaled up */
        [v.layer addSublayer:ly]; [CATransaction commit];
    };
    if (pthread_main_np()) at(); else dispatch_sync(dispatch_get_main_queue(), at);
}
static void show(dddev *d) {
    ddsurf *s = d->primary; if (!s || !s->px) return;
    pthread_mutex_lock(&d->mu);
    attach_layer(d);
    int x0 = 0, y0 = 0, w = s->w, h = s->h;
    uint32_t hw = s->clip && s->clip->hwnd ? s->clip->hwnd : d->hwnd;
    if (!(d->coop & 0x11) && hw) {          /* windowed: the client area's part of the desktop-sized primary */
        NSView *v = hwnd_view(hw); __block NSSize sz = NSMakeSize(640, 480);
        if (v) { if (pthread_main_np()) sz = v.bounds.size; else dispatch_sync(dispatch_get_main_queue(), ^{ sz = v.bounds.size; }); }
        client_origin(hw, &x0, &y0); w = (int)sz.width; h = (int)sz.height;
        if (x0 < 0) x0 = 0; if (y0 < 0) y0 = 0; if (x0 + w > s->w) w = s->w - x0; if (y0 + h > s->h) h = s->h - y0;
    }
    if (w <= 0 || h <= 0 || !d->ly) { pthread_mutex_unlock(&d->mu); return; }
    if (w != d->rw || h != d->rh) {
        for (int i = 0; i < 3; i++) { if (d->ring[i]) CFRelease(d->ring[i]);
            NSDictionary *p = @{ (id)kIOSurfaceWidth: @(w), (id)kIOSurfaceHeight: @(h), (id)kIOSurfaceBytesPerElement: @4, (id)kIOSurfacePixelFormat: @((uint32_t)'BGRA') };
            d->ring[i] = IOSurfaceCreate((CFDictionaryRef)p); }
        d->rw = w; d->rh = h;
    }
    IOSurfaceRef o = d->ring[d->rcur]; d->rcur = (d->rcur + 1) % 3;
    IOSurfaceLock(o, 0, 0); uint8_t *dst = IOSurfaceGetBaseAddress(o); size_t dp = IOSurfaceGetBytesPerRow(o);
    for (int y = 0; y < h; y++) {
        uint32_t *row = (uint32_t *)(dst + y * dp);
        if (s->bpp == 32 && s->rmask == 0xFF0000) { const uint32_t *sr = (const uint32_t *)(s->px + (y0 + y) * s->pitch) + x0; for (int x = 0; x < w; x++) row[x] = sr[x] | 0xFF000000u; }
        else for (int x = 0; x < w; x++) row[x] = to_bgra(s, get_px(s, x0 + x, y0 + y));
    }
    /* PE2_SHOT_DIR: every PE2_SHOT_EVERY-th picture shown (default 60) is written as PNG, as d3d9_device.m does */
    static uint64_t shown; shown++;
    if (getenv("PE2_SHOT_DIR")) {
        int every = getenv("PE2_SHOT_EVERY") ? atoi(getenv("PE2_SHOT_EVERY")) : 60;
        if (every > 0 && shown % (uint64_t)every == 0) {
            CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
            CGContextRef ctx = CGBitmapContextCreate(dst, (size_t)w, (size_t)h, 8, dp, cs, kCGImageAlphaNoneSkipFirst | kCGBitmapByteOrder32Little);
            CGImageRef img = CGBitmapContextCreateImage(ctx);
            char path[1024]; snprintf(path, sizeof path, "%s/dd_%06llu.png", getenv("PE2_SHOT_DIR"), (unsigned long long)shown);
            CFURLRef url = CFURLCreateFromFileSystemRepresentation(0, (const UInt8 *)path, (CFIndex)strlen(path), false);
            CGImageDestinationRef id_ = CGImageDestinationCreateWithURL(url, CFSTR("public.png"), 1, 0);
            if (id_) { CGImageDestinationAddImage(id_, img, 0); CGImageDestinationFinalize(id_); CFRelease(id_); }
            CFRelease(url); CGImageRelease(img); CGContextRelease(ctx); CGColorSpaceRelease(cs);
            fprintf(stderr, "ddraw: wrote %s (%dx%d of a %dx%d %d bpp primary)\n", path, w, h, s->w, s->h, s->bpp);
        }
    }
    IOSurfaceUnlock(o, 0, 0);
    CFRetain(o); CALayer *ly = d->ly;
    dispatch_async(dispatch_get_main_queue(), ^{ [CATransaction begin]; [CATransaction setDisableActions:YES]; ly.contents = (id)o; [CATransaction commit]; CFRelease(o); });
    d->last_show = mach_absolute_time(); d->dirty = 0;
    pthread_mutex_unlock(&d->mu);
}
/* a game that draws straight onto the primary (no flip) is shown at most 60 times a second, by a timer */
static void touched(ddsurf *s) {
    s->uniq++;
    if (!s->dd || !s->primary) return;
    dddev *d = s->dd; d->dirty = 1;
    if (!d->timer) {
        d->timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0));
        dispatch_source_set_timer(d->timer, DISPATCH_TIME_NOW, NSEC_PER_SEC / 60, NSEC_PER_MSEC);
        dispatch_source_set_event_handler(d->timer, ^{ if (d->dirty) show(d); });
        dispatch_resume(d->timer);
    }
}

/* ---------------- DirectDraw ---------------- */
static uint32_t dd_new(int slot) {
    tables();
    dddev *d = calloc(1, sizeof *d); d->o.ref = 1; pthread_mutex_init(&d->mu, 0);
    NSRect f = NSScreen.mainScreen.frame; d->mw = (int)f.size.width; d->mh = (int)f.size.height; d->mbpp = 32;
    TR("DirectDraw created (interface %d)\n", slot);
    return dd_ifc(d, slot);
}
NATIVE(ddraw, DirectDrawCreate, 3) { if (!a[1]) return DDERR_INVALIDPARAMS; PUTOBJ(a[1], dd_new(0)); return DD_OK; }
NATIVE(ddraw, DirectDrawCreateEx, 4) {
    if (!a[1]) return DDERR_INVALIDPARAMS;
    int sl = a[2] ? dd_slot_of(*(uint32_t *)P(a[2])) : 3; if (sl < 0) sl = 3;
    PUTOBJ(a[1], dd_new(sl)); return DD_OK;
}
NATIVE(ddraw, DirectDrawCreateClipper, 3) {
    tables(); ddclip *c = calloc(1, sizeof *c); c->o.ref = 1; PUTOBJ(a[1], ifc(&c->o, vt_c, 0)); return DD_OK;
}
static uint32_t enum_one(uint32_t cb, uint32_t ctx, int ex) {
    char *desc = lo_alloc(32, 1), *name = lo_alloc(16, 1); strcpy(desc, "Primary Display Driver"); strcpy(name, "display");
    uint32_t args[5] = {0, A32(desc), A32(name), ctx, 0}; pe2_callback(cb, args, ex ? 5 : 4); return DD_OK;
}
NATIVE(ddraw, DirectDrawEnumerateA, 2) { return enum_one(a[0], a[1], 0); }
NATIVE(ddraw, DirectDrawEnumerateExA, 3) { return enum_one(a[0], a[1], 1); }
NATIVE(ddraw, DirectDrawEnumerateW, 2) { return DD_OK; }
NATIVE(ddraw, DirectDrawEnumerateExW, 3) { return DD_OK; }

static uint32_t dd_release(ddobj *o) { return (uint32_t)--o->ref; }
NATIVE(ddimpl, QueryInterface, 3) {
    dddev *d = IMPL(a[0]); uint32_t d1 = a[1] ? *(uint32_t *)P(a[1]) : 0; int sl = dd_slot_of(d1);
    if (d1 == 0) sl = VER(a[0]);                       /* IUnknown */
    if (sl < 0) { TR("QueryInterface %08x: no\n", d1); if (a[2]) PUTOBJ(a[2], 0); return DDERR_NOINTERFACE; }
    d->o.ref++; PUTOBJ(a[2], dd_ifc(d, sl)); return DD_OK;
}
NATIVE(ddimpl, AddRef, 1) { return (uint32_t)++((dddev *)IMPL(a[0]))->o.ref; }
NATIVE(ddimpl, Release, 1) { return dd_release(&((dddev *)IMPL(a[0]))->o); }
NATIVE(ddimpl, Compact, 1) { return DD_OK; }
NATIVE(ddimpl, CreateClipper, 4) { tables(); ddclip *c = calloc(1, sizeof *c); c->o.ref = 1; PUTOBJ(a[2], ifc(&c->o, vt_c, 0)); return DD_OK; }
NATIVE(ddimpl, CreatePalette, 5) {
    tables(); ddpal *p = calloc(1, sizeof *p); p->o.ref = 1; p->caps = a[1];
    const uint8_t *e = a[2] ? P(a[2]) : 0; int n = (a[1] & 4) ? 256 : (a[1] & 2) ? 16 : (a[1] & 1) ? 4 : 256;
    for (int i = 0; e && i < n; i++) { memcpy(p->raw + 4 * i, e + 4 * i, 4); p->bgra[i] = 0xFF000000u | e[4 * i] << 16 | e[4 * i + 1] << 8 | e[4 * i + 2]; }
    PUTOBJ(a[3], ifc(&p->o, vt_p, 0)); return DD_OK;
}
static void fill_pf(const ddsurf *s, uint8_t *pf) {
    memset(pf, 0, 32); uint32_t *u = (uint32_t *)pf; u[0] = 32;
    if (s->bpp == 8) { u[1] = 0x60; u[3] = 8; }       /* DDPF_RGB | DDPF_PALETTEINDEXED8 */
    else { u[1] = 0x40 | (s->amask ? 1 : 0); u[3] = (uint32_t)s->bpp; u[4] = s->rmask; u[5] = s->gmask; u[6] = s->bmask; u[7] = s->amask; }
}
static void fill_desc(const ddsurf *s, uint8_t *d, int v47) {
    uint32_t size = *(uint32_t *)d; if (size != 108 && size != 124) size = v47 ? 124 : 108;
    memset(d, 0, size); uint32_t *u = (uint32_t *)d; u[0] = size;
    u[1] = 0x1 | 0x2 | 0x4 | 0x8 | 0x1000;            /* CAPS HEIGHT WIDTH PITCH PIXELFORMAT */
    u[2] = (uint32_t)s->h; u[3] = (uint32_t)s->w; u[4] = (uint32_t)s->pitch;
    if (s->chain_n > 1) { u[1] |= 0x20; u[5] = (uint32_t)s->chain_n - 1; }
    if (s->has_srckey) { u[1] |= 0x10000; u[16] = s->srckey_lo; u[17] = s->srckey_hi; }
    fill_pf(s, d + 72); u[26] = s->caps;
}
static int mode_ok(int w, int h, int bpp) { return w > 0 && h > 0 && (bpp == 8 || bpp == 16 || bpp == 32); }
static ddsurf *surf_new(dddev *d, int w, int h, int bpp, uint32_t caps) {
    ddsurf *s = calloc(1, sizeof *s); s->o.ref = 1; s->dd = d; s->w = w; s->h = h; s->caps = caps;
    set_format(s, bpp, 0, 0, 0, 0);
    if (!alloc_px(s)) { free(s); return 0; }
    return s;
}
NATIVE(ddimpl, CreateSurface, 4) {
    dddev *d = IMPL(a[0]); uint8_t *ds = a[1] ? P(a[1]) : 0; if (!ds || !a[2]) return DDERR_INVALIDPARAMS;
    uint32_t *u = (uint32_t *)ds, fl = u[1], caps = (fl & 1) ? u[26] : 0;
    int slot = VER(a[0]) == 3 ? 4 : VER(a[0]) == 2 ? 3 : 0;   /* IDirectDraw7 makes IDirectDrawSurface7, 4 makes 4 */
    int bpp = d->mbpp;
    if (fl & 0x1000) { uint32_t *pf = (uint32_t *)(ds + 72); if (pf[1] & 0x20) bpp = 8; else if (pf[1] & 0x40) bpp = (int)pf[3]; }
    ddsurf *s;
    if (caps & 0x200) {                                /* the primary (and its back buffers) */
        s = surf_new(d, d->mw, d->mh, d->mbpp, caps | 0x8000 | 0x20); if (!s) return DDERR_OUTOFMEMORY;
        s->primary = 1; d->primary = s;
        int nb = (fl & 0x20) ? (int)u[5] : 0; if (nb < 0 || nb > 3) nb = 1;
        s->chain_n = nb + 1; s->chain = calloc((size_t)s->chain_n, sizeof *s->chain); s->chain[0] = s;
        for (int i = 1; i <= nb; i++) { ddsurf *b = surf_new(d, d->mw, d->mh, d->mbpp, (caps & ~(0x200u | 0x20u)) | 0x4); if (!b) return DDERR_OUTOFMEMORY; s->chain[i] = b; }
        if (nb) s->back = s->chain[1];
        for (int i = 1; i < nb; i++) s->chain[i]->back = s->chain[i + 1];
        TR("primary %dx%d %d bpp, %d back buffer(s), %s\n", s->w, s->h, s->bpp, nb, d->coop & 0x11 ? "fullscreen" : "windowed");
    } else {
        int w = (fl & 4) ? (int)u[3] : d->mw, h = (fl & 2) ? (int)u[2] : d->mh;
        if (w <= 0 || h <= 0 || w > 16384 || h > 16384) return DDERR_INVALIDPARAMS;
        s = surf_new(d, w, h, bpp, caps ? caps : 0x40); if (!s) return DDERR_OUTOFMEMORY;
        if (fl & 0x1000) { uint32_t *pf = (uint32_t *)(ds + 72); if ((pf[1] & 0x40) && !(pf[1] & 0x20)) set_format(s, bpp, pf[4], pf[5], pf[6], (pf[1] & 1) ? pf[7] : 0); }
        if (fl & 0x10000) { s->has_srckey = 1; s->srckey_lo = u[16]; s->srckey_hi = u[17]; }
        TR("surface %dx%d %d bpp caps %#x\n", w, h, s->bpp, s->caps);
    }
    PUTOBJ(a[2], s_ifc(s, slot)); return DD_OK;
}
NATIVE(ddimpl, DuplicateSurface, 3) { return DDERR_UNSUPPORTED; }
NATIVE(ddimpl, EnumDisplayModes, 5) {
    static const int m[][2] = {{320, 200}, {320, 240}, {640, 400}, {640, 480}, {800, 600}, {1024, 768}, {1152, 864}, {1280, 720}, {1280, 800}, {1280, 960}, {1280, 1024}, {1366, 768}, {1600, 900}, {1600, 1200}, {1680, 1050}, {1920, 1080}};
    static const int b[] = {8, 16, 32};
    int v47 = VER(a[0]) >= 2; uint32_t sz = v47 ? 124 : 108; uint8_t *ds = lo_alloc(sz, 1);
    const uint32_t *flt = a[2] ? P(a[2]) : 0;   /* NULL: every mode (P(0) is not NULL on arm64) */
    for (int i = 0; i < (int)(sizeof m / sizeof *m); i++) for (int j = 0; j < 3; j++) {
        if (flt && (flt[1] & 4) && flt[3] != (uint32_t)m[i][0]) continue;
        if (flt && (flt[1] & 2) && flt[2] != (uint32_t)m[i][1]) continue;
        if (flt && (flt[1] & 0x1000) && ((uint32_t *)(flt + 18))[3] != (uint32_t)b[j]) continue;
        ddsurf t = {0}; t.w = m[i][0]; t.h = m[i][1]; set_format(&t, b[j], 0, 0, 0, 0); t.pitch = t.w * b[j] / 8;
        *(uint32_t *)ds = sz; fill_desc(&t, ds, v47); ((uint32_t *)ds)[1] |= 0x40000; ((uint32_t *)ds)[6] = 60;   /* REFRESHRATE */
        uint32_t args[2] = {A32(ds), a[3]};
        if (!(uint32_t)pe2_callback(a[4], args, 2)) { lo_free(ds); return DD_OK; }
    }
    lo_free(ds); return DD_OK;
}
NATIVE(ddimpl, EnumSurfaces, 5) { return DD_OK; }
NATIVE(ddimpl, FlipToGDISurface, 1) { return DD_OK; }
NATIVE(ddimpl, GetCaps, 3) {
    for (int k = 1; k <= 2; k++) { uint32_t *c = a[k] ? P(a[k]) : 0; if (!c) continue; uint32_t sz = c[0] ? c[0] : 380; if (sz > 400) sz = 400;
        memset(c, 0, sz); c[0] = sz; c[1] = 0x40 | 0x200 | 0x400000 | 0x04000000 | 0x8000;   /* BLT BLTSTRETCH COLORKEY BLTCOLORFILL PALETTE */
        c[3] = 0x200; c[6] = 0x4 | 0x40; c[15] = 256u << 20; c[16] = 256u << 20; }
    return DD_OK;
}
NATIVE(ddimpl, GetDisplayMode, 2) {
    dddev *d = IMPL(a[0]); ddsurf t = {0}; t.w = d->mw; t.h = d->mh; set_format(&t, d->mbpp, 0, 0, 0, 0); t.pitch = t.w * d->mbpp / 8;
    fill_desc(&t, P(a[1]), VER(a[0]) >= 2); ((uint32_t *)P(a[1]))[1] |= 0x40000; ((uint32_t *)P(a[1]))[6] = 60; return DD_OK;
}
NATIVE(ddimpl, GetFourCCCodes, 3) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return DD_OK; }
NATIVE(ddimpl, GetGDISurface, 2) { dddev *d = IMPL(a[0]); if (!d->primary) return DDERR_NOTFOUND; d->primary->o.ref++; PUTOBJ(a[1], s_ifc(d->primary, VER(a[0]) == 3 ? 4 : VER(a[0]) == 2 ? 3 : 0)); return DD_OK; }
NATIVE(ddimpl, GetMonitorFrequency, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 60; return DD_OK; }
NATIVE(ddimpl, GetScanLine, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return DD_OK; }
NATIVE(ddimpl, GetVerticalBlankStatus, 2) { static int t; if (a[1]) *(uint32_t *)P(a[1]) = (uint32_t)(t ^= 1); return DD_OK; }
NATIVE(ddimpl, Initialize, 2) { return DD_OK; }
NATIVE(ddimpl, RestoreDisplayMode, 1) { g_mode_bpp = 0; return DD_OK; }
NATIVE(ddimpl, SetCooperativeLevel, 3) {
    dddev *d = IMPL(a[0]); d->hwnd = a[1]; d->coop = a[2];
#ifdef PE2_GUI32
    if ((a[2] & 0x11) && a[1]) w64_game_frame(P(a[1]));   /* exclusive fullscreen on a small popup: a movable window */
#endif
    TR("cooperative level %#x on window %#x\n", a[2], a[1]); return DD_OK;
}
/* The display mode a program set, as the screen's device context reports it (w64/draw.h GetDeviceCaps): on Windows
   SetDisplayMode changes the desktop. Mega Man X4 asks GetDeviceCaps(CreateIC("DISPLAY"), BITSPIXEL) after setting
   640x480x16 and builds its colour table for that depth; told 32, it wrote 32-bit pixels into its 16-bit surface. */
int pe2_display_mode(int *w, int *h, int *bpp) { if (!g_mode_bpp) return 0; *w = g_mode_w; *h = g_mode_h; *bpp = g_mode_bpp; return 1; }
static uint32_t set_mode(dddev *d, int w, int h, int bpp) {
    if (!mode_ok(w, h, bpp)) { TR("display mode %dx%dx%d refused\n", w, h, bpp); return DDERR_INVALIDMODE; }
    d->mw = w; d->mh = h; d->mbpp = bpp; d->mode_set = 1; TR("display mode %dx%d %d bpp\n", w, h, bpp);
    g_mode_w = w; g_mode_h = h; g_mode_bpp = bpp; return DD_OK;
}
NATIVE(ddimpl, SetDisplayMode1, 4) { return set_mode(IMPL(a[0]), (int)a[1], (int)a[2], (int)a[3]); }
NATIVE(ddimpl, SetDisplayMode, 6) { return set_mode(IMPL(a[0]), (int)a[1], (int)a[2], (int)a[3]); }
NATIVE(ddimpl, WaitForVerticalBlank, 3) {
    /* the next 60 Hz tick: games pace themselves with this */
    static mach_timebase_info_data_t tb; if (!tb.denom) mach_timebase_info(&tb);
    uint64_t ns = mach_absolute_time() * tb.numer / tb.denom, per = 1000000000ull / 60;
    usleep((useconds_t)((per - ns % per) / 1000)); return DD_OK;
}
NATIVE(ddimpl, GetAvailableVidMem, 4) { if (a[2]) *(uint32_t *)P(a[2]) = 256u << 20; if (a[3]) *(uint32_t *)P(a[3]) = 256u << 20; return DD_OK; }
NATIVE(ddimpl, GetSurfaceFromDC, 3) { return DDERR_NOTFOUND; }
NATIVE(ddimpl, RestoreAllSurfaces, 1) { return DD_OK; }
NATIVE(ddimpl, TestCooperativeLevel, 1) { return DD_OK; }
NATIVE(ddimpl, GetDeviceIdentifier, 3) { uint8_t *p = a[1] ? P(a[1]) : 0; if (!p) return DDERR_INVALIDPARAMS; memset(p, 0, 1064); strcpy((char *)p, "daisy"); strcpy((char *)p + 512, "DAISY DirectDraw"); return DD_OK; }
NATIVE(ddimpl, StartModeTest, 4) { return DDERR_UNSUPPORTED; }
NATIVE(ddimpl, EvaluateMode, 3) { return DDERR_UNSUPPORTED; }

/* ---------------- palettes and clippers ---------------- */
NATIVE(ddpimpl, QueryInterface, 3) { if (a[2]) PUTOBJ(a[2], 0); return DDERR_NOINTERFACE; }
NATIVE(ddpimpl, AddRef, 1) { return (uint32_t)++((ddpal *)IMPL(a[0]))->o.ref; }
NATIVE(ddpimpl, Release, 1) { return dd_release(&((ddpal *)IMPL(a[0]))->o); }
NATIVE(ddpimpl, GetCaps, 2) { if (a[1]) *(uint32_t *)P(a[1]) = ((ddpal *)IMPL(a[0]))->caps | 4; return DD_OK; }
NATIVE(ddpimpl, GetEntries, 5) { ddpal *p = IMPL(a[0]); uint32_t st = a[2], n = a[3]; if (st > 256) return DDERR_INVALIDPARAMS; if (st + n > 256) n = 256 - st; memcpy(P(a[4]), p->raw + 4 * st, 4 * n); return DD_OK; }
NATIVE(ddpimpl, Initialize, 4) { return DD_OK; }
static ddsurf *g_last_primary;
NATIVE(ddpimpl, SetEntries, 5) {
    ddpal *p = IMPL(a[0]); uint32_t st = a[2], n = a[3]; const uint8_t *e = a[4] ? P(a[4]) : 0;
    if (st > 256) return DDERR_INVALIDPARAMS; if (st + n > 256) n = 256 - st;
    for (uint32_t i = 0; e && i < n; i++) { memcpy(p->raw + 4 * (st + i), e + 4 * i, 4); p->bgra[st + i] = 0xFF000000u | e[4 * i] << 16 | e[4 * i + 1] << 8 | e[4 * i + 2]; }
    if (g_last_primary && g_last_primary->pal == p) touched(g_last_primary);   /* a palette change is a new picture */
    return DD_OK;
}
NATIVE(ddcimpl, QueryInterface, 3) { if (a[2]) PUTOBJ(a[2], 0); return DDERR_NOINTERFACE; }
NATIVE(ddcimpl, AddRef, 1) { return (uint32_t)++((ddclip *)IMPL(a[0]))->o.ref; }
NATIVE(ddcimpl, Release, 1) { return dd_release(&((ddclip *)IMPL(a[0]))->o); }
NATIVE(ddcimpl, GetClipList, 4) { return DDERR_NOCLIPLIST; }
NATIVE(ddcimpl, GetHWnd, 2) { if (a[1]) *(uint32_t *)P(a[1]) = ((ddclip *)IMPL(a[0]))->hwnd; return DD_OK; }
NATIVE(ddcimpl, Initialize, 3) { return DD_OK; }
NATIVE(ddcimpl, IsClipListChanged, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return DD_OK; }
NATIVE(ddcimpl, SetClipList, 3) { return DD_OK; }
NATIVE(ddcimpl, SetHWnd, 3) { ((ddclip *)IMPL(a[0]))->hwnd = a[2]; return DD_OK; }

/* ---------------- surfaces ---------------- */
#define S(x) ((ddsurf *)IMPL(x))
NATIVE(ddsimpl, QueryInterface, 3) {
    ddsurf *s = S(a[0]); uint32_t d1 = a[1] ? *(uint32_t *)P(a[1]) : 0; int sl = d1 ? s_slot_of(d1) : VER(a[0]);
    if (sl < 0) { TR("surface QueryInterface %08x: no\n", d1); if (a[2]) PUTOBJ(a[2], 0); return DDERR_NOINTERFACE; }
    s->o.ref++; PUTOBJ(a[2], s_ifc(s, sl)); return DD_OK;
}
NATIVE(ddsimpl, AddRef, 1) { return (uint32_t)++S(a[0])->o.ref; }
NATIVE(ddsimpl, Release, 1) {
    ddsurf *s = S(a[0]); uint32_t r = (uint32_t)--s->o.ref;
    if (!r && !s->primary && !(s->caps & 0x4)) { lo_free(s->px); s->px = 0; }   /* the object stays: wrappers may still point at it */
    return r;
}
NATIVE(ddsimpl, AddAttachedSurface, 2) { ddsurf *s = S(a[0]), *t = S(a[1]); if (t->caps & 0x20000) s->zbuf = t; else if (!s->back) s->back = t; t->o.ref++; return DD_OK; }
NATIVE(ddsimpl, AddOverlayDirtyRect, 2) { return DDERR_UNSUPPORTED; }

typedef struct { int l, t, r, b; } rc;
static int rect_of(const ddsurf *s, uint32_t prc, rc *o) {
    if (prc) { const int32_t *r = P(prc); o->l = r[0]; o->t = r[1]; o->r = r[2]; o->b = r[3]; }
    else { o->l = 0; o->t = 0; o->r = s->w; o->b = s->h; }
    return o->r > o->l && o->b > o->t;
}
/* copy src rectangle sr onto dst rectangle dr (stretched if their sizes differ), skipping colour-keyed pixels */
static void blit(ddsurf *d, rc dr, ddsurf *s, rc sr, int key, uint32_t klo, uint32_t khi, int mx, int my) {
    int dw = dr.r - dr.l, dh = dr.b - dr.t, sw = sr.r - sr.l, sh = sr.b - sr.t;
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0) return;
    int same = d->bpp == s->bpp && (d->bpp == 8 || (d->rmask == s->rmask && d->gmask == s->gmask && d->bmask == s->bmask));
    for (int y = 0; y < dh; y++) {
        int ty = dr.t + y; if (ty < 0 || ty >= d->h) continue;
        int sy = sr.t + (my ? (dh - 1 - y) : y) * sh / dh; if (sy < 0 || sy >= s->h) continue;
        if (same && !key && !mx && dw == sw && dr.l >= 0 && dr.r <= d->w && sr.l >= 0 && sr.r <= s->w) {
            int bp = d->bpp / 8; memmove(d->px + ty * d->pitch + dr.l * bp, s->px + sy * s->pitch + sr.l * bp, (size_t)(dw * bp)); continue;
        }
        for (int x = 0; x < dw; x++) {
            int tx = dr.l + x; if (tx < 0 || tx >= d->w) continue;
            int sx = sr.l + (mx ? (dw - 1 - x) : x) * sw / dw; if (sx < 0 || sx >= s->w) continue;
            uint32_t v = get_px(s, sx, sy);
            if (key && v >= klo && v <= khi) continue;
            put_px(d, tx, ty, same ? v : from_bgra(d, to_bgra(s, v)));
        }
    }
}
/* where a blit onto a windowed game's primary lands: the program gives desktop coordinates already */
NATIVE(ddsimpl, Blt, 6) {
    ddsurf *d = S(a[0]); if (!d->px) return DDERR_GENERIC;
    uint32_t fl = a[4]; const uint32_t *fx = a[5] ? P(a[5]) : 0; rc dr;
    if (!rect_of(d, a[1], &dr)) return DD_OK;
    { static int n; if (dd_trace() && n++ < 40) { rc sr0 = {0}; ddsurf *s0 = a[2] ? S(a[2]) : 0; if (s0) rect_of(s0, a[3], &sr0);
        TR("Blt %dx%d [%d,%d,%d,%d] <- %s%dx%d [%d,%d,%d,%d] flags %#x\n", d->w, d->h, dr.l, dr.t, dr.r, dr.b, s0 ? "" : "none ", s0 ? s0->w : 0, s0 ? s0->h : 0, sr0.l, sr0.t, sr0.r, sr0.b, fl); } }
    if (fl & 0x400) {                                   /* DDBLT_COLORFILL */
        uint32_t c = fx ? fx[20] : 0;
        for (int y = dr.t < 0 ? 0 : dr.t; y < dr.b && y < d->h; y++) for (int x = dr.l < 0 ? 0 : dr.l; x < dr.r && x < d->w; x++) put_px(d, x, y, c);
    } else if (a[2]) {
        ddsurf *s = S(a[2]); rc sr; if (!s->px || !rect_of(s, a[3], &sr)) return DD_OK;
        int key = 0; uint32_t klo = 0, khi = 0;
        if ((fl & 0x10000) && fx) { key = 1; klo = fx[23]; khi = fx[24]; }                 /* KEYSRCOVERRIDE */
        else if ((fl & 0x8000) && s->has_srckey) { key = 1; klo = s->srckey_lo; khi = s->srckey_hi; }   /* KEYSRC */
        if (khi < klo) khi = klo;
        int mx = 0, my = 0; if ((fl & 0x800) && fx) { mx = (fx[1] & 2) != 0; my = (fx[1] & 4) != 0; }   /* DDBLT_DDFX mirror */
        blit(d, dr, s, sr, key, klo, khi, mx, my);
    }
    if (d->primary) touched(d);
    return DD_OK;
}
NATIVE(ddsimpl, BltBatch, 4) { return DDERR_UNSUPPORTED; }
NATIVE(ddsimpl, BltFast, 6) {
    ddsurf *d = S(a[0]), *s = S(a[3]); if (!d->px || !s->px) return DDERR_GENERIC;
    rc sr; if (!rect_of(s, a[4], &sr)) return DD_OK;
    rc dr = {(int)a[1], (int)a[2], (int)a[1] + sr.r - sr.l, (int)a[2] + sr.b - sr.t};
    { static int n; if (dd_trace() && n++ < 40) TR("BltFast %dx%d at %d,%d <- %dx%d [%d,%d,%d,%d] flags %#x\n", d->w, d->h, (int)a[1], (int)a[2], s->w, s->h, sr.l, sr.t, sr.r, sr.b, a[5]); }
    int key = (a[5] & 1) && s->has_srckey;
    blit(d, dr, s, sr, key, s->srckey_lo, s->srckey_hi < s->srckey_lo ? s->srckey_lo : s->srckey_hi, 0, 0);
    if (d->primary) touched(d);
    return DD_OK;
}
NATIVE(ddsimpl, DeleteAttachedSurface, 3) { ddsurf *s = S(a[0]); if (a[2] && s->zbuf == S(a[2])) s->zbuf = 0; return DD_OK; }
NATIVE(ddsimpl, EnumAttachedSurfaces, 3) {
    ddsurf *s = S(a[0]); int sl = VER(a[0]);
    ddsurf *list[2] = {s->back, s->zbuf};
    for (int i = 0; i < 2; i++) if (list[i]) {
        uint32_t sz = sl >= 3 ? 124 : 108; uint8_t *ds = lo_alloc(sz, 1); *(uint32_t *)ds = sz; fill_desc(list[i], ds, sl >= 3);
        list[i]->o.ref++; uint32_t args[3] = {s_ifc(list[i], sl), A32(ds), a[1]};
        uint32_t r = (uint32_t)pe2_callback(a[2], args, 3); lo_free(ds); if (!r) break;
    }
    return DD_OK;
}
NATIVE(ddsimpl, EnumOverlayZOrders, 4) { return DD_OK; }
NATIVE(ddsimpl, Flip, 3) {
    ddsurf *f = S(a[0]); if (!f->primary || f->chain_n < 2) { if (f->dd) show(f->dd); return DD_OK; }
    /* the pictures move one step along the chain; the objects stay where the program holds them */
    uint8_t *front = f->chain[0]->px;
    for (int i = 0; i < f->chain_n - 1; i++) f->chain[i]->px = f->chain[i + 1]->px;
    f->chain[f->chain_n - 1]->px = front;
    show(f->dd);
    return DD_OK;
}
NATIVE(ddsimpl, GetAttachedSurface, 3) {
    ddsurf *s = S(a[0]); uint32_t want = a[1] ? *(uint32_t *)P(a[1]) : 0;
    ddsurf *t = (want & 0x20000) ? s->zbuf : (want & (0x4 | 0x10 | 0x8)) ? s->back : s->back ? s->back : s->zbuf;
    if (!t) { if (a[2]) PUTOBJ(a[2], 0); return DDERR_NOTFOUND; }
    t->o.ref++; PUTOBJ(a[2], s_ifc(t, VER(a[0]))); return DD_OK;
}
NATIVE(ddsimpl, GetBltStatus, 2) { return DD_OK; }
NATIVE(ddsimpl, GetCaps, 2) { uint32_t *c = a[1] ? P(a[1]) : 0; if (!c) return DDERR_INVALIDPARAMS; c[0] = S(a[0])->caps; if (VER(a[0]) >= 3) c[1] = c[2] = c[3] = 0; return DD_OK; }
NATIVE(ddsimpl, GetClipper, 2) { ddsurf *s = S(a[0]); if (!s->clip) return DDERR_NOCLIPPERATTACHED; s->clip->o.ref++; PUTOBJ(a[1], ifc(&s->clip->o, vt_c, 0)); return DD_OK; }
NATIVE(ddsimpl, GetColorKey, 3) {
    ddsurf *s = S(a[0]); uint32_t *k = a[2] ? P(a[2]) : 0; if (!k) return DDERR_INVALIDPARAMS;
    if ((a[1] & 8) && s->has_srckey) { k[0] = s->srckey_lo; k[1] = s->srckey_hi; return DD_OK; }
    if ((a[1] & 2) && s->has_dstkey) { k[0] = s->dstkey_lo; k[1] = s->dstkey_hi; return DD_OK; }
    return 0x88760215u;   /* DDERR_NOCOLORKEY */
}
/* GDI on a surface (text, mostly): a 32-bit memory device context over a copy of the pixels, copied back at
   ReleaseDC. Where the window layer has no real drawing (the classic game runtime) the text is simply not drawn. */
NATIVE(ddsimpl, GetDC, 2) {
    ddsurf *s = S(a[0]); if (!s->px || !a[1]) return DDERR_INVALIDPARAMS;
    if (s->dc) { PUTOBJ(a[1], s->dc); return DD_OK; }
    static pe2_fn cdc, dib, sel; if (!cdc) { cdc = pe2_native_fn("gdi32.dll", "CreateCompatibleDC"); dib = pe2_native_fn("gdi32.dll", "CreateDIBSection"); sel = pe2_native_fn("gdi32.dll", "SelectObject"); }
    if (!cdc || !dib || !sel) return DDERR_CANTCREATEDC;
    uint32_t z = 0; uint32_t dc = (uint32_t)cdc(&z); if (!dc) return DDERR_CANTCREATEDC;
    uint32_t *bi = lo_alloc(40 + 16, 1); bi[0] = 40; bi[1] = (uint32_t)s->w; bi[2] = (uint32_t)-s->h; ((uint16_t *)bi)[6] = 1; ((uint16_t *)bi)[7] = 32;
    uint32_t *pbits = lo_alloc(4, 1); uint32_t da[6] = {dc, A32(bi), 0, A32(pbits), 0, 0};
    uint32_t bmp = (uint32_t)dib(da); uint8_t *bits = P(*pbits); lo_free(pbits); lo_free(bi);
    if (!bmp || !bits) return DDERR_CANTCREATEDC;
    uint32_t sa[2] = {dc, bmp}; sel(sa);
    for (int y = 0; y < s->h; y++) for (int x = 0; x < s->w; x++) ((uint32_t *)bits)[y * s->w + x] = to_bgra(s, get_px(s, x, y)) & 0xFFFFFF;
    s->dc = dc; s->dcbmp = bmp; s->dcbits = bits;
    PUTOBJ(a[1], dc); return DD_OK;
}
NATIVE(ddsimpl, ReleaseDC, 2) {
    ddsurf *s = S(a[0]); if (!s->dc) return DD_OK;
    for (int y = 0; y < s->h; y++) for (int x = 0; x < s->w; x++) {
        uint32_t c = ((uint32_t *)s->dcbits)[y * s->w + x] | 0xFF000000u;
        if (c != (to_bgra(s, get_px(s, x, y)) | 0xFF000000u)) put_px(s, x, y, from_bgra(s, c));   /* only what GDI changed */
    }
    static pe2_fn ddc, dob; if (!ddc) { ddc = pe2_native_fn("gdi32.dll", "DeleteDC"); dob = pe2_native_fn("gdi32.dll", "DeleteObject"); }
    if (ddc) { uint32_t x = s->dc; ddc(&x); } if (dob) { uint32_t x = s->dcbmp; dob(&x); }
    s->dc = 0; s->dcbmp = 0; s->dcbits = 0;
    if (s->primary) touched(s);
    return DD_OK;
}
NATIVE(ddsimpl, GetFlipStatus, 2) { return DD_OK; }
NATIVE(ddsimpl, GetOverlayPosition, 3) { return DDERR_UNSUPPORTED; }
NATIVE(ddsimpl, GetPalette, 2) { ddsurf *s = S(a[0]); if (!s->pal) return DDERR_NOPALETTEATTACHED; s->pal->o.ref++; PUTOBJ(a[1], ifc(&s->pal->o, vt_p, 0)); return DD_OK; }
NATIVE(ddsimpl, GetPixelFormat, 2) { if (!a[1]) return DDERR_INVALIDPARAMS; fill_pf(S(a[0]), P(a[1])); return DD_OK; }
NATIVE(ddsimpl, GetSurfaceDesc, 2) { if (!a[1]) return DDERR_INVALIDPARAMS; fill_desc(S(a[0]), P(a[1]), VER(a[0]) >= 3); return DD_OK; }
NATIVE(ddsimpl, Initialize, 3) { return DD_OK; }
NATIVE(ddsimpl, IsLost, 1) { return DD_OK; }
NATIVE(ddsimpl, Lock, 5) {
    ddsurf *s = S(a[0]); uint8_t *ds = a[2] ? P(a[2]) : 0; if (!ds || !s->px) return DDERR_INVALIDPARAMS;
    fill_desc(s, ds, VER(a[0]) >= 3); ((uint32_t *)ds)[1] |= 0x800;   /* LPSURFACE */
    rc r; uint8_t *p = s->px;
    if (a[1] && rect_of(s, a[1], &r)) p += r.t * s->pitch + r.l * (s->bpp / 8);
    ((uint32_t *)ds)[9] = A32(p);
    { static int n; if (dd_trace() && n++ < 40) TR("Lock %dx%d %d bpp pitch %d rect %s flags %#x%s\n", s->w, s->h, s->bpp, s->pitch, a[1] ? "yes" : "none", a[3], s->primary ? " (primary)" : ""); }
    return DD_OK;
}
NATIVE(ddsimpl, Restore, 1) { return DD_OK; }
NATIVE(ddsimpl, SetClipper, 2) { ddsurf *s = S(a[0]); s->clip = a[1] ? IMPL(a[1]) : 0; return DD_OK; }
NATIVE(ddsimpl, SetColorKey, 3) {
    ddsurf *s = S(a[0]); const uint32_t *k = a[2] ? P(a[2]) : 0;
    if (a[1] & 8) { s->has_srckey = k != 0; if (k) { s->srckey_lo = k[0]; s->srckey_hi = k[1] < k[0] ? k[0] : k[1]; } }
    if (a[1] & 2) { s->has_dstkey = k != 0; if (k) { s->dstkey_lo = k[0]; s->dstkey_hi = k[1]; } }
    return DD_OK;
}
NATIVE(ddsimpl, SetOverlayPosition, 3) { return DDERR_UNSUPPORTED; }
NATIVE(ddsimpl, SetPalette, 2) {
    ddsurf *s = S(a[0]); s->pal = a[1] ? IMPL(a[1]) : 0;
    if (s->primary) { g_last_primary = s; for (int i = 1; i < s->chain_n; i++) s->chain[i]->pal = s->pal; touched(s); }
    return DD_OK;
}
NATIVE(ddsimpl, Unlock, 2) { ddsurf *s = S(a[0]); if (s->primary) touched(s); return DD_OK; }
NATIVE(ddsimpl, UpdateOverlay, 6) { return DDERR_UNSUPPORTED; }
NATIVE(ddsimpl, UpdateOverlayDisplay, 2) { return DDERR_UNSUPPORTED; }
NATIVE(ddsimpl, UpdateOverlayZOrder, 3) { return DDERR_UNSUPPORTED; }
NATIVE(ddsimpl, GetDDInterface, 2) { ddsurf *s = S(a[0]); if (!s->dd) return DDERR_GENERIC; s->dd->o.ref++; PUTOBJ(a[1], dd_ifc(s->dd, VER(a[0]) == 4 ? 3 : VER(a[0]) == 3 ? 2 : 0)); return DD_OK; }
NATIVE(ddsimpl, PageLock, 2) { return DD_OK; }
NATIVE(ddsimpl, PageUnlock, 2) { return DD_OK; }
NATIVE(ddsimpl, SetSurfaceDesc, 3) { return DDERR_UNSUPPORTED; }
NATIVE(ddsimpl, SetPrivateData, 5) { return DD_OK; }
NATIVE(ddsimpl, GetPrivateData, 4) { return DDERR_NOTFOUND; }
NATIVE(ddsimpl, FreePrivateData, 2) { return DD_OK; }
NATIVE(ddsimpl, GetUniquenessValue, 2) { if (a[1]) *(uint32_t *)P(a[1]) = S(a[0])->uniq; return DD_OK; }
NATIVE(ddsimpl, ChangeUniquenessValue, 1) { S(a[0])->uniq++; return DD_OK; }
NATIVE(ddsimpl, SetPriority, 2) { return DD_OK; }
NATIVE(ddsimpl, GetPriority, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return DD_OK; }
NATIVE(ddsimpl, SetLOD, 2) { return DD_OK; }
NATIVE(ddsimpl, GetLOD, 2) { if (a[1]) *(uint32_t *)P(a[1]) = 0; return DD_OK; }
