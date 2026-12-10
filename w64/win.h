/* Windows inside windows: parents, children, painting, focus, scroll bars, menus, dialogs. Included by user32.m. */
#include "gdi.h"
#define W(h) ((uint64_t)(h) > 0x10000 && (uint64_t)(h) < 0xffff800000000000ull && ((w64win *)(h))->magic == 0x57363457 ? (w64win *)(h) : 0)
static int32_t imax(int32_t a, int32_t b) { return a > b ? a : b; } static int32_t imin(int32_t a, int32_t b) { return a < b ? a : b; }
static uint16_t *w16(const char *s) { int n = s ? (int)strlen(s) : 0; uint16_t *o = malloc(n * 2 + 2); for (int i = 0; i < n; i++) o[i] = (uint8_t)s[i]; o[n] = 0; return o; }
static int wl(const uint16_t *s) { int n = 0; while (s && s[n]) n++; return n; }
static uint16_t *wdup(const uint16_t *s) { int n = wl(s); uint16_t *o = malloc(n * 2 + 2); memcpy(o, s ? s : o, n * 2); o[n] = 0; return o; }
static NSString *ns(const uint16_t *s) { return [NSString stringWithCharacters:s length:wl(s)]; }
static uint16_t *fromns(NSString *s) { uint16_t *o = malloc(s.length * 2 + 2); [s getCharacters:o range:NSMakeRange(0, s.length)]; o[s.length] = 0; return o; }
static int trace(void) { static int t = -1; if (t < 0) t = getenv("W64_TRACE") != 0; return t; }
static w64win *top(w64win *w) { while (w->parent) w = w->parent; return w; }
void *w64_top(void *w) { return top(w); }
void w64_client_size(void *p, int *a, int *b) { w64win *w = p; *a = w->rw; *b = w->rh; }
NSView *w64_view(void *h) { w64win *w = W(h); return w && w->win ? w->win.contentView : nil; }
/* A game that takes DirectDraw's exclusive fullscreen mode on a small popup (Road Rash: WS_POPUP | WS_EX_TOPMOST,
   640 x 480) is shown in a window, not on the whole screen; borderless, it could not be moved and floated above every
   other window. It gets a title bar instead, at the same content size (the program's coordinates stay one to one),
   at the normal window level. A popup about as large as the screen stays as it is. */
void w64_game_frame(void *h) {
    w64win *w = W(h); if (!w || !w->win || w->parent || w->owner) return;
    on_main(^{ @autoreleasepool {
        if (w->win.styleMask != NSWindowStyleMaskBorderless) return;
        NSRect c = [w->win contentRectForFrameRect:w->win.frame], sf = [NSScreen mainScreen].frame;
        if (c.size.width >= sf.size.width * 0.9 || c.size.height >= sf.size.height * 0.9) return;
        w->gframe = 1; w->win.styleMask = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable;
        [w->win setContentSize:c.size]; w->win.level = NSNormalWindowLevel;
        if (!w->win.title.length) w->win.title = NSProcessInfo.processInfo.processName;
        [w->win center];
    } });
}
struct gdc; NSView *w64_dc_view(void *dc);   /* the window a device context draws on (OpenGL: w64/wgl.m) */
#define SBW 16
static void inset(w64win *w, int *l, int *t, int *r, int *b) { int e = 0; if (w->parent) { if (w->ex & 0x200) e = 2; else if (w->style & 0x800000) e = 1; } *l = *t = *r = *b = e; if (w->sbon[1] && (w->style & 0x200000)) *r += SBW; if (w->sbon[0] && (w->style & 0x100000)) *b += SBW; }
static void csize(w64win *w, int *cw, int *ch) { int l, t, r, b; inset(w, &l, &t, &r, &b); *cw = imax(0, w->rw - l - r); *ch = imax(0, w->rh - t - b); }
/* origin of the window (wo) and of its client area (co), inside the top window */
static void wo(w64win *w, int *x, int *y); static void co(w64win *w, int *x, int *y) { int l, t, r, b; wo(w, x, y); inset(w, &l, &t, &r, &b); *x += l; *y += t; }
static void wo(w64win *w, int *x, int *y) { if (!w->parent) { *x = *y = 0; return; } co(w->parent, x, y); *x += w->rx; *y += w->ry; }
static void cscreen(w64win *w, int *x, int *y) { w64win *t = top(w); co(w, x, y); *x += t->rx; *y += t->ry; }
static int shown(w64win *w) { for (; w; w = w->parent) if (!(w->parent ? w->style & 0x10000000 : w->shown)) return 0; return 1; }
static int usable(w64win *w) { for (; w; w = w->parent) if (w->style & 0x08000000) return 0; return 1; }
static gobj *visrgn(w64win *w, int nc, int keepkids) { int x, y, cw, ch; if (nc) { wo(w, &x, &y); cw = w->rw; ch = w->rh; } else { co(w, &x, &y); csize(w, &cw, &ch); } int32_t r[4] = {x, y, x + cw, y + ch}; for (w64win *p = w->parent; p; p = p->parent) { int a, b, c, d; co(p, &a, &b); csize(p, &c, &d); r[0] = imax(r[0], a); r[1] = imax(r[1], b); r[2] = imin(r[2], a + c); r[3] = imin(r[3], b + d); } if (!shown(w)) r[2] = r[0]; gobj *g = w64_rg(1, r);
    if (!nc && !keepkids && (w->style & 0x02000000 || w->kid)) for (w64win *k = w->kid; k; k = k->next) if (k->style & 0x10000000 && !k->clear) { int a, b; wo(k, &a, &b); int32_t q[4] = {a, b, a + k->rw, b + k->rh}; gobj *h = w64_rg(1, q), *n = w64_rg_op(g, h, 4); w64_rg_free(h); w64_rg_free(g); g = n; }
    if (nc) { int l, t, rr, b; inset(w, &l, &t, &rr, &b); int32_t q[4] = {x + l, y + t, x + w->rw - rr, y + w->rh - b}; gobj *h = w64_rg(1, q), *n = w64_rg_op(g, h, 4); w64_rg_free(h); w64_rg_free(g); g = n; }
    for (w64win *v = w; v->parent; v = v->parent) if (v->style & 0x04000000) for (w64win *s = v->parent->kid; s && s != v; s = s->next) if (s->style & 0x10000000 && !s->clear) { int a, b; wo(s, &a, &b); int32_t q[4] = {a, b, a + s->rw, b + s->rh}; gobj *h = w64_rg(1, q), *n = w64_rg_op(g, h, 4); w64_rg_free(h); w64_rg_free(g); g = n; } return g; }
static gdc *wdc(w64win *w, int nc) { int x, y; if (nc) wo(w, &x, &y); else co(w, &x, &y); gdc *d = w64_dc(w, visrgn(w, nc, 0), x, y); return d; }
U(GetDC, void *, void *h) { w64win *w = W(h); if (!w || w->msgonly) { gdc *d = w64_dc(0, 0, 0, 0); if (d && (!h || w)) d->screen = !h || (w && !strcmp(w->cls, "#32769")); return d; } if (w->ownDC) { gdc *d = w->ownDC; int x, y; co(w, &x, &y); d->ox = x; d->oy = y; w64_rg_free(d->vis); d->vis = visrgn(w, 0, 0); w64_rg_free(d->eff); d->eff = d->clip ? w64_rg_op(d->vis, d->clip, 1) : w64_rg_op(d->vis, 0, 5); return d; } gdc *d = wdc(w, 0); if (w->cs & 0x20) w->ownDC = d; return d; }
NSView *w64_dc_view(void *dc) { gdc *d = dc; return d && d->win ? w64_view(d->win) : nil; }
U(GetDCEx, void *, void *h, gobj *r, uint32_t f) { w64win *w = W(h); if (!w) return w64_dc(0, 0, 0, 0); return f & 1 ? wdc(w, 1) : wdc(w, 0); }
U(GetWindowDC, void *, void *h) { w64win *w = W(h); if (!w || (w->msgonly && !strcmp(w->cls, "#32769"))) { gdc *d = w64_dc(0, 0, 0, 0); if (d) d->screen = 1; return d; } int x, y; wo(w, &x, &y); int32_t r[4] = {x, y, x + w->rw, y + w->rh}; return w64_dc(w, w64_rg(1, r), x, y); }
U(ReleaseDC, int, void *h, gdc *d) { w64win *w = W(h); if (w && w->ownDC == d) return 1; w64_dc_free(d); return 1; }
U(WindowFromDC, void *, gdc *d) { return d ? d->win : 0; }
/* what needs drawing */
static void inval(w64win *w, const int32_t *r, int erase, int deep) { if (!w || w->msgonly) return; int cw, ch; csize(w, &cw, &ch); int32_t q[4] = {0, 0, cw, ch}; if (r) { q[0] = imax(0, r[0]); q[1] = imax(0, r[1]); q[2] = imin(cw, r[2]); q[3] = imin(ch, r[3]); } if (q[0] < q[2] && q[1] < q[3]) { if (!w->dirty) memcpy(w->dr, q, 16); else { w->dr[0] = imin(w->dr[0], q[0]); w->dr[1] = imin(w->dr[1], q[1]); w->dr[2] = imax(w->dr[2], q[2]); w->dr[3] = imax(w->dr[3], q[3]); } w->dirty = 1; if (erase) w->erase = 1; }
    if (deep) for (w64win *k = w->kid; k; k = k->next) if (k->style & 0x10000000) { int32_t z[4], *pz = 0; if (r) { int l, t, rr, b; inset(k, &l, &t, &rr, &b); z[0] = r[0] - k->rx - l; z[1] = r[1] - k->ry - t; z[2] = r[2] - k->rx - l; z[3] = r[3] - k->ry - t; if (z[2] <= -l || z[3] <= -t || z[0] >= k->rw || z[1] >= k->rh) continue; pz = z; } k->ncdirty = 1; inval(k, pz, erase, 1); } }
static void invalall(w64win *w) { w->ncdirty = 1; inval(w, 0, 1, 1); }
static void under(w64win *w) { if (w->parent) { int32_t r[4] = {w->rx, w->ry, w->rx + w->rw, w->ry + w->rh}; inval(w->parent, r, 1, 1); } }
static void ncpaint(w64win *w);
static int paintbg(w64win *w, gdc *d) { gobj *b = w->br; if (!b) return 0; int32_t r[4] = {0, 0}; csize(w, r + 2, r + 3); WINAPI64 int (*fr)(gdc *, const int32_t *, gobj *) = w64_native_fn("user32.dll", "FillRect"); fr(d, r, b); return 1; }
static void dopaint_nc(w64win *w) { if (w->ncdirty) { w->ncdirty = 0; wsend(w, 0x85, 1, 0); } }
U(BeginPaint, void *, void *h, uint8_t *ps) { memset(ps, 0, 72); w64win *w = W(h); if (!w) return 0; dopaint_nc(w); int32_t cw, ch; csize(w, &cw, &ch); int32_t r[4] = {0, 0, 0, 0}; if (w->dirty) memcpy(r, w->dr, 16); r[2] = imin(r[2], cw); r[3] = imin(r[3], ch); int er = w->erase; w->dirty = w->erase = 0; gdc *d = w_user32_GetDC(w); if (!w->whole) { int x, y; co(w, &x, &y); int32_t q[4] = {x + r[0], y + r[1], x + r[2], y + r[3]}; gobj *g = w64_rg(1, q), *n = w64_rg_op(d->vis, g, 1); w64_rg_free(g); w64_rg_free(d->vis); d->vis = n; w64_rg_free(d->eff); d->eff = d->clip ? w64_rg_op(n, d->clip, 1) : w64_rg_op(n, 0, 5); } int left = 0; if (er) left = !wsend(w, 0x14, (uint64_t)d, 0); memcpy(ps, &d, 8); memcpy(ps + 8, &left, 4); memcpy(ps + 12, r, 16); if (trace()) fprintf(stderr, "paint %p %s %d,%d-%d,%d\n", w, w->cls, r[0], r[1], r[2], r[3]); return d; }
U(EndPaint, int, void *h, uint8_t *ps) { gdc *d; memcpy(&d, ps, 8); if (d) w_user32_ReleaseDC(h, d); return 1; }
U(InvalidateRect, int, void *h, const int32_t *r, int e) { w64win *w = W(h); if (!w) { if (!h) for (int i = 0; i < g_nw; i++) if (g_w[i] && !g_w[i]->parent && g_w[i]->shown) invalall(g_w[i]); return 1; } inval(w, r, e, !(w->style & 0x02000000)); return 1; }
U(InvalidateRgn, int, void *h, gobj *g, int e) { w64win *w = W(h); if (w) { if (g && g->nr) for (int i = 0; i < g->nr; i++) inval(w, g->rr + 4 * i, e, 0); else inval(w, 0, e, 0); } return 1; }
U(ValidateRect, int, void *h, const int32_t *r) { w64win *w = W(h); if (w) { if (!r || !w->dirty || (r[0] <= w->dr[0] && r[1] <= w->dr[1] && r[2] >= w->dr[2] && r[3] >= w->dr[3])) w->dirty = w->erase = 0; } return 1; }
U(ValidateRgn, int, void *h, void *g) { return w_user32_ValidateRect(h, 0); }
U(GetUpdateRect, int, void *h, int32_t *r, int e) { w64win *w = W(h); int32_t q[4] = {0}; if (w && w->dirty) memcpy(q, w->dr, 16); if (r) memcpy(r, q, 16); return q[2] > q[0]; }
U(GetUpdateRgn, int, void *h, gobj *g, int e) { w64win *w = W(h); int32_t q[4] = {0}; if (w && w->dirty) memcpy(q, w->dr, 16); gobj *n = w64_rg(1, q); free(g->rr); g->rr = n->rr; g->nr = n->nr; free(n); return g->nr ? 2 : 1; }
static void updatetree(w64win *w, int deep) { if (!shown(w)) return; dopaint_nc(w); if (w->dirty) wsend(w, 0xf, 0, 0); if (deep) for (w64win *k = w->kid, *n; k; k = n) { n = k->next; if (k->style & 0x10000000) updatetree(k, 1); } }
U(UpdateWindow, int, void *h) { w64win *w = W(h); if (w) updatetree(w, 1); return 1; }
U(RedrawWindow, int, void *h, const int32_t *r, gobj *g, uint32_t f) { w64win *w = W(h); if (!w) return 1; if (f & 1) { int32_t b[4]; if (g && g->nr) { memcpy(b, g->rr, 16); for (int i = 1; i < g->nr; i++) { b[0] = imin(b[0], g->rr[4*i]); b[1] = imin(b[1], g->rr[4*i+1]); b[2] = imax(b[2], g->rr[4*i+2]); b[3] = imax(b[3], g->rr[4*i+3]); } r = b; } if (f & 0x400) w->ncdirty = 1; inval(w, r, f & 4, !(f & 0x40)); } if (f & 8) w->dirty = 0; if (f & 0x100) updatetree(w, !(f & 0x40)); return 1; }
U(LockWindowUpdate, int, void *h) { return 1; }
static w64win *nextdirty(w64win *w, uint32_t tid) { if (w->tid == tid && (w->dirty || w->ncdirty)) return w; for (w64win *k = w->kid; k; k = k->next) if (k->style & 0x10000000) { w64win *r = nextdirty(k, tid); if (r) return r; } return 0; }
static int paintmsg(msg64 *o, w64win *f) { uint32_t me = self(); for (int i = 0; i < g_nw; i++) { w64win *w = g_w[i]; if (!w || w->parent || !w->shown) continue; w64win *d; while ((d = nextdirty(w, me))) { if (!d->dirty) { dopaint_nc(d); continue; } int cw, ch; csize(d, &cw, &ch); if (!cw || !ch) { d->dirty = 0; continue; } if (f && f != (w64win *)-1 && d != f) break; memset(o, 0, sizeof *o); o->h = d; o->m = 0xf; o->t = (uint32_t)(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000); return 1; } } return 0; }
static int anydirty(void) { uint32_t me = self(); for (int i = 0; i < g_nw; i++) if (g_w[i] && !g_w[i]->parent && g_w[i]->shown && nextdirty(g_w[i], me)) return 1; return 0; }
/* the text cursor */
static struct { w64win *w; int x, y, cw, ch, hid; } g_car; static int g_carph;
void w64_caret_box(void *t, int32_t *r) { w64win *w = W(g_car.w); if (!w || g_car.hid > 0 || top(w) != t || g_focus != w || !g_carph) return; int x, y; co(w, &x, &y); r[0] = x + g_car.x; r[1] = y + g_car.y; r[2] = r[0] + g_car.cw; r[3] = r[1] + g_car.ch; }
static void blink(int force) { w64win *w = W(g_car.w); if (!w) return; static uint64_t t0; uint64_t t = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000; if (force) { t0 = t; g_carph = 1; w64_surface_dirty(top(w)); return; } if (t - t0 >= 530) { t0 = t; g_carph = !g_carph; w64_surface_dirty(top(w)); } }
U(CreateCaret, int, void *h, gobj *b, int cw, int ch) { g_car.w = W(h); g_car.cw = cw > 0 ? cw : 1; g_car.ch = ch > 0 ? ch : 14; if ((uint64_t)b > 0x10000 && b->kind == 1) { g_car.cw = b->w; g_car.ch = abs(b->h); } g_car.hid = 1; return 1; }
U(DestroyCaret, int, void) { w64win *w = W(g_car.w); if (w) w64_surface_dirty(top(w)); g_car.w = 0; return 1; }
U(ShowCaret, int, void *h) { if (g_car.hid > 0) g_car.hid--; blink(1); return 1; }
U(HideCaret, int, void *h) { g_car.hid++; blink(1); return 1; }
U(SetCaretPos, int, int x, int y) { g_car.x = x; g_car.y = y; blink(1); return 1; }
U(GetCaretPos, int, int32_t *p) { p[0] = g_car.x; p[1] = g_car.y; return 1; }
U(SetCaretBlinkTime, int, uint32_t t) { return 1; }
/* focus */
static w64win *g_cap, *g_hov;
static w64win *setfocus(w64win *w) { w64win *o = g_focus; if (o == w) return o; g_focus = w; if (w) top(w)->lastf = w; if (W(o)) wsend(o, 8, (uint64_t)w, 0); if (g_focus == w && w) wsend(w, 7, (uint64_t)o, 0); if (trace()) fprintf(stderr, "focus %p %s\n", w, w ? w->cls : ""); return o; }
U(SetFocus, void *, void *h) { w64win *w = W(h); if (h && !w) return 0; if (w && !usable(w)) return 0; return setfocus(w); }
U(GetFocus, void *, void) { return W(g_focus) && g_focus->tid == self() ? g_focus : 0; }
U(GetActiveWindow, void *, void) { return W(g_focus) ? top(g_focus) : 0; }
U(GetForegroundWindow, void *, void) { return W(g_focus) ? top(g_focus) : 0; }
U(SetCapture, void *, void *h) { w64win *o = W(g_cap); g_cap = W(h); if (o && o != g_cap) wsend(o, 0x215, 0, (int64_t)h); return o; }
U(ReleaseCapture, int, void) { w64win *o = W(g_cap); g_cap = 0; if (o) wsend(o, 0x215, 0, 0); return 1; }
U(GetCapture, void *, void) { return W(g_cap); }
static void activate(w64win *t) { on_main(^{ [NSApp activateIgnoringOtherApps:YES]; [t->win makeKeyAndOrderFront:nil]; }); w64win *f = W(t->lastf); if (!f || top(f) != t || !usable(f)) f = t; wsend(t, 6, 1, 0); if (!W(g_focus) || top(g_focus) != t) setfocus(f); }
U(SetForegroundWindow, int, void *h) { w64win *w = W(h); if (w && !w->parent && w->win && w->shown) activate(w); return 1; }
U(SetActiveWindow, void *, void *h) { w64win *o = W(g_focus) ? top(g_focus) : 0; w_user32_SetForegroundWindow(h); return o; }

/* position */
static void sized(w64win *w, int ow, int oh, int moved) { int cw, ch, x, y; csize(w, &cw, &ch); if (w->rw != ow || w->rh != oh) { invalall(w); } uint8_t b[40] = {0}; memcpy(b, &w, 8); int32_t v[5] = {w->rx, w->ry, w->rw, w->rh, 0x14 | (w->rw == ow && w->rh == oh ? 1 : 0) | (moved ? 0 : 2)}; memcpy(b + 16, v, 20); wsend(w, 0x47, 0, (int64_t)b); }
static void relink(w64win *w, w64win *after) { w64win *p = w->parent; if (!p) return; w64win **q = &p->kid; while (*q && *q != w) q = &(*q)->next; if (*q) *q = w->next; if (after == (w64win *)1) { q = &p->kid; while (*q) q = &(*q)->next; } else if (after == 0 || (int64_t)after < 0) q = &p->kid; else { q = &p->kid; while (*q && *q != after) q = &(*q)->next; if (*q) q = &(*q)->next; } w->next = *q; *q = w; }
static void showwin(w64win *o, int cmd);
/* A window with a title bar sized to the whole screen: the program counts the caption as GetSystemMetrics says (no
   height here), so its client area is the screen, and the Mac's title bar pushed the bottom of it past the screen's
   edge (Max Payne's menu lost the lower half of its help line). A client area that covers the screen is a full-screen
   game, as on Windows: the window loses its title bar and covers the screen. Any other frame that would run off the
   screen is fitted to its usable area. Called on the main thread with the content rectangle asked for. */
static NSRect fit_screen(NSWindow *nw, NSRect c) {
    NSScreen *sc = nw.screen ? nw.screen : [NSScreen mainScreen]; NSRect v = sc.visibleFrame, sf = sc.frame;
    if (nw.styleMask != NSWindowStyleMaskBorderless && c.size.width >= sf.size.width && c.size.height >= sf.size.height) {
        nw.styleMask = NSWindowStyleMaskBorderless;
        NSApp.presentationOptions |= NSApplicationPresentationAutoHideMenuBar | NSApplicationPresentationAutoHideDock;   /* while the app is in front */
        return sf;
    }
    NSRect fr = [nw frameRectForContentRect:c];
    if (nw.styleMask == NSWindowStyleMaskBorderless) return fr;
    if (fr.size.width > v.size.width) { fr.size.width = v.size.width; fr.origin.x = v.origin.x; }
    if (fr.size.height > v.size.height) fr.size.height = v.size.height;
    if (NSMaxY(fr) > NSMaxY(v)) fr.origin.y = NSMaxY(v) - fr.size.height;
    if (fr.origin.y < v.origin.y) fr.origin.y = v.origin.y;
    if (NSMaxX(fr) > NSMaxX(v)) fr.origin.x = NSMaxX(v) - fr.size.width;
    if (fr.origin.x < v.origin.x) fr.origin.x = v.origin.x;
    return fr;
}
static int setpos(w64win *w, void *after, int x, int y, int cx, int cy, uint32_t f) { if (!w) return 0; if (w->msgonly) return 1; if (trace()) fprintf(stderr, "win: pos %p %s %d,%d %dx%d %x\n", w, w->cls, x, y, cx, cy, f);
    uint8_t b[40] = {0}; memcpy(b, &w, 8); memcpy(b + 8, &after, 8); int32_t v[5] = {x, y, cx, cy, (int)f}; memcpy(b + 16, v, 20); if (!(f & 0x400)) wsend(w, 0x46, 0, (int64_t)b); memcpy(v, b + 16, 20); x = v[0]; y = v[1]; cx = v[2]; cy = v[3]; f = v[4]; if (cx < 0) cx = 0; if (cy < 0) cy = 0; int ow = w->rw, oh = w->rh, ox = w->rx, oy = w->ry; int vis = w->parent ? shown(w) : 0;
    int nx = f & 2 ? w->rx : x, ny = f & 2 ? w->ry : y, nw = f & 1 ? w->rw : cx, nh = f & 1 ? w->rh : cy; int mv = nx != ox || ny != oy, sz = nw != ow || nh != oh;
    if (w->parent) { if (vis && (mv || sz)) under(w); w->rx = nx; w->ry = ny; w->rw = nw; w->rh = nh; if (!(f & 4) && w->parent) { relink(w, after == (void *)-1 || after == (void *)-2 ? 0 : after); } if (vis && mv && !sz) invalall(w); }
    else { if (!nw || !nh) { nw = imax(nw, 1); nh = imax(nh, 1); } w->rx = nx; w->ry = ny; w->rw = nw; w->rh = nh; if (w->win && (mv || sz)) { double H = w64_screen().height; NSRect c = NSMakeRect(nx, H - ny - nh, nw, nh); on_main(^{ [w->win setFrame:fit_screen(w->win, c) display:YES]; }); } if (!(f & 4) && w->win && w->shown && !(f & 0x10)) on_main(^{ [w->win orderFront:nil]; }); }
    if (f & 0x80 && (w->parent ? w->style & 0x10000000 : w->shown)) { if (w->parent) { under(w); w->style &= ~0x10000000; } else showwin(w, 0); }
    /* SWP_FRAMECHANGED resizes only when the client area really changed (a border or scroll bar came or went): MFC
       frames it during WM_CREATE, and an unconditional WM_SIZE laid out WinMerge's splitter before it had its panes */
    int fc = 0; if (f & 0x20 && !sz) { int cw, ch; csize(w, &cw, &ch); fc = w->lcset && (cw != w->lcw || ch != w->lch); }
    if (mv || sz || f & 0x20) { sized(w, fc ? ow - 1 : ow, oh, mv); } else wsend(w, 0x47, 0, (int64_t)b);
    if (f & 0x40) showwin(w, f & 0x10 ? 4 : 5); return 1; }
U(SetWindowPos, int, void *h, void *a, int x, int y, int cx, int cy, uint32_t f) { return setpos(W(h), a, x, y, cx, cy, f); }
U(MoveWindow, int, void *h, int x, int y, int cx, int cy, int r) { return setpos(W(h), 0, x, y, cx, cy, 0x14); }
U(BeginDeferWindowPos, void *, int n) { return calloc(1, 16); }
U(DeferWindowPos, void *, void *d, void *h, void *a, int x, int y, int cx, int cy, uint32_t f) { setpos(W(h), a, x, y, cx, cy, f); return d; }
U(EndDeferWindowPos, int, void *d) { free(d); return 1; }
int w_bring(w64win *w) { return setpos(w, 0, 0, 0, 0, 0, 3); }
U(BringWindowToTop, int, void *h) { return w_bring(W(h)); }
static void showwin(w64win *o, int cmd) { if (trace()) fprintf(stderr, "win: show %p %s %d\n", o, o->cls, cmd); if (o->msgonly) return; int was = o->parent ? (o->style & 0x10000000) != 0 : o->shown;
    if (o->parent) { if ((cmd != 0) == was) return; wsend(o, 0x18, cmd != 0, 0); if (cmd) { o->style |= 0x10000000; o->shown = 1; invalall(o); under(o); } else { o->style &= ~0x10000000; o->shown = 0; under(o); if (W(g_focus) && (g_focus == o)) setfocus(o->parent); } return; }
    if (!cmd) { if (!was) return; wsend(o, 0x18, 0, 0); o->shown = 0; o->style &= ~0x10000000; on_main(^{ [o->win orderOut:nil]; }); if (W(g_focus) && top(g_focus) == o) { w64win *ow = W(o->owner); if (ow && ow->shown) activate(ow); } return; }
    int noact = cmd == 4 || cmd == 8 || (o->ex & 0x08000000) || ((o->style & 0x80000000) && !(o->style & 0xc00000) && (o->ex & 0x80)); if (!was) wsend(o, 0x18, 1, 0); on_main(^{ if (noact) [o->win orderFront:nil]; else { [NSApp activateIgnoringOtherApps:YES]; [o->win makeKeyAndOrderFront:nil]; } if (cmd == 3 && !o->win.zoomed && o->win.styleMask & NSWindowStyleMaskResizable) [o->win zoom:nil]; }); o->shown = 1; o->style |= 0x10000000; if (!was) { int cw, ch; csize(o, &cw, &ch); invalall(o); wsend(o, 5, cmd == 3 ? 2 : 0, (int64_t)ch << 16 | cw); poschanged(o); }
    if (!noact) { wsend(o, 0x1c, 1, 0); wsend(o, 0x86, 1, 0); wsend(o, 6, 1, 0); if (!W(g_focus) || top(g_focus) != o) setfocus(o); } }
U(ShowWindow, int, void *h, int c) { w64win *w = W(h); if (!w) return 0; int was = w->parent ? (w->style & 0x10000000) != 0 : w->shown; if (c == 6 || c == 7 || c == 2) { if (w->win) on_main(^{ [w->win miniaturize:nil]; }); return was; } showwin(w, c); return was; }
U(ShowWindowAsync, int, void *h, int c) { return w_user32_ShowWindow(h, c); }
U(AnimateWindow, int, void *h, uint32_t t, uint32_t f) { return w_user32_ShowWindow(h, f & 0x10000 ? 0 : 5) | 1; }
U(ShowOwnedPopups, int, void *h, int s) { return 1; }
/* classes and creation */
typedef struct { char n[256]; wndproc p; uint32_t style; int extra, cextra; gobj *br; const uint16_t *menu; void *inst, *cur, *icon; int ansi, system; int64_t cdata[8]; } wcls; static wcls g_wc[1024]; static int g_nwc; static pthread_mutex_t g_cm = PTHREAD_MUTEX_INITIALIZER;
static gobj *sysbr(uint64_t b); static void ctl_init(void);
static int regc(const char *n, wndproc p, uint32_t st, int cx, int wx, void *inst, void *icon, void *cur, gobj *br, const uint16_t *menu, int ansi, int sys) { if (!sys) ctl_init(); pthread_mutex_lock(&g_cm); int i = 0; for (; i < g_nwc; i++) if (!strcasecmp(g_wc[i].n, n)) break; if (i < g_nwc && !sys && g_wc[i].system) { for (int j = 0; j < 1; j++) ; } if (i == g_nwc) { if (g_nwc == 1024) { pthread_mutex_unlock(&g_cm); return 0; } g_nwc++; } wcls *c = &g_wc[i]; snprintf(c->n, sizeof c->n, "%s", n); c->p = p; c->style = st; c->extra = wx; c->cextra = cx; c->inst = inst; c->icon = icon; c->cur = cur; c->br = (uint64_t)br && (uint64_t)br < 64 ? sysbr((uint64_t)br - 1) : br; c->menu = menu; c->ansi = ansi; c->system = sys; pthread_mutex_unlock(&g_cm); return 0xc000 + i; }
static const uint16_t *rid(const void *m, int ansi) { return !m || (uint64_t)m < 0x10000 || !ansi ? m : w16(m); }
static void cname(const void *n, int ansi, char *b) { if ((uint64_t)n < 0x10000) snprintf(b, 256, "#%u", (unsigned)(uint64_t)n); else if (ansi) snprintf(b, 256, "%s", (char *)n); else nrw(n, b, 256); }   /* b holds 256: a class name may be that long */
#define I32(p, o) (*(int32_t *)((uint8_t *)(p) + (o)))
#define P64(p, o) (*(void **)((uint8_t *)(p) + (o)))
static int regx(const uint8_t *c, int ansi, int ex) { if (ex) c += 4; char b[256]; cname(P64(c, (ex ? 60 : 64)), ansi, b); const uint8_t *q = ex ? c - 4 : c; if (ex) return regc(b, P64(q, 8), I32(q, 4), I32(q, 16), I32(q, 20), P64(q, 24), P64(q, 32), P64(q, 40), P64(q, 48), rid(P64(q, 56), ansi), ansi, 0); return regc(b, P64(q, 8), I32(q, 0), I32(q, 16), I32(q, 20), P64(q, 24), P64(q, 32), P64(q, 40), P64(q, 48), rid(P64(q, 56), ansi), ansi, 0); }
U(RegisterClassExA, uint16_t, const uint8_t *c) { char b[256]; cname(P64(c, 64), 1, b); return regx(c, 1, 1); }
U(RegisterClassExW, uint16_t, const uint8_t *c) { return regx(c, 0, 1); }
U(RegisterClassA, uint16_t, const uint8_t *c) { return regx(c, 1, 0); }
U(RegisterClassW, uint16_t, const uint8_t *c) { return regx(c, 0, 0); }
U(UnregisterClassA, int, void *a, void *b) { return 1; }
U(UnregisterClassW, int, void *a, void *b) { return 1; }
static wcls *findc(const void *n, int ansi) { char b[256]; ctl_init(); uint64_t v = (uint64_t)n; if (v >= 0xc000 && v < 0xc000u + g_nwc) return &g_wc[v - 0xc000]; cname(n, ansi, b); if (v == 0x8002) strcpy(b, "#32770"); for (int i = 0; i < g_nwc; i++) if (!strcasecmp(g_wc[i].n, b)) return &g_wc[i]; return 0; }
static int clsinfo(const void *n, int ansi, uint8_t *o, int ex) { wcls *c = findc(n, ansi); if (!c) return 0; int k = ex ? 4 : 0; if (ex) { I32(o, 4) = c->style; } else I32(o, 0) = c->style; P64(o, 8) = c->p; I32(o, 16) = c->cextra; I32(o, 20) = c->extra; P64(o, 24) = c->inst; P64(o, 32) = c->icon; P64(o, 40) = c->cur; P64(o, 48) = c->br; P64(o, 56) = (void *)c->menu; P64(o, 64) = (void *)n; if (ex) P64(o, 72) = 0; return 0xc000 + (int)(c - g_wc); }
U(GetClassInfoExW, int, void *i, void *n, uint8_t *o) { return clsinfo(n, 0, o, 1); }
U(GetClassInfoExA, int, void *i, void *n, uint8_t *o) { return clsinfo(n, 1, o, 1); }
U(GetClassInfoW, int, void *i, void *n, uint8_t *o) { return clsinfo(n, 0, o, 0); }
U(GetClassInfoA, int, void *i, void *n, uint8_t *o) { return clsinfo(n, 1, o, 0); }
typedef struct hm hm; static void setmenu(w64win *w, hm *m); static hm *loadmenu(void *inst, const uint16_t *id); static void destroywin(w64win *w);
static w64win *mkwin(const void *cn, int ansi, const void *title, uint32_t ex, uint32_t style, int x, int y, int w, int h, w64win *par, void *menu, void *inst, void *param) { wcls *c = findc(cn, ansi); if (!c) { char b[256]; cname(cn, ansi, b); fprintf(stderr, "win: no class %s\n", b); return 0; } int msgonly = par == (w64win *)-3; w64win *pw = msgonly ? 0 : W(par); int child = (style & 0x40000000) && pw; 
    w64win *o = calloc(1, sizeof *o); o->magic = 0x57363457; o->proc = c->p; o->cs = c->style; o->br = c->br; o->klass = (int)(c - g_wc); o->inst = inst; o->ansi = c->ansi; o->nx = c->extra; o->xb = calloc(1, c->extra + 64); snprintf(o->cls, 64, "%s", c->n); o->tid = self(); o->msgonly = msgonly; o->style = style & ~0x10000000; o->ex = ex; o->sbon[0] = !!(style & 0x100000); o->sbon[1] = !!(style & 0x200000); o->sb[0].max = o->sb[1].max = 100;
    if (title && (uint64_t)title > 0x10000) o->t16 = ansi ? w16(title) : wdup(title); if (child) o->id = (uint64_t)menu; int defd = 0; if (x == (int)0x80000000) { x = child ? 0 : 60; y = child ? 0 : 60; } if (w == (int)0x80000000) { w = child ? 0 : 1280; h = child ? 0 : 720; defd = 1; } if (!child && !msgonly && (w <= 0 || h <= 0)) { if (w <= 0) w = style & 0x80000000 || pw ? 1 : 1280; if (h <= 0) h = style & 0x80000000 || pw ? 1 : 720; } if (w < 0) w = 0; if (h < 0) h = 0; o->rx = x; o->ry = y; o->rw = w; o->rh = h; o->owner = child ? 0 : pw ? top(pw) : 0;
    if (trace()) fprintf(stderr, "win: create %p %s \"%s\" style %x ex %x %d,%d %dx%d parent %p thread %u only %d\n", o, o->cls, o->t16 ? ns(o->t16).UTF8String : "", style, ex, x, y, w, h, pw, self(), msgonly);
    if (child) { o->parent = pw; w64win **q = &pw->kid; while (*q) q = &(*q)->next; *q = o; }
    else if (!msgonly) on_main(^{ @autoreleasepool { [NSApplication sharedApplication]; static int once; if (!once++) { [NSApp setActivationPolicy:w64_plugin_mode ? NSApplicationActivationPolicyAccessory : NSApplicationActivationPolicyRegular]; [NSApp finishLaunching]; } int cap = (style & 0xc00000) == 0xc00000; NSRect sf = [NSScreen mainScreen].frame; NSUInteger mask = cap ? NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | (style & 0x20000 || !o->owner ? NSWindowStyleMaskMiniaturizable : 0) | (style & 0x40000 ? NSWindowStyleMaskResizable : 0) : NSWindowStyleMaskBorderless;
        o->win = [[W64Win alloc] initWithContentRect:NSMakeRect(x, sf.size.height - y - h, w, h) styleMask:mask backing:NSBackingStoreBuffered defer:NO]; if (cap) [o->win setFrame:fit_screen(o->win, NSMakeRect(x, sf.size.height - y - h, w, h)) display:NO]; W64View *v = [[W64View alloc] initWithFrame:NSMakeRect(0, 0, w, h)]; v.wantsLayer = YES; v.layer.contentsGravity = kCAGravityTopLeft; v.layer.geometryFlipped = NO; o->win.contentView = v; o->win.releasedWhenClosed = NO; o->win.acceptsMouseMovedEvents = YES; o->win.title = o->t16 ? ns(o->t16) : @""; if (o->owner || (style & 0x80000000 && !cap)) o->win.level = ex & 8 ? NSFloatingWindowLevel : o->owner ? NSModalPanelWindowLevel - 5 : NSNormalWindowLevel; if (!cap) o->win.hasShadow = YES; W64Del *d = [W64Del new]; d->w = o; o->win.delegate = d; g_app = 1; } });
    { pthread_mutex_lock(&g_cm); int k = 0; while (k < g_nw && g_w[k]) k++; if (k < NWIN) { g_w[k] = o; if (k == g_nw) g_nw++; } else fprintf(stderr, "win: too many windows\n"); pthread_mutex_unlock(&g_cm); }
    uint64_t cs[10] = {(uint64_t)param, (uint64_t)inst, (uint64_t)menu, (uint64_t)par, (uint64_t)(uint32_t)w << 32 | (uint32_t)h, (uint64_t)(uint32_t)x << 32 | (uint32_t)y, style, (uint64_t)title, (uint64_t)cn, ex}; char *at = 0; if (ansi != c->ansi && title && (uint64_t)title > 0x10000) { if (c->ansi) { at = malloc(wl(title) + 1); nrw(title, at, wl(title) + 1); cs[7] = (uint64_t)at; } else cs[7] = (uint64_t)o->t16; }
    { uint64_t cc[2] = {(uint64_t)cs, 0}; if (cbt(3, (uint64_t)o, (int64_t)cc)) { destroywin(o); return 0; } }   /* HCBT_CREATEWND */
    if (!wsend(o, 0x81, 0, (int64_t)cs)) { destroywin(o); return 0; } if (!child && !msgonly) { hm *m = menu ? menu : c->menu ? loadmenu(c->inst, c->menu) : 0; if (m) setmenu(o, m); } if (wsend(o, 1, 0, (int64_t)cs) == -1) { if (W(o)) destroywin(o); return 0; } if (!W(o)) return 0; free(at); if (msgonly) return o;
    int cw, ch; csize(o, &cw, &ch); wsend(o, 5, 0, (int64_t)ch << 16 | cw); wsend(o, 3, 0, (int64_t)(uint16_t)o->ry << 16 | (uint16_t)o->rx); if (child && !(ex & 4)) wsend(pw, 0x210, 1 | (o->id & 0xffff) << 16, (int64_t)o); if (style & 0x10000000) showwin(o, style & 0x01000000 ? 3 : 5); return W(o); }
U(CreateWindowExA, void *, uint32_t ex, const char *c, const char *t, uint32_t st, int x, int y, int w, int h, void *p, void *m, void *i, void *pr) { return mkwin(c, 1, t, ex, st, x, y, w, h, p, m, i, pr); }
U(CreateWindowExW, void *, uint32_t ex, const uint16_t *c, const uint16_t *t, uint32_t st, int x, int y, int w, int h, void *p, void *m, void *i, void *pr) { return mkwin(c, 0, t, ex, st, x, y, w, h, p, m, i, pr); }
void w64_surface_gone(void *);
static void destroywin(w64win *w) { if (!W(w) || w->dying) return; w->dying = 1; if (w->parent && !(w->ex & 4)) wsend(w->parent, 0x210, 2 | (w->id & 0xffff) << 16, (int64_t)w); if (!w->parent && w->shown && W(g_focus) && top(g_focus) == w) { w64win *ow = W(w->owner); if (ow && ow->shown) { ow->style &= ~0; activate(ow); } } for (int i = 0; i < g_nw; i++) if (g_w[i] && g_w[i]->owner == w && g_w[i] != w) destroywin(g_w[i]); if (g_focus == w) g_focus = 0; wsend(w, 2, 0, 0); while (w->kid) { w64win *k = w->kid; destroywin(k); if (w->kid == k) w->kid = k->next; } wsend(w, 0x82, 0, 0); if (w->parent) { if (shown(w)) under(w); w64win **q = &w->parent->kid; while (*q && *q != w) q = &(*q)->next; if (*q) *q = w->next; } else if (w->win) { NSWindow *nw = w->win; on_main(^{ [nw orderOut:nil]; }); w64_surface_gone(w); }
    if (g_focus == w) g_focus = 0; if (g_cap == w) g_cap = 0; if (g_car.w == w) g_car.w = 0; pthread_mutex_lock(&g_cm); for (int i = 0; i < g_nw; i++) if (g_w[i] == w) g_w[i] = 0; pthread_mutex_unlock(&g_cm); pthread_mutex_lock(&g_m); for (int i = 0; i < 256; i++) if (g_tm[i].ms && g_tm[i].w == w) g_tm[i].ms = 0; for (uint32_t i = g_qr; i != g_qw; i++) if (g_q[i % 4096].h == w) { g_q[i % 4096].h = 0; g_q[i % 4096].m = 0; } pthread_mutex_unlock(&g_m); w->magic = 0; w->proc = 0; }
U(DestroyWindow, int, void *h) { if (!W(h)) return 0; destroywin(W(h)); return 1; }
/* The desktop window: a real handle (Qt wraps it for its Desktop widget and gives up on 0), with no Mac window of
   its own; its rectangles are the screen's */
static w64win g_desk = {.magic = 0x57363457, .msgonly = 1, .cls = "#32769", .style = 0x96000000, .shown = 1};
U(IsWindow, int, void *h) { return W(h) != 0; }
U(IsWindowVisible, int, void *h) { w64win *w = W(h); return w && shown(w); }
U(IsWindowEnabled, int, void *h) { w64win *w = W(h); return w && !(w->style & 0x08000000); }
U(EnableWindow, int, void *h, int e) { w64win *w = W(h); if (!w) return 0; int was = (w->style & 0x08000000) != 0; if (e) w->style &= ~0x08000000; else w->style |= 0x08000000; if (was == !!e) { if (!e && g_focus == w) setfocus(w->parent); wsend(w, 0xa, e != 0, 0); invalall(w); if (w->clear) under(w); } return was; }
U(IsIconic, int, void *h) { w64win *w = W(h); return w && w->win && w->win.miniaturized; }
U(IsZoomed, int, void *h) { w64win *w = W(h); return w && w->win && (w->win.styleMask & NSWindowStyleMaskResizable) && w->win.zoomed; }
U(GetClientRect, int, void *h, int32_t *r) { if (h == &g_desk) h = 0; w64win *w = W(h); r[0] = r[1] = r[2] = r[3] = 0; if (!w) { if (!h) { NSSize s = w64_screen(); r[2] = s.width; r[3] = s.height; return 1; } return 0; } csize(w, r + 2, r + 3); return 1; }
U(GetWindowRect, int, void *h, int32_t *r) { if (h == &g_desk) h = 0; w64win *w = W(h); if (!w) { memset(r, 0, 16); if (!h) { NSSize s = w64_screen(); r[2] = s.width; r[3] = s.height; } return !h; } int x, y; w64win *t = top(w); wo(w, &x, &y); r[0] = x + t->rx; r[1] = y + t->ry; r[2] = r[0] + w->rw; r[3] = r[1] + w->rh; return 1; }
U(ClientToScreen, int, void *h, int32_t *p) { w64win *w = W(h); if (!w) return 0; int x, y; cscreen(w, &x, &y); p[0] += x; p[1] += y; return 1; }
U(ScreenToClient, int, void *h, int32_t *p) { w64win *w = W(h); if (!w) return 0; int x, y; cscreen(w, &x, &y); p[0] -= x; p[1] -= y; return 1; }
U(MapWindowPoints, int, void *a, void *b, int32_t *p, uint32_t n) { int x = 0, y = 0, u = 0, v = 0; if (W(a)) cscreen(a, &x, &y); if (W(b)) cscreen(b, &u, &v); for (uint32_t i = 0; i < n; i++) { p[2*i] += x - u; p[2*i+1] += y - v; } return ((y - v) & 0xffff) << 16 | ((x - u) & 0xffff); }
U(AdjustWindowRect, int, int32_t *r, uint32_t s, int m) { return 1; }
U(AdjustWindowRectEx, int, int32_t *r, uint32_t s, int m, uint32_t e) { return 1; }
static int64_t gwl(w64win *w, int i, int sz) { if (!w) return 0; switch (i) { case -4: return (int64_t)w->proc; case -16: return (int32_t)w->style; case -20: return (int32_t)w->ex; case -21: return w->ud; case -6: return (int64_t)w->inst; case -8: return (int64_t)(w->parent ? w->parent : w->owner); case -12: return (int64_t)w->id; } if (i < 0 || i + sz > w->nx + 64) return 0; int64_t v = 0; if (sz == 4) { int32_t q; memcpy(&q, w->xb + i, 4); v = q; } else memcpy(&v, w->xb + i, 8); return v; }
static int64_t swl(w64win *w, int i, int64_t v, int sz) { if (!w) return 0; int64_t o = gwl(w, i, sz); switch (i) { case -4: w->proc = (wndproc)v; return o; case -16: { uint32_t old = w->style; w->style = (uint32_t)v; if (w->parent == 0) w->style = ((uint32_t)v & ~0x10000000) | (w->shown ? 0x10000000 : 0); w->sbon[0] = !!(w->style & 0x100000) && w->sbon[0]; w->sbon[1] = !!(w->style & 0x200000) && w->sbon[1]; uint32_t ss[2] = {old, w->style}; wsend(w, 0x7d, (uint64_t)-16, (int64_t)ss); return o; } case -20: { uint32_t ss[2] = {w->ex, (uint32_t)v}; w->ex = (uint32_t)v; wsend(w, 0x7d, (uint64_t)-20, (int64_t)ss); return o; } case -21: w->ud = v; return o; case -6: w->inst = (void *)v; return o; case -8: if (!w->parent) w->owner = W((void *)v); return o; case -12: w->id = v; return o; } if (i < 0 || i + sz > w->nx + 64) return 0; memcpy(w->xb + i, &v, sz); return o; }
U(GetWindowLongPtrA, int64_t, void *w, int i) { return gwl(W(w), i, 8); }
U(GetWindowLongPtrW, int64_t, void *w, int i) { return gwl(W(w), i, 8); }
U(SetWindowLongPtrA, int64_t, void *w, int i, int64_t v) { return swl(W(w), i, v, 8); }
U(SetWindowLongPtrW, int64_t, void *w, int i, int64_t v) { return swl(W(w), i, v, 8); }
U(GetWindowLongA, int, void *w, int i) { return (int)gwl(W(w), i, 4); }
U(GetWindowLongW, int, void *w, int i) { return (int)gwl(W(w), i, 4); }
U(SetWindowLongA, int, void *w, int i, int v) { return (int)swl(W(w), i, v, 4); }
U(SetWindowLongW, int, void *w, int i, int v) { return (int)swl(W(w), i, v, 4); }
static int64_t gcl(w64win *w, int i) { if (!w) return 0; wcls *c = &g_wc[w->klass]; switch (i) { case -10: return (int64_t)w->br; case -12: return (int64_t)c->cur; case -14: return (int64_t)c->icon; case -24: return (int64_t)c->p; case -26: return c->style; case -16: return (int64_t)c->inst; case -32: return 0xc000 + w->klass; case -18: return c->extra; } return i >= 0 && i < 64 ? c->cdata[i / 8] : 0; }
static int64_t scl(w64win *w, int i, int64_t v) { int64_t o = gcl(w, i); if (!w) return 0; wcls *c = &g_wc[w->klass]; switch (i) { case -10: c->br = (gobj *)(v && v < 64 ? (int64_t)sysbr(v - 1) : v); w->br = c->br; break; case -12: c->cur = (void *)v; break; case -14: c->icon = (void *)v; break; case -24: c->p = (wndproc)v; break; case -26: c->style = (uint32_t)v; w->cs = (uint32_t)v; break; default: if (i >= 0 && i < 64) c->cdata[i / 8] = v; } return o; }
U(GetClassLongPtrW, int64_t, void *w, int i) { return gcl(W(w), i); }
U(GetClassLongPtrA, int64_t, void *w, int i) { return gcl(W(w), i); }
U(SetClassLongPtrW, int64_t, void *w, int i, int64_t v) { return scl(W(w), i, v); }
U(SetClassLongPtrA, int64_t, void *w, int i, int64_t v) { return scl(W(w), i, v); }
U(GetClassLongW, uint32_t, void *w, int i) { return (uint32_t)gcl(W(w), i); }
U(GetClassLongA, uint32_t, void *w, int i) { return (uint32_t)gcl(W(w), i); }
U(SetClassLongW, uint32_t, void *w, int i, int v) { return (uint32_t)scl(W(w), i, v); }
U(GetParent, void *, void *h) { w64win *w = W(h); return w ? w->parent ? w->parent : w->owner : 0; }
U(SetParent, void *, void *h, void *p) { w64win *w = W(h), *n = W(p); if (!w) return 0; w64win *o = w->parent; if (o == n) return o; if (o) { if (shown(w)) under(w); w64win **q = &o->kid; while (*q && *q != w) q = &(*q)->next; if (*q) *q = w->next; } else if (w->win) { on_main(^{ [w->win orderOut:nil]; }); w64_surface_gone(w); } w->parent = n; w->next = 0; if (n) { w->next = n->kid; n->kid = w; if (w->shown) w->style |= 0x10000000; invalall(w); } else { on_main(^{ if (!w->win) { w->win = [[W64Win alloc] initWithContentRect:NSMakeRect(100, 100, w->rw ? w->rw : 1, w->rh ? w->rh : 1) styleMask:NSWindowStyleMaskBorderless backing:NSBackingStoreBuffered defer:NO]; W64View *v = [[W64View alloc] initWithFrame:NSZeroRect]; v.wantsLayer = YES; v.layer.contentsGravity = kCAGravityTopLeft; w->win.contentView = v; w->win.releasedWhenClosed = NO; w->win.acceptsMouseMovedEvents = YES; W64Del *d = [W64Del new]; d->w = w; w->win.delegate = d; } }); w->shown = 0; } return o; }
U(GetAncestor, void *, void *h, uint32_t f) { w64win *w = W(h); if (!w) return 0; if (f == 1) return w->parent; w = top(w); if (f == 3) while (W(w->owner)) w = w->owner; return w; }
U(IsChild, int, void *a, void *b) { w64win *p = W(a), *w = W(b); if (!p || !w) return 0; for (w = w->parent; w; w = w->parent) if (w == p) return 1; return 0; }
U(GetWindow, void *, void *h, uint32_t c) { w64win *w = W(h); if (!w) return 0; switch (c) { case 5: return w->kid; case 2: return w->next; case 4: return w->owner; case 3: if (w->parent) { w64win *k = w->parent->kid, *p = 0; for (; k && k != w; k = k->next) p = k; return p; } return 0; case 0: return w->parent ? w->parent->kid : w; case 1: { if (!w->parent) return w; w64win *k = w; while (k->next) k = k->next; return k; } } return 0; }
U(GetTopWindow, void *, void *h) { w64win *w = W(h); if (w) return w->kid; for (int i = 0; i < g_nw; i++) if (g_w[i] && !g_w[i]->parent && g_w[i]->shown) return g_w[i]; return 0; }
U(GetLastActivePopup, void *, void *h) { return h; }
U(GetDlgItem, void *, void *h, int id) { w64win *w = W(h); if (w) for (w64win *k = w->kid; k; k = k->next) if ((int)k->id == id) return k; return 0; }
U(GetDlgCtrlID, int, void *h) { w64win *w = W(h); return w ? (int)w->id : 0; }
static int enumk(w64win *w, WINAPI64 int (*f)(void *, int64_t), int64_t l) { w64win *a[512]; int n = 0; for (w64win *k = w->kid; k && n < 512; k = k->next) a[n++] = k; for (int i = 0; i < n; i++) if (W(a[i])) { if (!GCALL(int, f, 2, a[i], l)) return 0; if (W(a[i]) && !enumk(a[i], f, l)) return 0; } return 1; }
U(EnumChildWindows, int, void *h, void *f, int64_t l) { w64win *w = W(h); return w ? enumk(w, f, l) : 1; }
U(EnumThreadWindows, int, uint32_t t, WINAPI64 int (*f)(void *, int64_t), int64_t l) { for (int i = 0; i < g_nw; i++) if (g_w[i] && !g_w[i]->parent && !g_w[i]->msgonly && g_w[i]->tid == t && !GCALL(int, f, 2, g_w[i], l)) return 0; return 1; }
U(EnumWindows, int, WINAPI64 int (*f)(void *, int64_t), int64_t l) { for (int i = 0; i < g_nw; i++) if (g_w[i] && !g_w[i]->parent && !g_w[i]->msgonly && !GCALL(int, f, 2, g_w[i], l)) return 0; return 1; }
static void *findw(w64win *p, w64win *after, const char *c, const uint16_t *t) { if (p) { w64win *k = after ? after->next : p->kid; for (; k; k = k->next) if ((!c || !strcasecmp(k->cls, c)) && (!t || (k->t16 && wl(k->t16) == wl(t) && !memcmp(k->t16, t, 2 * wl(t))))) return k; return 0; } for (int i = 0; i < g_nw; i++) { w64win *k = g_w[i]; if (k && !k->parent && !k->msgonly && (!c || !strcasecmp(k->cls, c)) && (!t || (k->t16 && wl(k->t16) == wl(t) && !memcmp(k->t16, t, 2 * wl(t))))) return k; } return 0; }
U(FindWindowW, void *, const uint16_t *c, const uint16_t *t) { char b[64]; return findw(0, 0, c ? (cname(c, 0, b), b) : 0, t); }
U(FindWindowExW, void *, void *p, void *a, const uint16_t *c, const uint16_t *t) { char b[64]; return findw(W(p), W(a), c ? (cname(c, 0, b), b) : 0, t); }
U(WindowFromPoint, void *, uint64_t pt) { int x = (int)pt, y = (int)(pt >> 32); __block w64win *r = 0; on_main(^{ NSInteger n = [NSWindow windowNumberAtPoint:NSMakePoint(x, w64_screen().height - y) belowWindowWithWindowNumber:0]; for (int i = 0; i < g_nw; i++) if (g_w[i] && g_w[i]->win && !g_w[i]->parent && g_w[i]->win.windowNumber == n) r = g_w[i]; }); if (r) { w64win *kidat(w64win *, int, int); r = kidat(r, x - r->rx, y - r->ry); } return r; }
U(ChildWindowFromPoint, void *, void *h, uint64_t pt) { w64win *w = W(h); int x = (int)pt, y = (int)(pt >> 32); if (!w) return 0; for (w64win *k = w->kid; k; k = k->next) if (x >= k->rx && y >= k->ry && x < k->rx + k->rw && y < k->ry + k->rh) return k; return w; }
U(ChildWindowFromPointEx, void *, void *h, uint64_t pt, uint32_t f) { return w_user32_ChildWindowFromPoint(h, pt); }
U(RealChildWindowFromPoint, void *, void *h, uint64_t pt) { return w_user32_ChildWindowFromPoint(h, pt); }
U(GetClassNameW, int, void *h, uint16_t *o, int n) { w64win *w = W(h); int i = 0; for (; w && w->cls[i] && i < n - 1; i++) o[i] = w->cls[i]; if (n) o[i] = 0; return i; }
U(GetClassNameA, int, void *h, char *o, int n) { w64win *w = W(h); if (!w) return 0; snprintf(o, n, "%s", w->cls); return (int)strlen(o); }
/* text */
static void settext(w64win *w, const uint16_t *t) { free(w->t16); w->t16 = wdup(t); if (!w->parent && w->win) { NSString *q = ns(w->t16); on_main(^{ w->win.title = q; }); } }
U(SetWindowTextW, int, void *h, const uint16_t *t) { w64win *w = W(h); if (!w) return 0; static const uint16_t z = 0; if (w->ansi) { char *b = malloc(wl(t) + 1); nrw(t, b, wl(t) + 1); int r = wsend(w, 0xc, 0, (int64_t)b) != 0; free(b); return r; } return (int)wsend(w, 0xc, 0, (int64_t)(t ? t : &z)); }
U(SetWindowTextA, int, void *h, const char *t) { w64win *w = W(h); if (!w) return 0; if (w->ansi) return (int)wsend(w, 0xc, 0, (int64_t)(t ? t : "")); uint16_t *q = w16(t); int r = (int)wsend(w, 0xc, 0, (int64_t)q); free(q); return r; }
U(GetWindowTextLengthW, int, void *h) { return W(h) ? (int)wsend(W(h), 0xe, 0, 0) : 0; }
U(GetWindowTextLengthA, int, void *h) { return W(h) ? (int)wsend(W(h), 0xe, 0, 0) : 0; }
U(GetWindowTextW, int, void *h, uint16_t *o, int n) { w64win *w = W(h); if (n) o[0] = 0; if (!w) return 0; if (w->ansi) { char *b = calloc(n + 1, 1); int k = (int)wsend(w, 0xd, n, (int64_t)b); for (int i = 0; i <= k && i < n; i++) o[i] = (uint8_t)b[i]; free(b); return k; } return (int)wsend(w, 0xd, n, (int64_t)o); }
U(GetWindowTextA, int, void *h, char *o, int n) { w64win *w = W(h); if (n) o[0] = 0; if (!w) return 0; if (w->ansi) return (int)wsend(w, 0xd, n, (int64_t)o); uint16_t *b = calloc(n + 1, 2); int k = (int)wsend(w, 0xd, n, (int64_t)b); nrw(b, o, n); free(b); return k; }
U(InternalGetWindowText, int, void *h, uint16_t *o, int n) { return w_user32_GetWindowTextW(h, o, n); }
/* scroll bars: their numbers, drawing and dragging */
static void sbfix(w64win *w, int b) { sbar *s = &w->sb[b]; int mx = s->max - (s->page > 1 ? s->page - 1 : 0); if (s->pos > mx) s->pos = mx; if (s->pos < s->min) s->pos = s->min; }
static void sbshow(w64win *w, int b, int on) { if (w->sbon[b] == on) return; w->sbon[b] = on; uint32_t st = b ? 0x200000 : 0x100000; if (on) w->style |= st; sized(w, w->rw - 1, w->rh, 0); }
static int setsi(w64win *w, int b, const int32_t *si, int redraw) { if (!w) return 0; if (b == 2) return (int)wsend(w, 0xe9, redraw, (int64_t)si); sbar *s = &w->sb[b]; int f = si[1]; if (f & 1) { s->min = si[2]; s->max = si[3]; } if (f & 2) s->page = si[4]; if (f & 4) s->pos = si[5]; sbfix(w, b); if (f & 3) { int need = s->max - s->min >= imax(s->page, 1) && s->max > s->min; if (w->style & (b ? 0x200000 : 0x100000) || need) { if (f & 8) need = 1; if (w->style & (b ? 0x200000 : 0x100000)) sbshow(w, b, need); } } w->ncdirty = 1; return s->pos; }
U(SetScrollInfo, int, void *h, int b, const int32_t *si, int r) { return setsi(W(h), b, si, r); }
U(GetScrollInfo, int, void *h, int b, int32_t *si) { w64win *w = W(h); if (!w) return 0; if (b == 2) return (int)wsend(w, 0xea, 0, (int64_t)si); sbar *s = &w->sb[b]; int f = si[1]; if (f & 1) { si[2] = s->min; si[3] = s->max; } if (f & 2) si[4] = s->page; if (f & 4) si[5] = s->pos; if (f & 16) si[6] = s->track; return 1; }
U(SetScrollPos, int, void *h, int b, int p, int r) { w64win *w = W(h); if (!w || b > 1) return 0; int o = w->sb[b].pos; int32_t si[7] = {28, 4, 0, 0, 0, p}; setsi(w, b, si, r); return o; }
U(GetScrollPos, int, void *h, int b) { w64win *w = W(h); return w && b < 2 ? w->sb[b].pos : 0; }
U(SetScrollRange, int, void *h, int b, int a, int z, int r) { w64win *w = W(h); if (!w || b > 1) return 0; int32_t si[7] = {28, 1, a, z}; setsi(w, b, si, r); return 1; }
U(GetScrollRange, int, void *h, int b, int32_t *a, int32_t *z) { w64win *w = W(h); if (!w || b > 1) return 0; *a = w->sb[b].min; *z = w->sb[b].max; return 1; }
U(ShowScrollBar, int, void *h, int b, int on) { w64win *w = W(h); if (!w) return 0; if (b == 3) { sbshow(w, 0, on); sbshow(w, 1, on); } else if (b < 2) sbshow(w, b, on); return 1; }
U(EnableScrollBar, int, void *h, uint32_t b, uint32_t a) { return 1; }
U(GetScrollBarInfo, int, void *h, int id, int32_t *o) { w64win *w = W(h); memset(o + 1, 0, 56); if (w) { int32_t r[4]; w_user32_GetWindowRect(h, r); int b = id == -6 ? 0 : 1; if (b) r[0] = r[2] - SBW; else r[1] = r[3] - SBW; memcpy(o + 1, r, 16); o[9] = w->sbon[b] ? 0 : 0x8000; } return 1; }
static void thumb(sbar *s, int len, int *a, int *z) { int range = s->max - s->min + 1; if (range < 1) range = 1; int t = s->page > 0 ? (int)((int64_t)len * s->page / range) : 24; if (t < 20) t = 20; if (t > len) t = len; int mx = range - imax(s->page, 1); int p = s->drag ? s->track : s->pos; *a = mx > 0 ? (int)((int64_t)(len - t) * (p - s->min) / mx) : 0; *z = *a + t; }
static void fillc(gdc *d, int x, int y, int w, int h, uint32_t c) { gobj b = {2}; b.color = c; w64_rop_fill(d, x, y, w, h, &b, 0xf00021); }
static void drawsb(gdc *d, int x, int y, int w, int h, int vert, sbar *s, int on) { fillc(d, x, y, w, h, 0xf2f2f2); int a, z; thumb(s, vert ? h : w, &a, &z); if (!on || s->max - s->min < imax(s->page, 1)) return; gobj *ob = d->br, *op = d->pen; gobj b = {2}, p = {5}; b.color = s->drag ? 0x888888 : 0xc1c1c1; p.style = 5; d->br = &b; d->pen = &p; WINAPI64 int (*rr)(gdc *, int, int, int, int, int, int) = w64_native_fn("gdi32.dll", "RoundRect"); if (vert) rr(d, x + 4, y + a + 1, x + w - 3, y + z - 1, 8, 8); else rr(d, x + a + 1, y + 4, x + z - 1, y + h - 3, 8, 8); d->br = ob; d->pen = op; }
static void ncpaint(w64win *w) { int l, t, r, b; inset(w, &l, &t, &r, &b); if (!(l | t | r | b) || !shown(w)) return; gdc *d = wdc(w, 1); int e = l; for (int i = 0; i < e; i++) { gobj br = {2}; br.color = i ? 0xffffff : 0xb9b1a7; if (i) br.color = 0xffffff; w64_rop_fill(d, i, i, w->rw - 2 * i, 1, &br, 0xf00021); w64_rop_fill(d, i, w->rh - 1 - i, w->rw - 2 * i, 1, &br, 0xf00021); w64_rop_fill(d, i, i, 1, w->rh - 2 * i, &br, 0xf00021); w64_rop_fill(d, w->rw - 1 - i, i, 1, w->rh - 2 * i, &br, 0xf00021); }
    int vb = r > e, hb = b > e; if (vb) drawsb(d, w->rw - e - SBW, e, SBW, w->rh - 2 * e - (hb ? SBW : 0), 1, &w->sb[1], 1); if (hb) drawsb(d, e, w->rh - e - SBW, w->rw - 2 * e - (vb ? SBW : 0), SBW, 0, &w->sb[0], 1); if (vb && hb) fillc(d, w->rw - e - SBW, w->rh - e - SBW, SBW, SBW, 0xf0f0f0); w64_dc_free(d); }
static int nextraw(msg64 *o);
/* dragging in a bar: len/pos are along the bar; scr() delivers the codes */
static void sbtrack(w64win *w, int vert, int org, int len, int at, sbar *s, w64win *to, int64_t lp) { uint32_t m = vert ? 0x115 : 0x114; int a, z; thumb(s, len, &a, &z); int mx = s->max - s->min + 1 - imax(s->page, 1); if (at < a || at >= z) { wsend(to, m, at < a ? 2 : 3, lp); wsend(to, m, 8, lp); return; } int off = at - a; s->track = s->pos; s->drag = 1; w64win *ocap = g_cap; g_cap = w; msg64 q; while (W(w)) { if (!nextraw(&q)) continue; if (q.m == 0x202) break; if (q.m == 0x200) { int x, y, p; wo(w, &x, &y); p = vert ? (int16_t)(q.l >> 16) - y - org : (int16_t)q.l - x - org; int room = len - (z - a); int v = room > 0 ? s->min + (int)((int64_t)imin(imax(p - off, 0), room) * mx / room) : s->min; if (v != s->track) { s->track = v; w->ncdirty = 1; wsend(to, m, 5 | (uint64_t)(uint16_t)v << 16, lp); if (w != to || !(w->style & 0x300000)) inval(w, 0, 0, 0); updatetree(top(w), 1); w64_surface_flush(); } } } g_cap = ocap; if (!W(w)) return; int v = s->track; s->drag = 0; wsend(to, m, 4 | (uint64_t)(uint16_t)v << 16, lp); wsend(to, m, 8, lp); w->ncdirty = 1; inval(w, 0, 0, 0); }
/* which window is under a point of the top window; hit kinds: 1 client 6 hscroll 7 vscroll 18 border */
w64win *kidat(w64win *w, int x, int y) { for (w64win *k = w->kid; k; k = k->next) { if (!(k->style & 0x10000000)) continue; int a, b; wo(k, &a, &b); if (x < a || y < b || x >= a + k->rw || y >= b + k->rh) continue; if (k->style & 0x08000000 && !k->parent) continue; w64win *t = top(w); int64_t ht = wsend(k, 0x84, 0, (int64_t)((uint32_t)(uint16_t)(y + t->ry) << 16 | (uint16_t)(x + t->rx))); if (ht == -1) continue; if (k->style & 0x08000000) return k; return kidat(k, x, y); } return w; }
static int nchit(w64win *w, int x, int y) { int a, b, l, t, r, bb; wo(w, &a, &b); inset(w, &l, &t, &r, &bb); x -= a; y -= b; int e = l; if (x >= l && y >= t && x < w->rw - r && y < w->rh - bb) return 1; if (r > e && x >= w->rw - r && x < w->rw - e && y >= e && y < w->rh - bb) return 7; if (bb > e && y >= w->rh - bb && y < w->rh - e && x < w->rw - r) return 6; return 18; }
static void setcur(w64win *w, int ht, uint32_t m) { wsend(w, 0x20, (uint64_t)w, ht | (int64_t)m << 16); }
static struct { w64win *w; } g_leave;
/* turns a queued top-window mouse or key message into the one the program sees; 0 = swallowed */
static int fix(msg64 *o) { w64win *t = o->h; if (o->m == 0x7fe1) { if (!W(t)) return 0; int32_t r[4] = {(int32_t)(o->w >> 32), (int32_t)o->w, (int32_t)(o->l >> 32), (int32_t)o->l}; int ow = t->rw, oh = t->rh, ox = t->rx, oy = t->ry; t->rx = r[0]; t->ry = r[1]; t->rw = r[2]; t->rh = r[3]; if (ow != r[2] || oh != r[3] || ox != r[0] || oy != r[1]) sized(t, ow, oh, ox != r[0] || oy != r[1]); return 0; }
    if (o->m == 0x7fe0) { if (!W(t)) return 0; if (!usable(t)) { for (int i = 0; i < g_nw; i++) if (g_w[i] && g_w[i]->owner == t && g_w[i]->shown && usable(g_w[i])) { activate(g_w[i]); break; } return 0; } wsend(t, 0x1c, 1, 0); wsend(t, 0x86, 1, 0); wsend(t, 6, 1, 0); if (!W(g_focus) || top(g_focus) != t) { w64win *f = W(t->lastf); if (!f || top(f) != t || !usable(f)) f = t; setfocus(f); } return 0; }
    if (!o->h || !W(o->h)) return o->h == 0; if (o->m >= 0x100 && o->m <= 0x108) { if (!t->parent && W(g_focus) && o->m <= 0x105 && top(g_focus) == t && g_focus->tid == self()) o->h = g_focus; if (!usable(o->h)) return 0; return 1; }
    if (o->m < 0x200 || o->m > 0x20e || t->parent) return 1; int big = o->m == 0x20a || o->m == 0x20e; int x = (int16_t)o->l, y = (int16_t)(o->l >> 16); w64win *c = W(g_cap); w64win *k = c && top(c) == t ? c : c ? c : (t->kid ? kidat(t, x, y) : t); if (!usable(k)) { if (o->m == 0x201 && !usable(top(k))) for (int i = 0; i < g_nw; i++) if (g_w[i] && g_w[i]->owner == top(k) && g_w[i]->shown && usable(g_w[i])) { w64win *z = g_w[i]; on_main(^{ [z->win makeKeyAndOrderFront:nil]; }); } return 0; } int ht = c ? 1 : nchit(k, x, y); int sx = x + t->rx, sy = y + t->ry;
    if (ht == 1 && !c && k->parent == 0 ? 0 : !c && ht == 1) { int64_t q = wsend(k, 0x84, 0, (int64_t)((uint32_t)(uint16_t)sy << 16 | (uint16_t)sx)); if (q > 1) ht = (int)q; }
    if (o->m == 0x200 && g_hov != k) { w64win *p = W(g_hov); g_hov = k; if (p && p->trk) { p->trk = 0; wsend(p, 0x2a3, 0, 0); } if (!W(k)) return 0; } if (!big && !c && o->m != 0x202) setcur(k, ht, o->m);
    if (o->m == 0x203 && !(k->cs & 8) && ht == 1) o->m = 0x201; if (o->m == 0x206 && !(k->cs & 8)) o->m = 0x204;
    if ((o->m == 0x201 || o->m == 0x204 || o->m == 0x207) && k->parent && !c) { int64_t ma = wsend(k, 0x21, (uint64_t)t, ht | (int64_t)o->m << 16); if (ma == 2 || ma == 4) return 0; for (w64win *p = k; p->parent; p = p->parent) if (!(p->ex & 4)) wsend(p->parent, 0x210, o->m, (int64_t)((uint32_t)(uint16_t)y << 16 | (uint16_t)x)); if (!W(k)) return 0; }
    o->h = k; o->x = sx; o->y = sy; if (big) { o->l = (int64_t)(int32_t)((uint32_t)(uint16_t)sy << 16 | (uint16_t)sx); return 1; } if (ht != 1) { o->l = (int64_t)(int32_t)((uint32_t)(uint16_t)sy << 16 | (uint16_t)sx); o->m = o->m - 0x200 + 0xa0; o->w = ht; return 1; }
    int a, b; co(k, &a, &b); w64win *kt = top(k); if (kt != t) { x += t->rx - kt->rx; y += t->ry - kt->ry; } o->l = (int64_t)(int32_t)((uint32_t)(uint16_t)(y - b) << 16 | (uint16_t)(x - a)); return 1; }
U(TrackMouseEvent, int, const uint8_t *p) { w64win *w = W(P64(p, 8)); if (w && I32(p, 4) & 2) w->trk = !(I32(p, 4) & 0x80000000); return 1; }
/* default handling */
static int64_t dismenu(w64win *w); static void ctlcolor(w64win *w, gdc *d);
static int64_t defp(w64win *w, uint32_t m, uint64_t wp, int64_t lp) { if (!W(w)) return 0; switch (m) {
    case 0x81: return 1; case 0x10: destroywin(w); return 0; case 0xf: { uint8_t ps[72]; w_user32_BeginPaint(w, ps); w_user32_EndPaint(w, ps); return 0; } case 0x14: return paintbg(w, (gdc *)wp) ? 1 : w->br ? 1 : 0; case 0x85: ncpaint(w); return 0;
    case 0xc: if (w->ansi) { uint16_t *t = w16((char *)lp); settext(w, t); free(t); } else settext(w, (uint16_t *)lp); return 1; case 0xe: return wl(w->t16);
    case 0xd: { int n = (int)wp, k = wl(w->t16); if (n <= 0) return 0; if (k > n - 1) k = n - 1; if (w->ansi) { char *o = (char *)lp; for (int i = 0; i < k; i++) o[i] = (char)w->t16[i]; o[k] = 0; } else { uint16_t *o = (uint16_t *)lp; memcpy(o, w->t16 ? w->t16 : o, 2 * k); o[k] = 0; } return k; }
    case 0x47: { int32_t f = I32(lp, 32); int cw, ch; csize(w, &cw, &ch); if (!(f & 2)) wsend(w, 3, 0, (int64_t)(int32_t)((uint32_t)(uint16_t)w->ry << 16 | (uint16_t)w->rx)); if (!(f & 1)) { w->lcw = cw; w->lch = ch; w->lcset = 1; wsend(w, 5, w->win && !w->parent && (w->win.styleMask & NSWindowStyleMaskResizable) && 0 ? 2 : 0, (int64_t)ch << 16 | cw); } return 0; }
    case 0x84: return 1; case 0x83: return 0; case 0x86: return 1; case 0x21: if (w->parent) { int64_t r = wsend(w->parent, 0x21, wp, lp); if (r) return r; } return 1; case 6: if (wp & 0xffff && !w->parent && (!W(g_focus) || top(g_focus) != w)) { } return 0;
    case 0xa1: case 0xa3: if (wp == 7 || wp == 6) { int vert = wp == 7, l, t, r, b, x, y; inset(w, &l, &t, &r, &b); wo(w, &x, &y); w64win *tp = top(w); int at = vert ? (int16_t)(lp >> 16) - tp->ry - y - l : (int16_t)lp - tp->rx - x - l; int len = vert ? w->rh - t - b : w->rw - l - r; sbtrack(w, vert, l, len, at, &w->sb[vert], w, 0); } return 0;
    case 0x20: { if (w->parent && wsend(w->parent, 0x20, wp, lp)) return 1; w64win *k = W((void *)wp); if ((lp & 0xffff) == 1 && k) { void *c = g_wc[k->klass].cur; if (c) { WINAPI64 void *(*sc)(void *) = w64_native_fn("user32.dll", "SetCursor"); sc(c); return 0; } } else { WINAPI64 void *(*sc)(void *) = w64_native_fn("user32.dll", "SetCursor"); int h = lp & 0xffff; sc((void *)(uint64_t)(h == 10 || h == 11 ? 32644 : h == 12 || h == 15 ? 32645 : 32512)); } return 0; }
    case 0x205: { int x, y; cscreen(w, &x, &y); wsend(w, 0x7b, (uint64_t)w, (int64_t)(int32_t)((uint32_t)(uint16_t)(y + (int16_t)(lp >> 16)) << 16 | (uint16_t)(x + (int16_t)lp))); return 0; } case 0x7b: if (w->parent) return wsend(w->parent, m, wp, lp); return 0; case 0x20a: if (w->parent) return wsend(w->parent, m, wp, lp); return 0;
    case 0x132: case 0x133: case 0x134: case 0x135: case 0x136: case 0x137: case 0x138: { gdc *d = (gdc *)wp; if (m == 0x133 || m == 0x134) { d->bk = 0xffffff; d->text = 0; return (int64_t)sysbr(5); } d->bk = 0xf0f0f0; d->text = 0; return (int64_t)sysbr(15); }
    case 0x112: if ((wp & 0xfff0) == 0xf060) wsend(w, 0x10, 0, 0); else if ((wp & 0xfff0) == 0xf020) on_main(^{ [w->win miniaturize:nil]; }); else if ((wp & 0xfff0) == 0xf030 || (wp & 0xfff0) == 0xf120) on_main(^{ if (w->win.miniaturized) [w->win deminiaturize:nil]; else [w->win zoom:nil]; }); return 0;
    case 0x104: if (wp == 0x73) wsend(top(w), 0x10, 0, 0); return 0; case 0x31: return 0; case 0x7f: return 0; case 0x129: return 0; case 0x55: return 2; } return 0; }
U(DefWindowProcA, int64_t, void *w, uint32_t m, uint64_t wp, int64_t lp) { return defp(W(w), m, wp, lp); }
U(DefWindowProcW, int64_t, void *w, uint32_t m, uint64_t wp, int64_t lp) { return defp(W(w), m, wp, lp); }
U(CallWindowProcW, int64_t, wndproc p, void *w, uint32_t m, uint64_t a, int64_t b) { return p ? WCALL(p, w, m, a, b) : 0; }
U(CallWindowProcA, int64_t, wndproc p, void *w, uint32_t m, uint64_t a, int64_t b) { return p ? WCALL(p, w, m, a, b) : 0; }
/* getting messages */
static int take(msg64 *o, w64win *w, uint32_t lo, uint32_t hi, int rm) { uint32_t me = self(); pthread_mutex_lock(&g_m); for (uint32_t i = g_qr; i != g_qw; i++) { msg64 x = g_q[i % 4096]; if ((g_qt[i % 4096] && g_qt[i % 4096] != me) || (w && x.h != w && w != (w64win *)-1 && !(x.m >= 0x100 && x.m <= 0x20e) && !(x.m == 0x7fe0 || x.m == 0x7fe1)) || ((lo || hi) && (x.m < lo || x.m > hi) && x.m != 0x7fe0 && x.m != 0x7fe1)) continue; *o = x; if (rm || x.m == 0x7fe0 || x.m == 0x7fe1) { for (uint32_t j = i; j != g_qr; j--) { g_q[j % 4096] = g_q[(j - 1) % 4096]; g_qt[j % 4096] = g_qt[(j - 1) % 4096]; } g_qr++; } pthread_mutex_unlock(&g_m); return 1; } int q = g_quit_t == me ? g_quit : -1; if (q >= 0) { memset(o, 0, sizeof *o); o->m = 0x12; o->w = q; if (rm) g_quit = -1; } pthread_mutex_unlock(&g_m); return q >= 0; }
static int taken(msg64 *o, w64win *w, uint32_t lo, uint32_t hi, int rm) { for (;;) { if (!take(o, w, lo, hi, rm)) return 0; if (o->m == 0x7fe0 || o->m == 0x7fe1) { fix(o); continue; } if (o->m == 0x12 || !o->h) { if (o->m == 0 && !o->h) { if (!rm) take(o, w, lo, hi, 1); continue; } return 1; } if (!rm) { if (o->m >= 0x200 && o->m <= 0x20e && !((w64win *)o->h)->parent && W(o->h) && ((w64win *)o->h)->kid) return 1; return 1; } if (fix(o)) { if ((o->m == 0x100 || o->m == 0x101 || o->m == 0x104 || o->m == 0x105) && kbhook(o->w, o->l)) continue;   /* WH_KEYBOARD: told of each key taken; nonzero drops it */
        return 1; } } }
static int wantpaint(uint32_t lo, uint32_t hi) { return (!lo && !hi) || (lo <= 0xf && hi >= 0xf); }
static int peek(msg64 *o, w64win *w, uint32_t lo, uint32_t hi, uint32_t rm) { pump(0); if (taken(o, w, lo, hi, rm & 1)) return 1; if ((!lo || (lo <= 0x113 && hi >= 0x113)) && due(o, w)) return 1; if (wantpaint(lo, hi) && paintmsg(o, w)) return 1; blink(0); w64_surface_flush(); return 0; }
static int get(msg64 *o, w64win *w, uint32_t lo, uint32_t hi) { for (;;) { drain(); if (taken(o, w, lo, hi, 1)) break; if ((!lo || (lo <= 0x113 && hi >= 0x113)) && due(o, w)) break; if (wantpaint(lo, hi) && paintmsg(o, w)) break; blink(0); w64_surface_flush(); pump(1); } return o->m != 0x12; }
/* the next untranslated message of this thread, for drag loops */
static int nextraw(msg64 *o) { drain(); if (take(o, 0, 0x200, 0x20e, 1)) return 1; if (take(o, 0, 0x7fe0, 0x7fe1, 1)) { if (o->m < 0x7fe0) return 1; fix(o); return 0; } blink(0); w64_surface_flush(); pump(1); return 0; }
static int64_t disp(msg64 *m) { if (m->m == 0x113 && m->l) { GCALL(int, (WINAPI64 void (*)(void *, uint32_t, uint64_t, uint32_t))m->l, 4, m->h, 0x113, m->w, m->t); return 0; } if (!W(m->h)) return 0; return wsend(m->h, m->m, m->w, m->l); }
U(PeekMessageA, int, msg64 *o, void *w, uint32_t a, uint32_t b, uint32_t r) { return peek(o, w, a, b, r); }
U(PeekMessageW, int, msg64 *o, void *w, uint32_t a, uint32_t b, uint32_t r) { return peek(o, w, a, b, r); }
U(GetMessageA, int, msg64 *o, void *w, uint32_t a, uint32_t b) { return get(o, w, a, b); }
U(GetMessageW, int, msg64 *o, void *w, uint32_t a, uint32_t b) { return get(o, w, a, b); }
U(WaitMessage, int, void) { for (;;) { drain(); if (mine() || anydirty()) return 1; blink(0); w64_surface_flush(); pump(1); } }
U(DispatchMessageA, int64_t, msg64 *m) { return disp(m); }
U(DispatchMessageW, int64_t, msg64 *m) { return disp(m); }
U(PostMessageA, int, void *w, uint32_t m, uint64_t a, int64_t b) { if (w == (void *)0xffff) return 1; if (w && !W(w)) return 0; post(w, m, a, b); return 1; }
U(PostMessageW, int, void *w, uint32_t m, uint64_t a, int64_t b) { return w_user32_PostMessageA(w, m, a, b); }
U(SendMessageW, int64_t, void *h, uint32_t m, uint64_t a, int64_t b) { w64win *w = W(h); if (!w) return 0; if (w->ansi && m == 0xc && b) { char *t = malloc(wl((void *)b) + 1); nrw((void *)b, t, wl((void *)b) + 1); int64_t r = wsend(w, m, a, (int64_t)t); free(t); return r; } return wsend(w, m, a, b); }
static int strmsg(uint32_t m) { return m == 0xc || m == 0xc2 || m == 0x180 || m == 0x181 || m == 0x18c || m == 0x18f || m == 0x1a2 || m == 0x143 || m == 0x14a || m == 0x14c || m == 0x14d || m == 0x158; }
U(SendMessageA, int64_t, void *h, uint32_t m, uint64_t a, int64_t b) { w64win *w = W(h); if (!w) return 0; if (!w->ansi && strmsg(m) && b > 0x10000) { uint16_t *t = w16((char *)b); int64_t r = wsend(w, m, a, (int64_t)t); free(t); return r; } if (!w->ansi && m == 0xd && a) { uint16_t *t = calloc(a + 1, 2); int64_t r = wsend(w, m, a, (int64_t)t); nrw(t, (char *)b, (int)a); free(t); return r; } return wsend(w, m, a, b); }
U(SendMessageTimeoutW, int64_t, void *h, uint32_t m, uint64_t a, int64_t b, uint32_t f, uint32_t t, uint64_t *r) { if (!W(h)) return 0; uint64_t v = w_user32_SendMessageW(h, m, a, b); if (r) *r = v; return 1; }
U(SendNotifyMessageW, int, void *h, uint32_t m, uint64_t a, int64_t b) { if (W(h)) wsend(h, m, a, b); return 1; }
U(SendDlgItemMessageW, int64_t, void *h, int id, uint32_t m, uint64_t a, int64_t b) { return w_user32_SendMessageW(w_user32_GetDlgItem(h, id), m, a, b); }
U(SendDlgItemMessageA, int64_t, void *h, int id, uint32_t m, uint64_t a, int64_t b) { return w_user32_SendMessageA(w_user32_GetDlgItem(h, id), m, a, b); }
U(SetDlgItemTextW, int, void *h, int id, const uint16_t *t) { return w_user32_SetWindowTextW(w_user32_GetDlgItem(h, id), t); }
U(SetDlgItemTextA, int, void *h, int id, const char *t) { return w_user32_SetWindowTextA(w_user32_GetDlgItem(h, id), t); }
U(GetDlgItemTextW, uint32_t, void *h, int id, uint16_t *o, int n) { return w_user32_GetWindowTextW(w_user32_GetDlgItem(h, id), o, n); }
U(GetDlgItemTextA, uint32_t, void *h, int id, char *o, int n) { return w_user32_GetWindowTextA(w_user32_GetDlgItem(h, id), o, n); }
U(SetDlgItemInt, int, void *h, int id, uint32_t v, int sg) { char b[16]; snprintf(b, 16, sg ? "%d" : "%u", v); return w_user32_SetDlgItemTextA(h, id, b); }
U(GetDlgItemInt, uint32_t, void *h, int id, int *ok, int sg) { char b[32]; w_user32_GetDlgItemTextA(h, id, b, 32); char *e; long v = strtol(b, &e, 10); if (ok) *ok = e != b; return (uint32_t)v; }
U(CheckDlgButton, int, void *h, int id, uint32_t c) { w_user32_SendMessageW(w_user32_GetDlgItem(h, id), 0xf1, c, 0); return 1; }
U(IsDlgButtonChecked, uint32_t, void *h, int id) { return (uint32_t)w_user32_SendMessageW(w_user32_GetDlgItem(h, id), 0xf0, 0, 0); }
U(CheckRadioButton, int, void *h, int a, int z, int c) { for (int i = a; i <= z; i++) w_user32_CheckDlgButton(h, i, i == c); return 1; }
U(ScrollWindowEx, int, void *h, int dx, int dy, void *a, void *b, void *c, void *e, uint32_t f) { w64win *w = W(h); if (w) { if (f & 1) for (w64win *k = w->kid; k; k = k->next) { k->rx += dx; k->ry += dy; } inval(w, 0, 1, 1); } return 2; }
U(ScrollWindow, int, void *h, int dx, int dy, const int32_t *a, const int32_t *b) { w64win *w = W(h); if (w) { if (!a) for (w64win *k = w->kid; k; k = k->next) { k->rx += dx; k->ry += dy; } inval(w, 0, 1, 1); } return 1; }
U(ScrollDC, int, gdc *d, int dx, int dy, const int32_t *a, const int32_t *b, void *g, int32_t *u) { return 0; }
/* colors */
static const uint32_t g_sysc[31] = {0xc8c8c8, 0, 0xd1b499, 0xdbcdbf, 0xf0f0f0, 0xffffff, 0x646464, 0, 0, 0, 0xb4b4b4, 0xfcf7f4, 0xababab, 0xd77800, 0xffffff, 0xf0f0f0, 0xa0a0a0, 0x6d6d6d, 0, 0, 0xffffff, 0x696969, 0xe3e3e3, 0, 0xe1ffff, 0, 0xcc6600, 0xead1b9, 0xf2e4d7, 0xd77800, 0xf0f0f0};
static gobj *sysbr(uint64_t i) { static gobj *b[31]; if (i > 30) return 0; if (!b[i]) { b[i] = w64_brush(g_sysc[i]); b[i]->stock = 1; } return b[i]; }
U(GetSysColor, uint32_t, int i) { return i >= 0 && i < 31 ? g_sysc[i] : 0; }
U(GetSysColorBrush, void *, int i) { return sysbr(i); }
#define R_(n, b) U(n, int, int32_t *r, int x, int y) { b return 1; }
R_(InflateRect, r[0] -= x; r[1] -= y; r[2] += x; r[3] += y;) R_(OffsetRect, r[0] += x; r[2] += x; r[1] += y; r[3] += y;)
U(CopyRect, int, int32_t *a, const int32_t *b) { memcpy(a, b, 16); return 1; }
U(EqualRect, int, const int32_t *a, const int32_t *b) { return !memcmp(a, b, 16); }
U(UnionRect, int, int32_t *o, const int32_t *a, const int32_t *b) { int ea = a[2] <= a[0] || a[3] <= a[1], eb = b[2] <= b[0] || b[3] <= b[1]; int32_t r[4] = {imin(a[0], b[0]), imin(a[1], b[1]), imax(a[2], b[2]), imax(a[3], b[3])}; memcpy(o, ea ? b : eb ? a : r, 16); return !(ea && eb); }
U(SubtractRect, int, int32_t *o, const int32_t *a, const int32_t *b) { memmove(o, a, 16); return 1; }
U(DrawEdge, int, gdc *d, int32_t *r, uint32_t e, uint32_t f) { uint32_t tl = e & 5 ? 0xe3e3e3 : 0xa0a0a0, br = e & 5 ? 0xa0a0a0 : 0xffffff; int w = r[2] - r[0], h = r[3] - r[1]; if (f & 1) fillc(d, r[0], r[1], 1, h, tl); if (f & 2) fillc(d, r[0], r[1], w, 1, tl); if (f & 4) fillc(d, r[2] - 1, r[1], 1, h, br); if (f & 8) fillc(d, r[0], r[3] - 1, w, 1, br); if (f & 0x800) fillc(d, r[0] + 1, r[1] + 1, w - 2, h - 2, 0xf0f0f0); if (f & 0x2000) { r[0]++; r[1]++; r[2]--; r[3]--; } return 1; }
static void box(gdc *d, const int32_t *r, uint32_t fill, uint32_t line, int rad) { gobj *ob = d->br, *op = d->pen; gobj b = {2}, p = {5}; b.color = fill; p.color = line; p.w = 1; d->br = &b; d->pen = &p; WINAPI64 int (*rr)(gdc *, int, int, int, int, int, int) = w64_native_fn("gdi32.dll", "RoundRect"); rr(d, r[0], r[1], r[2], r[3], rad, rad); d->br = ob; d->pen = op; }
static void tick(gdc *d, int x, int y, int s, uint32_t c) { for (int k = 0; k < 2; k++) { w64_line(d, x + s / 5, y + s / 2 + k, x + s * 2 / 5 + 1, y + s * 7 / 10 + 1 + k, c); w64_line(d, x + s * 2 / 5, y + s * 7 / 10 + k, x + s * 4 / 5 + 1, y + s * 3 / 10 - 1 + k, c); } }
static void checkbox(gdc *d, int x, int y, int s, int on, int radio, int en) { int32_t r[4] = {x, y, x + s, y + s}; box(d, r, on && en && !radio ? 0xd77800 : 0xffffff, en ? (on ? 0xd77800 : 0x808080) : 0xc0c0c0, radio ? s : 4); if (on == 2) fillc(d, x + 3, y + s / 2 - 1, s - 6, 2, 0xffffff); else if (on && radio) { int32_t q[4] = {x + 3, y + 3, x + s - 3, y + s - 3}; box(d, q, 0xd77800, 0xd77800, s); } else if (on) tick(d, x, y, s, en ? 0xffffff : 0xa0a0a0); }
static void arrow(gdc *d, int cx, int cy, int dir, uint32_t c) { for (int i = 0; i < 4; i++) if (dir == 0) fillc(d, cx - 3 + i, cy - 1 + i, 7 - 2 * i, 1, c); else if (dir == 1) fillc(d, cx - 3 + i, cy + 2 - i, 7 - 2 * i, 1, c); else if (dir == 2) fillc(d, cx - 1 + i, cy - 3 + i, 1, 7 - 2 * i, c); else fillc(d, cx + 2 - i, cy - 3 + i, 1, 7 - 2 * i, c); }
U(DrawFrameControl, int, gdc *d, int32_t *r, uint32_t t, uint32_t s) { if (t == 4 && (s & 0xff) < 0x10) { checkbox(d, r[0], r[1], imin(r[2] - r[0], r[3] - r[1]), (s & 0x400) != 0, (s & 4) != 0, !(s & 0x100)); return 1; } box(d, r, s & 0x200 ? 0xe0e0e0 : 0xfdfdfd, 0xadadad, 4); if (t == 3) arrow(d, (r[0] + r[2]) / 2, (r[1] + r[3]) / 2, (s & 3) == 0 ? 1 : (s & 3) == 1 ? 0 : (s & 3) == 2 ? 3 : 2, 0x404040); if (t == 1 && (s & 0xff) == 0) { tick(d, r[0], r[1], 12, 0x404040); } return 1; }
/* names and marks of a window */
U(GetMenuBarInfo, int, void *w, int id, int it, uint8_t *o) { return 0; }
U(NotifyWinEvent, void, uint32_t e, void *w, int o, int c) {}
U(CharLowerW, uint16_t *, uint16_t *s) { if ((uint64_t)s < 0x10000) { uint16_t c = (uint16_t)(uint64_t)s; return (uint16_t *)(uint64_t)(c < 128 ? tolower(c) : towlower(c)); } for (uint16_t *p = s; *p; p++) *p = *p < 128 ? tolower(*p) : towlower(*p); return s; }
U(CharUpperW, uint16_t *, uint16_t *s) { if ((uint64_t)s < 0x10000) { uint16_t c = (uint16_t)(uint64_t)s; return (uint16_t *)(uint64_t)(c < 128 ? toupper(c) : towupper(c)); } for (uint16_t *p = s; *p; p++) *p = *p < 128 ? toupper(*p) : towupper(*p); return s; }
U(IsCharAlphaW, int, uint16_t c) { return iswalpha(c) != 0; } U(IsCharAlphaNumericW, int, uint16_t c) { return iswalnum(c) != 0; } U(IsCharLowerW, int, uint16_t c) { return iswlower(c) != 0; } U(IsCharUpperW, int, uint16_t c) { return iswupper(c) != 0; }
#include "ctl.h"
#include "menu.h"
#include "plugwin.h"
