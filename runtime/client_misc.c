/* gdi32, dinput8, dsound, winmm, ole32/oleaut32, crypt32, psapi, avifil32 and advapi32 token calls for the client. */
#include "pe2.h"
#include "input.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <CoreGraphics/CoreGraphics.h>

#ifndef PE2_GUI32   /* a program with a window interface gets the full gdi32 of the window layer (gui32_font.m) */
/* ---------------- gdi32 (fonts/DIBs are rasterized by D3DX through these; minimal for now) ---------------- */
static uint32_t g_gdi = 0x00060000;
NATIVE(gdi32, GetDeviceCaps, 2) {
    CGRect b = CGDisplayBounds(CGMainDisplayID());
    switch (a[1]) { case 8: return b.size.width; case 10: return b.size.height; case 12: return 32; case 14: return 1;
                    case 88: case 90: return 96; case 116: return 60; case 24: return 0xffffffff; default: return 0; }
}
NATIVE(gdi32, CreateCompatibleDC, 1) { return ++g_gdi; }
/* stock pens, brushes and fonts: games ask for BLACK_BRUSH for a window class; a fixed handle per kind is enough */
NATIVE(gdi32, GetStockObject, 1) { return a[0] <= 19 ? 0x80000100u + a[0] : 0; }
NATIVE(gdi32, CreateCompatibleBitmap, 3) { return ++g_gdi; }
NATIVE(gdi32, CreateDIBSection, 6) {
    uint32_t *bi = P(a[1]); int32_t w = bi[1], h = bi[2]; uint32_t bpp = ((uint16_t *)bi)[7];
    if (h < 0) h = -h;
    uint32_t sz = ((w * bpp / 8 + 3) & ~3u) * h;
    void *bits = lo_alloc(sz ? sz : 4, 1);
    if (a[3]) *(uint32_t *)P(a[3]) = A32(bits);
    return ++g_gdi;
}
NATIVE(gdi32, CreateFontIndirectA, 1) { return ++g_gdi; }
NATIVE(gdi32, CreateFontIndirectW, 1) { return ++g_gdi; }
NATIVE(gdi32, CreateSolidBrush, 1) { return ++g_gdi; }
NATIVE(gdi32, DeleteDC, 1) { return 1; }
NATIVE(gdi32, DeleteObject, 1) { return 1; }
NATIVE(gdi32, SelectObject, 2) { return 0x00060000; }
NATIVE(gdi32, GetCurrentObject, 2) { return 0x00060000; }
NATIVE(gdi32, SetBkColor, 2) { return 0; }
NATIVE(gdi32, SetBkMode, 2) { return 1; }
NATIVE(gdi32, SetTextColor, 2) { return 0; }
NATIVE(gdi32, SetTextAlign, 2) { return 0; }
NATIVE(gdi32, SetMapMode, 2) { return 1; }
NATIVE(gdi32, SetStretchBltMode, 2) { return 1; }
NATIVE(gdi32, MoveToEx, 4) { return 1; }
NATIVE(gdi32, ExtTextOutA, 8) { return 1; }
NATIVE(gdi32, ExtTextOutW, 8) { return 1; }
NATIVE(gdi32, StretchBlt, 11) { return 1; }
NATIVE(gdi32, SetPixel, 4) { return 0; }
NATIVE(gdi32, GetPixel, 3) { return 0; }
NATIVE(gdi32, SetBitmapBits, 3) { return a[1]; }
NATIVE(gdi32, GetDIBits, 7) { return 0; }
NATIVE(gdi32, GetObjectA, 3) { if (a[2]) memset(P(a[2]), 0, a[1]); return a[1]; }
NATIVE(gdi32, GetObjectW, 3) { if (a[2]) memset(P(a[2]), 0, a[1]); return a[1]; }
static void tm_fill(uint32_t *t) { memset(t, 0, 56); t[0] = 16; t[1] = 13; t[2] = 3; t[5] = 8; t[6] = 16; t[7] = 400; }
NATIVE(gdi32, GetTextMetricsA, 2) { tm_fill(P(a[1])); return 1; }
NATIVE(gdi32, GetTextMetricsW, 2) { tm_fill(P(a[1])); return 1; }
NATIVE(gdi32, GetOutlineTextMetricsA, 3) { return 0; }
NATIVE(gdi32, GetGlyphOutlineA, 7) { return 0xffffffff; }
NATIVE(gdi32, GetGlyphOutlineW, 7) { return 0xffffffff; }
NATIVE(gdi32, GetCharacterPlacementA, 6) { return 0; }
NATIVE(gdi32, GetCharacterPlacementW, 6) { return 0; }
NATIVE(gdi32, GetFontLanguageInfo, 1) { return 0; }

#endif
/* ---------------- dinput8 ---------------- */
static const char *DI_M[] = {"QueryInterface", "AddRef", "Release", "CreateDevice", "EnumDevices", "GetDeviceStatus", "RunControlPanel",
                             "Initialize", "FindDevice", "EnumDevicesBySemantics", "ConfigureDevices"};
static const char *DID_M[] = {"QueryInterface", "AddRef", "Release", "GetCapabilities", "EnumObjects", "GetProperty", "SetProperty",
    "Acquire", "Unacquire", "GetDeviceState", "GetDeviceData", "SetDataFormat", "SetEventNotification", "SetCooperativeLevel",
    "GetObjectInfo", "GetDeviceInfo", "RunControlPanel", "Initialize", "CreateEffect", "EnumEffects", "GetEffectInfo",
    "GetForceFeedbackState", "SendForceFeedbackCommand", "EnumCreatedEffectObjects", "Escape", "Poll", "SendDeviceData",
    "EnumEffectsInFile", "WriteEffectToFile", "BuildActionMap", "SetActionMap", "GetImageInfo"};
/* seen_st / seen_dt: the presses (pe2_mouse_npress) each way of reading has reported. One latch for both made the
   state read, which Max Payne makes first each frame, take a click shorter than a frame from the event read its
   gun fires from: a quick left click never fired. */
typedef struct { uint32_t vtbl, ref, kind, exclusive, acquired; int32_t lx, ly, lz; uint8_t lastbtn[8]; uint32_t seq; uint32_t seen_st[8], seen_dt[8]; } didev;
extern uint32_t pe2_mouse_npress[8];
static uint32_t g_di_vt, g_did_vt;
NATIVE(dinput8, DirectInput8Create, 5) {
    if (!g_di_vt) g_di_vt = com_vtable("IDirectInput8A", DI_M, 11);
    *(uint32_t *)P(a[3]) = A32(com_new(g_di_vt, 16));
    return 0;
}
/* DirectInput 7 (Cave Story asks it for joysticks): IDirectInputA's eight methods are IDirectInput8A's first eight */
NATIVE(dinput, DirectInputCreateA, 4) {
    if (!g_di_vt) g_di_vt = com_vtable("IDirectInput8A", DI_M, 11);
    *(uint32_t *)P(a[2]) = A32(com_new(g_di_vt, 16));
    return 0;
}
COM(IDirectInput8A, QueryInterface, 3) { return 0x80004002; }
COM(IDirectInput8A, AddRef, 1) { return ++((uint32_t *)P(a[0]))[1]; }
COM(IDirectInput8A, Release, 1) { return --((uint32_t *)P(a[0]))[1]; }
COM(IDirectInput8A, CreateDevice, 4) {
    if (!g_did_vt) g_did_vt = com_vtable("IDirectInputDevice8A", DID_M, 32);
    uint32_t *g = P(a[1]);
    didev *d = com_new(g_did_vt, sizeof(didev));
    d->kind = g[0] == 0x6F1D2B61 ? 1 : g[0] == 0x6F1D2B60 ? 2 : 0;    /* GUID_SysKeyboard / GUID_SysMouse */
    if (!d->kind) { fprintf(stderr, "pe2: dinput CreateDevice unknown guid %08x\n", g[0]); return 0x80040154; }
    *(uint32_t *)P(a[2]) = A32(d);
    return 0;
}
COM(IDirectInput8A, EnumDevices, 5) { return 0; }
COM(IDirectInput8A, GetDeviceStatus, 2) { return 0; }
COM(IDirectInput8A, RunControlPanel, 3) { return 0; }
COM(IDirectInput8A, Initialize, 3) { return 0; }
COM(IDirectInput8A, FindDevice, 4) { return 0x80040154; }                     /* DIERR_DEVICENOTREG */
COM(IDirectInput8A, EnumDevicesBySemantics, 6) { return 0; }                  /* no devices */
COM(IDirectInput8A, ConfigureDevices, 5) { return 0x80004001; }
/* The device's own newer interfaces are the same object: IDirectInputDevice(A/W), 2, 7 and 8 share their first slots
   in order, and this vtable is the 8 layout. Mega Man X4 asks its keyboard for IDirectInputDevice2A and keeps the
   keyboard only when it gets it; refused, it read no keys at all. */
COM(IDirectInputDevice8A, QueryInterface, 3) {
    const uint32_t *g = a[1] ? P(a[1]) : 0; if (!a[2]) return 0x80004003;
    static const uint32_t ok[] = {0x5944E680, 0x5944E681, 0x5944E682, 0x5944E683, 0x57D7C6BC, 0x57D7C6BD, 0x54D41080, 0x54D41081};
    int yes = g && !g[0] && !g[1] && g[2] == 0xC0 && g[3] == 0x46000000;   /* IUnknown */
    for (size_t i = 0; g && !yes && i < sizeof ok / sizeof *ok; i++) yes = g[0] == ok[i];
    if (getenv("PE2_INPUTLOG")) fprintf(stderr, "pe2: DInput device QueryInterface %08x -> %s\n", g ? g[0] : 0, yes ? "same object" : "no");
    if (!yes) { *(uint32_t *)P(a[2]) = 0; return 0x80004002; }
    ((uint32_t *)P(a[0]))[1]++; *(uint32_t *)P(a[2]) = a[0]; return 0;
}
COM(IDirectInputDevice8A, AddRef, 1) { return ++((uint32_t *)P(a[0]))[1]; }
COM(IDirectInputDevice8A, Release, 1) { didev *d = P(a[0]); uint32_t r = --d->ref;
    if (!r && d->acquired) { d->acquired = 0; if (d->kind == 2) pe2_set_mouse_capture(0); }   /* only the last reference lets go of the mouse */
    return r; }
COM(IDirectInputDevice8A, GetCapabilities, 2) {
    uint32_t *c = P(a[1]); didev *d = P(a[0]); uint32_t sz = c[0]; memset(c + 1, 0, sz - 4);
    c[1] = 5; c[2] = d->kind == 1 ? 0x13 : 0x12; c[3] = d->kind == 2 ? 3 : 0; c[4] = d->kind == 1 ? 128 : 8; return 0;
}
COM(IDirectInputDevice8A, EnumObjects, 4) { return 0; }
/* a = {this, property, DIPROPHEADER *}. DIPROP_GRANULARITY (3) is 120 for the wheel (WHEEL_DELTA), 1 for anything
   else: Max Payne divides the wheel's movement by it, and 0 made a NaN that held "previous weapon" down for good (its
   weapon bar always open, Esc taken to close it, never reaching the menu). DIPROP_BUFFERSIZE (1) is the queue's room. */
COM(IDirectInputDevice8A, GetProperty, 3) {
    didev *d = P(a[0]); uint32_t *h = a[2] ? P(a[2]) : 0;   /* dwSize, dwHeaderSize, dwObj, dwHow, then the data */
    if (!h || h[0] < 20) return 0;
    switch (a[1]) {
    case 3: h[4] = d->kind == 2 && h[3] == 1 && h[2] == 8 ? 120 : 1; return 0;
    case 1: h[4] = 256; return 0;
    case 4: if (h[0] >= 24) { h[4] = 0x80000000u; h[5] = 0x7fffffff; } return 0;   /* DIPROP_RANGE: a mouse axis is unbounded */
    case 2: h[4] = 0; return 0;                             /* DIPROP_AXISMODE: relative */
    default: return 0;                                      /* as before: other properties are left as the caller set them */
    }
}
COM(IDirectInputDevice8A, SetProperty, 3) { return 0; }
COM(IDirectInputDevice8A, Acquire, 1) {
    didev *d = P(a[0]); if (d->acquired) return 1;   /* S_FALSE, no effect: pending motion must survive */
    d->acquired = 1;
    if (getenv("PE2_INPUTLOG")) fprintf(stderr, "pe2: DInput acquire kind %u exclusive %u\n", d->kind, d->exclusive);
    if (d->kind == 2) { if (d->exclusive && !getenv("PE2_NO_MOUSE_CAPTURE")) pe2_set_mouse_capture(1); pe2_mouse_dx = pe2_mouse_dy = pe2_mouse_dz = 0; memcpy(d->seen_st, pe2_mouse_npress, 32); memcpy(d->seen_dt, pe2_mouse_npress, 32); }
    return 0;
}
COM(IDirectInputDevice8A, Unacquire, 1) { didev *d = P(a[0]); d->acquired = 0; if (d->kind == 2) pe2_set_mouse_capture(0); return 0; }
static void pump_if_main(void) { if (pthread_main_np()) pe2_pump_events(); }
COM(IDirectInputDevice8A, GetDeviceState, 3) {
    didev *d = P(a[0]); pump_if_main();
    if (!d->acquired) return 0x8007000C;           /* DIERR_NOTACQUIRED */
    if (d->kind == 1) { memcpy(P(a[2]), pe2_dik, a[1] < 256 ? a[1] : 256); return 0; }
    int32_t *m = P(a[2]); memset(m, 0, a[1]);
    { extern int32_t pe2_mouse_qx, pe2_mouse_qy;   /* a test click's move, one pixel a read (runtime/w32glue.m) */
      int qx = pe2_mouse_qx > 0 ? 1 : pe2_mouse_qx < 0 ? -1 : 0, qy = pe2_mouse_qy > 0 ? 1 : pe2_mouse_qy < 0 ? -1 : 0;
      pe2_mouse_qx -= qx; pe2_mouse_qy -= qy; pe2_mouse_dx += qx; pe2_mouse_dy += qy; }
    m[0] = pe2_mouse_dx; m[1] = pe2_mouse_dy; m[2] = pe2_mouse_dz; pe2_mouse_dx = pe2_mouse_dy = pe2_mouse_dz = 0;
    for (int b = 0; b < (a[1] >= 20 ? 8 : 4); b++) { ((uint8_t *)P(a[2]))[12 + b] = pe2_mouse_btn[b] | (d->seen_st[b] != pe2_mouse_npress[b] ? 0x80 : 0); d->seen_st[b] = pe2_mouse_npress[b]; }
    return 0;
}
COM(IDirectInputDevice8A, GetDeviceData, 5) {
    didev *d = P(a[0]); pump_if_main();
    uint32_t cap = *(uint32_t *)P(a[3]), n = 0, osz = a[1] ? a[1] : 20;
    uint8_t *out = a[2] ? P(a[2]) : 0;
    if (!d->acquired) { *(uint32_t *)P(a[3]) = 0; return 0x8007000C; }
    /* an event's time is on GetTickCount's and timeGetTime's clock, as on Windows: it was the process's CPU time, and
       Max Payne's menus, which compare it with the time now, took every key as long stale (Esc left no screen) */
    uint32_t ts; { struct timespec tv; clock_gettime(CLOCK_UPTIME_RAW, &tv); ts = (uint32_t)(tv.tv_sec * 1000 + tv.tv_nsec / 1000000); }
    #define EMIT(ofs, data) do { if (out && n < cap) { uint32_t *e = (uint32_t *)(out + n * osz); memset(e, 0, osz); e[0] = (ofs); e[1] = (data); e[2] = ts; e[3] = d->seq++; } n++; } while (0)
    if (d->kind == 1) {
        uint8_t sc; int dn; uint32_t t, s;
        while ((out ? n < cap : 1) && pe2_dik_pop(&sc, &dn, &t, &s)) { ts = t; if (out) EMIT(sc, dn ? 0x80 : 0); else n++;
            if (getenv("PE2_INPUTLOG")) fprintf(stderr, "pe2: DInput key %u %s -> %s (size %u, room %u, flags %#x)\n", sc, dn ? "down" : "up", out ? "read" : "dropped", osz, cap, a[4]); }
    } else {
        if (pe2_mouse_dx) { EMIT(0, (uint32_t)pe2_mouse_dx); pe2_mouse_dx = 0; }
        if (pe2_mouse_dy) { EMIT(4, (uint32_t)pe2_mouse_dy); pe2_mouse_dy = 0; }
        if (pe2_mouse_dz) { EMIT(8, (uint32_t)pe2_mouse_dz); pe2_mouse_dz = 0; }
        for (int b = 0; b < 8 && out && n < cap; b++) if (d->seen_dt[b] != pe2_mouse_npress[b] && !pe2_mouse_btn[b] && !d->lastbtn[b]) {
            /* pressed and released since the last read: report the press now, the release on the next read */
            EMIT(12 + b, 0x80); d->lastbtn[b] = 0x80; d->seen_dt[b] = pe2_mouse_npress[b];
        } else if (pe2_mouse_btn[b] != d->lastbtn[b]) {
            d->seen_dt[b] = pe2_mouse_npress[b]; EMIT(12 + b, pe2_mouse_btn[b]); d->lastbtn[b] = pe2_mouse_btn[b]; }
    }
    *(uint32_t *)P(a[3]) = n < cap ? n : cap;
    return 0;
}
COM(IDirectInputDevice8A, SetDataFormat, 2) { return 0; }
COM(IDirectInputDevice8A, SetEventNotification, 2) { return 0; }
COM(IDirectInputDevice8A, SetCooperativeLevel, 3) { didev *d = P(a[0]); d->exclusive = a[2] & 1; return 0; }
COM(IDirectInputDevice8A, GetDeviceInfo, 2) { uint32_t *i = P(a[1]); uint32_t sz = i[0]; memset(i + 1, 0, sz - 4); return 0; }
COM(IDirectInputDevice8A, GetObjectInfo, 4) { return 0x80070057; }
COM(IDirectInputDevice8A, Poll, 1) { pump_if_main(); return 1; }   /* DI_NOEFFECT */
/* keyboard and mouse have no force feedback: no effects to list or make (TrackMania asks EnumEffects at start-up; a
   missing method used to end the program) */
COM(IDirectInputDevice8A, RunControlPanel, 3) { return 0; }
COM(IDirectInputDevice8A, Initialize, 4) { return 0; }
COM(IDirectInputDevice8A, CreateEffect, 5) { if (a[3]) *(uint32_t *)P(a[3]) = 0; return 0x80004001; }   /* DIERR_UNSUPPORTED */
COM(IDirectInputDevice8A, EnumEffects, 4) { return 0; }
COM(IDirectInputDevice8A, GetEffectInfo, 3) { return 0x80040154; }
COM(IDirectInputDevice8A, GetForceFeedbackState, 2) { return 0x80004001; }
COM(IDirectInputDevice8A, SendForceFeedbackCommand, 2) { return 0x80004001; }
COM(IDirectInputDevice8A, EnumCreatedEffectObjects, 4) { return 0; }
COM(IDirectInputDevice8A, Escape, 2) { return 0x80004001; }
COM(IDirectInputDevice8A, SendDeviceData, 5) { return 0x80004001; }
COM(IDirectInputDevice8A, EnumEffectsInFile, 5) { return 0x80004001; }
COM(IDirectInputDevice8A, WriteEffectToFile, 5) { return 0x80004001; }
COM(IDirectInputDevice8A, BuildActionMap, 4) { return 0x80004001; }
COM(IDirectInputDevice8A, SetActionMap, 4) { return 0x80004001; }
COM(IDirectInputDevice8A, GetImageInfo, 2) { return 0x80004001; }

/* ---------------- winmm (waveOut has no device; DirectSound is in dsound.c) ---------------- */
NATIVE(winmm, timeGetTime, 0) { struct timespec t; clock_gettime(CLOCK_UPTIME_RAW, &t); return (uint32_t)(t.tv_sec * 1000 + t.tv_nsec / 1000000); }
NATIVE(winmm, timeBeginPeriod, 1) { return 0; }
NATIVE(winmm, timeEndPeriod, 1) { return 0; }
NATIVE(winmm, waveOutOpen, 6) { return 6; }
NATIVE(winmm, waveOutClose, 1) { return 6; }
NATIVE(winmm, waveOutPrepareHeader, 3) { return 6; }
NATIVE(winmm, waveOutUnprepareHeader, 3) { return 6; }
NATIVE(winmm, waveOutWrite, 3) { return 6; }
NATIVE(winmm, waveOutReset, 1) { return 6; }
NATIVE(winmm, waveOutPause, 1) { return 6; }
NATIVE(winmm, waveOutRestart, 1) { return 6; }
NATIVE(winmm, waveOutSetVolume, 2) { return 6; }
NATIVE(winmm, waveOutGetNumDevs, 0) { return 0; }
NATIVE(winmm, waveOutGetDevCapsA, 3) { return 2; }                    /* MMSYSERR_BADDEVICEID: no waveOut devices (sound goes through DirectSound/XAudio2) */
NATIVE(winmm, waveOutGetDevCapsW, 3) { return 2; }
NATIVE(winmm, waveOutGetErrorTextA, 3) { if (a[1] && a[2]) *(char *)P(a[1]) = 0; return 0; }
NATIVE(winmm, waveOutGetErrorTextW, 3) { if (a[1] && a[2]) *(uint16_t *)P(a[1]) = 0; return 0; }
NATIVE(user32, GetRawInputDeviceInfoA, 4) { return 0xffffffffu; }      /* no raw-input devices are listed, so none can be asked about */
NATIVE(user32, GetRawInputDeviceInfoW, 4) { return 0xffffffffu; }
NATIVE(winmm, mixerOpen, 5) { return 6; }
NATIVE(winmm, mixerClose, 1) { return 6; }
NATIVE(winmm, mixerGetDevCapsA, 3) { return 6; }
NATIVE(winmm, mixerGetLineInfoA, 3) { return 6; }
NATIVE(winmm, mixerGetLineControlsA, 3) { return 6; }
NATIVE(winmm, mixerGetControlDetailsA, 3) { return 6; }
NATIVE(winmm, mixerSetControlDetails, 3) { return 6; }

/* ---------------- ole32 / oleaut32 / crypt32 / psapi / avifil32 / advapi32 / dbghelp ---------------- */
NATIVE(ole32, CoInitialize, 1) { return 0; }
NATIVE(ole32, CoInitializeEx, 2) { return 0; }
NATIVE(ole32, CoUninitialize, 0) { return 0; }
extern uint32_t dxdiag_create(void);
NATIVE(ole32, CoCreateInstance, 5) {
    uint32_t *g = P(a[0]);
    if (g[0] == 0xA65B8071) { *(uint32_t *)P(a[4]) = dxdiag_create(); return 0; }    /* CLSID_DxDiagProvider */
    extern uint32_t pe2_wic_create(void);   /* runtime/wic.m: the imaging factory (CLSID_WICImagingFactory, ...Factory2) */
    extern uint32_t pe2_xaudio2_object(const uint32_t *g);   /* runtime/xaudio32.c: XAudio2 2.0-2.7 */
    { uint32_t x = pe2_xaudio2_object(g); if (x) { *(uint32_t *)P(a[4]) = x; return 0; } }
    if (g[0] == 0x47d4d946u || g[0] == 0x3901cc3fu) { extern uint32_t pe2_dsound_object(uint32_t pp); return pe2_dsound_object(a[4]); }   /* CLSID_DirectSound, CLSID_DirectSound8 */
    if (g[0] == 0xcacaf262u || g[0] == 0x317d06e8u) { *(uint32_t *)P(a[4]) = pe2_wic_create(); return 0; } fprintf(stderr, "pe2: CoCreateInstance %08x not available\n", g[0]); *(uint32_t *)P(a[4]) = 0; return 0x80040154; }
NATIVE(ole32, StringFromGUID2, 3) {
    /* a null GUID reads as GUID_NULL: VLC formats one on its way out when the WASAPI device list is not there */
    static const uint8_t zero[16]; const uint8_t *g = a[0] ? P(a[0]) : zero; char t[48];
    if (!a[1] || a[2] < 39) return 0;
    snprintf(t, sizeof t, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", *(uint32_t *)g, *(uint16_t *)(g + 4), *(uint16_t *)(g + 6),
             g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    return u2w(t, P(a[1]), a[2]) + 1;
}
NATIVE_ORD(oleaut32, VariantInit, 8, 1) { memset(P(a[0]), 0, 16); return 0; }
NATIVE_ORD(oleaut32, VariantClear, 9, 1) { memset(P(a[0]), 0, 16); return 0; }
NATIVE(crypt32, CryptProtectData, 7) {
    uint32_t *in = P(a[0]), *out = P(a[6]); void *b = lo_alloc(in[0] ? in[0] : 1, 0); memcpy(b, P(in[1]), in[0]);
    out[0] = in[0]; out[1] = A32(b); return 1;
}
NATIVE(crypt32, CryptUnprotectData, 7) {
    uint32_t *in = P(a[0]), *out = P(a[6]); void *b = lo_alloc(in[0] ? in[0] : 1, 0); memcpy(b, P(in[1]), in[0]);
    out[0] = in[0]; out[1] = A32(b); if (a[1]) *(uint32_t *)P(a[1]) = 0; return 1;
}
NATIVE(psapi, EmptyWorkingSet, 1) { return 1; }
NATIVE(psapi, EnumProcesses, 3) { *(uint32_t *)P(a[2]) = 4; *(uint32_t *)P(a[0]) = getpid(); return 1; }
NATIVE(avifil32, AVIFileInit, 0) { return 0; }
NATIVE(avifil32, AVIFileExit, 0) { return 0; }
NATIVE(avifil32, AVIFileOpenA, 4) { return 0x80004005; }
NATIVE(avifil32, AVIFileCreateStreamA, 3) { return 0x80004005; }
NATIVE(avifil32, AVIMakeCompressedStream, 4) { return 0x80004005; }
NATIVE(avifil32, AVISaveOptions, 5) { return 0; }
NATIVE(avifil32, AVIStreamSetFormat, 4) { return 0x80004005; }
NATIVE(avifil32, AVIStreamWrite, 8) { return 0x80004005; }
NATIVE(advapi32, OpenProcessToken, 3) { *(uint32_t *)P(a[2]) = 0x00070000; return 1; }
NATIVE(advapi32, LookupPrivilegeValueA, 3) { memset(P(a[2]), 0, 8); return 1; }
NATIVE(advapi32, AdjustTokenPrivileges, 6) { return 1; }
NATIVE(dbghelp, EnumerateLoadedModules, 3) { return 1; }

/* dwmapi, for games too (not only the full window layer): a game that loads dwmapi.dll by name gets it */
/* desktop composition is off */
NATIVE(dwmapi, DwmIsCompositionEnabled, 1) { if (a[0]) *(uint32_t *)P(a[0]) = 0; return 0; }
NATIVE(dwmapi, DwmSetWindowAttribute, 4) { return 0x80263001; }   /* DWM_E_COMPOSITIONDISABLED */
NATIVE(dwmapi, DwmGetWindowAttribute, 4) { return 0x80263001; }
NATIVE(dwmapi, DwmGetColorizationColor, 2) { return 0x80263001; }
NATIVE(dwmapi, DwmExtendFrameIntoClientArea, 2) { return 0x80263001; }
NATIVE(dwmapi, DwmDefWindowProc, 5) { if (a[4]) *(uint32_t *)P(a[4]) = 0; return 0; }
NATIVE(dwmapi, DwmFlush, 0) { return 0; }
NATIVE(dwmapi, DwmEnableMMCSS, 1) { return 0; }   /* games ask for it by name and call it unchecked */
