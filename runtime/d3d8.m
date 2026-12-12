/* Direct3D 8 on the Direct3D 9 objects (d3d9_device.m, d3d9_draw.m).
 *
 * Direct3D 8 is Direct3D 9's predecessor: the same objects, states and draws, with fewer methods and a few that take
 * other arguments. A Direct3D 8 program gets DAISY's Direct3D 9 objects with Direct3D 8 method tables. A method
 * that is the same in both points straight at the Direct3D 9 one; the ones that differ are here and call it. What
 * Direct3D 8 alone has: vertex shaders named by a handle and bound with their own input declaration (tokens, not
 * elements), state blocks named by a handle, CopyRects, index buffers with a base vertex, sampler states set as
 * texture stage states, and the older structures (present parameters, surface and adapter descriptions, caps).
 */
#include "d3d9_priv.h"
#include <stdio.h>
#include <stdlib.h>
#import <CoreGraphics/CoreGraphics.h>

static int tr8(void) { static int t = -1; if (t < 0) t = getenv("PE2_TRACE_D3D") != 0; return t; }
#define TR8(...) do { if (tr8()) fprintf(stderr, __VA_ARGS__); } while (0)

/* call a Direct3D 9 method of DAISY's directly: stdcall arguments as the program would push them, `this` first */
#define C9(I, M, ...) ({ static pe2_fn f_; if (!f_) f_ = pe2_native_fn(#I, #M); \
    if (!f_) { fprintf(stderr, "d3d8: no %s::%s\n", #I, #M); abort(); } uint32_t a_[] = {__VA_ARGS__}; (uint32_t)f_(a_); })
static uint32_t *g_tmp;   /* program-visible scratch (64 dwords) for arguments and out arguments of those calls */
static uint32_t *scratch(void) { if (!g_tmp) g_tmp = lo_alloc(256, 1); return g_tmp; }
static uint32_t tmp(int i) { return A32(scratch() + i); }

/* ---------------- method tables ---------------- */
/* each entry "Iface:Method": a Direct3D 8 method (IDirect3DDevice8, D3D8Surface, ...) or the Direct3D 9 one it shares */
static uint32_t vt_of(const char *const *m, int n) {
    uint32_t *vt = lo_alloc(4 * n, 1);
    for (int i = 0; i < n; i++) {
        char dll[96]; const char *c = strchr(m[i], ':');
        snprintf(dll, sizeof dll, "%.*s.dll", (int)(c - m[i]), m[i]);
        vt[i] = pe2_native_addr(dll, c + 1);
    }
    return A32(vt);
}
#define RES8(I) I ":QueryInterface", I ":AddRef", I ":Release", I ":GetDevice", I ":SetPrivateData", I ":GetPrivateData", \
                I ":FreePrivateData", I ":SetPriority", I ":GetPriority", I ":PreLoad", I ":GetType"
#define BASE8(I) I ":SetLOD", I ":GetLOD", I ":GetLevelCount"
static const char *TEX8[] = {RES8("D3DTexture"), BASE8("D3DTexture"), "D3D8Texture:GetLevelDesc", "D3DTexture:GetSurfaceLevel",
                             "D3DTexture:LockRect", "D3DTexture:UnlockRect", "D3DTexture:AddDirtyRect"};
static const char *CUBE8[] = {RES8("D3DCube"), BASE8("D3DCube"), "D3D8Cube:GetLevelDesc", "D3DCube:GetCubeMapSurface",
                              "D3DCube:LockRect", "D3DCube:UnlockRect", "D3DCube:AddDirtyRect"};
static const char *VOLTEX8[] = {RES8("D3DVolTex"), BASE8("D3DVolTex"), "D3D8VolTex:GetLevelDesc", "D3DVolTex:GetVolumeLevel",
                                "D3DVolTex:LockBox", "D3DVolTex:UnlockBox", "D3DVolTex:AddDirtyBox"};
static const char *SURF8[] = {"D3DSurface:QueryInterface", "D3DSurface:AddRef", "D3DSurface:Release", "D3DSurface:GetDevice",
                              "D3DSurface:SetPrivateData", "D3DSurface:GetPrivateData", "D3DSurface:FreePrivateData",
                              "D3DSurface:GetContainer", "D3D8Surface:GetDesc", "D3DSurface:LockRect", "D3DSurface:UnlockRect"};
static const char *VOLUME8[] = {"D3DVolume:QueryInterface", "D3DVolume:AddRef", "D3DVolume:Release", "D3DVolume:GetDevice",
                                "D3DVolume:SetPrivateData", "D3DVolume:GetPrivateData", "D3DVolume:FreePrivateData",
                                "D3DVolume:GetContainer", "D3D8Volume:GetDesc", "D3DVolume:LockBox", "D3DVolume:UnlockBox"};
static const char *SWAP8[] = {"D3DSwap:QueryInterface", "D3DSwap:AddRef", "D3DSwap:Release", "D3D8Swap:Present", "D3DSwap:GetBackBuffer"};
#define N(a) (int)(sizeof a / sizeof *a)
void d3d8_vtables(uint32_t *vt) {
    /* vertex and index buffers have the same methods in both; declarations, shaders and state blocks stay inside */
    vt[K_TEX] = vt_of(TEX8, N(TEX8)); vt[K_CUBE] = vt_of(CUBE8, N(CUBE8)); vt[K_VOL] = vt_of(VOLTEX8, N(VOLTEX8));
    vt[K_SURF] = vt_of(SURF8, N(SURF8)); vt[K_VOLUME] = vt_of(VOLUME8, N(VOLUME8)); vt[K_SWAP] = vt_of(SWAP8, N(SWAP8));
}
#define D9 "IDirect3DDevice9:"
#define D8 "IDirect3DDevice8:"
static const char *DEV8[] = {D9 "QueryInterface", D9 "AddRef", D9 "Release", D9 "TestCooperativeLevel", D9 "GetAvailableTextureMem",
    D8 "ResourceManagerDiscardBytes", D9 "GetDirect3D", D8 "GetDeviceCaps", D8 "GetDisplayMode", D9 "GetCreationParameters",
    D9 "SetCursorProperties", D9 "SetCursorPosition", D9 "ShowCursor", D9 "CreateAdditionalSwapChain", D8 "Reset", D8 "Present",
    D8 "GetBackBuffer", D8 "GetRasterStatus", D8 "SetGammaRamp", D8 "GetGammaRamp", D8 "CreateTexture", D8 "CreateVolumeTexture",
    D8 "CreateCubeTexture", D8 "CreateVertexBuffer", D8 "CreateIndexBuffer", D8 "CreateRenderTarget", D8 "CreateDepthStencilSurface",
    D8 "CreateImageSurface", D8 "CopyRects", D9 "UpdateTexture", D8 "GetFrontBuffer", D8 "SetRenderTarget", D8 "GetRenderTarget",
    D9 "GetDepthStencilSurface", D9 "BeginScene", D9 "EndScene", D9 "Clear", D9 "SetTransform", D9 "GetTransform",
    D9 "MultiplyTransform", D9 "SetViewport", D9 "GetViewport", D9 "SetMaterial", D9 "GetMaterial", D9 "SetLight", D9 "GetLight",
    D9 "LightEnable", D9 "GetLightEnable", D9 "SetClipPlane", D9 "GetClipPlane", D8 "SetRenderState", D8 "GetRenderState",
    D9 "BeginStateBlock", D9 "EndStateBlock", D8 "ApplyStateBlock", D8 "CaptureStateBlock", D8 "DeleteStateBlock",
    D9 "CreateStateBlock", D9 "SetClipStatus", D9 "GetClipStatus", D9 "GetTexture", D9 "SetTexture", D8 "GetTextureStageState",
    D8 "SetTextureStageState", D9 "ValidateDevice", D8 "GetInfo", D9 "SetPaletteEntries", D9 "GetPaletteEntries",
    D9 "SetCurrentTexturePalette", D9 "GetCurrentTexturePalette", D9 "DrawPrimitive", D8 "DrawIndexedPrimitive", D9 "DrawPrimitiveUP",
    D9 "DrawIndexedPrimitiveUP", D8 "ProcessVertices", D8 "CreateVertexShader", D8 "SetVertexShader", D8 "GetVertexShader",
    D8 "DeleteVertexShader", D8 "SetVertexShaderConstant", D8 "GetVertexShaderConstant", D8 "GetVertexShaderDeclaration",
    D8 "GetVertexShaderFunction", D8 "SetStreamSource", D8 "GetStreamSource", D8 "SetIndices", D8 "GetIndices", D8 "CreatePixelShader",
    D9 "SetPixelShader", D8 "GetPixelShader", D8 "DeletePixelShader", D8 "SetPixelShaderConstant", D8 "GetPixelShaderConstant",
    D8 "GetPixelShaderFunction", D9 "DrawRectPatch", D9 "DrawTriPatch", D9 "DeletePatch"};
uint32_t d3d8_device_vtable(void) {
    _Static_assert(N(DEV8) == 97, "IDirect3DDevice8 has 97 methods");
    return vt_of(DEV8, N(DEV8));
}

/* ---------------- IDirect3D8 ---------------- */
#define I9 "IDirect3D9:"
#define I8 "IDirect3D8:"
static const char *D3D8_M[] = {I9 "QueryInterface", I9 "AddRef", I9 "Release", I8 "RegisterSoftwareDevice", I9 "GetAdapterCount",
    I8 "GetAdapterIdentifier", I8 "GetAdapterModeCount", I8 "EnumAdapterModes", I9 "GetAdapterDisplayMode", I9 "CheckDeviceType",
    I9 "CheckDeviceFormat", I8 "CheckDeviceMultiSampleType", I9 "CheckDepthStencilMatch", I8 "GetDeviceCaps", I9 "GetAdapterMonitor",
    I8 "CreateDevice"};
extern uint32_t pe2_d3d9_obj;
NATIVE(d3d8, Direct3DCreate8, 1) {
    if (!MTLCreateSystemDefaultDevice()) { fprintf(stderr, "pe2: no Metal device\n"); return 0; }
    pe2_d3d8 = 1;
    static uint32_t vt; if (!vt) vt = vt_of(D3D8_M, N(D3D8_M));
    pe2_d3d9_obj = LO32(com_new(vt, 16));   /* GetDirect3D hands this back */
    fprintf(stderr, "d3d8: Direct3DCreate8 (SDK %u)\n", a[0]);
    return pe2_d3d9_obj;
}
COM(IDirect3D8, RegisterSoftwareDevice, 2) { return D3DERR_INVALIDCALL; }
/* D3DADAPTER_IDENTIFIER8: Driver[512], Description[512], DriverVersion, VendorId, DeviceId, SubSysId, Revision, GUID, WHQLLevel */
COM(IDirect3D8, GetAdapterIdentifier, 4) {
    uint8_t *id = P(a[3]); memset(id, 0, 1068);
    strcpy((char *)id, "nv4_disp.dll"); strcpy((char *)id + 512, "NVIDIA GeForce4 Ti 4600");
    uint32_t *v = (uint32_t *)(id + 1024); v[0] = (10u << 16) | 4109; v[1] = (6u << 16) | 13;   /* 6.13.10.4109 (Detonator 41.09) */
    v[2] = 0x10de; v[3] = 0x0250; v[4] = 0; v[5] = 0xa3; v[10] = 1;
    return D3D_OK;
}
/* every mode in 32-bit (X8R8G8B8) and 16-bit (R5G6B5) colour; Direct3D 8 lists all formats in one list */
static const uint16_t MODES8[][2] = {{640,480},{800,600},{1024,768},{1152,864},{1280,720},{1280,768},{1280,800},{1280,960},
                                     {1280,1024},{1360,768},{1440,900},{1600,900},{1600,1200},{1680,1050},{1920,1080},{2560,1600},{2560,1664},{2880,1864},
                                     {3024,1964},{3024,1986},{3456,2234},{3472,2266}};   /* MacBook Air (M2 on) and MacBook Pro screens */
#define NM8 (uint32_t)(sizeof MODES8 / sizeof *MODES8)
COM(IDirect3D8, GetAdapterModeCount, 2) { return 2 * NM8; }
COM(IDirect3D8, EnumAdapterModes, 4) {
    if (a[2] >= 2 * NM8) return D3DERR_INVALIDCALL;
    uint32_t *m = P(a[3]), i = a[2] % NM8; m[0] = MODES8[i][0]; m[1] = MODES8[i][1]; m[2] = 60; m[3] = a[2] < NM8 ? 22 : 23; return D3D_OK;
}
COM(IDirect3D8, CheckDeviceMultiSampleType, 6) { return a[5] == 0 ? D3D_OK : D3DERR_NOTAVAILABLE; }
/* D3DCAPS8 is the first 53 dwords of D3DCAPS9; shader versions are Direct3D 8's: vs 1.1, ps 1.4 */
void pe2_d3d_caps(uint32_t *c);
static void caps8(uint32_t *out) {
    uint32_t c[80]; pe2_d3d_caps(c);
    c[49] = 0xFFFE0101; c[50] = 96; c[51] = 0xFFFF0104; c[52] = u_of(8.0f);
    memcpy(out, c, 53 * 4);
}
COM(IDirect3D8, GetDeviceCaps, 4) { caps8(P(a[3])); ((uint32_t *)P(a[3]))[0] = a[2]; return D3D_OK; }
/* D3DPRESENT_PARAMETERS8 (13 dwords) -> 9 (14): no MultiSampleQuality, and the old COPY_VSYNC swap effect */
static void pp8to9(uint32_t *n, const uint32_t *o) {
    memcpy(n, o, 20); n[5] = 0; memcpy(n + 6, o + 5, 32);
    if (n[6] == 4) n[6] = 3;
}
COM(IDirect3D8, CreateDevice, 7) {
    pp8to9(scratch(), P(a[5]));
    fprintf(stderr, "d3d8: CreateDevice flags %#x\n", a[4]);
    uint32_t r = C9(IDirect3D9, CreateDevice, a[0], a[1], a[2], a[3], a[4], tmp(0), a[6]);
    if (r == D3D_OK) { uint32_t *o = P(a[5]); o[0] = g_dev->pp[0]; o[1] = g_dev->pp[1]; }
    return r;
}

/* ---------------- device: what changed shape ---------------- */
#define DEV device *d = g_dev; (void)d
COM(IDirect3DDevice8, ResourceManagerDiscardBytes, 2) { return D3D_OK; }
COM(IDirect3DDevice8, GetDeviceCaps, 2) { caps8(P(a[1])); return D3D_OK; }
COM(IDirect3DDevice8, GetDisplayMode, 2) { return C9(IDirect3DDevice9, GetDisplayMode, a[0], 0, a[1]); }
COM(IDirect3DDevice8, Reset, 2) { pp8to9(scratch(), P(a[1])); return C9(IDirect3DDevice9, Reset, a[0], tmp(0)); }
COM(IDirect3DDevice8, Present, 5) { return C9(IDirect3DDevice9, Present, a[0], a[1], a[2], a[3], a[4]); }
COM(D3D8Swap, Present, 5) { return C9(IDirect3DDevice9, Present, g_dev->obj, a[1], a[2], a[3], a[4]); }
COM(IDirect3DDevice8, GetBackBuffer, 4) { return C9(IDirect3DDevice9, GetBackBuffer, a[0], 0, a[1], a[2], a[3]); }
COM(IDirect3DDevice8, GetRasterStatus, 2) { return C9(IDirect3DDevice9, GetRasterStatus, a[0], 0, a[1]); }
COM(IDirect3DDevice8, SetGammaRamp, 3) { return C9(IDirect3DDevice9, SetGammaRamp, a[0], 0, a[1], a[2]); }
COM(IDirect3DDevice8, GetGammaRamp, 2) { return C9(IDirect3DDevice9, GetGammaRamp, a[0], 0, a[1]); }
COM(IDirect3DDevice8, CreateTexture, 8) { return C9(IDirect3DDevice9, CreateTexture, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], 0); }
COM(IDirect3DDevice8, CreateVolumeTexture, 9) { return C9(IDirect3DDevice9, CreateVolumeTexture, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], 0); }
COM(IDirect3DDevice8, CreateCubeTexture, 7) { return C9(IDirect3DDevice9, CreateCubeTexture, a[0], a[1], a[2], a[3], a[4], a[5], a[6], 0); }
COM(IDirect3DDevice8, CreateVertexBuffer, 6) { return C9(IDirect3DDevice9, CreateVertexBuffer, a[0], a[1], a[2], a[3], a[4], a[5], 0); }
COM(IDirect3DDevice8, CreateIndexBuffer, 6) { return C9(IDirect3DDevice9, CreateIndexBuffer, a[0], a[1], a[2], a[3], a[4], a[5], 0); }
COM(IDirect3DDevice8, CreateRenderTarget, 7) { return C9(IDirect3DDevice9, CreateRenderTarget, a[0], a[1], a[2], a[3], a[4], 0, a[5], a[6], 0); }
COM(IDirect3DDevice8, CreateDepthStencilSurface, 6) { return C9(IDirect3DDevice9, CreateDepthStencilSurface, a[0], a[1], a[2], a[3], a[4], 0, 0, a[5], 0); }
COM(IDirect3DDevice8, CreateImageSurface, 5) {
    uint32_t r = C9(IDirect3DDevice9, CreateOffscreenPlainSurface, a[0], a[1], a[2], a[3], 2, a[4], 0);
    if (r == D3D_OK) { res *s = R(*(uint32_t *)P(a[4])); s->pool = s->parent->pool = 2; }   /* D3DPOOL_SYSTEMMEM */
    return r;
}
/* (src, pSourceRects, cRects, dst, pDestPoints) */
COM(IDirect3DDevice8, CopyRects, 6) {
    @autoreleasepool { return d3d9_copy_rects(R(a[1]), a[2] ? P(a[2]) : 0, a[2] ? a[3] : 0, R(a[4]), a[5] ? P(a[5]) : 0); }
}
COM(IDirect3DDevice8, GetFrontBuffer, 2) { return D3D_OK; }
/* (pRenderTarget, pNewZStencil): either may be NULL; a NULL target keeps the current one, a NULL depth surface means none */
COM(IDirect3DDevice8, SetRenderTarget, 3) {
    if (a[1]) C9(IDirect3DDevice9, SetRenderTarget, a[0], 0, a[1]);
    return C9(IDirect3DDevice9, SetDepthStencilSurface, a[0], a[2]);
}
COM(IDirect3DDevice8, GetRenderTarget, 2) { return C9(IDirect3DDevice9, GetRenderTarget, a[0], 0, a[1]); }
COM(IDirect3DDevice8, GetInfo, 4) { return S_FALSE; }
COM(IDirect3DDevice8, ProcessVertices, 6) { return D3DERR_INVALIDCALL; }

/* render states Direct3D 9 dropped: ZBIAS (47) became DEPTHBIAS (195, a float); the others have no effect now */
static uint32_t g_rs8[256];
COM(IDirect3DDevice8, SetRenderState, 3) {
    uint32_t s = a[1], v = a[2];
    if (s < 256) g_rs8[s] = v;
    switch (s) {
    case 47: return C9(IDirect3DDevice9, SetRenderState, a[0], 195, u_of(-(float)v * 0.000005f));   /* 0..16, nearer is larger */
    case 10: case 30: case 40: case 164: return D3D_OK;   /* LINEPATTERN, ZVISIBLE, EDGEANTIALIAS, PATCHSEGMENTS */
    case 153: return C9(IDirect3DDevice9, SetSoftwareVertexProcessing, a[0], v);
    }
    return C9(IDirect3DDevice9, SetRenderState, a[0], s, v);
}
COM(IDirect3DDevice8, GetRenderState, 3) {
    switch (a[1]) { case 47: case 10: case 30: case 40: case 164: case 153: *(uint32_t *)P(a[2]) = g_rs8[a[1]]; return D3D_OK; }
    return C9(IDirect3DDevice9, GetRenderState, a[0], a[1], a[2]);
}
/* texture stage states 13-21 and 25 are Direct3D 9's sampler states */
static int samp8(uint32_t t) {
    switch (t) { case 13: return 1; case 14: return 2; case 25: return 3; case 15: return 4; case 16: return 5; case 17: return 6;
                 case 18: return 7; case 19: return 8; case 20: return 9; case 21: return 10; default: return 0; }
}
COM(IDirect3DDevice8, SetTextureStageState, 4) {
    int s = samp8(a[2]);
    return s ? C9(IDirect3DDevice9, SetSamplerState, a[0], a[1], s, a[3]) : C9(IDirect3DDevice9, SetTextureStageState, a[0], a[1], a[2], a[3]);
}
COM(IDirect3DDevice8, GetTextureStageState, 4) {
    int s = samp8(a[2]);
    return s ? C9(IDirect3DDevice9, GetSamplerState, a[0], a[1], s, a[3]) : C9(IDirect3DDevice9, GetTextureStageState, a[0], a[1], a[2], a[3]);
}
/* state blocks: the handle is the Direct3D 9 block object */
COM(IDirect3DDevice8, ApplyStateBlock, 2) { return a[1] ? C9(D3DStateBlock, Apply, a[1]) : D3DERR_INVALIDCALL; }
COM(IDirect3DDevice8, CaptureStateBlock, 2) { return a[1] ? C9(D3DStateBlock, Capture, a[1]) : D3DERR_INVALIDCALL; }
COM(IDirect3DDevice8, DeleteStateBlock, 2) { if (a[1]) C9(D3DStateBlock, Release, a[1]); return D3D_OK; }

/* streams and indices: Direct3D 8 gives the base vertex with the index buffer, not with the draw */
static uint32_t g_base_vertex;
COM(IDirect3DDevice8, SetStreamSource, 4) { return C9(IDirect3DDevice9, SetStreamSource, a[0], a[1], a[2], 0, a[3]); }
COM(IDirect3DDevice8, GetStreamSource, 4) { return C9(IDirect3DDevice9, GetStreamSource, a[0], a[1], a[2], tmp(0), a[3]); }
COM(IDirect3DDevice8, SetIndices, 3) { g_base_vertex = a[2]; return C9(IDirect3DDevice9, SetIndices, a[0], a[1]); }
COM(IDirect3DDevice8, GetIndices, 3) { *(uint32_t *)P(a[2]) = g_base_vertex; return C9(IDirect3DDevice9, GetIndices, a[0], a[1]); }
/* (type, MinIndex, NumVertices, StartIndex, PrimitiveCount) */
COM(IDirect3DDevice8, DrawIndexedPrimitive, 6) { return C9(IDirect3DDevice9, DrawIndexedPrimitive, a[0], a[1], g_base_vertex, a[2], a[3], a[4], a[5]); }

/* ---------------- vertex shaders ----------------
 * A Direct3D 8 vertex shader is a declaration (which stream, offset and type feeds each input register v#, plus
 * constants to load) and, unless it is fixed function, a function. It becomes a Direct3D 9 declaration with fixed
 * usages per register and a shader with matching dcl instructions added. Handles are odd numbers, so they never look
 * like an FVF code (bit 0 of an FVF is always clear), which SetVertexShader also takes. */
typedef struct { uint32_t decl9, vs9; uint32_t *tokens, ntok, *func, nfunc; uint32_t *consts, nconst; uint8_t live; } vshader8;
static vshader8 *g_vs8; static uint32_t g_nvs8, g_capvs8, g_cur_vs8;
/* D3DVSDE_* register -> (usage, usage index) */
static const uint8_t REGUSE[17][2] = {{0,0},{1,0},{2,0},{3,0},{4,0},{10,0},{10,1},{5,0},{5,1},{5,2},{5,3},{5,4},{5,5},{5,6},{5,7},{0,1},{3,1}};
static int decl_size(uint32_t t) { static const uint8_t sz[] = {4, 8, 12, 16, 4, 4, 4, 8}; return t < 8 ? sz[t] : 0; }
static uint32_t decl_len(const uint32_t *t) {
    uint32_t n = 0;
    while (t[n] != 0xFFFFFFFFu && n < 4096) { uint32_t ty = t[n] >> 29; n += ty == 4 ? 1 + ((t[n] >> 25) & 15) * 4 : 1; }
    return n + 1;
}
static uint32_t func_len(const uint32_t *t) {
    uint32_t n = 1;
    while (t[n] != 0x0000FFFF && n < 1u << 20) { if ((t[n] & 0xffff) == 0xFFFE) n += 1 + ((t[n] >> 16) & 0x7fff); else n++; }
    return n + 1;
}
/* (pDeclaration, pFunction, pHandle, Usage) */
COM(IDirect3DDevice8, CreateVertexShader, 5) {
    DEV; const uint32_t *dt = P(a[1]);
    if (!a[1] || !a[3]) return D3DERR_INVALIDCALL;
    if (g_nvs8 == g_capvs8) { g_capvs8 = g_capvs8 ? 2 * g_capvs8 : 64; g_vs8 = realloc(g_vs8, g_capvs8 * sizeof *g_vs8); }
    vshader8 *v = &g_vs8[g_nvs8]; memset(v, 0, sizeof *v);
    v->ntok = decl_len(dt); v->tokens = malloc(4 * v->ntok); memcpy(v->tokens, dt, 4 * v->ntok);
    /* declaration tokens -> D3DVERTEXELEMENT9s (8 bytes: stream, offset, type, method, usage, usage index) */
    uint8_t *el = lo_alloc(8 * 40, 1); int ne = 0; uint32_t stream = 0, off = 0;
    for (uint32_t i = 0; i < v->ntok - 1; i++) {
        uint32_t t = dt[i], ty = t >> 29;
        if (ty == 1) { stream = t & 0xf; off = 0; }                                  /* D3DVSD_STREAM */
        else if (ty == 2 && (t & 0x10000000)) off += 4 * ((t >> 16) & 0xf);             /* D3DVSD_SKIP: dwords */
        else if (ty == 2) {                                                            /* D3DVSD_REG(reg, type) */
            uint32_t reg = t & 0x1f, dtype = (t >> 16) & 0xf;
            if (reg < 17 && ne < 39) {
                uint8_t *e = el + 8 * ne++; *(uint16_t *)e = stream; *(uint16_t *)(e + 2) = off;
                e[4] = dtype; e[5] = 0; e[6] = REGUSE[reg][0]; e[7] = REGUSE[reg][1];
            }
            off += decl_size(dtype);
        } else if (ty == 4) {                                                          /* D3DVSD_CONST(addr, count) + data */
            uint32_t cnt = (t >> 25) & 15, addr = t & 0x7f;
            v->consts = realloc(v->consts, 4 * (v->nconst + 2 + 4 * cnt));
            v->consts[v->nconst++] = addr; v->consts[v->nconst++] = cnt; memcpy(v->consts + v->nconst, dt + i + 1, 16 * cnt); v->nconst += 4 * cnt;
            i += 4 * cnt;
        }
    }
    uint8_t *end = el + 8 * ne; *(uint16_t *)end = 0xff; *(uint16_t *)(end + 2) = 0; end[4] = 17; end[5] = end[6] = end[7] = 0;
    C9(IDirect3DDevice9, CreateVertexDeclaration, a[0], A32(el), tmp(0)); v->decl9 = scratch()[0];
    lo_free(el);
    if (a[2]) {
        /* Direct3D 9 binds vertex inputs by dcl: one per register the declaration feeds, after the version token */
        const uint32_t *f = P(a[2]); v->nfunc = func_len(f); v->func = malloc(4 * v->nfunc); memcpy(v->func, f, 4 * v->nfunc);
        uint32_t *code = lo_alloc(4 * (v->nfunc + 3 * 17), 1), n = 0;
        code[n++] = 0xFFFE0101;                                   /* vs 1.0 and 1.1 read the same */
        for (uint32_t i = 0; i < v->ntok - 1; i++) {
            uint32_t t = dt[i];
            if (t >> 29 == 4) { i += 4 * ((t >> 25) & 15); continue; }
            if (t >> 29 != 2 || (t & 0x10000000)) continue;
            uint32_t reg = t & 0x1f; if (reg >= 17) continue;
            code[n++] = 0x0000001F; code[n++] = 0x80000000u | REGUSE[reg][0] | (uint32_t)REGUSE[reg][1] << 16; code[n++] = 0x900F0000u | (reg < 16 ? reg : 15);
        }
        memcpy(code + n, f + 1, 4 * (v->nfunc - 1)); n += v->nfunc - 1;
        uint32_t r = C9(IDirect3DDevice9, CreateVertexShader, a[0], A32(code), tmp(0));
        lo_free(code);
        if (r) return r;
        v->vs9 = scratch()[0];
    }
    v->live = 1;
    uint32_t h = 2 * g_nvs8++ + 1;
    *(uint32_t *)P(a[3]) = h;
    TR8("d3d8: CreateVertexShader %u: %d inputs, %s, %u constants\n", h, ne, a[2] ? "shader" : "fixed function", v->nconst);
    return D3D_OK;
}
static vshader8 *vs8(uint32_t h) { uint32_t i = h / 2; return (h & 1) && i < g_nvs8 && g_vs8[i].live ? &g_vs8[i] : 0; }
COM(IDirect3DDevice8, SetVertexShader, 2) {
    uint32_t h = a[1]; g_cur_vs8 = h;
    if (!(h & 1)) { C9(IDirect3DDevice9, SetVertexShader, a[0], 0); return C9(IDirect3DDevice9, SetFVF, a[0], h); }
    vshader8 *v = vs8(h); if (!v) return D3DERR_INVALIDCALL;
    C9(IDirect3DDevice9, SetVertexDeclaration, a[0], v->decl9);
    for (uint32_t i = 0; i < v->nconst; i += 2 + 4 * v->consts[i + 1])
        C9(IDirect3DDevice9, SetVertexShaderConstantF, a[0], v->consts[i], A32(memcpy(scratch(), v->consts + i + 2, 16 * v->consts[i + 1])), v->consts[i + 1]);
    return C9(IDirect3DDevice9, SetVertexShader, a[0], v->vs9);
}
COM(IDirect3DDevice8, GetVertexShader, 2) { *(uint32_t *)P(a[1]) = g_cur_vs8; return D3D_OK; }
COM(IDirect3DDevice8, DeleteVertexShader, 2) {
    vshader8 *v = vs8(a[1]); if (!v) return D3DERR_INVALIDCALL;
    if (v->vs9) C9(D3DShader, Release, v->vs9);
    C9(D3DDecl, Release, v->decl9);
    free(v->tokens); free(v->func); free(v->consts); v->live = 0;
    return D3D_OK;
}
COM(IDirect3DDevice8, SetVertexShaderConstant, 4) { return C9(IDirect3DDevice9, SetVertexShaderConstantF, a[0], a[1], a[2], a[3]); }
COM(IDirect3DDevice8, GetVertexShaderConstant, 4) { return C9(IDirect3DDevice9, GetVertexShaderConstantF, a[0], a[1], a[2], a[3]); }
static uint32_t give(const uint32_t *w, uint32_t n, gp data, gp psize) {
    uint32_t *sz = P(psize);
    if (data) { if (*sz < 4 * n) { *sz = 4 * n; return 0x8876086Fu; /* D3DERR_MOREDATA */ } memcpy(P(data), w, 4 * n); }
    *sz = 4 * n; return D3D_OK;
}
COM(IDirect3DDevice8, GetVertexShaderDeclaration, 4) { vshader8 *v = vs8(a[1]); return v ? give(v->tokens, v->ntok, a[2], a[3]) : D3DERR_INVALIDCALL; }
COM(IDirect3DDevice8, GetVertexShaderFunction, 4) { vshader8 *v = vs8(a[1]); return v ? (v->func ? give(v->func, v->nfunc, a[2], a[3]) : (*(uint32_t *)P(a[3]) = 0, D3D_OK)) : D3DERR_INVALIDCALL; }

/* ---------------- pixel shaders: the handle is the Direct3D 9 shader object ---------------- */
COM(IDirect3DDevice8, CreatePixelShader, 3) { return C9(IDirect3DDevice9, CreatePixelShader, a[0], a[1], a[2]); }
COM(IDirect3DDevice8, GetPixelShader, 2) { *(uint32_t *)P(a[1]) = g_dev->s.ps; return D3D_OK; }
COM(IDirect3DDevice8, DeletePixelShader, 2) { if (a[1]) C9(D3DShader, Release, a[1]); return D3D_OK; }
COM(IDirect3DDevice8, SetPixelShaderConstant, 4) { return C9(IDirect3DDevice9, SetPixelShaderConstantF, a[0], a[1], a[2], a[3]); }
COM(IDirect3DDevice8, GetPixelShaderConstant, 4) { return C9(IDirect3DDevice9, GetPixelShaderConstantF, a[0], a[1], a[2], a[3]); }
COM(IDirect3DDevice8, GetPixelShaderFunction, 4) { return a[1] ? C9(D3DShader, GetFunction, a[1], a[2], a[3]) : D3DERR_INVALIDCALL; }

/* ---------------- resources: Direct3D 8 descriptions carry the size in bytes ---------------- */
static uint32_t bytes_of(res *t, uint32_t w, uint32_t h, uint32_t dd) {
    const fmtinfo *fi = t->fi; if (!fi) return 0;
    return fi->block == 4 ? ((w + 3) / 4) * ((h + 3) / 4) * fi->bpp * dd : w * h * fi->bpp * dd;
}
/* D3DSURFACE_DESC8: Format, Type, Usage, Pool, Size, MultiSampleType, Width, Height */
static void surf_desc8(res *t, uint32_t fmt, uint32_t usage, uint32_t pool, uint32_t w, uint32_t h, uint32_t *o) {
    o[0] = fmt; o[1] = 1; o[2] = usage; o[3] = pool; o[4] = bytes_of(t, w, h, 1); o[5] = 0; o[6] = w; o[7] = h;
}
static void dims(res *t, uint32_t l, uint32_t *w, uint32_t *h, uint32_t *dd) {
    *w = t->w >> l; *h = t->h >> l; *dd = t->kind == K_VOL ? t->d >> l : 1; if (!*w) *w = 1; if (!*h) *h = 1; if (!*dd) *dd = 1;
}
COM(D3D8Surface, GetDesc, 2) { res *s = R(a[0]); surf_desc8(s->parent ? s->parent : s, s->fmt, s->usage, s->pool, s->w, s->h, P(a[1])); return D3D_OK; }
static uint32_t level_desc8(gp obj, uint32_t l, gp out) {
    res *t = R(obj); if (l >= t->levels) return D3DERR_INVALIDCALL;
    uint32_t w, h, dd; dims(t, l, &w, &h, &dd); surf_desc8(t, t->fmt, t->usage, t->pool, w, h, P(out)); return D3D_OK;
}
COM(D3D8Texture, GetLevelDesc, 3) { return level_desc8(a[0], a[1], a[2]); }
COM(D3D8Cube, GetLevelDesc, 3) { return level_desc8(a[0], a[1], a[2]); }
/* D3DVOLUME_DESC8: Format, Type, Usage, Pool, Size, Width, Height, Depth */
static void vol_desc8(res *t, uint32_t l, uint32_t *o) {
    uint32_t w, h, dd; dims(t, l, &w, &h, &dd);
    o[0] = t->fmt; o[1] = 2; o[2] = t->usage; o[3] = t->pool; o[4] = bytes_of(t, w, h, dd); o[5] = w; o[6] = h; o[7] = dd;
}
COM(D3D8VolTex, GetLevelDesc, 3) { res *t = R(a[0]); if (a[1] >= t->levels) return D3DERR_INVALIDCALL; vol_desc8(t, a[1], P(a[2])); return D3D_OK; }
COM(D3D8Volume, GetDesc, 2) { res *s = R(a[0]); vol_desc8(s->parent, s->level, P(a[1])); return D3D_OK; }
