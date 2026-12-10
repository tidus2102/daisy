/* Shared between d3d9_device.m (objects, state, resources) and d3d9_draw.m (pipelines and draws). MRC, no ARC. */
#pragma once
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#import <QuartzCore/CATransaction.h>
#include "pe2.h"
#include "d3d9_shader.h"
#include <stdatomic.h>

#define D3D_OK 0
#define D3DERR_INVALIDCALL 0x8876086Cu
#define D3DERR_NOTAVAILABLE 0x8876086Au
#define E_NOINTERFACE 0x80004002u
#define S_FALSE 1

enum { CV_NONE, CV_565, CV_1555, CV_X1555, CV_4444, CV_888 };
typedef struct { uint32_t d3d; MTLPixelFormat mtl; uint8_t bpp, block, cv, depth, stencil; MTLTextureSwizzleChannels sw; uint8_t has_sw; } fmtinfo;

enum { K_SURF = 1, K_TEX, K_CUBE, K_VOL, K_VB, K_IB, K_DECL, K_VS, K_PS, K_QUERY, K_SB, K_SWAP, K_VOLUME };
typedef struct backing { uint8_t *mem; id<MTLBuffer> buf; uint32_t size; uint64_t last_use; struct backing *next; } backing;
typedef struct res res;
struct res {
    int kind; uint32_t obj, ref;
    uint32_t fmt, usage, pool, w, h, d, levels, faces;
    const fmtinfo *fi;
    id<MTLTexture> tex, view;
    uint32_t *sub_obj;
    uint8_t **shadow; uint32_t *pitch, *slice;
    uint8_t gpu_dirty;
    res *parent; uint32_t level, face;
    uint32_t size, fvf; backing *bk; uint32_t locked_off;
    uint32_t *elems; uint32_t nelem; uint32_t decl_id;
    uint32_t *code; uint32_t ncode; shader_info_t info; uint32_t sh_id;
    uint32_t qtype; uint64_t qsubmit; uint32_t qissued;
    void *sb;
};
static inline res *R(uint32_t obj) { if (!obj) return 0; uint64_t p; memcpy(&p, (uint32_t *)P(obj) + CO_RES, 8); return (res *)(uintptr_t)p; }

typedef struct {
    uint32_t rs[256];
    uint32_t tss[8][33];
    uint32_t samp[20][14];
    uint32_t tex[20];
    uint32_t stream[16], stream_off[16], stream_stride[16], stream_freq[16];
    uint32_t indices, decl, fvf, vs, ps;
    float vsf[256][4]; int32_t vsi[16][4]; uint32_t vsb[16];
    float psf[224][4]; int32_t psi[16][4]; uint32_t psb[16];
    float xf[512][16];
    uint32_t vp[6]; float vpz[2];
    int32_t scissor[4];
    float clip[6][4];
    float material[17];
    float light[8][26]; uint8_t light_on[8];   /* D3DLIGHT9 (the D3DLIGHT8 layout too) of lights 0-7, and which are on */
} dstate;
typedef struct {
    uint8_t rs[256], tss[8][33], samp[20][14], tex[20], stream[16], streamfreq[16], vsf[256], psf[224], vsi[16], psi[16], vsb[16], psb[16], xf[512], clip[6];
    uint8_t indices, decl, fvf, vs, ps, vp, scissor, material, light[8];
} smask;
typedef struct { dstate s; smask m; } sblock;

/* D3DPRESENT_PARAMETERS, kept as the 14 dwords of the 32-bit layout. On 64-bit the window handle (dword 7) is
   8 bytes at offset 32, which moves the last six fields up two dwords. */
static inline gp pp_in(uint32_t *d, const uint32_t *s) {
#ifdef DAISY_W64
    gp h; memcpy(d, s, 28); d[7] = 0; memcpy(&h, s + 8, 8); memcpy(d + 8, s + 10, 24); return h;
#else
    memcpy(d, s, 56); return d[7];
#endif
}
static inline void pp_out(uint32_t *d, const uint32_t *s, gp hwnd) {
#ifdef DAISY_W64
    memcpy(d, s, 28); d[7] = 0; memcpy(d + 8, &hwnd, 8); memcpy(d + 10, s + 8, 24);
#else
    memcpy(d, s, 56); (void)hwnd;
#endif
}
typedef struct {
    uint32_t obj;
    id<MTLDevice> dev; id<MTLCommandQueue> q; CAMetalLayer *layer;
    id<MTLCommandBuffer> cmd; id<MTLRenderCommandEncoder> enc;
    uint64_t submit; _Atomic uint64_t done; dispatch_semaphore_t inflight;
    dstate s; sblock *rec;
    uint32_t pp[14]; gp hwnd;
    res *bb, *ds_auto, *rt[4], *ds;
    float clear_color[4]; float clear_z; uint32_t clear_stencil; int clear_flags;
    int in_scene;
    NSMutableDictionary *libs, *pipes, *dss, *samplers, *fvfdecls;
    uint32_t next_id;
    id<MTLBuffer> ring[3]; uint32_t ring_off; uint32_t ring_idx; uint64_t ring_use[3];
    backing *free_bk;
    uint32_t swap;
    uint64_t draws;
} device;
extern device *g_dev;
/* Direct3D 8 (d3d8.m) runs on these objects: set before the first object is made */
extern int pe2_d3d8;
void d3d8_vtables(uint32_t *vt);
uint32_t d3d8_device_vtable(void);
uint32_t d3d9_copy_rects(res *src, const int32_t *rects, uint32_t n, res *dst, const int32_t *pts);

void cmd_begin(device *d);
void enc_end(device *d);
void cmd_commit(device *d, int wait);
void begin_pass(device *d);
res *res_new(int kind);
float f_of(uint32_t u);
uint32_t u_of(float f);
uint32_t draw_common(device *d, uint32_t prim, uint32_t count, int indexed, uint32_t start_or_base, uint32_t min_index, uint32_t num_verts,
                     uint32_t start_index, const void *up_vb, uint32_t up_stride, const void *up_ib, uint32_t up_ifmt);
