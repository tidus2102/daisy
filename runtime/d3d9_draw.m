/* D3D9 draws on Metal: pipeline objects built from the D3D state (vertex declaration, shaders or fixed function,
 * blend, targets), depth-stencil and sampler state caches, constant upload and the draw calls themselves. */
#include "d3d9_priv.h"
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>

/* layout must match `struct Drv` in the generated MSL (d3d9_shader.c / d3d9_ff.c) */
typedef struct { float pixofs[4], fogcolor[4], fogparams[4], alphatest[4], clip[6][4]; uint32_t misc[4]; float lodbias[4][4]; float bumpmat[16][4]; float ffmisc[4]; } drv_t;

static id<MTLTexture> g_dummy[5];        /* by kind: 2 = 2D, 3 = cube, 4 = 3D; 1 = depth */
static id<MTLTexture> g_white;           /* a fixed-function stage with no texture: its texture argument is opaque white,
                                            so default stage states draw the vertex colour (as Windows does) */
static id<MTLSamplerState> g_cmp_sampler;
static void make_dummies(device *d) {
    if (g_dummy[2]) return;
    uint32_t px = 0xff000000u;           /* unbound textures read as (0, 0, 0, 1) */
    MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:1 height:1 mipmapped:NO];
    g_dummy[2] = [d->dev newTextureWithDescriptor:td];
    [g_dummy[2] replaceRegion:MTLRegionMake2D(0, 0, 1, 1) mipmapLevel:0 withBytes:&px bytesPerRow:4];
    { uint32_t w = 0xffffffffu; g_white = [d->dev newTextureWithDescriptor:td]; [g_white replaceRegion:MTLRegionMake2D(0, 0, 1, 1) mipmapLevel:0 withBytes:&w bytesPerRow:4]; }
    td = [MTLTextureDescriptor textureCubeDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm size:1 mipmapped:NO];
    g_dummy[3] = [d->dev newTextureWithDescriptor:td];
    for (int f = 0; f < 6; f++) [g_dummy[3] replaceRegion:MTLRegionMake2D(0, 0, 1, 1) mipmapLevel:0 slice:f withBytes:&px bytesPerRow:4 bytesPerImage:4];
    td = [MTLTextureDescriptor new]; td.textureType = MTLTextureType3D; td.pixelFormat = MTLPixelFormatBGRA8Unorm; td.width = td.height = td.depth = 1;
    g_dummy[4] = [d->dev newTextureWithDescriptor:td]; [td release];
    [g_dummy[4] replaceRegion:MTLRegionMake3D(0, 0, 0, 1, 1, 1) mipmapLevel:0 slice:0 withBytes:&px bytesPerRow:4 bytesPerImage:4];
    td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatR32Float width:1 height:1 mipmapped:NO];
    g_dummy[1] = [d->dev newTextureWithDescriptor:td];
    float one = 1.0f; [g_dummy[1] replaceRegion:MTLRegionMake2D(0, 0, 1, 1) mipmapLevel:0 withBytes:&one bytesPerRow:4];
    MTLSamplerDescriptor *sd = [MTLSamplerDescriptor new];
    sd.minFilter = sd.magFilter = MTLSamplerMinMagFilterLinear; sd.compareFunction = MTLCompareFunctionLessEqual;
    sd.sAddressMode = sd.tAddressMode = MTLSamplerAddressModeClampToEdge;
    g_cmp_sampler = [d->dev newSamplerStateWithDescriptor:sd]; [sd release];
}

/* ---------------- vertex declarations ---------------- */
typedef struct { uint16_t stream, offset; uint8_t type, method, usage, index; } elem;
static int fvf_decl(uint32_t fvf, elem *e) {
    int n = 0; uint16_t off = 0;
    uint32_t pos = fvf & 0x400e;
    if (pos == 4) { e[n++] = (elem){0, off, 3, 0, 9, 0}; off += 16; }
    else if (pos) {
        e[n++] = (elem){0, off, 2, 0, 0, 0}; off += 12;
        int nb = pos >= 6 && pos <= 0xe ? (pos - 4) / 2 : 0;   /* XYZB1..5 */
        if (nb) { e[n++] = (elem){0, off, (uint8_t)(nb - 1 > 3 ? 3 : nb - 1), 0, 1, 0}; off += 4 * nb; }
        if (pos == 0x4002) { e[n++] = (elem){0, off, 2, 0, 3, 0}; off += 4; }   /* XYZW */
    }
    if (fvf & 0x10) { e[n++] = (elem){0, off, 2, 0, 3, 0}; off += 12; }
    if (fvf & 0x20) { e[n++] = (elem){0, off, 0, 0, 4, 0}; off += 4; }
    if (fvf & 0x40) { e[n++] = (elem){0, off, 4, 0, 10, 0}; off += 4; }
    if (fvf & 0x80) { e[n++] = (elem){0, off, 4, 0, 10, 1}; off += 4; }
    int nt = (fvf >> 8) & 0xf;
    for (int i = 0; i < nt && i < 8; i++) {
        int f = (fvf >> (16 + 2 * i)) & 3; int comps = f == 0 ? 2 : f == 1 ? 3 : f == 2 ? 4 : 1;
        e[n++] = (elem){0, off, (uint8_t)(comps - 1), 0, 5, (uint8_t)i}; off += 4 * comps;
    }
    return n;
}
static MTLVertexFormat vfmt(int t, uint8_t *is_int) {
    *is_int = 0;
    switch (t) {
    case 0: return MTLVertexFormatFloat; case 1: return MTLVertexFormatFloat2; case 2: return MTLVertexFormatFloat3; case 3: return MTLVertexFormatFloat4;
    case 4: return MTLVertexFormatUChar4Normalized_BGRA; case 5: *is_int = 1; return MTLVertexFormatUChar4;
    case 6: *is_int = 2; return MTLVertexFormatShort2; case 7: *is_int = 2; return MTLVertexFormatShort4;
    case 8: return MTLVertexFormatUChar4Normalized; case 9: return MTLVertexFormatShort2Normalized; case 10: return MTLVertexFormatShort4Normalized;
    case 11: return MTLVertexFormatUShort2Normalized; case 12: return MTLVertexFormatUShort4Normalized;
    case 13: return MTLVertexFormatUInt1010102Normalized; case 14: return MTLVertexFormatInt1010102Normalized;
    case 15: return MTLVertexFormatHalf2; case 16: return MTLVertexFormatHalf4;
    default: return MTLVertexFormatFloat4;
    }
}

/* ---------------- pipelines ---------------- */
typedef struct {
    uint32_t vs, ps, layout_id;           /* shader ids (0 = fixed function), decl id or 0x80000000|fvf */
    uint32_t strides[16], stepfn[16];
    shader_key vk, pk;
    ff_key ff;
    uint32_t rtfmt[4], dsfmt, stfmt;
    uint32_t blend[10];                    /* enable, src, dst, op, sep, srcA, dstA, opA, masks(4x4 bits), prim class */
} pkey;

static MTLBlendFactor bf(uint32_t b, int alpha) {
    switch (b) {
    case 1: return MTLBlendFactorZero; case 2: return MTLBlendFactorOne; case 3: return MTLBlendFactorSourceColor; case 4: return MTLBlendFactorOneMinusSourceColor;
    case 5: return MTLBlendFactorSourceAlpha; case 6: return MTLBlendFactorOneMinusSourceAlpha; case 7: return MTLBlendFactorDestinationAlpha;
    case 8: return MTLBlendFactorOneMinusDestinationAlpha; case 9: return MTLBlendFactorDestinationColor; case 10: return MTLBlendFactorOneMinusDestinationColor;
    case 11: return MTLBlendFactorSourceAlphaSaturated; case 14: return alpha ? MTLBlendFactorBlendAlpha : MTLBlendFactorBlendColor;
    case 15: return alpha ? MTLBlendFactorOneMinusBlendAlpha : MTLBlendFactorOneMinusBlendColor;
    default: return MTLBlendFactorOne;
    }
}
static MTLBlendOperation bop(uint32_t o) {
    switch (o) { case 2: return MTLBlendOperationSubtract; case 3: return MTLBlendOperationReverseSubtract; case 4: return MTLBlendOperationMin; case 5: return MTLBlendOperationMax; default: return MTLBlendOperationAdd; }
}

/* Every shader is one Metal function in Resources/shaders.metallib, made when the app was built (tools/build_shaderlib.py):
   vs_/ps_<hash of its bytecode>, plus a suffix for draw-state variants; ffv_/ffp_<hash of the state> for fixed function.
   The app cannot make shaders. One that is missing is a build defect: it is reported, its recipe is written to
   PE2_LEARN_DIR for the next build, and the draw is skipped. */
/* where shaders the library lacks are recorded for the next build: PE2_LEARN_DIR, or (64-bit) the d3d9 folder of the
   app's learn folder, kept apart from the Direct3D 11 bytecode there. The 64-bit library is shaders9.metallib. */
#ifdef DAISY_W64
#define SHADERLIB @"shaders9"
static const char *learn_dir(void) {
    static char p[1024]; static int done; if (done) return p[0] ? p : 0; done = 1; const char *d = getenv("PE2_LEARN_DIR");
    if (d) snprintf(p, sizeof p, "%s", d); else if ((d = getenv("W64_LEARN_DIR"))) { snprintf(p, sizeof p, "%s/d3d9", d); mkdir(p, 0755); }
    return p[0] ? p : 0;
}
#else
#define SHADERLIB @"shaders"
static const char *learn_dir(void) { return getenv("PE2_LEARN_DIR"); }
#endif
static uint64_t fnv64(const void *p, size_t n) { const uint8_t *b = p; uint64_t h = 0xcbf29ce484222325ull; while (n--) { h ^= *b++; h *= 0x100000001b3ull; } return h; }
static id<MTLLibrary> g_aot; static int g_aot_tried; static id<MTLDevice> g_srcdev;
/* A program converted on a Mac without the Metal compiler carries its shaders as Metal source instead of a compiled
   library: one file per function in Resources/<library>-src, written when it was converted. The system compiles
   each on first use. Nothing is translated here: the source is already Metal. */
static NSMutableDictionary *g_seen; static pthread_mutex_t g_seen_m = PTHREAD_MUTEX_INITIALIZER;   /* functions compiled from source, by name */
static id<MTLFunction> compile_source(NSString *name, NSString *src) {
    MTLCompileOptions *o = [MTLCompileOptions new]; o.fastMathEnabled = NO; NSError *e = nil;   /* as the library build: no fast math */
    id<MTLLibrary> l = [g_srcdev newLibraryWithSource:src options:o error:&e]; id<MTLFunction> f = [l newFunctionWithName:name]; [l release]; [o release];   /* the function keeps its library */
    if (!f) fprintf(stderr, "d3d: shader source %s did not compile: %s\n", name.UTF8String, e.localizedDescription.UTF8String ?: "no such function");
    return f;
}
/* The shaders this program met in earlier runs (the learn folder) are compiled on a background thread as it starts,
   so a draw seldom waits for one: each took tens of milliseconds the first time it was drawn, a hitch when turning
   to a new scene or firing. */
static void prewarm_sources(void) {
    const char *dir = learn_dir(); if (!dir || !g_srcdev) return;
    NSString *ds = [NSString stringWithUTF8String:dir];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ @autoreleasepool {
        unsigned n = 0; double t0 = CACurrentMediaTime();
        for (NSString *fn in [NSFileManager.defaultManager contentsOfDirectoryAtPath:ds error:nil]) { @autoreleasepool {
            if (![fn hasSuffix:@".metal"]) continue;
            NSString *name = [fn stringByDeletingPathExtension];
            pthread_mutex_lock(&g_seen_m); int have = g_seen[name] != nil; pthread_mutex_unlock(&g_seen_m); if (have) continue;
            NSString *src = [NSString stringWithContentsOfFile:[ds stringByAppendingPathComponent:fn] encoding:NSUTF8StringEncoding error:nil]; if (!src) continue;
            id<MTLFunction> f = compile_source(name, src); if (!f) continue;
            pthread_mutex_lock(&g_seen_m); if (!g_seen[name]) g_seen[name] = f; pthread_mutex_unlock(&g_seen_m); [f release]; n++;
        } }
        fprintf(stderr, "d3d: %u shaders made ready in %.1f s\n", n, CACurrentMediaTime() - t0);
    } });
}
static id<MTLFunction> source_function(NSString *name) {
    pthread_mutex_lock(&g_seen_m); if (!g_seen) g_seen = [NSMutableDictionary new];
    id c = g_seen[name]; if (c) { c = c == (id)NSNull.null ? nil : [c retain]; pthread_mutex_unlock(&g_seen_m); return c; }   /* the caller owns what it gets and releases it; the cache keeps its own reference */
    pthread_mutex_unlock(&g_seen_m);
    NSString *p = [[NSBundle mainBundle] pathForResource:name ofType:@"metal" inDirectory:SHADERLIB @"-src"]; id<MTLFunction> f = nil;
    if (!p && learn_dir()) { p = [NSString stringWithFormat:@"%s/%@.metal", learn_dir(), name]; if (access(p.fileSystemRepresentation, R_OK)) p = nil; }
    NSString *src = p ? [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil] : nil;
    if (src) {
        if (!g_srcdev) g_srcdev = MTLCreateSystemDefaultDevice();
        f = compile_source(name, src);
    }
    if (f || src) { pthread_mutex_lock(&g_seen_m); if (!g_seen) g_seen = [NSMutableDictionary new]; g_seen[name] = f ?: (id)NSNull.null; pthread_mutex_unlock(&g_seen_m); }   /* a name with no source yet may get one (make_source) */
    return f;
}
/* A shader the program has not used before: its recipe (learn) is turned into Metal source by the converter's shader
   tool, which the converter leaves in the app bundle (Contents/Helpers/shtool). The program itself holds no shader
   rewriter; it only starts the tool and has the system compile the result. */
#include <spawn.h>
#include <sys/wait.h>
extern char **environ;
static id<MTLFunction> make_source(const char *name) {
    const char *dir = learn_dir(); if (!dir) return nil;
    NSString *tool = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"Contents/Helpers/shtool"];
    if (access(tool.fileSystemRepresentation, X_OK)) return nil;
    char rec[1100], out[1100], tmp[1100]; snprintf(rec, sizeof rec, "%s/%s.recipe", dir, name); snprintf(out, sizeof out, "%s/%s.metal", dir, name); snprintf(tmp, sizeof tmp, "%s.tmp", out);
    if (access(rec, R_OK)) return nil;
    char *argv[] = {(char *)tool.fileSystemRepresentation, rec, tmp, (char *)name, 0}; pid_t pid; int st = 0;
    if (posix_spawn(&pid, argv[0], 0, 0, argv, environ) || waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st)) { unlink(tmp); return nil; }
    rename(tmp, out);
    return source_function([NSString stringWithUTF8String:name]);
}
static void report_missing(const char *name) { static int misses; if (misses++ < 40) fprintf(stderr, "d3d: MISSING SHADER %s\n", name); }
static void load_library(device *d) {
    if (g_aot_tried) return;
    g_aot_tried = 1; if (d) g_srcdev = d->dev;
    NSString *p = [[NSBundle mainBundle] pathForResource:SHADERLIB ofType:@"metallib"];
    NSError *e = nil;
    id<MTLDevice> dev = d ? d->dev : MTLCreateSystemDefaultDevice();
    if (p) g_aot = [dev newLibraryWithURL:[NSURL fileURLWithPath:p] error:&e];
    fprintf(stderr, "d3d: shader library %s (%lu functions)\n", g_aot ? "loaded" : "NOT FOUND", g_aot ? (unsigned long)g_aot.functionNames.count : 0ul);
    if (!g_srcdev) g_srcdev = dev;
    prewarm_sources();
}
static void learn(const char *name, uint32_t kind, const shader_key *k, const vlink *l, const ff_key *f, const uint32_t *code, uint32_t n) {
    const char *dir = learn_dir(); if (!dir) return;
    char path[1024]; snprintf(path, sizeof path, "%s/%s.recipe", dir, name); if (access(path, F_OK) == 0) return;
    shader_recipe r; memset(&r, 0, sizeof r); r.magic = SHADER_RECIPE_MAGIC; r.kind = kind; r.ncode = n; snprintf(r.name, sizeof r.name, "%s", name);
    if (k) r.key = *k; if (l) r.link = *l; if (f) r.ff = *f;
    FILE *o = fopen(path, "wb"); if (!o) return; fwrite(&r, sizeof r, 1, o); if (n) fwrite(code, 4, n, o); fclose(o);
}
static id<MTLFunction> shader_function(device *d, res *sh, const shader_key *k0, res *ps_for_link) {
    load_library(d);
    shader_key k = *k0;
    vlink link = {0};
    uint32_t variant = 0;
    if (sh->info.ps) {
        /* only what changes the generated code counts, normalized so the common case (2D, not projected, no
           shadow compare) is variant 0: the name the creation-time harvest precompiles */
        uint8_t kinds[16] = {0};
        for (int i = 0; i < 16; i++) if ((sh->info.samp_used >> i & 1) && !sh->info.samp_type[i] && (k.samp_kind[i] == 3 || k.samp_kind[i] == 4)) kinds[i] = k.samp_kind[i];
        uint16_t dm = k.depth_mask & sh->info.samp_used, pm = sh->info.major < 2 ? k.proj_mask & sh->info.samp_used : 0;
        k.depth_mask = dm; k.proj_mask = pm; for (int i = 0; i < 16; i++) k.samp_kind[i] = kinds[i] ? kinds[i] : 2;
        int any = dm || pm; for (int i = 0; i < 16; i++) any |= kinds[i];
        if (any) variant = (uint32_t)fnv64(kinds, 16) ^ dm * 40503u ^ pm * 2654435761u;
    } else {
        if (k.points) variant ^= 0x9e3779b9u;
        if (sh->info.major >= 3 && ps_for_link) { link = ps_for_link->info.link; variant ^= (uint32_t)fnv64(&link, sizeof link); }
    }
    char name[48];
    snprintf(name, sizeof name, "%s_%016llx", sh->info.ps ? "ps" : "vs", fnv64(sh->code, 4 * sh->ncode));
    if (variant) snprintf(name + strlen(name), sizeof name - strlen(name), "_v%08x", variant);
    NSString *ns = [NSString stringWithUTF8String:name];
    if (g_aot) { id<MTLFunction> f = [g_aot newFunctionWithName:ns]; if (f) return f; }
    { id<MTLFunction> f = source_function(ns); if (f) return f; }
    learn(name, sh->info.ps ? 1 : 0, &k, &link, 0, sh->code, sh->ncode);
    { id<MTLFunction> f = make_source(name); if (!f) report_missing(name); return f; }
}
static id<MTLFunction> ff_function(const ff_key *f, const vlink *link, int ps) {
    struct { ff_key f; vlink l; } key; memset(&key, 0, sizeof key);
    if (ps) { key.f.nstages = f->nstages; key.f.num_rt = f->num_rt; memcpy(key.f.st, f->st, sizeof f->st); }   /* all ff_ps_msl reads: one pixel shader whatever the lights or vertex layout */
    else { key.f = *f; key.l = *link; }
    char name[48]; snprintf(name, sizeof name, "%s_%016llx", ps ? "ffp" : "ffv", fnv64(&key, sizeof key));
    id<MTLFunction> fn = [g_aot newFunctionWithName:[NSString stringWithUTF8String:name]];
    if (!fn) fn = source_function([NSString stringWithUTF8String:name]);
    if (!fn) { learn(name, ps ? 3 : 2, 0, link, f, 0, 0); fn = make_source(name); if (!fn) report_missing(name); }
    return fn;
}
/* PE2_LEARN_DIR: every shader the game creates, drawn or not */
void d3d_harvest_shader(res *sh) {
    if (!learn_dir()) return;
    load_library(0); shader_key k; memset(&k, 0, sizeof k); memset(k.attr_slot, -1, sizeof k.attr_slot);
    for (int i = 0; i < 16; i++) k.samp_kind[i] = 2;
    char name[48]; snprintf(name, sizeof name, "%s_%016llx", sh->info.ps ? "ps" : "vs", fnv64(sh->code, 4 * sh->ncode));
    if (g_aot && [g_aot.functionNames containsObject:[NSString stringWithUTF8String:name]]) return;
    if ([[NSBundle mainBundle] pathForResource:[NSString stringWithUTF8String:name] ofType:@"metal" inDirectory:SHADERLIB @"-src"]) return;   /* carried as source */
    vlink none = {0}; learn(name, sh->info.ps ? 1 : 0, &k, &none, 0, sh->code, sh->ncode);
}
/* The lights that are on, packed by type (point, spot, directional) whatever slots the program put them in: Max Payne
   moves its muzzle flashes and lamps between slots, and each new pattern of slots was a new shader made mid-game (217
   of them in the Tutorial). src[i] is the slot packed light i comes from. Their sum does not depend on the order. */
static void light_order(const dstate *s, uint8_t type[8], int src[8]) {
    int n = 0; memset(type, 0, 8);
    for (uint32_t t = 1; t <= 3; t++) for (int i = 0; i < 8; i++) if (s->light_on[i] && *(const uint32_t *)s->light[i] == t) { type[n] = (uint8_t)t; src[n++] = i; }
    for (int i = n; i < 8; i++) src[i] = -1;
}
static id<MTLRenderPipelineState> pipeline(device *d, pkey *k, const elem *el, int nel, res *vs, res *ps) {
    NSData *key = [NSData dataWithBytes:k length:sizeof *k];
    id<MTLRenderPipelineState> p = d->pipes[key];
    if (p) return (id)p == (id)[NSNull null] ? nil : p;
    id<MTLFunction> vf = vs ? shader_function(d, vs, &k->vk, ps) : nil, pf = ps ? shader_function(d, ps, &k->pk, 0) : nil;
    if (!vs || !ps) {
        load_library(d); vlink link = {0}; if (ps) link = ps->info.link;
        if (!vs) vf = ff_function(&k->ff, &link, 0);
        if (!ps) pf = ff_function(&k->ff, &link, 1);
    }
    if (!vf || !pf) { [vf release]; [pf release]; d->pipes[key] = [NSNull null]; return nil; }
    MTLRenderPipelineDescriptor *pd = [MTLRenderPipelineDescriptor new];
    pd.vertexFunction = vf; pd.fragmentFunction = pf; [vf release]; [pf release];
    /* elements go to the fixed slots the shaders read (attr_slot_for); inputs the layout lacks read (0,0,0,1) */
    MTLVertexDescriptor *vd = [MTLVertexDescriptor vertexDescriptor];
    uint32_t used_streams = 0, slots = 0;
    for (int i = 0; i < nel; i++) {
        int sl = attr_slot_for(el[i].usage, el[i].index);
        if (sl < 0 || (slots >> sl & 1)) continue;
        slots |= 1u << sl;
        uint8_t isint; vd.attributes[sl].format = vfmt(el[i].type, &isint);
        vd.attributes[sl].offset = el[i].offset; vd.attributes[sl].bufferIndex = 16 + el[i].stream;
        used_streams |= 1u << el[i].stream;
    }
    uint32_t want = 0;
    if (vs) { for (int v = 0; v < 16; v++) if (vs->info.vin_used[v]) { int sl = attr_slot_for(vs->info.vin_usage[v], vs->info.vin_index[v]); if (sl >= 0) want |= 1u << sl; } }
    else { want = 1; for (int i = 0; i < 8; i++) if (k->ff.attr_tex[i] >= 0) want |= 1u << (10 + i); if (k->ff.attr_diffuse >= 0) want |= 1u << 5; if (k->ff.attr_specular >= 0) want |= 1u << 6; }
    int defaults = 0;
    for (int sl = 0; sl < 31; sl++) if ((want >> sl & 1) && !(slots >> sl & 1)) {
        vd.attributes[sl].format = MTLVertexFormatFloat4; vd.attributes[sl].offset = 0; vd.attributes[sl].bufferIndex = ATTR_DEFAULT_BUFFER; defaults = 1;
    }
    /* a layout no attribute reads is an error on Apple's drivers (assertion at pipeline creation on an M1) */
    if (defaults) { vd.layouts[ATTR_DEFAULT_BUFFER].stepFunction = MTLVertexStepFunctionConstant; vd.layouts[ATTR_DEFAULT_BUFFER].stepRate = 0; vd.layouts[ATTR_DEFAULT_BUFFER].stride = 16; }
    for (int s = 0; s < 16; s++) if (used_streams >> s & 1) {
        uint32_t st = k->strides[s];
        if (!st) { vd.layouts[16 + s].stepFunction = MTLVertexStepFunctionConstant; vd.layouts[16 + s].stepRate = 0; vd.layouts[16 + s].stride = 16; }
        else {
            vd.layouts[16 + s].stride = (st + 3) & ~3u;
            if (k->stepfn[s]) { vd.layouts[16 + s].stepFunction = MTLVertexStepFunctionPerInstance; vd.layouts[16 + s].stepRate = k->stepfn[s]; }
        }
    }
    pd.vertexDescriptor = vd;
    for (int i = 0; i < 4; i++) {
        if (!k->rtfmt[i]) continue;
        MTLRenderPipelineColorAttachmentDescriptor *ca = pd.colorAttachments[i];
        ca.pixelFormat = (MTLPixelFormat)k->rtfmt[i];
        uint32_t mask = (k->blend[8] >> (4 * i)) & 0xf;
        ca.writeMask = (mask & 1 ? MTLColorWriteMaskRed : 0) | (mask & 2 ? MTLColorWriteMaskGreen : 0) | (mask & 4 ? MTLColorWriteMaskBlue : 0) | (mask & 8 ? MTLColorWriteMaskAlpha : 0);
        if (k->blend[0]) {
            uint32_t s = k->blend[1], dd = k->blend[2];
            if (s == 12) { s = 5; dd = 6; } else if (s == 13) { s = 6; dd = 5; }
            ca.blendingEnabled = YES;
            ca.sourceRGBBlendFactor = bf(s, 0); ca.destinationRGBBlendFactor = bf(dd, 0); ca.rgbBlendOperation = bop(k->blend[3]);
            if (k->blend[4]) { ca.sourceAlphaBlendFactor = bf(k->blend[5], 1); ca.destinationAlphaBlendFactor = bf(k->blend[6], 1); ca.alphaBlendOperation = bop(k->blend[7]); }
            else { ca.sourceAlphaBlendFactor = bf(s, 1); ca.destinationAlphaBlendFactor = bf(dd, 1); ca.alphaBlendOperation = bop(k->blend[3]); }
        }
    }
    pd.depthAttachmentPixelFormat = (MTLPixelFormat)k->dsfmt;
    pd.stencilAttachmentPixelFormat = (MTLPixelFormat)k->stfmt;
    if (k->blend[9]) pd.inputPrimitiveTopology = MTLPrimitiveTopologyClassPoint;
    NSError *e = nil;
    p = [d->dev newRenderPipelineStateWithDescriptor:pd error:&e];
    [pd release];
    if (!p) {
        static int shown; if (shown++ < 6) fprintf(stderr, "d3d: pipeline failed (vs %u ps %u): %s\n", vs ? vs->sh_id : 0, ps ? ps->sh_id : 0, e.localizedDescription.UTF8String);
        d->pipes[key] = [NSNull null]; return nil;
    }
    d->pipes[key] = p; [p release];
    return p;
}

static id<MTLDepthStencilState> dsstate(device *d, int has_depth, int has_stencil) {
    uint32_t *rs = d->s.rs;
    uint64_t k = 0;
    int zen = has_depth && rs[7], sten = has_stencil && rs[52];
    k = (uint64_t)zen | (uint64_t)(zen && rs[14]) << 1 | (uint64_t)(rs[23] & 15) << 2;
    if (sten) k |= 1ull << 6 | (uint64_t)(rs[53] & 15) << 7 | (uint64_t)(rs[54] & 15) << 11 | (uint64_t)(rs[55] & 15) << 15 | (uint64_t)(rs[56] & 15) << 19 |
                   (uint64_t)(rs[58] & 0xff) << 23 | (uint64_t)(rs[59] & 0xff) << 31 | (uint64_t)(rs[185] != 0) << 39 |
                   (uint64_t)(rs[186] & 15) << 40 | (uint64_t)(rs[187] & 15) << 44 | (uint64_t)(rs[188] & 15) << 48 | (uint64_t)(rs[189] & 15) << 52;
    NSNumber *key = @(k);
    id<MTLDepthStencilState> s = d->dss[key];
    if (s) return s;
    MTLDepthStencilDescriptor *dd = [MTLDepthStencilDescriptor new];
    dd.depthCompareFunction = zen ? (MTLCompareFunction)((rs[23] ? rs[23] : 1) - 1) : MTLCompareFunctionAlways;
    dd.depthWriteEnabled = zen && rs[14];
    if (sten) {
        MTLStencilDescriptor *f = [MTLStencilDescriptor new];
        f.stencilFailureOperation = (MTLStencilOperation)(rs[53] - 1); f.depthFailureOperation = (MTLStencilOperation)(rs[54] - 1);
        f.depthStencilPassOperation = (MTLStencilOperation)(rs[55] - 1); f.stencilCompareFunction = (MTLCompareFunction)(rs[56] - 1);
        f.readMask = rs[58] & 0xff; f.writeMask = rs[59] & 0xff;
        dd.frontFaceStencil = f;
        if (rs[185]) {
            MTLStencilDescriptor *b = [MTLStencilDescriptor new];
            b.stencilFailureOperation = (MTLStencilOperation)(rs[186] - 1); b.depthFailureOperation = (MTLStencilOperation)(rs[187] - 1);
            b.depthStencilPassOperation = (MTLStencilOperation)(rs[188] - 1); b.stencilCompareFunction = (MTLCompareFunction)(rs[189] - 1);
            b.readMask = rs[58] & 0xff; b.writeMask = rs[59] & 0xff;
            dd.backFaceStencil = b; [b release];
        } else dd.backFaceStencil = f;
        [f release];
    }
    s = [d->dev newDepthStencilStateWithDescriptor:dd];
    [dd release];
    d->dss[key] = s; [s release];
    return s;
}

static MTLSamplerAddressMode addr(uint32_t a) {
    switch (a) { case 2: return MTLSamplerAddressModeMirrorRepeat; case 3: return MTLSamplerAddressModeClampToEdge; case 4: return MTLSamplerAddressModeClampToBorderColor;
                 case 5: return MTLSamplerAddressModeMirrorClampToEdge; default: return MTLSamplerAddressModeRepeat; }
}
static id<MTLSamplerState> sampler(device *d, const uint32_t *ss, int levels) {
    uint32_t bc = ss[4];
    uint32_t border = (bc >> 24) < 0x80 ? 0 : (bc & 0xffffff) > 0x808080 ? 2 : 1;
    uint32_t maxmip = ss[9] < (uint32_t)levels ? ss[9] : 0;
    uint64_t k = (ss[1] & 7) | (ss[2] & 7) << 3 | (ss[3] & 7) << 6 | (ss[5] & 3) << 9 | (ss[6] & 3) << 11 | (ss[7] & 3) << 13 |
                 (uint64_t)(ss[10] & 31) << 15 | (uint64_t)border << 20 | (uint64_t)(maxmip & 15) << 22;
    NSNumber *key = @(k);
    id<MTLSamplerState> s = d->samplers[key];
    if (s) return s;
    MTLSamplerDescriptor *sd = [MTLSamplerDescriptor new];
    sd.sAddressMode = addr(ss[1]); sd.tAddressMode = addr(ss[2]); sd.rAddressMode = addr(ss[3]);
    sd.magFilter = ss[5] >= 2 ? MTLSamplerMinMagFilterLinear : MTLSamplerMinMagFilterNearest;
    sd.minFilter = ss[6] >= 2 ? MTLSamplerMinMagFilterLinear : MTLSamplerMinMagFilterNearest;
    sd.mipFilter = ss[7] == 0 ? MTLSamplerMipFilterNotMipmapped : ss[7] == 1 ? MTLSamplerMipFilterNearest : MTLSamplerMipFilterLinear;
    if ((ss[6] == 3 || ss[5] == 3) && ss[10] > 1) sd.maxAnisotropy = ss[10] > 16 ? 16 : ss[10];
    sd.borderColor = border == 0 ? MTLSamplerBorderColorTransparentBlack : border == 1 ? MTLSamplerBorderColorOpaqueBlack : MTLSamplerBorderColorOpaqueWhite;
    sd.lodMinClamp = maxmip;
    s = [d->dev newSamplerStateWithDescriptor:sd];
    [sd release];
    d->samplers[key] = s; [s release];
    return s;
}

/* ---------------- transient data ---------------- */
static uint32_t ring_alloc(device *d, uint32_t size, uint32_t align, void **ptr, id<MTLBuffer> *buf) {
    uint32_t off = (d->ring_off + align - 1) & ~(align - 1);
    if (off + size > d->ring[d->ring_idx].length) {
        /* this frame's ring is full: finish the frame's work so far and start the ring over */
        enc_end(d); cmd_commit(d, 1); cmd_begin(d); off = 0;
    }
    d->ring_off = off + size;
    *ptr = (uint8_t *)d->ring[d->ring_idx].contents + off; *buf = d->ring[d->ring_idx];
    return off;
}

static void mat_mul(const float *a, const float *b, float *r) {
    for (int i = 0; i < 4; i++) for (int j = 0; j < 4; j++) { float s = 0; for (int k = 0; k < 4; k++) s += a[i * 4 + k] * b[k * 4 + j]; r[i * 4 + j] = s; }
}
static void argb(uint32_t c, float *o) { o[0] = ((c >> 16) & 255) / 255.0f; o[1] = ((c >> 8) & 255) / 255.0f; o[2] = (c & 255) / 255.0f; o[3] = (c >> 24) / 255.0f; }

static uint32_t vcount(uint32_t prim, uint32_t n) {
    switch (prim) { case 1: return n; case 2: return 2 * n; case 3: return n + 1; case 4: return 3 * n; case 5: case 6: return n + 2; default: return 0; }
}
static MTLPrimitiveType mprim(uint32_t prim) {
    switch (prim) { case 1: return MTLPrimitiveTypePoint; case 2: return MTLPrimitiveTypeLine; case 3: return MTLPrimitiveTypeLineStrip; case 5: return MTLPrimitiveTypeTriangleStrip; default: return MTLPrimitiveTypeTriangle; }
}

uint32_t draw_common(device *d, uint32_t prim, uint32_t count, int indexed, uint32_t base, uint32_t min_index, uint32_t num_verts,
                     uint32_t start, const void *up_vb, uint32_t up_stride, const void *up_ib, uint32_t up_ifmt) {
    (void)min_index; (void)num_verts;
    if (!count || prim < 1 || prim > 6) return D3D_OK;
    extern uint64_t pe2_frame_no(void);
    extern long pe2_drawlog_frame(void); long drawlog = pe2_drawlog_frame();
    static int trd = -1; if (trd < 0) trd = getenv("PE2_TRACE_D3D") != 0;
    make_dummies(d);
    dstate *s = &d->s;
    /* vertex layout */
    elem el[64]; int nel = 0; uint32_t layout_id;
    res *decl = R(s->decl);
    if (decl) { nel = decl->nelem; memcpy(el, decl->elems, 8 * nel); layout_id = decl->decl_id; }
    else { nel = fvf_decl(s->fvf, el); layout_id = 0x80000000u | s->fvf; }
    if (!nel) { static int w; if (!w++) fprintf(stderr, "d3d: draw with no vertex layout\n"); return D3D_OK; }
    res *vs = R(s->vs), *ps = R(s->ps);
    pkey k; memset(&k, 0, sizeof k);
    k.vs = vs ? vs->sh_id : 0; k.ps = ps ? ps->sh_id : 0; k.layout_id = layout_id;
    uint32_t inst = 1;
    for (int i = 0; i < 16; i++) {
        k.strides[i] = up_vb ? (i == 0 ? up_stride : 0) : s->stream_stride[i];
        uint32_t f = s->stream_freq[i];
        if (!up_vb && (f & 0x80000000u)) k.stepfn[i] = f & 0x3fffffffu;
        if (!up_vb && (f & 0x40000000u) && i == 0) inst = f & 0x3fffffffu;
    }
    if (!inst) inst = 1;
    /* shader keys */
    memset(k.vk.attr_slot, -1, sizeof k.vk.attr_slot);
    int points = prim == 1;
    k.vk.points = k.pk.points = points;
    int nrt = 0; for (int i = 0; i < 4; i++) if (d->rt[i]) { k.rtfmt[i] = (uint32_t)d->rt[i]->parent->tex.pixelFormat; nrt = i + 1; }
    k.vk.num_rt = k.pk.num_rt = nrt;
    res *dsr = d->ds && d->ds->w >= d->rt[0]->w && d->ds->h >= d->rt[0]->h ? d->ds : 0;
    if (dsr) { k.dsfmt = (uint32_t)dsr->fi->mtl; if (dsr->fi->stencil) k.stfmt = (uint32_t)dsr->fi->mtl; }
    /* textures bound for the pixel stage */
    for (int i = 0; i < 16; i++) {
        res *t = R(s->tex[i]);
        if (!t) continue;
        k.pk.samp_kind[i] = t->kind == K_CUBE ? 3 : t->kind == K_VOL ? 4 : 2;
        if (t->fi->depth) k.pk.depth_mask |= 1u << i;
        if (i < 8 && (s->tss[i][24] & 0x100)) k.pk.proj_mask |= 1u << i;
    }
    if (!ps) {                                  /* fixed-function pixel stage */
        ff_key *f = &k.ff;
        f->num_rt = nrt; f->points = points;
        for (int i = 0; i < 8; i++) {
            uint32_t *t = s->tss[i];
            f->st[i].colorop = t[1]; f->st[i].colorarg1 = t[2]; f->st[i].colorarg2 = t[3]; f->st[i].colorarg0 = t[26];
            f->st[i].alphaop = t[4]; f->st[i].alphaarg1 = t[5]; f->st[i].alphaarg2 = t[6]; f->st[i].alphaarg0 = t[27];
            f->st[i].resultarg = t[28]; f->st[i].texindex = t[11] & 7; f->st[i].projected = (t[24] & 0x100) != 0;
            res *tx = R(s->tex[i]);
            f->st[i].samp_kind = tx ? (tx->kind == K_CUBE ? 3 : tx->kind == K_VOL ? 4 : 2) : 2;
            if (t[1] == 1) break;
            if (!tx && (t[2] == 2 || t[3] == 2 || t[5] == 2 || t[6] == 2)) { /* reads a texture that is not bound: reads (0,0,0,1) */ }
            f->nstages = i + 1;
        }
    }
    if (!vs) {
        ff_key *f = &k.ff;
        f->attr_pos = 0; f->attr_diffuse = f->attr_specular = f->attr_normal = -1; memset(f->attr_tex, -1, 8);
        for (int e = 0; e < nel; e++) {
            /* fixed-function inputs use the same fixed slots as shaders (attr_slot_for) */
            if (el[e].usage == 9 && el[e].index == 0) f->fvf_pos = 1;
            else if (el[e].usage == 10 && el[e].index == 0) f->attr_diffuse = 5;
            else if (el[e].usage == 10 && el[e].index == 1) f->attr_specular = 6;
            else if (el[e].usage == 3 && el[e].index == 0) f->attr_normal = 3;
            else if (el[e].usage == 5 && el[e].index < 8) { f->attr_tex[el[e].index] = 10 + el[e].index; f->texdim[el[e].index] = el[e].type + 1; }
        }
        f->lighting = s->rs[137] && f->attr_normal >= 0;
        if (f->lighting) {
            { int src[8]; light_order(s, f->light_type, src); }
            /* D3DRS_COLORVERTEX takes the material's colours from the vertex where the source names a colour it has */
            static const int srs[4] = {145, 147, 146, 148};   /* DIFFUSE, AMBIENT, SPECULAR, EMISSIVE MATERIALSOURCE */
            for (int i = 0; i < 4; i++) { uint32_t v = s->rs[141] ? s->rs[srs[i]] : 0;
                f->matsrc[i] = (v == 1 && f->attr_diffuse >= 0) ? 1 : (v == 2 && f->attr_specular >= 0) ? 2 : 0; }
            f->specular = s->rs[29] != 0;
        }
        f->points = points; f->num_rt = nrt;
    }
    uint32_t *rs = s->rs;
    k.blend[0] = rs[27]; k.blend[1] = rs[19]; k.blend[2] = rs[20]; k.blend[3] = rs[171]; k.blend[4] = rs[206];
    k.blend[5] = rs[207]; k.blend[6] = rs[208]; k.blend[7] = rs[209];
    k.blend[8] = (rs[168] & 0xf) | (rs[190] & 0xf) << 4 | (rs[191] & 0xf) << 8 | (rs[192] & 0xf) << 12;
    k.blend[9] = points;
    @autoreleasepool {
        begin_pass(d);
        id<MTLRenderPipelineState> p = pipeline(d, &k, el, nel, vs, ps);
        if (trd) fprintf(stderr, "d3d: draw prim %u count %u fvf %#x vs %u ps %u pipeline %s rt %ux%u\n", prim, count, s->fvf, k.vs, k.ps, p ? "ok" : "NONE", d->rt[0] ? d->rt[0]->w : 0, d->rt[0] ? d->rt[0]->h : 0);
        if (!p) return D3D_OK;
        id<MTLRenderCommandEncoder> e = d->enc;
        [e setRenderPipelineState:p];
        static int nodepth = -1; if (nodepth < 0) nodepth = getenv("PE2_NODEPTH") != 0;
        [e setDepthStencilState:dsstate(d, dsr != 0 && !nodepth, dsr && dsr->fi->stencil && !nodepth)];
        [e setStencilReferenceValue:rs[57] & 0xff];
        float bc[4]; argb(rs[193], bc); [e setBlendColorRed:bc[0] green:bc[1] blue:bc[2] alpha:bc[3]];
        [e setFrontFacingWinding:MTLWindingClockwise];
        [e setCullMode:rs[22] == 2 ? MTLCullModeFront : rs[22] == 3 ? MTLCullModeBack : MTLCullModeNone];
        [e setTriangleFillMode:rs[8] == 2 ? MTLTriangleFillModeLines : MTLTriangleFillModeFill];
        /* D3DRS_CLIPPING off: D3D9 hardware still rasterizes geometry whose depth leaves [0,1]; Metal would clip it */
        [e setDepthClipMode:rs[136] ? MTLDepthClipModeClip : MTLDepthClipModeClamp];
        if (drawlog >= 0 && pe2_frame_no() == (uint64_t)drawlog) fprintf(stderr, "clip: rs136 %u\n", rs[136]);
        float bias = f_of(rs[195]), slope = f_of(rs[175]);
        [e setDepthBias:bias * (dsr && dsr->fi->mtl == MTLPixelFormatDepth16Unorm ? 65535.0f : 16777215.0f) slopeScale:slope clamp:0];
        uint32_t rtw = d->rt[0]->w, rth = d->rt[0]->h;
        uint32_t vx = s->vp[0], vy = s->vp[1], vw = s->vp[2], vh = s->vp[3];
        if (vx >= rtw) vx = 0; if (vy >= rth) vy = 0;
        if (vx + vw > rtw) vw = rtw - vx; if (vy + vh > rth) vh = rth - vy;
        if (!vw || !vh) return D3D_OK;
        [e setViewport:(MTLViewport){vx, vy, vw, vh, s->vpz[0], s->vpz[1]}];
        MTLScissorRect sc = {0, 0, rtw, rth};
        if (rs[174]) {
            int32_t x0 = s->scissor[0] < 0 ? 0 : s->scissor[0], y0 = s->scissor[1] < 0 ? 0 : s->scissor[1];
            int32_t x1 = s->scissor[2] > (int32_t)rtw ? (int32_t)rtw : s->scissor[2], y1 = s->scissor[3] > (int32_t)rth ? (int32_t)rth : s->scissor[3];
            if (x1 <= x0 || y1 <= y0) return D3D_OK;
            sc = (MTLScissorRect){(NSUInteger)x0, (NSUInteger)y0, (NSUInteger)(x1 - x0), (NSUInteger)(y1 - y0)};
        }
        [e setScissorRect:sc];
        /* driver constants */
        drv_t dv; memset(&dv, 0, sizeof dv);
        dv.pixofs[0] = 1.0f / vw; dv.pixofs[1] = -1.0f / vh;
        argb(rs[34], dv.fogcolor);
        dv.fogparams[0] = f_of(rs[36]); dv.fogparams[1] = f_of(rs[37]); dv.fogparams[2] = f_of(rs[38]);
        static int nofog = -1; if (nofog < 0) nofog = getenv("PE2_NOFOG") != 0;
        if (rs[28] && drawlog >= 0 && pe2_frame_no() == (uint64_t)drawlog) fprintf(stderr, "fog: table %u vertex %u start %g end %g density %g color %#x range %u proj33 %g\n", rs[35], rs[140], f_of(rs[36]), f_of(rs[37]), f_of(rs[38]), rs[34], rs[48], s->xf[3][15]);
        if (rs[28] && !nofog) {
            uint32_t tm = rs[35], vm = rs[140];
            if (tm) dv.fogparams[3] = tm == 3 ? 2 : tm == 1 ? 3 : 4;
            else if (vs && (!ps || ps->info.major < 3)) dv.fogparams[3] = 1;
            else if (vm) dv.fogparams[3] = vm == 3 ? 2 : vm == 1 ? 3 : 4;
            else dv.fogparams[3] = 1;
        }
        static int noat = -1; if (noat < 0) noat = getenv("PE2_NOATEST") != 0;
        dv.alphatest[0] = rs[15] && !noat ? (float)rs[25] : 8.0f;
        if (drawlog >= 0 && pe2_frame_no() == (uint64_t)drawlog && rs[15]) fprintf(stderr, "atest: func %u ref %u\n", rs[25], rs[24]); dv.alphatest[1] = (rs[24] & 0xff) / 255.0f; dv.alphatest[2] = rs[194] ? 1.0f : 0.0f;
        memcpy(dv.clip, s->clip, sizeof dv.clip);
        dv.misc[0] = rs[152] & 0x3f;
        for (int i = 0; i < 16; i++) if (s->samp[i][11]) dv.misc[1] |= 1u << i;
        dv.misc[2] = s->xf[3][15] != 1.0f;
        for (int i = 0; i < 8; i++) if (s->tss[i][24] & 0xff) dv.misc[3] |= 1u << i;
        for (int i = 0; i < 16; i++) dv.lodbias[i / 4][i % 4] = f_of(s->samp[i][8]);
        for (int i = 0; i < 8; i++) {
            dv.bumpmat[i][0] = f_of(s->tss[i][7]); dv.bumpmat[i][1] = f_of(s->tss[i][8]); dv.bumpmat[i][2] = f_of(s->tss[i][9]); dv.bumpmat[i][3] = f_of(s->tss[i][10]);
            dv.bumpmat[8 + i][0] = f_of(s->tss[i][22]); dv.bumpmat[8 + i][1] = f_of(s->tss[i][23]);
        }
        dv.ffmisc[0] = f_of(rs[154]); dv.ffmisc[1] = rs[29] ? 1.0f : 0.0f;
        [e setVertexBytes:&dv length:sizeof dv atIndex:3];
        [e setFragmentBytes:&dv length:sizeof dv atIndex:3];
        /* constants */
        if (vs) {
            [e setVertexBytes:s->vsf length:sizeof s->vsf atIndex:0];
            [e setVertexBytes:s->vsi length:sizeof s->vsi atIndex:1];
            [e setVertexBytes:s->vsb length:sizeof s->vsb atIndex:2];
        } else {
            float C[104][4]; memset(C, 0, sizeof C);
            float wv[16], wvp[16]; mat_mul(s->xf[256], s->xf[2], wv); mat_mul(wv, s->xf[3], wvp);
            for (int j = 0; j < 4; j++) for (int i = 0; i < 4; i++) C[j][i] = wvp[i * 4 + j];
            for (int j = 0; j < 4; j++) for (int i = 0; i < 4; i++) C[4 + j][i] = wv[i * 4 + j];
            C[8][0] = s->vp[0]; C[8][1] = s->vp[1]; C[8][2] = s->vp[2]; C[8][3] = s->vp[3];
            memcpy(C[10], s->material, 16); argb(rs[139], C[11]); argb(rs[60], C[12]);
            if (k.ff.lighting) {
                /* the lights in view space (runtime/d3d9_ff.c lights there): C[48 + 6i] diffuse (w unused), specular
                   (w cos theta/2), ambient (w cos phi/2), position and range, direction and falloff, attenuation;
                   C[96..99] the material's ambient, specular, emissive and power */
                const float *V = s->xf[2];
                uint8_t lt[8]; int src[8]; light_order(s, lt, src);
                for (int i = 0; i < 8; i++) {
                    if (!k.ff.light_type[i] || src[i] < 0) continue;
                    const float *L = s->light[src[i]]; float (*c)[4] = C + 48 + 6 * i;
                    memcpy(c[0], L + 1, 16); memcpy(c[1], L + 5, 16); memcpy(c[2], L + 9, 16);
                    for (int j = 0; j < 3; j++) {
                        c[3][j] = L[13] * V[j] + L[14] * V[4 + j] + L[15] * V[8 + j] + V[12 + j];
                        c[4][j] = L[16] * V[j] + L[17] * V[4 + j] + L[18] * V[8 + j];
                    }
                    float n = sqrtf(c[4][0] * c[4][0] + c[4][1] * c[4][1] + c[4][2] * c[4][2]); if (n > 0) for (int j = 0; j < 3; j++) c[4][j] /= n;
                    c[3][3] = L[19]; c[4][3] = L[20]; c[5][0] = L[21]; c[5][1] = L[22]; c[5][2] = L[23];
                    c[1][3] = cosf(L[24] * 0.5f); c[2][3] = cosf(L[25] * 0.5f);
                }
                memcpy(C[96], s->material + 4, 16); memcpy(C[97], s->material + 8, 16); memcpy(C[98], s->material + 12, 16); C[99][0] = s->material[16];
            }
            for (int st = 0; st < 8; st++) { const float *m = s->xf[16 + st]; for (int j = 0; j < 4; j++) for (int i = 0; i < 4; i++) C[16 + 4 * st + j][i] = m[i * 4 + j]; }
            [e setVertexBytes:C length:sizeof C atIndex:0];
            [e setFragmentBytes:C length:sizeof C atIndex:0];
        }
        if (ps) {
            [e setFragmentBytes:s->psf length:sizeof s->psf atIndex:0];
            [e setFragmentBytes:s->psi length:sizeof s->psi atIndex:1];
            [e setFragmentBytes:s->psb length:sizeof s->psb atIndex:2];
        }
        /* textures and samplers */
        uint32_t want = ps ? ps->info.samp_used : 0;
        if (!ps) for (int i = 0; i < k.ff.nstages; i++) want |= 1u << i;
        for (int i = 0; i < 16; i++) if (want >> i & 1) {
            res *t = R(s->tex[i]);
            int kind = ps && ps->info.samp_type[i] ? ps->info.samp_type[i] : k.pk.samp_kind[i] ? k.pk.samp_kind[i] : 2;
            if (!ps) kind = k.ff.st[i].samp_kind ? k.ff.st[i].samp_kind : 2;
            int tk = t ? (t->kind == K_CUBE ? 3 : t->kind == K_VOL ? 4 : 2) : 0;
            id<MTLTexture> tx;
            if (t && tk == kind) tx = t->fi->depth ? t->tex : t->view;
            else tx = (k.pk.depth_mask >> i & 1) ? g_dummy[1] : !ps && !t && kind == 2 ? g_white : g_dummy[kind];
            if (!(t && tk == kind) && drawlog >= 0 && pe2_frame_no() == (uint64_t)drawlog)
                fprintf(stderr, "texmiss: ps %u(%d.%d) s%d wants kind %d, bound %s kind %d fmt %#x\n", ps ? ps->sh_id : 0, ps ? ps->info.major : 0, ps ? ps->info.minor : 0, i, kind, t ? "tex" : "nothing", tk, t ? t->fmt : 0);
            [e setFragmentTexture:tx atIndex:i];
            if (k.pk.depth_mask >> i & 1) [e setFragmentSamplerState:g_cmp_sampler atIndex:i];
            else [e setFragmentSamplerState:sampler(d, s->samp[i], t ? t->levels : 1) atIndex:i];
        }
        if (vs) for (int i = 0; i < 4; i++) if (vs->info.samp_used >> i & 1) {
            res *t = R(s->tex[16 + i]);
            [e setVertexTexture:t && t->kind == K_TEX ? t->view : g_dummy[2] atIndex:i];
            [e setVertexSamplerState:sampler(d, s->samp[16 + i], t ? t->levels : 1) atIndex:i];
        }
        static const float def_attr[4] = {0, 0, 0, 1};      /* D3D reads (0,0,0,1) for inputs a layout lacks */
        [e setVertexBytes:def_attr length:16 atIndex:ATTR_DEFAULT_BUFFER];
        /* vertex streams */
        uint32_t nv = vcount(prim, count);
        if (up_vb) {
            uint32_t span = indexed ? (min_index + num_verts) * up_stride : nv * up_stride;
            void *dst; id<MTLBuffer> rb; uint32_t off = ring_alloc(d, span ? span : 4, 16, &dst, &rb);
            memcpy(dst, up_vb, span);
            [e setVertexBuffer:rb offset:off atIndex:16];
        } else {
            for (int i = 0; i < 16; i++) {
                int used = 0; for (int x = 0; x < nel; x++) if (el[x].stream == i) used = 1;
                if (!used) continue;
                res *b = R(s->stream[i]);
                if (!b) { [e setVertexBuffer:g_dev->ring[0] offset:0 atIndex:16 + i]; continue; }
                b->bk->last_use = d->submit;
                [e setVertexBuffer:b->bk->buf offset:s->stream_off[i] atIndex:16 + i];
            }
        }
        d->draws++;
        /* PE2_SKIP_TEX=WxH: drop draws whose texture 0 has that size (diagnostic: which draws make an artifact) */
        if (getenv("PE2_SKIP_TEX") && R(s->tex[0])) { char sz[32]; snprintf(sz, sizeof sz, "%ux%u", R(s->tex[0])->w, R(s->tex[0])->h); if (!strcmp(sz, getenv("PE2_SKIP_TEX"))) return D3D_OK; }
        /* PE2_DRAWLOG_TEX=WxH: log the first 3 draws whose texture 0 has that size, whatever the frame */
        static int texlog_left = 3; int texlog = 0;
        if (getenv("PE2_DRAWLOG_TEX") && texlog_left > 0 && R(s->tex[0])) { char sz[32]; snprintf(sz, sizeof sz, "%ux%u", R(s->tex[0])->w, R(s->tex[0])->h); if (!strcmp(sz, getenv("PE2_DRAWLOG_TEX"))) { texlog = 1; texlog_left--; } }
        if (texlog || (drawlog >= 0 && pe2_frame_no() == (uint64_t)drawlog)) {
            fprintf(stderr, "draw %llu: vs %u ps %u(%d.%d) prim %u n %u idx %d up %d | rt0 %ux%u fmt %#x ds %s | blend %u %u/%u zen %u zw %u zf %u cull %u at %u/%u fog %u | vp %u,%u %ux%u | tex",
                    d->draws, k.vs, k.ps, ps ? ps->info.major : 0, ps ? ps->info.minor : 0, prim, count, indexed, up_vb != 0,
                    d->rt[0]->w, d->rt[0]->h, d->rt[0]->fmt, dsr ? "yes" : "no", rs[27], rs[19], rs[20], rs[7], rs[14], rs[23], rs[22], rs[15], rs[24], rs[28],
                    vx, vy, vw, vh);
            for (int i = 0; i < 8; i++) { res *t = R(s->tex[i]); if (t) fprintf(stderr, " %d:%ux%u/%#x%s", i, t->w, t->h, t->fmt, t->fi->depth ? "D" : ""); }
            if (texlog) { res *t = R(s->tex[0]); fprintf(stderr, " | levels %u pool %u usage %#x dirty %u", t->levels, t->pool, t->usage, t->gpu_dirty);
                for (uint32_t l = 0; l < t->levels && l < 12; l++) { uint8_t *sh = t->shadow[l]; uint32_t nz = 0, n = sh ? t->pitch[l] * 4 : 0; for (uint32_t q = 0; q < n; q++) nz += sh[q] != 0; fprintf(stderr, " L%u:%s%u", l, sh ? "" : "none/", nz); } }
            if (!ps) fprintf(stderr, " | ff c0 %u/%u/%u a0 %u", s->tss[0][1], s->tss[0][2], s->tss[0][3], s->tss[0][4]);
            if (!ps) { for (int st = 1; st < 8 && s->tss[st - 1][1] != 1; st++) fprintf(stderr, " c%d %u/%u/%u a%d %u/%u/%u ti%u", st, s->tss[st][1], s->tss[st][2], s->tss[st][3], st, s->tss[st][4], s->tss[st][5], s->tss[st][6], s->tss[st][11]);
                fprintf(stderr, " | lit %u amb %08x cv %u src %u/%u/%u/%u spec %u mat d %.2f,%.2f,%.2f,%.2f a %.2f,%.2f,%.2f e %.2f,%.2f,%.2f", s->rs[137], s->rs[139], s->rs[141], s->rs[145], s->rs[147], s->rs[146], s->rs[148], s->rs[29],
                        s->material[0], s->material[1], s->material[2], s->material[3], s->material[4], s->material[5], s->material[6], s->material[12], s->material[13], s->material[14]);
                for (int i = 0; i < 8; i++) if (s->light_on[i]) fprintf(stderr, " L%d t%u d %.2f,%.2f,%.2f a %.2f,%.2f,%.2f dir %.2f,%.2f,%.2f r %.0f att %.2f/%.3f/%.4f", i, *(uint32_t *)s->light[i],
                        s->light[i][1], s->light[i][2], s->light[i][3], s->light[i][9], s->light[i][10], s->light[i][11], s->light[i][16], s->light[i][17], s->light[i][18], s->light[i][19], s->light[i][21], s->light[i][22], s->light[i][23]); }
            fprintf(stderr, " | %s", d->rt[0] == d->bb ? "BB" : "offscreen");
            if (vs) fprintf(stderr, " | vsname vs_%016llx", fnv64(vs->code, 4 * vs->ncode));
            if (ps) fprintf(stderr, " psname ps_%016llx", fnv64(ps->code, 4 * ps->ncode));
            fprintf(stderr, " | st %u ops %u/%u/%u fn %u ref %u mask %#x wm %#x dsfmt %u atest %u/%u/%u", rs[52], rs[53], rs[54], rs[55], rs[56], rs[57], rs[58], rs[59], dsr ? dsr->fmt : 0, rs[15], rs[25], rs[24]);
            fprintf(stderr, " | sc %u [%d,%d,%d,%d] cwm %#x srgb %u", rs[174], s->scissor[0], s->scissor[1], s->scissor[2], s->scissor[3], rs[168], rs[194]);
            fprintf(stderr, " | c4 %.3g %.3g %.3g %.3g", s->vsf[4][0], s->vsf[4][1], s->vsf[4][2], s->vsf[4][3]);
            for (int ci = 5; ci <= 10; ci++) fprintf(stderr, " c%d %.3g %.3g %.3g %.3g", ci, s->vsf[ci][0], s->vsf[ci][1], s->vsf[ci][2], s->vsf[ci][3]);
            { res *vb0 = R(s->stream[0]); if (vb0 && !up_vb && s->stream_stride[0] == 16) { int16_t *sh = (int16_t *)(vb0->bk->mem + s->stream_off[0] + base * 16); uint8_t *ub = (uint8_t *)sh; fprintf(stderr, " | raw %d %d %d %d col %02x%02x%02x%02x tc %d %d", sh[0], sh[1], sh[2], sh[3], ub[8], ub[9], ub[10], ub[11], sh[6], sh[7]); } }
            /* first vertex of stream 0 as floats, and the declaration */
            res *vb = R(s->stream[0]);
            if (vb && !up_vb) { float *v = (float *)(vb->bk->mem + s->stream_off[0] + (indexed ? base : base) * s->stream_stride[0]); fprintf(stderr, " | v0 %.4g %.4g %.4g %.4g stride %u", v[0], v[1], v[2], v[3], s->stream_stride[0]);
                if (!vs && !k.ff.fvf_pos) { float wv[16], m[16], c[4]; mat_mul(s->xf[256], s->xf[2], wv); mat_mul(wv, s->xf[3], m);   /* where it lands: clip space */
                    for (int j = 0; j < 4; j++) c[j] = v[0] * m[j] + v[1] * m[4 + j] + v[2] * m[8 + j] + m[12 + j];
                    fprintf(stderr, " clip %.3g %.3g %.3g %.3g ndc %.3g %.3g %.3g", c[0], c[1], c[2], c[3], c[0] / c[3], c[1] / c[3], c[2] / c[3]);
                    static uint64_t shown; if (shown != pe2_frame_no()) { shown = pe2_frame_no();   /* the frame's matrices, once */
                        const char *nm[3] = {"world", "view", "proj"}; const float *mm[3] = {s->xf[256], s->xf[2], s->xf[3]};
                        for (int q = 0; q < 3; q++) { fprintf(stderr, "\n  %s", nm[q]); for (int j = 0; j < 16; j++) fprintf(stderr, "%s%.4g", j % 4 ? " " : " | ", mm[q][j]); } } } }
            for (int x = 0; x < nel; x++) fprintf(stderr, " [s%u o%u t%u u%u.%u]", el[x].stream, el[x].offset, el[x].type, el[x].usage, el[x].index);
            fprintf(stderr, "\n");
        }
        MTLPrimitiveType mp = mprim(prim);
        if (prim == 6) {
            /* triangle fans become lists */
            uint32_t tris = count, *idx; id<MTLBuffer> rb; uint32_t off = ring_alloc(d, tris * 12, 4, (void **)&idx, &rb);
            const uint8_t *src = 0; int i16 = 1;
            if (indexed) {
                if (up_ib) { src = up_ib; i16 = up_ifmt == 101; }
                else { res *ib = R(s->indices); if (!ib) return D3D_OK; src = ib->bk->mem; i16 = ib->fmt == 101; src += start * (i16 ? 2 : 4); }
            }
            for (uint32_t t = 0; t < tris; t++) {
                uint32_t v[3] = {0, t + 1, t + 2};
                for (int c = 0; c < 3; c++) {
                    uint32_t ix = indexed ? (i16 ? ((const uint16_t *)src)[v[c]] : ((const uint32_t *)src)[v[c]]) : base + v[c];
                    idx[t * 3 + c] = ix;
                }
            }
            [e drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:tris * 3 indexType:MTLIndexTypeUInt32 indexBuffer:rb indexBufferOffset:off
                       instanceCount:inst baseVertex:indexed && !up_ib ? base : 0 baseInstance:0];
            return D3D_OK;
        }
        if (!indexed) {
            [e drawPrimitives:mp vertexStart:up_vb ? 0 : base vertexCount:nv instanceCount:inst];
            return D3D_OK;
        }
        id<MTLBuffer> ibuf; uint32_t ioff; int i16;
        if (up_ib) {
            i16 = up_ifmt == 101; void *dst; ioff = ring_alloc(d, nv * (i16 ? 2 : 4), 4, &dst, &ibuf); memcpy(dst, up_ib, nv * (i16 ? 2 : 4));
        } else {
            res *ib = R(s->indices); if (!ib) return D3D_OK;
            i16 = ib->fmt == 101; ib->bk->last_use = d->submit;
            ibuf = ib->bk->buf; ioff = start * (i16 ? 2 : 4);
            if (ioff & 3) { void *dst; ioff = ring_alloc(d, nv * 2, 4, &dst, &ibuf); memcpy(dst, ib->bk->mem + start * 2, nv * 2); }
        }
        [e drawIndexedPrimitives:mp indexCount:nv indexType:i16 ? MTLIndexTypeUInt16 : MTLIndexTypeUInt32 indexBuffer:ibuf indexBufferOffset:ioff
                   instanceCount:inst baseVertex:up_ib ? 0 : base baseInstance:0];
    }
    return D3D_OK;
}

COM(IDirect3DDevice9, DrawPrimitive, 4) { return draw_common(g_dev, a[1], a[3], 0, a[2], 0, 0, 0, 0, 0, 0, 0); }
COM(IDirect3DDevice9, DrawIndexedPrimitive, 7) { return draw_common(g_dev, a[1], a[6], 1, a[2], a[3], a[4], a[5], 0, 0, 0, 0); }
COM(IDirect3DDevice9, DrawPrimitiveUP, 5) { return draw_common(g_dev, a[1], a[2], 0, 0, 0, 0, 0, P(a[3]), a[4], 0, 0); }
COM(IDirect3DDevice9, DrawIndexedPrimitiveUP, 9) {
    /* DrawIndexedPrimitiveUP(type, MinVertexIndex, NumVertices, PrimitiveCount, pIndexData, IndexDataFormat, pVertexData, Stride) */
    return draw_common(g_dev, a[1], a[4], 1, 0, a[2], a[3], 0, P(a[7]), a[8], P(a[5]), a[6]);
}
