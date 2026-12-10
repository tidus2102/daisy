#ifdef DAISY_BUILDER   /* build tool only: never part of a built app */
/* D3D9 fixed function -> MSL. Covers what 2D overlays, menus and simple geometry use: pre-transformed (XYZRHW)
 * and world/view/projection transformed vertices, vertex diffuse/specular, texture coordinate transforms, and the
 * texture stage cascade (COLOROP/ALPHAOP), and D3D's per-vertex lighting (directional, point and spot lights).
 *
 * Constant layout in C[] for fixed-function draws (filled by the device):
 *   C[0..3]   world*view*projection (column vectors)   C[8]  viewport x, y, width, height
 *   C[10]     material diffuse   C[11] ambient          C[12] texture factor (TFACTOR)
 *   C[13..20] per-stage D3DTSS_CONSTANT                  C[16+4*i .. 19+4*i] texture transform of stage i (i<8)
 *   C[4..7]   world*view (column vectors)                C[48+6*i .. 53+6*i] light i in view space (d3d9_draw.m)
 *   C[96..99] material ambient, specular, emissive, power
 * (stage constants are rarely used; they overlap the transforms only when both are, which no 2005 game did)
 */
#include "d3d9_shader.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { char *s; size_t n, cap; } sb;
static void sbf(sb *b, const char *fmt, ...) {
    va_list ap;
    for (;;) {
        va_start(ap, fmt);
        int k = vsnprintf(b->s ? b->s + b->n : 0, b->s ? b->cap - b->n : 0, fmt, ap);
        va_end(ap);
        if (b->s && b->n + k < b->cap) { b->n += k; return; }
        b->cap = (b->cap + k + 1) * 2; b->s = realloc(b->s, b->cap);
    }
}
static const char *PRE =
"#include <metal_stdlib>\nusing namespace metal;\n"
"struct Drv { float4 pixofs; float4 fogcolor; float4 fogparams; float4 alphatest; float4 clip[6]; uint4 misc; float4 lodbias[4]; float4 bumpmat[16]; float4 ffmisc; };\n"
"static inline float3 s2l(float3 c) { return select(pow((c + 0.055) / 1.055, 2.4), c / 12.92, c <= 0.04045); }\n"
"static inline float3 l2s(float3 c) { c = saturate(c); return select(1.055 * pow(c, 1.0/2.4) - 0.055, c * 12.92, c <= 0.0031308); }\n";

char *ff_vs_msl(const ff_key *k, const vlink *pslink) {
    sb b = {0};
    sbf(&b, "%s", PRE);
    sbf(&b, "struct V2F {\n    float4 pos [[position]];\n    float4 col0 [[user(col0)]];\n    float4 col1 [[user(col1)]];\n");
    for (int i = 0; i < 8; i++) sbf(&b, "    float4 tex%d [[user(tex%d)]];\n", i, i);
    /* extra varyings a shader-model pixel shader may read when paired with fixed-function vertices */
    for (int i = 0; pslink && i < pslink->n; i++) {
        int u = pslink->usage[i], x = pslink->index[i];
        if ((u == 10 && x < 2) || (u == 5 && x < 8)) continue;
        static const char *n[] = {"pos", "bw", "bi", "nrm", "psz", "tex", "tan", "bin", "tf", "post", "col", "fog", "dep", "smp"};
        sbf(&b, "    float4 %s%d [[user(%s%d)]];\n", u < 14 ? n[u] : "unk", x, u < 14 ? n[u] : "unk", x);
    }
    sbf(&b, "    float fog [[user(fog)]];\n    float clip [[clip_distance]] [6];\n");
    if (k->points) sbf(&b, "    float psize [[point_size]];\n");
    sbf(&b, "};\nstruct VSIn {\n");
    sbf(&b, "    float4 pos [[attribute(%d)]];\n", k->attr_pos);
    if (k->attr_diffuse >= 0) sbf(&b, "    float4 diffuse [[attribute(%d)]];\n", k->attr_diffuse);
    if (k->attr_specular >= 0) sbf(&b, "    float4 specular [[attribute(%d)]];\n", k->attr_specular);
    if (k->lighting && k->fvf_pos != 1) sbf(&b, "    float4 nrm [[attribute(%d)]];\n", k->attr_normal);
    for (int i = 0; i < 8; i++) if (k->attr_tex[i] >= 0) sbf(&b, "    float4 t%d [[attribute(%d)]];\n", i, k->attr_tex[i]);
    sbf(&b, "};\nvertex V2F vs_main(VSIn in [[stage_in]], constant float4 *C [[buffer(0)]], constant Drv &drv [[buffer(3)]]) {\n    V2F o;\n");
    if (k->fvf_pos == 1) {
        /* pre-transformed: screen x, y, depth z, rhw */
        sbf(&b, "    float w = in.pos.w != 0.0 ? 1.0 / in.pos.w : 1.0;\n"
                "    float2 ndc = float2((in.pos.x - C[8].x) / C[8].z * 2.0 - 1.0, 1.0 - (in.pos.y - C[8].y) / C[8].w * 2.0);\n"
                "    float4 p = float4(ndc * w, in.pos.z * w, w);\n");
    } else {
        sbf(&b, "    float4 p0 = float4(in.pos.xyz, 1.0);\n    float4 p = float4(dot(C[0], p0), dot(C[1], p0), dot(C[2], p0), dot(C[3], p0));\n");
    }
    if (k->lighting && k->fvf_pos != 1) {
        /* D3D's vertex lighting, in view space: emissive + ambient * (global ambient + each light's ambient) +
           diffuse * each light's diffuse * N.L, and with specular on, specular * each light's specular * (N.H)^power;
           a point or spot light fades by 1/(a0 + a1 d + a2 d^2) and ends at its range, a spot between its cones */
        static const char *src[3] = {"C[%d]", "in.diffuse", "in.specular"};
        static const int mat[4] = {10, 96, 97, 98};
        char m[4][24]; for (int i = 0; i < 4; i++) snprintf(m[i], sizeof m[i], src[k->matsrc[i] < 3 ? k->matsrc[i] : 0], mat[i]);
        sbf(&b, "    float3 vp = float3(dot(C[4], p0), dot(C[5], p0), dot(C[6], p0));\n"
                "    float3 N = float3(dot(C[4].xyz, in.nrm.xyz), dot(C[5].xyz, in.nrm.xyz), dot(C[6].xyz, in.nrm.xyz));\n"
                "    N = length(N) > 0.0 ? normalize(N) : N;\n"
                "    float3 V = length(vp) > 0.0 ? -normalize(vp) : float3(0.0, 0.0, -1.0);\n"
                "    float3 la = float3(0.0), ld = float3(0.0), ls = float3(0.0);\n");
        for (int i = 0; i < 8; i++) {
            int t = k->light_type[i], c = 48 + 6 * i; if (!t) continue;
            sbf(&b, "    {\n        float3 L; float att = 1.0;\n");
            if (t == 3) sbf(&b, "        L = -C[%d].xyz;\n", c + 4);
            else {
                sbf(&b, "        float3 d = C[%d].xyz - vp; float dist = length(d); L = dist > 0.0 ? d / dist : float3(0.0, 0.0, 1.0);\n"
                        "        att = dist > C[%d].w ? 0.0 : 1.0 / max(C[%d].x + C[%d].y * dist + C[%d].z * dist * dist, 1e-6);\n",
                    c + 3, c + 3, c + 5, c + 5, c + 5);
                if (t == 2) sbf(&b, "        float rho = dot(-L, C[%d].xyz), ct = C[%d].w, cp = C[%d].w;\n"
                                    "        att *= rho > ct ? 1.0 : rho <= cp ? 0.0 : pow(saturate((rho - cp) / max(ct - cp, 1e-6)), C[%d].w);\n",
                    c + 4, c + 1, c + 2, c + 4);
            }
            sbf(&b, "        float nl = max(dot(N, L), 0.0);\n"
                    "        la += C[%d].rgb * att; ld += C[%d].rgb * nl * att;\n", c + 2, c);
            if (k->specular) sbf(&b, "        if (nl > 0.0) ls += C[%d].rgb * pow(max(dot(N, normalize(L + V)), 0.0), C[99].x) * att;\n", c + 1);
            sbf(&b, "    }\n");
        }
        sbf(&b, "    float4 Md = %s, Ma = %s, Ms = %s, Me = %s;\n", m[0], m[1], m[2], m[3]);
        sbf(&b, "    o.col0 = float4(saturate(Me.rgb + Ma.rgb * (C[11].rgb + la) + Md.rgb * ld), saturate(Md.a));\n");
        sbf(&b, "    o.col1 = %s;\n", k->specular ? "float4(saturate(Ms.rgb * ls), 0.0)" : k->attr_specular >= 0 ? "in.specular" : "float4(0.0)");
    } else {
        sbf(&b, "    o.col0 = %s;\n", k->attr_diffuse >= 0 ? "in.diffuse" : "float4(1.0)");
        sbf(&b, "    o.col1 = %s;\n", k->attr_specular >= 0 ? "in.specular" : "float4(0.0)");
    }
    for (int i = 0; i < 8; i++) {
        if (k->attr_tex[i] >= 0) {
            /* D3D9 pads texture coordinates before the texture matrix: 1D (u,1,0,0), 2D (u,v,1,0) - so a 2D
               transform translates through its third row (_31,_32) - 3D (u,v,w,1) */
            int dim = k->texdim[i];
            const char *pad = dim <= 1 ? "float4(in.t%d.x, 1.0, 0.0, 0.0)" : dim == 2 ? "float4(in.t%d.xy, 1.0, 0.0)" : dim == 3 ? "float4(in.t%d.xyz, 1.0)" : "in.t%d";
            char padx[64]; snprintf(padx, sizeof padx, pad, i);
            sbf(&b, "    { float4 t = %s;\n", padx);
            sbf(&b, "      o.tex%d = (drv.misc.w >> %d) & 1 ? float4(dot(C[16+4*%d], t), dot(C[17+4*%d], t), dot(C[18+4*%d], t), dot(C[19+4*%d], t)) : in.t%d; }\n", i, i, i, i, i, i, i);
        } else sbf(&b, "    o.tex%d = float4(0.0, 0.0, 0.0, 1.0);\n", i);
    }
    for (int i = 0; pslink && i < pslink->n; i++) {
        int u = pslink->usage[i], x = pslink->index[i];
        if ((u == 10 && x < 2) || (u == 5 && x < 8)) continue;
        static const char *n[] = {"pos", "bw", "bi", "nrm", "psz", "tex", "tan", "bin", "tf", "post", "col", "fog", "dep", "smp"};
        sbf(&b, "    o.%s%d = float4(0.0);\n", u < 14 ? n[u] : "unk", x);
    }
    sbf(&b, "    o.fog = %s;\n", k->attr_specular >= 0 ? "in.specular.a" : "1.0");
    if (k->points) sbf(&b, "    o.psize = max(drv.ffmisc.x, 1.0);\n");
    sbf(&b, "    for (int i = 0; i < 6; i++) o.clip[i] = (drv.misc.x >> i) & 1 ? dot(p, drv.clip[i]) : 1.0;\n");
    sbf(&b, "    p.xy += drv.pixofs.xy * p.w;\n    o.pos = p;\n    return o;\n}\n");
    return b.s;
}

/* one texture-stage argument */
static void arg(sb *b, char *o, size_t cap, int a, int stage, int alpha) {
    const char *base;
    char tmp[64];
    switch (a & 0xf) {
    case 0: base = "in.col0"; break;
    case 1: base = stage == 0 ? "in.col0" : "cur"; break;
    case 2: snprintf(tmp, sizeof tmp, "tx%d", stage); base = tmp; break;
    case 3: base = "C[12]"; break;
    case 4: base = "in.col1"; break;
    case 5: base = "tmp"; break;
    case 6: snprintf(tmp, sizeof tmp, "C[13 + %d]", stage); base = tmp; break;
    default: base = "cur";
    }
    char v[96];
    if (a & 0x20) snprintf(v, sizeof v, "float4((%s).a)", base); else snprintf(v, sizeof v, "(%s)", base);
    if (a & 0x10) snprintf(o, cap, "(1.0 - %s)", v); else snprintf(o, cap, "%s", v);
    (void)b; (void)alpha;
}
static void op(sb *b, const char *dst, const char *sw, int opc, const char *a1, const char *a2, const char *a0, int stage) {
    char e[600];
    switch (opc) {
    case 2: snprintf(e, sizeof e, "%s", a1); break;
    case 3: snprintf(e, sizeof e, "%s", a2); break;
    case 4: snprintf(e, sizeof e, "%s * %s", a1, a2); break;
    case 5: snprintf(e, sizeof e, "2.0 * %s * %s", a1, a2); break;
    case 6: snprintf(e, sizeof e, "4.0 * %s * %s", a1, a2); break;
    case 7: snprintf(e, sizeof e, "%s + %s", a1, a2); break;
    case 8: snprintf(e, sizeof e, "%s + %s - 0.5", a1, a2); break;
    case 9: snprintf(e, sizeof e, "2.0 * (%s + %s - 0.5)", a1, a2); break;
    case 10: snprintf(e, sizeof e, "%s - %s", a1, a2); break;
    case 11: snprintf(e, sizeof e, "%s + %s - %s * %s", a1, a2, a1, a2); break;
    case 12: snprintf(e, sizeof e, "mix(%s, %s, in.col0.a)", a2, a1); break;
    case 13: snprintf(e, sizeof e, "mix(%s, %s, tx%d.a)", a2, a1, stage); break;
    case 14: snprintf(e, sizeof e, "mix(%s, %s, C[12].a)", a2, a1); break;
    case 15: snprintf(e, sizeof e, "%s + %s * (1.0 - tx%d.a)", a1, a2, stage); break;
    case 16: snprintf(e, sizeof e, "mix(%s, %s, %s.a)", a2, a1, stage ? "cur" : "in.col0"); break;
    case 18: snprintf(e, sizeof e, "%s + %s.a * %s", a1, a1, a2); break;
    case 19: snprintf(e, sizeof e, "%s * %s + %s.a", a1, a2, a1); break;
    case 20: snprintf(e, sizeof e, "(1.0 - %s.a) * %s + %s", a1, a2, a1); break;
    case 21: snprintf(e, sizeof e, "(1.0 - %s) * %s + %s.a", a1, a2, a1); break;
    case 24: snprintf(e, sizeof e, "float4(saturate(dot((%s).rgb - 0.5, (%s).rgb - 0.5) * 4.0))", a1, a2); break;
    case 25: snprintf(e, sizeof e, "%s + %s * %s", a0, a1, a2); break;
    case 26: snprintf(e, sizeof e, "mix(%s, %s, %s)", a2, a1, a0); break;
    default: snprintf(e, sizeof e, "%s", a1);
    }
    sbf(b, "    %s.%s = saturate(%s).%s;\n", dst, sw, e, sw);
}

char *ff_ps_msl(const ff_key *k) {
    sb b = {0};
    sbf(&b, "%s", PRE);
    sbf(&b, "struct PSIn {\n    float4 pos [[position]];\n    float4 col0 [[user(col0)]];\n    float4 col1 [[user(col1)]];\n");
    for (int i = 0; i < 8; i++) sbf(&b, "    float4 tex%d [[user(tex%d)]];\n", i, i);
    sbf(&b, "    float fog [[user(fog)]];\n};\nstruct PSOut {\n");
    int ncol = k->num_rt ? k->num_rt : 1;
    for (int i = 0; i < ncol; i++) sbf(&b, "    float4 c%d [[color(%d)]];\n", i, i);
    sbf(&b, "};\nfragment PSOut ps_main(PSIn in [[stage_in]], constant float4 *C [[buffer(0)]], constant Drv &drv [[buffer(3)]]");
    for (int s = 0; s < k->nstages; s++) {
        if (k->st[s].colorop == 1) break;
        int ty = k->st[s].samp_kind ? k->st[s].samp_kind : 2;
        sbf(&b, ", %s<float> s%d [[texture(%d)]], sampler ss%d [[sampler(%d)]]", ty == 3 ? "texturecube" : ty == 4 ? "texture3d" : "texture2d", s, s, s, s);
    }
    sbf(&b, ") {\n    PSOut out;\n    float4 cur = in.col0, tmp = float4(0.0);\n    (void)tmp;\n");
    for (int s = 0; s < k->nstages; s++) {
        if (k->st[s].colorop == 1) break;
        int ty = k->st[s].samp_kind ? k->st[s].samp_kind : 2, ti = k->st[s].texindex & 7;
        const char *sw = ty == 2 ? "xy" : "xyz";
        if (k->st[s].projected) sbf(&b, "    float4 tx%d = s%d.sample(ss%d, in.tex%d.%s / in.tex%d.w, bias(drv.lodbias[%d / 4][%d %% 4]));\n", s, s, s, ti, sw, ti, s, s);
        else sbf(&b, "    float4 tx%d = s%d.sample(ss%d, in.tex%d.%s, bias(drv.lodbias[%d / 4][%d %% 4]));\n", s, s, s, ti, sw, s, s);
        sbf(&b, "    if ((drv.misc.y >> %d) & 1) tx%d.rgb = s2l(tx%d.rgb);\n", s, s, s);
        char a1[96], a2[96], a0[96], b1[96], b2[96], b0[96];
        arg(&b, a1, sizeof a1, k->st[s].colorarg1, s, 0); arg(&b, a2, sizeof a2, k->st[s].colorarg2, s, 0); arg(&b, a0, sizeof a0, k->st[s].colorarg0, s, 0);
        arg(&b, b1, sizeof b1, k->st[s].alphaarg1, s, 1); arg(&b, b2, sizeof b2, k->st[s].alphaarg2, s, 1); arg(&b, b0, sizeof b0, k->st[s].alphaarg0, s, 1);
        const char *dst = k->st[s].resultarg == 5 ? "tmp" : "cur";
        sbf(&b, "    {\n    float4 nc = %s;\n", dst);
        op(&b, "nc", "rgb", k->st[s].colorop, a1, a2, a0, s);
        if (k->st[s].alphaop != 1) op(&b, "nc", "a", k->st[s].alphaop, b1, b2, b0, s);
        sbf(&b, "    %s = nc;\n    }\n", dst);
    }
    /* specular add, fog, alpha test, sRGB write */
    sbf(&b, "    if (drv.ffmisc.y != 0.0) cur.rgb = saturate(cur.rgb + in.col1.rgb);\n");
    sbf(&b, "    if (drv.fogparams.w > 0.0) {\n"
            "        float z = drv.misc.z ? in.pos.w : in.pos.z, f;\n"
            "        if (drv.fogparams.w == 1.0) f = in.fog;\n"
            "        else if (drv.fogparams.w == 2.0) f = (drv.fogparams.y - z) / max(drv.fogparams.y - drv.fogparams.x, 1e-6);\n"
            "        else if (drv.fogparams.w == 3.0) f = exp(-drv.fogparams.z * z);\n"
            "        else f = exp(-(drv.fogparams.z * z) * (drv.fogparams.z * z));\n"
            "        cur.rgb = mix(drv.fogcolor.rgb, cur.rgb, saturate(f));\n    }\n");
    sbf(&b, "    if (drv.alphatest.x != 8.0) {\n"
            "        float aa = cur.a, rf = drv.alphatest.y; int fn = int(drv.alphatest.x); bool pass = true;\n"
            "        if (fn == 1) pass = false; else if (fn == 2) pass = aa < rf; else if (fn == 3) pass = aa == rf; else if (fn == 4) pass = aa <= rf;\n"
            "        else if (fn == 5) pass = aa > rf; else if (fn == 6) pass = aa != rf; else if (fn == 7) pass = aa >= rf;\n"
            "        if (!pass) discard_fragment();\n    }\n");
    sbf(&b, "    if (drv.alphatest.z != 0.0) cur.rgb = l2s(cur.rgb);\n");
    for (int i = 0; i < ncol; i++) sbf(&b, "    out.c%d = cur;\n", i);
    sbf(&b, "    return out;\n}\n");
    return b.s;
}
#endif
