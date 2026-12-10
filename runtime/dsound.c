/* DirectSound 8 on Core Audio: a software mixer. Every secondary buffer holds PCM in low memory (the game locks and
 * writes it directly); a Core Audio output queue pulls 44.1 kHz stereo float and this file mixes all playing buffers
 * into it with volume, pan, frequency, looping and 3D position relative to the listener. Streaming buffers work the
 * DirectSound way: GetCurrentPosition reports the mixer's read cursor and IDirectSoundNotify events fire as it passes
 * the registered offsets.
 */
#include "pe2.h"
#include <AudioToolbox/AudioToolbox.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

#define OUT_RATE 44100
#define OUT_FRAMES 512                      /* ~11.6 ms per Core Audio buffer */
#define DS_OK 0
#define DSERR_INVALIDPARAM 0x80070057u
#define DSERR_NOINTERFACE 0x80004002u
#define DSERR_BUFFERLOST 0x88780096u

static const char *DS_M[] = {"QueryInterface", "AddRef", "Release", "CreateSoundBuffer", "GetCaps", "DuplicateSoundBuffer",
                             "SetCooperativeLevel", "Compact", "GetSpeakerConfig", "SetSpeakerConfig", "Initialize", "VerifyCertification"};
static const char *DSB_M[] = {"QueryInterface", "AddRef", "Release", "GetCaps", "GetCurrentPosition", "GetFormat", "GetVolume",
                              "GetPan", "GetFrequency", "GetStatus", "Initialize", "Lock", "Play", "SetCurrentPosition", "SetFormat",
                              "SetVolume", "SetPan", "SetFrequency", "Stop", "Unlock", "Restore", "SetFX", "AcquireResources", "GetObjectInPath"};
static const char *D3B_M[] = {"QueryInterface", "AddRef", "Release", "GetAllParameters", "GetConeAngles", "GetConeOrientation",
                              "GetConeOutsideVolume", "GetMaxDistance", "GetMinDistance", "GetMode", "GetPosition", "GetVelocity",
                              "SetAllParameters", "SetConeAngles", "SetConeOrientation", "SetConeOutsideVolume", "SetMaxDistance",
                              "SetMinDistance", "SetMode", "SetPosition", "SetVelocity"};
static const char *D3L_M[] = {"QueryInterface", "AddRef", "Release", "GetAllParameters", "GetDistanceFactor", "GetDopplerFactor",
                              "GetOrientation", "GetPosition", "GetRolloffFactor", "GetVelocity", "SetAllParameters", "SetDistanceFactor",
                              "SetDopplerFactor", "SetOrientation", "SetPosition", "SetRolloffFactor", "SetVelocity", "CommitDeferredSettings"};
static const char *NOT_M[] = {"QueryInterface", "AddRef", "Release", "SetNotificationPositions"};
static uint32_t vt_ds, vt_dsb, vt_3db, vt_3dl, vt_not;

typedef struct { uint32_t off; gp event; } notify_t;
typedef struct dsbuf {
    uint32_t obj, obj3d, objnot, ref;
    uint32_t flags, size; uint8_t *data;        /* data is shared by duplicates */
    uint16_t channels, bits; uint32_t freq, base_freq;
    int32_t volume, pan;
    int playing, looping, primary;
    double pos;                                  /* read cursor in bytes (fractional for resampling) */
    float p3[3], minDist, maxDist; uint32_t mode3d;
    notify_t *notes; uint32_t nnotes;
    struct dsbuf *next;
} dsbuf;
typedef struct { uint32_t obj; } dsdev;

static pthread_mutex_t g_mix = PTHREAD_MUTEX_INITIALIZER;
static dsbuf *g_bufs;
static float g_lpos[3], g_lfront[3] = {0, 0, 1}, g_ltop[3] = {0, 1, 0}, g_rolloff = 1.0f, g_distfac = 1.0f;
static uint32_t g_l3d_obj;
static AudioQueueRef g_aq;
static int g_started;
extern uint64_t pe2_set_event_native(gp h);

static dsbuf *B(uint32_t obj) { uint64_t p; memcpy(&p, (uint32_t *)P(obj) + CO_RES, 8); return (dsbuf *)(uintptr_t)p; }
static uint32_t wrap(uint32_t vt, void *native) {
    uint32_t *o = com_new(vt, 32); uint64_t p = (uint64_t)(uintptr_t)native; memcpy(o + CO_RES, &p, 8); return LO32(o);
}
static float db_gain(int32_t hundredths) { return hundredths <= -10000 ? 0.0f : powf(10.0f, hundredths / 2000.0f); }

/* ---------------- mixer ---------------- */
static float sample_at(dsbuf *b, uint32_t frame, int ch) {
    uint32_t bpf = b->channels * (b->bits / 8);
    uint32_t off = frame * bpf + (b->channels > 1 ? ch : 0) * (b->bits / 8);
    if (off + b->bits / 8 > b->size) return 0;
    return b->bits == 16 ? *(int16_t *)(b->data + off) / 32768.0f : (b->data[off] - 128) / 128.0f;
}
static void mix(float *out, uint32_t frames) {
    memset(out, 0, frames * 2 * sizeof(float));
    pthread_mutex_lock(&g_mix);
    for (dsbuf *b = g_bufs; b; b = b->next) {
        if (!b->playing || b->primary || !b->data || !b->size || !b->channels) continue;
        uint32_t bpf = b->channels * (b->bits / 8), nframes = b->size / bpf;
        if (!nframes) continue;
        float gain = db_gain(b->volume), gl = gain, gr = gain;
        if (b->pan < 0) gr *= db_gain(b->pan); else if (b->pan > 0) gl *= db_gain(-b->pan);
        if (b->flags & 0x10 && b->mode3d != 2) {        /* DSBCAPS_CTRL3D, not DS3DMODE_DISABLE */
            float rel[3];
            if (b->mode3d == 1) memcpy(rel, b->p3, 12);   /* head relative */
            else for (int i = 0; i < 3; i++) rel[i] = b->p3[i] - g_lpos[i];
            float dist = sqrtf(rel[0] * rel[0] + rel[1] * rel[1] + rel[2] * rel[2]) * g_distfac;
            float md = b->minDist > 0 ? b->minDist : 1.0f;
            if (dist > b->maxDist && b->maxDist > 0) dist = b->maxDist;
            float att = dist <= md ? 1.0f : md / (md + g_rolloff * (dist - md));
            /* right = top x front (left-handed D3D space) */
            float rx = g_ltop[1] * g_lfront[2] - g_ltop[2] * g_lfront[1], ry = g_ltop[2] * g_lfront[0] - g_ltop[0] * g_lfront[2], rz = g_ltop[0] * g_lfront[1] - g_ltop[1] * g_lfront[0];
            float rl = sqrtf(rx * rx + ry * ry + rz * rz); if (rl > 0) { rx /= rl; ry /= rl; rz /= rl; }
            float side = dist > 1e-3f ? (rel[0] * rx + rel[1] * ry + rel[2] * rz) / (dist / g_distfac) : 0.0f;
            float l = sqrtf(0.5f * (1.0f - side)), r = sqrtf(0.5f * (1.0f + side));
            gl *= att * l * 1.41421356f; gr *= att * r * 1.41421356f;
        }
        double step = (double)(b->freq ? b->freq : b->base_freq) / OUT_RATE;
        double fpos = b->pos / bpf;
        for (uint32_t i = 0; i < frames; i++) {
            uint32_t f0 = (uint32_t)fpos;
            if (f0 >= nframes) {
                if (b->looping) { fpos -= nframes; f0 = (uint32_t)fpos; if (f0 >= nframes) { fpos = 0; f0 = 0; } }
                else { b->playing = 0; break; }
            }
            float t = (float)(fpos - f0); uint32_t f1 = f0 + 1 < nframes ? f0 + 1 : (b->looping ? 0 : f0);
            float L = sample_at(b, f0, 0) * (1 - t) + sample_at(b, f1, 0) * t;
            float R = b->channels > 1 ? sample_at(b, f0, 1) * (1 - t) + sample_at(b, f1, 1) * t : L;
            out[2 * i] += L * gl; out[2 * i + 1] += R * gr;
            fpos += step;
        }
        double old = b->pos; b->pos = fpos * bpf;
        if (b->pos >= b->size) b->pos = b->looping ? fmod(b->pos, b->size) : b->size;
        /* streaming notifications: fire every registered offset the cursor passed */
        for (uint32_t k = 0; k < b->nnotes; k++) {
            uint32_t off = b->notes[k].off;
            if (off == 0xffffffffu) { if (!b->playing) pe2_set_event_native(b->notes[k].event); continue; }
            int passed = old <= b->pos ? (off >= old && off < b->pos) : (off >= old || off < b->pos);
            if (passed) pe2_set_event_native(b->notes[k].event);
        }
    }
    static int dslog = -1; if (dslog < 0) dslog = getenv("PE2_DSLOG") != 0;
    if (dslog) {   /* PE2_DSLOG: what is heard, every 3 seconds: the loudest sample, and the buffers playing (and their volumes) */
        static uint32_t done; static float peak; char vols[160] = ""; int np = 0;
        for (uint32_t i = 0; i < frames * 2; i++) { float v = fabsf(out[i]); if (v > peak) peak = v; }
        if ((done += frames) >= OUT_RATE * 3) {
            for (dsbuf *b = g_bufs; b; b = b->next) if (b->playing && !b->primary && np++ < 12) snprintf(vols + strlen(vols), sizeof vols - strlen(vols), " %d", b->volume);
            fprintf(stderr, "dsound: peak %.3f, %d playing:%s\n", peak, np, vols); done = 0; peak = 0; }
    }
    pthread_mutex_unlock(&g_mix);
    for (uint32_t i = 0; i < frames * 2; i++) out[i] = out[i] > 1 ? 1 : out[i] < -1 ? -1 : out[i];
}
static void aq_cb(void *ud, AudioQueueRef q, AudioQueueBufferRef buf) {
    (void)ud;
    mix(buf->mAudioData, OUT_FRAMES);
    buf->mAudioDataByteSize = OUT_FRAMES * 8;
    AudioQueueEnqueueBuffer(q, buf, 0, 0);
}
static void audio_start(void) {
    if (g_started) return;
    g_started = 1;
    AudioStreamBasicDescription f = {0};
    f.mSampleRate = OUT_RATE; f.mFormatID = kAudioFormatLinearPCM; f.mFormatFlags = kAudioFormatFlagIsFloat | kAudioFormatFlagIsPacked;
    f.mChannelsPerFrame = 2; f.mBitsPerChannel = 32; f.mBytesPerFrame = 8; f.mFramesPerPacket = 1; f.mBytesPerPacket = 8;
    OSStatus st = AudioQueueNewOutput(&f, aq_cb, 0, 0, 0, 0, &g_aq);
    if (st) { fprintf(stderr, "dsound: AudioQueueNewOutput failed %d\n", (int)st); return; }
    for (int i = 0; i < 3; i++) {
        AudioQueueBufferRef b; AudioQueueAllocateBuffer(g_aq, OUT_FRAMES * 8, &b);
        memset(b->mAudioData, 0, OUT_FRAMES * 8); b->mAudioDataByteSize = OUT_FRAMES * 8;
        AudioQueueEnqueueBuffer(g_aq, b, 0, 0);
    }
    st = AudioQueueStart(g_aq, 0);
    fprintf(stderr, "dsound: Core Audio output %s\n", st ? "failed to start" : "running");
}

/* ---------------- IDirectSound8 ---------------- */
static uint32_t ds_create(gp pp) {
    if (!vt_ds) {
        vt_ds = com_vtable("IDirectSound8", DS_M, 12); vt_dsb = com_vtable("IDirectSoundBuffer8", DSB_M, 24);
        vt_3db = com_vtable("IDirectSound3DBuffer", D3B_M, 21); vt_3dl = com_vtable("IDirectSound3DListener", D3L_M, 18);
        vt_not = com_vtable("IDirectSoundNotify", NOT_M, 4);
    }
    audio_start();
    dsdev *d = calloc(1, sizeof *d); d->obj = wrap(vt_ds, d);
    PUTOBJ(pp, d->obj);
    return DS_OK;
}
/* CoCreateInstance(CLSID_DirectSound, CLSID_DirectSound8): Initialize, which follows, has nothing to do */
uint32_t pe2_dsound_object(gp pp) { return ds_create(pp); }
NATIVE_ORD(dsound, DirectSoundCreate, 1, 3) { return ds_create(a[1]); }
NATIVE_ORD(dsound, DirectSoundCreate8, 11, 3) { return ds_create(a[1]); }
/* As on Windows: the default output under the NULL GUID ("Primary Sound Driver"), then the device itself under a GUID
   of its own. Max Payne's sound (sndmfc.dll) tests only the devices with a GUID, and with the NULL one alone it found
   no device and played nothing. Initialize and CreateSoundBuffer take either. The callback's nonzero is "go on". */
static const uint8_t g_dev_guid[16] = {0x8b, 0x4f, 0x3e, 0x5a, 0x1c, 0x2d, 0x4e, 0x47, 0x9a, 0x61, 0x44, 0x41, 0x49, 0x53, 0x59, 0x31};
NATIVE_ORD(dsound, DirectSoundEnumerateA, 2, 2) {
    char *desc = lo_strdup("Primary Sound Driver"), *mod = lo_strdup(""), *desc2 = lo_strdup("Speakers (Core Audio)"), *mod2 = lo_strdup("coreaudio.sys");
    uint8_t *g = lo_alloc(16, 1); memcpy(g, g_dev_guid, 16);
#ifdef DAISY_W64
    d9_callback4(a[0], 0, A32(desc), A32(mod), a[1]); d9_callback4(a[0], A32(g), A32(desc2), A32(mod2), a[1]);
#else
    uint32_t args[4] = {0, A32(desc), A32(mod), a[1]};
    if ((uint32_t)pe2_callback(a[0], args, 4)) { uint32_t args2[4] = {A32(g), A32(desc2), A32(mod2), a[1]}; pe2_callback(a[0], args2, 4); }
#endif
    return DS_OK;
}
NATIVE_ORD(dsound, DirectSoundEnumerateW, 3, 2) {
    static const uint16_t desc[] = {'P','r','i','m','a','r','y',' ','S','o','u','n','d',' ','D','r','i','v','e','r',0};
    static const uint16_t desc2[] = {'S','p','e','a','k','e','r','s',' ','(','C','o','r','e',' ','A','u','d','i','o',')',0};
    uint16_t *d = lo_alloc(sizeof desc, 1), *mod = lo_alloc(2, 1), *d2 = lo_alloc(sizeof desc2, 1); memcpy(d, desc, sizeof desc); memcpy(d2, desc2, sizeof desc2);
    uint8_t *g = lo_alloc(16, 1); memcpy(g, g_dev_guid, 16);
#ifdef DAISY_W64
    d9_callback4(a[0], 0, A32(d), A32(mod), a[1]); d9_callback4(a[0], A32(g), A32(d2), A32(mod), a[1]);
#else
    uint32_t args[4] = {0, A32(d), A32(mod), a[1]};
    if ((uint32_t)pe2_callback(a[0], args, 4)) { uint32_t args2[4] = {A32(g), A32(d2), A32(mod), a[1]}; pe2_callback(a[0], args2, 4); }
#endif
    return DS_OK;
}
NATIVE_ORD(dsound, DirectSoundCaptureCreate, 6, 3) { return 0x88780078u; }
NATIVE_ORD(dsound, DirectSoundCaptureEnumerateA, 7, 2) { return DS_OK; }
NATIVE_ORD(dsound, GetDeviceID, 9, 2) { memset(P(a[1]), 0, 16); return DS_OK; }

COM(IDirectSound8, QueryInterface, 3) { PUTOBJ(a[2], a[0]); return DS_OK; }
COM(IDirectSound8, AddRef, 1) { return ++((uint32_t *)P(a[0]))[CO_REF]; }
COM(IDirectSound8, Release, 1) { uint32_t *o = P(a[0]); return o[CO_REF] ? --o[CO_REF] : 0; }
COM(IDirectSound8, SetCooperativeLevel, 3) { return DS_OK; }
COM(IDirectSound8, Compact, 1) { return DS_OK; }
COM(IDirectSound8, GetSpeakerConfig, 2) { *(uint32_t *)P(a[1]) = 4; return DS_OK; }   /* DSSPEAKER_STEREO */
COM(IDirectSound8, SetSpeakerConfig, 2) { return DS_OK; }
COM(IDirectSound8, Initialize, 2) { return DS_OK; }
COM(IDirectSound8, VerifyCertification, 2) { *(uint32_t *)P(a[1]) = 0; return DS_OK; }
COM(IDirectSound8, GetCaps, 2) {
    uint32_t *c = P(a[1]); uint32_t sz = c[0]; memset(c + 1, 0, sz - 4);
    c[1] = 0x00000f5f; c[2] = 100; c[3] = 200000; c[4] = 1;   /* one primary buffer */
               /* flags: primary/secondary mono/stereo/8/16, continuous rate */
    c[5] = 64; c[6] = 64; c[7] = 64; c[8] = 64; c[9] = 64; c[10] = 64;   /* max hw mixing / 3D buffers (all "free") */
    return DS_OK;
}
static dsbuf *buf_new(uint32_t flags, uint32_t size, const uint8_t *wfx) {
    dsbuf *b = calloc(1, sizeof *b);
    b->flags = flags; b->size = size; b->ref = 1; b->maxDist = 1e9f; b->minDist = 1.0f;
    if (wfx) { b->channels = *(uint16_t *)(wfx + 2); b->base_freq = b->freq = *(uint32_t *)(wfx + 4); b->bits = *(uint16_t *)(wfx + 14); }
    if (size) b->data = SH_ALLOC(size);
    b->obj = wrap(vt_dsb, b);
    pthread_mutex_lock(&g_mix); b->next = g_bufs; g_bufs = b; pthread_mutex_unlock(&g_mix);
    return b;
}
COM(IDirectSound8, CreateSoundBuffer, 4) {
    uint32_t *desc = P(a[1]);                       /* DSBUFFERDESC: dwSize, dwFlags, dwBufferBytes, dwReserved, lpwfxFormat */
    uint32_t flags = desc[1], size = desc[2];
    int primary = flags & 1;
    dsbuf *b = buf_new(flags, primary ? 0 : size, RDPTR(desc + 4) ? P(RDPTR(desc + 4)) : 0);
    b->primary = primary;
    if (primary) { b->channels = 2; b->bits = 16; b->freq = b->base_freq = OUT_RATE; }
    if (!primary && (!b->channels || (b->bits != 8 && b->bits != 16))) fprintf(stderr, "dsound: buffer format %u ch %u bit not mixed\n", b->channels, b->bits);
    if (getenv("PE2_DSLOG")) fprintf(stderr, "dsound: buffer %u bytes, %u ch %u bit %u Hz, flags %#x%s\n", size, b->channels, b->bits, b->freq, flags, primary ? " (primary)" : "");
    PUTOBJ(a[2], b->obj);
    return DS_OK;
}
COM(IDirectSound8, DuplicateSoundBuffer, 3) {
    dsbuf *s = B(a[1]);
    dsbuf *b = calloc(1, sizeof *b); *b = *s;
    b->ref = 1; b->playing = 0; b->pos = 0; b->notes = 0; b->nnotes = 0; b->obj3d = b->objnot = 0;
    b->obj = wrap(vt_dsb, b);
    pthread_mutex_lock(&g_mix); b->next = g_bufs; g_bufs = b; pthread_mutex_unlock(&g_mix);
    PUTOBJ(a[2], b->obj);
    return DS_OK;
}

/* ---------------- IDirectSoundBuffer8 ---------------- */
static int guid_is(gp g, uint32_t d0) { return *(uint32_t *)P(g) == d0; }
COM(IDirectSoundBuffer8, QueryInterface, 3) {
    dsbuf *b = B(a[0]);
    if (guid_is(a[1], 0x279AFA86)) {                       /* IID_IDirectSound3DBuffer */
        if (!b->obj3d) b->obj3d = wrap(vt_3db, b);
        PUTOBJ(a[2], b->obj3d); return DS_OK;
    }
    if (guid_is(a[1], 0x279AFA84)) {                       /* IID_IDirectSound3DListener */
        if (!g_l3d_obj) g_l3d_obj = wrap(vt_3dl, b);
        PUTOBJ(a[2], g_l3d_obj); return DS_OK;
    }
    if (guid_is(a[1], 0xB0210783)) {                       /* IID_IDirectSoundNotify */
        if (!b->objnot) b->objnot = wrap(vt_not, b);
        PUTOBJ(a[2], b->objnot); return DS_OK;
    }
    if (guid_is(a[1], 0x6825A449) || guid_is(a[1], 0x279AFA85)) { PUTOBJ(a[2], a[0]); b->ref++; return DS_OK; }  /* IDirectSoundBuffer8 / Buffer */
    PUTOBJ(a[2], 0);
    return DSERR_NOINTERFACE;                              /* IKsPropertySet (EAX) etc: the game falls back */
}
COM(IDirectSoundBuffer8, AddRef, 1) { return ++B(a[0])->ref; }
COM(IDirectSoundBuffer8, Release, 1) {
    dsbuf *b = B(a[0]);
    if (b->ref && --b->ref == 0) { pthread_mutex_lock(&g_mix); b->playing = 0; pthread_mutex_unlock(&g_mix); }
    return b->ref;
}
COM(IDirectSoundBuffer8, GetCaps, 2) { dsbuf *b = B(a[0]); uint32_t *c = P(a[1]); c[1] = b->flags; c[2] = b->size; c[3] = 0; c[4] = 0; return DS_OK; }
COM(IDirectSoundBuffer8, GetCurrentPosition, 3) {
    dsbuf *b = B(a[0]);
    pthread_mutex_lock(&g_mix);
    uint32_t bpf = b->channels * (b->bits / 8); if (!bpf) bpf = 4;
    uint32_t play = b->size ? ((uint32_t)b->pos / bpf * bpf) % b->size : 0;
    uint32_t lead = (uint32_t)((double)(b->freq ? b->freq : OUT_RATE) * 0.015) * bpf;      /* write cursor ~15 ms ahead */
    uint32_t wr = b->size ? (play + lead) % b->size : 0;
    pthread_mutex_unlock(&g_mix);
    if (a[1]) *(uint32_t *)P(a[1]) = play;
    if (a[2]) *(uint32_t *)P(a[2]) = wr;
    return DS_OK;
}
COM(IDirectSoundBuffer8, GetFormat, 4) {
    dsbuf *b = B(a[0]); uint8_t w[18] = {0};
    *(uint16_t *)w = 1; *(uint16_t *)(w + 2) = b->channels; *(uint32_t *)(w + 4) = b->base_freq;
    *(uint16_t *)(w + 12) = b->channels * b->bits / 8; *(uint32_t *)(w + 8) = b->base_freq * *(uint16_t *)(w + 12); *(uint16_t *)(w + 14) = b->bits;
    if (a[1]) memcpy(P(a[1]), w, a[2] < 18 ? a[2] : 18);
    if (a[3]) *(uint32_t *)P(a[3]) = 18;
    return DS_OK;
}
COM(IDirectSoundBuffer8, GetVolume, 2) { *(int32_t *)P(a[1]) = B(a[0])->volume; return DS_OK; }
COM(IDirectSoundBuffer8, GetPan, 2) { *(int32_t *)P(a[1]) = B(a[0])->pan; return DS_OK; }
COM(IDirectSoundBuffer8, GetFrequency, 2) { *(uint32_t *)P(a[1]) = B(a[0])->freq; return DS_OK; }
COM(IDirectSoundBuffer8, GetStatus, 2) { dsbuf *b = B(a[0]); *(uint32_t *)P(a[1]) = b->playing ? (1 | (b->looping ? 4 : 0)) : 0; return DS_OK; }
COM(IDirectSoundBuffer8, Initialize, 3) { return DS_OK; }
COM(IDirectSoundBuffer8, Lock, 8) {
    dsbuf *b = B(a[0]);
    uint32_t off = a[1], n = a[2];
    if (a[7] & 1) { off = b->size ? ((uint32_t)b->pos) % b->size : 0; }   /* FROMWRITECURSOR */
    if (a[7] & 2) n = b->size;                                                                                                          /* ENTIREBUFFER */
    if (!b->size) { PUTPTR(a[3], 0); *(uint32_t *)P(a[4]) = 0; if (a[5]) PUTPTR(a[5], 0); if (a[6]) *(uint32_t *)P(a[6]) = 0; return DS_OK; }
    off %= b->size; if (n > b->size) n = b->size;
    uint32_t first = off + n > b->size ? b->size - off : n;
    PUTPTR(a[3], b->data + off); *(uint32_t *)P(a[4]) = first;
    if (a[5]) PUTPTR(a[5], n > first ? b->data : 0);
    if (a[6]) *(uint32_t *)P(a[6]) = n > first ? n - first : 0;
    return DS_OK;
}
COM(IDirectSoundBuffer8, Unlock, 5) { return DS_OK; }
COM(IDirectSoundBuffer8, Play, 4) {
    dsbuf *b = B(a[0]);
    if (getenv("PE2_DSLOG")) fprintf(stderr, "dsound: play %u bytes%s vol %d\n", b->size, a[3] & 1 ? " looping" : "", b->volume);
    pthread_mutex_lock(&g_mix); b->playing = 1; b->looping = a[3] & 1; if (b->pos >= b->size) b->pos = 0; pthread_mutex_unlock(&g_mix);
    return DS_OK;
}
COM(IDirectSoundBuffer8, Stop, 1) { dsbuf *b = B(a[0]); if (getenv("PE2_DSLOG")) fprintf(stderr, "dsound: stop %u bytes at %.0f%s\n", b->size, (double)b->pos, b->playing ? "" : " (not playing)"); pthread_mutex_lock(&g_mix); b->playing = 0; pthread_mutex_unlock(&g_mix); return DS_OK; }
COM(IDirectSoundBuffer8, SetCurrentPosition, 2) { dsbuf *b = B(a[0]); pthread_mutex_lock(&g_mix); b->pos = b->size ? a[1] % b->size : 0; pthread_mutex_unlock(&g_mix); return DS_OK; }
COM(IDirectSoundBuffer8, SetFormat, 2) { return DS_OK; }
COM(IDirectSoundBuffer8, SetVolume, 2) { B(a[0])->volume = (int32_t)a[1]; return DS_OK; }
COM(IDirectSoundBuffer8, SetPan, 2) { B(a[0])->pan = (int32_t)a[1]; return DS_OK; }
COM(IDirectSoundBuffer8, SetFrequency, 2) { dsbuf *b = B(a[0]); b->freq = a[1] ? a[1] : b->base_freq; return DS_OK; }
COM(IDirectSoundBuffer8, Restore, 1) { return DS_OK; }
COM(IDirectSoundBuffer8, SetFX, 4) { return DSERR_NOINTERFACE; }
COM(IDirectSoundBuffer8, AcquireResources, 4) { return DS_OK; }
COM(IDirectSoundBuffer8, GetObjectInPath, 5) { return DSERR_NOINTERFACE; }

/* ---------------- 3D buffer / listener / notify ---------------- */
COM(IDirectSound3DBuffer, QueryInterface, 3) { return DSERR_NOINTERFACE; }
COM(IDirectSound3DBuffer, AddRef, 1) { return ++B(a[0])->ref; }
COM(IDirectSound3DBuffer, Release, 1) { dsbuf *b = B(a[0]); return b->ref ? --b->ref : 0; }
static void get3(gp p, float *v) { memcpy(v, P(p), 12); }
static void put3(gp p, const float *v) { memcpy(P(p), v, 12); }
COM(IDirectSound3DBuffer, SetPosition, 5) { dsbuf *b = B(a[0]); float v[3]; memcpy(v, &a[1], 12); memcpy(b->p3, v, 12); return DS_OK; }
COM(IDirectSound3DBuffer, GetPosition, 2) { put3(a[1], B(a[0])->p3); return DS_OK; }
COM(IDirectSound3DBuffer, SetVelocity, 5) { return DS_OK; }
COM(IDirectSound3DBuffer, GetVelocity, 2) { float z[3] = {0}; put3(a[1], z); return DS_OK; }
COM(IDirectSound3DBuffer, SetMinDistance, 3) { memcpy(&B(a[0])->minDist, &a[1], 4); return DS_OK; }
COM(IDirectSound3DBuffer, GetMinDistance, 2) { memcpy(P(a[1]), &B(a[0])->minDist, 4); return DS_OK; }
COM(IDirectSound3DBuffer, SetMaxDistance, 3) { memcpy(&B(a[0])->maxDist, &a[1], 4); return DS_OK; }
COM(IDirectSound3DBuffer, GetMaxDistance, 2) { memcpy(P(a[1]), &B(a[0])->maxDist, 4); return DS_OK; }
COM(IDirectSound3DBuffer, SetMode, 3) { B(a[0])->mode3d = a[1]; return DS_OK; }
COM(IDirectSound3DBuffer, GetMode, 2) { *(uint32_t *)P(a[1]) = B(a[0])->mode3d; return DS_OK; }
COM(IDirectSound3DBuffer, SetAllParameters, 3) {
    /* DS3DBUFFER: dwSize, vPosition, vVelocity, dwInsideConeAngle, dwOutsideConeAngle, vConeOrientation, lConeOutsideVolume, flMin, flMax, dwMode */
    dsbuf *b = B(a[0]); uint32_t *p = P(a[1]);
    memcpy(b->p3, p + 1, 12); memcpy(&b->minDist, p + 13, 4); memcpy(&b->maxDist, p + 14, 4); b->mode3d = p[15];
    return DS_OK;
}
COM(IDirectSound3DBuffer, GetAllParameters, 2) {
    dsbuf *b = B(a[0]); uint32_t *p = P(a[1]); memset(p + 1, 0, 60);
    memcpy(p + 1, b->p3, 12); memcpy(p + 13, &b->minDist, 4); memcpy(p + 14, &b->maxDist, 4); p[15] = b->mode3d; return DS_OK;
}
COM(IDirectSound3DBuffer, SetConeAngles, 4) { return DS_OK; }
COM(IDirectSound3DBuffer, GetConeAngles, 3) { *(uint32_t *)P(a[1]) = 360; *(uint32_t *)P(a[2]) = 360; return DS_OK; }
COM(IDirectSound3DBuffer, SetConeOrientation, 5) { return DS_OK; }
COM(IDirectSound3DBuffer, GetConeOrientation, 2) { float v[3] = {0, 0, 1}; put3(a[1], v); return DS_OK; }
COM(IDirectSound3DBuffer, SetConeOutsideVolume, 3) { return DS_OK; }
COM(IDirectSound3DBuffer, GetConeOutsideVolume, 2) { *(int32_t *)P(a[1]) = 0; return DS_OK; }

COM(IDirectSound3DListener, QueryInterface, 3) { return DSERR_NOINTERFACE; }
COM(IDirectSound3DListener, AddRef, 1) { return 2; }
COM(IDirectSound3DListener, Release, 1) { return 1; }
COM(IDirectSound3DListener, SetPosition, 5) { memcpy(g_lpos, &a[1], 12); return DS_OK; }
COM(IDirectSound3DListener, GetPosition, 2) { put3(a[1], g_lpos); return DS_OK; }
COM(IDirectSound3DListener, SetOrientation, 8) { memcpy(g_lfront, &a[1], 12); memcpy(g_ltop, &a[4], 12); return DS_OK; }
COM(IDirectSound3DListener, GetOrientation, 3) { put3(a[1], g_lfront); put3(a[2], g_ltop); return DS_OK; }
COM(IDirectSound3DListener, SetVelocity, 5) { return DS_OK; }
COM(IDirectSound3DListener, GetVelocity, 2) { float z[3] = {0}; put3(a[1], z); return DS_OK; }
COM(IDirectSound3DListener, SetRolloffFactor, 3) { memcpy(&g_rolloff, &a[1], 4); return DS_OK; }
COM(IDirectSound3DListener, GetRolloffFactor, 2) { memcpy(P(a[1]), &g_rolloff, 4); return DS_OK; }
COM(IDirectSound3DListener, SetDistanceFactor, 3) { memcpy(&g_distfac, &a[1], 4); if (g_distfac <= 0) g_distfac = 1; return DS_OK; }
COM(IDirectSound3DListener, GetDistanceFactor, 2) { memcpy(P(a[1]), &g_distfac, 4); return DS_OK; }
COM(IDirectSound3DListener, SetDopplerFactor, 3) { return DS_OK; }
COM(IDirectSound3DListener, GetDopplerFactor, 2) { float f = 1; memcpy(P(a[1]), &f, 4); return DS_OK; }
COM(IDirectSound3DListener, CommitDeferredSettings, 1) { return DS_OK; }
COM(IDirectSound3DListener, SetAllParameters, 3) {
    /* DS3DLISTENER: dwSize, vPosition, vVelocity, vOrientFront, vOrientTop, flDistanceFactor, flRolloffFactor, flDopplerFactor */
    uint32_t *p = P(a[1]);
    memcpy(g_lpos, p + 1, 12); memcpy(g_lfront, p + 7, 12); memcpy(g_ltop, p + 10, 12); memcpy(&g_distfac, p + 13, 4); memcpy(&g_rolloff, p + 14, 4);
    if (g_distfac <= 0) g_distfac = 1;
    return DS_OK;
}
COM(IDirectSound3DListener, GetAllParameters, 2) {
    uint32_t *p = P(a[1]); memset(p + 1, 0, 60);
    memcpy(p + 1, g_lpos, 12); memcpy(p + 7, g_lfront, 12); memcpy(p + 10, g_ltop, 12); memcpy(p + 13, &g_distfac, 4); memcpy(p + 14, &g_rolloff, 4);
    float one = 1; memcpy(p + 15, &one, 4); return DS_OK;
}
COM(IDirectSoundNotify, QueryInterface, 3) { return DSERR_NOINTERFACE; }
COM(IDirectSoundNotify, AddRef, 1) { return ++B(a[0])->ref; }
COM(IDirectSoundNotify, Release, 1) { dsbuf *b = B(a[0]); return b->ref ? --b->ref : 0; }
COM(IDirectSoundNotify, SetNotificationPositions, 3) {
    dsbuf *b = B(a[0]);
    pthread_mutex_lock(&g_mix);
    free(b->notes); b->nnotes = a[1]; b->notes = malloc(sizeof(notify_t) * (a[1] ? a[1] : 1));
    /* DSBPOSITIONNOTIFY: the offset, then the event handle at pointer alignment */
    for (uint32_t i = 0; i < a[1]; i++) { const uint8_t *e = (const uint8_t *)P(a[2]) + i * 2 * sizeof(gp); b->notes[i].off = *(const uint32_t *)e; b->notes[i].event = RDPTR(e + sizeof(gp)); }
    pthread_mutex_unlock(&g_mix);
    return DS_OK;
}
