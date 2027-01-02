// BloodDesk Zero-Dependency Windows WASAPI Loopback Audio Streamer (24 kHz Mono IMA-ADPCM = 12 KB/s).
// On-demand capture: starts ONLY when the viewer enables audio; releases cleanly on stop/disconnect.

#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>

static const GUID BD_CLSID_MMDeviceEnumerator =
    { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
static const GUID BD_IID_IMMDeviceEnumerator =
    { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
static const GUID BD_IID_IAudioClient =
    { 0x1CB9AD4C, 0xDBFA, 0x4c32, { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 } };
static const GUID BD_IID_IAudioCaptureClient =
    { 0xC8ADBD64, 0xE71E, 0x48a0, { 0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17 } };

static const GUID BD_KSDATAFORMAT_SUBTYPE_PCM =
    { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID BD_KSDATAFORMAT_SUBTYPE_IEEE_FLOAT =
    { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };

static IMMDeviceEnumerator *g_enum = NULL;
static IMMDevice           *g_dev  = NULL;
static IAudioClient        *g_ac   = NULL;
static IAudioCaptureClient *g_cap  = NULL;
static int                  g_aud_running = 0;
static uint32_t             g_src_rate = 48000;
static uint16_t             g_src_ch   = 2;
static uint16_t             g_src_bits = 16;
static int                  g_src_float = 1;
static int                  g_adpcm_pred = 0;
static int                  g_adpcm_idx  = 0;
static int16_t              g_pcm_left   = 0; // sample left over when a packet would end on half a byte
static int                  g_pcm_left_n = 0;

// Reduces the captured rate to 24 kHz. A low-pass FIR (Hann-windowed sinc, about 10.8 kHz) removes what 24 kHz
// cannot carry, which would otherwise come back as false lower tones. The history and position carry over
// between WASAPI buffers, so their joins are inaudible and no sample is dropped at 44.1 kHz.
#define RS_OUT_RATE   24000u
#define RS_MAX_HALF   160u
#define RS_MAX_PHASES 160u
#define RS_MAX_TAPS   (2u * RS_MAX_HALF + 1u)

static float   *g_rs_fir    = NULL; // phases x taps, newest source sample first
static uint32_t g_rs_rate   = 0;
static uint32_t g_rs_taps   = 0;
static uint32_t g_rs_phases = 0;
static uint32_t g_rs_acc    = 0;    // progress towards the next output sample, 0..rate
static uint32_t g_rs_pos    = 0;
static float    g_rs_hist[2u * RS_MAX_TAPS]; // each sample is stored twice, so a full window is always contiguous

static void rs_free(void) {
    free(g_rs_fir);
    g_rs_fir = NULL;
}

static int rs_init(uint32_t rate) {
    rs_free();
    if (rate == 0) return -1;
    uint32_t a = rate, b = RS_OUT_RATE;
    while (b) { uint32_t t = a % b; a = b; b = t; }
    uint32_t phases = RS_OUT_RATE / a;
    if (phases > RS_MAX_PHASES) phases = RS_MAX_PHASES;
    double ratio = rate > RS_OUT_RATE ? (double)rate / (double)RS_OUT_RATE : 1.0;
    uint32_t half = (uint32_t)(16.0 * ratio + 0.5);
    if (half > RS_MAX_HALF) half = RS_MAX_HALF;
    uint32_t taps = 2u * half + 1u;
    g_rs_fir = (float *)malloc((size_t)phases * taps * sizeof(float));
    if (!g_rs_fir) return -1;

    const double pi = 3.14159265358979323846;
    double cut = 0.9 / ratio; // relative to half the source rate
    for (uint32_t p = 0; p < phases; p++) {
        double sum = 0.0;
        float *h = g_rs_fir + (size_t)p * taps;
        for (uint32_t k = 0; k < taps; k++) {
            double t = (double)k - (double)half - (double)p / (double)phases;
            double x = pi * cut * t;
            double w = cos(pi * t / (2.0 * ((double)half + 1.0)));
            double v = (fabs(x) < 1e-9 ? 1.0 : sin(x) / x) * w * w;
            h[k] = (float)v;
            sum += v;
        }
        for (uint32_t k = 0; k < taps; k++) h[k] = (float)((double)h[k] / sum);
    }
    g_rs_rate = rate;
    g_rs_taps = taps;
    g_rs_phases = phases;
    g_rs_acc = 0;
    g_rs_pos = 0;
    memset(g_rs_hist, 0, sizeof(g_rs_hist));
    return 0;
}

// Feeds one mono source sample; writes the 24 kHz samples it completes to `out` and returns how many (at most `cap`).
static size_t rs_push(float mono, float *out, size_t cap) {
    g_rs_pos = (g_rs_pos == 0 ? g_rs_taps : g_rs_pos) - 1u;
    g_rs_hist[g_rs_pos] = mono;
    g_rs_hist[g_rs_pos + g_rs_taps] = mono;
    size_t n = 0;
    g_rs_acc += RS_OUT_RATE;
    while (g_rs_acc >= g_rs_rate) {
        g_rs_acc -= g_rs_rate;
        // The output falls acc/24000 of a source sample before the newest one.
        uint32_t p = (uint32_t)(((uint64_t)g_rs_acc * g_rs_phases) / RS_OUT_RATE) % g_rs_phases;
        const float *h = g_rs_fir + (size_t)p * g_rs_taps;
        const float *x = g_rs_hist + g_rs_pos;
        float acc = 0.0f;
        for (uint32_t k = 0; k < g_rs_taps; k++) acc += h[k] * x[k];
        if (n < cap) out[n++] = acc;
    }
    return n;
}

static const int IMA_STEP[89] = {
    7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,107,118,
    130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,724,796,876,963,
    1060,1166,1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,3660,4026,4428,4871,5358,
    5894,6484,7132,7845,8630,9493,10442,11487,12635,13899,15289,16818,18500,20350,22385,24623,
    27086,29794,32767
};
static const int IMA_IDX_TBL[16] = { -1,-1,-1,-1,2,4,6,8,-1,-1,-1,-1,2,4,6,8 };

static uint8_t ima_encode_sample(int16_t sample) {
    int diff = (int)sample - g_adpcm_pred;
    int sign = 0;
    if (diff < 0) { sign = 8; diff = -diff; }
    int step = IMA_STEP[g_adpcm_idx];
    int code = 0;
    int vpdiff = step >> 3;
    if (diff >= step) { code |= 4; diff -= step; vpdiff += step; }
    step >>= 1;
    if (diff >= step) { code |= 2; diff -= step; vpdiff += step; }
    step >>= 1;
    if (diff >= step) { code |= 1; vpdiff += step; }
    g_adpcm_pred += sign ? -vpdiff : vpdiff;
    if (g_adpcm_pred > 32767) g_adpcm_pred = 32767;
    if (g_adpcm_pred < -32768) g_adpcm_pred = -32768;
    code |= sign;
    g_adpcm_idx += IMA_IDX_TBL[code];
    if (g_adpcm_idx < 0) g_adpcm_idx = 0;
    if (g_adpcm_idx > 88) g_adpcm_idx = 88;
    return (uint8_t)(code & 0x0F);
}

void bd_audio_stop(void) {
    if (g_ac) { IAudioClient_Stop(g_ac); }
    if (g_cap)  { IAudioCaptureClient_Release(g_cap); g_cap = NULL; }
    if (g_ac)   { IAudioClient_Release(g_ac); g_ac = NULL; }
    if (g_dev)  { IMMDevice_Release(g_dev); g_dev = NULL; }
    if (g_enum) { IMMDeviceEnumerator_Release(g_enum); g_enum = NULL; }
    rs_free();
    g_aud_running = 0;
    g_pcm_left_n = 0;
    g_adpcm_pred = 0;
    g_adpcm_idx = 0;
}

int32_t bd_audio_start(void) {
    if (g_aud_running) return 0;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    HRESULT hr = CoCreateInstance(&BD_CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
        &BD_IID_IMMDeviceEnumerator, (void **)&g_enum);
    if (FAILED(hr) || !g_enum) { bd_audio_stop(); return -1; }

    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(g_enum, eRender, eConsole, &g_dev);
    if (FAILED(hr) || !g_dev) { bd_audio_stop(); return -2; }

    hr = IMMDevice_Activate(g_dev, &BD_IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&g_ac);
    if (FAILED(hr) || !g_ac) { bd_audio_stop(); return -3; }

    WAVEFORMATEX *wfx = NULL;
    hr = IAudioClient_GetMixFormat(g_ac, &wfx);
    if (FAILED(hr) || !wfx) { bd_audio_stop(); return -4; }

    g_src_rate = wfx->nSamplesPerSec > 0 ? wfx->nSamplesPerSec : 48000u;
    g_src_ch   = wfx->nChannels > 0 ? wfx->nChannels : 2u;
    g_src_bits = wfx->wBitsPerSample > 0 ? wfx->wBitsPerSample : 16u;
    g_src_float = (wfx->wFormatTag == WAVE_FORMAT_IEEE_FLOAT);
    int is_pcm = (wfx->wFormatTag == WAVE_FORMAT_PCM);
    if (wfx->wFormatTag == WAVE_FORMAT_EXTENSIBLE && wfx->cbSize >= 22) {
        const WAVEFORMATEXTENSIBLE *ex = (const WAVEFORMATEXTENSIBLE *)wfx;
        g_src_float = (memcmp(&ex->SubFormat, &BD_KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, sizeof(GUID)) == 0);
        is_pcm = (memcmp(&ex->SubFormat, &BD_KSDATAFORMAT_SUBTYPE_PCM, sizeof(GUID)) == 0);
    }
    int fmt_ok = g_src_float
        ? (g_src_bits == 32u)
        : (is_pcm && (g_src_bits == 16u || g_src_bits == 24u || g_src_bits == 32u));
    if (!fmt_ok) { CoTaskMemFree(wfx); bd_audio_stop(); return -9; }

    if (rs_init(g_src_rate) != 0) { CoTaskMemFree(wfx); bd_audio_stop(); return -8; }

    // 150 ms ring buffer in loopback mode (system audio only, resilient to scheduling hiccups).
    hr = IAudioClient_Initialize(g_ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK,
        1500000LL, 0, wfx, NULL);
    CoTaskMemFree(wfx);
    if (FAILED(hr)) { bd_audio_stop(); return -5; }

    hr = IAudioClient_GetService(g_ac, &BD_IID_IAudioCaptureClient, (void **)&g_cap);
    if (FAILED(hr) || !g_cap) { bd_audio_stop(); return -6; }

    hr = IAudioClient_Start(g_ac);
    if (FAILED(hr)) { bd_audio_stop(); return -7; }

    g_adpcm_pred = 0;
    g_adpcm_idx = 0;
    g_aud_running = 1;
    return 0;
}

// Polls queued WASAPI loopback audio, resamples to 24 kHz mono, and encodes IMA-ADPCM into `out`.
// Output packet header (4 bytes): [rate_khz=24, pred_lo, pred_hi, step_idx] + packed 4-bit nibbles.
// Returns: >4 bytes produced, 0 if no audio/silence, <0 if audio not active.
int32_t bd_audio_read_adpcm(uint8_t *out, size_t out_cap) {
    if (!g_aud_running || !g_cap || !out || out_cap < 32u) return -1;

    int16_t pcm24[2048];
    size_t pcm_n = 0;
    int non_silent = 0;
    if (g_pcm_left_n) { pcm24[pcm_n++] = g_pcm_left; g_pcm_left_n = 0; }

    UINT32 pkt_len = 0;
    for (;;) {
        HRESULT phr = IAudioCaptureClient_GetNextPacketSize(g_cap, &pkt_len);
        if (phr == AUDCLNT_E_DEVICE_INVALIDATED) { bd_audio_stop(); return -2; }
        if (FAILED(phr) || pkt_len == 0) break;
        BYTE *data = NULL;
        UINT32 frames = 0;
        DWORD flags = 0;
        HRESULT hr = IAudioCaptureClient_GetBuffer(g_cap, &data, &frames, &flags, NULL, NULL);
        if (hr == AUDCLNT_E_DEVICE_INVALIDATED) { bd_audio_stop(); return -2; }
        if (FAILED(hr)) break;

        if (!(flags & AUDCLNT_BUFFERFLAGS_SILENT) && data && frames > 0) {
            // Mix to mono and resample from g_src_rate (typically 48 kHz) down to 24 kHz.
            for (uint32_t si = 0; si < frames; si++) {
                float mono = 0.0f;
                if (g_src_float && g_src_bits == 32u) {
                    const float *fp = (const float *)data + (size_t)si * g_src_ch;
                    for (uint16_t c = 0; c < g_src_ch; c++) mono += fp[c];
                    mono /= (float)g_src_ch;
                } else if (!g_src_float && g_src_bits == 32u) {
                    const int32_t *ip = (const int32_t *)data + (size_t)si * g_src_ch;
                    for (uint16_t c = 0; c < g_src_ch; c++) mono += (float)ip[c] / 2147483648.0f;
                    mono /= (float)g_src_ch;
                } else if (!g_src_float && g_src_bits == 24u) {
                    const uint8_t *bp = (const uint8_t *)data + (size_t)si * g_src_ch * 3u;
                    for (uint16_t c = 0; c < g_src_ch; c++) {
                        int32_t v = ((int32_t)bp[c * 3u]) | ((int32_t)bp[c * 3u + 1u] << 8) | ((int32_t)(int8_t)bp[c * 3u + 2u] << 16);
                        mono += (float)v / 8388608.0f;
                    }
                    mono /= (float)g_src_ch;
                } else if (!g_src_float && g_src_bits == 16u) {
                    const int16_t *sp = (const int16_t *)data + (size_t)si * g_src_ch;
                    for (uint16_t c = 0; c < g_src_ch; c++) mono += (float)sp[c] / 32768.0f;
                    mono /= (float)g_src_ch;
                } else {
                    break;
                }
                if (!(mono >= -16.0f && mono <= 16.0f)) mono = 0.0f;
                float low[8];
                size_t low_n = rs_push(mono, low, 8u);
                for (size_t k = 0; k < low_n && pcm_n < 2048u; k++) {
                    float v = low[k];
                    if (!(v >= -1.0f && v <= 1.0f)) v = 0.0f;
                    if (v > 0.999f) v = 0.999f;
                    if (v < -0.999f) v = -0.999f;
                    int16_t s16 = (int16_t)(v * 32767.0f);
                    if (s16 > 40 || s16 < -40) non_silent = 1;
                    pcm24[pcm_n++] = s16;
                }
            }
        } else if ((flags & AUDCLNT_BUFFERFLAGS_SILENT) && frames > 0) {
            // Feed silence into the resampler so no stale FIR tail pops on resume.
            for (uint32_t si = 0; si < frames; si++) {
                float low[8];
                size_t low_n = rs_push(0.0f, low, 8u);
                for (size_t k = 0; k < low_n && pcm_n < 2048u; k++) {
                    float v = low[k];
                    if (!(v >= -1.0f && v <= 1.0f)) v = 0.0f;
                    if (v > 0.999f) v = 0.999f;
                    if (v < -0.999f) v = -0.999f;
                    int16_t s16 = (int16_t)(v * 32767.0f);
                    if (s16 > 40 || s16 < -40) non_silent = 1;
                    pcm24[pcm_n++] = s16;
                }
            }
        }
        IAudioCaptureClient_ReleaseBuffer(g_cap, frames);
        if (pcm_n >= 960u) break; // ~40 ms max per packet
    }

    // Viewers play both halves of every byte, so an odd last sample waits for the next packet.
    if (pcm_n & 1u) { g_pcm_left = pcm24[--pcm_n]; g_pcm_left_n = 1; }
    if (pcm_n < 4u || !non_silent) return 0;

    size_t nib_bytes = (pcm_n + 1u) / 2u;
    if (4u + nib_bytes > out_cap) {
        pcm_n = (out_cap - 4u) * 2u;
        nib_bytes = (pcm_n + 1u) / 2u;
    }

    // Header carries decoder state so every audio packet is independently decodable even after drops!
    out[0] = 24u; // 24 kHz mono
    out[1] = (uint8_t)(g_adpcm_pred & 0xFF);
    out[2] = (uint8_t)((g_adpcm_pred >> 8) & 0xFF);
    out[3] = (uint8_t)(g_adpcm_idx & 0xFF);
    for (size_t i = 0; i < nib_bytes; i++) {
        uint8_t lo = ima_encode_sample(pcm24[i * 2u]);
        uint8_t hi = (i * 2u + 1u < pcm_n) ? ima_encode_sample(pcm24[i * 2u + 1u]) : 0u;
        out[4u + i] = (uint8_t)(lo | (hi << 4));
    }
    return (int32_t)(4u + nib_bytes);
}
