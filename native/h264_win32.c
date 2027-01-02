// BloodDesk zero-dependency Windows Media Foundation Hardware H.264 encoder (NVENC / AMF / QSV / SW fallback).
// Uses built-in Windows mfplat.dll MFTs with CODECAPI_AVLowLatencyMode, 0 B-frames, LowDelayVBR,
// BT.601 studio-swing 2x2 box-filtered RGBA->NV12 conversion, and cached Annex-B SPS/PPS emission.

#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include <d3d11_1.h>
#include <dxgi1_2.h>
#include <strmif.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <codecapi.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__x86_64__) || defined(_M_X64) || defined(__SSE2__)
#include <emmintrin.h>
#define BD_HAVE_SSE2 1
#endif

static const GUID H264_IID_ID3D11VideoDevice = {
    0x10ec4d5b, 0x975a, 0x4689, {0xb9, 0xe4, 0xd0, 0xaa, 0xc3, 0x0f, 0xe3, 0x33}
};
static const GUID H264_IID_ID3D11VideoContext = {
    0x61f21c45, 0x3c0e, 0x4a74, {0x9c, 0xea, 0x67, 0x10, 0x0d, 0x9a, 0xd5, 0xe4}
};
static const GUID H264_IID_ID3D11VideoContext1 = {
    0xa7f026da, 0xa5f8, 0x4487, {0xa5, 0x64, 0x15, 0xe3, 0x43, 0x57, 0x65, 0x1e}
};
static const GUID H264_MFT_ENUM_ADAPTER_LUID = {
    0x1d39518c, 0xe220, 0x4da8, {0xa0, 0x7f, 0xba, 0x17, 0x25, 0x52, 0xd6, 0xb1}
};

// Shared dirty-frame generation counter and 1-pass DXGI BGRA / VRAM GPU readers from platform_win32.c.
extern uint64_t g_bd_win_frame_gen;
extern uint64_t g_bd_d3d_dev_gen;
extern ID3D11Device *bd_win_dxgi_get_device(void);
extern int32_t bd_win_dxgi_read_gpu(
    int32_t (*cb)(ID3D11Device *dev, ID3D11DeviceContext *ctx, ID3D11Texture2D *tex,
                  uint32_t w, uint32_t h, int32_t cur_x, int32_t cur_y, int32_t cur_vis, void *ud),
    void *ud,
    int32_t force_read
);
extern int32_t bd_win_dxgi_read_bgra(
    int32_t (*cb)(const uint8_t *bgra, uint32_t pitch, uint32_t w, uint32_t h,
                  int32_t cur_x, int32_t cur_y, int32_t cur_vis, void *ud),
    void *ud,
    int32_t force_read
);

static int                     g_mf_started    = 0;
static IMFTransform           *g_mft           = NULL;
static ICodecAPI              *g_capi          = NULL;
static IMFMediaEventGenerator *g_evg           = NULL;
static UINT32                  g_is_async      = 0;
static int                     g_provides_samp = 0;
static DWORD                   g_out_buf_min   = 524288;
static uint32_t                g_enc_w         = 0;
static uint32_t                g_enc_h         = 0;
static uint32_t                g_enc_fps       = 60;
static uint32_t                g_enc_bitrate   = 3500000;
static int                     g_is_hevc       = 0;
static int                     g_is_hdr10      = 0;
static uint64_t                g_frame_idx     = 0;

static uint8_t                *g_nv12_cur      = NULL;
static uint8_t                *g_nv12_prev     = NULL;
static size_t                  g_nv12_cap      = 0;
static size_t                  g_nv12_prev_cap = 0;
static int                     g_has_prev      = 0;
static uint64_t                g_last_win_gen  = 0;
static const uint8_t          *g_last_rgba_ptr = NULL;
static uint32_t                g_last_src_w    = 0;
static uint32_t                g_last_src_h    = 0;

// Cached Annex-B SPS + PPS NAL units so every IDR keyframe is 100% self-contained for Android MediaCodec & WebCodecs.
static uint8_t                 g_sps_pps[512];
static size_t                  g_sps_pps_len   = 0;

// Process-local exclude list for async MFTs that time out on this machine/driver.
static WCHAR                   g_active_mft_name[256];
static WCHAR                   g_stalled_mfts[8][256];
static int                     g_stalled_mft_count = 0;
static int                     g_last_enc_timed_out = 0;
static int                     g_force_next_key = 0;

// Rapid-motion settle detection: after sustained high-bitrate P-frames, emit one crisp IDR when motion calms.
static int                     g_motion_high        = 0;
static int                     g_motion_high_streak = 0;
static int                     g_motion_calm_streak = 0;
static ULONGLONG               g_last_active_ms     = 0;
static ULONGLONG               g_last_settle_idr_ms = 0;

static void motion_reset(void) {
    g_motion_high = 0;
    g_motion_high_streak = 0;
    g_motion_calm_streak = 0;
    g_last_active_ms = 0;
}

static void motion_note_encoded(int32_t bytes, uint32_t flags, ULONGLONG now_ms) {
    if (bytes <= 0) return;
    g_last_active_ms = now_ms;
    if (flags & 1u) {
        g_motion_high = 0;
        g_motion_high_streak = 0;
        g_motion_calm_streak = 0;
        return;
    }
    uint32_t fps = g_enc_fps ? g_enc_fps : 60u;
    uint32_t avg_frame = (g_enc_bitrate / 8u) / fps;
    if (avg_frame < 4096u) avg_frame = 4096u;
    if ((uint32_t)bytes >= (avg_frame * 3u) / 2u) {
        g_motion_calm_streak = 0;
        if (++g_motion_high_streak >= 2) g_motion_high = 1;
    } else if (g_motion_high && (uint32_t)bytes <= (avg_frame / 2u)) {
        g_motion_high_streak = 0;
        if (++g_motion_calm_streak >= 2 && (now_ms - g_last_settle_idr_ms) >= 1500ULL) {
            g_force_next_key = 1;
            g_last_settle_idr_ms = now_ms;
            g_motion_high = 0;
            g_motion_calm_streak = 0;
        }
    } else {
        g_motion_high_streak = 0;
        g_motion_calm_streak = 0;
    }
}

static int motion_settle_due_on_idle(ULONGLONG now_ms) {
    if (!g_motion_high) return 0;
    if (g_last_active_ms == 0 || (now_ms - g_last_active_ms) < 60ULL) return 0;
    if ((now_ms - g_last_settle_idr_ms) < 1500ULL) return 0;
    g_last_settle_idr_ms = now_ms;
    g_motion_high = 0;
    g_motion_high_streak = 0;
    g_motion_calm_streak = 0;
    return 1;
}

static int mft_is_stalled(const WCHAR *name) {
    if (!name || !name[0]) return 0;
    for (int i = 0; i < g_stalled_mft_count; i++) {
        if (wcscmp(g_stalled_mfts[i], name) == 0) return 1;
    }
    return 0;
}

static void mft_record_stalled(const WCHAR *name) {
    if (!name || !name[0] || mft_is_stalled(name)) return;
    if (g_stalled_mft_count < 8) {
        wcsncpy(g_stalled_mfts[g_stalled_mft_count], name, 255);
        g_stalled_mfts[g_stalled_mft_count][255] = 0;
        g_stalled_mft_count++;
    }
}

static HRESULT mft_get_event_timeout(IMFMediaEventGenerator *evg, DWORD timeout_ms, IMFMediaEvent **out_ev) {
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeout_ms;
    for (;;) {
        HRESULT hr = IMFMediaEventGenerator_GetEvent(evg, MF_EVENT_FLAG_NO_WAIT, out_ev);
        if (hr != MF_E_NO_EVENTS_AVAILABLE) return hr;
        if (GetTickCount64() >= deadline) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        Sleep(1);
    }
}

// Zero-Copy VRAM GPU Pipeline (DXGI -> ID3D11VideoProcessor BGRA->NV12/P010 -> NVENC/QSV/AMF!)
static int                            g_gpu_enc_active = 0;
static IMFDXGIDeviceManager          *g_gpu_mgr        = NULL;
static ID3D11Device                  *g_gpu_dev        = NULL;
static uint64_t                       g_gpu_dev_gen    = 0;
static ID3D11VideoDevice             *g_gpu_vdev       = NULL;
static ID3D11VideoContext            *g_gpu_vctx       = NULL;
static ID3D11VideoProcessorEnumerator *g_gpu_vpenum    = NULL;
static ID3D11VideoProcessor          *g_gpu_vp         = NULL;
static ID3D11Texture2D               *g_gpu_in_tex     = NULL;
static ID3D11VideoProcessorInputView *g_gpu_in_view    = NULL;
static ID3D11Texture2D               *g_gpu_cur_tex    = NULL;
static ID3D11VideoProcessorInputView *g_gpu_cur_view   = NULL;
static ID3D11Texture2D               *g_gpu_out_tex[4] = { NULL, NULL, NULL, NULL };
static ID3D11VideoProcessorOutputView *g_gpu_out_view[4] = { NULL, NULL, NULL, NULL };
static IMFMediaBuffer                *g_gpu_out_mb[4]  = { NULL, NULL, NULL, NULL };
static uint32_t                       g_gpu_vp_sw      = 0;
static uint32_t                       g_gpu_vp_sh      = 0;
static uint32_t                       g_gpu_slot       = 0;
static uint32_t                       g_gpu_vp_fail_streak = 0;

static void gpu_enc_shutdown(void) {
    for (int i = 0; i < 4; i++) {
        if (g_gpu_out_mb[i])   { IMFMediaBuffer_Release(g_gpu_out_mb[i]); g_gpu_out_mb[i] = NULL; }
        if (g_gpu_out_view[i]) { ID3D11VideoProcessorOutputView_Release(g_gpu_out_view[i]); g_gpu_out_view[i] = NULL; }
        if (g_gpu_out_tex[i])  { ID3D11Texture2D_Release(g_gpu_out_tex[i]); g_gpu_out_tex[i] = NULL; }
    }
    if (g_gpu_cur_view) { ID3D11VideoProcessorInputView_Release(g_gpu_cur_view); g_gpu_cur_view = NULL; }
    if (g_gpu_cur_tex)  { ID3D11Texture2D_Release(g_gpu_cur_tex); g_gpu_cur_tex = NULL; }
    if (g_gpu_in_view)  { ID3D11VideoProcessorInputView_Release(g_gpu_in_view); g_gpu_in_view = NULL; }
    g_gpu_in_tex = NULL;
    if (g_gpu_vp)     { ID3D11VideoProcessor_Release(g_gpu_vp); g_gpu_vp = NULL; }
    if (g_gpu_vpenum) { ID3D11VideoProcessorEnumerator_Release(g_gpu_vpenum); g_gpu_vpenum = NULL; }
    if (g_gpu_vctx)   { ID3D11VideoContext_Release(g_gpu_vctx); g_gpu_vctx = NULL; }
    if (g_gpu_vdev)   { ID3D11VideoDevice_Release(g_gpu_vdev); g_gpu_vdev = NULL; }
    if (g_gpu_mgr)    { IMFDXGIDeviceManager_Release(g_gpu_mgr); g_gpu_mgr = NULL; }
    if (g_gpu_dev)    { ID3D11Device_Release(g_gpu_dev); g_gpu_dev = NULL; }
    g_gpu_dev_gen = 0;
    g_gpu_vp_sw = 0;
    g_gpu_vp_sh = 0;
    g_gpu_slot = 0;
    g_gpu_vp_fail_streak = 0;
    g_gpu_enc_active = 0;
}

static void strip_pool_shutdown(void);
static void mb_pool_clear(void);

static void release_mft_only(void) {
    if (g_mft) {
        IMFTransform_ProcessMessage(g_mft, MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        IMFTransform_ProcessMessage(g_mft, MFT_MESSAGE_COMMAND_FLUSH, 0);
    }
    if (g_evg)  { IMFMediaEventGenerator_Release(g_evg); g_evg = NULL; }
    if (g_capi) { ICodecAPI_Release(g_capi); g_capi = NULL; }
    if (g_mft)  { IMFTransform_Release(g_mft); g_mft = NULL; }
    gpu_enc_shutdown();
    mb_pool_clear();
    g_is_async = 0;
    g_provides_samp = 0;
    g_enc_w = 0;
    g_enc_h = 0;
    g_is_hevc = 0;
    g_is_hdr10 = 0;
    g_frame_idx = 0;
    g_has_prev = 0;
    g_last_win_gen = 0;
    g_last_rgba_ptr = NULL;
    g_sps_pps_len = 0;
    g_active_mft_name[0] = 0;
    g_last_enc_timed_out = 0;
    g_force_next_key = 0;
    motion_reset();
    g_last_settle_idr_ms = 0;
}

void bd_h264_close(void) {
    release_mft_only();
    strip_pool_shutdown();
    if (g_nv12_cur)  { free(g_nv12_cur);  g_nv12_cur = NULL; }
    if (g_nv12_prev) { free(g_nv12_prev); g_nv12_prev = NULL; }
    g_nv12_cap = 0;
    g_nv12_prev_cap = 0;
    if (g_mf_started) {
        MFShutdown();
        g_mf_started = 0;
    }
}

// Branchless BT.601 / BT.709 studio-swing RGB->YUV (matches MF_MT_YUV_MATRIX: BT.709 for >= 720p, BT.601 below).
static inline uint8_t rgb_to_y(int r, int g, int b, int bt709) {
    int y = bt709 ? (47 * r + 157 * g + 16 * b + 128) : (66 * r + 129 * g + 25 * b + 128);
    return (uint8_t)((y >> 8) + 16);
}

static inline uint8_t rgb_to_u(int r, int g, int b, int bt709) {
    int u = bt709 ? (-26 * r - 87 * g + 112 * b + 128) : (-38 * r - 74 * g + 112 * b + 128);
    return (uint8_t)((u >> 8) + 128);
}

static inline uint8_t rgb_to_v(int r, int g, int b, int bt709) {
    int v = bt709 ? (112 * r - 102 * g - 10 * b + 128) : (112 * r - 94 * g - 18 * b + 128);
    return (uint8_t)((v >> 8) + 128);
}

// Fast RGBA -> NV12 converter supporting 1:1, crisp 2x2 box downscale, and arbitrary resolution scaling.
static void rgba_to_nv12(
    const uint8_t *restrict rgba, uint32_t sw, uint32_t sh,
    uint8_t *restrict nv12, uint32_t dw, uint32_t dh
) {
    uint8_t *y_plane = nv12;
    uint8_t *uv_plane = nv12 + (size_t)dw * (size_t)dh;
    size_t sstride = (size_t)sw * 4u;
    int bt709 = (dh >= 720u) ? 1 : 0;

    if (sw == dw && sh == dh) {
        for (uint32_t y = 0; y < dh; y += 2) {
            const uint8_t *r0 = rgba + (size_t)y * sstride;
            const uint8_t *r1 = r0 + sstride;
            uint8_t *dy0 = y_plane + (size_t)y * (size_t)dw;
            uint8_t *dy1 = dy0 + dw;
            uint8_t *duv = uv_plane + (size_t)(y >> 1) * (size_t)dw;
            for (uint32_t x = 0; x < dw; x += 2) {
                const uint8_t *p00 = r0 + (size_t)x * 4u;
                const uint8_t *p01 = p00 + 4;
                const uint8_t *p10 = r1 + (size_t)x * 4u;
                const uint8_t *p11 = p10 + 4;
                dy0[x]     = rgb_to_y(p00[0], p00[1], p00[2], bt709);
                dy0[x + 1] = rgb_to_y(p01[0], p01[1], p01[2], bt709);
                dy1[x]     = rgb_to_y(p10[0], p10[1], p10[2], bt709);
                dy1[x + 1] = rgb_to_y(p11[0], p11[1], p11[2], bt709);
                int cr = (p00[0] + p01[0] + p10[0] + p11[0] + 2) >> 2;
                int cg = (p00[1] + p01[1] + p10[1] + p11[1] + 2) >> 2;
                int cb = (p00[2] + p01[2] + p10[2] + p11[2] + 2) >> 2;
                duv[x]     = rgb_to_u(cr, cg, cb, bt709);
                duv[x + 1] = rgb_to_v(cr, cg, cb, bt709);
            }
        }
    } else if (sw >= dw * 2u && sh >= dh * 2u && sw <= dw * 2u + 1u && sh <= dh * 2u + 1u) {
        // Exact 2x2 box-filtered downscale preserves thin 1px desktop text without shimmer!
        for (uint32_t y = 0; y < dh; y += 2) {
            const uint8_t *s0 = rgba + (size_t)(y * 2u) * sstride;
            const uint8_t *s1 = s0 + sstride;
            const uint8_t *s2 = s1 + sstride;
            const uint8_t *s3 = s2 + sstride;
            uint8_t *dy0 = y_plane + (size_t)y * (size_t)dw;
            uint8_t *dy1 = dy0 + dw;
            uint8_t *duv = uv_plane + (size_t)(y >> 1) * (size_t)dw;
            for (uint32_t x = 0; x < dw; x += 2) {
                size_t ox0 = (size_t)(x * 2u) * 4u;
                size_t ox1 = ox0 + 8u;
                int r00 = (s0[ox0]     + s0[ox0 + 4] + s1[ox0]     + s1[ox0 + 4] + 2) >> 2;
                int g00 = (s0[ox0 + 1] + s0[ox0 + 5] + s1[ox0 + 1] + s1[ox0 + 5] + 2) >> 2;
                int b00 = (s0[ox0 + 2] + s0[ox0 + 6] + s1[ox0 + 2] + s1[ox0 + 6] + 2) >> 2;

                int r01 = (s0[ox1]     + s0[ox1 + 4] + s1[ox1]     + s1[ox1 + 4] + 2) >> 2;
                int g01 = (s0[ox1 + 1] + s0[ox1 + 5] + s1[ox1 + 1] + s1[ox1 + 5] + 2) >> 2;
                int b01 = (s0[ox1 + 2] + s0[ox1 + 6] + s1[ox1 + 2] + s1[ox1 + 6] + 2) >> 2;

                int r10 = (s2[ox0]     + s2[ox0 + 4] + s3[ox0]     + s3[ox0 + 4] + 2) >> 2;
                int g10 = (s2[ox0 + 1] + s2[ox0 + 5] + s3[ox0 + 1] + s3[ox0 + 5] + 2) >> 2;
                int b10 = (s2[ox0 + 2] + s2[ox0 + 6] + s3[ox0 + 2] + s3[ox0 + 6] + 2) >> 2;

                int r11 = (s2[ox1]     + s2[ox1 + 4] + s3[ox1]     + s3[ox1 + 4] + 2) >> 2;
                int g11 = (s2[ox1 + 1] + s2[ox1 + 5] + s3[ox1 + 1] + s3[ox1 + 5] + 2) >> 2;
                int b11 = (s2[ox1 + 2] + s2[ox1 + 6] + s3[ox1 + 2] + s3[ox1 + 6] + 2) >> 2;

                dy0[x]     = rgb_to_y(r00, g00, b00, bt709);
                dy0[x + 1] = rgb_to_y(r01, g01, b01, bt709);
                dy1[x]     = rgb_to_y(r10, g10, b10, bt709);
                dy1[x + 1] = rgb_to_y(r11, g11, b11, bt709);

                int cr = (r00 + r01 + r10 + r11 + 2) >> 2;
                int cg = (g00 + g01 + g10 + g11 + 2) >> 2;
                int cb = (b00 + b01 + b10 + b11 + 2) >> 2;
                duv[x]     = rgb_to_u(cr, cg, cb, bt709);
                duv[x + 1] = rgb_to_v(cr, cg, cb, bt709);
            }
        }
    } else {
        for (uint32_t y = 0; y < dh; y += 2) {
            uint32_t sy0 = (uint32_t)(((uint64_t)y * sh) / dh);
            uint32_t sy1 = (uint32_t)(((uint64_t)(y + 1u) * sh) / dh);
            if (sy0 >= sh) sy0 = sh - 1u;
            if (sy1 >= sh) sy1 = sh - 1u;
            const uint8_t *r0 = rgba + (size_t)sy0 * sstride;
            const uint8_t *r1 = rgba + (size_t)sy1 * sstride;
            uint8_t *dy0 = y_plane + (size_t)y * (size_t)dw;
            uint8_t *dy1 = dy0 + dw;
            uint8_t *duv = uv_plane + (size_t)(y >> 1) * (size_t)dw;
            for (uint32_t x = 0; x < dw; x += 2) {
                uint32_t sx0 = (uint32_t)(((uint64_t)x * sw) / dw);
                uint32_t sx1 = (uint32_t)(((uint64_t)(x + 1u) * sw) / dw);
                if (sx0 >= sw) sx0 = sw - 1u;
                if (sx1 >= sw) sx1 = sw - 1u;
                const uint8_t *p00 = r0 + (size_t)sx0 * 4u;
                const uint8_t *p01 = r0 + (size_t)sx1 * 4u;
                const uint8_t *p10 = r1 + (size_t)sx0 * 4u;
                const uint8_t *p11 = r1 + (size_t)sx1 * 4u;
                dy0[x]     = rgb_to_y(p00[0], p00[1], p00[2], bt709);
                dy0[x + 1] = rgb_to_y(p01[0], p01[1], p01[2], bt709);
                dy1[x]     = rgb_to_y(p10[0], p10[1], p10[2], bt709);
                dy1[x + 1] = rgb_to_y(p11[0], p11[1], p11[2], bt709);
                int cr = (p00[0] + p01[0] + p10[0] + p11[0] + 2) >> 2;
                int cg = (p00[1] + p01[1] + p10[1] + p11[1] + 2) >> 2;
                int cb = (p00[2] + p01[2] + p10[2] + p11[2] + 2) >> 2;
                duv[x]     = rgb_to_u(cr, cg, cb, bt709);
                duv[x + 1] = rgb_to_v(cr, cg, cb, bt709);
            }
        }
    }
}

static void capi_set_bitrate(ICodecAPI *capi, uint32_t bitrate_bps) {
    if (bitrate_bps > 0x7FFFFFFFu) bitrate_bps = 0x7FFFFFFFu;
    uint64_t max_br = (uint64_t)bitrate_bps * 2u;
    if (max_br > 0xFFFFFFFEu) max_br = 0xFFFFFFFEu;
    VARIANT v;
    v.vt = VT_UI4; v.ulVal = (ULONG)bitrate_bps;
    ICodecAPI_SetValue(capi, &CODECAPI_AVEncCommonMeanBitRate, &v);
    v.ulVal = (ULONG)max_br;
    ICodecAPI_SetValue(capi, &CODECAPI_AVEncCommonMaxBitRate, &v);
    v.ulVal = (ULONG)bitrate_bps; // 1s VBV headroom prevents aggressive QP spikes during window drags
    ICodecAPI_SetValue(capi, &CODECAPI_AVEncCommonBufferSize, &v);
}

static int get_gpu_dev_luid(ID3D11Device *dev, UINT64 *out_luid) {
    if (!dev || !out_luid) return 0;
    IDXGIDevice *dxgid = NULL;
    if (FAILED(ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&dxgid)) || !dxgid) return 0;
    IDXGIAdapter *adp = NULL;
    HRESULT hr = IDXGIDevice_GetAdapter(dxgid, &adp);
    IDXGIDevice_Release(dxgid);
    if (FAILED(hr) || !adp) return 0;
    DXGI_ADAPTER_DESC desc;
    hr = IDXGIAdapter_GetDesc(adp, &desc);
    IDXGIAdapter_Release(adp);
    if (FAILED(hr)) return 0;
    memcpy(out_luid, &desc.AdapterLuid, sizeof(*out_luid));
    return 1;
}

static int try_activate_mft(IMFActivate *act, int is_hw_cand, int is_hevc, int is_hdr10, uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate) {
    IMFTransform *mft = NULL;
    HRESULT hr = IMFActivate_ActivateObject(act, &IID_IMFTransform, (void **)&mft);
    if (FAILED(hr) || !mft) return 0;

    IMFAttributes *attrs = NULL;
    UINT32 is_async = 0;
    if (SUCCEEDED(IMFTransform_GetAttributes(mft, &attrs)) && attrs) {
        IMFAttributes_GetUINT32(attrs, &MF_TRANSFORM_ASYNC, &is_async);
        if (is_async) IMFAttributes_SetUINT32(attrs, &MF_TRANSFORM_ASYNC_UNLOCK, 1);
        IMFAttributes_SetUINT32(attrs, &CODECAPI_AVLowLatencyMode, 1);
        IMFAttributes_Release(attrs);
    }

    // Bind DXGI device manager BEFORE SetOutputType/SetInputType so NVENC/QSV/AMF accept 100% zero-copy VRAM NV12/P010!
    // Skip binding when the MFT advertises a different adapter LUID than g_gpu_dev.
    IMFDXGIDeviceManager *gpu_mgr = NULL;
    UINT gpu_token = 0;
    ID3D11Device *gpu_dev = NULL;
    int gpu_attached = 0;
    if (is_hw_cand) {
        gpu_dev = bd_win_dxgi_get_device();
        UINT64 mft_luid = 0, dev_luid = 0;
        int has_mft_luid = SUCCEEDED(IMFActivate_GetUINT64(act, &H264_MFT_ENUM_ADAPTER_LUID, &mft_luid));
        int luid_ok = !has_mft_luid || (gpu_dev && get_gpu_dev_luid(gpu_dev, &dev_luid) && mft_luid == dev_luid);
        if (gpu_dev && luid_ok && SUCCEEDED(MFCreateDXGIDeviceManager(&gpu_token, &gpu_mgr)) && gpu_mgr) {
            if (SUCCEEDED(IMFDXGIDeviceManager_ResetDevice(gpu_mgr, (IUnknown *)gpu_dev, gpu_token)) &&
                SUCCEEDED(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)gpu_mgr))) {
                gpu_attached = 1;
            } else {
                IMFDXGIDeviceManager_Release(gpu_mgr);
                gpu_mgr = NULL;
                gpu_dev = NULL;
            }
        }
    }

    ICodecAPI *capi = NULL;
    if (SUCCEEDED(IMFTransform_QueryInterface(mft, &IID_ICodecAPI, (void **)&capi)) && capi) {
        VARIANT v;
        v.vt = VT_BOOL; v.boolVal = VARIANT_TRUE;
        ICodecAPI_SetValue(capi, &CODECAPI_AVLowLatencyMode, &v);
        v.vt = VT_UI4; v.ulVal = 75;
        ICodecAPI_SetValue(capi, &CODECAPI_AVEncCommonQualityVsSpeed, &v);
        v.vt = VT_UI4; v.ulVal = 1;
        ICodecAPI_SetValue(capi, &CODECAPI_AVEncVideoMaxNumRefFrame, &v);
        v.vt = VT_UI4; v.ulVal = 0;
        ICodecAPI_SetValue(capi, &CODECAPI_AVEncMPVDefaultBPictureCount, &v);
        v.vt = VT_UI4; v.ulVal = eAVEncCommonRateControlMode_PeakConstrainedVBR;
        if (FAILED(ICodecAPI_SetValue(capi, &CODECAPI_AVEncCommonRateControlMode, &v))) {
            v.ulVal = eAVEncCommonRateControlMode_LowDelayVBR;
            ICodecAPI_SetValue(capi, &CODECAPI_AVEncCommonRateControlMode, &v);
        }
        capi_set_bitrate(capi, bitrate);
        v.vt = VT_UI4; v.ulVal = (ULONG)(fps * 2u);
        ICodecAPI_SetValue(capi, &CODECAPI_AVEncMPVGOPSize, &v);
        // Cap max QP where supported so rapid motion never degrades UI text into heavy macroblocks.
        v.vt = VT_UI4; v.ulVal = 32;
        ICodecAPI_SetValue(capi, &CODECAPI_AVEncVideoMaxQP, &v);
    }

    IMFMediaType *outType = NULL;
    MFCreateMediaType(&outType);
    IMFMediaType_SetGUID(outType, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(outType, &MF_MT_SUBTYPE, is_hevc ? &MFVideoFormat_HEVC : &MFVideoFormat_H264);
    IMFMediaType_SetUINT32(outType, &MF_MT_AVG_BITRATE, bitrate);
    IMFMediaType_SetUINT32(outType, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    IMFMediaType_SetUINT64(outType, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | (UINT64)h);
    IMFMediaType_SetUINT64(outType, &MF_MT_FRAME_RATE, ((UINT64)fps << 32) | 1ULL);
    if (is_hevc) {
        if (is_hdr10) {
            IMFMediaType_SetUINT32(outType, &MF_MT_MPEG2_PROFILE, 2u); // Main10 4:2:0 10-bit (profile_idc=2)
            IMFMediaType_SetUINT32(outType, &MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT2020);
            IMFMediaType_SetUINT32(outType, &MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_2084);
            IMFMediaType_SetUINT32(outType, &MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT2020_10);
            hr = IMFTransform_SetOutputType(mft, 0, outType, 0);
        } else {
            IMFMediaType_SetUINT32(outType, &MF_MT_MPEG2_PROFILE, 1u); // Main 4:2:0 8-bit (profile_idc=1)
            hr = IMFTransform_SetOutputType(mft, 0, outType, 0);
            if (FAILED(hr)) {
                IMFMediaType_DeleteItem(outType, &MF_MT_MPEG2_PROFILE);
                hr = IMFTransform_SetOutputType(mft, 0, outType, 0);
            }
        }
    } else {
        IMFMediaType_SetUINT32(outType, &MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Main);
        hr = IMFTransform_SetOutputType(mft, 0, outType, 0);
        if (FAILED(hr)) {
            IMFMediaType_SetUINT32(outType, &MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base);
            hr = IMFTransform_SetOutputType(mft, 0, outType, 0);
        }
    }
    IMFMediaType_Release(outType);
    if (FAILED(hr)) {
        if (gpu_mgr) IMFDXGIDeviceManager_Release(gpu_mgr);
        if (capi) ICodecAPI_Release(capi);
        IMFTransform_Release(mft);
        return 0;
    }

    IMFMediaType *inType = NULL;
    MFCreateMediaType(&inType);
    IMFMediaType_SetGUID(inType, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(inType, &MF_MT_SUBTYPE, is_hdr10 ? &MFVideoFormat_P010 : &MFVideoFormat_NV12);
    IMFMediaType_SetUINT32(inType, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    IMFMediaType_SetUINT64(inType, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | (UINT64)h);
    IMFMediaType_SetUINT64(inType, &MF_MT_FRAME_RATE, ((UINT64)fps << 32) | 1ULL);
    if (is_hdr10) {
        IMFMediaType_SetUINT32(inType, &MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT2020);
        IMFMediaType_SetUINT32(inType, &MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_2084);
        IMFMediaType_SetUINT32(inType, &MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT2020_10);
        hr = IMFTransform_SetInputType(mft, 0, inType, 0);
    } else {
        IMFMediaType_SetUINT32(inType, &MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235);
        IMFMediaType_SetUINT32(inType, &MF_MT_YUV_MATRIX, (h >= 720u) ? MFVideoTransferMatrix_BT709 : MFVideoTransferMatrix_BT601);
        IMFMediaType_SetUINT32(inType, &MF_MT_VIDEO_PRIMARIES, (h >= 720u) ? MFVideoPrimaries_BT709 : MFVideoPrimaries_SMPTE170M);
        IMFMediaType_SetUINT32(inType, &MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_709);
        hr = IMFTransform_SetInputType(mft, 0, inType, 0);
        if (FAILED(hr)) {
            IMFMediaType_DeleteItem(inType, &MF_MT_VIDEO_NOMINAL_RANGE);
            IMFMediaType_DeleteItem(inType, &MF_MT_YUV_MATRIX);
            IMFMediaType_DeleteItem(inType, &MF_MT_VIDEO_PRIMARIES);
            IMFMediaType_DeleteItem(inType, &MF_MT_TRANSFER_FUNCTION);
            hr = IMFTransform_SetInputType(mft, 0, inType, 0);
        }
    }
    IMFMediaType_Release(inType);
    if (FAILED(hr)) {
        if (gpu_mgr) IMFDXGIDeviceManager_Release(gpu_mgr);
        if (capi) ICodecAPI_Release(capi);
        IMFTransform_Release(mft);
        return 0;
    }

    IMFMediaEventGenerator *evg = NULL;
    if (is_async) {
        hr = IMFTransform_QueryInterface(mft, &IID_IMFMediaEventGenerator, (void **)&evg);
        if (FAILED(hr) || !evg) {
            if (gpu_mgr) IMFDXGIDeviceManager_Release(gpu_mgr);
            if (capi) ICodecAPI_Release(capi);
            IMFTransform_Release(mft);
            return 0;
        }
    }

    MFT_OUTPUT_STREAM_INFO osi;
    memset(&osi, 0, sizeof(osi));
    IMFTransform_GetOutputStreamInfo(mft, 0, &osi);

    hr = IMFTransform_ProcessMessage(mft, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    if (FAILED(hr)) {
        if (gpu_mgr) IMFDXGIDeviceManager_Release(gpu_mgr);
        if (evg) IMFMediaEventGenerator_Release(evg);
        if (capi) ICodecAPI_Release(capi);
        IMFTransform_Release(mft);
        return 0;
    }
    IMFTransform_ProcessMessage(mft, MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);

    g_mft = mft;
    g_capi = capi;
    g_evg = evg;
    g_is_async = is_async;
    g_provides_samp = (osi.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) != 0;
    g_out_buf_min = osi.cbSize > 524288u ? osi.cbSize : 524288u;
    g_enc_w = w;
    g_enc_h = h;
    g_enc_fps = fps;
    g_enc_bitrate = bitrate;
    g_is_hevc = is_hevc;
    g_is_hdr10 = is_hdr10;
    g_frame_idx = 0;
    g_has_prev = 0;
    g_sps_pps_len = 0;
    if (gpu_attached && gpu_mgr && gpu_dev) {
        g_gpu_mgr = gpu_mgr;
        ID3D11Device_AddRef(gpu_dev);
        g_gpu_dev = gpu_dev;
        g_gpu_dev_gen = g_bd_d3d_dev_gen;
        g_gpu_enc_active = 1;
    }
    return 1;
}

static int encoder_priority(IMFActivate *act) {
    WCHAR name[256] = {0};
    UINT32 nlen = 0;
    IMFActivate_GetString(act, &MFT_FRIENDLY_NAME_Attribute, name, 256, &nlen);
    if (wcsstr(name, L"NVIDIA")) return 100;
    if (wcsstr(name, L"Intel") || wcsstr(name, L"QuickSync")) return 85;
    if (wcsstr(name, L"AMD")) return 75;
    if (wcsstr(name, L"DX12")) return 60;
    return 20; // Built-in Microsoft SW H264 Encoder MFT fallback
}

static int32_t encode_nv12_buffer_ex(
    IMFMediaBuffer *buf,
    int32_t force_key, uint32_t bitrate_bps, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags,
    DWORD pre_timeout_ms, DWORD post_timeout_ms
);

// Probes a newly activated async HW MFT with 2 frames under tight timeouts so stalling drivers (e.g. Intel QSV) fall back at init.
static int probe_async_mft(void) {
    size_t nv12_sz = (size_t)g_enc_w * (size_t)g_enc_h * 3u / 2u;
    size_t buf_sz = g_is_hdr10 ? (nv12_sz * 2u) : nv12_sz;
    size_t out_cap = g_out_buf_min > 1048576u ? (size_t)g_out_buf_min : 1048576u;
    uint8_t *out_buf = (uint8_t *)malloc(out_cap);
    if (!out_buf) return 1; // Do not reject candidate on OOM.

    int ok = 1;
    int use_gpu = (g_gpu_enc_active && g_gpu_dev) ? 1 : 0;
    for (int f = 0; f < 2; f++) {
        IMFMediaBuffer *mb = NULL;
        if (use_gpu) {
            D3D11_TEXTURE2D_DESC td;
            memset(&td, 0, sizeof(td));
            td.Width = g_enc_w;
            td.Height = g_enc_h;
            td.MipLevels = 1;
            td.ArraySize = 1;
            td.Format = g_is_hdr10 ? DXGI_FORMAT_P010 : DXGI_FORMAT_NV12;
            td.SampleDesc.Count = 1;
            td.Usage = D3D11_USAGE_DEFAULT;
            td.BindFlags = D3D11_BIND_RENDER_TARGET;
            ID3D11Texture2D *tex = NULL;
            if (SUCCEEDED(ID3D11Device_CreateTexture2D(g_gpu_dev, &td, NULL, &tex)) && tex) {
                if (SUCCEEDED(MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, (IUnknown *)tex, 0, FALSE, &mb)) && mb) {
                    IMFMediaBuffer_SetCurrentLength(mb, (DWORD)buf_sz);
                }
                ID3D11Texture2D_Release(tex);
            }
            if (!mb) use_gpu = 0;
        }
        if (!mb) {
            if (FAILED(MFCreateMemoryBuffer((DWORD)buf_sz, &mb)) || !mb) break;
            BYTE *dst = NULL;
            if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &dst, NULL, NULL)) && dst) {
                if (g_is_hdr10) {
                    memset(dst, 0, buf_sz);
                } else {
                    size_t y_sz = (size_t)g_enc_w * (size_t)g_enc_h;
                    memset(dst, 16, y_sz);
                    memset(dst + y_sz, 128, nv12_sz - y_sz);
                }
                IMFMediaBuffer_Unlock(mb);
            }
            IMFMediaBuffer_SetCurrentLength(mb, (DWORD)buf_sz);
        }

        uint32_t flags = 0;
        int32_t rc = encode_nv12_buffer_ex(mb, f == 0 ? 1 : 0, g_enc_bitrate, out_buf, out_cap, &flags, 350u, 350u);
        if (g_last_enc_timed_out) {
            ok = 0;
            break;
        }
        if (rc < 0) break; // Non-timeout error (e.g. driver rejects GPU surface input); don't ban candidate.
    }

    free(out_buf);
    if (ok) {
        g_has_prev = 0;
        g_force_next_key = 1;
        motion_reset();
    }
    return ok;
}

static int32_t init_video_mft_ex(int is_hevc, int is_hdr10, uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps, int allow_d3d) {
    w &= ~1u;
    h &= ~1u;
    if (w < 64u || h < 64u || w > 8192u || h > 8192u) return -1;
    if (fps < 5u) fps = 30u;
    if (fps > 120u) fps = 120u;
    if (bitrate_bps < 400000u) bitrate_bps = 400000u;

    if (allow_d3d && g_mft && g_is_hevc == is_hevc && g_is_hdr10 == is_hdr10 && g_enc_w == w && g_enc_h == h && g_enc_fps == fps
        && !mft_is_stalled(g_active_mft_name)) {
        if (g_capi && g_enc_bitrate != bitrate_bps) {
            capi_set_bitrate(g_capi, bitrate_bps);
            g_enc_bitrate = bitrate_bps;
        }
        return 0;
    }

    release_mft_only();

    if (!g_mf_started) {
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (FAILED(MFStartup(MF_VERSION, MFSTARTUP_LITE))) return -2;
        g_mf_started = 1;
    }

    MFT_REGISTER_TYPE_INFO outInfo = { MFMediaType_Video, is_hevc ? MFVideoFormat_HEVC : MFVideoFormat_H264 };
    UINT32 flags = is_hevc
        ? (MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER)
        : (MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER);
    IMFActivate **acts = NULL;
    UINT32 count = 0;
    HRESULT hr = MFTEnumEx(MFT_CATEGORY_VIDEO_ENCODER, flags, NULL, &outInfo, &acts, &count);
    if (FAILED(hr) || !acts || count == 0) return -4;

    UINT64 dev_luid = 0;
    int has_dev_luid = allow_d3d && get_gpu_dev_luid(bd_win_dxgi_get_device(), &dev_luid);

    // Sort candidate indices by priority: matching-adapter HW > NVIDIA NVENC > Intel QSV > AMD AMF > DX12 > SW MFT.
    UINT32 order[32];
    int prio[32];
    UINT32 n = count > 32u ? 32u : count;
    for (UINT32 i = 0; i < n; i++) {
        order[i] = i;
        prio[i] = encoder_priority(acts[i]);
        if (has_dev_luid && prio[i] >= 60) {
            UINT64 mft_luid = 0;
            if (SUCCEEDED(IMFActivate_GetUINT64(acts[i], &H264_MFT_ENUM_ADAPTER_LUID, &mft_luid)) && mft_luid == dev_luid) {
                prio[i] += 200;
            }
        }
    }
    for (UINT32 i = 0; i < n; i++) {
        for (UINT32 j = i + 1; j < n; j++) {
            if (prio[j] > prio[i]) {
                int tp = prio[i]; prio[i] = prio[j]; prio[j] = tp;
                UINT32 to = order[i]; order[i] = order[j]; order[j] = to;
            }
        }
    }

    int ok = 0;
    for (UINT32 i = 0; i < n; i++) {
        WCHAR cname[256] = {0};
        UINT32 nlen = 0;
        IMFActivate_GetString(acts[order[i]], &MFT_FRIENDLY_NAME_Attribute, cname, 256, &nlen);
        if (mft_is_stalled(cname)) continue;
        int is_hw = (prio[i] >= 60);
        if (try_activate_mft(acts[order[i]], allow_d3d && is_hw, is_hevc, is_hdr10, w, h, fps, bitrate_bps)) {
            wcsncpy(g_active_mft_name, cname, 255);
            g_active_mft_name[255] = 0;
            if (g_is_async && is_hw && !probe_async_mft()) {
                mft_record_stalled(cname);
                fprintf(stderr, "[blooddesk-mf] Skipping stalled async MFT '%ls' (timed out during warm-up probe)\n", cname);
                release_mft_only();
                continue;
            }
            ok = 1;
            break;
        }
    }
    for (UINT32 i = 0; i < count; i++) IMFActivate_Release(acts[i]);
    CoTaskMemFree(acts);
    return ok ? 0 : -5;
}

static int32_t init_video_mft(int is_hevc, int is_hdr10, uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) {
    return init_video_mft_ex(is_hevc, is_hdr10, w, h, fps, bitrate_bps, 1);
}

// Initializes (or re-initializes on resolution/codec change) the hardware/software H.264 MFT encoder.
int32_t bd_h264_init(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) {
    return init_video_mft(0, 0, w, h, fps, bitrate_bps);
}

// Initializes the hardware H.265/HEVC Main 8-bit SDR MFT encoder (NVENC / QuickSync / AMF).
int32_t bd_hevc_init(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) {
    return init_video_mft(1, 0, w, h, fps, bitrate_bps);
}

// Initializes the hardware H.265/HEVC Main10 10-bit HDR10 (P010 / BT.2020 / PQ ST 2084) MFT encoder.
int32_t bd_hevc_init_hdr(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) {
    return init_video_mft(1, 1, w, h, fps, bitrate_bps);
}

// Fast Annex-B NAL scanner using SIMD memchr + early-exit on VCL slices (scans ~16 B instead of 100 KB on P-frames!).
static size_t find_start_code(const uint8_t *buf, size_t len, size_t from, size_t *out_sc_len) {
    size_t pos = from;
    while (pos + 3 < len) {
        const uint8_t *z = (const uint8_t *)memchr(buf + pos, 0, len - pos - 2);
        if (!z) return len;
        size_t p = (size_t)(z - buf);
        if (p + 3 < len && buf[p + 1] == 0) {
            if (buf[p + 2] == 1) { *out_sc_len = 3; return p; }
            if (buf[p + 2] == 0 && p + 4 < len && buf[p + 3] == 1) { *out_sc_len = 4; return p; }
        }
        pos = p + 1;
    }
    return len;
}

static void inspect_nals(const uint8_t *buf, size_t len, int *has_sps_pps, int *has_idr) {
    *has_sps_pps = 0;
    *has_idr = 0;
    size_t vps_start = 0, vps_end = 0;
    size_t sps_start = 0, sps_end = 0;
    size_t pps_start = 0, pps_end = 0;

    size_t sc_len = 0;
    size_t i = find_start_code(buf, len, 0, &sc_len);
    while (i + sc_len < len) {
        uint8_t hdr = buf[i + sc_len];
        if (g_is_hevc) {
            uint8_t ntype = (hdr >> 1) & 0x3Fu;
            if (ntype == 19 || ntype == 20 || ntype == 21) { *has_idr = 1; break; }
            if (ntype <= 9) break; // Non-IDR VCL slice: SPS/PPS always precede first VCL NAL per H.265.
            size_t next_sc = 0;
            size_t next = find_start_code(buf, len, i + sc_len + 1, &next_sc);
            if (ntype == 32) { vps_start = i; vps_end = next; }
            else if (ntype == 33) { sps_start = i; sps_end = next; }
            else if (ntype == 34) { pps_start = i; pps_end = next; }
            i = next;
            sc_len = next_sc;
        } else {
            uint8_t ntype = hdr & 0x1Fu;
            if (ntype == 5) { *has_idr = 1; break; }
            if (ntype == 1) break; // Non-IDR P-slice: SPS/PPS always precede first VCL NAL per H.264.
            size_t next_sc = 0;
            size_t next = find_start_code(buf, len, i + sc_len + 1, &next_sc);
            if (ntype == 7) { sps_start = i; sps_end = next; }
            else if (ntype == 8) { pps_start = i; pps_end = next; }
            i = next;
            sc_len = next_sc;
        }
    }

    if (g_is_hevc) {
        if (vps_end > vps_start && sps_end > sps_start && pps_end > pps_start) {
            *has_sps_pps = 1;
            size_t vlen = vps_end - vps_start;
            size_t slen = sps_end - sps_start;
            size_t plen = pps_end - pps_start;
            if (vlen + slen + plen <= sizeof(g_sps_pps)) {
                memcpy(g_sps_pps, buf + vps_start, vlen);
                memcpy(g_sps_pps + vlen, buf + sps_start, slen);
                memcpy(g_sps_pps + vlen + slen, buf + pps_start, plen);
                g_sps_pps_len = vlen + slen + plen;
            }
        }
    } else if (sps_end > sps_start && pps_end > pps_start) {
        *has_sps_pps = 1;
        size_t slen = sps_end - sps_start;
        size_t plen = pps_end - pps_start;
        if (slen + plen <= sizeof(g_sps_pps)) {
            memcpy(g_sps_pps, buf + sps_start, slen);
            memcpy(g_sps_pps + slen, buf + pps_start, plen);
            g_sps_pps_len = slen + plen;
        }
    }
}

static int32_t copy_sample_to_out(IMFSample *samp, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags) {
    IMFMediaBuffer *mb = NULL;
    if (FAILED(IMFSample_ConvertToContiguousBuffer(samp, &mb)) || !mb) return -1;
    BYTE *p = NULL;
    DWORD len = 0;
    if (FAILED(IMFMediaBuffer_Lock(mb, &p, NULL, &len)) || !p) {
        IMFMediaBuffer_Release(mb);
        return -1;
    }

    int has_sps = 0, has_idr = 0;
    inspect_nals(p, (size_t)len, &has_sps, &has_idr);

    size_t prefix = (has_idr && !has_sps && g_sps_pps_len > 0) ? g_sps_pps_len : 0;
    int32_t res = -2;
    if (prefix + (size_t)len <= out_cap) {
        if (prefix > 0) memcpy(out_buf, g_sps_pps, prefix);
        memcpy(out_buf + prefix, p, (size_t)len);
        res = (int32_t)(prefix + (size_t)len);
        if (out_flags) *out_flags = has_idr ? 1u : 0u;
    }
    IMFMediaBuffer_Unlock(mb);
    IMFMediaBuffer_Release(mb);
    return res;
}

// Encodes an RGBA framebuffer into Annex-B H.264 bytes in `out_buf`.
// Returns: >0 bytes written, 0 if identical frame (skip transmit), <0 on error.
// `out_flags[0]` receives bit0 = 1 if keyframe (IDR+SPS+PPS), 0 if P-frame.
static void nv12_to_p010(const uint8_t *nv12, uint16_t *p010, size_t n_samples);

int32_t bd_h264_encode_rgba(
    const uint8_t *rgba,
    uint32_t src_w,
    uint32_t src_h,
    int32_t force_key,
    uint32_t bitrate_bps,
    uint8_t *out_buf,
    size_t out_cap,
    uint32_t *out_flags
) {
    if (!g_mft || !rgba || !out_buf || out_cap < 1024u || src_w < 2u || src_h < 2u) return -1;
    if (out_flags) *out_flags = 0;

    // Ultra-fast idle skip when live DXGI capture confirms neither desktop pixels nor cursor changed!
    ULONGLONG now_ms = GetTickCount64();
    if (!force_key && g_has_prev && g_bd_win_frame_gen != 0 && g_bd_win_frame_gen == g_last_win_gen
        && rgba == g_last_rgba_ptr && src_w == g_last_src_w && src_h == g_last_src_h) {
        if (!motion_settle_due_on_idle(now_ms)) return 0;
        force_key = 1;
    }

    size_t nv12_sz = (size_t)g_enc_w * (size_t)g_enc_h * 3u / 2u;
    if (nv12_sz > g_nv12_cap || nv12_sz > g_nv12_prev_cap || !g_nv12_cur || !g_nv12_prev) {
        uint8_t *c = (nv12_sz > g_nv12_cap || !g_nv12_cur) ? (uint8_t *)realloc(g_nv12_cur, nv12_sz) : g_nv12_cur;
        if (c) { g_nv12_cur = c; if (nv12_sz > g_nv12_cap) g_nv12_cap = nv12_sz; }
        uint8_t *p = (nv12_sz > g_nv12_prev_cap || !g_nv12_prev) ? (uint8_t *)realloc(g_nv12_prev, nv12_sz) : g_nv12_prev;
        if (p) {
            g_nv12_prev = p;
            if (nv12_sz > g_nv12_prev_cap) { g_nv12_prev_cap = nv12_sz; g_has_prev = 0; }
        }
        if (!c || !p) return -3;
    }
    rgba_to_nv12(rgba, src_w, src_h, g_nv12_cur, g_enc_w, g_enc_h);

    if (!force_key && g_has_prev && g_nv12_prev_cap >= nv12_sz && memcmp(g_nv12_cur, g_nv12_prev, nv12_sz) == 0) {
        g_last_win_gen = g_bd_win_frame_gen;
        g_last_rgba_ptr = rgba;
        g_last_src_w = src_w;
        g_last_src_h = src_h;
        if (!motion_settle_due_on_idle(now_ms)) return 0;
        force_key = 1;
    }

    if (g_capi) {
        if (bitrate_bps >= 400000u && bitrate_bps != g_enc_bitrate) {
            capi_set_bitrate(g_capi, bitrate_bps);
            g_enc_bitrate = bitrate_bps;
        }
    }

    g_last_enc_timed_out = 0;
    int32_t produced = 0;

    if (g_is_async && g_evg) {
        // Wait for METransformNeedInput, draining any stray output first.
        int got_need = 0;
        for (int tries = 0; tries < 16; tries++) {
            IMFMediaEvent *ev = NULL;
            HRESULT hr = mft_get_event_timeout(g_evg, 1000u, &ev);
            if (FAILED(hr) || !ev) {
                if (hr == HRESULT_FROM_WIN32(ERROR_TIMEOUT)) {
                    g_last_enc_timed_out = 1;
                    mft_record_stalled(g_active_mft_name);
                }
                return -2;
            }
            MediaEventType met = 0;
            IMFMediaEvent_GetType(ev, &met);
            IMFMediaEvent_Release(ev);
            if (met == METransformNeedInput) { got_need = 1; break; }
            if (met == METransformHaveOutput) {
                MFT_OUTPUT_DATA_BUFFER ob = {0};
                DWORD st = 0;
                if (SUCCEEDED(IMFTransform_ProcessOutput(g_mft, 0, 1, &ob, &st)) && ob.pSample) {
                    if (produced == 0) {
                        produced = copy_sample_to_out(ob.pSample, out_buf, out_cap, out_flags);
                    }
                    IMFSample_Release(ob.pSample);
                }
                if (ob.pEvents) IMFCollection_Release(ob.pEvents);
                if (produced > 0) {
                    motion_note_encoded(produced, out_flags ? *out_flags : 0u, now_ms);
                    return produced;
                }
            }
        }
        if (!got_need) {
            g_last_enc_timed_out = 1;
            mft_record_stalled(g_active_mft_name);
            return -2;
        }
    }

    int want_key = (force_key || g_force_next_key);
    if (g_capi && want_key) {
        VARIANT vk; vk.vt = VT_UI4; vk.ulVal = 1;
        ICodecAPI_SetValue(g_capi, &CODECAPI_AVEncVideoForceKeyFrame, &vk);
    }

    size_t in_sz = g_is_hdr10 ? (nv12_sz * 2u) : nv12_sz;
    IMFSample *sample = NULL;
    IMFMediaBuffer *buf = NULL;
    if (FAILED(MFCreateSample(&sample)) || !sample || FAILED(MFCreateMemoryBuffer((DWORD)in_sz, &buf)) || !buf) {
        if (buf) IMFMediaBuffer_Release(buf);
        if (sample) IMFSample_Release(sample);
        return -3;
    }
    BYTE *dst = NULL;
    if (FAILED(IMFMediaBuffer_Lock(buf, &dst, NULL, NULL)) || !dst) {
        IMFMediaBuffer_Release(buf);
        IMFSample_Release(sample);
        return -3;
    }
    if (g_is_hdr10) {
        nv12_to_p010(g_nv12_cur, (uint16_t *)dst, nv12_sz);
    } else {
        memcpy(dst, g_nv12_cur, nv12_sz);
    }
    IMFMediaBuffer_Unlock(buf);
    IMFMediaBuffer_SetCurrentLength(buf, (DWORD)in_sz);
    IMFSample_AddBuffer(sample, buf);
    LONGLONG dur = 10000000LL / (LONGLONG)g_enc_fps;
    IMFSample_SetSampleTime(sample, (LONGLONG)g_frame_idx * dur);
    IMFSample_SetSampleDuration(sample, dur);
    g_frame_idx++;

    HRESULT hr = IMFTransform_ProcessInput(g_mft, 0, sample, 0);
    IMFMediaBuffer_Release(buf);
    IMFSample_Release(sample);
    if (FAILED(hr)) return -4;
    if (want_key) g_force_next_key = 0;

    memcpy(g_nv12_prev, g_nv12_cur, nv12_sz);
    g_has_prev = 1;
    g_last_win_gen = g_bd_win_frame_gen;
    g_last_rgba_ptr = rgba;
    g_last_src_w = src_w;
    g_last_src_h = src_h;

    if (g_is_async && g_evg) {
        for (int tries = 0; tries < 8; tries++) {
            IMFMediaEvent *ev = NULL;
            hr = mft_get_event_timeout(g_evg, 500u, &ev);
            if (FAILED(hr) || !ev) {
                if (hr == HRESULT_FROM_WIN32(ERROR_TIMEOUT)) {
                    g_last_enc_timed_out = 1;
                    mft_record_stalled(g_active_mft_name);
                    return -2;
                }
                break;
            }
            MediaEventType met = 0;
            IMFMediaEvent_GetType(ev, &met);
            IMFMediaEvent_Release(ev);
            if (met == METransformHaveOutput) {
                MFT_OUTPUT_DATA_BUFFER ob = {0};
                DWORD st = 0;
                hr = IMFTransform_ProcessOutput(g_mft, 0, 1, &ob, &st);
                if (SUCCEEDED(hr) && ob.pSample) {
                    produced = copy_sample_to_out(ob.pSample, out_buf, out_cap, out_flags);
                    IMFSample_Release(ob.pSample);
                }
                if (ob.pEvents) IMFCollection_Release(ob.pEvents);
                break;
            }
            if (met == METransformNeedInput) break;
        }
    } else {
        MFT_OUTPUT_DATA_BUFFER ob = {0};
        IMFSample *osamp = NULL;
        IMFMediaBuffer *obuf = NULL;
        if (!g_provides_samp) {
            if (FAILED(MFCreateSample(&osamp)) || !osamp || FAILED(MFCreateMemoryBuffer(g_out_buf_min, &obuf)) || !obuf) {
                if (obuf) IMFMediaBuffer_Release(obuf);
                if (osamp) IMFSample_Release(osamp);
                return -3;
            }
            IMFSample_AddBuffer(osamp, obuf);
            ob.pSample = osamp;
        }
        DWORD st = 0;
        hr = IMFTransform_ProcessOutput(g_mft, 0, 1, &ob, &st);
        if (SUCCEEDED(hr) && ob.pSample) {
            produced = copy_sample_to_out(ob.pSample, out_buf, out_cap, out_flags);
            if (g_provides_samp) IMFSample_Release(ob.pSample);
        }
        if (obuf) IMFMediaBuffer_Release(obuf);
        if (osamp) IMFSample_Release(osamp);
        if (ob.pEvents) IMFCollection_Release(ob.pEvents);
    }

    if (produced > 0) motion_note_encoded(produced, out_flags ? *out_flags : 0u, now_ms);
    return produced;
}

// 1-pass direct BGRA -> NV12 converter (SSE2 + 4-core Win32 parallel strips -> ~1 ms at 3440x1440 even under -Oz!).
#ifdef BD_HAVE_SSE2
static inline __m128i sse2_extract_chan_u16(__m128i lo4, __m128i hi4, int shift) {
    __m128i mask = _mm_set1_epi32(0xFF);
    __m128i a = _mm_and_si128(_mm_srli_epi32(lo4, shift), mask);
    __m128i b = _mm_and_si128(_mm_srli_epi32(hi4, shift), mask);
    return _mm_packs_epi32(a, b);
}

static inline __m128i sse2_pair_sum_4(__m128i v8) {
    // v8 holds 8 u16 values [a0,a1, a2,a3, a4,a5, a6,a7] -> returns 4 u16 sums [a0+a1, a2+a3, a4+a5, a6+a7] in low 4 lanes
    __m128i even = _mm_and_si128(v8, _mm_set1_epi32(0x0000FFFF));
    __m128i odd  = _mm_srli_epi32(v8, 16);
    __m128i sum4 = _mm_add_epi32(even, odd);
    return _mm_packs_epi32(sum4, sum4);
}

static void bgra_to_nv12_same_strip(
    const uint8_t *restrict bgra, uint32_t pitch,
    uint8_t *restrict y_plane, uint8_t *restrict uv_plane,
    uint32_t dw, uint32_t y_start, uint32_t y_end, int bt709
) {
    const __m128i c66  = _mm_set1_epi16(bt709 ? 47 : 66);
    const __m128i c129 = _mm_set1_epi16(bt709 ? 157 : 129);
    const __m128i c25  = _mm_set1_epi16(bt709 ? 16 : 25);
    const __m128i cm38 = _mm_set1_epi16(bt709 ? -26 : -38);
    const __m128i cm74 = _mm_set1_epi16(bt709 ? -87 : -74);
    const __m128i c112 = _mm_set1_epi16(112);
    const __m128i cm94 = _mm_set1_epi16(bt709 ? -102 : -94);
    const __m128i cm18 = _mm_set1_epi16(bt709 ? -10 : -18);
    const __m128i c128 = _mm_set1_epi16(128);
    const __m128i c16  = _mm_set1_epi16(16);
    const __m128i c2   = _mm_set1_epi16(2);

    uint32_t w8 = dw & ~7u;
    for (uint32_t y = y_start; y < y_end; y += 2) {
        const uint8_t *r0 = bgra + (size_t)y * pitch;
        const uint8_t *r1 = r0 + pitch;
        uint8_t *dy0 = y_plane + (size_t)y * (size_t)dw;
        uint8_t *dy1 = dy0 + dw;
        uint8_t *duv = uv_plane + (size_t)(y >> 1) * (size_t)dw;
        uint32_t x = 0;
        for (; x < w8; x += 8) {
            __m128i p0a = _mm_loadu_si128((const __m128i *)(r0 + (size_t)x * 4u));
            __m128i p0b = _mm_loadu_si128((const __m128i *)(r0 + (size_t)(x + 4u) * 4u));
            __m128i p1a = _mm_loadu_si128((const __m128i *)(r1 + (size_t)x * 4u));
            __m128i p1b = _mm_loadu_si128((const __m128i *)(r1 + (size_t)(x + 4u) * 4u));

            __m128i b0 = sse2_extract_chan_u16(p0a, p0b, 0);
            __m128i g0 = sse2_extract_chan_u16(p0a, p0b, 8);
            __m128i r0v = sse2_extract_chan_u16(p0a, p0b, 16);

            __m128i y0 = _mm_add_epi16(_mm_mullo_epi16(c66, r0v), _mm_mullo_epi16(c129, g0));
            y0 = _mm_add_epi16(y0, _mm_mullo_epi16(c25, b0));
            y0 = _mm_add_epi16(_mm_srli_epi16(_mm_add_epi16(y0, c128), 8), c16);
            _mm_storel_epi64((__m128i *)(dy0 + x), _mm_packus_epi16(y0, y0));

            __m128i b1 = sse2_extract_chan_u16(p1a, p1b, 0);
            __m128i g1 = sse2_extract_chan_u16(p1a, p1b, 8);
            __m128i r1v = sse2_extract_chan_u16(p1a, p1b, 16);

            __m128i y1 = _mm_add_epi16(_mm_mullo_epi16(c66, r1v), _mm_mullo_epi16(c129, g1));
            y1 = _mm_add_epi16(y1, _mm_mullo_epi16(c25, b1));
            y1 = _mm_add_epi16(_mm_srli_epi16(_mm_add_epi16(y1, c128), 8), c16);
            _mm_storel_epi64((__m128i *)(dy1 + x), _mm_packus_epi16(y1, y1));

            // 2x2 chroma averages for 4 UV pairs
            __m128i cr = _mm_srli_epi16(_mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(r0v, r1v)), c2), 2);
            __m128i cg = _mm_srli_epi16(_mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(g0, g1)), c2), 2);
            __m128i cb = _mm_srli_epi16(_mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(b0, b1)), c2), 2);

            __m128i uv_u = _mm_add_epi16(_mm_mullo_epi16(cm38, cr), _mm_mullo_epi16(cm74, cg));
            uv_u = _mm_add_epi16(uv_u, _mm_mullo_epi16(c112, cb));
            uv_u = _mm_add_epi16(_mm_srai_epi16(_mm_add_epi16(uv_u, c128), 8), c128);

            __m128i uv_v = _mm_add_epi16(_mm_mullo_epi16(c112, cr), _mm_mullo_epi16(cm94, cg));
            uv_v = _mm_add_epi16(uv_v, _mm_mullo_epi16(cm18, cb));
            uv_v = _mm_add_epi16(_mm_srai_epi16(_mm_add_epi16(uv_v, c128), 8), c128);

            __m128i u8 = _mm_packus_epi16(uv_u, uv_u);
            __m128i v8 = _mm_packus_epi16(uv_v, uv_v);
            _mm_storel_epi64((__m128i *)(duv + x), _mm_unpacklo_epi8(u8, v8));
        }
        for (; x < dw; x += 2) {
            const uint8_t *p00 = r0 + (size_t)x * 4u;
            const uint8_t *p01 = p00 + 4;
            const uint8_t *p10 = r1 + (size_t)x * 4u;
            const uint8_t *p11 = p10 + 4;
            dy0[x]     = rgb_to_y(p00[2], p00[1], p00[0], bt709);
            dy0[x + 1] = rgb_to_y(p01[2], p01[1], p01[0], bt709);
            dy1[x]     = rgb_to_y(p10[2], p10[1], p10[0], bt709);
            dy1[x + 1] = rgb_to_y(p11[2], p11[1], p11[0], bt709);
            int cr = (p00[2] + p01[2] + p10[2] + p11[2] + 2) >> 2;
            int cg = (p00[1] + p01[1] + p10[1] + p11[1] + 2) >> 2;
            int cb = (p00[0] + p01[0] + p10[0] + p11[0] + 2) >> 2;
            duv[x]     = rgb_to_u(cr, cg, cb, bt709);
            duv[x + 1] = rgb_to_v(cr, cg, cb, bt709);
        }
    }
}

typedef struct {
    const uint8_t *bgra;
    uint32_t pitch;
    uint8_t *y_plane;
    uint8_t *uv_plane;
    uint32_t dw;
    uint32_t y0;
    uint32_t y1;
    int half_scale;
    int bt709;
} StripJob;

static void bgra_to_nv12_half_strip(
    const uint8_t *restrict bgra, uint32_t pitch,
    uint8_t *restrict y_plane, uint8_t *restrict uv_plane,
    uint32_t dw, uint32_t y_start, uint32_t y_end, int bt709
) {
    const __m128i c66  = _mm_set1_epi16(bt709 ? 47 : 66);
    const __m128i c129 = _mm_set1_epi16(bt709 ? 157 : 129);
    const __m128i c25  = _mm_set1_epi16(bt709 ? 16 : 25);
    const __m128i cm38 = _mm_set1_epi16(bt709 ? -26 : -38);
    const __m128i cm74 = _mm_set1_epi16(bt709 ? -87 : -74);
    const __m128i c112 = _mm_set1_epi16(112);
    const __m128i cm94 = _mm_set1_epi16(bt709 ? -102 : -94);
    const __m128i cm18 = _mm_set1_epi16(bt709 ? -10 : -18);
    const __m128i c128 = _mm_set1_epi16(128);
    const __m128i c16  = _mm_set1_epi16(16);
    const __m128i c2   = _mm_set1_epi16(2);

    uint32_t w4 = dw & ~3u;
    for (uint32_t y = y_start; y < y_end; y += 2) {
        const uint8_t *s0 = bgra + (size_t)(y * 2u) * pitch;
        const uint8_t *s1 = s0 + pitch;
        const uint8_t *s2 = s1 + pitch;
        const uint8_t *s3 = s2 + pitch;
        uint8_t *dy0 = y_plane + (size_t)y * (size_t)dw;
        uint8_t *dy1 = dy0 + dw;
        uint8_t *duv = uv_plane + (size_t)(y >> 1) * (size_t)dw;
        uint32_t x = 0;
        for (; x < w4; x += 4) {
            size_t ox = (size_t)(x * 2u) * 4u;
            __m128i a0 = _mm_loadu_si128((const __m128i *)(s0 + ox));
            __m128i a1 = _mm_loadu_si128((const __m128i *)(s0 + ox + 16u));
            __m128i b0 = _mm_loadu_si128((const __m128i *)(s1 + ox));
            __m128i b1 = _mm_loadu_si128((const __m128i *)(s1 + ox + 16u));

            __m128i ab_b = _mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(sse2_extract_chan_u16(a0, a1, 0), sse2_extract_chan_u16(b0, b1, 0))), c2);
            __m128i ab_g = _mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(sse2_extract_chan_u16(a0, a1, 8), sse2_extract_chan_u16(b0, b1, 8))), c2);
            __m128i ab_r = _mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(sse2_extract_chan_u16(a0, a1, 16), sse2_extract_chan_u16(b0, b1, 16))), c2);
            __m128i r0v = _mm_srli_epi16(ab_r, 2);
            __m128i g0v = _mm_srli_epi16(ab_g, 2);
            __m128i b0v = _mm_srli_epi16(ab_b, 2);

            __m128i c0 = _mm_loadu_si128((const __m128i *)(s2 + ox));
            __m128i c1 = _mm_loadu_si128((const __m128i *)(s2 + ox + 16u));
            __m128i d0 = _mm_loadu_si128((const __m128i *)(s3 + ox));
            __m128i d1 = _mm_loadu_si128((const __m128i *)(s3 + ox + 16u));

            __m128i cd_b = _mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(sse2_extract_chan_u16(c0, c1, 0), sse2_extract_chan_u16(d0, d1, 0))), c2);
            __m128i cd_g = _mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(sse2_extract_chan_u16(c0, c1, 8), sse2_extract_chan_u16(d0, d1, 8))), c2);
            __m128i cd_r = _mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(sse2_extract_chan_u16(c0, c1, 16), sse2_extract_chan_u16(d0, d1, 16))), c2);
            __m128i r1v = _mm_srli_epi16(cd_r, 2);
            __m128i g1v = _mm_srli_epi16(cd_g, 2);
            __m128i b1v = _mm_srli_epi16(cd_b, 2);

            __m128i y0 = _mm_add_epi16(_mm_mullo_epi16(c66, r0v), _mm_mullo_epi16(c129, g0v));
            y0 = _mm_add_epi16(_mm_srli_epi16(_mm_add_epi16(_mm_add_epi16(y0, _mm_mullo_epi16(c25, b0v)), c128), 8), c16);
            __m128i y0_8 = _mm_packus_epi16(y0, y0);
            uint32_t out_y0;
            _mm_store_ss((float *)&out_y0, _mm_castsi128_ps(y0_8));
            memcpy(dy0 + x, &out_y0, 4u);

            __m128i y1 = _mm_add_epi16(_mm_mullo_epi16(c66, r1v), _mm_mullo_epi16(c129, g1v));
            y1 = _mm_add_epi16(_mm_srli_epi16(_mm_add_epi16(_mm_add_epi16(y1, _mm_mullo_epi16(c25, b1v)), c128), 8), c16);
            __m128i y1_8 = _mm_packus_epi16(y1, y1);
            uint32_t out_y1;
            _mm_store_ss((float *)&out_y1, _mm_castsi128_ps(y1_8));
            memcpy(dy1 + x, &out_y1, 4u);

            __m128i cr = _mm_srli_epi16(_mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(r0v, r1v)), c2), 2);
            __m128i cg = _mm_srli_epi16(_mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(g0v, g1v)), c2), 2);
            __m128i cb = _mm_srli_epi16(_mm_add_epi16(sse2_pair_sum_4(_mm_add_epi16(b0v, b1v)), c2), 2);

            __m128i uv_u = _mm_add_epi16(_mm_mullo_epi16(cm38, cr), _mm_mullo_epi16(cm74, cg));
            uv_u = _mm_add_epi16(_mm_srai_epi16(_mm_add_epi16(_mm_add_epi16(uv_u, _mm_mullo_epi16(c112, cb)), c128), 8), c128);
            __m128i uv_v = _mm_add_epi16(_mm_mullo_epi16(c112, cr), _mm_mullo_epi16(cm94, cg));
            uv_v = _mm_add_epi16(_mm_srai_epi16(_mm_add_epi16(_mm_add_epi16(uv_v, _mm_mullo_epi16(cm18, cb)), c128), 8), c128);
            __m128i uv = _mm_unpacklo_epi8(_mm_packus_epi16(uv_u, uv_u), _mm_packus_epi16(uv_v, uv_v));
            uint32_t out_uv;
            _mm_store_ss((float *)&out_uv, _mm_castsi128_ps(uv));
            memcpy(duv + x, &out_uv, 4u);
        }
        for (; x < dw; x += 2) {
            size_t ox0 = (size_t)(x * 2u) * 4u;
            size_t ox1 = ox0 + 8u;
            int b00 = (s0[ox0] + s0[ox0 + 4] + s1[ox0] + s1[ox0 + 4] + 2) >> 2;
            int g00 = (s0[ox0 + 1] + s0[ox0 + 5] + s1[ox0 + 1] + s1[ox0 + 5] + 2) >> 2;
            int r00 = (s0[ox0 + 2] + s0[ox0 + 6] + s1[ox0 + 2] + s1[ox0 + 6] + 2) >> 2;
            int b01 = (s0[ox1] + s0[ox1 + 4] + s1[ox1] + s1[ox1 + 4] + 2) >> 2;
            int g01 = (s0[ox1 + 1] + s0[ox1 + 5] + s1[ox1 + 1] + s1[ox1 + 5] + 2) >> 2;
            int r01 = (s0[ox1 + 2] + s0[ox1 + 6] + s1[ox1 + 2] + s1[ox1 + 6] + 2) >> 2;
            int b10 = (s2[ox0] + s2[ox0 + 4] + s3[ox0] + s3[ox0 + 4] + 2) >> 2;
            int g10 = (s2[ox0 + 1] + s2[ox0 + 5] + s3[ox0 + 1] + s3[ox0 + 5] + 2) >> 2;
            int r10 = (s2[ox0 + 2] + s2[ox0 + 6] + s3[ox0 + 2] + s3[ox0 + 6] + 2) >> 2;
            int b11 = (s2[ox1] + s2[ox1 + 4] + s3[ox1] + s3[ox1 + 4] + 2) >> 2;
            int g11 = (s2[ox1 + 1] + s2[ox1 + 5] + s3[ox1 + 1] + s3[ox1 + 5] + 2) >> 2;
            int r11 = (s2[ox1 + 2] + s2[ox1 + 6] + s3[ox1 + 2] + s3[ox1 + 6] + 2) >> 2;
            dy0[x] = rgb_to_y(r00, g00, b00, bt709);
            dy0[x + 1] = rgb_to_y(r01, g01, b01, bt709);
            dy1[x] = rgb_to_y(r10, g10, b10, bt709);
            dy1[x + 1] = rgb_to_y(r11, g11, b11, bt709);
            int cr = (r00 + r01 + r10 + r11 + 2) >> 2;
            int cg = (g00 + g01 + g10 + g11 + 2) >> 2;
            int cb = (b00 + b01 + b10 + b11 + 2) >> 2;
            duv[x] = rgb_to_u(cr, cg, cb, bt709);
            duv[x + 1] = rgb_to_v(cr, cg, cb, bt709);
        }
    }
}

// Persistent 3-worker pool avoids 180-360 OS CreateThread/CloseHandle syscalls/sec during 60-120 FPS capture.
static HANDLE   g_pool_threads[3] = { NULL, NULL, NULL };
static HANDLE   g_pool_start[3]   = { NULL, NULL, NULL };
static HANDLE   g_pool_done[3]    = { NULL, NULL, NULL };
static StripJob g_pool_jobs[3];
static volatile LONG g_pool_quit  = 0;
static int      g_pool_ready      = 0;

static DWORD WINAPI strip_worker_proc(LPVOID param) {
    int idx = (int)(uintptr_t)param;
    for (;;) {
        WaitForSingleObject(g_pool_start[idx], INFINITE);
        if (InterlockedCompareExchange(&g_pool_quit, 0, 0) != 0) break;
        StripJob *j = &g_pool_jobs[idx];
        if (j->half_scale) {
            bgra_to_nv12_half_strip(j->bgra, j->pitch, j->y_plane, j->uv_plane, j->dw, j->y0, j->y1, j->bt709);
        } else {
            bgra_to_nv12_same_strip(j->bgra, j->pitch, j->y_plane, j->uv_plane, j->dw, j->y0, j->y1, j->bt709);
        }
        SetEvent(g_pool_done[idx]);
    }
    return 0;
}

static void strip_pool_init(void) {
    if (g_pool_ready) return;
    InterlockedExchange(&g_pool_quit, 0);
    int ok = 1;
    for (int i = 0; i < 3; i++) {
        g_pool_start[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
        g_pool_done[i]  = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (!g_pool_start[i] || !g_pool_done[i]) { ok = 0; break; }
        g_pool_threads[i] = CreateThread(NULL, 0, strip_worker_proc, (LPVOID)(uintptr_t)i, 0, NULL);
        if (!g_pool_threads[i]) { ok = 0; break; }
    }
    if (!ok) {
        strip_pool_shutdown();
        return;
    }
    g_pool_ready = 1;
}

static void strip_pool_shutdown(void) {
    InterlockedExchange(&g_pool_quit, 1);
    for (int i = 0; i < 3; i++) {
        if (g_pool_start[i]) SetEvent(g_pool_start[i]);
    }
    for (int i = 0; i < 3; i++) {
        if (g_pool_threads[i]) {
            WaitForSingleObject(g_pool_threads[i], 2000);
            CloseHandle(g_pool_threads[i]);
            g_pool_threads[i] = NULL;
        }
        if (g_pool_start[i]) { CloseHandle(g_pool_start[i]); g_pool_start[i] = NULL; }
        if (g_pool_done[i])  { CloseHandle(g_pool_done[i]);  g_pool_done[i]  = NULL; }
    }
    g_pool_ready = 0;
}

static void strip_pool_dispatch(
    const uint8_t *bgra, uint32_t pitch,
    uint8_t *y_plane, uint8_t *uv_plane,
    uint32_t dw, uint32_t dh, int half_scale, int bt709
) {
    strip_pool_init();
    uint32_t q1 = (dh / 4u) & ~1u;
    uint32_t q2 = (dh / 2u) & ~1u;
    uint32_t q3 = ((dh * 3u) / 4u) & ~1u;
    if (g_pool_ready) {
        uint32_t starts[3] = { q1, q2, q3 };
        uint32_t ends[3]   = { q2, q3, dh };
        for (int i = 0; i < 3; i++) {
            g_pool_jobs[i].bgra = bgra;
            g_pool_jobs[i].pitch = pitch;
            g_pool_jobs[i].y_plane = y_plane;
            g_pool_jobs[i].uv_plane = uv_plane;
            g_pool_jobs[i].dw = dw;
            g_pool_jobs[i].y0 = starts[i];
            g_pool_jobs[i].y1 = ends[i];
            g_pool_jobs[i].half_scale = half_scale;
            g_pool_jobs[i].bt709 = bt709;
            SetEvent(g_pool_start[i]);
        }
        if (half_scale) bgra_to_nv12_half_strip(bgra, pitch, y_plane, uv_plane, dw, 0, q1, bt709);
        else bgra_to_nv12_same_strip(bgra, pitch, y_plane, uv_plane, dw, 0, q1, bt709);
        WaitForMultipleObjects(3, g_pool_done, TRUE, INFINITE);
    } else {
        if (half_scale) bgra_to_nv12_half_strip(bgra, pitch, y_plane, uv_plane, dw, 0, dh, bt709);
        else bgra_to_nv12_same_strip(bgra, pitch, y_plane, uv_plane, dw, 0, dh, bt709);
    }
}
#else
static void strip_pool_shutdown(void) {}
#endif

static void bgra_to_nv12(
    const uint8_t *restrict bgra, uint32_t pitch, uint32_t sw, uint32_t sh,
    uint8_t *restrict nv12, uint32_t dw, uint32_t dh
) {
    uint8_t *y_plane = nv12;
    uint8_t *uv_plane = nv12 + (size_t)dw * (size_t)dh;
    int bt709 = (dh >= 720u) ? 1 : 0;

    if (sw == dw && sh == dh) {
#ifdef BD_HAVE_SSE2
        if (dh >= 480u) {
            strip_pool_dispatch(bgra, pitch, y_plane, uv_plane, dw, dh, 0, bt709);
        } else {
            bgra_to_nv12_same_strip(bgra, pitch, y_plane, uv_plane, dw, 0, dh, bt709);
        }
#else
        for (uint32_t y = 0; y < dh; y += 2) {
            const uint8_t *r0 = bgra + (size_t)y * pitch;
            const uint8_t *r1 = r0 + pitch;
            uint8_t *dy0 = y_plane + (size_t)y * (size_t)dw;
            uint8_t *dy1 = dy0 + dw;
            uint8_t *duv = uv_plane + (size_t)(y >> 1) * (size_t)dw;
            for (uint32_t x = 0; x < dw; x += 2) {
                const uint8_t *p00 = r0 + (size_t)x * 4u;
                const uint8_t *p01 = p00 + 4;
                const uint8_t *p10 = r1 + (size_t)x * 4u;
                const uint8_t *p11 = p10 + 4;
                dy0[x]     = rgb_to_y(p00[2], p00[1], p00[0], bt709);
                dy0[x + 1] = rgb_to_y(p01[2], p01[1], p01[0], bt709);
                dy1[x]     = rgb_to_y(p10[2], p10[1], p10[0], bt709);
                dy1[x + 1] = rgb_to_y(p11[2], p11[1], p11[0], bt709);
                int cr = (p00[2] + p01[2] + p10[2] + p11[2] + 2) >> 2;
                int cg = (p00[1] + p01[1] + p10[1] + p11[1] + 2) >> 2;
                int cb = (p00[0] + p01[0] + p10[0] + p11[0] + 2) >> 2;
                duv[x]     = rgb_to_u(cr, cg, cb, bt709);
                duv[x + 1] = rgb_to_v(cr, cg, cb, bt709);
            }
        }
#endif
    } else if (sw >= dw * 2u && sh >= dh * 2u && sw <= dw * 2u + 1u && sh <= dh * 2u + 1u) {
#ifdef BD_HAVE_SSE2
        if (dh >= 480u) {
            strip_pool_dispatch(bgra, pitch, y_plane, uv_plane, dw, dh, 1, bt709);
        } else {
            bgra_to_nv12_half_strip(bgra, pitch, y_plane, uv_plane, dw, 0, dh, bt709);
        }
#else
        for (uint32_t y = 0; y < dh; y += 2) {
            const uint8_t *s0 = bgra + (size_t)(y * 2u) * pitch;
            const uint8_t *s1 = s0 + pitch;
            const uint8_t *s2 = s1 + pitch;
            const uint8_t *s3 = s2 + pitch;
            uint8_t *dy0 = y_plane + (size_t)y * (size_t)dw;
            uint8_t *dy1 = dy0 + dw;
            uint8_t *duv = uv_plane + (size_t)(y >> 1) * (size_t)dw;
            for (uint32_t x = 0; x < dw; x += 2) {
                size_t ox0 = (size_t)(x * 2u) * 4u;
                size_t ox1 = ox0 + 8u;
                int b00 = (s0[ox0]     + s0[ox0 + 4] + s1[ox0]     + s1[ox0 + 4] + 2) >> 2;
                int g00 = (s0[ox0 + 1] + s0[ox0 + 5] + s1[ox0 + 1] + s1[ox0 + 5] + 2) >> 2;
                int r00 = (s0[ox0 + 2] + s0[ox0 + 6] + s1[ox0 + 2] + s1[ox0 + 6] + 2) >> 2;

                int b01 = (s0[ox1]     + s0[ox1 + 4] + s1[ox1]     + s1[ox1 + 4] + 2) >> 2;
                int g01 = (s0[ox1 + 1] + s0[ox1 + 5] + s1[ox1 + 1] + s1[ox1 + 5] + 2) >> 2;
                int r01 = (s0[ox1 + 2] + s0[ox1 + 6] + s1[ox1 + 2] + s1[ox1 + 6] + 2) >> 2;

                int b10 = (s2[ox0]     + s2[ox0 + 4] + s3[ox0]     + s3[ox0 + 4] + 2) >> 2;
                int g10 = (s2[ox0 + 1] + s2[ox0 + 5] + s3[ox0 + 1] + s3[ox0 + 5] + 2) >> 2;
                int r10 = (s2[ox0 + 2] + s2[ox0 + 6] + s3[ox0 + 2] + s3[ox0 + 6] + 2) >> 2;

                int b11 = (s2[ox1]     + s2[ox1 + 4] + s3[ox1]     + s3[ox1 + 4] + 2) >> 2;
                int g11 = (s2[ox1 + 1] + s2[ox1 + 5] + s3[ox1 + 1] + s3[ox1 + 5] + 2) >> 2;
                int r11 = (s2[ox1 + 2] + s2[ox1 + 6] + s3[ox1 + 2] + s3[ox1 + 6] + 2) >> 2;

                dy0[x]     = rgb_to_y(r00, g00, b00, bt709);
                dy0[x + 1] = rgb_to_y(r01, g01, b01, bt709);
                dy1[x]     = rgb_to_y(r10, g10, b10, bt709);
                dy1[x + 1] = rgb_to_y(r11, g11, b11, bt709);

                int cr = (r00 + r01 + r10 + r11 + 2) >> 2;
                int cg = (g00 + g01 + g10 + g11 + 2) >> 2;
                int cb = (b00 + b01 + b10 + b11 + 2) >> 2;
                duv[x]     = rgb_to_u(cr, cg, cb, bt709);
                duv[x + 1] = rgb_to_v(cr, cg, cb, bt709);
            }
        }
#endif
    } else {
        for (uint32_t y = 0; y < dh; y += 2) {
            uint32_t sy0 = (uint32_t)(((uint64_t)y * sh) / dh);
            uint32_t sy1 = (uint32_t)(((uint64_t)(y + 1u) * sh) / dh);
            if (sy0 >= sh) sy0 = sh - 1u;
            if (sy1 >= sh) sy1 = sh - 1u;
            const uint8_t *r0 = bgra + (size_t)sy0 * pitch;
            const uint8_t *r1 = bgra + (size_t)sy1 * pitch;
            uint8_t *dy0 = y_plane + (size_t)y * (size_t)dw;
            uint8_t *dy1 = dy0 + dw;
            uint8_t *duv = uv_plane + (size_t)(y >> 1) * (size_t)dw;
            for (uint32_t x = 0; x < dw; x += 2) {
                uint32_t sx0 = (uint32_t)(((uint64_t)x * sw) / dw);
                uint32_t sx1 = (uint32_t)(((uint64_t)(x + 1u) * sw) / dw);
                if (sx0 >= sw) sx0 = sw - 1u;
                if (sx1 >= sw) sx1 = sw - 1u;
                const uint8_t *p00 = r0 + (size_t)sx0 * 4u;
                const uint8_t *p01 = r0 + (size_t)sx1 * 4u;
                const uint8_t *p10 = r1 + (size_t)sx0 * 4u;
                const uint8_t *p11 = r1 + (size_t)sx1 * 4u;
                dy0[x]     = rgb_to_y(p00[2], p00[1], p00[0], bt709);
                dy0[x + 1] = rgb_to_y(p01[2], p01[1], p01[0], bt709);
                dy1[x]     = rgb_to_y(p10[2], p10[1], p10[0], bt709);
                dy1[x + 1] = rgb_to_y(p11[2], p11[1], p11[0], bt709);
                int cr = (p00[2] + p01[2] + p10[2] + p11[2] + 2) >> 2;
                int cg = (p00[1] + p01[1] + p10[1] + p11[1] + 2) >> 2;
                int cb = (p00[0] + p01[0] + p10[0] + p11[0] + 2) >> 2;
                duv[x]     = rgb_to_u(cr, cg, cb, bt709);
                duv[x + 1] = rgb_to_v(cr, cg, cb, bt709);
            }
        }
    }
}

static const uint8_t NV12_CUR[16][11] = {
    {1,0,0,0,0,0,0,0,0,0,0},
    {1,1,0,0,0,0,0,0,0,0,0},
    {1,2,1,0,0,0,0,0,0,0,0},
    {1,2,2,1,0,0,0,0,0,0,0},
    {1,2,2,2,1,0,0,0,0,0,0},
    {1,2,2,2,2,1,0,0,0,0,0},
    {1,2,2,2,2,2,1,0,0,0,0},
    {1,2,2,2,2,2,2,1,0,0,0},
    {1,2,2,2,2,2,2,2,1,0,0},
    {1,2,2,2,2,2,2,2,2,1,0},
    {1,2,2,2,2,2,1,1,1,1,1},
    {1,2,2,1,2,2,1,0,0,0,0},
    {1,2,1,0,1,2,2,1,0,0,0},
    {1,1,0,0,1,2,2,1,0,0,0},
    {0,0,0,0,0,1,2,2,1,0,0},
    {0,0,0,0,0,0,1,1,0,0,0},
};

static void draw_cursor_nv12(uint8_t *nv12, uint32_t dw, uint32_t dh, uint32_t sw, uint32_t sh, int32_t cx, int32_t cy, int32_t vis) {
    if (!vis || cx < 0 || cy < 0 || sw == 0 || sh == 0) return;
    uint32_t dx0 = (uint32_t)(((uint64_t)cx * dw) / sw);
    uint32_t dy0 = (uint32_t)(((uint64_t)cy * dh) / sh);
    uint8_t *y_plane = nv12;
    uint8_t *uv_plane = nv12 + (size_t)dw * (size_t)dh;
    for (uint32_t r = 0; r < 16u && dy0 + r < dh; r++) {
        uint8_t *yrow = y_plane + (size_t)(dy0 + r) * (size_t)dw;
        uint8_t *uvrow = uv_plane + (size_t)((dy0 + r) >> 1) * (size_t)dw;
        for (uint32_t c = 0; c < 11u && dx0 + c < dw; c++) {
            uint8_t m = NV12_CUR[r][c];
            if (m == 0) continue;
            yrow[dx0 + c] = (m == 1) ? 18u : 235u;
            uint32_t uvx = (dx0 + c) & ~1u;
            uvrow[uvx] = 128u;
            uvrow[uvx + 1u] = 128u;
        }
    }
}

typedef struct {
    uint32_t dw;
    uint32_t dh;
    IMFMediaBuffer *mb;
} BgraConvCtx;

// Promotes an NV12 8-bit buffer into 10-bit P010 (16-bit MSBs, << 8) via SSE2 for locked 60 FPS HEVC Main10 / HDR10.
static void nv12_to_p010(const uint8_t *nv12, uint16_t *p010, size_t n_samples) {
    size_t i = 0;
#if defined(__SSE2__) || defined(_M_X64) || defined(__x86_64__)
    const __m128i z = _mm_setzero_si128();
    for (; i + 16u <= n_samples; i += 16u) {
        __m128i v = _mm_loadu_si128((const __m128i *)(nv12 + i));
        _mm_storeu_si128((__m128i *)(p010 + i), _mm_unpacklo_epi8(z, v));
        _mm_storeu_si128((__m128i *)(p010 + i + 8u), _mm_unpackhi_epi8(z, v));
    }
#endif
    for (; i < n_samples; i++) {
        p010[i] = (uint16_t)nv12[i] << 8;
    }
}

// 4-slot COM-refcount-safe IMFMediaBuffer ring pool: eliminates 445-890 MB/s of per-frame allocs & page faults.
static IMFMediaBuffer *g_mb_pool[4] = { NULL, NULL, NULL, NULL };
static size_t          g_mb_pool_sz = 0;

static void mb_pool_clear(void) {
    for (int i = 0; i < 4; i++) {
        if (g_mb_pool[i]) {
            IMFMediaBuffer_Release(g_mb_pool[i]);
            g_mb_pool[i] = NULL;
        }
    }
    g_mb_pool_sz = 0;
}

static IMFMediaBuffer *mb_pool_acquire(size_t buf_sz) {
    if (g_mb_pool_sz != buf_sz) {
        mb_pool_clear();
        g_mb_pool_sz = buf_sz;
    }
    for (int i = 0; i < 4; i++) {
        IMFMediaBuffer *b = g_mb_pool[i];
        if (!b) {
            if (FAILED(MFCreateMemoryBuffer((DWORD)buf_sz, &b)) || !b) return NULL;
            g_mb_pool[i] = b;
            IMFMediaBuffer_AddRef(b);
            return b;
        }
        IMFMediaBuffer_AddRef(b);
        ULONG refs = IMFMediaBuffer_Release(b);
        if (refs == 1u) {
            IMFMediaBuffer_AddRef(b);
            return b;
        }
    }
    IMFMediaBuffer *fresh = NULL;
    if (FAILED(MFCreateMemoryBuffer((DWORD)buf_sz, &fresh)) || !fresh) return NULL;
    return fresh;
}

// Converts mapped DXGI GPU staging BGRA directly into a pooled IMFMediaBuffer (NV12 8-bit or P010 10-bit HDR10!).
static int32_t on_dxgi_bgra(
    const uint8_t *bgra, uint32_t pitch, uint32_t sw, uint32_t sh,
    int32_t cur_x, int32_t cur_y, int32_t cur_vis, void *ud
) {
    BgraConvCtx *ctx = (BgraConvCtx *)ud;
    size_t nv12_sz = (size_t)ctx->dw * (size_t)ctx->dh * 3u / 2u;
    size_t buf_sz = g_is_hdr10 ? (nv12_sz * 2u) : nv12_sz;
    IMFMediaBuffer *buf = mb_pool_acquire(buf_sz);
    if (!buf) return -1;
    BYTE *dst = NULL;
    if (FAILED(IMFMediaBuffer_Lock(buf, &dst, NULL, NULL)) || !dst) {
        IMFMediaBuffer_Release(buf);
        return -1;
    }
    if (g_is_hdr10) {
        if (nv12_sz > g_nv12_cap || !g_nv12_cur) {
            uint8_t *c = (uint8_t *)realloc(g_nv12_cur, nv12_sz);
            if (!c) { IMFMediaBuffer_Unlock(buf); IMFMediaBuffer_Release(buf); return -1; }
            g_nv12_cur = c;
            g_nv12_cap = nv12_sz;
        }
        if (nv12_sz > g_nv12_prev_cap || !g_nv12_prev) {
            uint8_t *p = (uint8_t *)realloc(g_nv12_prev, nv12_sz);
            if (p) {
                g_nv12_prev = p;
                g_nv12_prev_cap = nv12_sz;
            }
            g_has_prev = 0;
        }
        bgra_to_nv12(bgra, pitch, sw, sh, g_nv12_cur, ctx->dw, ctx->dh);
        draw_cursor_nv12(g_nv12_cur, ctx->dw, ctx->dh, sw, sh, cur_x, cur_y, cur_vis);
        nv12_to_p010(g_nv12_cur, (uint16_t *)dst, nv12_sz);
    } else {
        bgra_to_nv12(bgra, pitch, sw, sh, dst, ctx->dw, ctx->dh);
        draw_cursor_nv12(dst, ctx->dw, ctx->dh, sw, sh, cur_x, cur_y, cur_vis);
    }
    IMFMediaBuffer_Unlock(buf);
    IMFMediaBuffer_SetCurrentLength(buf, (DWORD)buf_sz);
    ctx->mb = buf;
    return 0;
}

// Encodes an already-populated NV12 IMFMediaBuffer directly through MF MFT (takes ownership of `buf`).
static int32_t encode_nv12_buffer_ex(
    IMFMediaBuffer *buf,
    int32_t force_key, uint32_t bitrate_bps, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags,
    DWORD pre_timeout_ms, DWORD post_timeout_ms
) {
    if (g_capi) {
        if (bitrate_bps >= 400000u && bitrate_bps != g_enc_bitrate) {
            capi_set_bitrate(g_capi, bitrate_bps);
            g_enc_bitrate = bitrate_bps;
        }
    }

    g_last_enc_timed_out = 0;
    int32_t produced = 0;
    if (g_is_async && g_evg) {
        int got_need = 0;
        for (int tries = 0; tries < 16; tries++) {
            IMFMediaEvent *ev = NULL;
            HRESULT hr = mft_get_event_timeout(g_evg, pre_timeout_ms, &ev);
            if (FAILED(hr) || !ev) {
                if (hr == HRESULT_FROM_WIN32(ERROR_TIMEOUT)) {
                    g_last_enc_timed_out = 1;
                    mft_record_stalled(g_active_mft_name);
                }
                IMFMediaBuffer_Release(buf);
                return -2;
            }
            MediaEventType met = 0;
            IMFMediaEvent_GetType(ev, &met);
            IMFMediaEvent_Release(ev);
            if (met == METransformNeedInput) { got_need = 1; break; }
            if (met == METransformHaveOutput) {
                MFT_OUTPUT_DATA_BUFFER ob = {0}; DWORD st = 0;
                if (SUCCEEDED(IMFTransform_ProcessOutput(g_mft, 0, 1, &ob, &st)) && ob.pSample) {
                    if (produced == 0) {
                        produced = copy_sample_to_out(ob.pSample, out_buf, out_cap, out_flags);
                    }
                    IMFSample_Release(ob.pSample);
                }
                if (ob.pEvents) IMFCollection_Release(ob.pEvents);
                if (produced > 0) {
                    IMFMediaBuffer_Release(buf);
                    return produced;
                }
            }
        }
        if (!got_need) {
            g_last_enc_timed_out = 1;
            mft_record_stalled(g_active_mft_name);
            IMFMediaBuffer_Release(buf);
            return -2;
        }
    }

    int want_key = (force_key || g_force_next_key);
    if (g_capi && want_key) {
        VARIANT vk; vk.vt = VT_UI4; vk.ulVal = 1;
        ICodecAPI_SetValue(g_capi, &CODECAPI_AVEncVideoForceKeyFrame, &vk);
    }

    IMFSample *sample = NULL;
    if (FAILED(MFCreateSample(&sample)) || !sample) {
        IMFMediaBuffer_Release(buf);
        return -3;
    }
    IMFSample_AddBuffer(sample, buf);
    LONGLONG dur = 10000000LL / (LONGLONG)g_enc_fps;
    IMFSample_SetSampleTime(sample, (LONGLONG)g_frame_idx * dur);
    IMFSample_SetSampleDuration(sample, dur);
    g_frame_idx++;

    HRESULT hr = IMFTransform_ProcessInput(g_mft, 0, sample, 0);
    IMFMediaBuffer_Release(buf);
    IMFSample_Release(sample);
    if (FAILED(hr)) return -4;
    if (want_key) g_force_next_key = 0;

    if (g_is_async && g_evg) {
        for (int tries = 0; tries < 8; tries++) {
            IMFMediaEvent *ev = NULL;
            hr = mft_get_event_timeout(g_evg, post_timeout_ms, &ev);
            if (FAILED(hr) || !ev) {
                if (hr == HRESULT_FROM_WIN32(ERROR_TIMEOUT)) {
                    g_last_enc_timed_out = 1;
                    mft_record_stalled(g_active_mft_name);
                    return -2;
                }
                break;
            }
            MediaEventType met = 0;
            IMFMediaEvent_GetType(ev, &met);
            IMFMediaEvent_Release(ev);
            if (met == METransformHaveOutput) {
                MFT_OUTPUT_DATA_BUFFER ob = {0}; DWORD st = 0;
                hr = IMFTransform_ProcessOutput(g_mft, 0, 1, &ob, &st);
                if (SUCCEEDED(hr) && ob.pSample) {
                    produced = copy_sample_to_out(ob.pSample, out_buf, out_cap, out_flags);
                    IMFSample_Release(ob.pSample);
                }
                if (ob.pEvents) IMFCollection_Release(ob.pEvents);
                break;
            }
            if (met == METransformNeedInput) break;
        }
    } else {
        MFT_OUTPUT_DATA_BUFFER ob = {0};
        IMFSample *osamp = NULL; IMFMediaBuffer *obuf = NULL;
        if (!g_provides_samp) {
            if (FAILED(MFCreateSample(&osamp)) || !osamp || FAILED(MFCreateMemoryBuffer(g_out_buf_min, &obuf)) || !obuf) {
                if (obuf) IMFMediaBuffer_Release(obuf);
                if (osamp) IMFSample_Release(osamp);
                return -3;
            }
            IMFSample_AddBuffer(osamp, obuf);
            ob.pSample = osamp;
        }
        DWORD st = 0;
        hr = IMFTransform_ProcessOutput(g_mft, 0, 1, &ob, &st);
        if (SUCCEEDED(hr) && ob.pSample) {
            produced = copy_sample_to_out(ob.pSample, out_buf, out_cap, out_flags);
            if (g_provides_samp) IMFSample_Release(ob.pSample);
        }
        if (obuf) IMFMediaBuffer_Release(obuf);
        if (osamp) IMFSample_Release(osamp);
        if (ob.pEvents) IMFCollection_Release(ob.pEvents);
    }
    return produced;
}

static int32_t encode_nv12_buffer(
    IMFMediaBuffer *buf,
    int32_t force_key, uint32_t bitrate_bps, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags
) {
    return encode_nv12_buffer_ex(buf, force_key, bitrate_bps, out_buf, out_cap, out_flags, 1000u, 500u);
}

// Ensures GPU VideoProcessor + 4-slot VRAM NV12/P010 ring + BGRA cursor sprite exist for zero-copy encode.
static int gpu_enc_ensure_vp(ID3D11Device *dev, ID3D11DeviceContext *ctx, uint32_t sw, uint32_t sh) {
    if (!dev || !ctx || dev != g_gpu_dev || g_bd_d3d_dev_gen != g_gpu_dev_gen) return 0;
    if (g_gpu_vp && g_gpu_vp_sw == sw && g_gpu_vp_sh == sh && g_gpu_out_view[0]) return 1;

    for (int i = 0; i < 4; i++) {
        if (g_gpu_out_mb[i])   { IMFMediaBuffer_Release(g_gpu_out_mb[i]); g_gpu_out_mb[i] = NULL; }
        if (g_gpu_out_view[i]) { ID3D11VideoProcessorOutputView_Release(g_gpu_out_view[i]); g_gpu_out_view[i] = NULL; }
        if (g_gpu_out_tex[i])  { ID3D11Texture2D_Release(g_gpu_out_tex[i]); g_gpu_out_tex[i] = NULL; }
    }
    if (g_gpu_cur_view) { ID3D11VideoProcessorInputView_Release(g_gpu_cur_view); g_gpu_cur_view = NULL; }
    if (g_gpu_cur_tex)  { ID3D11Texture2D_Release(g_gpu_cur_tex); g_gpu_cur_tex = NULL; }
    if (g_gpu_in_view)  { ID3D11VideoProcessorInputView_Release(g_gpu_in_view); g_gpu_in_view = NULL; }
    g_gpu_in_tex = NULL;
    if (g_gpu_vp)     { ID3D11VideoProcessor_Release(g_gpu_vp); g_gpu_vp = NULL; }
    if (g_gpu_vpenum) { ID3D11VideoProcessorEnumerator_Release(g_gpu_vpenum); g_gpu_vpenum = NULL; }

    if (!g_gpu_vdev && FAILED(ID3D11Device_QueryInterface(dev, &H264_IID_ID3D11VideoDevice, (void **)&g_gpu_vdev))) return 0;
    if (!g_gpu_vctx && FAILED(ID3D11DeviceContext_QueryInterface(ctx, &H264_IID_ID3D11VideoContext, (void **)&g_gpu_vctx))) return 0;

    D3D11_VIDEO_PROCESSOR_CONTENT_DESC cd;
    memset(&cd, 0, sizeof(cd));
    cd.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
    cd.InputWidth = sw; cd.InputHeight = sh;
    cd.OutputWidth = g_enc_w; cd.OutputHeight = g_enc_h;
    cd.Usage = D3D11_VIDEO_USAGE_OPTIMAL_SPEED;

    if (FAILED(ID3D11VideoDevice_CreateVideoProcessorEnumerator(g_gpu_vdev, &cd, &g_gpu_vpenum)) || !g_gpu_vpenum) return 0;
    if (FAILED(ID3D11VideoDevice_CreateVideoProcessor(g_gpu_vdev, g_gpu_vpenum, 0, &g_gpu_vp)) || !g_gpu_vp) return 0;

    // 4-slot VRAM NV12 (or P010 HDR10) output ring so NVENC encodes slot N while VideoProcessor writes slot N+1!
    D3D11_TEXTURE2D_DESC td;
    memset(&td, 0, sizeof(td));
    td.Width = g_enc_w;
    td.Height = g_enc_h;
    td.MipLevels = 1;
    td.ArraySize = 1;
    td.Format = g_is_hdr10 ? DXGI_FORMAT_P010 : DXGI_FORMAT_NV12;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT;
    td.BindFlags = D3D11_BIND_RENDER_TARGET;

    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC ovd;
    memset(&ovd, 0, sizeof(ovd));
    ovd.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;

    for (int i = 0; i < 4; i++) {
        if (FAILED(ID3D11Device_CreateTexture2D(dev, &td, NULL, &g_gpu_out_tex[i])) || !g_gpu_out_tex[i]) return 0;
        if (FAILED(ID3D11VideoDevice_CreateVideoProcessorOutputView(
                g_gpu_vdev, (ID3D11Resource *)g_gpu_out_tex[i], g_gpu_vpenum, &ovd, &g_gpu_out_view[i])) || !g_gpu_out_view[i]) {
            return 0;
        }
    }

    // Pre-baked 16x16 BGRA pointer sprite texture for 1-pass GPU hardware cursor compositing (Stream 1).
    uint8_t cur_px[16 * 16 * 4];
    memset(cur_px, 0, sizeof(cur_px));
    for (int r = 0; r < 16; r++) {
        for (int c = 0; c < 11; c++) {
            uint8_t m = NV12_CUR[r][c];
            if (m == 1) {
                cur_px[(r * 16 + c) * 4 + 0] = 14;
                cur_px[(r * 16 + c) * 4 + 1] = 12;
                cur_px[(r * 16 + c) * 4 + 2] = 12;
                cur_px[(r * 16 + c) * 4 + 3] = 255;
            } else if (m == 2) {
                cur_px[(r * 16 + c) * 4 + 0] = 254;
                cur_px[(r * 16 + c) * 4 + 1] = 252;
                cur_px[(r * 16 + c) * 4 + 2] = 252;
                cur_px[(r * 16 + c) * 4 + 3] = 255;
            }
        }
    }
    D3D11_TEXTURE2D_DESC ctd;
    memset(&ctd, 0, sizeof(ctd));
    ctd.Width = 16; ctd.Height = 16; ctd.MipLevels = 1; ctd.ArraySize = 1;
    ctd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    ctd.SampleDesc.Count = 1;
    ctd.Usage = D3D11_USAGE_DEFAULT;
    D3D11_SUBRESOURCE_DATA csd = { cur_px, 16 * 4, 0 };
    if (SUCCEEDED(ID3D11Device_CreateTexture2D(dev, &ctd, &csd, &g_gpu_cur_tex)) && g_gpu_cur_tex) {
        D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC ivd;
        memset(&ivd, 0, sizeof(ivd));
        ivd.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
        ID3D11VideoDevice_CreateVideoProcessorInputView(g_gpu_vdev, (ID3D11Resource *)g_gpu_cur_tex, g_gpu_vpenum, &ivd, &g_gpu_cur_view);
    }

    g_gpu_vp_sw = sw;
    g_gpu_vp_sh = sh;
    return 1;
}

typedef struct {
    IMFMediaBuffer *mb;
    int cb_failed;
} GpuConvCtx;

static int gpu_slot_is_free(uint32_t slot) {
    IMFMediaBuffer *mb = g_gpu_out_mb[slot];
    if (!mb) return 1;
    IMFMediaBuffer_AddRef(mb);
    ULONG refs = IMFMediaBuffer_Release(mb);
    return refs == 1u;
}

// 100% VRAM-resident BGRA -> NV12/P010 + cursor composite via D3D11 VideoProcessor (0 bytes read to CPU!).
static int32_t on_dxgi_gpu_tex(
    ID3D11Device *dev, ID3D11DeviceContext *ctx, ID3D11Texture2D *tex,
    uint32_t sw, uint32_t sh, int32_t cur_x, int32_t cur_y, int32_t cur_vis, void *ud
) {
    GpuConvCtx *gc = (GpuConvCtx *)ud;
    gc->cb_failed = 0;
    if (!gpu_enc_ensure_vp(dev, ctx, sw, sh)) { gc->cb_failed = 1; return -1; }

    if (g_gpu_in_tex != tex || !g_gpu_in_view) {
        if (g_gpu_in_view) { ID3D11VideoProcessorInputView_Release(g_gpu_in_view); g_gpu_in_view = NULL; }
        D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC ivd;
        memset(&ivd, 0, sizeof(ivd));
        ivd.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
        if (FAILED(ID3D11VideoDevice_CreateVideoProcessorInputView(
                g_gpu_vdev, (ID3D11Resource *)tex, g_gpu_vpenum, &ivd, &g_gpu_in_view)) || !g_gpu_in_view) {
            gc->cb_failed = 1;
            return -1;
        }
        g_gpu_in_tex = tex;
    }

    uint32_t slot = 4u;
    for (uint32_t n = 0; n < 4u; n++) {
        uint32_t cand = (g_gpu_slot + n) & 3u;
        if (gpu_slot_is_free(cand)) { slot = cand; break; }
    }
    if (slot >= 4u) return -1; // All 4 VRAM surfaces are still in flight in async HW MFT.
    g_gpu_slot = (slot + 1u) & 3u;

    RECT src_r = { 0, 0, (LONG)sw, (LONG)sh };
    RECT dst_r = { 0, 0, (LONG)g_enc_w, (LONG)g_enc_h };
    ID3D11VideoContext_VideoProcessorSetStreamFrameFormat(g_gpu_vctx, g_gpu_vp, 0, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE);
    if (g_is_hdr10) {
        ID3D11VideoContext1 *vc1 = NULL;
        if (SUCCEEDED(ID3D11VideoContext_QueryInterface(g_gpu_vctx, &H264_IID_ID3D11VideoContext1, (void **)&vc1)) && vc1) {
            D3D11_TEXTURE2D_DESC td;
            memset(&td, 0, sizeof(td));
            ID3D11Texture2D_GetDesc(tex, &td);
            DXGI_COLOR_SPACE_TYPE in_cs = (td.Format == DXGI_FORMAT_R10G10B10A2_UNORM)
                ? DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020
                : (td.Format == DXGI_FORMAT_R16G16B16A16_FLOAT)
                    ? DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709
                    : DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709;
            ID3D11VideoContext1_VideoProcessorSetStreamColorSpace1(vc1, g_gpu_vp, 0, in_cs);
            ID3D11VideoContext1_VideoProcessorSetOutputColorSpace1(vc1, g_gpu_vp, DXGI_COLOR_SPACE_YCBCR_STUDIO_G2084_LEFT_P2020);
            ID3D11VideoContext1_Release(vc1);
        }
    } else {
        DXGI_COLOR_SPACE_TYPE out_cs = (g_enc_h >= 720u)
            ? DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709
            : DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P601;
        ID3D11VideoContext1 *vc1 = NULL;
        if (SUCCEEDED(ID3D11VideoContext_QueryInterface(g_gpu_vctx, &H264_IID_ID3D11VideoContext1, (void **)&vc1)) && vc1) {
            ID3D11VideoContext1_VideoProcessorSetStreamColorSpace1(vc1, g_gpu_vp, 0, DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709);
            ID3D11VideoContext1_VideoProcessorSetOutputColorSpace1(vc1, g_gpu_vp, out_cs);
            ID3D11VideoContext1_Release(vc1);
        } else {
            D3D11_VIDEO_PROCESSOR_COLOR_SPACE in_cs;
            memset(&in_cs, 0, sizeof(in_cs));
            in_cs.RGB_Range = 0u; // full-range RGB 0..255 desktop
            ID3D11VideoContext_VideoProcessorSetStreamColorSpace(g_gpu_vctx, g_gpu_vp, 0, &in_cs);
            D3D11_VIDEO_PROCESSOR_COLOR_SPACE ocs;
            memset(&ocs, 0, sizeof(ocs));
            ocs.Nominal_Range = 1u; // 16..235 studio swing
            ocs.YCbCr_Matrix = (g_enc_h >= 720u) ? 1u : 0u; // 1 = BT.709, 0 = BT.601
            ID3D11VideoContext_VideoProcessorSetOutputColorSpace(g_gpu_vctx, g_gpu_vp, &ocs);
        }
    }
    ID3D11VideoContext_VideoProcessorSetStreamSourceRect(g_gpu_vctx, g_gpu_vp, 0, TRUE, &src_r);
    ID3D11VideoContext_VideoProcessorSetStreamDestRect(g_gpu_vctx, g_gpu_vp, 0, TRUE, &dst_r);
    ID3D11VideoContext_VideoProcessorSetOutputTargetRect(g_gpu_vctx, g_gpu_vp, TRUE, &dst_r);

    D3D11_VIDEO_PROCESSOR_STREAM streams[2];
    memset(streams, 0, sizeof(streams));
    streams[0].Enable = TRUE;
    streams[0].pInputSurface = g_gpu_in_view;
    UINT scnt = 1;

    if (cur_vis && g_gpu_cur_view && cur_x >= 0 && cur_y >= 0 && sw > 0 && sh > 0) {
        LONG dx0 = (LONG)(((uint64_t)cur_x * g_enc_w) / sw);
        LONG dy0 = (LONG)(((uint64_t)cur_y * g_enc_h) / sh);
        LONG cw = (LONG)g_enc_w - dx0;
        LONG ch = (LONG)g_enc_h - dy0;
        if (cw > 16) cw = 16;
        if (ch > 16) ch = 16;
        if (dx0 >= 0 && dy0 >= 0 && cw > 0 && ch > 0) {
            RECT csrc = { 0, 0, cw, ch };
            RECT cdst = { dx0, dy0, dx0 + cw, dy0 + ch };
            ID3D11VideoContext_VideoProcessorSetStreamFrameFormat(g_gpu_vctx, g_gpu_vp, 1, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE);
            ID3D11VideoContext_VideoProcessorSetStreamSourceRect(g_gpu_vctx, g_gpu_vp, 1, TRUE, &csrc);
            ID3D11VideoContext_VideoProcessorSetStreamDestRect(g_gpu_vctx, g_gpu_vp, 1, TRUE, &cdst);
            ID3D11VideoContext_VideoProcessorSetStreamAlpha(g_gpu_vctx, g_gpu_vp, 1, TRUE, 1.0f);
            streams[1].Enable = TRUE;
            streams[1].pInputSurface = g_gpu_cur_view;
            scnt = 2;
        }
    }

    HRESULT hr = ID3D11VideoContext_VideoProcessorBlt(g_gpu_vctx, g_gpu_vp, g_gpu_out_view[slot], 0, scnt, streams);
    if (FAILED(hr)) { gc->cb_failed = 1; return -1; }

    IMFMediaBuffer *mb = g_gpu_out_mb[slot];
    if (!mb) {
        hr = MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, (IUnknown *)g_gpu_out_tex[slot], 0, FALSE, &mb);
        if (FAILED(hr) || !mb) { gc->cb_failed = 1; return -1; }
        g_gpu_out_mb[slot] = mb;
    }

    size_t nv12_sz = (size_t)g_enc_w * (size_t)g_enc_h * 3u / 2u;
    size_t buf_sz = g_is_hdr10 ? (nv12_sz * 2u) : nv12_sz;
    IMFMediaBuffer_SetCurrentLength(mb, (DWORD)buf_sz);
    IMFMediaBuffer_AddRef(mb);
    gc->mb = mb;
    return 0;
}

// Zero-Copy VRAM GPU capture -> GPU VideoProcessor BGRA->NV12/P010 -> GPU NVENC/QSV/AMF (120+ FPS, <1.5 ms)!
// Automatic fallback to 4-thread SSE2 CPU readback path if D3D11 VideoProcessor or SW MFT is active.
// Returns: >0 bytes encoded, 0 idle skip, -99 DXGI unavailable (caller falls back to capture_rgba + encode_rgba).
int32_t bd_h264_capture_and_encode(
    int32_t force_key,
    uint32_t bitrate_bps,
    uint8_t *out_buf,
    size_t out_cap,
    uint32_t *out_flags
) {
    if (!g_mft || !out_buf || out_cap < 1024u) return -1;
    if (out_flags) *out_flags = 0;

    if (g_gpu_enc_active) {
        // Recover zero-copy GPU cleanly after monitor switch / UAC / DXGI_ERROR_ACCESS_LOST device recreation.
        if (g_bd_d3d_dev_gen != g_gpu_dev_gen && bd_win_dxgi_get_device() != NULL) {
            uint32_t rw = g_enc_w, rh = g_enc_h, rfps = g_enc_fps, rbr = g_enc_bitrate;
            int rhevc = g_is_hevc, rhdr = g_is_hdr10;
            release_mft_only();
            if (init_video_mft(rhevc, rhdr, rw, rh, rfps, rbr) != 0) return -1;
        }
        if (g_gpu_enc_active) {
            ULONGLONG now_ms = GetTickCount64();
            int eff_key = force_key;
            GpuConvCtx gc = { NULL, 0 };
            int32_t grc = bd_win_dxgi_read_gpu(on_dxgi_gpu_tex, &gc, eff_key);
            if (grc == 0) {
                if (!eff_key && motion_settle_due_on_idle(now_ms)) {
                    eff_key = 1;
                    grc = bd_win_dxgi_read_gpu(on_dxgi_gpu_tex, &gc, 1);
                }
                if (grc == 0) return 0; // Desktop + cursor idle -> 0.01 ms skip!
            }
            if (grc > 0 && gc.mb) {
                g_gpu_vp_fail_streak = 0;
                int32_t enc = encode_nv12_buffer(gc.mb, eff_key, bitrate_bps, out_buf, out_cap, out_flags);
                if (enc >= 0) {
                    if (enc > 0) motion_note_encoded(enc, out_flags ? *out_flags : 0u, now_ms);
                    if (out_flags) *out_flags |= 0x80u; // bit 7 = zero-copy VRAM GPU pipeline active
                    return enc;
                }
                if (g_last_enc_timed_out) return -2; // Don't permanently disable GPU on transient timeout.
                // Only disable zero-copy GPU path on hard ProcessInput surface rejection (-4); re-init MFT without D3D manager.
                if (enc == -4) {
                    uint32_t rw = g_enc_w, rh = g_enc_h, rfps = g_enc_fps, rbr = g_enc_bitrate;
                    int rhevc = g_is_hevc, rhdr = g_is_hdr10;
                    // release_mft_only() flushes/releases the MFT before calling gpu_enc_shutdown().
                    release_mft_only();
                    if (init_video_mft_ex(rhevc, rhdr, rw, rh, rfps, rbr, 0) != 0) return -4;
                } else {
                    return enc;
                }
            } else if (grc < 0 && gc.cb_failed) {
                if (++g_gpu_vp_fail_streak >= 3u) {
                    uint32_t rw = g_enc_w, rh = g_enc_h, rfps = g_enc_fps, rbr = g_enc_bitrate;
                    int rhevc = g_is_hevc, rhdr = g_is_hdr10;
                    release_mft_only();
                    if (init_video_mft_ex(rhevc, rhdr, rw, rh, rfps, rbr, 0) != 0) return -1;
                } else {
                    return -99;
                }
            } else {
                // Transient WAIT_TIMEOUT / ACCESS_LOST / --window / all-4-busy: fall back for this frame only.
                return -99;
            }
        }
    }

    ULONGLONG now_ms = GetTickCount64();
    int eff_key = force_key;
    BgraConvCtx ctx = { g_enc_w, g_enc_h, NULL };
    int32_t rc = bd_win_dxgi_read_bgra(on_dxgi_bgra, &ctx, eff_key);
    if (rc == 0) {
        if (!eff_key && motion_settle_due_on_idle(now_ms)) {
            eff_key = 1;
            rc = bd_win_dxgi_read_bgra(on_dxgi_bgra, &ctx, 1);
        }
        if (rc == 0) return 0; // Desktop + cursor completely idle -> 0.01 ms skip!
    }
    if (rc < 0 || !ctx.mb) return -99; // DXGI unavailable -> fallback to GDI RGBA path
    int32_t enc = encode_nv12_buffer(ctx.mb, eff_key, bitrate_bps, out_buf, out_cap, out_flags);
    if (enc > 0) motion_note_encoded(enc, out_flags ? *out_flags : 0u, now_ms);
    return enc;
}
