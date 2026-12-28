// BloodDesk Win32 native capture, input injection, and clipboard shim.
// Fast path: DXGI Desktop Duplication GPU capture (1-4 ms on 3440x1440, 0-copy on idle frames)
// + 1 ms multimedia timer precision (timeBeginPeriod) + 64-bit SWAR BGRA->RGBA swizzle.
// Automatic fallback: persistent GDI DIB section (zero steady-state OS allocations).

#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

// ---- Persistent GDI fallback state ----
static HDC     g_mem_dc   = NULL;
static HBITMAP g_dib      = NULL;
static HGDIOBJ g_old_bmp  = NULL;
static void   *g_bits     = NULL;
static int     g_cached_w = 0;
static int     g_cached_h = 0;
static int     g_dpi_init = 0;

// ---- Multi-monitor registry ----
static RECT    g_mons[16];
static int     g_mon_count = 0;
static int     g_mon_idx   = 0;

static BOOL CALLBACK enum_mon_cb(HMONITOR hmon, HDC hdc, LPRECT lprc, LPARAM data) {
    (void)hmon; (void)hdc; (void)data;
    if (lprc && g_mon_count < 16) {
        g_mons[g_mon_count++] = *lprc;
    }
    return TRUE;
}

static void refresh_monitors(void) {
    g_mon_count = 0;
    EnumDisplayMonitors(NULL, NULL, enum_mon_cb, 0);
    if (g_mon_count == 0) {
        g_mons[0].left = 0;
        g_mons[0].top = 0;
        g_mons[0].right = GetSystemMetrics(SM_CXSCREEN);
        g_mons[0].bottom = GetSystemMetrics(SM_CYSCREEN);
        g_mon_count = 1;
    }
    if (g_mon_idx < 0 || g_mon_idx >= g_mon_count) g_mon_idx = 0;
}

static void active_mon_rect(RECT *out) {
    if (g_mon_count == 0) refresh_monitors();
    *out = g_mons[g_mon_idx];
}

// ---- DXGI Desktop Duplication GPU state ----
static int                     g_dxgi_tried   = 0;
static int                     g_dxgi_active  = 0;
static int                     g_dxgi_has_img = 0;
static ID3D11Device           *g_d3d_dev      = NULL;
static ID3D11DeviceContext    *g_d3d_ctx      = NULL;
static IDXGIOutputDuplication *g_dupl         = NULL;
static ID3D11Texture2D        *g_staging      = NULL;
static int                     g_dxgi_w       = 0;
static int                     g_dxgi_h       = 0;

// Shared capture generation counter read by h264_win32.c to skip RGBA->NV12 when desktop + cursor are idle.
uint64_t g_bd_win_frame_gen = 0;

// ---- Software cursor composite (saved background prevents trails on partial DXGI dirty updates) ----
#define BD_CUR_W 12
#define BD_CUR_H 18
static int     g_cur_saved = 0;
static int     g_cur_x     = 0;
static int     g_cur_y     = 0;
static int     g_cur_sw    = 0;
static int     g_cur_sh    = 0;
static uint8_t g_cur_bg[BD_CUR_W * BD_CUR_H * 4];

// 12x18 crisp standard white/black pointer sprite: 0=transparent, 1=black outline, 2=white fill
static const uint8_t BD_CUR_MASK[BD_CUR_H][BD_CUR_W] = {
    {1,0,0,0,0,0,0,0,0,0,0,0},
    {1,1,0,0,0,0,0,0,0,0,0,0},
    {1,2,1,0,0,0,0,0,0,0,0,0},
    {1,2,2,1,0,0,0,0,0,0,0,0},
    {1,2,2,2,1,0,0,0,0,0,0,0},
    {1,2,2,2,2,1,0,0,0,0,0,0},
    {1,2,2,2,2,2,1,0,0,0,0,0},
    {1,2,2,2,2,2,2,1,0,0,0,0},
    {1,2,2,2,2,2,2,2,1,0,0,0},
    {1,2,2,2,2,2,2,2,2,1,0,0},
    {1,2,2,2,2,2,2,2,2,2,1,0},
    {1,2,2,2,2,2,1,1,1,1,1,1},
    {1,2,2,1,2,2,1,0,0,0,0,0},
    {1,2,1,0,1,2,2,1,0,0,0,0},
    {1,1,0,0,1,2,2,1,0,0,0,0},
    {1,0,0,0,0,1,2,2,1,0,0,0},
    {0,0,0,0,0,1,2,2,1,0,0,0},
    {0,0,0,0,0,0,1,1,0,0,0,0},
};

static void cursor_restore(uint8_t *dst, int w, int h) {
    if (!g_cur_saved) return;
    size_t stride = (size_t)w * 4u;
    for (int dy = 0; dy < g_cur_sh; dy++) {
        int y = g_cur_y + dy;
        if (y < 0 || y >= h) continue;
        memcpy(dst + (size_t)y * stride + (size_t)g_cur_x * 4u,
               g_cur_bg + (size_t)dy * (size_t)g_cur_sw * 4u,
               (size_t)g_cur_sw * 4u);
    }
    g_cur_saved = 0;
}

static void cursor_draw(uint8_t *dst, int w, int h) {
    CURSORINFO ci;
    ci.cbSize = sizeof(ci);
    if (!GetCursorInfo(&ci) || !(ci.flags & CURSOR_SHOWING)) return;
    RECT mr;
    active_mon_rect(&mr);
    int cx = ci.ptScreenPos.x - mr.left;
    int cy = ci.ptScreenPos.y - mr.top;
    if (cx < 0 || cy < 0 || cx >= w || cy >= h) return;

    int sw = (cx + BD_CUR_W <= w) ? BD_CUR_W : (w - cx);
    int sh = (cy + BD_CUR_H <= h) ? BD_CUR_H : (h - cy);
    if (sw <= 0 || sh <= 0) return;

    size_t stride = (size_t)w * 4u;
    for (int dy = 0; dy < sh; dy++) {
        uint8_t *row = dst + (size_t)(cy + dy) * stride + (size_t)cx * 4u;
        memcpy(g_cur_bg + (size_t)dy * (size_t)sw * 4u, row, (size_t)sw * 4u);
        for (int dx = 0; dx < sw; dx++) {
            uint8_t m = BD_CUR_MASK[dy][dx];
            if (m == 1) {
                row[dx * 4] = 12; row[dx * 4 + 1] = 12; row[dx * 4 + 2] = 14; row[dx * 4 + 3] = 255;
            } else if (m == 2) {
                row[dx * 4] = 252; row[dx * 4 + 1] = 252; row[dx * 4 + 2] = 254; row[dx * 4 + 3] = 255;
            }
        }
    }
    g_cur_x = cx; g_cur_y = cy; g_cur_sw = sw; g_cur_sh = sh; g_cur_saved = 1;
}

static void ensure_dpi_and_timer(void) {
    if (!g_dpi_init) {
        SetProcessDPIAware();
        timeBeginPeriod(1); // Drops Windows Sleep/Clock granularity from 15.6 ms -> 1.0 ms.
        g_dpi_init = 1;
    }
}

static void swizzle_bgra_to_rgba_row(const uint8_t *restrict src_row, uint8_t *restrict dst_row, int w) {
    const uint64_t *restrict src64 = (const uint64_t *)src_row;
    uint64_t *restrict dst64 = (uint64_t *)dst_row;
    int pairs = w >> 1;
    for (int i = 0; i < pairs; i++) {
        uint64_t v = src64[i];
        uint64_t rb = ((v & 0x00FF000000FF0000ull) >> 16)
                    | ((v & 0x000000FF000000FFull) << 16);
        uint64_t g  = (v & 0x0000FF000000FF00ull);
        dst64[i] = rb | g | 0xFF000000FF000000ull;
    }
    if (w & 1) {
        uint32_t px = ((const uint32_t *)src_row)[w - 1];
        ((uint32_t *)dst_row)[w - 1] =
            ((px & 0x00FF0000u) >> 16) | (px & 0x0000FF00u) | ((px & 0x000000FFu) << 16) | 0xFF000000u;
    }
}

static void dxgi_shutdown(void) {
    if (g_staging) { ID3D11Texture2D_Release(g_staging); g_staging = NULL; }
    if (g_dupl)    { IDXGIOutputDuplication_Release(g_dupl); g_dupl = NULL; }
    if (g_d3d_ctx) { ID3D11DeviceContext_Release(g_d3d_ctx); g_d3d_ctx = NULL; }
    if (g_d3d_dev) { ID3D11Device_Release(g_d3d_dev); g_d3d_dev = NULL; }
    g_dxgi_active = 0;
    g_dxgi_has_img = 0;
    g_dxgi_w = 0;
    g_dxgi_h = 0;
}

static int dxgi_try_init(void) {
    if (g_dxgi_active) return 1;
    if (g_dxgi_tried) return 0;
    g_dxgi_tried = 1;

    D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1 };
    D3D_FEATURE_LEVEL got_level;
    HRESULT hr = D3D11CreateDevice(
        NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0,
        levels, 2, D3D11_SDK_VERSION,
        &g_d3d_dev, &got_level, &g_d3d_ctx);
    if (FAILED(hr) || !g_d3d_dev || !g_d3d_ctx) {
        dxgi_shutdown();
        return 0;
    }

    IDXGIDevice *dxgi_dev = NULL;
    hr = ID3D11Device_QueryInterface(g_d3d_dev, &IID_IDXGIDevice, (void **)&dxgi_dev);
    if (FAILED(hr) || !dxgi_dev) { dxgi_shutdown(); return 0; }

    IDXGIAdapter *adapter = NULL;
    hr = IDXGIDevice_GetAdapter(dxgi_dev, &adapter);
    IDXGIDevice_Release(dxgi_dev);
    if (FAILED(hr) || !adapter) { dxgi_shutdown(); return 0; }

    IDXGIOutput *output = NULL;
    hr = IDXGIAdapter_EnumOutputs(adapter, (UINT)g_mon_idx, &output);
    if (FAILED(hr) || !output) hr = IDXGIAdapter_EnumOutputs(adapter, 0, &output);
    IDXGIAdapter_Release(adapter);
    if (FAILED(hr) || !output) { dxgi_shutdown(); return 0; }

    IDXGIOutput1 *output1 = NULL;
    hr = IDXGIOutput_QueryInterface(output, &IID_IDXGIOutput1, (void **)&output1);
    IDXGIOutput_Release(output);
    if (FAILED(hr) || !output1) { dxgi_shutdown(); return 0; }

    hr = IDXGIOutput1_DuplicateOutput(output1, (IUnknown *)g_d3d_dev, &g_dupl);
    IDXGIOutput1_Release(output1);
    if (FAILED(hr) || !g_dupl) { dxgi_shutdown(); return 0; }

    DXGI_OUTDUPL_DESC desc;
    IDXGIOutputDuplication_GetDesc(g_dupl, &desc);
    g_dxgi_w = (int)desc.ModeDesc.Width;
    g_dxgi_h = (int)desc.ModeDesc.Height;
    if (g_dxgi_w <= 0 || g_dxgi_h <= 0) { dxgi_shutdown(); return 0; }

    D3D11_TEXTURE2D_DESC td;
    memset(&td, 0, sizeof(td));
    td.Width = (UINT)g_dxgi_w;
    td.Height = (UINT)g_dxgi_h;
    td.MipLevels = 1;
    td.ArraySize = 1;
    td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_STAGING;
    td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;

    hr = ID3D11Device_CreateTexture2D(g_d3d_dev, &td, NULL, &g_staging);
    if (FAILED(hr) || !g_staging) { dxgi_shutdown(); return 0; }

    g_dxgi_active = 1;
    return 1;
}

// Returns >0 on success (bytes written), 0 if DXGI timed out on idle desktop (dst untouched!), <0 on fatal fallback.
static int32_t dxgi_capture_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    if (!dxgi_try_init()) return -1;
    size_t need = (size_t)g_dxgi_w * (size_t)g_dxgi_h * 4u;
    if (out_w) *out_w = (uint32_t)g_dxgi_w;
    if (out_h) *out_h = (uint32_t)g_dxgi_h;
    if (!dst || dst_cap < need) return -2;

    DXGI_OUTDUPL_FRAME_INFO info;
    IDXGIResource *res = NULL;
    // Wait up to 16 ms for initial GPU frame, 0 ms non-blocking poll afterwards.
    UINT timeout_ms = g_dxgi_has_img ? 0u : 16u;
    HRESULT hr = IDXGIOutputDuplication_AcquireNextFrame(g_dupl, timeout_ms, &info, &res);
    if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
        if (g_dxgi_has_img) {
            // Desktop pixels unchanged — only redraw cursor & bump generation if cursor actually moved!
            CURSORINFO ci;
            ci.cbSize = sizeof(ci);
            int showing = GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING);
            int moved = (!showing && g_cur_saved) ||
                (showing && (!g_cur_saved || ci.ptScreenPos.x != g_cur_x || ci.ptScreenPos.y != g_cur_y));
            if (moved) {
                cursor_restore(dst, g_dxgi_w, g_dxgi_h);
                cursor_draw(dst, g_dxgi_w, g_dxgi_h);
                g_bd_win_frame_gen++;
            }
            return (int32_t)need;
        }
        return -1; // Fall back to GDI for initial cold frame.
    }
    if (FAILED(hr) || !res) {
        if (hr == DXGI_ERROR_ACCESS_LOST) {
            dxgi_shutdown();
            g_dxgi_tried = 0; // Allow clean re-init after display mode / UAC transition.
            g_cur_saved = 0;
        }
        return -1;
    }

    // Query DXGI dirty rectangles so unchanged screen areas skip CPU swizzle completely!
    RECT dirty_rects[64];
    UINT dirty_count = 0;
    int use_dirty = 0;
    if (g_dxgi_has_img && info.TotalMetadataBufferSize > 0 && info.AccumulatedFrames > 0) {
        UINT move_req = 0;
        DXGI_OUTDUPL_MOVE_RECT dummy_move[1];
        HRESULT mhr = IDXGIOutputDuplication_GetFrameMoveRects(g_dupl, sizeof(dummy_move), dummy_move, &move_req);
        if (SUCCEEDED(mhr) && move_req == 0) {
            UINT dreq = 0;
            HRESULT dhr = IDXGIOutputDuplication_GetFrameDirtyRects(g_dupl, sizeof(dirty_rects), dirty_rects, &dreq);
            if (SUCCEEDED(dhr) && dreq > 0 && (dreq / sizeof(RECT)) <= 64u) {
                dirty_count = dreq / (UINT)sizeof(RECT);
                use_dirty = 1;
            }
        }
    }

    ID3D11Texture2D *tex = NULL;
    hr = IDXGIResource_QueryInterface(res, &IID_ID3D11Texture2D, (void **)&tex);
    IDXGIResource_Release(res);
    if (FAILED(hr) || !tex) {
        IDXGIOutputDuplication_ReleaseFrame(g_dupl);
        return -1;
    }

    ID3D11DeviceContext_CopyResource(g_d3d_ctx, (ID3D11Resource *)g_staging, (ID3D11Resource *)tex);
    ID3D11Texture2D_Release(tex);
    IDXGIOutputDuplication_ReleaseFrame(g_dupl);

    D3D11_MAPPED_SUBRESOURCE mapped;
    hr = ID3D11DeviceContext_Map(g_d3d_ctx, (ID3D11Resource *)g_staging, 0, D3D11_MAP_READ, 0, &mapped);
    if (FAILED(hr) || !mapped.pData) return -1;

    cursor_restore(dst, g_dxgi_w, g_dxgi_h);

    const uint8_t *src_base = (const uint8_t *)mapped.pData;
    size_t dst_stride = (size_t)g_dxgi_w * 4u;
    if (use_dirty) {
        for (UINT i = 0; i < dirty_count; i++) {
            int l = dirty_rects[i].left   < 0 ? 0 : (int)dirty_rects[i].left;
            int t = dirty_rects[i].top    < 0 ? 0 : (int)dirty_rects[i].top;
            int r = dirty_rects[i].right  > g_dxgi_w ? g_dxgi_w : (int)dirty_rects[i].right;
            int b = dirty_rects[i].bottom > g_dxgi_h ? g_dxgi_h : (int)dirty_rects[i].bottom;
            // Align horizontal span to 2 pixels for 64-bit SWAR row swizzle.
            l &= ~1;
            int rw = r - l;
            if (rw <= 0 || b <= t) continue;
            for (int y = t; y < b; y++) {
                swizzle_bgra_to_rgba_row(
                    src_base + (size_t)y * mapped.RowPitch + (size_t)l * 4u,
                    dst + (size_t)y * dst_stride + (size_t)l * 4u,
                    rw);
            }
        }
    } else {
        for (int y = 0; y < g_dxgi_h; y++) {
            swizzle_bgra_to_rgba_row(src_base + (size_t)y * mapped.RowPitch, dst + (size_t)y * dst_stride, g_dxgi_w);
        }
    }
    ID3D11DeviceContext_Unmap(g_d3d_ctx, (ID3D11Resource *)g_staging, 0);
    cursor_draw(dst, g_dxgi_w, g_dxgi_h);
    g_dxgi_has_img = 1;
    g_bd_win_frame_gen++;
    return (int32_t)need;
}

// Fast 1-pass DXGI read for H.264: maps GPU staging BGRA directly into caller's NV12 converter
// without any intermediate 20 MB RGBA swizzle buffer!
// Returns: 1 = frame supplied to cb, 0 = desktop & cursor completely unchanged (idle skip!), <0 = DXGI unavailable.
int32_t bd_win_dxgi_read_bgra(
    int32_t (*cb)(const uint8_t *bgra, uint32_t pitch, uint32_t w, uint32_t h,
                  int32_t cur_x, int32_t cur_y, int32_t cur_vis, void *ud),
    void *ud,
    int32_t force_read
) {
    ensure_dpi_and_timer();
    if (!cb || !dxgi_try_init()) return -1;

    CURSORINFO ci;
    ci.cbSize = sizeof(ci);
    int cur_vis = GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING);
    RECT mr;
    active_mon_rect(&mr);
    int cur_x = cur_vis ? (int)(ci.ptScreenPos.x - mr.left) : -1;
    int cur_y = cur_vis ? (int)(ci.ptScreenPos.y - mr.top) : -1;
    static int s_last_cx = -9999, s_last_cy = -9999, s_last_cv = -1;
    int cur_moved = (cur_vis != s_last_cv) || (cur_vis && (cur_x != s_last_cx || cur_y != s_last_cy));

    DXGI_OUTDUPL_FRAME_INFO info;
    IDXGIResource *res = NULL;
    UINT timeout_ms = g_dxgi_has_img ? 0u : 16u;
    HRESULT hr = IDXGIOutputDuplication_AcquireNextFrame(g_dupl, timeout_ms, &info, &res);

    if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
        if (!g_dxgi_has_img) return -1;
        if (!force_read && !cur_moved) return 0; // Instant 0.01 ms idle skip!
        // Reuse already-populated GPU staging texture without CopyResource!
        D3D11_MAPPED_SUBRESOURCE mapped;
        hr = ID3D11DeviceContext_Map(g_d3d_ctx, (ID3D11Resource *)g_staging, 0, D3D11_MAP_READ, 0, &mapped);
        if (FAILED(hr) || !mapped.pData) return -1;
        int32_t rc = cb((const uint8_t *)mapped.pData, mapped.RowPitch, (uint32_t)g_dxgi_w, (uint32_t)g_dxgi_h, cur_x, cur_y, cur_vis, ud);
        ID3D11DeviceContext_Unmap(g_d3d_ctx, (ID3D11Resource *)g_staging, 0);
        s_last_cx = cur_x; s_last_cy = cur_y; s_last_cv = cur_vis;
        if (cur_moved) g_bd_win_frame_gen++;
        return rc >= 0 ? 1 : rc;
    }

    if (FAILED(hr) || !res) {
        if (hr == DXGI_ERROR_ACCESS_LOST) {
            dxgi_shutdown();
            g_dxgi_tried = 0;
            g_cur_saved = 0;
        }
        return -1;
    }

    ID3D11Texture2D *tex = NULL;
    hr = IDXGIResource_QueryInterface(res, &IID_ID3D11Texture2D, (void **)&tex);
    IDXGIResource_Release(res);
    if (FAILED(hr) || !tex) {
        IDXGIOutputDuplication_ReleaseFrame(g_dupl);
        return -1;
    }

    ID3D11DeviceContext_CopyResource(g_d3d_ctx, (ID3D11Resource *)g_staging, (ID3D11Resource *)tex);
    ID3D11Texture2D_Release(tex);
    IDXGIOutputDuplication_ReleaseFrame(g_dupl);

    D3D11_MAPPED_SUBRESOURCE mapped;
    hr = ID3D11DeviceContext_Map(g_d3d_ctx, (ID3D11Resource *)g_staging, 0, D3D11_MAP_READ, 0, &mapped);
    if (FAILED(hr) || !mapped.pData) return -1;

    int32_t rc = cb((const uint8_t *)mapped.pData, mapped.RowPitch, (uint32_t)g_dxgi_w, (uint32_t)g_dxgi_h, cur_x, cur_y, cur_vis, ud);
    ID3D11DeviceContext_Unmap(g_d3d_ctx, (ID3D11Resource *)g_staging, 0);
    g_dxgi_has_img = 1;
    s_last_cx = cur_x; s_last_cy = cur_y; s_last_cv = cur_vis;
    g_bd_win_frame_gen++;
    return rc >= 0 ? 1 : rc;
}

static void gdi_shutdown(void) {
    if (g_mem_dc) {
        if (g_old_bmp) { SelectObject(g_mem_dc, g_old_bmp); g_old_bmp = NULL; }
        DeleteDC(g_mem_dc);
        g_mem_dc = NULL;
    }
    if (g_dib) { DeleteObject(g_dib); g_dib = NULL; }
    g_bits = NULL;
    g_cached_w = 0;
    g_cached_h = 0;
}

static int ensure_dib(HDC screen_dc, int w, int h) {
    if (g_mem_dc && g_dib && g_bits && g_cached_w == w && g_cached_h == h) return 1;
    gdi_shutdown();

    g_mem_dc = CreateCompatibleDC(screen_dc);
    if (!g_mem_dc) return 0;

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth       = w;
    bmi.bmiHeader.biHeight      = -h;
    bmi.bmiHeader.biPlanes      = 1;
    bmi.bmiHeader.biBitCount    = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    g_dib = CreateDIBSection(screen_dc, &bmi, DIB_RGB_COLORS, &g_bits, NULL, 0);
    if (!g_dib || !g_bits) { DeleteDC(g_mem_dc); g_mem_dc = NULL; return 0; }
    g_old_bmp = SelectObject(g_mem_dc, g_dib);
    g_cached_w = w; g_cached_h = h;
    return 1;
}

int32_t bd_win_monitor_count(void) {
    ensure_dpi_and_timer();
    refresh_monitors();
    return (int32_t)g_mon_count;
}

int32_t bd_win_set_monitor(int32_t idx) {
    ensure_dpi_and_timer();
    refresh_monitors();
    if (idx < 0 || idx >= g_mon_count) idx = 0;
    if (idx != g_mon_idx) {
        g_mon_idx = idx;
        dxgi_shutdown();
        g_dxgi_tried = 0;
        g_cur_saved = 0;
        g_bd_win_frame_gen++;
    }
    return (int32_t)g_mon_idx;
}

int32_t bd_win_screen_size(uint32_t *out_w, uint32_t *out_h) {
    ensure_dpi_and_timer();
    RECT mr;
    active_mon_rect(&mr);
    int w = mr.right - mr.left;
    int h = mr.bottom - mr.top;
    if (w <= 0 || h <= 0) return -1;
    if (out_w) *out_w = (uint32_t)w;
    if (out_h) *out_h = (uint32_t)h;
    return 0;
}

int32_t bd_win_capture_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    ensure_dpi_and_timer();

    // Fast path: DXGI Desktop Duplication GPU capture (1-4 ms on 3440x1440, ~0 ms when unchanged).
    int32_t dxgi_rc = dxgi_capture_rgba(dst, dst_cap, out_w, out_h);
    if (dxgi_rc > 0) return dxgi_rc;

    // Fallback: persistent zero-OS-alloc GDI DIB capture + 64-bit SWAR swizzle (supports multi-monitor offsets!).
    RECT mr;
    active_mon_rect(&mr);
    int w = mr.right - mr.left;
    int h = mr.bottom - mr.top;
    if (w <= 0 || h <= 0) return -1;
    size_t need = (size_t)w * (size_t)h * 4u;
    if (out_w) *out_w = (uint32_t)w;
    if (out_h) *out_h = (uint32_t)h;
    if (!dst || dst_cap < need) return -2;

    HDC screen_dc = GetDC(NULL);
    if (!screen_dc) return -3;
    if (!ensure_dib(screen_dc, w, h)) { ReleaseDC(NULL, screen_dc); return -4; }

    BOOL ok = BitBlt(g_mem_dc, 0, 0, w, h, screen_dc, mr.left, mr.top, SRCCOPY);
    ReleaseDC(NULL, screen_dc);
    if (!ok) return -5;

    const uint8_t *src = (const uint8_t *)g_bits;
    size_t stride = (size_t)w * 4u;
    g_cur_saved = 0;
    for (int y = 0; y < h; y++) {
        swizzle_bgra_to_rgba_row(src + (size_t)y * stride, dst + (size_t)y * stride, w);
    }
    cursor_draw(dst, w, h);
    g_bd_win_frame_gen++;
    return (int32_t)need;
}

int32_t bd_win_mouse_move(uint16_t x, uint16_t y, uint16_t w, uint16_t h) {
    ensure_dpi_and_timer();
    if (w == 0 || h == 0) return -1;
    RECT mr;
    active_mon_rect(&mr);
    int mw = mr.right - mr.left;
    int mh = mr.bottom - mr.top;
    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (vw <= 1) vw = GetSystemMetrics(SM_CXSCREEN);
    if (vh <= 1) vh = GetSystemMetrics(SM_CYSCREEN);
    double abs_px_x = (double)mr.left + ((double)x * (double)(mw > 1 ? mw - 1 : 1)) / (double)(w > 1 ? w - 1 : 1);
    double abs_px_y = (double)mr.top  + ((double)y * (double)(mh > 1 ? mh - 1 : 1)) / (double)(h > 1 ? h - 1 : 1);
    double nx = (abs_px_x - (double)vx) * 65535.0 / (double)(vw > 1 ? vw - 1 : 1);
    double ny = (abs_px_y - (double)vy) * 65535.0 / (double)(vh > 1 ? vh - 1 : 1);
    if (nx < 0.0) nx = 0.0; if (nx > 65535.0) nx = 65535.0;
    if (ny < 0.0) ny = 0.0; if (ny > 65535.0) ny = 65535.0;

    INPUT inp;
    memset(&inp, 0, sizeof(inp));
    inp.type = INPUT_MOUSE;
    inp.mi.dx = (LONG)(nx + 0.5);
    inp.mi.dy = (LONG)(ny + 0.5);
    inp.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    return SendInput(1, &inp, sizeof(INPUT)) == 1 ? 0 : -1;
}

int32_t bd_win_mouse_button(uint8_t button, uint8_t down) {
    INPUT inp;
    memset(&inp, 0, sizeof(inp));
    inp.type = INPUT_MOUSE;
    if (button == 0) {
        inp.mi.dwFlags = down ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
    } else if (button == 1) {
        inp.mi.dwFlags = down ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
    } else if (button == 2) {
        inp.mi.dwFlags = down ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
    } else {
        return -1;
    }
    return SendInput(1, &inp, sizeof(INPUT)) == 1 ? 0 : -1;
}

int32_t bd_win_mouse_wheel(int16_t delta_y) {
    INPUT inp;
    memset(&inp, 0, sizeof(inp));
    inp.type = INPUT_MOUSE;
    inp.mi.dwFlags = MOUSEEVENTF_WHEEL;
    inp.mi.mouseData = (DWORD)(int32_t)delta_y;
    return SendInput(1, &inp, sizeof(INPUT)) == 1 ? 0 : -1;
}

static int is_extended_vk(uint16_t vk) {
    return vk == VK_RCONTROL || vk == VK_RMENU || vk == VK_LWIN || vk == VK_RWIN ||
           vk == VK_INSERT || vk == VK_DELETE || vk == VK_HOME || vk == VK_END ||
           vk == VK_PRIOR || vk == VK_NEXT ||
           vk == VK_LEFT || vk == VK_RIGHT || vk == VK_UP || vk == VK_DOWN ||
           vk == VK_DIVIDE || vk == VK_NUMLOCK || vk == VK_SNAPSHOT || vk == VK_APPS;
}

int32_t bd_win_key_event(uint16_t vk, uint8_t down) {
    INPUT inp;
    memset(&inp, 0, sizeof(inp));
    inp.type = INPUT_KEYBOARD;
    UINT sc = MapVirtualKeyW((UINT)vk, MAPVK_VK_TO_VSC);
    DWORD flags = down ? 0 : KEYEVENTF_KEYUP;
    if (is_extended_vk(vk)) flags |= KEYEVENTF_EXTENDEDKEY;
    // Use real hardware scancodes so DirectInput/RawInput games (e.g. WoW WASD) and desktop apps both work natively.
    if (sc != 0 && vk != VK_LWIN && vk != VK_RWIN) {
        inp.ki.wVk = 0;
        inp.ki.wScan = (WORD)(sc & 0xFFu);
        flags |= KEYEVENTF_SCANCODE;
    } else {
        inp.ki.wVk = (WORD)vk;
        inp.ki.wScan = (WORD)(sc & 0xFFu);
    }
    inp.ki.dwFlags = flags;
    return SendInput(1, &inp, sizeof(INPUT)) == 1 ? 0 : -1;
}

int32_t bd_win_key_unicode(uint16_t utf16, uint8_t down) {
    INPUT inp;
    memset(&inp, 0, sizeof(inp));
    inp.type = INPUT_KEYBOARD;
    inp.ki.wVk = 0;
    inp.ki.wScan = (WORD)utf16;
    inp.ki.dwFlags = KEYEVENTF_UNICODE | (down ? 0 : KEYEVENTF_KEYUP);
    return SendInput(1, &inp, sizeof(INPUT)) == 1 ? 0 : -1;
}

// Returns current clipboard sequence number (0 if clipboard is marked private by a password manager!).
uint32_t bd_win_clipboard_seq(void) {
    static UINT fmt_ignore = 0, fmt_excl = 0;
    if (!fmt_ignore) {
        fmt_ignore = RegisterClipboardFormatW(L"Clipboard Viewer Ignore");
        fmt_excl = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    }
    if ((fmt_ignore && IsClipboardFormatAvailable(fmt_ignore)) ||
        (fmt_excl && IsClipboardFormatAvailable(fmt_excl))) {
        return 0u;
    }
    return (uint32_t)GetClipboardSequenceNumber();
}

int32_t bd_win_clipboard_get(uint8_t *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return -1;
    if (bd_win_clipboard_seq() == 0u) return 0; // Never exfiltrate password-manager entries!
    if (!OpenClipboard(NULL)) return -2;
    HANDLE hdata = GetClipboardData(CF_UNICODETEXT);
    if (!hdata) { CloseClipboard(); return 0; }
    const wchar_t *wstr = (const wchar_t *)GlobalLock(hdata);
    if (!wstr) { CloseClipboard(); return -3; }
    int needed = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, (char *)dst, (int)dst_cap, NULL, NULL);
    GlobalUnlock(hdata);
    CloseClipboard();
    if (needed <= 0) return -4;
    return needed - 1;
}

int32_t bd_win_clipboard_set(const uint8_t *src, size_t len) {
    if (!src) return -1;
    int wlen = MultiByteToWideChar(CP_UTF8, 0, (const char *)src, (int)len, NULL, 0);
    if (wlen < 0) return -2;
    HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE, (size_t)(wlen + 1) * sizeof(wchar_t));
    if (!hmem) return -3;
    wchar_t *wbuf = (wchar_t *)GlobalLock(hmem);
    if (!wbuf) { GlobalFree(hmem); return -4; }
    MultiByteToWideChar(CP_UTF8, 0, (const char *)src, (int)len, wbuf, wlen);
    wbuf[wlen] = L'\0';
    GlobalUnlock(hmem);
    if (!OpenClipboard(NULL)) { GlobalFree(hmem); return -5; }
    EmptyClipboard();
    if (!SetClipboardData(CF_UNICODETEXT, hmem)) { CloseClipboard(); GlobalFree(hmem); return -6; }
    CloseClipboard();
    return 0;
}

static void bd_win_config_path_w(const wchar_t *name, wchar_t out[MAX_PATH]) {
    wchar_t lad[MAX_PATH] = {0};
    if (!GetEnvironmentVariableW(L"LOCALAPPDATA", lad, MAX_PATH)) wcscpy(lad, L".");
    wchar_t dir[MAX_PATH];
    _snwprintf(dir, MAX_PATH, L"%ls\\BloodDesk", lad);
    CreateDirectoryW(dir, NULL);
    _snwprintf(out, MAX_PATH, L"%ls\\%ls", dir, name);
}

int32_t bd_win_load_identity(uint8_t *out_seed, size_t cap) {
    if (!out_seed || cap < 32u) return 0;
    wchar_t path[MAX_PATH];
    bd_win_config_path_w(L"identity.bin", path);
    FILE *f = _wfopen(path, L"rb");
    if (!f) return 0;
    size_t n = fread(out_seed, 1, 32u, f);
    fclose(f);
    return n == 32u ? 32 : 0;
}

int32_t bd_win_save_identity(const uint8_t *seed, size_t len) {
    if (!seed || len < 32u) return -1;
    wchar_t path[MAX_PATH];
    bd_win_config_path_w(L"identity.bin", path);
    FILE *f = _wfopen(path, L"wb");
    if (!f) return -2;
    size_t n = fwrite(seed, 1, 32u, f);
    fclose(f);
    return n == 32u ? 0 : -3;
}

int32_t bd_win_load_password_hash(uint8_t *dst, size_t cap) {
    if (!dst || cap < 16u) return 0;
    wchar_t path[MAX_PATH];
    bd_win_config_path_w(L"config.ini", path);
    FILE *f = _wfopen(path, L"r");
    if (!f) return 0;
    char line[256];
    int32_t res = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "pass_hash=", 10) == 0) {
            char *val = line + 10;
            char *nl = strpbrk(val, "\r\n");
            if (nl) *nl = '\0';
            size_t len = strlen(val);
            if (len > 0 && len <= cap) {
                memcpy(dst, val, len);
                res = (int32_t)len;
            }
            break;
        }
    }
    fclose(f);
    return res;
}

// Writes a sanitized file transfer chunk safely inside %USERPROFILE%\Downloads\BloodDesk\ (64 MiB cap, zero path traversal).
int32_t bd_win_file_write_chunk(
    const uint8_t *name, size_t name_len,
    uint64_t offset,
    const uint8_t *data, size_t data_len
) {
    if (!name || name_len == 0 || offset + data_len > (64ull * 1024ull * 1024ull)) return -1;
    char clean[128];
    size_t clen = 0;
    for (size_t i = 0; i < name_len && clen < 110; i++) {
        uint8_t c = name[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
            clean[clen++] = (char)c;
        } else if (c == ' ') {
            clean[clen++] = '_';
        }
    }
    // Strip leading dots to prevent hidden/traversal names like ".." or ".bashrc"
    size_t start = 0;
    while (start < clen && clean[start] == '.') start++;
    if (start >= clen) { memcpy(clean, "file.bin", 9); }
    else if (start > 0) { memmove(clean, clean + start, clen - start); clean[clen - start] = '\0'; }
    else { clean[clen] = '\0'; }

    wchar_t prof[MAX_PATH] = {0}, dl[MAX_PATH], dir[MAX_PATH], wname[128], full[MAX_PATH];
    if (!GetEnvironmentVariableW(L"USERPROFILE", prof, MAX_PATH)) wcscpy(prof, L".");
    _snwprintf(dl, MAX_PATH, L"%ls\\Downloads", prof);
    CreateDirectoryW(dl, NULL);
    _snwprintf(dir, MAX_PATH, L"%ls\\BloodDesk", dl);
    CreateDirectoryW(dir, NULL);
    MultiByteToWideChar(CP_UTF8, 0, clean, -1, wname, 128);
    _snwprintf(full, MAX_PATH, L"%ls\\%ls", dir, wname);

    FILE *f = _wfopen(full, offset == 0 ? L"wb" : L"r+b");
    if (!f && offset > 0) f = _wfopen(full, L"wb");
    if (!f) return -2;
    if (offset > 0 && _fseeki64(f, (long long)offset, SEEK_SET) != 0) { fclose(f); return -3; }
    size_t wr = (data && data_len > 0) ? fwrite(data, 1, data_len, f) : 0;
    fclose(f);
    return (wr == data_len) ? (int32_t)wr : -4;
}

// Releases idle DXGI/GDI capture textures and asks Windows to trim the working set down to bare minimum RSS.
void bd_win_trim_memory(void) {
    dxgi_shutdown();
    g_dxgi_tried = 0;
    g_cur_saved = 0;
    gdi_shutdown();
    SetProcessWorkingSetSize(GetCurrentProcess(), (SIZE_T)-1, (SIZE_T)-1);
}

// ---- Non-blocking IPv4 UDP video transport (0 Head-of-Line blocking for RS-FEC WAN streaming) ----
static SOCKET g_udp_sock = INVALID_SOCKET;
static int    g_wsa_udp  = 0;

void bd_udp_close(void) {
    if (g_udp_sock != INVALID_SOCKET) {
        closesocket(g_udp_sock);
        g_udp_sock = INVALID_SOCKET;
    }
}

int32_t bd_udp_open(uint16_t port) {
    if (!g_wsa_udp) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
        g_wsa_udp = 1;
    }
    bd_udp_close();
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return -2;

    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    int buf_sz = 2 * 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&buf_sz, sizeof(buf_sz));
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&buf_sz, sizeof(buf_sz));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        if (port != 0) {
            sa.sin_port = 0;
            if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
                closesocket(s);
                return -3;
            }
        } else {
            closesocket(s);
            return -3;
        }
    }
    int slen = sizeof(sa);
    if (getsockname(s, (struct sockaddr *)&sa, &slen) != 0) {
        closesocket(s);
        return -4;
    }
    g_udp_sock = s;
    return (int32_t)ntohs(sa.sin_port);
}

int32_t bd_udp_send(uint32_t dst_ip_be, uint16_t dst_port, const uint8_t *data, size_t len) {
    if (g_udp_sock == INVALID_SOCKET || !data || len == 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = dst_ip_be;
    sa.sin_port = htons(dst_port);
    int rc = sendto(g_udp_sock, (const char *)data, (int)len, 0, (const struct sockaddr *)&sa, sizeof(sa));
    return rc >= 0 ? (int32_t)rc : -1;
}

int32_t bd_udp_recv(uint8_t *dst, size_t cap, uint32_t *out_ip_be, uint16_t *out_port) {
    if (g_udp_sock == INVALID_SOCKET || !dst || cap == 0) return -1;
    struct sockaddr_in from;
    int flen = sizeof(from);
    int rc = recvfrom(g_udp_sock, (char *)dst, (int)cap, 0, (struct sockaddr *)&from, &flen);
    if (rc < 0) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAECONNRESET || err == WSAEINTR) return 0;
        return -1;
    }
    if (out_ip_be) *out_ip_be = from.sin_addr.s_addr;
    if (out_port)  *out_port  = ntohs(from.sin_port);
    return (int32_t)rc;
}

// Linux-only supervisor pipe. Windows continues to use --gui-ipc.
int32_t bd_desktop_ready(const uint8_t *data, size_t len) {
    (void)data; (void)len;
    return -1;
}
