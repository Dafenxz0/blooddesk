// Exercise the real HUD, menu contents and BDK1 frames without a desktop session.
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <winhttp.h>
#include <assert.h>

static int pick(HMENU menu);
static DWORD record_packet(const unsigned char *data, DWORD size);
#define TrackPopupMenu(menu, ...) pick(menu)
#define WinHttpWebSocketSend(ws, type, data, size) record_packet(data, size)
#include "../native/viewer_win32.c"

static int choice, menus, sends, last_target;
static uint64_t host_tx_seq = 1;

static DWORD record_packet(const unsigned char *data, DWORD size) {
    assert(size == 16 + 17 + 16 && !memcmp(data, "BDK1", 4));
    assert(data[4] == BD_KIND_ENCRYPTED && rd_u32le(data + 12) == 17 + 16);
    uint8_t nonce[12] = {'B','D','2', 2};
    wr_u64le(nonce + 4, (uint64_t)rd_u32le(data + 8));
    static const uint8_t aad[4] = {'B','D','K','2'};
    uint8_t pt[17], tag[16];
    memcpy(tag, data + 16 + 17, 16);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce; info.cbNonce = 12;
    info.pbAuthData = (PUCHAR)aad; info.cbAuthData = 4;
    info.pbTag = tag; info.cbTag = 16;
    ULONG out_len = 0;
    assert(BCryptDecrypt(g_vw.gcm.hTx, (PUCHAR)(data + 16), 17, &info, NULL, 0, pt, 17, &out_len, 0) == 0);
    assert(out_len == 17 && !memcmp(pt, "BDK1", 4));
    assert(pt[4] == BD_KIND_SWITCH_MONITOR && rd_u32le(pt + 12) == 1);
    last_target = pt[16];
    ++sends;
    return ERROR_SUCCESS;
}

static void report(uint8_t count, uint8_t active) {
    uint8_t frame[18] = { 'B','D','K','1', BD_KIND_MONITOR_INFO };
    frame[12] = 2;
    frame[16] = count;
    frame[17] = active;
    uint64_t sq = host_tx_seq++;
    uint8_t nonce[12] = {'B','D','2', 1};
    wr_u64le(nonce + 4, sq);
    static const uint8_t aad[4] = {'B','D','K','2'};
    uint8_t outer[16 + 18 + 16] = { 'B','D','K','1', BD_KIND_ENCRYPTED, 1 };
    wr_u32le(outer + 8, (uint32_t)sq);
    wr_u32le(outer + 12, 18 + 16);
    uint8_t tag[16] = {0};
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce; info.cbNonce = 12;
    info.pbAuthData = (PUCHAR)aad; info.cbAuthData = 4;
    info.pbTag = tag; info.cbTag = 16;
    ULONG out_len = 0;
    assert(BCryptEncrypt(g_vw.gcm.hRx, frame, sizeof(frame), &info, NULL, 0, outer + 16, sizeof(frame), &out_len, 0) == 0);
    memcpy(outer + 16 + out_len, tag, 16);
    vw_dispatch_bdk_frame(outer, sizeof(outer));
    MSG msg;
    while (PeekMessageW(&msg, g_vw.hwnd, WM_BD_MONITOR_INFO, WM_BD_MONITOR_INFO, PM_REMOVE))
        viewer_wndproc(msg.hwnd, msg.message, msg.wParam, msg.lParam);
}

static int pick(HMENU menu) {
    ++menus;
    assert(GetMenuItemCount(menu) == g_vw.mon_count);
    for (int i = 0; i < g_vw.mon_count; ++i) {
        assert(GetMenuItemID(menu, i) == i + 1);
        assert(!!(GetMenuState(menu, i, MF_BYPOSITION) & MF_CHECKED) == (i == g_vw.mon_active));
    }
    if (choice == -1) { report(2, 0); return 2; } // Changed while the menu was open.
    return choice;
}

int main(void) {
    InitializeCriticalSection(&g_vw.tx_cs);
    InitializeCriticalSection(&g_vw.rx_cs);
    uint8_t c2h[32] = {1}, h2c[32] = {2};
    assert(gcm_init(&g_vw.gcm, c2h, h2c) == 0);
    g_vw.e2ee_on = 1;
    g_vw.hwnd = CreateWindowW(L"STATIC", L"", WS_POPUP, 0, 0, 800, 32, NULL, NULL, NULL, NULL);
    assert(g_vw.hwnd);
    g_vw.running = g_vw.authed = 1;
    g_vw.hWs = (HINTERNET)1;
    int right = 800 - 10;
    for (int i = 6; i > HUD_MON; --i) right -= HUD_BTN_W[i] + 6;
    LPARAM arrow = MAKELPARAM(right - 5, 16), cycle = MAKELPARAM(right - HUD_ARROW_W - 5, 16);
    hud_wndproc(g_vw.hwnd, WM_LBUTTONUP, 0, arrow); // No MonitorInfo yet.
    report(1, 0);
    hud_wndproc(g_vw.hwnd, WM_LBUTTONUP, 0, arrow);
    hud_wndproc(g_vw.hwnd, WM_LBUTTONUP, 0, cycle);
    assert(!menus && !sends);
    report(3, 0);
    choice = 3;
    hud_wndproc(g_vw.hwnd, WM_LBUTTONUP, 0, arrow);
    assert(menus == 1 && sends == 1 && last_target == 2 && g_vw.mon_active == 0);
    report(3, 2);
    report(0, 0);
    report(2, 2);
    assert(g_vw.mon_count == 3 && g_vw.mon_active == 2);
    hud_wndproc(g_vw.hwnd, WM_LBUTTONUP, 0, arrow); // Already selected.
    choice = 0;
    hud_wndproc(g_vw.hwnd, WM_LBUTTONUP, 0, arrow); // Cancelled.
    choice = -1;
    hud_wndproc(g_vw.hwnd, WM_LBUTTONUP, 0, arrow);
    assert(menus == 4 && sends == 1 && g_vw.mon_count == 2);
    hud_wndproc(g_vw.hwnd, WM_LBUTTONUP, 0, cycle);
    assert(sends == 2 && last_target == 255 && g_vw.mon_active == 0);
    report(2, 1);
    choice = 1;
    hud_wndproc(g_vw.hwnd, WM_LBUTTONUP, 0, arrow);
    assert(sends == 3 && last_target == 0 && g_vw.mon_active == 1);
    report(1, 0);
    hud_wndproc(g_vw.hwnd, WM_LBUTTONUP, 0, cycle);
    assert(sends == 3 && g_vw.mon_count == 1 && g_vw.mon_active == 0);
    DestroyWindow(g_vw.hwnd);
    gcm_close(&g_vw.gcm);
    DeleteCriticalSection(&g_vw.rx_cs);
    DeleteCriticalSection(&g_vw.tx_cs);
    puts("Windows viewer monitor picker passed");
    return 0;
}
