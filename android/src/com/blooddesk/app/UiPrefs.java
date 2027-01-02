package com.blooddesk.app;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Persistent preferences for BloodDesk v1.0.0 mobile display, input, gaming, and 8-language i18n.
 */
public final class UiPrefs {
    private static final String PREF = "blooddesk_ui_prefs_v4";

    public boolean touchMode = false;          // false = Mouse/Trackpad mode, true = Direct Touch mode
    public boolean lockCanvas = false;         // Lock zoom/pan canvas
    public int pointerSpeed = 1;               // 0 = Precise, 1 = Normal, 2 = Fast
    public boolean autoFollowCursor = true;
    public boolean scrollRail = true;
    public boolean localCursor = true;
    public boolean haptics = true;
    public boolean showTelemetry = true;
    public boolean gamePadEnabled = false;     // Holdable WASD + Space + L/R + 1-4 gaming overlay
    public String langCode = "";               // "" = auto OS locale, or es/en/fr/de/pt/it/ja/zh
    public String updateChannel = "stable";    // "stable" or "nightly"

    private final SharedPreferences sp;

    public UiPrefs(Context ctx) {
        sp = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE);
        touchMode = sp.getBoolean("touch_mode", false);
        lockCanvas = sp.getBoolean("lock_canvas", false);
        pointerSpeed = sp.getInt("pointer_speed", 1);
        autoFollowCursor = sp.getBoolean("auto_follow", true);
        scrollRail = sp.getBoolean("scroll_rail", true);
        localCursor = sp.getBoolean("local_cursor", true);
        haptics = sp.getBoolean("haptics", true);
        showTelemetry = sp.getBoolean("show_telemetry", true);
        gamePadEnabled = sp.getBoolean("gamepad", false);
        langCode = sp.getString("lang_code", "");
        updateChannel = sp.getString("update_channel", "stable");
        I18n.applySavedLang(langCode);
    }

    public void save() {
        sp.edit()
                .putBoolean("touch_mode", touchMode)
                .putBoolean("lock_canvas", lockCanvas)
                .putInt("pointer_speed", pointerSpeed)
                .putBoolean("auto_follow", autoFollowCursor)
                .putBoolean("scroll_rail", scrollRail)
                .putBoolean("local_cursor", localCursor)
                .putBoolean("haptics", haptics)
                .putBoolean("show_telemetry", showTelemetry)
                .putBoolean("gamepad", gamePadEnabled)
                .putString("lang_code", langCode)
                .putString("update_channel", updateChannel)
                .apply();
    }

    public float pointerGainMultiplier() {
        if (pointerSpeed == 0) return 0.72f;
        if (pointerSpeed == 2) return 1.45f;
        return 1.0f;
    }
}
