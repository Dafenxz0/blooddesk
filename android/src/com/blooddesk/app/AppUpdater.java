package com.blooddesk.app;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * Zero-dependency GitHub Releases update checker and direct APK downloader for BloodDesk Android.
 * Pure java.net.HttpURLConnection (no OkHttp/Retrofit) — keeps APK under 170 KB.
 */
public final class AppUpdater {
    public static final String REPO = "Dafenxz0/blooddesk";
    public static final String LATEST_API = "https://api.github.com/repos/" + REPO + "/releases/latest";

    public interface CheckCallback {
        void onUpdateAvailable(String latestTag, String releaseUrl, String apkUrl);
    }

    public interface DownloadCallback {
        void onProgress(int pct);
        void onReady(File apkFile);
        void onError(String reason);
    }

    public static int[] parseSemver(String raw) {
        if (raw == null) return null;
        String s = raw.trim();
        if (s.startsWith("v") || s.startsWith("V")) s = s.substring(1);
        int dash = s.indexOf('-');
        if (dash > 0) s = s.substring(0, dash);
        String[] parts = s.split("\\.");
        if (parts.length < 2) return null;
        try {
            int maj = Integer.parseInt(parts[0]);
            int min = Integer.parseInt(parts[1]);
            int pat = parts.length >= 3 ? Integer.parseInt(parts[2]) : 0;
            if (maj < 0 || min < 0 || pat < 0) return null;
            return new int[] { maj, min, pat };
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static boolean isNewerVersion(String latestTag, String currentVersion) {
        int[] l = parseSemver(latestTag);
        int[] c = parseSemver(currentVersion);
        if (l == null || c == null) return false;
        if (l[0] != c[0]) return l[0] > c[0];
        if (l[1] != c[1]) return l[1] > c[1];
        return l[2] > c[2];
    }

    public static String extractTagName(String json) {
        if (json == null) return null;
        int idx = json.indexOf("\"tag_name\"");
        if (idx < 0) return null;
        int colon = json.indexOf(':', idx + 10);
        if (colon < 0) return null;
        int q1 = json.indexOf('"', colon + 1);
        if (q1 < 0) return null;
        int q2 = json.indexOf('"', q1 + 1);
        if (q2 <= q1 + 1 || q2 - q1 > 32) return null;
        String tag = json.substring(q1 + 1, q2);
        for (int i = 0; i < tag.length(); i++) {
            char ch = tag.charAt(i);
            if (!((ch >= '0' && ch <= '9') || ch == '.' || ch == 'v' || ch == 'V')) return null;
        }
        return tag;
    }

    public static void checkLatestAsync(final String currentVersion, final CheckCallback cb) {
        Thread t = new Thread(() -> {
            HttpURLConnection conn = null;
            try {
                conn = (HttpURLConnection) new URL(LATEST_API).openConnection();
                conn.setConnectTimeout(6000);
                conn.setReadTimeout(6000);
                conn.setRequestProperty("User-Agent", "BloodDesk-Android/" + currentVersion);
                conn.setRequestProperty("Accept", "application/vnd.github+json");
                if (conn.getResponseCode() != 200) return;
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                try (InputStream is = conn.getInputStream()) {
                    int n;
                    while ((n = is.read(buf)) > 0 && bos.size() < 65536) bos.write(buf, 0, n);
                }
                String tag = extractTagName(new String(bos.toByteArray(), StandardCharsets.UTF_8));
                if (tag != null && isNewerVersion(tag, currentVersion)) {
                    String relUrl = "https://github.com/" + REPO + "/releases/tag/" + tag;
                    String apkUrl = "https://github.com/" + REPO + "/releases/download/" + tag + "/blooddesk-android.apk";
                    cb.onUpdateAvailable(tag, relUrl, apkUrl);
                }
            } catch (Exception ignored) {
            } finally {
                if (conn != null) conn.disconnect();
            }
        }, "bdk-update-check");
        t.setDaemon(true);
        t.start();
    }

    private static final long MAX_APK_BYTES = 20L * 1024L * 1024L;

    private static boolean isAllowedDownloadUrl(String raw) {
        try {
            URL u = new URL(raw);
            if (!"https".equalsIgnoreCase(u.getProtocol())) return false;
            String h = u.getHost();
            if (h == null) return false;
            String hl = h.toLowerCase(java.util.Locale.US);
            return "github.com".equals(hl) || hl.endsWith(".githubusercontent.com");
        } catch (Exception e) {
            return false;
        }
    }

    public static void downloadApkAsync(final String apkUrl, final File destFile, final DownloadCallback cb) {
        Thread t = new Thread(() -> {
            HttpURLConnection conn = null;
            File tmp = new File(destFile.getParentFile(), destFile.getName() + ".part");
            try {
                if (!isAllowedDownloadUrl(apkUrl)) {
                    cb.onError("Disallowed download URL");
                    return;
                }
                String target = apkUrl;
                boolean got200 = false;
                for (int hop = 0; hop < 5; hop++) {
                    conn = (HttpURLConnection) new URL(target).openConnection();
                    conn.setConnectTimeout(10000);
                    conn.setReadTimeout(30000);
                    conn.setInstanceFollowRedirects(false);
                    conn.setRequestProperty("User-Agent", "BloodDesk-Android");
                    int code = conn.getResponseCode();
                    if (code >= 300 && code < 400) {
                        String loc = conn.getHeaderField("Location");
                        conn.disconnect();
                        conn = null;
                        if (loc == null || !isAllowedDownloadUrl(loc)) {
                            cb.onError("Invalid redirect");
                            return;
                        }
                        target = loc;
                        continue;
                    }
                    if (code != 200) {
                        cb.onError("HTTP " + code);
                        return;
                    }
                    got200 = true;
                    break;
                }
                if (!got200 || conn == null) {
                    cb.onError("Too many redirects");
                    return;
                }
                long total = conn.getContentLengthLong();
                if (total > MAX_APK_BYTES) {
                    cb.onError("APK exceeds 20 MiB limit");
                    return;
                }
                long got = 0;
                int lastPct = -1;
                byte[] head = new byte[4];
                int headLen = 0;
                try (InputStream is = conn.getInputStream(); FileOutputStream fos = new FileOutputStream(tmp)) {
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = is.read(buf)) > 0) {
                        got += n;
                        if (got > MAX_APK_BYTES) {
                            tmp.delete();
                            cb.onError("APK exceeds 20 MiB limit");
                            return;
                        }
                        if (headLen < 4) {
                            int cp = Math.min(4 - headLen, n);
                            System.arraycopy(buf, 0, head, headLen, cp);
                            headLen += cp;
                        }
                        fos.write(buf, 0, n);
                        if (total > 0) {
                            int pct = (int) Math.min(99L, (got * 100L) / total);
                            if (pct != lastPct) {
                                lastPct = pct;
                                cb.onProgress(pct);
                            }
                        }
                    }
                }
                // Verify valid ZIP/APK header (PK\x03\x04) and minimum size before installing
                if (headLen < 4 || head[0] != 'P' || head[1] != 'K' || head[2] != 3 || head[3] != 4 || got < 50000) {
                    tmp.delete();
                    cb.onError("Invalid APK payload");
                    return;
                }
                if (destFile.exists()) destFile.delete();
                if (!tmp.renameTo(destFile)) {
                    tmp.delete();
                    cb.onError("Rename failed");
                    return;
                }
                cb.onProgress(100);
                cb.onReady(destFile);
            } catch (Exception e) {
                tmp.delete();
                cb.onError(e.getMessage() != null ? e.getMessage() : "Download failed");
            } finally {
                if (conn != null) conn.disconnect();
            }
        }, "bdk-update-dl");
        t.setDaemon(true);
        t.start();
    }
}
