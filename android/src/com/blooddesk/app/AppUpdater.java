package com.blooddesk.app;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * Zero-dependency GitHub Releases update checker and SHA256SUMS-verified APK downloader for BloodDesk Android.
 * Pure java.net.HttpURLConnection (no OkHttp/Retrofit) — keeps APK under 170 KB.
 */
public final class AppUpdater {
    public static final String REPO = "Dafenxz0/blooddesk";
    public static final String LATEST_API = "https://api.github.com/repos/" + REPO + "/releases/latest";
    public static final String NIGHTLY_API = "https://api.github.com/repos/" + REPO + "/releases?per_page=1";
    public static final String APK_ASSET = "blooddesk-android.apk";
    private static final int MAX_SUMS_BYTES = 65536;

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

    private static boolean hasPrerelease(String raw) {
        if (raw == null) return false;
        String s = raw.trim();
        if (s.startsWith("v") || s.startsWith("V")) s = s.substring(1);
        return s.indexOf('-') > 0;
    }

    public static boolean isNewerVersion(String latestTag, String currentVersion) {
        int[] l = parseSemver(latestTag);
        int[] c = parseSemver(currentVersion);
        if (l == null || c == null) return false;
        if (l[0] != c[0]) return l[0] > c[0];
        if (l[1] != c[1]) return l[1] > c[1];
        if (l[2] != c[2]) return l[2] > c[2];
        return !hasPrerelease(latestTag) && hasPrerelease(currentVersion);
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
            boolean ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
                    || ch == '.' || ch == '-';
            if (!ok) return null;
        }
        return tag;
    }

    /** Extracts lowercase 64-char SHA-256 hex for an exact asset filename from SHA256SUMS text. */
    public static String parseSha256Sums(String sumsText, String assetName) {
        if (sumsText == null || assetName == null || assetName.isEmpty()) return null;
        String[] lines = sumsText.split("\\r?\\n");
        for (String raw : lines) {
            String line = raw.trim();
            if (line.length() < 66) continue;
            int sp = line.indexOf(' ');
            int tb = line.indexOf('\t');
            int sep = (sp >= 0 && tb >= 0) ? Math.min(sp, tb) : Math.max(sp, tb);
            if (sep != 64) continue;
            String hex = line.substring(0, 64).toLowerCase(Locale.US);
            boolean isHex = true;
            for (int i = 0; i < 64; i++) {
                char c = hex.charAt(i);
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { isHex = false; break; }
            }
            if (!isHex) continue;
            String rest = line.substring(sep).trim();
            if (rest.startsWith("*")) rest = rest.substring(1);
            if (assetName.equals(rest)) return hex;
        }
        return null;
    }

    public static String deriveSumsUrl(String apkUrl) {
        if (apkUrl == null) return null;
        int slash = apkUrl.lastIndexOf('/');
        if (slash <= 8) return null;
        return apkUrl.substring(0, slash + 1) + "SHA256SUMS";
    }

    public static void checkLatestAsync(final String currentVersion, final CheckCallback cb) {
        checkLatestAsync(currentVersion, "stable", cb);
    }

    public static void checkLatestAsync(final String currentVersion, final String channel, final CheckCallback cb) {
        final boolean nightly = "nightly".equalsIgnoreCase(channel);
        final String apiUrl = nightly ? NIGHTLY_API : LATEST_API;
        Thread t = new Thread(() -> {
            HttpURLConnection conn = null;
            try {
                conn = (HttpURLConnection) new URL(apiUrl).openConnection();
                conn.setConnectTimeout(6000);
                conn.setReadTimeout(6000);
                conn.setRequestProperty("User-Agent", "BloodDesk-Android/" + currentVersion);
                conn.setRequestProperty("Accept", "application/vnd.github+json");
                if (conn.getResponseCode() != 200) return;
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                try (InputStream is = conn.getInputStream()) {
                    int n;
                    while ((n = is.read(buf)) > 0 && bos.size() < MAX_SUMS_BYTES) bos.write(buf, 0, n);
                }
                String tag = extractTagName(new String(bos.toByteArray(), StandardCharsets.UTF_8));
                if (tag != null && isNewerVersion(tag, currentVersion)) {
                    String relUrl = "https://github.com/" + REPO + "/releases/tag/" + tag;
                    String apkUrl = "https://github.com/" + REPO + "/releases/download/" + tag + "/" + APK_ASSET;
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

    static boolean isAllowedDownloadUrl(String raw) {
        try {
            URL u = new URL(raw);
            if (!"https".equalsIgnoreCase(u.getProtocol())) return false;
            if (u.getUserInfo() != null) return false;
            int port = u.getPort();
            if (port != -1 && port != 443) return false;
            String h = u.getHost();
            if (h == null) return false;
            String hl = h.toLowerCase(java.util.Locale.US);
            return "github.com".equals(hl) || hl.endsWith(".githubusercontent.com");
        } catch (Exception e) {
            return false;
        }
    }

    private static HttpURLConnection openAllowlistedHttps(String rawUrl, int readTimeoutMs) throws Exception {
        if (!isAllowedDownloadUrl(rawUrl)) throw new SecurityException("Disallowed download URL");
        String target = rawUrl;
        for (int hop = 0; hop < 5; hop++) {
            HttpURLConnection conn = (HttpURLConnection) new URL(target).openConnection();
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(readTimeoutMs);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("User-Agent", "BloodDesk-Android");
            int code = conn.getResponseCode();
            if (code >= 300 && code < 400) {
                String loc = conn.getHeaderField("Location");
                conn.disconnect();
                if (loc == null || loc.isEmpty()) throw new SecurityException("Invalid redirect");
                String resolved = new URL(new URL(target), loc).toString();
                if (!isAllowedDownloadUrl(resolved)) throw new SecurityException("Invalid redirect");
                target = resolved;
                continue;
            }
            if (code != 200) {
                conn.disconnect();
                throw new java.io.IOException("HTTP " + code);
            }
            return conn;
        }
        throw new java.io.IOException("Too many redirects");
    }

    private static String fetchSha256Sums(String sumsUrl) throws Exception {
        HttpURLConnection conn = openAllowlistedHttps(sumsUrl, 10000);
        try (InputStream is = conn.getInputStream()) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) > 0) {
                if (bos.size() + n > MAX_SUMS_BYTES) throw new java.io.IOException("SHA256SUMS exceeds 64 KiB");
                bos.write(buf, 0, n);
            }
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        } finally {
            conn.disconnect();
        }
    }

    private static String sha256FileHex(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] buf = new byte[16384];
        try (FileInputStream fis = new FileInputStream(f)) {
            int n;
            while ((n = fis.read(buf)) > 0) md.update(buf, 0, n);
        }
        return BdkCrypto.toHex(md.digest());
    }

    public static void downloadApkAsync(final String apkUrl, final File destFile, final DownloadCallback cb) {
        Thread t = new Thread(() -> {
            HttpURLConnection conn = null;
            File tmp = new File(destFile.getParentFile(), destFile.getName() + ".part");
            try {
                String sumsUrl = deriveSumsUrl(apkUrl);
                if (sumsUrl == null) {
                    cb.onError("Invalid SHA256SUMS URL");
                    return;
                }
                String sumsText = fetchSha256Sums(sumsUrl);
                String expectedSha = parseSha256Sums(sumsText, APK_ASSET);
                if (expectedSha == null) {
                    cb.onError("Missing SHA256SUMS entry for " + APK_ASSET);
                    return;
                }
                conn = openAllowlistedHttps(apkUrl, 30000);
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
                // Verify valid ZIP/APK header (PK\x03\x04), minimum size, and exact SHA256SUMS digest before installing
                if (headLen < 4 || head[0] != 'P' || head[1] != 'K' || head[2] != 3 || head[3] != 4 || got < 50000) {
                    tmp.delete();
                    cb.onError("Invalid APK payload");
                    return;
                }
                String actualSha = sha256FileHex(tmp);
                if (!expectedSha.equalsIgnoreCase(actualSha)) {
                    tmp.delete();
                    cb.onError("APK SHA-256 mismatch");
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
