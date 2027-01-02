package com.blooddesk.app;

import java.net.URLDecoder;
import java.util.Locale;

/**
 * Decodes BloodDesk LAN and WAN (4G/5G over TLS wss://) Pairing Codes and QR URIs:
 * - Clean 12-char alphanumeric LAN code: `R2M0 339A VD23` (port 21118 + CRC-8)
 * - Clean 20-char alphanumeric LAN code: `XXXX XXXX XXXX XXXX XXXX` (custom port + CRC-16)
 * - Clean alphanumeric WAN 4G/5G code:   `WXXX XXXX XXXX ...` (Crockford Base32 + 10-bit CRC, zero symbols)
 * - QR URIs:                             `blooddesk://w/<host>/<pin>?id=...` or `blooddesk://p/<code>?id=...`
 * - Backward compatible:                 `BDK@<slug>#<pin>`, `BDK-XXXXX-...`, `https://<host>#<pin>`
 */
public final class PairingCodec {
    private static final String B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    private static final String QUICK_TUNNEL_SUFFIX = ".trycloudflare.com";

    public static final class Parsed {
        public final String host;
        public final int port;
        public final String pin;
        public final String deviceId;
        public final String rawCode;
        public final boolean tls;

        public Parsed(String host, int port, String pin, String deviceId, String rawCode) {
            this(host, port, pin, deviceId, rawCode, port == 443);
        }

        public Parsed(String host, int port, String pin, String deviceId, String rawCode, boolean tls) {
            this.host = host;
            this.port = port;
            this.pin = pin;
            this.deviceId = deviceId;
            this.rawCode = rawCode;
            this.tls = tls;
        }
    }

    public static int crc16Ccitt(byte[] data, int off, int len) {
        int crc = 0xFFFF;
        for (int i = 0; i < len; i++) {
            crc ^= (data[off + i] & 0xFF) << 8;
            for (int b = 0; b < 8; b++) {
                if ((crc & 0x8000) != 0) crc = ((crc << 1) ^ 0x1021) & 0xFFFF;
                else crc = (crc << 1) & 0xFFFF;
            }
        }
        return crc;
    }

    /** Parses any WAN or LAN BloodDesk Pairing Code, QR URI, or HTTPS URL. */
    public static Parsed parseAny(String input) {
        if (input == null) return null;
        String s = stripNoise(input);
        if (s.isEmpty()) return null;

        String lower = s.toLowerCase(Locale.US);

        // 1. Legacy WAN short code: BDK@<slug-or-host>#<pin>
        if (lower.startsWith("bdk@")) {
            return parseWanShort(s.substring(4), "", s);
        }

        // 2. WAN QR URI: blooddesk://w/<host>/<pin>?id=...
        if (lower.startsWith("blooddesk://w/")) {
            String deviceId = "";
            int q = s.indexOf('?');
            String path = q >= 0 ? s.substring(14, q) : s.substring(14);
            if (q >= 0) deviceId = extractQueryParam(s.substring(q + 1), "id");
            if (path.toLowerCase(Locale.US).startsWith("bdk@")) {
                return parseWanShort(path.substring(4), deviceId, s);
            }
            int slash = path.indexOf('/');
            if (slash <= 0 || slash >= path.length() - 1) return null;
            String hostPort = path.substring(0, slash).trim();
            String pin = path.substring(slash + 1).trim();
            // The host omits .trycloudflare.com in compact WAN QR links only for bare slugs.
            return buildWanParsed(hostPort, pin, deviceId, s, hostPort.indexOf(':') < 0);
        }

        // 3. Direct HTTPS / WSS URL with #PIN or ?pin=PIN
        if (lower.startsWith("https://") || lower.startsWith("wss://")) {
            String rest = s.substring(lower.startsWith("https://") ? 8 : 6);
            String pin = "";
            int hash = rest.indexOf('#');
            if (hash >= 0) {
                pin = rest.substring(hash + 1).trim();
                if (pin.regionMatches(true, 0, "pin=", 0, 4)) pin = extractQueryParam(pin, "pin");
                rest = rest.substring(0, hash);
            }
            int q = rest.indexOf('?');
            String deviceId = "";
            if (q >= 0) {
                String qs = rest.substring(q + 1);
                if (pin.isEmpty()) pin = extractQueryParam(qs, "pin");
                deviceId = extractQueryParam(qs, "id");
                rest = rest.substring(0, q);
            }
            int slash = rest.indexOf('/');
            String hostPort = (slash >= 0 ? rest.substring(0, slash) : rest).trim();
            return buildWanParsed(hostPort, pin, deviceId, s, false);
        }

        // 4. Unwrap QR URI prefix (`blooddesk://p/...`) if present
        String deviceId = "";
        String codePart = s;
        if (lower.startsWith("blooddesk://")) {
            int q = s.indexOf('?');
            String path = q >= 0 ? s.substring(12, q) : s.substring(12);
            if (q >= 0) deviceId = extractQueryParam(s.substring(q + 1), "id");
            if (path.toLowerCase(Locale.US).startsWith("p/")) path = path.substring(2);
            codePart = path;
        }

        String up = codePart.trim().toUpperCase(Locale.US);
        boolean hadBdkPrefix = up.startsWith("BDK-");
        if (hadBdkPrefix) up = up.substring(4);

        // Strip spaces and dashes for pure-alphanumeric matching
        StringBuilder clean = new StringBuilder(up.length());
        for (int i = 0; i < up.length(); i++) {
            char c = up.charAt(i);
            if (c != ' ' && c != '-') clean.append(c);
        }
        String compact = clean.toString();

        // 5. New pure alphanumeric WAN code: 'W' + Crockford Base32 (checked first if len > 12 or starts with W)
        if (!hadBdkPrefix && compact.length() > 12 && compact.charAt(0) == 'W') {
            Parsed wanParsed = parseWanAlphanumeric(compact, deviceId, s);
            if (wanParsed != null) return wanParsed;
        }

        // 6. Compact 12-char pure alphanumeric LAN code (`XXXX XXXX XXXX`, port 21118 + CRC-8)
        if (!hadBdkPrefix && compact.length() == 12) {
            long v60 = 0L;
            boolean ok = true;
            for (int i = 0; i < 12; i++) {
                int v = decodeB32(compact.charAt(i));
                if (v < 0) { ok = false; break; }
                v60 = (v60 << 5) | v;
            }
            if (ok) {
                int ip0 = (int) ((v60 >>> 52) & 0xFFL);
                int ip1 = (int) ((v60 >>> 44) & 0xFFL);
                int ip2 = (int) ((v60 >>> 36) & 0xFFL);
                int ip3 = (int) ((v60 >>> 28) & 0xFFL);
                int pinVal = (int) ((v60 >>> 8) & 0xFFFFFL);
                int gotCrc = (int) (v60 & 0xFFL);
                byte[] chk = new byte[] {
                        (byte) ip0, (byte) ip1, (byte) ip2, (byte) ip3,
                        (byte) ((pinVal >>> 16) & 0x0F),
                        (byte) ((pinVal >>> 8) & 0xFF),
                        (byte) (pinVal & 0xFF)
                };
                if ((crc16Ccitt(chk, 0, 7) & 0xFF) == gotCrc && pinVal <= 999999) {
                    String host = ip0 + "." + ip1 + "." + ip2 + "." + ip3;
                    String pin = String.format(Locale.US, "%06d", pinVal);
                    String id = deviceId.isEmpty() ? (host + ":21118") : formatDeviceId(deviceId);
                    return new Parsed(host, 21118, pin, id, codePart.trim().toUpperCase(Locale.US), false);
                }
            }
        }

        // 7. 20-char LAN code (new pure alphanumeric or legacy `BDK-XXXXX-...`, custom port + CRC-16)
        if (compact.length() != 20) return null;
        int[] vals = new int[20];
        for (int i = 0; i < 20; i++) {
            int v = decodeB32(compact.charAt(i));
            if (v < 0) return null;
            vals[i] = v;
        }

        byte[] raw = new byte[12];
        int acc = 0;
        int bits = 0;
        int outI = 0;
        for (int i = 0; i < 20; i++) {
            acc = (acc << 5) | vals[i];
            bits += 5;
            if (bits >= 8 && outI < 12) {
                bits -= 8;
                raw[outI++] = (byte) ((acc >>> bits) & 0xFF);
            }
        }

        int wantCrc = ((raw[10] & 0xFF) << 8) | (raw[11] & 0xFF);
        if (crc16Ccitt(raw, 0, 10) != wantCrc) return null;

        String host = (raw[0] & 0xFF) + "." + (raw[1] & 0xFF) + "." + (raw[2] & 0xFF) + "." + (raw[3] & 0xFF);
        int port = ((raw[4] & 0xFF) << 8) | (raw[5] & 0xFF);
        if (port <= 0 || port > 65535) return null;
        long pinVal = (((long) (raw[6] & 0xFF)) << 24)
                | (((long) (raw[7] & 0xFF)) << 16)
                | (((long) (raw[8] & 0xFF)) << 8)
                | ((raw[9] & 0xFF));
        if (pinVal > 999999L) return null;
        String pin = String.format(Locale.US, "%06d", pinVal);
        String id = deviceId.isEmpty() ? (host + ":" + port) : formatDeviceId(deviceId);
        return new Parsed(host, port, pin, id, codePart.trim().toUpperCase(Locale.US), false);
    }

    /** Decodes bit-packed pure uppercase alphanumeric WAN code (`W...`) matching `src/qr.blood`. */
    private static Parsed parseWanAlphanumeric(String compact, String deviceId, String raw) {
        int syms = compact.length() - 1;
        if (syms < 8 || syms > 128) return null;
        byte[] bits = new byte[syms * 5];
        int nb = 0;
        for (int i = 1; i < compact.length(); i++) {
            int v = decodeB32(compact.charAt(i));
            if (v < 0) return null;
            for (int b = 4; b >= 0; b--) {
                bits[nb++] = (byte) ((v >>> b) & 1);
            }
        }
        if (nb < 37) return null;

        int mode = bits[0] & 1;
        int tlen = 0;
        for (int i = 0; i < 6; i++) tlen = (tlen << 1) | (bits[1 + i] & 1);
        int pinVal = 0;
        for (int i = 0; i < 20; i++) pinVal = (pinVal << 1) | (bits[7 + i] & 1);
        if (tlen <= 0 || tlen > 63 || pinVal > 999999) return null;

        int payloadBits = 27 + (mode == 0 ? tlen * 5 : tlen * 8);
        if (payloadBits + 10 > nb) return null;

        // Verify 10-bit CRC over byte-packed payload bits (MSB-first, exact match with src/qr.blood)
        int nBytes = (payloadBits + 7) / 8;
        byte[] pBytes = new byte[nBytes];
        for (int i = 0; i < payloadBits; i++) {
            if (bits[i] != 0) {
                pBytes[i >>> 3] |= (byte) (1 << (7 - (i & 7)));
            }
        }
        int wantCrc = crc16Ccitt(pBytes, 0, nBytes) & 0x03FF;
        int gotCrc = 0;
        for (int i = 0; i < 10; i++) {
            gotCrc = (gotCrc << 1) | (bits[payloadBits + i] & 1);
        }
        if (gotCrc != wantCrc) return null;

        int pos = 27;
        StringBuilder host = new StringBuilder(tlen + 20);
        if (mode == 0) {
            for (int i = 0; i < tlen; i++) {
                int v = 0;
                for (int b = 0; b < 5; b++) v = (v << 1) | (bits[pos++] & 1);
                if (v == 26) host.append('-');
                else if (v >= 0 && v < 26) host.append((char) ('a' + v));
                else return null;
            }
            host.append(QUICK_TUNNEL_SUFFIX);
        } else {
            for (int i = 0; i < tlen; i++) {
                int v = 0;
                for (int b = 0; b < 8; b++) v = (v << 1) | (bits[pos++] & 1);
                host.append((char) v);
            }
        }
        String pin = String.format(Locale.US, "%06d", pinVal);
        return buildWanParsed(host.toString(), pin, deviceId, raw, mode == 0);
    }

    private static Parsed parseWanShort(String body, String deviceId, String raw) {
        int sep = body.indexOf('#');
        if (sep <= 0 || sep >= body.length() - 1) return null;
        String target = body.substring(0, sep).trim();
        String pin = body.substring(sep + 1).trim();
        return buildWanParsed(target, pin, deviceId, raw, true);
    }

    private static Parsed buildWanParsed(String hostPort, String pin, String deviceId, String raw, boolean expandQuickSlug) {
        hostPort = stripNoise(hostPort);
        pin = stripNoise(pin);
        while (pin.endsWith("/")) pin = pin.substring(0, pin.length() - 1).trim();
        while (hostPort.endsWith("/")) hostPort = hostPort.substring(0, hostPort.length() - 1).trim();
        if (hostPort.isEmpty() || pin.isEmpty()) return null;

        String host;
        int port = 443;
        if (hostPort.startsWith("[")) {
            int rb = hostPort.indexOf(']');
            if (rb <= 1) return null;
            host = hostPort.substring(1, rb).trim();
            if (rb < hostPort.length() - 1) {
                if (hostPort.charAt(rb + 1) != ':' || rb + 2 >= hostPort.length()) return null;
                try {
                    port = Integer.parseInt(hostPort.substring(rb + 2).trim());
                } catch (NumberFormatException e) {
                    return null;
                }
            }
        } else {
            int firstColon = hostPort.indexOf(':');
            int lastColon = hostPort.lastIndexOf(':');
            if (firstColon > 0 && firstColon == lastColon && lastColon < hostPort.length() - 1) {
                try {
                    port = Integer.parseInt(hostPort.substring(lastColon + 1).trim());
                    host = hostPort.substring(0, lastColon).trim();
                } catch (NumberFormatException e) {
                    return null;
                }
            } else {
                host = hostPort;
            }
        }
        if (port <= 0 || port > 65535) return null;
        host = host.toLowerCase(Locale.US);
        if (host.isEmpty() || host.indexOf(' ') >= 0) return null;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (c == '@' || c == '\\' || c == '/' || c <= 0x20 || c == 0x7f) return null;
        }
        if (expandQuickSlug && host.indexOf('.') < 0 && host.indexOf(':') < 0) {
            host = host + QUICK_TUNNEL_SUFFIX;
        }
        String id = deviceId.isEmpty() ? host : formatDeviceId(deviceId);
        return new Parsed(host, port, pin, id, raw, true);
    }

    private static String stripNoise(String s) {
        if (s == null) return "";
        return s.replace("\t", "").replace("\r", "").replace("\n", "").replace("\u00A0", "").trim();
    }

    private static String extractQueryParam(String query, String key) {
        int klen = key.length();
        for (String kv : query.split("&")) {
            if (kv.length() > klen && kv.charAt(klen) == '=' && kv.regionMatches(true, 0, key, 0, klen)) {
                String val = kv.substring(klen + 1);
                try {
                    return URLDecoder.decode(val, "UTF-8").trim();
                } catch (Exception e) {
                    return val.trim();
                }
            }
        }
        return "";
    }

    private static int decodeB32(char c) {
        if (c == 'O') return 0;
        if (c == 'I' || c == 'L') return 1;
        return B32.indexOf(c);
    }

    public static String formatDeviceId(String digits) {
        StringBuilder d = new StringBuilder();
        for (int i = 0; i < digits.length(); i++) {
            char c = digits.charAt(i);
            if (c >= '0' && c <= '9') d.append(c);
        }
        if (d.length() == 9) {
            return d.substring(0, 3) + " " + d.substring(3, 6) + " " + d.substring(6, 9);
        }
        return digits;
    }
}
