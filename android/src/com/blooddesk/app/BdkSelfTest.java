package com.blooddesk.app;

import java.awt.Color;
import java.awt.Dimension;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Toolkit;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.PriorityBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;
import java.util.zip.Deflater;
import javax.imageio.ImageIO;
import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;

/**
 * Self-check test suite for BloodDesk v1.1.0 Android client (runs in CI on every commit):
 * - RFC 6455 handshake + BDK1 framing
 * - Official RFC 7748 Section 6.1 X25519 test vector + HKDF-SHA256 + AES-256-GCM anti-replay E2EE
 * - 8-language I18n verification (ES, EN, FR, DE, PT, IT, JA, ZH)
 * - CRC-16 Pairing Code & WAN `BDK@...` / `blooddesk://w/...` decoding
 * - Solid (4B) + DeflateRaw 64x64 dirty-tile bit-exact decode
 * - Optional live end-to-end E2EE v2 + H.264 + global lockout test against running `blooddesk host`
 */
public final class BdkSelfTest {
    public static void main(String[] args) throws Exception {
        // 1. Official RFC 7748 Section 6.1 X25519 Diffie-Hellman test vector!
        byte[] aliceSk = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        byte[] alicePk = BdkCrypto.x25519Public(aliceSk);
        assertEq("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
                BdkCrypto.toHex(alicePk), "RFC 7748 Alice pubkey");

        byte[] bobSk = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        byte[] bobPk = BdkCrypto.x25519Public(bobSk);
        assertEq("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
                BdkCrypto.toHex(bobPk), "RFC 7748 Bob pubkey");

        byte[] ssA = BdkCrypto.x25519(aliceSk, bobPk);
        byte[] ssB = BdkCrypto.x25519(bobSk, alicePk);
        assertEq("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
                BdkCrypto.toHex(ssA), "RFC 7748 shared secret A");
        assertEq(BdkCrypto.toHex(ssA), BdkCrypto.toHex(ssB), "RFC 7748 shared secret A==B");

        // 2. AES-256-GCM E2EE v2 (v4.0.0 bound AuthProof + HKDF) session seal/open + anti-replay + tamper rejection
        byte[] nonce = new byte[32];
        for (int i = 0; i < 32; i++) nonce[i] = (byte) (i + 1);
        byte[] proof = BdkCrypto.computeAuthProofV4(
                nonce, bobPk, alicePk, "482917".getBytes(StandardCharsets.UTF_8));
        byte[] expProofV4 = BdkCrypto.sha256(
                "BDK-AUTH-V4:".getBytes(StandardCharsets.US_ASCII),
                new byte[] { 0x02 }, nonce, bobPk, alicePk, "482917".getBytes(StandardCharsets.UTF_8));
        assertEq(BdkCrypto.toHex(expProofV4), BdkCrypto.toHex(proof), "BDK-AUTH-V4 bound proof");
        byte[] pbkdf = BdkCrypto.pbkdf2HmacSha256("hunter2", "00112233445566778899aabbccddeeff", 10000);
        assertTrue(pbkdf.length == 32, "PBKDF2-HMAC-SHA256 32B output");
        byte[] pbkdf2 = BdkCrypto.pbkdf2HmacSha256("hunter2", "00112233445566778899aabbccddeeff", 10000);
        assertEq(BdkCrypto.toHex(pbkdf), BdkCrypto.toHex(pbkdf2), "PBKDF2-HMAC-SHA256 deterministic");
        byte[] pwPrf = BdkCrypto.computeUnattendedProofV4(
                nonce, bobPk, alicePk, "00112233445566778899aabbccddeeff$10000", "hunter2");
        byte[] expPwPrf = BdkCrypto.computeAuthProofV4(
                nonce, bobPk, alicePk, BdkCrypto.toHex(pbkdf).getBytes(StandardCharsets.US_ASCII));
        assertEq(BdkCrypto.toHex(expPwPrf), BdkCrypto.toHex(pwPrf), "PBKDF2 V4 unattended proof");
        boolean badIterRejected = false;
        try { BdkCrypto.pbkdf2HmacSha256("hunter2", "0011", 9999); } catch (Exception expected) { badIterRejected = true; }
        assertTrue(badIterRejected, "PBKDF2 rejects iter < 10000");
        byte[][] keys = BdkCrypto.deriveE2eeV2KeysV4(ssA, nonce, proof, bobPk, alicePk);
        assertTrue(!Arrays.equals(keys[0], keys[1]), "bdk4-c2h != bdk4-h2c");
        BdkCrypto.AesGcmSession hostCh = new BdkCrypto.AesGcmSession(keys[0], keys[1], false);
        BdkCrypto.AesGcmSession cliCh = new BdkCrypto.AesGcmSession(keys[0], keys[1], true);

        long[] s1 = new long[1];
        byte[] ct = hostCh.seal("BDK1-E2EE-FRAME".getBytes(StandardCharsets.UTF_8), s1);
        assertTrue(s1[0] == 1L, "first AEAD seq == 1");
        byte[] pt = cliCh.open(s1[0], ct, 0, ct.length);
        assertEq("BDK1-E2EE-FRAME", new String(pt, StandardCharsets.UTF_8), "AES-256-GCM decrypt");

        boolean replayBlocked = false;
        try { cliCh.open(s1[0], ct, 0, ct.length); } catch (Exception expected) { replayBlocked = true; }
        assertTrue(replayBlocked, "AEAD replay rejected");

        ct[ct.length - 1] ^= (byte) 0xFF;
        boolean tamperBlocked = false;
        try { cliCh.open(2L, ct, 0, ct.length); } catch (Exception expected) { tamperBlocked = true; }
        assertTrue(tamperBlocked, "AEAD tamper rejected");

        // 2b. Out-of-order 64-bit sliding anti-replay window + Cauchy GF(256) Reed-Solomon FEC recovery
        long[] s2 = new long[1];
        long[] s3 = new long[1];
        byte[] ct2 = hostCh.seal("OOO-FRAME-2".getBytes(StandardCharsets.UTF_8), s2);
        byte[] ct3 = hostCh.seal("OOO-FRAME-3".getBytes(StandardCharsets.UTF_8), s3);
        assertEq("OOO-FRAME-3", new String(cliCh.open(s3[0], ct3, 0, ct3.length), StandardCharsets.UTF_8), "OOO seq 3");
        assertEq("OOO-FRAME-2", new String(cliCh.open(s2[0], ct2, 0, ct2.length), StandardCharsets.UTF_8), "OOO seq 2");
        boolean oooReplayBlocked = false;
        try { cliCh.open(s2[0], ct2, 0, ct2.length); } catch (Exception expected) { oooReplayBlocked = true; }
        assertTrue(oooReplayBlocked, "OOO replay rejected");

        byte[] fecSrc = new byte[13500];
        for (int i = 0; i < fecSrc.length; i++) fecSrc[i] = (byte) ((i * 73 + 19) & 0xFF);
        int fk = (fecSrc.length + 1179) / 1180;
        int fm = 4;
        byte[][] parity = BdkFec.encodeParity(fecSrc, fk, fm, 1180);
        byte[][] shards = new byte[fk + fm][];
        for (int i = 0; i < fk; i++) {
            shards[i] = new byte[1180];
            int cp = Math.min(1180, fecSrc.length - i * 1180);
            System.arraycopy(fecSrc, i * 1180, shards[i], 0, cp);
        }
        for (int p = 0; p < fm; p++) shards[fk + p] = parity[p];
        // Drop 3 consecutive burst shards + 1 random shard -> recover bit-for-bit!
        shards[0] = null; shards[1] = null; shards[2] = null; shards[9] = null;
        byte[] rec = BdkFec.reconstruct(shards, fk, fm, 1180, fecSrc.length);
        assertTrue(rec != null && Arrays.equals(fecSrc, rec), "Cauchy GF(256) RS-FEC 4-shard burst recovery");

        // 3. 8-language I18n check
        for (String code : I18n.CODES) {
            I18n.applySavedLang(code);
            String tr = I18n.t("Conectar a un ordenador", "Connect to a computer");
            assertTrue(tr != null && !tr.isEmpty(), "i18n non-empty for " + code);
        }

        // 4. RFC 6455 + BDK1 header + orthogonal UDP input AEAD seal
        byte[] dummyK = new byte[32];
        for (int i = 0; i < 32; i++) dummyK[i] = (byte) (i + 1);
        BdkCrypto.AesGcmSession udpSess = new BdkCrypto.AesGcmSession(dummyK, dummyK, true);
        long[] uSeq = new long[1];
        byte[] uCt = udpSess.sealUdp("udp-move".getBytes(StandardCharsets.UTF_8), uSeq);
        assertTrue(uSeq[0] == 1L && uCt.length == 8 + 16, "UDP input AEAD seal");
        String accept = BdkClient.computeWsAccept("dGhlIHNhbXBsZSBub25jZQ==");
        assertEq("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", accept, "RFC 6455 accept key");

        byte[] pkt = BdkClient.encodeBdkPacket(BdkClient.KIND_AUTH_PROOF, 7, new byte[] { '1', '2', '3', '4' });
        assertTrue(pkt.length == 20 && pkt[0] == 'B' && pkt[1] == 'D' && pkt[2] == 'K' && pkt[3] == '1', "BDK1 magic");

        // 5. Solid + DeflateRaw bit-exact tile decoding
        byte[] tileRgba = new byte[64 * 64 * 4];
        for (int i = 0; i < 64 * 64; i++) {
            tileRgba[i * 4] = (byte) 0xD9; tileRgba[i * 4 + 1] = (byte) 0x14;
            tileRgba[i * 4 + 2] = (byte) 0x3A; tileRgba[i * 4 + 3] = (byte) 0xFF;
        }
        Deflater def = new Deflater(1, true);
        def.setInput(tileRgba); def.finish();
        byte[] comp = new byte[16384];
        int clen = def.deflate(comp); def.end();

        byte[] frame = new byte[8 + (14 + 4) + (14 + clen)];
        putU16(frame, 0, 128); putU16(frame, 2, 64); frame[5] = 64; putU16(frame, 6, 2);
        int p = 8;
        putU16(frame, p, 0); putU16(frame, p + 2, 0); putU16(frame, p + 4, 64); putU16(frame, p + 6, 64);
        frame[p + 8] = 0; putU32(frame, p + 10, 4); p += 14;
        frame[p++] = 16; frame[p++] = (byte) 185; frame[p++] = (byte) 129; frame[p++] = (byte) 255;
        putU16(frame, p, 1); putU16(frame, p + 2, 0); putU16(frame, p + 4, 64); putU16(frame, p + 6, 64);
        frame[p + 8] = 2; putU32(frame, p + 10, clen); p += 14;
        System.arraycopy(comp, 0, frame, p, clen);

        AtomicInteger tilesSeen = new AtomicInteger();
        AtomicInteger crimsonPx = new AtomicInteger();
        BdkClient dec = new BdkClient(null);
        int dirty = dec.decodeTileFrame(frame, 0, frame.length, new BdkClient.TileSink() {
            @Override public void onResize(int w, int h) {}
            @Override public void onTile(int x0, int y0, int tw, int th, int[] argb) {
                tilesSeen.incrementAndGet();
                if (x0 == 64 && y0 == 0) crimsonPx.set(argb[0]);
            }
            @Override public void onJpegRect(int x, int y, int w, int h, byte[] d, int o, int l) {}
            @Override public void onH264Frame(int w, int h, boolean k, byte[] d, int o, int l) {}
            @Override public void onFrameComplete(int w, int h, int d, int us, int b) {}
        });
        assertTrue(dirty == 2 && tilesSeen.get() == 2 && crimsonPx.get() == 0xFFD9143A, "tile decode");

        // 6. Pairing Codes + CRC typo detection
        assertTrue(PairingCodec.parseAny("0000 0000 0000") == null, "corrupt 12-char code rejected");
        assertTrue(PairingCodec.parseAny("BDK-00000-00000-00000-00000") == null, "corrupt 20-char code rejected");
        PairingCodec.Parsed lan12 = PairingCodec.parseAny("R2M0 339A VD23");
        assertTrue(lan12 != null && !lan12.tls && lan12.port == 21118
                && "192.168.1.141".equals(lan12.host) && "175540".equals(lan12.pin), "12-char LAN code");
        PairingCodec.Parsed wan1 = PairingCodec.parseAny("BDK@swift-crimson-tile#534242");
        assertTrue(wan1 != null && wan1.tls && wan1.port == 443
                && "swift-crimson-tile.trycloudflare.com".equals(wan1.host) && "534242".equals(wan1.pin), "WAN short code");
        PairingCodec.Parsed quick = PairingCodec.parseAny("blooddesk://w/rapid-crimson-tile/534242");
        assertTrue(quick != null && quick.tls && quick.port == 443 && "534242".equals(quick.pin)
                && "rapid-crimson-tile.trycloudflare.com".equals(quick.host), "compact WAN QR slug");
        PairingCodec.Parsed local = PairingCodec.parseAny("blooddesk://w/desk:8443/534242");
        assertTrue(local != null && "desk".equals(local.host) && local.port == 8443, "explicit WAN port");
        PairingCodec.Parsed wan2 = PairingCodec.parseAny("blooddesk://w/desk.example.com:8443/987654?id=618286199");
        assertTrue(wan2 != null && wan2.tls && wan2.port == 8443
                && "desk.example.com".equals(wan2.host) && "987654".equals(wan2.pin)
                && "618 286 199".equals(wan2.deviceId), "WAN QR URI");

        // 7. GitHub Releases Semver Auto-Updater parser
        assertTrue(AppUpdater.isNewerVersion("v3.2.0", "3.1.0"), "semver minor bump");
        assertTrue(AppUpdater.isNewerVersion("v10.0.0", "3.9.9"), "semver major bump");
        assertTrue(!AppUpdater.isNewerVersion("v3.1.0", "3.1.0"), "semver equal");
        assertTrue(!AppUpdater.isNewerVersion("v3.0.9", "3.1.0"), "semver older");
        assertEq("v3.2.1", AppUpdater.extractTagName("{\"id\":1,\"tag_name\":\"v3.2.1\",\"draft\":false}"), "extract tag_name");
        assertEq("v4.0.0-nightly.1", AppUpdater.extractTagName("{\"tag_name\":\"v4.0.0-nightly.1\"}"), "extract nightly tag_name");
        assertTrue(AppUpdater.extractTagName("{\"tag_name\":\"v3.2;rm -rf /\"}") == null, "reject unsafe tag_name");
        String fakeSums = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other.bin\n"
                + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  blooddesk-android.apk\n";
        assertEq("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                AppUpdater.parseSha256Sums(fakeSums, "blooddesk-android.apk"), "SHA256SUMS exact match");
        assertTrue(AppUpdater.parseSha256Sums(fakeSums, "missing.apk") == null, "SHA256SUMS missing entry");
        // TOFU pin save, match, mismatch rejection
        byte[] fakeCert1 = new byte[] { 1, 2, 3, 4, 5 };
        byte[] fakeCert2 = new byte[] { 9, 8, 7, 6, 5 };
        String fp1 = BdkClient.verifyOrSaveTofuPin("192.168.1.250", 21118, fakeCert1);
        assertEq(fp1, BdkClient.verifyOrSaveTofuPin("192.168.1.250", 21118, fakeCert1), "TOFU repeat match");
        boolean tofuMismatch = false;
        try { BdkClient.verifyOrSaveTofuPin("192.168.1.250", 21118, fakeCert2); } catch (Exception expected) { tofuMismatch = true; }
        assertTrue(tofuMismatch, "TOFU mismatch rejected");
        String fpV6 = BdkClient.verifyOrSaveTofuPin("[2001:0DB8::1%eth0]", 21118, fakeCert1);
        assertEq(fpV6, BdkClient.verifyOrSaveTofuPin("2001:db8::1", 21118, fakeCert1), "TOFU IPv6 canonical match");

        // 7b. DNS-over-HTTPS A-record JSON fallback parser (4G carrier NXDOMAIN cache bypass)
        assertEq("104.16.231.132", BdkClient.parseDohIpv4(
                "{\"Status\":0,\"Answer\":[{\"name\":\"demo.trycloudflare.com\",\"type\":1,\"TTL\":300,\"data\":\"104.16.231.132\"}]}"),
                "DoH IPv4 extraction");
        assertTrue(BdkClient.parseDohIpv4("{\"Status\":3,\"Authority\":[{\"data\":\"kevin.ns.cloudflare.com.\"}]}") == null,
                "DoH NXDOMAIN returns null");

        // 7c. 1024-bit AEAD anti-replay window + Cipher reuse across seal/sealUdp/open + tamper recovery
        BdkCrypto.AesGcmSession winHost = new BdkCrypto.AesGcmSession(keys[0], keys[1], false);
        BdkCrypto.AesGcmSession winCli = new BdkCrypto.AesGcmSession(keys[0], keys[1], true);
        long[] ws1 = new long[1];
        byte[] wct1 = winHost.seal("first".getBytes(StandardCharsets.UTF_8), ws1);
        byte[] lastCt = null;
        long[] lastSeq = new long[1];
        for (int i = 2; i <= 1024; i++) {
            lastCt = winHost.seal(("m" + i).getBytes(StandardCharsets.UTF_8), lastSeq);
        }
        assertEq("m1024", new String(winCli.open(lastSeq[0], lastCt, 0, lastCt.length), StandardCharsets.UTF_8), "window head 1024");
        assertEq("first", new String(winCli.open(ws1[0], wct1, 0, wct1.length), StandardCharsets.UTF_8), "window tail seq 1 allowed");
        boolean tailReplay = false;
        try { winCli.open(ws1[0], wct1, 0, wct1.length); } catch (Exception expected) { tailReplay = true; }
        assertTrue(tailReplay, "window tail replay rejected");
        long[] ws1025 = new long[1];
        byte[] wct1025 = winHost.seal("m1025".getBytes(StandardCharsets.UTF_8), ws1025);
        assertEq("m1025", new String(winCli.open(ws1025[0], wct1025, 0, wct1025.length), StandardCharsets.UTF_8), "window advance 1025");
        long[] wsUdp = new long[1];
        assertTrue(winHost.sealUdp("u1".getBytes(StandardCharsets.UTF_8), wsUdp).length > 16, "reused txCipher sealUdp");
        long[] wsAfterUdp = new long[1];
        byte[] wctAfterUdp = winHost.seal("after-udp".getBytes(StandardCharsets.UTF_8), wsAfterUdp);
        assertEq("after-udp", new String(winCli.open(wsAfterUdp[0], wctAfterUdp, 0, wctAfterUdp.length), StandardCharsets.UTF_8), "reused txCipher seal after sealUdp");

        // 7d. PairingCodec IPv6, MagicDNS dotless URL, case-insensitive p/, noise stripping, pin slash, URL-decode, port 0
        PairingCodec.Parsed v6a = PairingCodec.parseAny("https://[::1]:8443#654321/\r\n\u00A0");
        assertTrue(v6a != null && "::1".equals(v6a.host) && v6a.port == 8443 && "654321".equals(v6a.pin), "bracketed IPv6 URL");
        PairingCodec.Parsed v6b = PairingCodec.parseAny("https://fd7a:115c:a1e0::1#112233");
        assertTrue(v6b != null && "fd7a:115c:a1e0::1".equals(v6b.host) && v6b.port == 443 && "112233".equals(v6b.pin), "bare IPv6 URL");
        PairingCodec.Parsed link = PairingCodec.parseAny("https://desk.example.com/#pin=001234");
        assertTrue(link != null && "001234".equals(link.pin), "named PIN fragment keeps leading zeros");
        PairingCodec.Parsed wsLink = PairingCodec.parseAny("wss://desk.example.com?pin=123456#pin=654321&x=1");
        assertTrue(wsLink != null && "654321".equals(wsLink.pin), "fragment overrides query PIN");
        PairingCodec.Parsed magic = PairingCodec.parseAny("https://my-pc#445566");
        assertTrue(magic != null && "my-pc".equals(magic.host) && "445566".equals(magic.pin), "dotless MagicDNS kept");
        PairingCodec.Parsed encId = PairingCodec.parseAny("blooddesk://w/host.ts.net/778899/?id=123%20456%20789");
        assertTrue(encId != null && "host.ts.net".equals(encId.host) && "778899".equals(encId.pin)
                && "123 456 789".equals(encId.deviceId), "URL-decoded query & pin slash");
        PairingCodec.Parsed upperP = PairingCodec.parseAny("blooddesk://P/R2M0 339A VD23");
        assertTrue(upperP != null && "192.168.1.141".equals(upperP.host), "case-insensitive p/");
        PairingCodec.Parsed upperHashPin = PairingCodec.parseAny("https://desk.example.com/#PIN=123456");
        assertTrue(upperHashPin != null && "123456".equals(upperHashPin.pin), "case-insensitive fragment PIN");
        PairingCodec.Parsed upperQueryPin = PairingCodec.parseAny("https://desk.example.com/?PIN=123456");
        assertTrue(upperQueryPin != null && "123456".equals(upperQueryPin.pin), "case-insensitive query PIN");
        PairingCodec.Parsed upperId = PairingCodec.parseAny("blooddesk://w/desk.example.com/123456?ID=618286199");
        assertTrue(upperId != null && "618 286 199".equals(upperId.deviceId), "case-insensitive query ID");
        assertTrue(PairingCodec.parseAny("1800008000003RJ0RJYG") == null, "20-char port 0 rejected");
        assertTrue(PairingCodec.parseAny("180002APSR00YGJ0A050") == null, "20-char PIN above 999999 rejected");
        PairingCodec.Parsed valid20 = PairingCodec.parseAny("180002APSR003RJ0ASTG");
        assertTrue(valid20 != null && valid20.port == 22222 && "123456".equals(valid20.pin) && "10.0.0.9".equals(valid20.host), "valid 20-char code");
        assertTrue(PairingCodec.parseAny("https://user@desk.example.com#123456") == null, "userinfo is not a host");
        assertTrue(PairingCodec.parseAny("BDK@desk.example.com/path#123456") == null, "slash in host is rejected");
        PairingCodec.Parsed pathOk = PairingCodec.parseAny("https://desk.example.com/some/path#123456");
        assertTrue(pathOk != null && "desk.example.com".equals(pathOk.host) && "123456".equals(pathOk.pin), "URL path is still ignored");
        byte[] zeroPortRaw = new byte[12];
        zeroPortRaw[0] = 10; zeroPortRaw[1] = 0; zeroPortRaw[2] = 0; zeroPortRaw[3] = 1;
        zeroPortRaw[4] = 0; zeroPortRaw[5] = 0;
        zeroPortRaw[9] = 1;
        int zcrc = PairingCodec.crc16Ccitt(zeroPortRaw, 0, 10);
        zeroPortRaw[10] = (byte) ((zcrc >>> 8) & 0xFF); zeroPortRaw[11] = (byte) (zcrc & 0xFF);
        String b32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        StringBuilder zCode = new StringBuilder(20);
        int zacc = 0, zbits = 0, zi = 0;
        for (int i = 0; i < 20; i++) {
            while (zbits < 5) { zacc = (zacc << 8) | (zi < 12 ? (zeroPortRaw[zi++] & 0xFF) : 0); zbits += 8; }
            zbits -= 5;
            zCode.append(b32.charAt((zacc >>> zbits) & 31));
        }
        assertTrue(PairingCodec.parseAny(zCode.toString()) == null, "20-char port 0 rejected");

        // 7e. TLS private/Tailscale allowlist, IP literal check, IPv6 URL bracketing, UTF-8 clipboard trim
        assertTrue(BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("127.0.0.1")), "loopback v4");
        assertTrue(BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("10.1.2.3")), "RFC1918 10/8");
        assertTrue(BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("172.16.0.5")), "RFC1918 172.16/12");
        assertTrue(!BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("172.32.0.1")), "public 172.32");
        assertTrue(BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("192.168.1.9")), "RFC1918 192.168/16");
        assertTrue(BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("100.64.0.1")), "Tailscale CGNAT");
        assertTrue(BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("100.127.255.254")), "Tailscale CGNAT hi");
        assertTrue(!BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("100.128.0.1")), "public 100.128");
        assertTrue(BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("169.254.1.2")), "link-local v4");
        assertTrue(BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("::1")), "loopback v6");
        assertTrue(BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("fd7a:115c:a1e0::1")), "Tailscale ULA");
        assertTrue(BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("fe80::1")), "link-local v6");
        assertTrue(!BdkClient.isPrivateOrTailscaleAddress(InetAddress.getByName("1.1.1.1")), "public 1.1.1.1");
        assertTrue(BdkClient.isIpLiteral("192.168.1.1") && BdkClient.isIpLiteral("[::1]")
                && BdkClient.isIpLiteral("fe80::1%eth0") && !BdkClient.isIpLiteral("my-pc.ts.net"), "IP literal check");
        assertEq("[fd7a::1]", BdkClient.formatHostForUrl("fd7a::1"), "IPv6 URL bracketing");
        assertEq("a", new String(BdkClient.trimUtf8ToBytes("a\uD83D\uDE00b", 4), StandardCharsets.UTF_8), "UTF-8 trim keeps code-point boundary");
        assertEq("a\uD83D\uDE00", new String(BdkClient.trimUtf8ToBytes("a\uD83D\uDE00b", 5), StandardCharsets.UTF_8), "UTF-8 trim fits emoji");

        // 7f. Decoder range validation, signed int overflow, zero-sized tiles, non-zero offsets, and WS plen checks
        testDecoderValidation();

        System.out.println("PASS: Offline self-tests (RFC 7748 X25519 + AES-256-GCM + 8-lang I18n + BDK1 + PairingCodec + AppUpdater + decoder validation)");

        // 7. Optional live E2EE v2 + H.264 + multi-monitor + lockout verification against running blooddesk host
        if (args.length >= 4 && "--live-e2ee".equals(args[0])) {
            String host = args[1];
            int port = Integer.parseInt(args[2]);
            String secret = args[3];

            CountDownLatch gotFirst = new CountDownLatch(1);
            AtomicBoolean authOk = new AtomicBoolean(false);
            AtomicInteger monCount = new AtomicInteger(0);
            AtomicInteger h264Frames = new AtomicInteger(0);
            AtomicInteger h264Keys = new AtomicInteger(0);

            BdkClient live = new BdkClient(new BdkClient.Listener() {
                @Override public void onAuthOk() { authOk.set(true); }
                @Override public void onAuthReject(String r) { throw new RuntimeException("Auth rejected: " + r); }
                @Override public void onMonitorInfo(int count, int active) { monCount.set(count); }
                @Override public void onResize(int w, int h) {}
                @Override public void onTile(int x0, int y0, int tw, int th, int[] argb) { gotFirst.countDown(); }
                @Override public void onJpegRect(int x, int y, int w, int h, byte[] data, int off, int len) { gotFirst.countDown(); }
                @Override public void onH264Frame(int w, int h, boolean isKey, byte[] data, int off, int len) {
                    if (isKey) h264Keys.incrementAndGet();
                    h264Frames.incrementAndGet();
                    gotFirst.countDown();
                }
                @Override public void onFrameComplete(int w, int h, int d, int us, int bytes) { gotFirst.countDown(); }
                @Override public void onStats(int fps, int kbps, int rttMs, int d, int us) {}
                @Override public void onClipboardReceived(String text) {}
                @Override public void onDisconnected(String r) {}
            });
            live.connect(host, port, secret, false);
            boolean ok = gotFirst.await(10, TimeUnit.SECONDS);
            Thread.sleep(900);
            boolean e2eeOn = live.isE2eeActive();
            String httpTok = live.getHttpToken();
            assertTrue(httpTok != null && httpTok.length() >= 16, "live BloodHTTP token received");
            byte[] upPayload = new byte[262144];
            for (int i = 0; i < upPayload.length; i++) upPayload[i] = (byte) ((i * 31 + 7) & 0xFF);
            BdkClient.UploadResult upRes = live.uploadFileHttp(
                    new ByteArrayInputStream(upPayload), "selftest_mobile_upload.bin", upPayload.length);
            assertTrue(upRes.bytes == upPayload.length, "BloodHTTP upload byte count == 262144");
            System.out.println("PASS: Live BloodHTTP upload verified (" + (upRes.bytes / 1024) + " KB in " + upRes.elapsedMs + " ms)");
            live.sendKeyEvent(0x57, true);
            live.sendKeyEvent(0x57, false);
            live.disconnect();

            assertTrue(authOk.get() && ok && e2eeOn && monCount.get() >= 1,
                    "live E2EE v2 session (auth=" + authOk.get() + " e2ee=" + e2eeOn + " mon=" + monCount.get() + ")");
            System.out.println("PASS: Live E2EE v2 X25519+AES-256-GCM verified | monitors=" + monCount.get()
                    + " | h264_frames=" + h264Frames.get() + " | keys=" + h264Keys.get());

            // Verify cross-connection brute-force lockout (3 wrong attempts across 3 separate sockets -> 4th locked!)
            for (int attempt = 1; attempt <= 4; attempt++) {
                CountDownLatch rej = new CountDownLatch(1);
                String[] why = new String[1];
                BdkClient bad = new BdkClient(new BdkClient.Listener() {
                    @Override public void onAuthOk() { throw new RuntimeException("Wrong PIN must NOT authenticate!"); }
                    @Override public void onAuthReject(String r) { why[0] = r; rej.countDown(); }
                    @Override public void onResize(int w, int h) {}
                    @Override public void onTile(int x0, int y0, int tw, int th, int[] argb) {}
                    @Override public void onJpegRect(int x, int y, int w, int h, byte[] d, int o, int l) {}
                    @Override public void onH264Frame(int w, int h, boolean k, byte[] d, int o, int l) {}
                    @Override public void onFrameComplete(int w, int h, int d, int us, int b) {}
                    @Override public void onStats(int fps, int kbps, int rtt, int d, int us) {}
                    @Override public void onClipboardReceived(String t) {}
                    @Override public void onDisconnected(String r) { rej.countDown(); }
                });
                bad.connect(host, port, "000000", false);
                assertTrue(rej.await(5, TimeUnit.SECONDS), "bad auth attempt " + attempt + " rejected");
                bad.disconnect();
                if (attempt >= 3) {
                    assertTrue(why[0] != null && why[0].contains("locked"),
                            "expected lockout on attempt " + attempt + ", got: " + why[0]);
                }
            }
            System.out.println("PASS: Cross-connection global brute-force lockout verified!");
        } else if (args.length >= 6 && "--wan-bench".equals(args[0])) {
            int jitterMs = args.length >= 7 ? Integer.parseInt(args[6]) : 0;
            double lossPct = args.length >= 8 ? Double.parseDouble(args[7]) : 0.0;
            String mode = args.length >= 9 ? args[8] : "udp";
            boolean builtInMotion = !(args.length >= 10 && "--no-motion".equals(args[9]));
            runWanBenchmark(
                    args[1],
                    Integer.parseInt(args[2]),
                    args[3],
                    Integer.parseInt(args[4]),
                    Integer.parseInt(args[5]),
                    jitterMs,
                    lossPct,
                    mode,
                    builtInMotion);
        }
    }

    private static final class DelayedChunk {
        final long deliverNs;
        final byte[] data;
        DelayedChunk(long deliverNs, byte[] data) {
            this.deliverNs = deliverNs;
            this.data = data;
        }
    }

    private static void startDelayPipe(InputStream in, OutputStream out, long delayNs, AtomicBoolean alive) {
        LinkedBlockingQueue<DelayedChunk> q = new LinkedBlockingQueue<>();
        Thread reader = new Thread(() -> {
            byte[] buf = new byte[16384];
            try {
                while (alive.get()) {
                    int n = in.read(buf);
                    if (n < 0) break;
                    byte[] copy = new byte[n];
                    System.arraycopy(buf, 0, copy, 0, n);
                    q.put(new DelayedChunk(System.nanoTime() + delayNs, copy));
                }
            } catch (Exception ignored) {
            } finally {
                q.offer(new DelayedChunk(System.nanoTime() + delayNs, new byte[0]));
            }
        }, "wan-pipe-rx");
        reader.setDaemon(true);
        reader.start();

        Thread writer = new Thread(() -> {
            try {
                while (alive.get()) {
                    DelayedChunk c = q.take();
                    if (c.data.length == 0) break;
                    long rem;
                    while ((rem = c.deliverNs - System.nanoTime()) > 0L) {
                        if (rem > 2_000_000L) LockSupport.parkNanos(rem - 1_000_000L);
                        else LockSupport.parkNanos(Math.min(rem, 250_000L));
                    }
                    out.write(c.data);
                    DelayedChunk peek = q.peek();
                    if (peek == null || peek.deliverNs > System.nanoTime()) {
                        out.flush();
                    }
                }
            } catch (Exception ignored) {
            }
        }, "wan-pipe-tx");
        writer.setDaemon(true);
        writer.start();
    }

    private static final class ScheduledUdp implements Comparable<ScheduledUdp> {
        final long deliverNs;
        final long seq;
        final byte[] data;
        final InetSocketAddress dst;
        ScheduledUdp(long deliverNs, long seq, byte[] data, InetSocketAddress dst) {
            this.deliverNs = deliverNs;
            this.seq = seq;
            this.data = data;
            this.dst = dst;
        }
        @Override public int compareTo(ScheduledUdp o) {
            int c = Long.compare(this.deliverNs, o.deliverNs);
            return c != 0 ? c : Long.compare(this.seq, o.seq);
        }
    }

    /**
     * Real UDP WAN impairment proxy: injects exact base RTT/2 + bounded Gaussian jitter + true random datagram loss
     * in BOTH directions (reordering allowed under jitter, identical to an intercontinental Tokyo-Belgium link!).
     */
    private static DatagramSocket startUdpImpairmentProxy(
            final InetSocketAddress hostTarget,
            final long oneWayNs,
            final long jitterNs,
            final double lossProb,
            final AtomicBoolean alive,
            final AtomicLong totalPkts,
            final AtomicLong droppedPkts
    ) throws Exception {
        final DatagramSocket cliSide = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
        final DatagramSocket srvSide = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
        cliSide.setReceiveBufferSize(4 * 1024 * 1024);
        cliSide.setSendBufferSize(4 * 1024 * 1024);
        srvSide.setReceiveBufferSize(4 * 1024 * 1024);
        srvSide.setSendBufferSize(4 * 1024 * 1024);

        final PriorityBlockingQueue<ScheduledUdp> toHostQ = new PriorityBlockingQueue<>();
        final PriorityBlockingQueue<ScheduledUdp> toCliQ = new PriorityBlockingQueue<>();
        final InetSocketAddress[] cliPeer = new InetSocketAddress[1];
        final AtomicLong seqGen = new AtomicLong(0);

        Runnable drainToHost = () -> {
            try {
                while (alive.get()) {
                    ScheduledUdp item = toHostQ.take();
                    if (item.data.length == 0) break;
                    long rem;
                    while ((rem = item.deliverNs - System.nanoTime()) > 0L) {
                        if (rem > 2_000_000L) LockSupport.parkNanos(rem - 1_000_000L);
                        else LockSupport.parkNanos(Math.min(rem, 250_000L));
                    }
                    srvSide.send(new DatagramPacket(item.data, item.data.length, item.dst));
                }
            } catch (Exception ignored) {}
        };
        Runnable drainToCli = () -> {
            try {
                while (alive.get()) {
                    ScheduledUdp item = toCliQ.take();
                    if (item.data.length == 0) break;
                    long rem;
                    while ((rem = item.deliverNs - System.nanoTime()) > 0L) {
                        if (rem > 2_000_000L) LockSupport.parkNanos(rem - 1_000_000L);
                        else LockSupport.parkNanos(Math.min(rem, 250_000L));
                    }
                    cliSide.send(new DatagramPacket(item.data, item.data.length, item.dst));
                }
            } catch (Exception ignored) {}
        };

        Thread rxCli = new Thread(() -> {
            Random rng = new Random(0xBD130C25L);
            byte[] buf = new byte[4096];
            DatagramPacket p = new DatagramPacket(buf, buf.length);
            try {
                while (alive.get()) {
                    cliSide.receive(p);
                    cliPeer[0] = new InetSocketAddress(p.getAddress(), p.getPort());
                    totalPkts.incrementAndGet();
                    if (lossProb > 0.0 && rng.nextDouble() < lossProb) {
                        droppedPkts.incrementAndGet();
                        continue;
                    }
                    byte[] cp = Arrays.copyOf(buf, p.getLength());
                    long j = jitterNs > 0 ? Math.round(rng.nextGaussian() * (jitterNs * 0.5)) : 0L;
                    if (j < -jitterNs) j = -jitterNs;
                    if (j > jitterNs) j = jitterNs;
                    long delay = Math.max(0L, oneWayNs + j);
                    toHostQ.put(new ScheduledUdp(System.nanoTime() + delay, seqGen.incrementAndGet(), cp, hostTarget));
                }
            } catch (Exception ignored) {
            } finally {
                toHostQ.offer(new ScheduledUdp(0, Long.MAX_VALUE, new byte[0], hostTarget));
            }
        }, "udp-imp-c2s");

        Thread rxSrv = new Thread(() -> {
            Random rng = new Random(0xBD13052CL);
            byte[] buf = new byte[4096];
            DatagramPacket p = new DatagramPacket(buf, buf.length);
            try {
                while (alive.get()) {
                    srvSide.receive(p);
                    InetSocketAddress dst = cliPeer[0];
                    if (dst == null) continue;
                    totalPkts.incrementAndGet();
                    if (lossProb > 0.0 && rng.nextDouble() < lossProb) {
                        droppedPkts.incrementAndGet();
                        continue;
                    }
                    byte[] cp = Arrays.copyOf(buf, p.getLength());
                    long j = jitterNs > 0 ? Math.round(rng.nextGaussian() * (jitterNs * 0.5)) : 0L;
                    if (j < -jitterNs) j = -jitterNs;
                    if (j > jitterNs) j = jitterNs;
                    long delay = Math.max(0L, oneWayNs + j);
                    toCliQ.put(new ScheduledUdp(System.nanoTime() + delay, seqGen.incrementAndGet(), cp, dst));
                }
            } catch (Exception ignored) {
            } finally {
                toCliQ.offer(new ScheduledUdp(0, Long.MAX_VALUE, new byte[0], hostTarget));
                try { srvSide.close(); } catch (Exception ignored) {}
            }
        }, "udp-imp-s2c");

        Thread t1 = new Thread(drainToHost, "udp-tx-c2s");
        Thread t2 = new Thread(drainToCli, "udp-tx-s2c");
        rxCli.setDaemon(true); rxSrv.setDaemon(true); t1.setDaemon(true); t2.setDaemon(true);
        rxCli.start(); rxSrv.start(); t1.start(); t2.start();
        return cliSide;
    }

    /**
     * Reproducible high-RTT + jitter + packet-loss intercontinental WAN benchmark.
     * Supports both UDP+RS-FEC (with real datagram drops & jitter reordering) and TCP modes.
     */
    private static void runWanBenchmark(
            String host, int hostPort, String secret,
            int rttMs, int durationSec, int jitterMs, double lossPct, String mode, boolean builtInMotion
    ) throws Exception {
        final long oneWayNs = (rttMs / 2L) * 1_000_000L;
        final long jitterNs = jitterMs * 1_000_000L;
        final double lossProb = Math.max(0.0, Math.min(0.5, lossPct / 100.0));
        final AtomicBoolean proxyAlive = new AtomicBoolean(true);
        final ServerSocket ss = new ServerSocket();
        ss.bind(new InetSocketAddress("127.0.0.1", 0));
        final int proxyPort = ss.getLocalPort();

        Thread acceptThread = new Thread(() -> {
            try {
                Socket cli = ss.accept();
                cli.setTcpNoDelay(true);
                cli.setReceiveBufferSize(1024 * 1024);
                cli.setSendBufferSize(1024 * 1024);
                Socket srv = new Socket();
                srv.setTcpNoDelay(true);
                srv.setReceiveBufferSize(1024 * 1024);
                srv.setSendBufferSize(1024 * 1024);
                srv.connect(new InetSocketAddress(host, hostPort), 5000);
                startDelayPipe(cli.getInputStream(), srv.getOutputStream(), oneWayNs, proxyAlive);
                startDelayPipe(srv.getInputStream(), cli.getOutputStream(), oneWayNs, proxyAlive);
            } catch (Exception ignored) {}
        }, "wan-proxy-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();

        final AtomicInteger tick = new AtomicInteger(0);
        final JFrame[] frameHolder = new JFrame[1];
        final JPanel[] panelHolder = new JPanel[1];
        final AtomicBoolean motionAlive = new AtomicBoolean(builtInMotion);
        if (builtInMotion) {
            SwingUtilities.invokeAndWait(() -> {
                JPanel p = new JPanel() {
                    @Override protected void paintComponent(Graphics g) {
                        super.paintComponent(g);
                        Graphics2D g2 = (Graphics2D) g;
                        int t = tick.get();
                        int w = getWidth(), h = getHeight();
                        g2.setColor(new Color(11, 14, 20));
                        g2.fillRect(0, 0, w, h);
                        g2.setColor(new Color(217, 20, 58));
                        int bx = (t * 11) % Math.max(1, w - 120);
                        g2.fillRect(bx, 30, 120, h - 60);
                        g2.setColor(Color.WHITE);
                        for (int i = 0; i < 8; i++) {
                            int y = 24 + ((t * 5 + i * 44) % Math.max(1, h - 32));
                            g2.drawString("BLOODDESK WAN 240MS LOSSY MOTION FRAME #" + t + " LINE " + i, 24, y);
                        }
                    }
                };
                p.setPreferredSize(new Dimension(720, 400));
                JFrame f = new JFrame("BloodDesk WAN Motion Generator");
                f.setUndecorated(true);
                f.setAlwaysOnTop(true);
                f.setContentPane(p);
                f.pack();
                f.setLocation(80, 80);
                f.setVisible(true);
                frameHolder[0] = f;
                panelHolder[0] = p;
            });
            Thread motionThread = new Thread(() -> {
                while (motionAlive.get()) {
                    tick.incrementAndGet();
                    panelHolder[0].repaint();
                    Toolkit.getDefaultToolkit().sync();
                    LockSupport.parkNanos(8_000_000L);
                }
            }, "wan-motion");
            motionThread.setDaemon(true);
            motionThread.start();
        }

        final CountDownLatch authLatch = new CountDownLatch(1);
        final AtomicBoolean measuring = new AtomicBoolean(false);
        final AtomicInteger measFrames = new AtomicInteger(0);
        final AtomicInteger measFreezes = new AtomicInteger(0);
        final AtomicLong measBytes = new AtomicLong(0);
        final AtomicLong lastFrameNs = new AtomicLong(0);
        final AtomicLong maxGapNs = new AtomicLong(0);
        final AtomicInteger measW = new AtomicInteger(0);
        final AtomicInteger measH = new AtomicInteger(0);
        final AtomicInteger measuredRtt = new AtomicInteger(0);
        final double[] gapList = new double[4096];
        final AtomicInteger gapCount = new AtomicInteger(0);

        final AtomicLong udpPktsTotal = new AtomicLong(0);
        final AtomicLong udpPktsDropped = new AtomicLong(0);
        final DatagramSocket[] udpProxyHolder = new DatagramSocket[1];

        BdkClient client = new BdkClient(new BdkClient.Listener() {
            @Override public void onAuthOk() { authLatch.countDown(); }
            @Override public void onAuthReject(String r) { throw new RuntimeException("Auth rejected: " + r); }
            @Override public void onResize(int w, int h) { measW.set(w); measH.set(h); }
            @Override public void onTile(int x0, int y0, int tw, int th, int[] argb) {}
            @Override public void onJpegRect(int x, int y, int w, int h, byte[] d, int o, int l) {}
            @Override public void onH264Frame(int w, int h, boolean k, byte[] d, int o, int l) {
                measW.set(w); measH.set(h);
                if (!measuring.get()) return;
                long now = System.nanoTime();
                long prev = lastFrameNs.getAndSet(now);
                measFrames.incrementAndGet();
                measBytes.addAndGet(l);
                if (prev > 0L) {
                    long gap = now - prev;
                    int gi = gapCount.getAndIncrement();
                    if (gi < gapList.length) gapList[gi] = gap / 1_000_000.0;
                    long curMax;
                    while (gap > (curMax = maxGapNs.get())) {
                        if (maxGapNs.compareAndSet(curMax, gap)) break;
                    }
                    // Official rd-bench freeze threshold: > 200 ms!
                    if (gap > 200_000_000L) measFreezes.incrementAndGet();
                }
            }
            @Override public void onFrameComplete(int w, int h, int d, int us, int bytes) {}
            @Override public void onStats(int fps, int kbps, int rtt, int d, int us) {
                if (rtt > 0) measuredRtt.set(rtt);
            }
            @Override public void onClipboardReceived(String t) {}
            @Override public void onDisconnected(String r) {}
        });

        if ("tcp".equalsIgnoreCase(mode)) {
            client.setDisableUdp(true);
        } else {
            client.setUdpEndpointHook((h, hostUdpPort) -> {
                try {
                    DatagramSocket ds = startUdpImpairmentProxy(
                            new InetSocketAddress(host, hostUdpPort),
                            oneWayNs, jitterNs, lossProb, proxyAlive, udpPktsTotal, udpPktsDropped);
                    udpProxyHolder[0] = ds;
                    return new InetSocketAddress("127.0.0.1", ds.getLocalPort());
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });
        }

        try {
            client.connect("127.0.0.1", proxyPort, secret, false);
            assertTrue(authLatch.await(10, TimeUnit.SECONDS), "WAN bench E2EE auth");
            Thread.sleep(2000);
            long tStart = System.nanoTime();
            lastFrameNs.set(tStart);
            measuring.set(true);
            Thread.sleep(durationSec * 1000L);
            measuring.set(false);
            long elapsedNs = System.nanoTime() - tStart;
            double secs = elapsedNs / 1_000_000_000.0;
            double fps = measFrames.get() / secs;
            double kbps = (measBytes.get() / 1024.0) / secs;
            double maxGapMs = maxGapNs.get() / 1_000_000.0;
            int gc = Math.min(gapCount.get(), gapList.length);
            double p50 = 0, p95 = 0, p99 = 0;
            if (gc > 0) {
                Arrays.sort(gapList, 0, gc);
                p50 = gapList[(int) ((gc - 1) * 0.50)];
                p95 = gapList[(int) ((gc - 1) * 0.95)];
                p99 = gapList[(int) ((gc - 1) * 0.99)];
            }
            double actualLossPct = udpPktsTotal.get() > 0 ? (100.0 * udpPktsDropped.get() / udpPktsTotal.get()) : 0.0;
            System.out.printf(
                    Locale.US,
                    "WAN_BENCH|mode=%s|udp=%s|rtt_target=%d|jitter=%d|loss_cfg=%.1f|loss_real=%.2f|dropped_pkts=%d|fec_recovered=%d|rtt_meas=%d|res=%dx%d|e2ee=%s|sec=%.2f|frames=%d|fps=%.1f|freezes_200ms=%d|p50=%.1f|p95=%.1f|p99=%.1f|max_gap=%.1f|kbps=%.0f%n",
                    mode, client.isUdpActive(), rttMs, jitterMs, lossPct, actualLossPct,
                    udpPktsDropped.get(), client.getFecRecoveredFrames(),
                    measuredRtt.get(), measW.get(), measH.get(), client.isE2eeActive(),
                    secs, measFrames.get(), fps, measFreezes.get(), p50, p95, p99, maxGapMs, kbps);
        } finally {
            motionAlive.set(false);
            proxyAlive.set(false);
            client.disconnect();
            if (udpProxyHolder[0] != null) try { udpProxyHolder[0].close(); } catch (Exception ignored) {}
            try { ss.close(); } catch (Exception ignored) {}
            if (frameHolder[0] != null) {
                SwingUtilities.invokeLater(() -> frameHolder[0].dispose());
            }
        }
        System.exit(0);
    }

    private static final class CountingSink implements BdkClient.TileSink {
        int resizes;
        int tiles;
        int jpegs;
        int h264s;
        int lastW;
        int lastH;
        boolean lastKey;
        int lastOff;
        int lastLen;
        int lastRx;
        int lastRy;
        int lastRw;
        int lastRh;
        int lastX0;
        int lastY0;
        int lastTw;
        int lastTh;
        int lastPx;

        int total() {
            return resizes + tiles + jpegs + h264s;
        }

        @Override public void onResize(int w, int h) { resizes++; lastW = w; lastH = h; }
        @Override public void onTile(int x0, int y0, int tw, int th, int[] argb) {
            tiles++; lastX0 = x0; lastY0 = y0; lastTw = tw; lastTh = th;
            if (argb != null && argb.length > 0) lastPx = argb[0];
        }
        @Override public void onJpegRect(int x, int y, int w, int h, byte[] data, int off, int len) {
            jpegs++; lastRx = x; lastRy = y; lastRw = w; lastRh = h; lastOff = off; lastLen = len;
        }
        @Override public void onH264Frame(int w, int h, boolean isKey, byte[] data, int off, int len) {
            h264s++; lastW = w; lastH = h; lastKey = isKey; lastOff = off; lastLen = len;
        }
        @Override public void onFrameComplete(int w, int h, int d, int us, int b) {}
    }

    private static void testDecoderValidation() throws Exception {
        // 1. Invalid (buf, off, len) ranges across all three decoders -> rejected with zero TileSink callbacks
        byte[][] bufs = new byte[][] {
            null,
            new byte[16],
            new byte[16],
            new byte[16],
            new byte[16],
            new byte[16],
            new byte[16],
            new byte[16],
            new byte[16],
            new byte[16],
            new byte[16]
        };
        int[] offs = new int[] { 0, -1, 0, 0, 16, 10, 0, 16, 0x7FFFFFF8, Integer.MAX_VALUE, 0 };
        int[] lens = new int[] { 16, 10, -1, Integer.MIN_VALUE, 10, 10, 17, 0x7FFFFFF0, 10, 10, 7 };
        for (int i = 0; i < bufs.length; i++) {
            CountingSink hSink = new CountingSink();
            BdkClient hDec = new BdkClient(null);
            assertTrue(!hDec.decodeH264Frame(bufs[i], offs[i], lens[i], hSink), "h264 invalid range #" + i);
            assertTrue(hSink.total() == 0 && hDec.getWidth() == 0 && hDec.getHeight() == 0, "h264 no callback #" + i);

            CountingSink jSink = new CountingSink();
            BdkClient jDec = new BdkClient(null);
            assertTrue(jDec.decodeJpegFrame(bufs[i], offs[i], lens[i], jSink) == -1, "jpeg invalid range #" + i);
            assertTrue(jSink.total() == 0 && jDec.getWidth() == 0 && jDec.getHeight() == 0, "jpeg no callback #" + i);

            CountingSink tSink = new CountingSink();
            BdkClient tDec = new BdkClient(null);
            assertTrue(tDec.decodeTileFrame(bufs[i], offs[i], lens[i], tSink) == -1, "tile invalid range #" + i);
            assertTrue(tSink.total() == 0 && tDec.getWidth() == 0 && tDec.getHeight() == 0, "tile no callback #" + i);
        }

        // Exact header-boundary short len (len == 9 for H.264)
        CountingSink shortH = new CountingSink();
        assertTrue(!new BdkClient(null).decodeH264Frame(new byte[16], 0, 9, shortH), "h264 len 9 rejected");
        assertTrue(shortH.total() == 0, "h264 len 9 no callback");

        // Header fits inside buf, but (off + len) exceeds buf.length (internal checks alone would pass against len)
        byte[] hOver = new byte[24];
        putU16(hOver, 4, 64); putU16(hOver, 6, 32); hOver[8] = 1; putU32(hOver, 10, 11);
        CountingSink hOverSink = new CountingSink();
        assertTrue(!new BdkClient(null).decodeH264Frame(hOver, 4, 21, hOverSink), "h264 off+len overflow buf rejected");
        assertTrue(hOverSink.total() == 0, "h264 off+len overflow buf no callback");

        byte[] jOver = new byte[24];
        putU16(jOver, 4, 64); putU16(jOver, 6, 32); putU16(jOver, 10, 1);
        putU32(jOver, 20, 1);
        CountingSink jOverSink = new CountingSink();
        assertTrue(new BdkClient(null).decodeJpegFrame(jOver, 4, 21, jOverSink) == -1, "jpeg off+len overflow buf rejected");
        assertTrue(jOverSink.total() == 0, "jpeg off+len overflow buf no callback");

        byte[] tOver = new byte[26];
        putU16(tOver, 4, 64); putU16(tOver, 6, 64); tOver[9] = 64; putU16(tOver, 10, 1);
        putU16(tOver, 16, 1); putU16(tOver, 18, 1); tOver[20] = 0; putU32(tOver, 22, 4);
        CountingSink tOverSink = new CountingSink();
        assertTrue(new BdkClient(null).decodeTileFrame(tOver, 4, 23, tOverSink) == -1, "tile off+len overflow buf rejected");
        assertTrue(tOverSink.total() == 0, "tile off+len overflow buf no callback");

        // 2. H.264 header validation, signed int overflow of (10 + nlen), and valid non-zero offset
        int[] badNlens = new int[] { 0, -1, 5, 0x7FFFFFF6, 0x7FFFFFFF };
        for (int bad : badNlens) {
            byte[] h = new byte[14];
            putU16(h, 0, 128); putU16(h, 2, 72); h[4] = 1; putU32(h, 6, bad);
            CountingSink s = new CountingSink();
            assertTrue(!new BdkClient(null).decodeH264Frame(h, 0, h.length, s), "h264 bad nlen " + bad);
            assertTrue(s.total() == 0, "h264 bad nlen no callback " + bad);
        }
        byte[] hZeroW = new byte[14];
        putU16(hZeroW, 0, 0); putU16(hZeroW, 2, 72); hZeroW[4] = 1; putU32(hZeroW, 6, 4);
        CountingSink hZeroWSink = new CountingSink();
        assertTrue(!new BdkClient(null).decodeH264Frame(hZeroW, 0, hZeroW.length, hZeroWSink), "h264 w==0 rejected");
        assertTrue(hZeroWSink.total() == 0, "h264 w==0 no callback");

        byte[] hValid = new byte[5 + 14 + 3];
        Arrays.fill(hValid, (byte) 0xAA);
        putU16(hValid, 5, 320); putU16(hValid, 7, 180); hValid[9] = 1; putU32(hValid, 11, 4);
        hValid[15] = 0; hValid[16] = 0; hValid[17] = 0; hValid[18] = 1;
        CountingSink hValidSink = new CountingSink();
        assertTrue(new BdkClient(null).decodeH264Frame(hValid, 5, 14, hValidSink), "h264 valid non-zero offset");
        assertTrue(hValidSink.resizes == 1 && hValidSink.h264s == 1 && hValidSink.lastW == 320 && hValidSink.lastH == 180
                && hValidSink.lastKey && hValidSink.lastOff == 15 && hValidSink.lastLen == 4, "h264 valid slice");

        // 3. JPEG header validation, signed int overflow of (pos + jlen), and valid non-zero offset
        byte[] jZeroH = new byte[8];
        putU16(jZeroH, 0, 64); putU16(jZeroH, 2, 0); putU16(jZeroH, 6, 0);
        CountingSink jZeroHSink = new CountingSink();
        assertTrue(new BdkClient(null).decodeJpegFrame(jZeroH, 0, jZeroH.length, jZeroHSink) == -1, "jpeg h==0 rejected");
        assertTrue(jZeroHSink.total() == 0, "jpeg h==0 no callback");

        int[] badJlens = new int[] { 0, -1, 5, 0x7FFFFFF0, 0x7FFFFFFF };
        for (int bad : badJlens) {
            byte[] j = new byte[24];
            putU16(j, 0, 64); putU16(j, 2, 64); putU16(j, 6, 2);
            putU16(j, 8, 0); putU16(j, 10, 0); putU16(j, 12, 8); putU16(j, 14, 8);
            putU32(j, 16, bad);
            CountingSink s = new CountingSink();
            new BdkClient(null).decodeJpegFrame(j, 0, j.length, s);
            assertTrue(s.jpegs == 0, "jpeg bad jlen no rect callback " + bad);
        }

        byte[] jValid = new byte[7 + 8 + (12 + 3) + (12 + 5) + 4];
        Arrays.fill(jValid, (byte) 0x55);
        int jp = 7;
        putU16(jValid, jp, 160); putU16(jValid, jp + 2, 120); putU16(jValid, jp + 6, 2); jp += 8;
        putU16(jValid, jp, 1); putU16(jValid, jp + 2, 2); putU16(jValid, jp + 4, 16); putU16(jValid, jp + 6, 16);
        putU32(jValid, jp + 8, 3); jp += 12 + 3;
        putU16(jValid, jp, 20); putU16(jValid, jp + 2, 30); putU16(jValid, jp + 4, 24); putU16(jValid, jp + 6, 12);
        putU32(jValid, jp + 8, 5);
        CountingSink jValidSink = new CountingSink();
        int jCount = new BdkClient(null).decodeJpegFrame(jValid, 7, 8 + 15 + 17, jValidSink);
        assertTrue(jCount == 2 && jValidSink.resizes == 1 && jValidSink.jpegs == 2
                && jValidSink.lastRx == 20 && jValidSink.lastRy == 30 && jValidSink.lastRw == 24 && jValidSink.lastRh == 12
                && jValidSink.lastOff == 7 + 8 + 15 + 12 && jValidSink.lastLen == 5, "jpeg valid non-zero offset");

        // 4. Tile header validation, dlen overflow, tw*th overflow, zero-sized tiles, and valid non-zero offset
        byte[] tBadTileSz = new byte[8];
        putU16(tBadTileSz, 0, 64); putU16(tBadTileSz, 2, 64); tBadTileSz[5] = 65; putU16(tBadTileSz, 6, 0);
        CountingSink tBadSzSink = new CountingSink();
        assertTrue(new BdkClient(null).decodeTileFrame(tBadTileSz, 0, tBadTileSz.length, tBadSzSink) == -1, "tileSz > 64 rejected");
        assertTrue(tBadSzSink.total() == 0, "tileSz > 64 no callback");

        // dlen overflow on enc=2 (previously AIOOBE in Inflater.setInput) and unknown enc with dirty=2 (previously wraps pos)
        byte[] tDlenOvf = new byte[22];
        putU16(tDlenOvf, 0, 64); putU16(tDlenOvf, 2, 64); tDlenOvf[5] = 64; putU16(tDlenOvf, 6, 1);
        putU16(tDlenOvf, 8, 0); putU16(tDlenOvf, 10, 0); putU16(tDlenOvf, 12, 1); putU16(tDlenOvf, 14, 1);
        tDlenOvf[16] = 2; putU32(tDlenOvf, 18, 0x7FFFFFF0);
        CountingSink tDlenSink = new CountingSink();
        new BdkClient(null).decodeTileFrame(tDlenOvf, 0, tDlenOvf.length, tDlenSink);
        assertTrue(tDlenSink.tiles == 0, "tile enc=2 dlen overflow no callback");

        putU16(tDlenOvf, 6, 2);
        tDlenOvf[16] = 99;
        CountingSink tUnkSink = new CountingSink();
        new BdkClient(null).decodeTileFrame(tDlenOvf, 0, tDlenOvf.length, tUnkSink);
        assertTrue(tUnkSink.tiles == 0, "tile unknown enc dlen overflow no callback");

        putU32(tDlenOvf, 18, -1);
        tDlenOvf[16] = 2;
        CountingSink tNegDlenSink = new CountingSink();
        new BdkClient(null).decodeTileFrame(tDlenOvf, 0, tDlenOvf.length, tNegDlenSink);
        assertTrue(tNegDlenSink.tiles == 0, "tile negative dlen no callback");

        // tw*th signed 32-bit overflow (previously IllegalArgumentException in Arrays.fill)
        int[][] badDims = new int[][] {
            { 65535, 65535, 65535, 65535 },
            { 65535, 65535, 46341, 46341 },
            { 64, 64, 0, 1 },
            { 64, 64, 1, 0 },
            { 64, 64, 0, 0 }
        };
        for (int[] d : badDims) {
            byte[] t = new byte[26];
            putU16(t, 0, d[0]); putU16(t, 2, d[1]); t[5] = 64; putU16(t, 6, 1);
            putU16(t, 8, 0); putU16(t, 10, 0); putU16(t, 12, d[2]); putU16(t, 14, d[3]);
            t[16] = 0; putU32(t, 18, 4);
            t[22] = 1; t[23] = 2; t[24] = 3; t[25] = (byte) 255;
            CountingSink s = new CountingSink();
            new BdkClient(null).decodeTileFrame(t, 0, t.length, s);
            assertTrue(s.tiles == 0, "tile bad dims rejected " + d[2] + "x" + d[3]);
        }

        // Valid solid + raw tiles at non-zero offset with sentinel padding
        int rawPayloadLen = 2 * 2 * 4;
        int tileFrameLen = 8 + (14 + 4) + (14 + rawPayloadLen);
        byte[] tValid = new byte[9 + tileFrameLen + 5];
        Arrays.fill(tValid, (byte) 0xCC);
        int tp = 9;
        putU16(tValid, tp, 128); putU16(tValid, tp + 2, 64); tValid[tp + 5] = 64; putU16(tValid, tp + 6, 2); tp += 8;
        putU16(tValid, tp, 0); putU16(tValid, tp + 2, 0); putU16(tValid, tp + 4, 4); putU16(tValid, tp + 6, 4);
        tValid[tp + 8] = 0; putU32(tValid, tp + 10, 4); tp += 14;
        tValid[tp++] = 0x11; tValid[tp++] = 0x22; tValid[tp++] = 0x33; tValid[tp++] = (byte) 0xFF;
        putU16(tValid, tp, 1); putU16(tValid, tp + 2, 0); putU16(tValid, tp + 4, 2); putU16(tValid, tp + 6, 2);
        tValid[tp + 8] = 1; putU32(tValid, tp + 10, rawPayloadLen); tp += 14;
        tValid[tp] = (byte) 0xAA; tValid[tp + 1] = 0x55; tValid[tp + 2] = 0x77; tValid[tp + 3] = (byte) 0xFF;
        CountingSink tValidSink = new CountingSink();
        int tDirty = new BdkClient(null).decodeTileFrame(tValid, 9, tileFrameLen, tValidSink);
        assertTrue(tDirty == 2 && tValidSink.resizes == 1 && tValidSink.tiles == 2
                && tValidSink.lastX0 == 64 && tValidSink.lastY0 == 0 && tValidSink.lastTw == 2 && tValidSink.lastTh == 2
                && tValidSink.lastPx == 0xFFAA5577, "tile valid non-zero offset");

        // 5. WebSocket runLoop regression: malformed plen (0x7FFFFFF0, -1) must be skipped without killing session
        testWsMalformedPlenSkipped();

        // 6. Actionable AuthReject & stage-aware EOFException formatting (#178)
        assertTrue(BdkClient.formatAuthRejectReason("upgrade_required").contains("version mismatch"),
                "upgrade_required message");
        assertEq("Connection denied on host", BdkClient.formatAuthRejectReason("denied"), "denied message");
        assertEq("Invalid session PIN", BdkClient.formatAuthRejectReason("invalid"), "invalid PIN default");
        String eofMsg = BdkClient.formatDisconnectError(new java.io.EOFException(), "awaiting auth response");
        assertTrue(eofMsg.contains("awaiting auth response") && eofMsg.contains("EOF"), "stage-aware EOF message");
        assertEq("boom", BdkClient.formatDisconnectError(new java.io.IOException("boom"), "live"), "non-EOF message");

        // 7. Updater URL allowlist rejects userinfo and non-443 ports
        assertTrue(AppUpdater.isAllowedDownloadUrl("https://github.com/Dafenxz0/blooddesk/releases/latest"), "valid github url");
        assertTrue(!AppUpdater.isAllowedDownloadUrl("https://evil@github.com/Dafenxz0/blooddesk"), "reject userinfo");
        assertTrue(!AppUpdater.isAllowedDownloadUrl("https://github.com:8443/Dafenxz0/blooddesk"), "reject non-443 port");
    }

    private static void writeUnmaskedWsBinary(OutputStream os, byte[] payload) throws Exception {
        os.write(0x82);
        os.write(payload.length);
        os.write(payload);
        os.flush();
    }

    private static void testWsMalformedPlenSkipped() throws Exception {
        try (ServerSocket ss = new ServerSocket()) {
            ss.bind(new InetSocketAddress("127.0.0.1", 0));
            ss.setSoTimeout(5000);
            int port = ss.getLocalPort();
            CountDownLatch gotValid = new CountDownLatch(1);
            AtomicInteger h264Count = new AtomicInteger(0);
            AtomicInteger otherFrames = new AtomicInteger(0);
            AtomicBoolean disconnected = new AtomicBoolean(false);
            AtomicInteger validLen = new AtomicInteger(-1);
            AtomicInteger validW = new AtomicInteger(-1);
            AtomicInteger validH = new AtomicInteger(-1);

            Thread srv = new Thread(() -> {
                try (Socket s = ss.accept()) {
                    s.setSoTimeout(5000);
                    InputStream is = s.getInputStream();
                    OutputStream os = s.getOutputStream();
                    StringBuilder req = new StringBuilder();
                    int matched = 0;
                    int b;
                    while ((b = is.read()) != -1 && req.length() < 8192) {
                        req.append((char) b);
                        if ((matched == 0 || matched == 2) && b == '\r') matched++;
                        else if ((matched == 1 || matched == 3) && b == '\n') matched++;
                        else matched = 0;
                        if (matched == 4) break;
                    }
                    String key = null;
                    for (String line : req.toString().split("\r\n")) {
                        if (line.regionMatches(true, 0, "Sec-WebSocket-Key:", 0, 18)) {
                            key = line.substring(18).trim();
                            break;
                        }
                    }
                    if (key == null) return;
                    String accept = BdkClient.computeWsAccept(key);
                    String resp = "HTTP/1.1 101 Switching Protocols\r\n"
                            + "Upgrade: websocket\r\n"
                            + "Connection: Upgrade\r\n"
                            + "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
                    os.write(resp.getBytes(StandardCharsets.US_ASCII));
                    os.flush();

                    int[] badKinds = new int[] { BdkClient.KIND_H264_FRAME, BdkClient.KIND_JPEG_FRAME, BdkClient.KIND_TILE_DELTA };
                    for (int k : badKinds) {
                        byte[] bad = new byte[16];
                        bad[0] = 'B'; bad[1] = 'D'; bad[2] = 'K'; bad[3] = '1';
                        bad[4] = (byte) k;
                        putU32(bad, 12, 0x7FFFFFF0);
                        writeUnmaskedWsBinary(os, bad);
                    }
                    byte[] negPlen = new byte[16];
                    negPlen[0] = 'B'; negPlen[1] = 'D'; negPlen[2] = 'K'; negPlen[3] = '1';
                    negPlen[4] = (byte) BdkClient.KIND_H264_FRAME;
                    putU32(negPlen, 12, -1);
                    writeUnmaskedWsBinary(os, negPlen);

                    // Perform real E2EE handshake so the valid H.264 frame passes the pre-E2EE plaintext guard.
                    byte[] hostNonce = new byte[32];
                    byte[] hostSk = BdkCrypto.generateX25519Private(new java.security.SecureRandom());
                    byte[] hostPk = BdkCrypto.x25519Public(hostSk);
                    byte[] chPl = new byte[65];
                    System.arraycopy(hostNonce, 0, chPl, 0, 32);
                    System.arraycopy(hostPk, 0, chPl, 32, 32);
                    writeUnmaskedWsBinary(os, BdkClient.encodeBdkPacket(BdkClient.KIND_AUTH_CHALLENGE, 0, chPl));

                    // Read masked client WS binary frame (KIND_AUTH_PROOF)
                    int op = is.read();
                    if ((op & 0x0F) != 0x02) return;
                    int bl = is.read();
                    boolean masked = (bl & 0x80) != 0;
                    int flen = bl & 0x7F;
                    if (flen == 126) flen = ((is.read() & 0xFF) << 8) | (is.read() & 0xFF);
                    byte[] mk = new byte[4];
                    if (masked) { for (int i = 0; i < 4; i++) mk[i] = (byte) is.read(); }
                    byte[] authPkt = new byte[flen];
                    int off = 0;
                    while (off < flen) {
                        int n = is.read(authPkt, off, flen - off);
                        if (n <= 0) return;
                        off += n;
                    }
                    if (masked) { for (int i = 0; i < flen; i++) authPkt[i] ^= mk[i & 3]; }
                    byte[] cliPk = java.util.Arrays.copyOfRange(authPkt, 16, 48);
                    byte[] shared = BdkCrypto.x25519(hostSk, cliPk);
                    byte[] pinProof = BdkCrypto.computeAuthProofV4(hostNonce, hostPk, cliPk,
                            "000000".getBytes(StandardCharsets.UTF_8));
                    byte[][] keys = BdkCrypto.deriveE2eeV2KeysV4(shared, hostNonce, pinProof, hostPk, cliPk);
                    BdkCrypto.AesGcmSession hostSess = new BdkCrypto.AesGcmSession(keys[0], keys[1], false);
                    writeUnmaskedWsBinary(os, BdkClient.encodeBdkPacket(BdkClient.KIND_AUTH_OK, 1, 0, new byte[0]));

                    byte[] goodPayload = new byte[14];
                    putU16(goodPayload, 0, 64); putU16(goodPayload, 2, 32); goodPayload[4] = 1; putU32(goodPayload, 6, 4);
                    goodPayload[10] = 0; goodPayload[11] = 0; goodPayload[12] = 0; goodPayload[13] = 1;
                    byte[] inner = BdkClient.encodeBdkPacket(BdkClient.KIND_H264_FRAME, 1, goodPayload);
                    long[] encSeq = new long[1];
                    byte[] sealed = hostSess.seal(inner, encSeq);
                    writeUnmaskedWsBinary(os, BdkClient.encodeBdkPacket(BdkClient.KIND_ENCRYPTED_FRAME, 1, (int) encSeq[0], sealed));

                    gotValid.await(5, TimeUnit.SECONDS);
                    Thread.sleep(50);
                } catch (Exception ignored) {}
            }, "selftest-ws-plen");
            srv.setDaemon(true);
            srv.start();

            BdkClient cli = new BdkClient(new BdkClient.Listener() {
                @Override public void onAuthOk() {}
                @Override public void onAuthReject(String r) {}
                @Override public void onResize(int w, int h) {}
                @Override public void onTile(int x0, int y0, int tw, int th, int[] argb) { otherFrames.incrementAndGet(); }
                @Override public void onJpegRect(int x, int y, int w, int h, byte[] d, int o, int l) { otherFrames.incrementAndGet(); }
                @Override public void onH264Frame(int w, int h, boolean k, byte[] d, int o, int l) {
                    validW.set(w); validH.set(h); validLen.set(l);
                    h264Count.incrementAndGet();
                    gotValid.countDown();
                }
                @Override public void onFrameComplete(int w, int h, int d, int us, int b) {}
                @Override public void onStats(int fps, int kbps, int rtt, int d, int us) {}
                @Override public void onClipboardReceived(String t) {}
                @Override public void onDisconnected(String r) { disconnected.set(true); }
            });
            try {
                cli.connect("127.0.0.1", port, "000000", false);
                assertTrue(gotValid.await(5, TimeUnit.SECONDS), "WS skipped malformed plen and decoded valid H.264");
                assertTrue(!disconnected.get() && otherFrames.get() == 0 && h264Count.get() == 1
                        && validW.get() == 64 && validH.get() == 32 && validLen.get() == 4,
                        "WS malformed plen state intact");
            } finally {
                cli.disconnect();
                srv.join(2000);
            }
        }
    }

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static void putU16(byte[] b, int o, int v) { b[o] = (byte) (v & 0xFF); b[o + 1] = (byte) ((v >>> 8) & 0xFF); }
    private static void putU32(byte[] b, int o, int v) {
        b[o] = (byte) (v & 0xFF); b[o + 1] = (byte) ((v >>> 8) & 0xFF);
        b[o + 2] = (byte) ((v >>> 16) & 0xFF); b[o + 3] = (byte) ((v >>> 24) & 0xFF);
    }
    private static void assertEq(String want, String got, String msg) {
        if (!want.equals(got)) throw new AssertionError(msg + ": want=" + want + " got=" + got);
    }
    private static void assertTrue(boolean cond, String msg) {
        if (!cond) throw new AssertionError("Failed: " + msg);
    }
}
