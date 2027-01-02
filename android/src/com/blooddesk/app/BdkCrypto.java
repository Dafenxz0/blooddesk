package com.blooddesk.app;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure-Java zero-dependency BloodDesk v1.1.0 End-to-End Encryption (E2EE v2):
 * - RFC 7748 X25519 Diffie-Hellman key agreement (compatible with Android API 24-35 & desktop JDK)
 * - SHA-256 Challenge-Response Auth (zero plaintext PIN or unattended password on the wire)
 * - HKDF-SHA256 directional key derivation + Hardware AES-256-GCM with monotonic anti-replay
 */
public final class BdkCrypto {
    private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger A24 = BigInteger.valueOf(121665);
    private static final byte[] BASEPOINT = new byte[32];
    private static final byte[] AAD_BDK2 = "BDK2".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] AAD_BDU_IN = "BDU-IN".getBytes(StandardCharsets.US_ASCII);

    static {
        BASEPOINT[0] = 9;
    }

    /** Computes RFC 7748 X25519 public key from a 32-byte private scalar. */
    public static byte[] x25519Public(byte[] scalar) {
        return x25519(scalar, BASEPOINT);
    }

    /** Computes RFC 7748 X25519 scalar multiplication X25519(k, u). */
    public static byte[] x25519(byte[] scalarIn, byte[] uIn) {
        byte[] k = Arrays.copyOf(scalarIn, 32);
        k[0] &= (byte) 248;
        k[31] &= (byte) 127;
        k[31] |= (byte) 64;

        byte[] uBytes = Arrays.copyOf(uIn, 32);
        uBytes[31] &= (byte) 127;
        BigInteger x1 = decodeLittleEndian(uBytes).mod(P);

        BigInteger x2 = BigInteger.ONE;
        BigInteger z2 = BigInteger.ZERO;
        BigInteger x3 = x1;
        BigInteger z3 = BigInteger.ONE;
        int swap = 0;

        for (int t = 254; t >= 0; t--) {
            int kt = (k[t >>> 3] >>> (t & 7)) & 1;
            swap ^= kt;
            if (swap != 0) {
                BigInteger tmp = x2; x2 = x3; x3 = tmp;
                tmp = z2; z2 = z3; z3 = tmp;
            }
            swap = kt;

            BigInteger a = x2.add(z2).mod(P);
            BigInteger aa = a.multiply(a).mod(P);
            BigInteger b = x2.subtract(z2).mod(P);
            BigInteger bb = b.multiply(b).mod(P);
            BigInteger e = aa.subtract(bb).mod(P);
            BigInteger c = x3.add(z3).mod(P);
            BigInteger d = x3.subtract(z3).mod(P);
            BigInteger da = d.multiply(a).mod(P);
            BigInteger cb = c.multiply(b).mod(P);

            BigInteger s = da.add(cb).mod(P);
            x3 = s.multiply(s).mod(P);
            BigInteger diff = da.subtract(cb).mod(P);
            z3 = x1.multiply(diff.multiply(diff).mod(P)).mod(P);
            x2 = aa.multiply(bb).mod(P);
            z2 = e.multiply(aa.add(A24.multiply(e)).mod(P)).mod(P);
        }
        if (swap != 0) {
            BigInteger tmp = x2; x2 = x3; x3 = tmp;
            tmp = z2; z2 = z3; z3 = tmp;
        }
        BigInteger res = x2.multiply(z2.modPow(P.subtract(BigInteger.valueOf(2)), P)).mod(P);
        return encodeLittleEndian(res);
    }

    public static byte[] generateX25519Private(SecureRandom rng) {
        byte[] sk = new byte[32];
        rng.nextBytes(sk);
        sk[0] &= (byte) 248;
        sk[31] &= (byte) 127;
        sk[31] |= (byte) 64;
        return sk;
    }

    public static byte[] sha256(byte[]... parts) throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (byte[] p : parts) {
            if (p != null && p.length > 0) md.update(p);
        }
        return md.digest();
    }

    public static String toHex(byte[] data) {
        final char[] h = "0123456789abcdef".toCharArray();
        char[] out = new char[data.length * 2];
        for (int i = 0; i < data.length; i++) {
            int b = data[i] & 0xFF;
            out[i * 2] = h[b >>> 4];
            out[i * 2 + 1] = h[b & 0x0F];
        }
        return new String(out);
    }

    /** Computes RFC 2898 PBKDF2-HMAC-SHA256(password, "BDK-PASS-V2:" + saltHex, iter, 32). */
    public static byte[] pbkdf2HmacSha256(String password, String saltHex, int iter) throws GeneralSecurityException {
        if (saltHex == null || saltHex.isEmpty() || iter < 10000 || iter > 1000000) {
            throw new GeneralSecurityException("Invalid PBKDF2 parameters");
        }
        byte[] pw = (password != null ? password : "").getBytes(StandardCharsets.UTF_8);
        byte[] saltPrefix = "BDK-PASS-V2:".getBytes(StandardCharsets.UTF_8);
        byte[] saltBody = saltHex.getBytes(StandardCharsets.UTF_8);
        byte[] saltBlock = new byte[saltPrefix.length + saltBody.length + 4];
        System.arraycopy(saltPrefix, 0, saltBlock, 0, saltPrefix.length);
        System.arraycopy(saltBody, 0, saltBlock, saltPrefix.length, saltBody.length);
        saltBlock[saltBlock.length - 1] = 1; // INT(1) big-endian for 32-byte DK

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(pw.length > 0 ? pw : new byte[] { 0 }, "HmacSHA256"));
        byte[] u = mac.doFinal(saltBlock);
        byte[] t = Arrays.copyOf(u, u.length);
        for (int i = 2; i <= iter; i++) {
            u = mac.doFinal(u);
            for (int j = 0; j < t.length; j++) t[j] ^= u[j];
        }
        return t;
    }

    /** Computes SHA-256("BDK-AUTH-V4:" || 0x02 || hostNonce || hostPk || cliPk || secretBytes). */
    public static byte[] computeAuthProofV4(byte[] hostNonce, byte[] hostPk, byte[] cliPk, byte[] secretBytes)
            throws GeneralSecurityException {
        return sha256(
                "BDK-AUTH-V4:".getBytes(StandardCharsets.US_ASCII),
                new byte[] { 0x02 },
                hostNonce,
                hostPk,
                cliPk,
                secretBytes);
    }

    /** Computes password challenge proof matching v4.0.0 ("<salt_hex>$<iter>" PBKDF2-HMAC-SHA256 or legacy V1). */
    public static byte[] computeUnattendedProofV4(
            byte[] hostNonce, byte[] hostPk, byte[] cliPk, String salt, String password)
            throws GeneralSecurityException {
        if (salt == null || salt.isEmpty()) return new byte[32];
        int dollar = salt.indexOf('$');
        String pwHex;
        if (dollar > 0) {
            String saltHex = salt.substring(0, dollar);
            String iterStr = salt.substring(dollar + 1);
            if (iterStr.isEmpty()) return new byte[32];
            for (int i = 0; i < iterStr.length(); i++) {
                char c = iterStr.charAt(i);
                if (c < '0' || c > '9') return new byte[32];
            }
            int iter;
            try {
                iter = Integer.parseInt(iterStr);
            } catch (NumberFormatException e) {
                return new byte[32];
            }
            if (iter < 10000 || iter > 1000000) return new byte[32];
            pwHex = toHex(pbkdf2HmacSha256(password, saltHex, iter));
        } else {
            pwHex = toHex(sha256(("BDK-PASS-V1:" + salt + ":" + password).getBytes(StandardCharsets.UTF_8)));
        }
        return computeAuthProofV4(hostNonce, hostPk, cliPk, pwHex.getBytes(StandardCharsets.US_ASCII));
    }

    /** Computes SHA-256("BDK-AUTH-V2:" || hostNonce || ":" || secretBytes). */
    public static byte[] computeAuthProof(byte[] hostNonce, byte[] secretBytes) throws GeneralSecurityException {
        return sha256(
                "BDK-AUTH-V2:".getBytes(StandardCharsets.US_ASCII),
                hostNonce,
                new byte[] { ':' },
                secretBytes);
    }

    /** Computes salted unattended password challenge proof matching `src/crypto.blood`. */
    public static byte[] computeUnattendedProof(byte[] hostNonce, String salt, String password) throws GeneralSecurityException {
        if (salt == null || salt.isEmpty()) return new byte[32];
        byte[] pwHash = sha256(("BDK-PASS-V1:" + salt + ":" + password).getBytes(StandardCharsets.UTF_8));
        return computeAuthProof(hostNonce, toHex(pwHash).getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] hmacSha256(byte[] key, byte[] data) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    private static byte[] hkdfExpand32(byte[] prk, String info) throws GeneralSecurityException {
        byte[] ib = info.getBytes(StandardCharsets.US_ASCII);
        byte[] msg = new byte[ib.length + 1];
        System.arraycopy(ib, 0, msg, 0, ib.length);
        msg[ib.length] = 1;
        return hmacSha256(prk, msg);
    }

    /** Derives [c2hKey(32), h2cKey(32)] via HKDF-SHA256 matching v4.0.0 `derive_e2ee_v2_keys_v4`. */
    public static byte[][] deriveE2eeV2KeysV4(
            byte[] sharedSecret, byte[] hostNonce, byte[] authProof, byte[] hostPk, byte[] cliPk)
            throws GeneralSecurityException {
        byte[] salt = new byte[128];
        System.arraycopy(hostNonce, 0, salt, 0, 32);
        System.arraycopy(authProof, 0, salt, 32, 32);
        System.arraycopy(hostPk, 0, salt, 64, 32);
        System.arraycopy(cliPk, 0, salt, 96, 32);
        byte[] prk = hmacSha256(salt, sharedSecret);
        byte[] c2h = hkdfExpand32(prk, "bdk4-c2h");
        byte[] h2c = hkdfExpand32(prk, "bdk4-h2c");
        return new byte[][] { c2h, h2c };
    }

    /** Derives [c2hKey(32), h2cKey(32)] via HKDF-SHA256 matching `blooddesk.crypto.derive_e2ee_v2_keys`. */
    public static byte[][] deriveE2eeV2Keys(byte[] sharedSecret, byte[] hostNonce, byte[] authProof) throws GeneralSecurityException {
        byte[] salt = new byte[hostNonce.length + authProof.length];
        System.arraycopy(hostNonce, 0, salt, 0, hostNonce.length);
        System.arraycopy(authProof, 0, salt, hostNonce.length, authProof.length);
        byte[] prk = hmacSha256(salt, sharedSecret);
        byte[] c2h = hkdfExpand32(prk, "bdk2-c2h");
        byte[] h2c = hkdfExpand32(prk, "bdk2-h2c");
        return new byte[][] { c2h, h2c };
    }

    /** Hardware-accelerated AES-256-GCM transport session with 1024-bit sliding anti-replay window. */
    public static final class AesGcmSession {
        private static final int REPLAY_WORDS = 16;
        private static final int REPLAY_WINDOW = REPLAY_WORDS * 64;

        private final SecretKeySpec txKey;
        private final SecretKeySpec rxKey;
        private final int txDir;
        private final int rxDir;
        private final long[] rxWindow = new long[REPLAY_WORDS];
        private Cipher txCipher;
        private Cipher rxCipher;
        private long txSeq = 1L;
        private long udpTxSeq = 1L;
        private long rxHighest = 0L;

        public AesGcmSession(byte[] c2hKey, byte[] h2cKey, boolean isClient) {
            this.txKey = new SecretKeySpec(isClient ? c2hKey : h2cKey, "AES");
            this.rxKey = new SecretKeySpec(isClient ? h2cKey : c2hKey, "AES");
            this.txDir = isClient ? 2 : 1;
            this.rxDir = isClient ? 1 : 2;
        }

        public static byte[] makeNonce(int dir, long seq) {
            byte[] n = new byte[12];
            n[0] = 'B'; n[1] = 'D'; n[2] = '2'; n[3] = (byte) dir;
            for (int i = 0; i < 8; i++) n[4 + i] = (byte) ((seq >>> (i * 8)) & 0xFFL);
            return n;
        }

        public synchronized long nextTxSeq() {
            return txSeq;
        }

        private Cipher txCipherInstance() throws GeneralSecurityException {
            if (txCipher == null) txCipher = Cipher.getInstance("AES/GCM/NoPadding");
            return txCipher;
        }

        private Cipher rxCipherInstance() throws GeneralSecurityException {
            if (rxCipher == null) rxCipher = Cipher.getInstance("AES/GCM/NoPadding");
            return rxCipher;
        }

        private boolean isSeen(long seq) {
            int pos = (int) (seq & (REPLAY_WINDOW - 1));
            return ((rxWindow[pos >>> 6] >>> (pos & 63)) & 1L) != 0L;
        }

        private void setSeen(long seq, boolean seen) {
            int pos = (int) (seq & (REPLAY_WINDOW - 1));
            long bit = 1L << (pos & 63);
            if (seen) rxWindow[pos >>> 6] |= bit;
            else rxWindow[pos >>> 6] &= ~bit;
        }

        public synchronized byte[] seal(byte[] plaintext, long[] outSeq) throws GeneralSecurityException {
            long seq = txSeq++;
            if (outSeq != null && outSeq.length > 0) outSeq[0] = seq;
            try {
                Cipher c = txCipherInstance();
                c.init(Cipher.ENCRYPT_MODE, txKey, new GCMParameterSpec(128, makeNonce(txDir, seq)));
                c.updateAAD(AAD_BDK2);
                return c.doFinal(plaintext);
            } catch (GeneralSecurityException e) {
                txCipher = null;
                throw e;
            }
        }

        /** Seals a low-latency UDP input datagram with disjoint direction (`txDir | 0x80`) and AAD `"BDU-IN"`. */
        public synchronized byte[] sealUdp(byte[] plaintext, long[] outSeq) throws GeneralSecurityException {
            long seq = udpTxSeq++;
            if (outSeq != null && outSeq.length > 0) outSeq[0] = seq;
            try {
                Cipher c = txCipherInstance();
                c.init(Cipher.ENCRYPT_MODE, txKey, new GCMParameterSpec(128, makeNonce(txDir | 0x80, seq)));
                c.updateAAD(AAD_BDU_IN);
                return c.doFinal(plaintext);
            } catch (GeneralSecurityException e) {
                txCipher = null;
                throw e;
            }
        }

        public synchronized byte[] open(long seq, byte[] sealed, int off, int len) throws GeneralSecurityException {
            if (seq <= 0L) {
                throw new GeneralSecurityException("Invalid AEAD sequence: " + seq);
            }
            if (seq <= rxHighest) {
                long diff = rxHighest - seq;
                if (diff >= REPLAY_WINDOW || isSeen(seq)) {
                    throw new GeneralSecurityException("Replay detected: seq=" + seq + " highest=" + rxHighest);
                }
            }
            byte[] plain;
            try {
                Cipher c = rxCipherInstance();
                c.init(Cipher.DECRYPT_MODE, rxKey, new GCMParameterSpec(128, makeNonce(rxDir, seq)));
                c.updateAAD(AAD_BDK2);
                plain = c.doFinal(sealed, off, len);
            } catch (GeneralSecurityException e) {
                rxCipher = null;
                throw e;
            }
            if (seq > rxHighest) {
                long shift = seq - rxHighest;
                if (shift >= REPLAY_WINDOW) {
                    Arrays.fill(rxWindow, 0L);
                } else {
                    for (long s = rxHighest + 1L; s < seq; s++) setSeen(s, false);
                }
                setSeen(seq, true);
                rxHighest = seq;
            } else {
                setSeen(seq, true);
            }
            return plain;
        }
    }

    private static BigInteger decodeLittleEndian(byte[] b) {
        byte[] be = new byte[b.length + 1];
        be[0] = 0;
        for (int i = 0; i < b.length; i++) be[1 + i] = b[b.length - 1 - i];
        return new BigInteger(be);
    }

    private static byte[] encodeLittleEndian(BigInteger v) {
        byte[] raw = v.toByteArray();
        byte[] out = new byte[32];
        int srcPos = raw.length - 1;
        for (int i = 0; i < 32 && srcPos >= 0; i++, srcPos--) {
            out[i] = raw[srcPos];
        }
        return out;
    }
}
