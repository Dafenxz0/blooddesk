package com.blooddesk.app;

/**
 * Pure-Java zero-dependency Cauchy GF(256) Reed-Solomon Erasure Decoder matching `src/fec.blood`.
 * Primitive polynomial: x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
 * Reconstructs any K missing data shards from any K received shards out of K+M in 0 ms extra RTT.
 */
public final class BdkFec {
    private static final int[] EXP = new int[512];
    private static final int[] LOG = new int[256];
    private static final byte[][] MUL_TBL = new byte[256][256];

    static {
        int x = 1;
        for (int i = 0; i < 255; i++) {
            EXP[i] = x;
            EXP[i + 255] = x;
            LOG[x] = i;
            x <<= 1;
            if ((x & 0x100) != 0) x = (x ^ 0x11D) & 0xFF;
        }
        EXP[510] = EXP[0];
        EXP[511] = EXP[1];
        for (int a = 1; a < 256; a++) {
            int la = LOG[a];
            byte[] row = MUL_TBL[a];
            for (int b = 1; b < 256; b++) {
                row[b] = (byte) EXP[la + LOG[b]];
            }
        }
    }

    public static int gfMul(int a, int b) {
        if (a == 0 || b == 0) return 0;
        return EXP[LOG[a & 0xFF] + LOG[b & 0xFF]];
    }

    public static int gfInv(int a) {
        if (a == 0) return 0;
        return EXP[255 - LOG[a & 0xFF]];
    }

    /** Encodes M Cauchy parity shards (used for offline self-tests). */
    public static byte[][] encodeParity(byte[] src, int k, int m, int shardLen) {
        byte[][] parity = new byte[m][shardLen];
        for (int p = 0; p < m; p++) {
            byte[] pout = parity[p];
            for (int i = 0; i < k; i++) {
                int coeff = gfInv((k + p) ^ i);
                if (coeff == 0) continue;
                byte[] mulRow = MUL_TBL[coeff];
                int off = i * shardLen;
                int avail = Math.max(0, Math.min(shardLen, src.length - off));
                for (int b = 0; b < avail; b++) {
                    pout[b] ^= mulRow[src[off + b] & 0xFF];
                }
            }
        }
        return parity;
    }

    /**
     * Reconstructs exact `totalLen` original payload bytes from `shards[0..k+m-1]` (non-null entries present).
     * Returns null if fewer than K shards are present.
     */
    public static byte[] reconstruct(byte[][] shards, int k, int m, int shardLen, int totalLen) {
        int total = k + m;
        if (k <= 0 || m < 0 || total > 255 || shardLen <= 0 || totalLen <= 0 || shards == null || shards.length < total) return null;

        boolean allData = true;
        for (int i = 0; i < k; i++) {
            if (shards[i] == null) { allData = false; continue; }
            if (shards[i].length < shardLen) return null;
        }
        byte[] out = new byte[totalLen];
        if (allData) {
            for (int i = 0; i < k; i++) {
                int off = i * shardLen;
                int cp = Math.min(shardLen, totalLen - off);
                if (cp > 0) System.arraycopy(shards[i], 0, out, off, cp);
            }
            return out;
        }

        int[] pick = new int[k];
        int pc = 0;
        for (int s = 0; s < total && pc < k; s++) {
            if (shards[s] != null) {
                if (shards[s].length < shardLen) return null;
                pick[pc++] = s;
            }
        }
        if (pc < k) return null;

        int[] mat = new int[k * k];
        int[] inv = new int[k * k];
        for (int r = 0; r < k; r++) {
            inv[r * k + r] = 1;
            int sid = pick[r];
            if (sid < k) {
                mat[r * k + sid] = 1;
            } else {
                int p = sid - k;
                for (int c = 0; c < k; c++) {
                    mat[r * k + c] = gfInv((k + p) ^ c);
                }
            }
        }

        for (int col = 0; col < k; col++) {
            int piv = col;
            while (piv < k && mat[piv * k + col] == 0) piv++;
            if (piv == k) return null;
            if (piv != col) {
                for (int j = 0; j < k; j++) {
                    int t1 = mat[col * k + j]; mat[col * k + j] = mat[piv * k + j]; mat[piv * k + j] = t1;
                    int t2 = inv[col * k + j]; inv[col * k + j] = inv[piv * k + j]; inv[piv * k + j] = t2;
                }
            }
            int scale = gfInv(mat[col * k + col]);
            if (scale != 1) {
                for (int j = 0; j < k; j++) {
                    mat[col * k + j] = gfMul(mat[col * k + j], scale);
                    inv[col * k + j] = gfMul(inv[col * k + j], scale);
                }
            }
            for (int r = 0; r < k; r++) {
                if (r == col) continue;
                int factor = mat[r * k + col];
                if (factor == 0) continue;
                for (int j = 0; j < k; j++) {
                    mat[r * k + j] ^= gfMul(factor, mat[col * k + j]);
                    inv[r * k + j] ^= gfMul(factor, inv[col * k + j]);
                }
            }
        }

        for (int i = 0; i < k; i++) {
            int dstOff = i * shardLen;
            int cp = Math.min(shardLen, totalLen - dstOff);
            if (cp <= 0) continue;
            if (shards[i] != null) {
                System.arraycopy(shards[i], 0, out, dstOff, cp);
            } else {
                for (int r = 0; r < k; r++) {
                    int coeff = inv[i * k + r];
                    if (coeff == 0) continue;
                    byte[] mulRow = MUL_TBL[coeff];
                    byte[] srcShard = shards[pick[r]];
                    for (int b = 0; b < cp; b++) {
                        out[dstOff + b] ^= mulRow[srcShard[b] & 0xFF];
                    }
                }
            }
        }
        return out;
    }
}
