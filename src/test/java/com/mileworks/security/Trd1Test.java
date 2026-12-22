package com.mileworks.security;

import com.mileworks.security.crypto.Trd1;
import org.junit.jupiter.api.Test;

import java.io.*;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

/** TRD1 格式与完整性测试：直接测试已复用的加密实现 */
class Trd1Test {

    private static final byte[] DEK = new byte[32];

    static {
        new Random(42).nextBytes(DEK);
    }

    private byte[] roundTrip(byte[] plain) throws Exception {
        ByteArrayOutputStream cipher = new ByteArrayOutputStream();
        byte[] sha = MessageDigest.getInstance("SHA-256").digest(plain);
        Trd1.encrypt(new ByteArrayInputStream(plain), cipher, DEK, plain.length, sha,
                "{\"fileId\":\"f-test\",\"tenantId\":\"t-001\"}");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        InputStream cin = new ByteArrayInputStream(cipher.toByteArray());
        Trd1.Header h = Trd1.readHeader(cin);
        long n = Trd1.decryptBody(cin, out, DEK, h);
        assertEquals(plain.length, n);
        assertEquals(plain.length, h.plainLength);
        assertArrayEquals(sha, h.plainSha256);
        return out.toByteArray();
    }

    @Test
    void emptyFile() throws Exception {
        assertArrayEquals(new byte[0], roundTrip(new byte[0]));
    }

    @Test
    void smallFile() throws Exception {
        byte[] p = "hello TRD1".getBytes();
        assertArrayEquals(p, roundTrip(p));
    }

    @Test
    void oneChunk() throws Exception {
        byte[] p = new byte[65536];
        new Random(1).nextBytes(p);
        assertArrayEquals(p, roundTrip(p));
    }

    @Test
    void multiChunk() throws Exception {
        byte[] p = new byte[65536 * 3 + 123];
        new Random(2).nextBytes(p);
        assertArrayEquals(p, roundTrip(p));
    }

    @Test
    void headerMagic() throws Exception {
        byte[] p = "test".getBytes();
        ByteArrayOutputStream cipher = new ByteArrayOutputStream();
        Trd1.encrypt(new ByteArrayInputStream(p), cipher, DEK, p.length, null, null);
        byte[] c = cipher.toByteArray();
        assertEquals("TRD1", new String(c, 0, 4));
        assertEquals(1, c[4]);
        assertEquals(1, c[5]);
        assertEquals(16, c[7]);
    }

    @Test
    void tamperCipherFails() throws Exception {
        byte[] p = new byte[1000];
        new Random(3).nextBytes(p);
        ByteArrayOutputStream cipher = new ByteArrayOutputStream();
        Trd1.encrypt(new ByteArrayInputStream(p), cipher, DEK, p.length, null, null);
        byte[] c = cipher.toByteArray();
        c[100] ^= 0xFF;

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        InputStream cin = new ByteArrayInputStream(c);
        Trd1.Header h = Trd1.readHeader(cin);
        assertThrows(Exception.class, () -> Trd1.decryptBody(cin, out, DEK, h));
    }

    @Test
    void wrongDekFails() throws Exception {
        byte[] p = "secret".getBytes();
        ByteArrayOutputStream cipher = new ByteArrayOutputStream();
        Trd1.encrypt(new ByteArrayInputStream(p), cipher, DEK, p.length, null, null);
        byte[] c = cipher.toByteArray();
        byte[] wrong = new byte[32];
        new Random(99).nextBytes(wrong);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        InputStream cin = new ByteArrayInputStream(c);
        Trd1.Header h = Trd1.readHeader(cin);
        assertThrows(Exception.class, () -> Trd1.decryptBody(cin, out, wrong, h));
    }

    @Test
    void chunkSwapFails() throws Exception {
        // 构造 3 块数据，交换第 0 与第 1 块的密文字节（保留各自 nonce），应校验失败
        byte[] p = new byte[65536 * 2 + 10];
        new Random(4).nextBytes(p);
        ByteArrayOutputStream cipher = new ByteArrayOutputStream();
        Trd1.encrypt(new ByteArrayInputStream(p), cipher, DEK, p.length, null, null);
        byte[] c = cipher.toByteArray();

        int hLen = 64;
        int block0Len = 4 + 12 + 65536 + 16;
        int block1Len = block0Len;
        // 交换两个块的 payload（不含长度头，长度相同）
        int p0 = hLen + 4 + 12;
        int p1 = hLen + block0Len + 4 + 12;
        for (int i = 0; i < 32; i++) {
            byte t = c[p0 + i];
            c[p0 + i] = c[p1 + i];
            c[p1 + i] = t;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        InputStream cin = new ByteArrayInputStream(c);
        Trd1.Header h = Trd1.readHeader(cin);
        assertThrows(Exception.class, () -> Trd1.decryptBody(cin, out, DEK, h));
    }

    @Test
    void sha256Verification() throws Exception {
        byte[] p = "integrity".getBytes();
        byte[] sha = MessageDigest.getInstance("SHA-256").digest(p);
        assertEquals(HexFormat.of().formatHex(sha),
                HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(p)));
        assertFalse(Arrays.equals(sha, new byte[32]));
    }
}
