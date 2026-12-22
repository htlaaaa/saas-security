package com.mileworks.security.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * TRD1 密文容器：分块 AES-256-GCM，自描述头 + 逐块完整性校验。
 *
 * <p>与 Tianrui.Core.Security.SaasCipher（C#）字段完全一致，两端可互相解密。</p>
 *
 * <pre>
 * 偏移  长度  字段
 * 0     4     magic "TRD1"
 * 4     1     version = 1
 * 5     1     algo (1 = AES-256-GCM)
 * 6     1     flags (bit0 = 含 meta)
 * 7     1     chunkShift（块大小 = 1 << shift，默认 16 → 64KB）
 * 8     8     plainLen（原始明文长度）
 * 16    12    fileNonce
 * 28    4     metaLen
 * 32    32    plainSha256（明文摘要，解密后可校验）
 * 64    n     meta（UTF-8 JSON）
 * 之后是块序列，每块：
 *       4     该块明文长度（大端）
 *       12    块 nonce（fileNonce 低 4 字节与块序号异或）
 *       m     密文
 *       16    GCM tag
 * </pre>
 *
 * <p>安全要点：每块 AAD = 头部(含 meta) ‖ 块序号(BE32)，头部任一字节被篡改或跨块拼接都会导致 tag 校验失败。</p>
 */
public final class Trd1 {

    public static final int VERSION = 1;
    public static final int ALGO_AES256_GCM = 1;
    public static final int FIXED_HEADER = 64;
    public static final int NONCE_LEN = 12;
    public static final int TAG_LEN = 16;
    public static final int KEY_LEN = 32;
    public static final int DEFAULT_CHUNK_SHIFT = 16;

    private static final byte[] MAGIC = {'T', 'R', 'D', '1'};

    /** 单块上限保护，防止恶意头导致超大内存分配。 */
    private static final int MAX_CHUNK = 64 * 1024 * 1024;

    private Trd1() {
    }

    /** 容器头。 */
    public static final class Header {
        public int version;
        public int algo;
        public int flags;
        public int chunkShift;
        public int chunkSize;
        public long plainLength;
        public byte[] fileNonce;
        public int metaLen;
        public byte[] plainSha256;
        public byte[] metaBytes;
        public String metaJson;
        /** 固定头 + meta 的原始字节，AAD 需要用它 */
        public byte[] headerPrefix;
    }

    // ==================== 加密 ====================

    /**
     * 流式加密。调用方需先算好明文长度与 SHA-256（服务端上传时先落临时文件再算，成本可控）。
     *
     * @param in       明文流
     * @param out      密文输出流（容器）
     * @param dek      文件密钥（32 字节）
     * @param plainLen 明文长度
     * @param plainSha 明文 SHA-256（32 字节），可为 null
     * @param metaJson 元数据 JSON，可为 null
     */
    public static void encrypt(InputStream in, OutputStream out, byte[] dek,
                               long plainLen, byte[] plainSha, String metaJson) throws Exception {
        requireKey(dek);
        byte[] fileNonce = random(NONCE_LEN);
        byte[] metaBytes = metaJson == null ? new byte[0] : metaJson.getBytes(StandardCharsets.UTF_8);
        byte[] headerPrefix = buildHeader(fileNonce, plainLen, metaBytes, plainSha);
        out.write(headerPrefix);

        int chunkSize = 1 << DEFAULT_CHUNK_SHIFT;
        byte[] buffer = new byte[chunkSize];
        long index = 0;
        while (true) {
            int read = readFully(in, buffer);
            if (read <= 0) break;
            byte[] plain = read == buffer.length ? buffer : Arrays.copyOf(buffer, read);
            byte[] nonce = deriveNonce(fileNonce, index);
            byte[] cipher = new byte[read];
            byte[] tag = new byte[TAG_LEN];
            encryptChunk(dek, nonce, plain, buildAad(headerPrefix, index), cipher, tag);

            out.write(intToBytes(read));
            out.write(nonce);
            out.write(cipher);
            out.write(tag);
            index++;
        }
    }

    // ==================== 内部：单块实现 ====================

    /**
     * 单块加密，输出密文与独立的 tag。
     */
    private static void encryptChunk(byte[] dek, byte[] nonce, byte[] plain, byte[] aad,
                                     byte[] cipherOut, byte[] tagOut) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(dek, "AES"), new GCMParameterSpec(TAG_LEN * 8, nonce));
        if (aad != null && aad.length > 0) c.updateAAD(aad);
        byte[] buf = new byte[plain.length + TAG_LEN];
        int n = c.doFinal(plain, 0, plain.length, buf, 0);
        if (n != plain.length + TAG_LEN) throw new IllegalStateException("GCM 输出长度异常: " + n);
        System.arraycopy(buf, 0, cipherOut, 0, plain.length);
        System.arraycopy(buf, plain.length, tagOut, 0, TAG_LEN);
    }

    private static byte[] gcmDecrypt(byte[] dek, byte[] nonce, byte[] cipher, byte[] tag, byte[] aad) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(dek, "AES"), new GCMParameterSpec(TAG_LEN * 8, nonce));
        if (aad != null && aad.length > 0) c.updateAAD(aad);
        byte[] input = new byte[cipher.length + TAG_LEN];
        System.arraycopy(cipher, 0, input, 0, cipher.length);
        System.arraycopy(tag, 0, input, cipher.length, TAG_LEN);
        return c.doFinal(input);
    }

    // ==================== 解密 ====================

    /** 读取容器头（移动流指针到第一个块）。 */
    public static Header readHeader(InputStream in) throws IOException {
        byte[] fixed = new byte[FIXED_HEADER];
        if (!readExactly(in, fixed)) throw new IOException("密文长度不足（头部缺失）");
        for (int i = 0; i < 4; i++) {
            if (fixed[i] != MAGIC[i]) throw new IOException("不是 TRD1 密文容器");
        }
        Header h = new Header();
        h.version = fixed[4] & 0xFF;
        h.algo = fixed[5] & 0xFF;
        h.flags = fixed[6] & 0xFF;
        h.chunkShift = fixed[7] & 0xFF;
        if (h.version != VERSION) throw new IOException("不支持的容器版本：" + h.version);
        if (h.algo != ALGO_AES256_GCM) throw new IOException("不支持的算法标识：" + h.algo);
        if (h.chunkShift < 10 || h.chunkShift > 24) throw new IOException("块大小参数非法");
        h.chunkSize = 1 << h.chunkShift;

        h.plainLength = ByteBuffer.wrap(fixed, 8, 8).getLong();
        h.fileNonce = Arrays.copyOfRange(fixed, 16, 16 + NONCE_LEN);
        h.metaLen = ByteBuffer.wrap(fixed, 28, 4).getInt();
        h.plainSha256 = Arrays.copyOfRange(fixed, 32, 64);

        if (h.metaLen < 0 || h.metaLen > 1024 * 1024) throw new IOException("元数据长度非法");
        h.metaBytes = new byte[h.metaLen];
        if (h.metaLen > 0 && !readExactly(in, h.metaBytes)) throw new IOException("密文长度不足（meta 缺失）");
        h.metaJson = h.metaLen > 0 ? new String(h.metaBytes, StandardCharsets.UTF_8) : null;

        h.headerPrefix = new byte[FIXED_HEADER + h.metaLen];
        System.arraycopy(fixed, 0, h.headerPrefix, 0, FIXED_HEADER);
        if (h.metaLen > 0) System.arraycopy(h.metaBytes, 0, h.headerPrefix, FIXED_HEADER, h.metaLen);
        return h;
    }

    /**
     * 流式解密，返回写出的明文长度。
     */
    public static long decrypt(InputStream in, OutputStream out, byte[] dek) throws Exception {
        requireKey(dek);
        Header h = readHeader(in);
        return decryptBody(in, out, dek, h);
    }

    /** 头部已读出的情况下解密剩余部分。 */
    public static long decryptBody(InputStream in, OutputStream out, byte[] dek, Header h) throws Exception {
        long written = 0;
        long index = 0;
        byte[] lenBytes = new byte[4];
        while (true) {
            if (!readExactly(in, lenBytes)) break;
            int len = ByteBuffer.wrap(lenBytes).getInt();
            if (len < 0 || len > MAX_CHUNK) throw new IOException("密文块长度非法：" + len);

            byte[] nonce = new byte[NONCE_LEN];
            if (!readExactly(in, nonce)) throw new IOException("密文块不完整（nonce 缺失）");
            byte[] cipher = new byte[len];
            if (!readExactly(in, cipher)) throw new IOException("密文块不完整（密文缺失）");
            byte[] tag = new byte[TAG_LEN];
            if (!readExactly(in, tag)) throw new IOException("密文块不完整（tag 缺失）");

            byte[] plain = gcmDecrypt(dek, nonce, cipher, tag, buildAad(h.headerPrefix, index));
            out.write(plain);
            written += len;
            index++;
        }
        if (h.plainLength >= 0 && written != h.plainLength) {
            throw new IOException("明文长度校验失败（期望 " + h.plainLength + "，实际 " + written + "）");
        }
        return written;
    }

    // ==================== 头构造 ====================

    private static byte[] buildHeader(byte[] fileNonce, long plainLen, byte[] metaBytes, byte[] plainSha) {
        byte[] header = new byte[FIXED_HEADER];
        System.arraycopy(MAGIC, 0, header, 0, 4);
        header[4] = (byte) VERSION;
        header[5] = (byte) ALGO_AES256_GCM;
        header[6] = (byte) (metaBytes.length > 0 ? 1 : 0);
        header[7] = (byte) DEFAULT_CHUNK_SHIFT;
        ByteBuffer.wrap(header, 8, 8).putLong(plainLen);
        System.arraycopy(fileNonce, 0, header, 16, NONCE_LEN);
        ByteBuffer.wrap(header, 28, 4).putInt(metaBytes.length);
        if (plainSha != null && plainSha.length == 32) System.arraycopy(plainSha, 0, header, 32, 32);

        if (metaBytes.length == 0) return header;
        byte[] prefix = new byte[FIXED_HEADER + metaBytes.length];
        System.arraycopy(header, 0, prefix, 0, FIXED_HEADER);
        System.arraycopy(metaBytes, 0, prefix, FIXED_HEADER, metaBytes.length);
        return prefix;
    }

    private static byte[] buildAad(byte[] headerPrefix, long index) {
        byte[] aad = new byte[headerPrefix.length + 4];
        System.arraycopy(headerPrefix, 0, aad, 0, headerPrefix.length);
        ByteBuffer.wrap(aad, headerPrefix.length, 4).putInt((int) index);
        return aad;
    }

    private static byte[] deriveNonce(byte[] fileNonce, long index) {
        byte[] nonce = fileNonce.clone();
        nonce[NONCE_LEN - 4] ^= (byte) (index >>> 24);
        nonce[NONCE_LEN - 3] ^= (byte) (index >>> 16);
        nonce[NONCE_LEN - 2] ^= (byte) (index >>> 8);
        nonce[NONCE_LEN - 1] ^= (byte) index;
        return nonce;
    }

    // ==================== 工具 ====================

    public static byte[] random(int n) {
        byte[] b = new byte[n];
        java.security.SecureRandom r = new java.security.SecureRandom();
        r.nextBytes(b);
        return b;
    }

    public static byte[] sha256(InputStream in) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] buf = new byte[64 * 1024];
        int n;
        while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        return md.digest();
    }

    public static boolean verifySha256(byte[] expect, byte[] actual) {
        return expect != null && expect.length == 32 && MessageDigest.isEqual(expect, actual);
    }

    private static void requireKey(byte[] dek) {
        if (dek == null || dek.length != KEY_LEN) throw new IllegalArgumentException("文件密钥必须为 " + KEY_LEN + " 字节");
    }

    private static int readFully(InputStream in, byte[] buf) throws IOException {
        int total = 0;
        while (total < buf.length) {
            int n = in.read(buf, total, buf.length - total);
            if (n <= 0) break;
            total += n;
        }
        return total;
    }

    private static boolean readExactly(InputStream in, byte[] buf) throws IOException {
        int total = 0;
        while (total < buf.length) {
            int n = in.read(buf, total, buf.length - total);
            if (n <= 0) return false;
            total += n;
        }
        return true;
    }

    private static byte[] intToBytes(int v) {
        return new byte[]{(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }
}
