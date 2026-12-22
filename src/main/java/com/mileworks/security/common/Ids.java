package com.mileworks.security.common;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;

/** ID 生成工具（局部有序，避免暴露规模） */
public final class Ids {
    private Ids() {}
    private static final SecureRandom RND = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    public static String next(String prefix) {
        long ts = Instant.now().toEpochMilli();
        byte[] rand = new byte[6];
        RND.nextBytes(rand);
        return prefix + "-" + Long.toHexString(ts) + HEX.formatHex(rand);
    }

    public static String randomHex(int bytes) {
        byte[] b = new byte[bytes];
        RND.nextBytes(b);
        return HEX.formatHex(b);
    }
}
