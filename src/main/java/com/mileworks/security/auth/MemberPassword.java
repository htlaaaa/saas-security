package com.mileworks.security.auth;

import com.mileworks.security.common.Errors;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

public final class MemberPassword {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int ITERATIONS = 600_000;

    private MemberPassword() {}

    public static String encode(String password) {
        if (password == null || password.isBlank() || password.length() < 12 || password.length() > 128) {
            throw Errors.biz(Errors.BAD_REQUEST, "请设置 12 至 128 位登录密码");
        }
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        Base64.Encoder encoder = Base64.getEncoder();
        return "pbkdf2-sha256:" + ITERATIONS + ":" + encoder.encodeToString(salt)
                + ":" + encoder.encodeToString(derive(password, salt));
    }

    public static boolean matches(String password, String encoded) {
        if (password == null || password.length() > 128 || encoded == null) return false;
        String[] parts = encoded.split(":");
        if (parts.length != 4 || !"pbkdf2-sha256".equals(parts[0])
                || !String.valueOf(ITERATIONS).equals(parts[1])) return false;
        try {
            Base64.Decoder decoder = Base64.getDecoder();
            return MessageDigest.isEqual(decoder.decode(parts[3]), derive(password, decoder.decode(parts[2])));
        } catch (IllegalArgumentException malformed) {
            return false;
        }
    }

    private static byte[] derive(String password, byte[] salt) {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("无法初始化密码验证", e);
        } finally {
            spec.clearPassword();
        }
    }
}
