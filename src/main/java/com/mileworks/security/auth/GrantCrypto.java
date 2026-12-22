package com.mileworks.security.auth;

import com.mileworks.security.common.Errors;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/** 授权交付密码学：语义复用自 plm-crypt 的 Security 类 */
public final class GrantCrypto {
    private GrantCrypto() {}

    /** 签名载荷：fileId \n nonce \n ts */
    public static byte[] payload(String fileId, String nonce, long ts) {
        return (fileId + "\n" + nonce + "\n" + ts).getBytes(StandardCharsets.UTF_8);
    }

    /** 解析客户端临时公钥（SPKI DER base64） */
    public static PublicKey parsePublicKey(String base64) {
        try {
            byte[] der = Base64.getDecoder().decode(base64);
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
        } catch (Exception e) {
            throw Errors.biz(Errors.BAD_REQUEST, "客户端公钥格式非法");
        }
    }

    /** 验证客户端签名（防公钥替换） */
    public static boolean verify(PublicKey pub, String fileId, String nonce, long ts, String signatureB64) {
        try {
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initVerify(pub);
            sig.update(payload(fileId, nonce, ts));
            return sig.verify(Base64.getDecoder().decode(signatureB64));
        } catch (Exception e) {
            return false;
        }
    }

    /** RSA-OAEP-SHA256 包裹 DEK 给客户端 */
    public static String wrapDek(PublicKey pub, byte[] dek) {
        try {
            Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            OAEPParameterSpec spec = new OAEPParameterSpec("SHA-256", "MGF1",
                    MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
            c.init(Cipher.ENCRYPT_MODE, pub, spec);
            return Base64.getEncoder().encodeToString(c.doFinal(dek));
        } catch (Exception e) {
            throw Errors.biz(Errors.INTERNAL, "DEK 包裹失败");
        }
    }

    /** 计算设备指纹：公钥 SHA-256 前 16 字节 hex */
    public static String fingerprint(PublicKey pub) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(pub.getEncoded());
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 16; i++) sb.append(String.format("%02x", digest[i]));
            return sb.toString();
        } catch (Exception e) {
            throw Errors.biz(Errors.INTERNAL, "设备指纹计算失败");
        }
    }
}
