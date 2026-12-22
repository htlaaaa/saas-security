package com.mileworks.security.kms;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mileworks.security.common.Errors;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 传输密钥：客户端本地加密后上传时，用它把客户端生成的 DEK 包成密文再交给服务端。
 *
 * <p>目的：客户端**不发送明文 DEK**。服务端拿到的是 RSA-OAEP-SHA256 密文，
 * 解出 DEK 后立即用租户 KEK 重新包装并只保存 KMS 密文。</p>
 *
 * <p>密钥对持久化在 OpenBao KV v2（{@code secret/data/plmsec/transport-key}），
 * 保证服务重启/多实例下客户端拿到的公钥一致；KV 不可用时降级为进程内临时密钥并告警。</p>
 */
@Slf4j
@Service
public class TransportKeyService {

    private static final String KV_PATH = "/v1/secret/data/plmsec/transport-key";

    private final OpenBaoKeyService bao;
    private final ObjectMapper mapper = new ObjectMapper();

    private volatile PrivateKey privateKey;
    private volatile PublicKey publicKey;
    private volatile String keyId;
    private volatile boolean ephemeral;

    public TransportKeyService(OpenBaoKeyService bao) {
        this.bao = bao;
    }

    private synchronized void ensureKey() {
        if (privateKey != null) return;
        // 1) 尝试从 KV 读取已持久化的密钥对
        try {
            JsonNode d = bao.call("GET", KV_PATH, null, null, true).path("data").path("data");
            String priv = d.path("private_pkcs8").asText(null);
            if (priv != null && !priv.isBlank()) {
                KeyFactory kf = KeyFactory.getInstance("RSA");
                PrivateKey pk = kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(priv)));
                PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(
                        Base64.getDecoder().decode(d.path("public_spki").asText())));
                privateKey = pk;
                publicKey = pub;
                keyId = keyIdOf(pub);
                log.info("已加载传输密钥对: keyId={}", keyId);
                return;
            }
        } catch (Exception e) {
            log.debug("传输密钥 KV 读取失败（首次可能不存在）: {}", e.getClass().getSimpleName());
        }

        // 2) 生成并尝试持久化
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            KeyPair kp = g.generateKeyPair();
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("private_pkcs8", Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()));
            data.put("public_spki", Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()));
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("data", data);
            bao.call("POST", KV_PATH, mapper.writeValueAsString(body), null, true);
            privateKey = kp.getPrivate();
            publicKey = kp.getPublic();
            keyId = keyIdOf(kp.getPublic());
            log.info("已生成并持久化传输密钥对: keyId={}", keyId);
        } catch (Exception e) {
            log.warn("传输密钥未能持久化，降级为进程内临时密钥（多实例部署不可用）: {}", e.getMessage());
            try {
                KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
                g.initialize(2048);
                KeyPair kp = g.generateKeyPair();
                privateKey = kp.getPrivate();
                publicKey = kp.getPublic();
                keyId = keyIdOf(kp.getPublic());
                ephemeral = true;
            } catch (Exception fatal) {
                throw Errors.biz(Errors.INTERNAL, "传输密钥初始化失败");
            }
        }
    }

    /** 客户端用它做 RSA-OAEP-SHA256 包装 DEK（SPKI DER，Base64）。 */
    public String publicKeyBase64() {
        ensureKey();
        return Base64.getEncoder().encodeToString(publicKey.getEncoded());
    }

    public String keyId() {
        ensureKey();
        return keyId;
    }

    public boolean ephemeral() {
        ensureKey();
        return ephemeral;
    }

    /** 解开客户端送来的 DEK 密文，返回 32 字节明文 DEK（调用方负责清零）。 */
    public byte[] unwrapDek(String wrappedBase64) {
        ensureKey();
        try {
            Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            c.init(Cipher.DECRYPT_MODE, privateKey, new OAEPParameterSpec(
                    "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
            byte[] dek = c.doFinal(Base64.getDecoder().decode(wrappedBase64));
            if (dek.length != 32) {
                java.util.Arrays.fill(dek, (byte) 0);
                throw Errors.biz(Errors.BAD_REQUEST, "DEK 长度非法");
            }
            return dek;
        } catch (Errors.BizException e) {
            throw e;
        } catch (Exception e) {
            throw Errors.biz(Errors.BAD_REQUEST, "DEK 解包失败（传输密钥不匹配或密文损坏）");
        }
    }

    private static String keyIdOf(PublicKey pub) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(pub.getEncoded());
        return HexFormat.of().formatHex(d, 0, 16);
    }

    /** 仅用于诊断输出，不含任何私钥材料。 */
    public String describe() {
        ensureKey();
        return "transport-key id=" + keyId + (ephemeral ? " (ephemeral)" : "");
    }

    /** 供测试/诊断：公钥 PEM 文本。 */
    public String publicKeyPem() {
        ensureKey();
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(publicKey.getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n";
    }
}
