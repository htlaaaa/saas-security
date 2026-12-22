//! TRD1 单元测试：边界尺寸、篡改、截断、失败清理。

use plmsec_crypto::{
    decrypt_file, encrypt_file, inspect, CryptoError, DEFAULT_CHUNK_SIZE,
};

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("plmsec-crypto-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn write_file(p: &std::path::Path, data: &[u8]) {
    std::fs::write(p, data).unwrap();
}

fn dek() -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    k
}

fn roundtrip(size: usize) {
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let plain = tmp(&format!("plain-{size}.bin"));
    let cipher = tmp(&format!("cipher-{size}.trd1"));
    let back = tmp(&format!("back-{size}.bin"));
    write_file(&plain, &data);

    let stats = encrypt_file(&plain, &cipher, &dek(), None).unwrap();
    assert_eq!(stats.plain_length, size as u64);
    assert_eq!(
        stats.chunk_count as usize,
        (size + DEFAULT_CHUNK_SIZE - 1) / DEFAULT_CHUNK_SIZE,
        "块数应与 Java 一致（空文件 0 块）"
    );

    let h = inspect(&cipher).unwrap();
    assert_eq!(h.plain_length, size as u64);
    assert!(h.has_sha(), "头中必须写入明文摘要");

    let n = decrypt_file(&cipher, &back, &dek()).unwrap();
    assert_eq!(n, size as u64);
    assert_eq!(std::fs::read(&back).unwrap(), data, "明文必须字节级一致");

    // 密文长度 = 头 64 + 每块 (4+12+len+16)
    let expected = 64 + if size == 0 {
        0
    } else {
        let chunks = (size + DEFAULT_CHUNK_SIZE - 1) / DEFAULT_CHUNK_SIZE;
        size + chunks * (4 + 12 + 16)
    };
    assert_eq!(stats.cipher_length as usize, expected);
}

#[test]
fn empty_file() {
    roundtrip(0);
}

#[test]
fn tiny_file() {
    roundtrip(1);
}

#[test]
fn under_one_chunk() {
    roundtrip(DEFAULT_CHUNK_SIZE - 1);
}

#[test]
fn exactly_one_chunk() {
    roundtrip(DEFAULT_CHUNK_SIZE);
}

#[test]
fn one_byte_over_chunk() {
    roundtrip(DEFAULT_CHUNK_SIZE + 1);
}

#[test]
fn one_and_half_mb() {
    roundtrip(1536 * 1024);
}

#[test]
fn tampered_ciphertext_fails_and_leaves_no_plaintext() {
    let data = vec![7u8; 100_000];
    let plain = tmp("tamper-plain.bin");
    let cipher = tmp("tamper.trd1");
    let out = tmp("tamper-out.bin");
    write_file(&plain, &data);
    encrypt_file(&plain, &cipher, &dek(), None).unwrap();

    let mut c = std::fs::read(&cipher).unwrap();
    let pos = 64 + 4 + 12 + 10; // 第一块的密文内部
    c[pos] ^= 0xFF;
    write_file(&cipher, &c);

    let err = decrypt_file(&cipher, &out, &dek()).unwrap_err();
    assert!(matches!(err, CryptoError::IntegrityFailed), "应报完整性失败: {err:?}");
    assert!(!out.exists(), "失败后不得留下部分明文");
}

#[test]
fn tampered_tag_fails() {
    let data = vec![9u8; 4096];
    let plain = tmp("tag-plain.bin");
    let cipher = tmp("tag.trd1");
    let out = tmp("tag-out.bin");
    write_file(&plain, &data);
    encrypt_file(&plain, &cipher, &dek(), None).unwrap();

    let mut c = std::fs::read(&cipher).unwrap();
    // 单块：头 64B + 长度 4B + nonce 12B + 密文 + 16B tag，篡改 tag 最后一个字节
    let last = c.len() - 1;
    c[last] ^= 0x01;
    write_file(&cipher, &c);

    let err = decrypt_file(&cipher, &out, &dek()).unwrap_err();
    assert!(matches!(err, CryptoError::IntegrityFailed), "认证标签被篡改必须失败: {err:?}");
    assert!(!out.exists(), "失败后不得留下部分明文");
}

#[test]
fn header_tamper_fails() {
    let data = vec![1u8; 1000];
    let plain = tmp("hdr-plain.bin");
    let cipher = tmp("hdr.trd1");
    write_file(&plain, &data);
    encrypt_file(&plain, &cipher, &dek(), None).unwrap();

    let mut c = std::fs::read(&cipher).unwrap();
    c[40] ^= 0x01; // 头内 plainSha256 区域
    write_file(&cipher, &c);
    let err = decrypt_file(&cipher, &tmp("hdr-out.bin"), &dek()).unwrap_err();
    assert!(matches!(err, CryptoError::IntegrityFailed));
}

#[test]
fn truncated_fails() {
    let data = vec![2u8; 200_000];
    let plain = tmp("trunc-plain.bin");
    let cipher = tmp("trunc.trd1");
    let out = tmp("trunc-out.bin");
    write_file(&plain, &data);
    encrypt_file(&plain, &cipher, &dek(), None).unwrap();

    let c = std::fs::read(&cipher).unwrap();
    write_file(&cipher, &c[..c.len() - 8]); // 截断 tag
    let err = decrypt_file(&cipher, &out, &dek()).unwrap_err();
    assert!(
        matches!(err, CryptoError::Truncated(_) | CryptoError::IntegrityFailed),
        "截断必须失败: {err:?}"
    );
    assert!(!out.exists(), "失败后不得留下部分明文");
}

#[test]
fn wrong_key_fails() {
    let plain = tmp("wrongkey-plain.bin");
    let cipher = tmp("wrongkey.trd1");
    write_file(&plain, &vec![3u8; 5000]);
    encrypt_file(&plain, &cipher, &dek(), None).unwrap();

    let mut bad = dek();
    bad[0] ^= 0xFF;
    let err = decrypt_file(&cipher, &tmp("wrongkey-out.bin"), &bad).unwrap_err();
    assert!(matches!(err, CryptoError::IntegrityFailed));
}

#[test]
fn chunk_reorder_detected() {
    // 构造两块以上，交换块顺序，AAD 中的块序号应使解密失败
    let data = vec![9u8; DEFAULT_CHUNK_SIZE + 100];
    let plain = tmp("reorder-plain.bin");
    let cipher = tmp("reorder.trd1");
    write_file(&plain, &data);
    encrypt_file(&plain, &cipher, &dek(), None).unwrap();

    let c = std::fs::read(&cipher).unwrap();
    let block_len = 4 + 12 + DEFAULT_CHUNK_SIZE + 16;
    let b1 = c[64..64 + block_len].to_vec();
    let b2 = c[64 + block_len..].to_vec();
    let mut swapped = c[..64].to_vec();
    swapped.extend_from_slice(&b2);
    swapped.extend_from_slice(&b1);
    write_file(&cipher, &swapped);

    let err = decrypt_file(&cipher, &tmp("reorder-out.bin"), &dek()).unwrap_err();
    assert!(
        matches!(err, CryptoError::IntegrityFailed | CryptoError::BadChunkLen(_)),
        "重排必须被检测: {err:?}"
    );
}

#[test]
fn not_trd1_rejected() {
    // 短于固定头：报"头部缺失"（与 Java 行为一致）
    let short = tmp("not-trd1-short.bin");
    write_file(&short, b"plain data, not a container");
    let err = decrypt_file(&short, &tmp("not-trd1-short-out.bin"), &dek()).unwrap_err();
    assert!(matches!(err, CryptoError::Truncated(_)), "短文件应为头部缺失: {err:?}");

    // 长度够但 magic 不对：报"不是 TRD1"
    let f = tmp("not-trd1.bin");
    write_file(&f, &vec![0x41u8; 200]);
    let err = decrypt_file(&f, &tmp("not-trd1-out.bin"), &dek()).unwrap_err();
    assert!(matches!(err, CryptoError::NotTrd1), "magic 错误应拒绝: {err:?}");
}
