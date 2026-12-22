//! 兼容性测试工具：与 Java `Trd1Test` / 服务端做字节级互操作验证。
//!
//! 用法：
//!   trd1tool key                                  生成 32 字节 hex DEK
//!   trd1tool encrypt <in> <out> <dek-hex> [meta]  加密
//!   trd1tool decrypt <in> <out> <dek-hex>         解密（失败即清理，不留半成品）
//!   trd1tool inspect <file>                       打印头部
//!   trd1tool sha256 <file>                        打印 SHA-256

use plmsec_crypto::{decrypt_file, encrypt_file, generate_dek, inspect, sha256_hex, to_hex};
use std::path::PathBuf;

fn hex_key(s: &str) -> [u8; 32] {
    let bytes = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .unwrap_or_else(|_| panic!("非法 hex 密钥"));
    assert_eq!(bytes.len(), 32, "DEK 必须为 32 字节");
    let mut k = [0u8; 32];
    k.copy_from_slice(&bytes);
    k
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: trd1tool <key|encrypt|decrypt|inspect|sha256> ...");
        std::process::exit(2);
    }
    let res: Result<(), String> = match args[1].as_str() {
        "key" => {
            println!("{}", to_hex(&generate_dek()));
            Ok(())
        }
        "encrypt" if args.len() >= 5 => {
            let dek = hex_key(&args[4]);
            let meta = args.get(5).map(|s| s.as_str());
            encrypt_file(&PathBuf::from(&args[2]), &PathBuf::from(&args[3]), &dek, meta)
                .map(|s| {
                    println!(
                        "ok plain={} cipher={} chunks={} sha256={}",
                        s.plain_length,
                        s.cipher_length,
                        s.chunk_count,
                        to_hex(&s.plain_sha256)
                    )
                })
                .map_err(|e| e.to_string())
        }
        "decrypt" if args.len() >= 5 => {
            let dek = hex_key(&args[4]);
            decrypt_file(&PathBuf::from(&args[2]), &PathBuf::from(&args[3]), &dek)
                .map(|n| println!("ok plain={n}"))
                .map_err(|e| e.to_string())
        }
        "inspect" if args.len() >= 3 => inspect(&PathBuf::from(&args[2]))
            .map(|h| {
                println!(
                    "version={} algo={} flags={} chunkShift={} chunkSize={} plainLen={} metaLen={} sha256={}",
                    h.version,
                    h.algo,
                    h.flags,
                    h.chunk_shift,
                    h.chunk_size,
                    h.plain_length,
                    h.meta_len,
                    if h.has_sha() { to_hex(&h.plain_sha256) } else { "-".into() }
                )
            })
            .map_err(|e| e.to_string()),
        "sha256" if args.len() >= 3 => std::fs::read(&args[2])
            .map(|data| println!("{}", sha256_hex(&data)))
            .map_err(|e| e.to_string()),
        _ => {
            eprintln!("参数错误");
            std::process::exit(2);
        }
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
