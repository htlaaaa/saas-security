#!/usr/bin/env bash
# Java ↔ Rust TRD1 双向兼容测试
# 覆盖：空文件、小文件、跨块、1.5MB、100MB、篡改、截断
set -u

ROOT="D:/javaProjectBack/plm-security-server"
WORK="${WORK:-/tmp/plmsec-interop}"
CP="$ROOT/target/classes;$ROOT/client/interop-java"
TOOL="$ROOT/client/target/debug/trd1tool.exe"
[ -f "$TOOL" ] || TOOL="$ROOT/client/target/debug/trd1tool"
DEK="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

mkdir -p "$WORK"
cd "$WORK" || exit 1

pass=0
fail=0
report() { if [ "$1" = 0 ]; then pass=$((pass+1)); printf "  [PASS] %s\n" "$2"; else fail=$((fail+1)); printf "  [FAIL] %s\n" "$2"; fi; }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

gen() { # gen <name> <bytes>
  if [ "$2" = 0 ]; then : > "$1"; else
    head -c "$2" /dev/urandom > "$1"
  fi
}

echo "================================================================"
echo " TRD1 Java <-> Rust 双向兼容测试"
echo " 工作目录: $WORK"
echo "================================================================"

for spec in "empty:0" "small:1024" "cross:204800" "m1_5:1572864" "m100:104857600"; do
  name="${spec%%:*}"; size="${spec##*:}"
  src="$WORK/$name.bin"
  [ -f "$src" ] || gen "$src" "$size"
  echo ""
  echo "--- $name ($(wc -c < "$src") 字节) ---"

  # A. Java 加密 -> Rust 解密
  java -cp "$CP" InteropTool enc "$src" "$WORK/$name.java.trd1" "$DEK" "{\"src\":\"java\"}" > "$WORK/$name.enc-java.log" 2>&1
  java -cp "$CP" InteropTool enc "$src" "$WORK/$name.java.trd1" "$DEK" "{\"src\":\"java\"}" > "$WORK/$name.enc-java.log" 2>&1
  "$TOOL" decrypt "$WORK/$name.java.trd1" "$WORK/$name.rust.out" "$DEK" > "$WORK/$name.dec-rust.log" 2>&1
  if [ "$(sha "$src")" = "$(sha "$WORK/$name.rust.out")" ] && [ -n "$(sha "$src")" ]; then
    report 0 "Java 加密 -> Rust 解密（SHA-256 一致）"
  else
    report 1 "Java 加密 -> Rust 解密"; cat "$WORK/$name.dec-rust.log"
  fi

  # B. Rust 加密 -> Java 解密
  "$TOOL" encrypt "$src" "$WORK/$name.rust.trd1" "$DEK" "{\"src\":\"rust\"}" > "$WORK/$name.enc-rust.log" 2>&1
  jsonc=$(java -cp "$CP" InteropTool dec "$WORK/$name.rust.trd1" "$WORK/$name.java.out" "$DEK" 2>&1)
  if [ "$(sha "$src")" = "$(sha "$WORK/$name.java.out")" ] && [ -n "$(sha "$src")" ]; then
    report 0 "Rust 加密 -> Java 解密（SHA-256 一致）"
  else
    report 1 "Rust 加密 -> Java 解密"; echo "$jsonc" | head -5
  fi

  # C. 头部字段一致性（同一明文长度下，除 nonce/sha 外结构一致）
  ji=$("$TOOL" inspect "$WORK/$name.java.trd1" 2>&1)
  ri=$("$TOOL" inspect "$WORK/$name.rust.trd1" 2>&1)
  jl=$(wc -c < "$WORK/$name.java.trd1"); rl=$(wc -c < "$WORK/$name.rust.trd1")
  if [ "$ji" != "$ri" ] && [ "$(echo "$ji" | sed 's/sha256=[0-9a-f]*//;s/metaLen=[0-9]*//')" = "$(echo "$ri" | sed 's/sha256=[0-9a-f]*//;s/metaLen=[0-9]*//')" ]; then
    # meta 长度不同（"java" vs "rust" 长度一致，故应完全相同）——此处比较结构字段
    if [ "$(echo "$ji" | sed 's/ sha256=.*//')" = "$(echo "$ri" | sed 's/ sha256=.*//')" ]; then
      report 0 "头部字段一致（version/algo/chunkShift/plainLen）"
    else
      report 1 "头部字段不一致：$ji | $ri"
    fi
  else
    if [ "$(echo "$ji" | sed 's/ sha256=.*//')" = "$(echo "$ri" | sed 's/ sha256=.*//')" ]; then
      report 0 "头部字段一致（version/algo/chunkShift/plainLen）"
    else
      report 1 "头部字段不一致：$ji | $ri"
    fi
  fi
  if [ "$jl" = "$rl" ]; then report 0 "密文长度一致（$jl 字节）"; else report 1 "密文长度不一致 java=$jl rust=$rl"; fi
done

echo ""
echo "--- 篡改与截断（跨实现）---"
# Java 密文篡改 -> Rust 必须失败
cp "$WORK/small.java.trd1" "$WORK/tamper-java.trd1"
python - "$WORK/tamper-java.trd1" <<'PY'
import sys
p=sys.argv[1]; d=bytearray(open(p,'rb').read())
d[64+4+12+5] ^= 0xFF
open(p,'wb').write(d)
PY
rm -f "$WORK/tamper-rust.out"
"$TOOL" decrypt "$WORK/tamper-java.trd1" "$WORK/tamper-rust.out" "$DEK" > "$WORK/tamper-rust.log" 2>&1
rc=$?
if [ $rc -ne 0 ] && [ ! -f "$WORK/tamper-rust.out" ]; then report 0 "Java 密文篡改 -> Rust 解密失败且无残留明文"; else report 1 "篡改未被拒绝 rc=$rc"; cat "$WORK/tamper-rust.log"; fi

# Rust 密文篡改 -> Java 必须失败
cp "$WORK/small.rust.trd1" "$WORK/tamper-rust.trd1"
python - "$WORK/tamper-rust.trd1" <<'PY'
import sys
p=sys.argv[1]; d=bytearray(open(p,'rb').read())
d[64+4+12+5] ^= 0xFF
open(p,'wb').write(d)
PY
rm -f "$WORK/tamper-java.out"
if java -cp "$CP" InteropTool dec "$WORK/tamper-rust.trd1" "$WORK/tamper-java.out" "$DEK" > "$WORK/tamper-java.log" 2>&1; then
  report 1 "Rust 密文篡改后 Java 仍解密成功"
else
  report 0 "Rust 密文篡改 -> Java 解密失败"
fi
rm -f "$WORK/tamper-java.out"

# 截断 -> 两端都必须失败
head -c $(( $(wc -c < "$WORK/m1_5.rust.trd1") - 20 )) "$WORK/m1_5.rust.trd1" > "$WORK/trunc.trd1"
rm -f "$WORK/trunc-rs.out"
"$TOOL" decrypt "$WORK/trunc.trd1" "$WORK/trunc-rs.out" "$DEK" > "$WORK/trunc-rs.log" 2>&1
if [ $? -ne 0 ] && [ ! -f "$WORK/trunc-rs.out" ]; then report 0 "截断密文 -> Rust 失败且无残留"; else report 1 "截断未拒绝"; fi
rm -f "$WORK/trunc-java.out"
if java -cp "$CP" InteropTool dec "$WORK/trunc.trd1" "$WORK/trunc-java.out" "$DEK" > "$WORK/trunc-java.log" 2>&1; then
  report 1 "截断密文 -> Java 仍成功"
else
  report 0 "截断密文 -> Java 失败"
fi
rm -f "$WORK/trunc-java.out"

echo ""
echo "================================================================"
echo " 结果: PASS=$pass FAIL=$fail"
echo "================================================================"
[ "$fail" = 0 ]
