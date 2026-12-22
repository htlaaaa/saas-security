#!/bin/sh
# ============================================================
# OpenBao 初始化（幂等，仅用于开发/演示环境）
#   1. 首次运行：operator init（1/1 分片）并保存 unseal key 与 root token 到共享卷
#   2. 每次启动：按已保存的 unseal key 解封
#   3. 启用 transit、写入策略、创建 AppRole，并把 role_id/secret_id 写入共享卷
# Root Token 只存在于共享卷文件中（600），不写入源码、镜像或 compose 配置。
# 生产环境请改为人工 unseal / 自动解封（云 KMS），并启用 TLS。
# ============================================================
set -eu

ADDR="${BAO_ADDR:-http://openbao:8200}"
BOOTSTRAP_DIR="${BOOTSTRAP_DIR:-/bootstrap}"
INIT_FILE="$BOOTSTRAP_DIR/init.json"
ROOT_FILE="$BOOTSTRAP_DIR/root.token"
UNSEAL_FILE="$BOOTSTRAP_DIR/unseal.key"
CRED_FILE="$BOOTSTRAP_DIR/approle.env"
POLICY_FILE="${POLICY_FILE:-/scripts/server-policy.hcl}"
VIEWER_POLICY_FILE="${VIEWER_POLICY_FILE:-/scripts/viewer-policy.hcl}"
ROLE_NAME="${ROLE_NAME:-plmsec-server}"
UI_USER="${OPENBAO_UI_USER:-admin}"
UI_PASSWORD="${OPENBAO_UI_PASSWORD:-openbao_admin_2026}"

export BAO_ADDR="$ADDR"
mkdir -p "$BOOTSTRAP_DIR"
umask 077

log() { echo "[openbao-init] $*"; }

wait_ready() {
  i=0
  while [ "$i" -lt 60 ]; do
    if bao status -address="$ADDR" >/dev/null 2>&1; then return 0; fi
    # 已初始化但被封存时 bao status 返回非 0，用 health 端点判断进程是否在监听
    code=$(wget -q -S -O /dev/null "$ADDR/v1/sys/health" 2>&1 | sed -n 's/.*HTTP\/1.1 \([0-9][0-9][0-9]\).*/\1/p' | head -n1 || true)
    if [ -n "$code" ]; then return 0; fi
    i=$((i + 1))
    sleep 2
  done
  return 1
}

read_field() {
  # 从扁平化 JSON 中提取字段（镜像内没有 jq，用 sed 足够）
  printf '%s' "$1" | sed -n "$2"
}

wait_ready || { log "OpenBao 未在 120 秒内就绪"; exit 1; }

STATUS_JSON=$(bao status -format=json -address="$ADDR" 2>/dev/null || true)
if printf '%s' "$STATUS_JSON" | grep -q '"initialized"[[:space:]]*:[[:space:]]*true'; then
  log "检测到已初始化的 OpenBao"
  if [ ! -f "$UNSEAL_FILE" ]; then
    log "错误：缺少已保存的 unseal key（$UNSEAL_FILE），无法自动解封"
    exit 1
  fi
else
  log "首次初始化 OpenBao（1/1 分片，仅适用于开发环境）"
  bao operator init -address="$ADDR" -key-shares=1 -key-threshold=1 -format=json > "$INIT_FILE"
  FLAT=$(tr -d '\n\r' < "$INIT_FILE" | tr -s ' ')
  UNSEAL_KEY=$(printf '%s' "$FLAT" | sed -n 's/.*"unseal_keys_b64"[^[]*\[[[:space:]]*"\([^"]*\)".*/\1/p')
  ROOT_TOKEN=$(printf '%s' "$FLAT" | sed -n 's/.*"root_token"[^:]*:[[:space:]]*"\([^"]*\)".*/\1/p')
  [ -n "$UNSEAL_KEY" ] && [ -n "$ROOT_TOKEN" ] || { log "解析 init 输出失败"; exit 1; }
  printf '%s' "$UNSEAL_KEY" > "$UNSEAL_FILE"
  printf '%s' "$ROOT_TOKEN" > "$ROOT_FILE"
  rm -f "$INIT_FILE"
fi

STATUS_JSON=$(bao status -format=json -address="$ADDR" 2>/dev/null || true)
if printf '%s' "$STATUS_JSON" | grep -q '"sealed"[[:space:]]*:[[:space:]]*true'; then
  log "解封 OpenBao"
  bao operator unseal -address="$ADDR" "$(cat "$UNSEAL_FILE")" >/dev/null
fi

if [ ! -f "$ROOT_FILE" ]; then
  log "错误：缺少 root token（$ROOT_FILE），无法配置 transit / AppRole"
  exit 1
fi
BAO_TOKEN=$(cat "$ROOT_FILE")
export BAO_TOKEN

log "启用 transit 引擎（已存在则忽略）"
bao secrets enable -address="$ADDR" transit >/dev/null 2>&1 || true

log "写入服务策略：$POLICY_FILE"
bao policy write -address="$ADDR" "$ROLE_NAME" "$POLICY_FILE" >/dev/null

log "写入只读策略：$VIEWER_POLICY_FILE"
bao policy write -address="$ADDR" plmsec-viewer "$VIEWER_POLICY_FILE" >/dev/null

log "启用 userpass 认证并创建 UI 账号：$UI_USER"
bao auth enable -address="$ADDR" userpass >/dev/null 2>&1 || true
bao write -address="$ADDR" "auth/userpass/users/$UI_USER" \
  password="$UI_PASSWORD" policies="plmsec-viewer" >/dev/null

log "启用 AppRole 认证（已存在则忽略）"
bao auth enable -address="$ADDR" approle >/dev/null 2>&1 || true

log "创建/更新 AppRole 角色：$ROLE_NAME"
bao write -address="$ADDR" "auth/approle/role/$ROLE_NAME" \
  token_policies="$ROLE_NAME" token_ttl=1h token_max_ttl=4h bind_secret_id=true >/dev/null

ROLE_ID=$(bao read -address="$ADDR" -field=role_id "auth/approle/role/$ROLE_NAME/role-id")
SECRET_ID=$(bao write -address="$ADDR" -f -field=secret_id "auth/approle/role/$ROLE_NAME/secret-id")

printf 'SEC_OPENBAO_ROLE_ID=%s\nSEC_OPENBAO_SECRET_ID=%s\n' "$ROLE_ID" "$SECRET_ID" > "$CRED_FILE"
# 归属服务容器的运行用户（Dockerfile 中固定 uid/gid 10001），保证只有服务进程能读取
chown 10001:10001 "$CRED_FILE" 2>/dev/null || true
chmod 600 "$CRED_FILE"
log "AppRole 凭证已写入 $CRED_FILE（不会打印内容）"

# 演示环境默认保留 root token 以便幂等重跑；设置 SEC_BAO_REVOKE_ROOT=1 可在初始化后立即吊销
if [ "${SEC_BAO_REVOKE_ROOT:-0}" = "1" ]; then
  log "按配置吊销 root token"
  bao token revoke -address="$ADDR" "$BAO_TOKEN" >/dev/null 2>&1 || true
  rm -f "$ROOT_FILE"
fi

log "OpenBao 初始化完成：transit 就绪，AppRole=$ROLE_NAME，UI 账号=$UI_USER（userpass / plmsec-viewer）"
