#!/bin/sh
# 容器入口：注入 OpenBao AppRole 凭证（由 openbao-init 一次性生成到共享卷），再启动服务。
# Root Token 不参与运行，也不会出现在本容器的环境变量里。
set -eu

CRED_FILE="${OPENBAO_CRED_FILE:-/bootstrap/approle.env}"
if [ -f "$CRED_FILE" ]; then
  # shellcheck disable=SC1090
  . "$CRED_FILE"
  export SEC_OPENBAO_ROLE_ID SEC_OPENBAO_SECRET_ID
fi

if [ -z "${SEC_OPENBAO_ROLE_ID:-}" ] || [ -z "${SEC_OPENBAO_SECRET_ID:-}" ]; then
  echo "[entrypoint] 警告：未找到 OpenBao AppRole 凭证（$CRED_FILE），加密接口将不可用"
fi

exec java ${JAVA_OPTS:-} -jar /app/app.jar
