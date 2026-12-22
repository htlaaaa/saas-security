# ---- 运行镜像：只包含已构建好的可执行 jar ----
# 说明：镜像内不含 Maven 与源码，构建前需在仓库根目录执行
#   mvn -DskipTests package
# 然后：
#   docker compose build && docker compose up -d
# 需要完全在 Docker 内构建（无需本机 Maven）时，使用仓库根目录的 Dockerfile.build：
#   docker build -f Dockerfile.build -t file-security-platform:latest .
FROM eclipse-temurin:17-jre-alpine

LABEL org.opencontainers.image.title="File Security Platform · Security Server" \
      org.opencontainers.image.description="通用文件安全管理平台服务端（AES-256-GCM + OpenBao Transit）"

RUN addgroup -g 10001 -S app && adduser -u 10001 -S -G app app \
    && mkdir -p /app /data/cipher /data/workspace /data/tmp \
    && chown -R app:app /app /data

WORKDIR /app
COPY --chown=app:app target/plm-security-server.jar /app/app.jar
COPY --chown=app:app deploy/docker-entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

USER app
EXPOSE 18090

ENV JAVA_OPTS="-XX:MaxRAMPercentage=70 -XX:+ExitOnOutOfMemoryError" \
    SEC_SERVER_PORT=18090 \
    SEC_STORAGE_ROOT=/data/cipher

HEALTHCHECK --interval=15s --timeout=5s --start-period=90s --retries=6 \
    CMD wget -q -O /dev/null "http://127.0.0.1:${SEC_SERVER_PORT}/api/v1/health" || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
