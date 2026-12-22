# 独立文件安全服务 · OpenBao 持久化配置（Demo/开发环境）
#
# 与旧的 `server -dev` 不同：本配置使用 file 存储 + 显式 unseal，
# 容器重启后 KEK 不会丢失，但需要用 unseal key 解封。
# 生产环境还必须：启用 TLS、3/5 unseal 阈值、审计设备、独立存储后端。

ui = true
disable_mlock = true

# OpenBao 2.7 已移除 "file" 存储后端，这里使用内置 raft（单节点）实现持久化。
# 数据目录挂载到命名卷，容器重启后密钥仍在，但必须 unseal。
storage "raft" {
  path    = "/openbao/file/data"
  node_id = "plmsec-bao-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = 1
}

api_addr     = "http://127.0.0.1:8200"
cluster_addr = "http://127.0.0.1:8201"
