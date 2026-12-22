# File Security Platform · OpenBao 持久化配置（Docker Compose）
# raft 单节点 + 显式 unseal：容器重启后 KEK 不会丢失。
# 生产环境必须：TLS、3/5 unseal 阈值、外部对象存储、审计设备。

ui = true
disable_mlock = true

storage "raft" {
  path    = "/openbao/file/data"
  node_id = "fsp-bao-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = 1
}

api_addr     = "http://openbao:8200"
cluster_addr = "http://openbao:8201"
