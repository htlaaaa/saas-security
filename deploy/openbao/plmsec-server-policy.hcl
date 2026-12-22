# Security Server 专用策略：只允许 transit 数据密钥/加解密与传输密钥 KV
# 不授予 sys/* 权限（挂载探测失败会被服务端忽略）

path "transit/datakey/plaintext/*" {
  capabilities = ["update"]
}

path "transit/encrypt/*" {
  capabilities = ["update"]
}

path "transit/decrypt/*" {
  capabilities = ["update"]
}

path "transit/rewrap/*" {
  capabilities = ["update"]
}

path "transit/keys/*" {
  capabilities = ["create", "read", "update", "list"]
}

path "transit/keys" {
  capabilities = ["list"]
}

path "secret/data/plmsec/transport-key" {
  capabilities = ["create", "read", "update"]
}
