# OpenBao 控制台只读策略（供管理员在 UI 查看 Transit 密钥元数据）
# 不授予加解密、创建、轮换、删除权限，避免把服务端 AppRole 权限交给人工登录。

path "sys/health" {
  capabilities = ["read"]
}

path "sys/mounts" {
  capabilities = ["read"]
}

path "transit/keys" {
  capabilities = ["list"]
}

path "transit/keys/*" {
  capabilities = ["read", "list"]
}
