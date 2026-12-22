# 重置 Demo 数据：清空业务表与本地密文目录
# 注意：会删除租户/文件/审计等全部 Demo 数据；OpenBao 中的 KEK 保留（重启后可复用）。
# 用法：powershell -ExecutionPolicy Bypass -File scripts\reset-demo.ps1 -Yes

param([switch]$Yes)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot

if (-not $Yes) {
    $answer = Read-Host "将清空 sec_* 业务表与 data\cipher 密文，输入 YES 继续"
    if ($answer -ne "YES") { Write-Host "已取消"; exit 0 }
}

$tables = "sec_grant,sec_decrypt_request,sec_file_authorization,sec_file,sec_audit_log,sec_session,sec_device,sec_user,sec_kek,sec_tenant"
Write-Host "[重置] 清空业务表"
& docker exec plmsec-pg psql -U plmsec -d plm_security -v ON_ERROR_STOP=1 -c "TRUNCATE $tables CASCADE;"
if ($LASTEXITCODE -ne 0) { throw "清空数据库失败" }

$cipherDir = Join-Path $repoRoot "data\cipher"
if (Test-Path $cipherDir) {
    Get-ChildItem $cipherDir -Force | Remove-Item -Recurse -Force
    Write-Host "[重置] 已清空 $cipherDir"
}

Write-Host "[重置] 完成。历史 OpenBao KEK 仍保留，新建同名租户会复用同一把 KEK。"
