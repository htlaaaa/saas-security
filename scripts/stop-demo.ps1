# 停止独立文件安全服务 Demo
# 用法：powershell -ExecutionPolicy Bypass -File scripts\stop-demo.ps1 [-WithContainers]

param([switch]$WithContainers)

$ErrorActionPreference = "Stop"
$port = 18090
$listener = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
if ($listener) {
    Write-Host "[停止] 结束占用端口 $port 的进程 PID=$($listener.OwningProcess)"
    Stop-Process -Id $listener.OwningProcess -Force -ErrorAction SilentlyContinue
} else {
    Write-Host "[停止] 端口 $port 没有监听进程"
}

if ($WithContainers) {
    foreach ($c in @("plmsec-bao-file", "plmsec-redis", "plmsec-pg")) {
        & docker stop $c 2>$null | Out-Null
        Write-Host "[停止] 容器 $c"
    }
}
