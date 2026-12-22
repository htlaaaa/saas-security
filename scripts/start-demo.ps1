# 一键启动独立文件安全服务 Demo
# 用法：
#   powershell -ExecutionPolicy Bypass -File scripts\start-demo.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\start-demo.ps1 -Build
#   powershell -ExecutionPolicy Bypass -File scripts\start-demo.ps1 -NoBrowser

param(
    [switch]$Build,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$port = 18090
$baseUrl = "http://127.0.0.1:$port"

function Write-Step([string]$msg) { Write-Host "[启动] $msg" }

function Test-Docker {
    try { docker version --format "{{.Server.Version}}" | Out-Null; return $true } catch { return $false }
}

function Ensure-Container([string]$name, [string[]]$runArgs) {
    $exists = (& docker ps -a --filter "name=^/$name$" --format "{{.Names}}") -contains $name
    if (-not $exists) {
        Write-Step "创建容器 $name"
        & docker run -d --name $name @runArgs | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "创建容器 $name 失败" }
        return
    }
    $running = (& docker ps --filter "name=^/$name$" --format "{{.Names}}") -contains $name
    if (-not $running) {
        Write-Step "启动容器 $name"
        & docker start $name | Out-Null
    }
}

if (-not (Test-Docker)) { throw "Docker 不可用，请先启动 Docker Desktop" }

# ---------- 1. 依赖容器 ----------
Write-Step "确保 PostgreSQL / Redis 运行"
Ensure-Container "plmsec-pg" @(
    "-p", "15432:5432",
    "-e", "POSTGRES_DB=plm_security",
    "-e", "POSTGRES_USER=plmsec",
    "-e", "POSTGRES_PASSWORD=plmsec_dev_pwd",
    "-v", "plmsec_pg_data:/var/lib/postgresql/data",
    "postgres:17-alpine"
)
Ensure-Container "plmsec-redis" @(
    "-p", "16379:6379",
    "redis:8-alpine", "--requirepass", "plmsec_redis_dev"
)

$pgReady = $false
for ($i = 0; $i -lt 30; $i++) {
    & docker exec plmsec-pg pg_isready -U plmsec -d plm_security 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $pgReady = $true; break }
    Start-Sleep -Seconds 1
}
if (-not $pgReady) { throw "PostgreSQL 未就绪" }

# ---------- 2. OpenBao ----------
Write-Step "初始化 / 解封 OpenBao"
& powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "openbao-init.ps1")
if ($LASTEXITCODE -ne 0) { throw "OpenBao 初始化失败" }

$approleFile = Join-Path $repoRoot ".secrets\openbao-approle.env"
if (-not (Test-Path $approleFile)) { throw "缺少 AppRole 凭证文件：$approleFile" }
$approle = @{}
Get-Content $approleFile | ForEach-Object {
    if ($_ -match "^\s*([A-Z0-9_]+)=(.*)$") {
        $n = $matches[1]
        $approle[$n] = $matches[2]
    }
}

# ---------- 3. 运行环境变量（不写入任何源码/配置文件） ----------
$env:SEC_PROFILE = "dev"
$env:SEC_SERVER_PORT = "$port"
$env:SEC_OPENBAO_ADDR = $approle["SEC_OPENBAO_ADDR"]
$env:SEC_OPENBAO_ROLE_ID = $approle["SEC_OPENBAO_ROLE_ID"]
$env:SEC_OPENBAO_SECRET_ID = $approle["SEC_OPENBAO_SECRET_ID"]
$env:SEC_OPENBAO_DEV_TOKEN = ""
$env:SEC_STORAGE_TYPE = "local"
$env:SEC_STORAGE_ROOT = (Join-Path $repoRoot "data\cipher")
# 控制台管理员（本地开发默认口令；生产部署必须修改）
if (-not $env:SEC_CONSOLE_ADMIN_USER) { $env:SEC_CONSOLE_ADMIN_USER = "admin" }
if (-not $env:SEC_CONSOLE_ADMIN_PASSWORD) { $env:SEC_CONSOLE_ADMIN_PASSWORD = "admin12345" }

Write-Step "AppRole 凭证已注入环境变量（Root Token 不参与运行）"

# ---------- 4. 构建 ----------
$jar = Join-Path $repoRoot "target\plm-security-server.jar"
if ($Build -or -not (Test-Path $jar)) {
    Write-Step "构建 Security Server（mvn package -DskipTests）"
    Push-Location $repoRoot
    $settings = "D:\javaProjectBack\OnChain-X-Modules\settings.xml"
    if (Test-Path $settings) {
        & mvn -q -s $settings -DskipTests package
    } else {
        & mvn -q -DskipTests package
    }
    $code = $LASTEXITCODE
    Pop-Location
    if ($code -ne 0) { throw "Maven 构建失败" }
}

# ---------- 5. 停掉旧进程 ----------
$listener = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
if ($listener) {
    Write-Step "停止占用端口 $port 的旧进程 PID=$($listener.OwningProcess)"
    Stop-Process -Id $listener.OwningProcess -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

# ---------- 6. 启动 ----------
$logDir = Join-Path $repoRoot "logs"
if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Force -Path $logDir | Out-Null }
$stdout = Join-Path $logDir "server.log"
$stderr = Join-Path $logDir "server.err"

Write-Step "启动 Security Server"
$proc = Start-Process -FilePath "java" `
    -ArgumentList @("-jar", $jar) `
    -WorkingDirectory $repoRoot `
    -RedirectStandardOutput $stdout `
    -RedirectStandardError $stderr `
    -WindowStyle Hidden -PassThru

$ok = $false
for ($i = 0; $i -lt 90; $i++) {
    Start-Sleep -Seconds 1
    try {
        $r = Invoke-RestMethod -Uri "$baseUrl/api/v1/health" -TimeoutSec 2
        if ($r.code -eq 0) { $ok = $true; break }
    } catch { }
}
if (-not $ok) {
    Write-Host "启动失败，最近日志：" -ForegroundColor Red
    if (Test-Path $stdout) { Get-Content $stdout -Tail 40 }
    if (Test-Path $stderr) { Get-Content $stderr -Tail 20 }
    throw "Security Server 未在 90 秒内就绪"
}

Write-Step "服务已就绪：$baseUrl/  （PID=$($proc.Id)）"
Write-Step "日志：$stdout"
Write-Step "接下来：创建租户 -> 上传文件 -> 下载解密"
if (-not $NoBrowser) { Start-Process "$baseUrl/" }
