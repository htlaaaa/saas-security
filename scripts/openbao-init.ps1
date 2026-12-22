# 独立文件安全服务 · OpenBao 初始化 / Unseal / AppRole 配置
#
# 安全约定：
#  1. Root Token 只在本次进程内存中出现，配置完成后立即 revoke，绝不写入项目文件。
#  2. Unseal Key 用 Windows DPAPI（当前用户）加密后保存在项目目录之外（默认 %TEMP%\plmsec-openbao），
#     仅同一 Windows 用户可解密；生产环境应改为多份 unseal key 由不同管理员分别保管。
#  3. 服务端使用 AppRole 短期 token，不持有 Root Token。
#
# 重复执行是安全的：已初始化则只做 unseal 与连通性检查。

param(
    [string]$UnsealKey = "",
    [switch]$SkipRevokeRoot
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Security

$repoRoot   = Split-Path -Parent $PSScriptRoot
$container  = "plmsec-bao-file"
$volume     = "plmsec_bao_file_data"
$configFile = Join-Path $repoRoot "deploy\openbao\config.hcl"
$policyFile = Join-Path $repoRoot "deploy\openbao\plmsec-server-policy.hcl"
$secretDir  = Join-Path $repoRoot ".secrets"
$approleFile = Join-Path $secretDir "openbao-approle.env"
$unsealFile = if ($env:SEC_OPENBAO_UNSEAL_FILE) { $env:SEC_OPENBAO_UNSEAL_FILE } else { Join-Path $env:TEMP "plmsec-openbao\unseal.dpapi" }
$baoAddr    = "http://127.0.0.1:18200"

function Write-Step([string]$msg) { Write-Host "[OpenBao] $msg" }

function Test-Docker {
    try { docker version --format "{{.Server.Version}}" | Out-Null; return $true }
    catch { return $false }
}

function Invoke-Bao {
    param([string[]]$BaoArgs, [string]$Token = "")
    $dockerArgs = @("exec", "-e", "BAO_ADDR=http://127.0.0.1:8200")
    if ($Token) { $dockerArgs += @("-e", "BAO_TOKEN=$Token") }
    $dockerArgs += $container
    $dockerArgs += "bao"
    $dockerArgs += $BaoArgs
    $out = & docker @dockerArgs 2>&1
    return @{ Output = ($out | Out-String); ExitCode = $LASTEXITCODE }
}

function Protect-Secret([string]$plain, [string]$path) {
    $dir = Split-Path -Parent $path
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $entropy = [Text.Encoding]::UTF8.GetBytes("plmsec-openbao-unseal-v1")
    $enc = [Security.Cryptography.ProtectedData]::Protect(
        [Text.Encoding]::UTF8.GetBytes($plain), $entropy,
        [Security.Cryptography.DataProtectionScope]::CurrentUser)
    [IO.File]::WriteAllBytes($path, $enc)
}

function Unprotect-Secret([string]$path) {
    $entropy = [Text.Encoding]::UTF8.GetBytes("plmsec-openbao-unseal-v1")
    $enc = [IO.File]::ReadAllBytes($path)
    $plain = [Security.Cryptography.ProtectedData]::Unprotect(
        $enc, $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    return [Text.Encoding]::UTF8.GetString($plain)
}

if (-not (Test-Docker)) { throw "Docker 不可用，请先启动 Docker Desktop" }

# ---------- 1. 容器 ----------
$exists = (& docker ps -a --filter "name=^/$container$" --format "{{.Names}}") -contains $container
if (-not $exists) {
    Write-Step "创建持久化容器 $container（raft 存储 + 命名卷 $volume）"
    & docker volume create $volume | Out-Null
    & docker run -d --name $container -p 18200:8200 -p 18201:8201 `
        -v "${volume}:/openbao/file" `
        -v "${configFile}:/openbao/config/config.hcl:ro" `
        quay.io/openbao/openbao:2.7.3 server | Out-Null
} else {
    $running = (& docker ps --filter "name=^/$container$" --format "{{.Names}}") -contains $container
    if (-not $running) {
        Write-Step "启动已存在的容器 $container"
        & docker start $container | Out-Null
    }
}

# 兼容旧阶段 dev 容器：它占用 18200 端口，必须停掉
$legacy = (& docker ps --filter "name=^/plmsec-bao$" --format "{{.Names}}")
if ($legacy) {
    Write-Step "停止旧 dev 模式容器 plmsec-bao（避免端口冲突且其密钥不可持久化）"
    & docker stop plmsec-bao | Out-Null
}

# ---------- 2. 等端口就绪 ----------
$ready = $false
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 700
    $code = & curl.exe -s -o NUL -w "%{http_code}" "$baoAddr/v1/sys/health"
    if ($code -and $code -ne "000") { $ready = $true; break }
}
if (-not $ready) { throw "OpenBao 未在预期时间内监听 $baoAddr，请检查 docker logs $container" }

# ---------- 3. 初始化 / 解封 ----------
$statusRaw = (Invoke-Bao -BaoArgs @("status", "-format=json")).Output
$status = $statusRaw | ConvertFrom-Json
$rootToken = ""

if (-not $status.initialized) {
    Write-Step "首次初始化 OpenBao（1/1 unseal 阈值，仅 Demo）"
    $initRaw = (Invoke-Bao -BaoArgs @("operator", "init", "-key-shares=1", "-key-threshold=1", "-format=json")).Output
    $init = $initRaw | ConvertFrom-Json
    $key = $init.unseal_keys_b64[0]
    $rootToken = $init.root_token
    Protect-Secret -plain $key -path $unsealFile
    Write-Step "Unseal Key 已用 DPAPI 加密保存到：$unsealFile"
    Write-Step "Root Token 仅在内存中用于初始化，完成后立即吊销"
} else {
    if ($UnsealKey) {
        $key = $UnsealKey
    } elseif (Test-Path $unsealFile) {
        $key = Unprotect-Secret -path $unsealFile
    } else {
        throw "OpenBao 已初始化但处于 sealed 且没有可用的 unseal key。请用 -UnsealKey 传入，或恢复 $unsealFile"
    }
}

if ($status.sealed) {
    Write-Step "解封 OpenBao"
    $u = Invoke-Bao -BaoArgs @("operator", "unseal", $key)
    if ($u.ExitCode -ne 0) { throw "解封失败：$($u.Output)" }
}

$status = ((Invoke-Bao -BaoArgs @("status", "-format=json")).Output | ConvertFrom-Json)
if ($status.sealed) { throw "OpenBao 仍处于 sealed 状态" }
Write-Step "OpenBao 已解封（version=$($status.version), storage=$($status.storage_type)）"

# ---------- 4. Transit / 策略 / AppRole ----------
function Test-ApproRoleWorks {
    if (-not (Test-Path $approleFile)) { return $false }
    $cfg = @{}
    Get-Content $approleFile | ForEach-Object {
        if ($_ -match "^\s*([A-Z0-9_]+)=(.*)$") {
            $keyName = $matches[1]
            $cfg[$keyName] = $matches[2]
        }
    }
    if (-not $cfg["SEC_OPENBAO_ROLE_ID"] -or -not $cfg["SEC_OPENBAO_SECRET_ID"]) { return $false }
    $login = Invoke-Bao -BaoArgs @("write", "-field=token", "auth/approle/login",
        "role_id=$($cfg['SEC_OPENBAO_ROLE_ID'])", "secret_id=$($cfg['SEC_OPENBAO_SECRET_ID'])")
    return ($login.ExitCode -eq 0 -and $login.Output.Trim().Length -gt 10)
}

if ($rootToken) {
    Write-Step "确保 transit 引擎已挂载"
    $mounts = (Invoke-Bao -BaoArgs @("secrets", "list", "-format=json") -Token $rootToken).Output | ConvertFrom-Json
    if (-not ($mounts.PSObject.Properties.Name -contains "transit/")) {
        Invoke-Bao -BaoArgs @("secrets", "enable", "transit") -Token $rootToken | Out-Null
    }

    Write-Step "写入最小权限策略 plmsec-server"
    & docker cp $policyFile "${container}:/tmp/plmsec-policy.hcl" | Out-Null
    $p = Invoke-Bao -BaoArgs @("policy", "write", "plmsec-server", "/tmp/plmsec-policy.hcl") -Token $rootToken
    if ($p.ExitCode -ne 0) { throw "写入策略失败：$($p.Output)" }

    Write-Step "确保 approle 认证已启用并创建角色"
    $auths = (Invoke-Bao -BaoArgs @("auth", "list", "-format=json") -Token $rootToken).Output | ConvertFrom-Json
    if (-not ($auths.PSObject.Properties.Name -contains "approle/")) {
        Invoke-Bao -BaoArgs @("auth", "enable", "approle") -Token $rootToken | Out-Null
    }
    $r = Invoke-Bao -BaoArgs @("write", "auth/approle/role/plmsec-server",
        "token_policies=plmsec-server", "token_ttl=1h", "token_max_ttl=24h", "secret_id_ttl=0") -Token $rootToken
    if ($r.ExitCode -ne 0) { throw "创建 AppRole 角色失败：$($r.Output)" }

    $roleId = (Invoke-Bao -BaoArgs @("read", "-field=role_id", "auth/approle/role/plmsec-server/role-id") -Token $rootToken).Output.Trim()
    $secretId = (Invoke-Bao -BaoArgs @("write", "-f", "-field=secret_id", "auth/approle/role/plmsec-server/secret-id") -Token $rootToken).Output.Trim()
    if (-not $roleId -or -not $secretId) { throw "读取 AppRole 凭证失败" }

    if (-not (Test-Path $secretDir)) { New-Item -ItemType Directory -Force -Path $secretDir | Out-Null }
    $content = "SEC_OPENBAO_ADDR=$baoAddr`r`nSEC_OPENBAO_ROLE_ID=$roleId`r`nSEC_OPENBAO_SECRET_ID=$secretId`r`n"
    [IO.File]::WriteAllText($approleFile, $content, (New-Object Text.UTF8Encoding($false)))
    try { & icacls $approleFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null } catch { }
    Write-Step "AppRole 凭证已写入 .secrets/openbao-approle.env（非 Root Token）"

    if (Test-ApproRoleWorks) {
        Write-Step "AppRole 登录验证通过"
        if (-not $SkipRevokeRoot) {
            $rv = Invoke-Bao -BaoArgs @("token", "revoke", "-self") -Token $rootToken
            if ($rv.ExitCode -eq 0) { Write-Step "Root Token 已吊销（不会落盘，也不可再次使用）" }
            else { Write-Step "警告：Root Token 吊销失败：$($rv.Output)" }
        }
    } else {
        throw "AppRole 登录验证失败，为避免留下不可用配置，Root Token 未吊销"
    }
} else {
    if (-not (Test-ApproRoleWorks)) {
        throw "已初始化且无 Root Token，但 .secrets/openbao-approle.env 缺失或无效。请重新初始化 OpenBao 或手工重建 AppRole。"
    }
    Write-Step "AppRole 登录验证通过（复用已有凭证）"
}

$health = & curl.exe -s "$baoAddr/v1/sys/health"
Write-Step "健康状态：$health"
Write-Step "完成"
