# File Security Platform · 平台功能验收脚本
#
# 覆盖本次平台化升级新增的能力（真实接口，无模拟数据）：
#   1. 工作台统计与租户范围切换（全部租户 / 单租户）
#   2. 平台级文件列表：关键字、状态、时间范围、分页
#   3. 文件详情（含加密信息与操作时间线）
#   4. 租户详情、停用/启用与停用后的访问拦截
#   5. 密钥详情、版本历史、KEK 轮换与轮换后历史文件解密
#   6. 审计查询（操作类型 / 结果 / 主体 / 时间范围）与审计详情
#   7. 系统设置（上传大小限制、文件类型限制真实生效）与临时文件清理
#   8. 系统信息（版本 / Java / 数据库 / OpenBao / 存储）
#
# 用法：
#   powershell -ExecutionPolicy Bypass -File scripts\verify-platform.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\verify-platform.ps1 -BaseUrl http://127.0.0.1:18090

param(
    [string]$BaseUrl = "http://127.0.0.1:18090"
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$docsDir = Join-Path $repoRoot "target\test-evidence"
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$logPath = Join-Path $docsDir "platform-test-evidence-$stamp.md"
$tempDir = Join-Path $env:TEMP "fsp-platform-$stamp"
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
New-Item -ItemType Directory -Force -Path $docsDir | Out-Null

$script:checks = @()

function Log([string]$msg, [string]$color = "Gray") {
    Write-Host $msg -ForegroundColor $color
    [IO.File]::AppendAllText($logPath, $msg + "`r`n", (New-Object Text.UTF8Encoding($false)))
}

function Check([string]$name, [bool]$ok, [string]$detail = "") {
    $script:checks += [pscustomobject]@{ name = $name; ok = $ok; detail = $detail }
    $mark = if ($ok) { "PASS" } else { "FAIL" }
    $color = if ($ok) { "Green" } else { "Red" }
    Log ("[{0}] {1} {2}" -f $mark, $name, $(if ($detail) { "（$detail）" } else { "" })) $color
}

function Section([string]$title) {
    Log ""
    Log "## $title" "Cyan"
}

function Invoke-Api {
    param([string]$Method = "Get", [string]$Path, [string]$Token = "", [string]$Tenant = "", $Body = $null)
    $headers = @{}
    if ($Token) { $headers["Authorization"] = "Bearer $Token" }
    if ($Tenant) { $headers["X-Tenant-Id"] = $Tenant }
    try {
        if ($Body -ne $null) {
            $json = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 8))
            $r = Invoke-RestMethod -Uri "$BaseUrl$Path" -Method $Method -Headers $headers -ContentType "application/json; charset=utf-8" -Body $json
        } else {
            $r = Invoke-RestMethod -Uri "$BaseUrl$Path" -Method $Method -Headers $headers
        }
        return @{ ok = $true; status = 200; data = $r.data; code = $r.code; message = $r.message }
    } catch {
        $status = 0
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        return @{ ok = $false; status = $status; data = $null; code = -1; message = $_.Exception.Message }
    }
}

function Invoke-UploadRaw {
    param([string]$Token, [string]$Tenant, [string]$FilePath, [string]$Name)
    $uri = "$BaseUrl/api/v1/console/files?fileName=" + [uri]::EscapeDataString($Name)
    try {
        $r = Invoke-WebRequest -Uri $uri -Method Post `
            -Headers @{ Authorization = "Bearer $Token"; "X-Tenant-Id" = $Tenant } `
            -InFile $FilePath -ContentType "application/octet-stream" -UseBasicParsing
        $obj = $r.Content | ConvertFrom-Json
        return @{ ok = $true; status = 200; data = $obj.data; message = $obj.message }
    } catch {
        $status = 0
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        return @{ ok = $false; status = $status; data = $null; message = $_.ErrorDetails.Message }
    }
}

function Sha256File([string]$path) {
    return (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLowerInvariant()
}

function Ensure-Tenant([string]$Token, [string]$Code, [string]$Name) {
    $r = Invoke-Api -Method Post -Path "/api/v1/console/tenants" -Token $Token -Body @{ tenantCode = $Code; name = $Name }
    if ($r.ok) { return $r.data }
    return $null
}

# ==================== 0. 会话与准备 ====================
Log "# File Security Platform · 平台功能验收（$stamp）" "White"
Log ""
Log "- 服务地址：$BaseUrl"
Log "- 主机：$([Environment]::MachineName)，PowerShell $($PSVersionTable.PSVersion)"

$consoleUser = if ($env:SEC_CONSOLE_ADMIN_USER) { $env:SEC_CONSOLE_ADMIN_USER } else { "admin" }
$consolePwd = if ($env:SEC_CONSOLE_ADMIN_PASSWORD) { $env:SEC_CONSOLE_ADMIN_PASSWORD } else { "admin12345" }

$unauth = Invoke-Api -Path "/api/v1/console/tenants"
Check "未登录访问控制台接口被拒绝" (-not $unauth.ok -and $unauth.status -eq 401) ("HTTP " + $unauth.status)
$badLogin = Invoke-Api -Method Post -Path "/api/v1/console/session" -Body @{ username = $consoleUser; password = "definitely-wrong" }
Check "错误口令登录被拒绝" (-not $badLogin.ok -and $badLogin.status -eq 401) ("HTTP " + $badLogin.status)
$legacyAdmin = Invoke-Api -Method Post -Path "/api/v1/admin/tenants" -Body @{ tenantCode = "hack-tenant"; name = "hack" }
Check "未认证管理接口已下线" (-not $legacyAdmin.ok -and ($legacyAdmin.status -eq 404 -or $legacyAdmin.status -eq 405)) ("HTTP " + $legacyAdmin.status)

$session = Invoke-Api -Method Post -Path "/api/v1/console/session" -Body @{ username = $consoleUser; password = $consolePwd }
Check "管理员登录建立平台会话" ($session.ok -and $session.data.scope -eq "PLATFORM_ADMIN") ("scope=" + $(if ($session.ok) { $session.data.scope } else { "-" }))
if (-not $session.ok) { throw "无法建立会话：$($session.message)" }
$token = $session.data.token
$operator = $session.data.user.username

$null = Ensure-Tenant $token "tenant-P1" "平台验收 A"
$null = Ensure-Tenant $token "tenant-P2" "平台验收 B"

# ==================== 1. 工作台 ====================
Section "1. 工作台"
$dashAll = Invoke-Api -Path "/api/v1/console/dashboard" -Token $token
Check "工作台全部租户统计可用" ($dashAll.ok -and $dashAll.data.scope -eq "ALL" -and $dashAll.data.stats.tenantCount -ge 2) `
    ("tenants=" + $(if ($dashAll.ok) { $dashAll.data.stats.tenantCount } else { "-" }) + " files=" + $(if ($dashAll.ok) { $dashAll.data.stats.fileCount } else { "-" }))
Check "工作台包含依赖状态" ($dashAll.ok -and $dashAll.data.dependencies.database -eq "UP" -and $dashAll.data.dependencies.openbao -eq "UP") `
    ($(if ($dashAll.ok) { "db=" + $dashAll.data.dependencies.database + " bao=" + $dashAll.data.dependencies.openbao } else { "-" }))
$dashTenant = Invoke-Api -Path "/api/v1/console/dashboard?tenantId=tenant-P1" -Token $token
Check "工作台按租户切换统计范围" ($dashTenant.ok -and $dashTenant.data.scope -eq "TENANT" -and $dashTenant.data.stats.tenantCount -eq 1) `
    ("tenantCode=" + $(if ($dashTenant.ok) { $dashTenant.data.tenantCode } else { "-" }))

# ==================== 2. 上传与平台级文件列表 ====================
Section "2. 文件上传与平台级查询"
$srcFile = Join-Path $tempDir "platform-check.txt"
$content = "File Security Platform 平台化验收 $stamp`n租户隔离与密钥轮换验证。"
[IO.File]::WriteAllText($srcFile, $content, (New-Object Text.UTF8Encoding($false)))
$upload = Invoke-UploadRaw -Token $token -Tenant "tenant-P1" -FilePath $srcFile -Name "platform-check.txt"
Check "上传并加密（真实执行）" ($upload.ok -and $upload.data.checks.Count -ge 4 -and @($upload.data.checks | Where-Object { -not $_.ok }).Count -eq 0) `
    ("fileId=" + $(if ($upload.ok) { $upload.data.file.fileId } else { "-" }))
$fileIdP1 = if ($upload.ok) { $upload.data.file.fileId } else { "" }

$listQ = Invoke-Api -Path "/api/v1/console/files?q=platform-check&page=1&size=10" -Token $token
Check "平台级关键字搜索" ($listQ.ok -and $listQ.data.total -ge 1 -and @($listQ.data.records | Where-Object { $_.fileName -eq "platform-check.txt" }).Count -ge 1) `
    ("total=" + $(if ($listQ.ok) { $listQ.data.total } else { "-" }))
$listTenant = Invoke-Api -Path "/api/v1/console/files?tenantId=tenant-P2&page=1&size=10" -Token $token
Check "按租户过滤（B 看不到 A 的文件）" ($listTenant.ok -and @($listTenant.data.records | Where-Object { $_.fileName -eq "platform-check.txt" }).Count -eq 0) `
    ("total=" + $(if ($listTenant.ok) { $listTenant.data.total } else { "-" }))
$listStatus = Invoke-Api -Path "/api/v1/console/files?status=ENCRYPTED&page=1&size=5" -Token $token
Check "按加密状态过滤且分页生效" ($listStatus.ok -and $listStatus.data.records.Count -le 5 -and @($listStatus.data.records | Where-Object { -not $_.encrypted }).Count -eq 0) `
    ("返回 " + $(if ($listStatus.ok) { $listStatus.data.records.Count } else { "-" }) + " 条")
$listTime = Invoke-Api -Path ("/api/v1/console/files?from=" + (Get-Date -Format "yyyy-MM-dd") + "&to=" + (Get-Date -Format "yyyy-MM-dd") + "&size=50") -Token $token
Check "按上传时间范围过滤" ($listTime.ok -and $listTime.data.total -ge 1) ("total=" + $(if ($listTime.ok) { $listTime.data.total } else { "-" }))
$badTime = Invoke-Api -Path "/api/v1/console/files?from=not-a-date" -Token $token
Check "非法时间参数返回 400" ($badTime.status -eq 400) ("HTTP " + $badTime.status)

$detail = Invoke-Api -Path "/api/v1/console/files/$($fileIdP1)?tenantId=tenant-P1" -Token $token
Check "文件详情包含加密信息与操作时间线" ($detail.ok -and $detail.data.wrappedDek -like "vault:v*" -and $detail.data.timeline.Count -ge 1) `
    ("HTTP " + $detail.status + " key=" + $(if ($detail.ok) { $detail.data.keyName } else { $detail.message }) + " timeline=" + $(if ($detail.ok) { $detail.data.timeline.Count } else { "-" }))
Check "详情不返回明文 DEK/KEK" ($detail.ok -and $detail.data.wrappedDek -notmatch "^[A-Za-z0-9+/]{40,}={0,2}$") "wrapped_dek 为 KMS 密文"
Check "文件包含业务版本与密钥链路" ($detail.ok -and $detail.data.fileVersion -ge 1 -and $detail.data.chain.Count -eq 4) `
    ("v=" + $(if ($detail.ok) { $detail.data.fileVersion } else { "-" }) + " chain=" + $(if ($detail.ok) { $detail.data.chain.Count } else { "-" }))

# ==================== 3. 租户详情与停用 ====================
Section "3. 租户详情与停用"
$td = Invoke-Api -Path "/api/v1/console/tenants/tenant-P1" -Token $token
Check "租户详情包含 KEK 与文件统计" ($td.ok -and $td.data.kek.keyName -eq "plm-kek-tenant-P1" -and $td.data.fileStats.fileCount -ge 1) `
    ("files=" + $(if ($td.ok) { $td.data.fileStats.fileCount } else { "-" }))
$disable = Invoke-Api -Method Post -Path "/api/v1/console/tenants/tenant-P2/status" -Token $token -Body @{ status = "DISABLED" }
Check "停用租户" ($disable.ok -and $disable.data.status -eq "DISABLED" -and $disable.data.changed) "tenant-P2 -> DISABLED"
$blocked = Invoke-Api -Path "/api/v1/console/files?tenantId=tenant-P2" -Token $token
Check "停用后文件接口被服务端拒绝" ($blocked.status -eq 403) ("HTTP " + $blocked.status)
$tdDisabled = Invoke-Api -Path "/api/v1/console/tenants/tenant-P2" -Token $token
Check "停用租户仍可查看详情（管理视角）" ($tdDisabled.ok -and $tdDisabled.data.status -eq "DISABLED") ("HTTP " + $tdDisabled.status + " status=" + $(if ($tdDisabled.ok) { $tdDisabled.data.status } else { $tdDisabled.message }))
$enable = Invoke-Api -Method Post -Path "/api/v1/console/tenants/tenant-P2/status" -Token $token -Body @{ status = "ACTIVE" }
Check "重新启用租户" ($enable.ok -and $enable.data.status -eq "ACTIVE") "tenant-P2 -> ACTIVE"
$badStatus = Invoke-Api -Method Post -Path "/api/v1/console/tenants/tenant-P2/status" -Token $token -Body @{ status = "HACKED" }
Check "非法租户状态被拒绝" ($badStatus.status -eq 400) ("HTTP " + $badStatus.status)

# ==================== 4. 密钥详情、轮换与历史文件 ====================
Section "4. 密钥详情与轮换"
$kd = Invoke-Api -Path "/api/v1/console/keys/tenant-P1" -Token $token
$versionBefore = if ($kd.ok -and $kd.data.live) { $kd.data.live.latestVersion } else { 0 }
Check "密钥详情包含版本历史与用量" ($kd.ok -and $kd.data.versions.Count -ge 1 -and $kd.data.usage.Count -ge 1) `
    ("versions=" + $(if ($kd.ok) { $kd.data.versions.Count } else { "-" }) + " usage=" + $(if ($kd.ok) { $kd.data.usage.Count } else { "-" }))
$rotate = Invoke-Api -Method Post -Path "/api/v1/console/tenants/tenant-P1/rotate" -Token $token
Check "KEK 轮换真实调用 OpenBao" ($rotate.ok -and $rotate.data.newVersion -gt $versionBefore) `
    ("v$versionBefore -> v" + $(if ($rotate.ok) { $rotate.data.newVersion } else { "-" }))
$kdAfter = Invoke-Api -Path "/api/v1/console/keys/tenant-P1" -Token $token
Check "密钥版本历史包含新旧版本" ($kdAfter.ok -and $kdAfter.data.versions.Count -ge 2) `
    ("versions=" + $(if ($kdAfter.ok) { ($kdAfter.data.versions | ForEach-Object { $_.version }) -join ',' } else { "-" }))

$rewrap = Invoke-Api -Method Post -Path "/api/v1/console/tenants/tenant-P1/rewrap" -Token $token
Check "DEK Rewrap 真实调用 OpenBao 并逐文件校验" ($rewrap.ok -and $rewrap.data.failed -eq 0 -and $rewrap.data.rewrapped -ge 1 -and $rewrap.data.verified) `
    ("rewrapped=" + $(if ($rewrap.ok) { $rewrap.data.rewrapped } else { "-" }) + " skipped=" + $(if ($rewrap.ok) { $rewrap.data.skipped } else { "-" }) + " v=" + $(if ($rewrap.ok) { $rewrap.data.targetVersion } else { "-" }))
$detailAfter = Invoke-Api -Path "/api/v1/console/files/$($fileIdP1)?tenantId=tenant-P1" -Token $token
Check "Rewrap 后历史文件指向最新 KEK 版本" ($detailAfter.ok -and $detailAfter.data.keyVersion -eq $rewrap.data.targetVersion) `
    ("fileKeyVersion=" + $(if ($detailAfter.ok) { $detailAfter.data.keyVersion } else { "-" }) + " target=" + $(if ($rewrap.ok) { $rewrap.data.targetVersion } else { "-" }))
$rewrapAgain = Invoke-Api -Method Post -Path "/api/v1/console/tenants/tenant-P1/rewrap" -Token $token
Check "Rewrap 可重复执行（幂等跳过）" ($rewrapAgain.ok -and $rewrapAgain.data.rewrapped -eq 0 -and $rewrapAgain.data.skipped -ge 1) `
    ("skipped=" + $(if ($rewrapAgain.ok) { $rewrapAgain.data.skipped } else { "-" }))
$auditRewrap = Invoke-Api -Path "/api/v1/console/audit?operation=DEK_REWRAP&page=1&size=10" -Token $token
Check "Rewrap 写入审计" ($auditRewrap.ok -and $auditRewrap.data.total -ge 1) ("total=" + $(if ($auditRewrap.ok) { $auditRewrap.data.total } else { "-" }))

$outFile = Join-Path $tempDir "platform-check-restored.txt"
$dl = Invoke-WebRequest -Uri "$BaseUrl/api/v1/console/files/$fileIdP1/download" `
    -Headers @{ Authorization = "Bearer $token"; "X-Tenant-Id" = "tenant-P1" } -OutFile $outFile -UseBasicParsing
Check "轮换后历史文件仍可解密" ((Test-Path $outFile) -and (Sha256File $outFile) -eq (Sha256File $srcFile)) "SHA-256 与原始文件一致"

# ==================== 5. 审计查询 ====================
Section "5. 审计查询"
$auditOp = Invoke-Api -Path "/api/v1/console/audit?operation=KEY_ROTATE&result=OK&page=1&size=20" -Token $token
Check "按操作类型与结果筛选审计" ($auditOp.ok -and $auditOp.data.total -ge 1 -and @($auditOp.data.records | Where-Object { $_.operation -ne "KEY_ROTATE" }).Count -eq 0) `
    ("total=" + $(if ($auditOp.ok) { $auditOp.data.total } else { "-" }))
$auditUser = Invoke-Api -Path "/api/v1/console/audit?operator=$operator&page=1&size=5" -Token $token
Check "按操作主体筛选（来自会话身份）" ($auditUser.ok -and $auditUser.data.total -ge 1 -and $auditUser.data.records[0].username -eq $operator) `
    ("operator=" + $operator)
$auditTenant = Invoke-Api -Path "/api/v1/console/audit?tenantId=tenant-P1&page=1&size=200" -Token $token
Check "按租户筛选审计" ($auditTenant.ok -and @($auditTenant.data.records | Where-Object { $_.tenantId -ne "tenant-P1" }).Count -eq 0) `
    ("total=" + $(if ($auditTenant.ok) { $auditTenant.data.total } else { "-" }))
$firstAudit = if ($auditTenant.ok -and $auditTenant.data.records.Count -gt 0) { $auditTenant.data.records[0].id } else { "" }
$auditDetail = Invoke-Api -Path "/api/v1/console/audit/$firstAudit" -Token $token
Check "审计详情可读取" ($auditDetail.ok -and $auditDetail.data.id -eq $firstAudit) ("id=" + $firstAudit)
Check "审计日志不含密钥材料" ($auditTenant.ok -and @($auditTenant.data.records | Where-Object { $_.errorMessage -match "vault:v\d+:" }).Count -eq 0) "未命中 vault:vN: 密文"

# ==================== 6. 系统设置（真实生效） ====================
Section "6. 系统设置"
$set = Invoke-Api -Path "/api/v1/console/settings" -Token $token
Check "读取平台设置" ($set.ok -and $set.data.maxUploadMb -ge 1) ("maxUploadMb=" + $(if ($set.ok) { $set.data.maxUploadMb } else { "-" }))
$origMax = if ($set.ok) { $set.data.maxUploadMb } else { 200 }
$origExt = if ($set.ok) { ($set.data.allowedExtensions -join ",") } else { "" }
$origCleanup = if ($set.ok) { $set.data.tempCleanupHours } else { 24 }

$patch = @{ platformName = "File Security Platform"; maxUploadMb = "1"; allowedExtensions = ".txt,.pdf"; tempCleanupHours = "24" }
$updated = Invoke-Api -Method Put -Path "/api/v1/console/settings" -Token $token -Body $patch
Check "更新设置立即生效" ($updated.ok -and $updated.data.maxUploadMb -eq 1 -and ($updated.data.allowedExtensions -contains ".txt")) `
    ("maxUploadMb=1 ext=" + $(if ($updated.ok) { ($updated.data.allowedExtensions -join ",") } else { "-" }))

$bigFile = Join-Path $tempDir "oversize.bin"
[IO.File]::WriteAllBytes($bigFile, (New-Object byte[] (2 * 1024 * 1024)))
$bigUp = Invoke-UploadRaw -Token $token -Tenant "tenant-P1" -FilePath $bigFile -Name "oversize.bin"
Check "超过大小限制的上传被拒绝" (-not $bigUp.ok -and $bigUp.status -eq 413) ("HTTP " + $bigUp.status)

$exeUp = Invoke-UploadRaw -Token $token -Tenant "tenant-P1" -FilePath $srcFile -Name "blocked.exe"
Check "不允许的文件类型被拒绝" (-not $exeUp.ok -and $exeUp.status -eq 400) ("HTTP " + $exeUp.status)

$restore = Invoke-Api -Method Put -Path "/api/v1/console/settings" -Token $token -Body @{
    platformName = "File Security Platform"; maxUploadMb = "$origMax"
    allowedExtensions = $origExt; tempCleanupHours = "$origCleanup"
}
Check "恢复原设置" ($restore.ok -and $restore.data.maxUploadMb -eq $origMax) ("maxUploadMb=" + $origMax)

$cleanup = Invoke-Api -Method Post -Path "/api/v1/console/settings/cleanup" -Token $token
Check "临时文件清理接口可用" ($cleanup.ok -and $null -ne $cleanup.data.deleted) ("deleted=" + $(if ($cleanup.ok) { $cleanup.data.deleted } else { "-" }))

# ==================== 7. 系统信息 ====================
Section "7. 系统信息"
$info = Invoke-Api -Path "/api/v1/console/system/info" -Token $token
Check "系统信息包含版本与 Java" ($info.ok -and $info.data.service.version -and $info.data.service.javaVersion) `
    ("version=" + $(if ($info.ok) { $info.data.service.version } else { "-" }) + " java=" + $(if ($info.ok) { $info.data.service.javaVersion } else { "-" }))
Check "数据库状态为 UP" ($info.ok -and $info.data.database.status -eq "UP") ("status=" + $(if ($info.ok) { $info.data.database.status } else { "-" }))
Check "OpenBao 状态可探测且返回版本" ($info.ok -and $info.data.openbao.reachable -and $info.data.openbao.version) `
    ("version=" + $(if ($info.ok) { $info.data.openbao.version } else { "-" }) + " sealed=" + $(if ($info.ok) { $info.data.openbao.sealed } else { "-" }))
Check "存储信息包含后端与状态" ($info.ok -and $info.data.storage.root -and $info.data.storage.status -eq "UP") `
    ("type=" + $(if ($info.ok) { $info.data.storage.type } else { "-" }) + " root=" + $(if ($info.ok) { $info.data.storage.root } else { "-" }))
if ($info.ok -and $info.data.storage.type -eq "local") {
    Check "本地存储包含磁盘容量" ($null -ne $info.data.storage.diskTotalBytes) ("total=" + $info.data.storage.diskTotalBytes)
} else {
    Check "MinIO 存储包含 Bucket 与对象数" ($info.data.storage.bucket -and $null -ne $info.data.storage.objects) `
        ("bucket=" + $info.data.storage.bucket + " objects=" + $info.data.storage.objects)
}
Check "系统信息不返回任何凭据" ($info.ok -and ($info | ConvertTo-Json -Depth 8) -notmatch "root_token|secret_id.*[A-Za-z0-9]{20}") "未返回 root token / secret id"

$testBao = Invoke-Api -Method Post -Path "/api/v1/console/system/test/openbao" -Token $token
Check "OpenBao 连接测试通过" ($testBao.ok -and $testBao.data.ok) ("target=" + $(if ($testBao.ok) { $testBao.data.target } else { "-" }))
$testMinio = Invoke-Api -Method Post -Path "/api/v1/console/system/test/minio" -Token $token
Check "MinIO 连接测试通过" ($testMinio.ok -and $testMinio.data.ok) ("type=" + $(if ($testMinio.ok) { $testMinio.data.detail.type } else { "-" }))
$testDb = Invoke-Api -Method Post -Path "/api/v1/console/system/test/database" -Token $token
Check "数据库连接测试通过" ($testDb.ok -and $testDb.data.ok) ("status=" + $(if ($testDb.ok) { $testDb.data.detail.status } else { "-" }))
$testBad = Invoke-Api -Method Post -Path "/api/v1/console/system/test/unknown" -Token $token
Check "非法连接测试目标返回 400" ($testBad.status -eq 400) ("HTTP " + $testBad.status)

$loginFailAudit = Invoke-Api -Path "/api/v1/console/audit?operation=LOGIN&result=FAIL&page=1&size=10" -Token $token
Check "登录失败写入审计（含来源 IP）" ($loginFailAudit.ok -and $loginFailAudit.data.total -ge 1 -and $loginFailAudit.data.records[0].clientIp) `
    ("total=" + $(if ($loginFailAudit.ok) { $loginFailAudit.data.total } else { "-" }) + " ip=" + $(if ($loginFailAudit.ok) { $loginFailAudit.data.records[0].clientIp } else { "-" }))

# ==================== 8. 清理测试文件 ====================
$del = Invoke-Api -Method Delete -Path "/api/v1/console/files/$($fileIdP1)?tenantId=tenant-P1" -Token $token
Check "删除测试文件" ($del.ok -and $del.data.deleted) ("HTTP " + $del.status + " cipherRemoved=" + $(if ($del.ok) { $del.data.cipherRemoved } else { $del.message }))

# ==================== 汇总 ====================
$passed = @($script:checks | Where-Object { $_.ok }).Count
$failed = @($script:checks | Where-Object { -not $_.ok }).Count
$total = $script:checks.Count
Log ""
Log "## 汇总" "Cyan"
Log "- 检查项：$total"
Log "- 通过：$passed"
Log "- 失败：$failed"
Log "- 证据文件：$logPath"
if ($failed -eq 0) {
    Log "结果：全部通过" "Green"
    exit 0
} else {
    Log "结果：存在失败项" "Red"
    exit 1
}
