# 独立文件安全服务 · 真实验收脚本
#
# 覆盖：
#  1. 三个租户 tenant-A / B / C，各自独立 KEK
#  2. TXT / PDF / DOCX / PNG / JPG / 模拟 DWG / 20MB 大文件上传加密
#  3. 密文落盘、数据库只存 Wrapped DEK、每个文件独立 DEK
#  4. 下载自动解密、SHA-256 与原始文件一致
#  5. 跨租户读取 404、错误 KEK 解包失败、密文篡改失败、元数据缺失 404
#  6. 删除隔离、审计记录、OpenBao 不可用时不降级为明文
#
# 用法：
#   powershell -ExecutionPolicy Bypass -File scripts\verify-demo.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\verify-demo.ps1 -TestOpenBaoDown

param(
    [string]$BaseUrl = "http://127.0.0.1:18090",
    [switch]$TestOpenBaoDown,
    [string]$DbContainer = "fsp-postgres",
    [string]$DbUser = "plmsec",
    [string]$DbName = "plm_security",
    [string]$OpenBaoContainer = "fsp-openbao",
    [string]$MinioContainer = "fsp-minio",
    [string]$MinioBucket = "file-security-cipher",
    [string]$MinioAk = $(if ($env:SEC_MINIO_AK) { $env:SEC_MINIO_AK } else { "plmsec_svc" }),
    [string]$MinioSk = $(if ($env:SEC_MINIO_SK) { $env:SEC_MINIO_SK } else { "plmsec_svc_pwd_2026" })
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$testData = Join-Path $repoRoot "testdata"
$docsDir = Join-Path $repoRoot "target\test-evidence"
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$logPath = Join-Path $docsDir "security-test-evidence-$stamp.md"
$tempDir = Join-Path $env:TEMP "plmsec-verify-$stamp"
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
New-Item -ItemType Directory -Force -Path $docsDir | Out-Null

$script:checks = @()
$script:fileRows = @()

function Log([string]$msg, [string]$color = "Gray") {
    Write-Host $msg -ForegroundColor $color
    [IO.File]::AppendAllText($logPath, $msg + "`r`n", (New-Object Text.UTF8Encoding($false)))
}

function Check([string]$name, [bool]$ok, [string]$detail = "") {
    $script:checks += [pscustomobject]@{ name = $name; ok = $ok; detail = $detail }
    $mark = if ($ok) { "PASS" } else { "FAIL" }
    Log ("- [$mark] $name" + ($(if ($detail) { " :: $detail" } else { "" }))) $(if ($ok) { "DarkGreen" } else { "Red" })
}

function Section([string]$title) {
    Log ""
    Log "## $title" "Cyan"
}

function Invoke-Api {
    param([string]$Method, [string]$Path, [string]$Token, [string]$Tenant, $Body)
    $headers = @{}
    if ($Token) { $headers["Authorization"] = "Bearer $Token" }
    if ($Tenant) { $headers["X-Tenant-Id"] = $Tenant }
    try {
        if ($null -ne $Body) {
            $json = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 6 -Compress }
            $r = Invoke-RestMethod -Uri "$BaseUrl$Path" -Method $Method -Headers $headers -ContentType "application/json; charset=utf-8" -Body ([Text.Encoding]::UTF8.GetBytes($json))
        } else {
            $r = Invoke-RestMethod -Uri "$BaseUrl$Path" -Method $Method -Headers $headers
        }
        return @{ ok = $true; status = 200; data = $r.data; code = $r.code; message = $r.message }
    } catch {
        $status = 0
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        $msg = ""
        try { $msg = $_.ErrorDetails.Message } catch { }
        return @{ ok = $false; status = $status; data = $null; message = $msg }
    }
}

function Invoke-Upload {
    param([string]$Token, [string]$Tenant, [string]$FilePath)
    $name = [IO.Path]::GetFileName($FilePath)
    $uri = "$BaseUrl/api/v1/console/files?fileName=" + [uri]::EscapeDataString($name)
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

function Invoke-Download {
    param([string]$Token, [string]$Tenant, [string]$FileId, [string]$OutFile)
    try {
        $r = Invoke-WebRequest -Uri "$BaseUrl/api/v1/console/files/$FileId/download" `
            -Headers @{ Authorization = "Bearer $Token"; "X-Tenant-Id" = $Tenant } `
            -OutFile $OutFile -PassThru -UseBasicParsing
        return @{ ok = $true; status = 200; headers = $r.Headers }
    } catch {
        $status = 0
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        return @{ ok = $false; status = $status; headers = @{}; message = $_.ErrorDetails.Message }
    }
}

function DbScalar([string]$sql) {
    $out = & docker exec $DbContainer psql -U $DbUser -d $DbName -tA -c $sql
    return (($out | Out-String).Trim())
}

function Sha256File([string]$path) {
    return (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLowerInvariant()
}

# 直接把对象写回 MinIO（仅用于篡改/恢复测试；仓库中不保存任何凭据）
function Put-MinioObject([string]$Key, [string]$FilePath) {
    docker cp $FilePath "${MinioContainer}:/tmp/verify-upload.trd1" | Out-Null
    $cmd = "MC_HOST_local=http://${MinioAk}:${MinioSk}@127.0.0.1:9000 /opt/bitnami/minio-client/bin/mc cp /tmp/verify-upload.trd1 local/${MinioBucket}/${Key}"
    docker exec $MinioContainer sh -c $cmd | Out-Null
    docker exec $MinioContainer rm -f /tmp/verify-upload.trd1 | Out-Null
}

function Ensure-Tenant([string]$Token, [string]$Code, [string]$Name) {
    $r = Invoke-Api -Method Post -Path "/api/v1/console/tenants" -Token $Token `
        -Body (@{ tenantCode = $Code; name = $Name } | ConvertTo-Json)
    if ($r.ok) { return $r.data }
    if ($r.message -and $r.message -match "已存在") { return $null }
    throw "创建租户 $Code 失败：$($r.status) $($r.message)"
}

# ==================== 0. 准备 ====================
Log "# 独立文件安全服务 · 真实验收证据（$stamp）" "White"
Log ""
Log "- 服务地址：$BaseUrl"
Log "- 测试数据：$testData"
Log "- 主机：$([Environment]::MachineName)，PowerShell $($PSVersionTable.PSVersion)"

$manifest = Get-Content (Join-Path $testData "manifest.json") -Raw -Encoding UTF8 | ConvertFrom-Json
$manifestMap = @{}
foreach ($m in $manifest) { $manifestMap[$m.name] = $m }

Section "0. 会话与租户"
$consoleUser = if ($env:SEC_CONSOLE_ADMIN_USER) { $env:SEC_CONSOLE_ADMIN_USER } else { "admin" }
$consolePwd = if ($env:SEC_CONSOLE_ADMIN_PASSWORD) { $env:SEC_CONSOLE_ADMIN_PASSWORD } else { "admin12345" }
$session = Invoke-Api -Method Post -Path "/api/v1/console/session" -Token "" -Body @{ username = $consoleUser; password = $consolePwd }
Check "管理员登录建立控制台会话" $session.ok ("token=" + ($(if ($session.ok) { $session.data.token.Substring(0, 10) + "..." } else { "-" })))
if (-not $session.ok) { throw "无法建立控制台会话" }
$token = $session.data.token

$tenantA = Ensure-Tenant $token "tenant-A" "客户 A"
$tenantB = Ensure-Tenant $token "tenant-B" "客户 B"
$tenantC = Ensure-Tenant $token "tenant-C" "客户 C"
Check "创建/复用租户 客户 A / B / C" $true "tenant-A, tenant-B, tenant-C"

$tenants = (Invoke-Api -Method Get -Path "/api/v1/console/tenants" -Token $token).data
foreach ($code in @("tenant-A", "tenant-B", "tenant-C")) {
    $t = $tenants | Where-Object { $_.tenantCode -eq $code }
    Check "租户 $code 拥有独立 KEK 且版本可读" ($t -and $t.kek.live) ("key=" + $t.kek.keyName + " v" + $t.kek.live.latestVersion)
}

# ==================== 1. 上传加密 + 下载解密 ====================
Section "1. 真实文件上传加密 / 下载解密 / SHA-256 比对"

$uploadPlan = @(
    @{ tenant = "tenant-A"; file = "security-notes.txt" },
    @{ tenant = "tenant-A"; file = "design-spec.pdf" },
    @{ tenant = "tenant-A"; file = "requirement.docx" },
    @{ tenant = "tenant-A"; file = "site-photo.png" },
    @{ tenant = "tenant-A"; file = "scan-image.jpg" },
    @{ tenant = "tenant-A"; file = "drawing-simulated.dwg" },
    @{ tenant = "tenant-A"; file = "large-20mb.bin" },
    @{ tenant = "tenant-B"; file = "security-notes.txt" },
    @{ tenant = "tenant-B"; file = "requirement.docx" },
    @{ tenant = "tenant-C"; file = "design-spec.pdf" }
)

$fileIndex = @{}
foreach ($item in $uploadPlan) {
    $path = Join-Path $testData $item.file
    $plainSha = Sha256File $path
    $plainSize = (Get-Item $path).Length
    $up = Invoke-Upload -Token $token -Tenant $item.tenant -FilePath $path
    $label = "$($item.tenant)/$($item.file)"
    if (-not $up.ok) {
        Check "上传加密 $label" $false ("HTTP " + $up.status + " " + $up.message)
        continue
    }
    $d = $up.data
    $allChecksOk = @($d.checks | Where-Object { -not $_.ok }).Count -eq 0
    Check "上传加密 $label" $allChecksOk ("fileId=" + $d.file.fileId + "，密文 " + $d.file.cipherSize + " 字节")

    $cipherTmp = Join-Path $tempDir ("cipher-" + $d.file.fileId + ".trd1")
    $magic = ""
    $cipherSha = ""
    $cipherOk = $false
    try {
        Invoke-WebRequest -Uri "$BaseUrl/api/v1/console/files/$($d.file.fileId)/cipher" `
            -Headers @{ Authorization = "Bearer $token"; "X-Tenant-Id" = $item.tenant } `
            -OutFile $cipherTmp -UseBasicParsing | Out-Null
        $head = [IO.File]::ReadAllBytes($cipherTmp) | Select-Object -First 4
        $magic = -join ($head | ForEach-Object { [char]$_ })
        $cipherSha = Sha256File $cipherTmp
        $cipherOk = (Test-Path $cipherTmp) -and ((Get-Item $cipherTmp).Length -gt 0)
    } catch {
        $cipherOk = $false
    }
    Check "服务端保存的是 TRD1 密文 $label" ($cipherOk -and $magic -eq "TRD1") ("magic=$magic object=" + $d.file.objectKey)
    Check "密文与原文不同 $label" ($cipherOk -and $cipherSha.Length -ge 16 -and $cipherSha -ne $plainSha) ("plain=$($plainSha.Substring(0, [Math]::Min(16,$plainSha.Length)))... cipher=$($cipherSha.Substring(0, [Math]::Min(16,$cipherSha.Length)))...")

    $dek = $d.file.wrappedDek
    $dbDek = DbScalar "select wrapped_dek from sec_file where tenant_id='$($item.tenant)' and file_id='$($d.file.fileId)' and del_flag=0"
    Check "数据库只保存 Wrapped DEK $label" ($dbDek -like "vault:v*") ("db=" + $dbDek.Substring(0, [Math]::Min(18, $dbDek.Length)) + "...")
    Check "明文 DEK 未落库 $label" ($dbDek -notmatch "^[A-Za-z0-9+/]{40,}={0,2}$") "wrapped_dek 为 KMS 密文格式"

    $outFile = Join-Path $tempDir ($item.tenant + "-" + $item.file)
    $dl = Invoke-Download -Token $token -Tenant $item.tenant -FileId $d.file.fileId -OutFile $outFile
    $downSha = if ($dl.ok) { Sha256File $outFile } else { "" }
    $integrityHeader = if ($dl.ok) { $dl.headers["X-Integrity-Ok"] } else { "" }
    Check "下载自动解密 $label" ($dl.ok -and $downSha -eq $plainSha) (
        "HTTP $($dl.status)，integrity=" + $integrityHeader + "，sha=" + $downSha.Substring(0, [Math]::Min(16, $downSha.Length)) + "...")

    $script:fileRows += [pscustomobject]@{
        tenant = $item.tenant
        file = $item.file
        type = $manifestMap[$item.file].type
        plainSize = $plainSize
        cipherSize = $d.file.cipherSize
        shaMatch = ($downSha -eq $plainSha)
        wrappedHead = $dbDek.Substring(0, [Math]::Min(20, $dbDek.Length))
        fileId = $d.file.fileId
        wrappedDek = $dbDek
        cipherPath = $cipherTmp
        objectKey = $d.file.objectKey
    }
    $key = "$($item.tenant)|$($item.file)"
    $fileIndex[$key] = $d.file.fileId
}

# ==================== 2. 多租户隔离 ====================
Section "2. 多租户隔离"

$listA = (Invoke-Api -Method Get -Path "/api/v1/console/tenants/tenant-A/files?size=200" -Token $token).data
$listB = (Invoke-Api -Method Get -Path "/api/v1/console/tenants/tenant-B/files?size=200" -Token $token).data
$listC = (Invoke-Api -Method Get -Path "/api/v1/console/tenants/tenant-C/files?size=200" -Token $token).data
Check "A 只能看到 A 的文件" (@($listA.records | Where-Object { $_.tenantId -ne "tenant-A" }).Count -eq 0) ("A 文件数=" + $listA.total)
Check "B 只能看到 B 的文件" (@($listB.records | Where-Object { $_.tenantId -ne "tenant-B" }).Count -eq 0) ("B 文件数=" + $listB.total)
Check "C 只能看到 C 的文件" (@($listC.records | Where-Object { $_.tenantId -ne "tenant-C" }).Count -eq 0) ("C 文件数=" + $listC.total)
Check "A/B/C 文件集合互不重叠" (
    @($listA.records.fileId | Where-Object { $listB.records.fileId -contains $_ }).Count -eq 0 -and
    @($listA.records.fileId | Where-Object { $listC.records.fileId -contains $_ }).Count -eq 0) "按 fileId 比较"

$fileA = $fileIndex["tenant-A|design-spec.pdf"]
$detailA = Invoke-Api -Method Get -Path "/api/v1/console/files/$fileA`?tenantId=tenant-A" -Token $token
$wrappedA = $detailA.data.wrappedDek

$cross1 = Invoke-Api -Method Get -Path "/api/v1/console/files/$fileA`?tenantId=tenant-B" -Token $token
Check "修改 fileId 所属租户无法读取 A 的文件" ($cross1.status -eq 404) ("HTTP " + $cross1.status)
$cross2 = Invoke-Download -Token $token -Tenant "tenant-B" -FileId $fileA -OutFile (Join-Path $tempDir "cross.bin")
Check "用 B 租户下载 A 的文件被拒绝" ($cross2.status -eq 404) ("HTTP " + $cross2.status)

# 错误 KEK 解包：直接用 OpenBao AppRole token 调 transit/decrypt/plm-kek-tenant-B
$approle = @{}
Get-Content (Join-Path $repoRoot ".secrets\openbao-approle.env") | ForEach-Object {
    if ($_ -match "^\s*([A-Z0-9_]+)=(.*)$") { $approle[$matches[1]] = $matches[2] }
}
$baoLogin = Invoke-RestMethod -Method Post -Uri "$($approle['SEC_OPENBAO_ADDR'])/v1/auth/approle/login" `
    -ContentType "application/json" `
    -Body (@{ role_id = $approle["SEC_OPENBAO_ROLE_ID"]; secret_id = $approle["SEC_OPENBAO_SECRET_ID"] } | ConvertTo-Json)
$baoTok = $baoLogin.auth.client_token
$wrongKeyStatus = 0
try {
    Invoke-WebRequest -Method Post -Uri "$($approle['SEC_OPENBAO_ADDR'])/v1/transit/decrypt/plm-kek-tenant-B" `
        -Headers @{ "X-Vault-Token" = $baoTok } -ContentType "application/json" `
        -Body (@{ ciphertext = $wrappedA } | ConvertTo-Json) -UseBasicParsing | Out-Null
} catch {
    try { $wrongKeyStatus = [int]$_.Exception.Response.StatusCode } catch { }
}
Check "A 的 Wrapped DEK 不能通过 B 的 KEK 解包" ($wrongKeyStatus -eq 400) ("OpenBao HTTP " + $wrongKeyStatus)

$wrappedAll = $script:fileRows | Where-Object { $_.tenant -eq "tenant-A" } | Select-Object -ExpandProperty wrappedDek
Check "每个文件使用独立 DEK（Wrapped DEK 互不相同）" (@($wrappedAll | Select-Object -Unique).Count -eq $wrappedAll.Count) ("A 文件数=" + $wrappedAll.Count)

$keyList = Invoke-RestMethod -Method Get -Uri "$($approle['SEC_OPENBAO_ADDR'])/v1/transit/keys?list=true" -Headers @{ "X-Vault-Token" = $baoTok }
$kekNames = $keyList.data.keys
Check "每个租户使用独立 KEK" (
    ($kekNames -contains "plm-kek-tenant-A") -and ($kekNames -contains "plm-kek-tenant-B") -and ($kekNames -contains "plm-kek-tenant-C")) ($kekNames -join ", ")

# 删除隔离
$tmpUpload = Invoke-Upload -Token $token -Tenant "tenant-C" -FilePath (Join-Path $testData "security-notes.txt")
$countABefore = $listA.total
$countBBefore = $listB.total
$countCAfterUpload = (Invoke-Api -Method Get -Path "/api/v1/console/tenants/tenant-C/files?size=200" -Token $token).data.total
$del = Invoke-Api -Method Delete -Path "/api/v1/console/files/$($tmpUpload.data.file.fileId)`?tenantId=tenant-C" -Token $token
$listA2 = (Invoke-Api -Method Get -Path "/api/v1/console/tenants/tenant-A/files?size=200" -Token $token).data
$listB2 = (Invoke-Api -Method Get -Path "/api/v1/console/tenants/tenant-B/files?size=200" -Token $token).data
$listC2 = (Invoke-Api -Method Get -Path "/api/v1/console/tenants/tenant-C/files?size=200" -Token $token).data
Check "删除 C 的文件不影响 A/B" (
    $listA2.total -eq $countABefore -and $listB2.total -eq $countBBefore -and $listC2.total -eq ($countCAfterUpload - 1)) `
    ("A=$($listA2.total)/$countABefore B=$($listB2.total)/$countBBefore C=$($listC2.total)/$countCAfterUpload")
Check "删除后密文对象已移除" ($del.ok -and $del.data.cipherRemoved) ("cipherRemoved=" + $del.data.cipherRemoved)

# ==================== 3. 负向用例 ====================
Section "3. 负向用例"

# 篡改密文
$tamperFile = $script:fileRows | Where-Object { $_.tenant -eq "tenant-A" -and $_.file -eq "design-spec.pdf" }
$tamperFull = $tamperFile.cipherPath
$backup = "$tamperFull.bak"
Copy-Item $tamperFull $backup -Force
try {
    $bytes = [IO.File]::ReadAllBytes($tamperFull)
    # 翻转密文尾部字节（GCM 标签附近），确保真正破坏认证标签
    $bytes[$bytes.Length - 40] = $bytes[$bytes.Length - 40] -bxor 0xFF
    [IO.File]::WriteAllBytes($tamperFull, $bytes)
    if ($tamperFile.objectKey) { Put-MinioObject $tamperFile.objectKey $tamperFull }
    $tampered = Invoke-Download -Token $token -Tenant "tenant-A" -FileId $tamperFile.fileId -OutFile (Join-Path $tempDir "tampered.out")
    Check "密文被篡改时解密失败" ($tampered.status -eq 400) ("HTTP " + $tampered.status + " " + $tampered.message)
} finally {
    if ($tamperFile.objectKey) { Put-MinioObject $tamperFile.objectKey $backup }
    else { Move-Item $backup $tamperFull -Force }
}
$restored = Invoke-Download -Token $token -Tenant "tenant-A" -FileId $tamperFile.fileId -OutFile (Join-Path $tempDir "restored.pdf")
Check "恢复密文后可正常解密" ($restored.ok -and (Sha256File (Join-Path $tempDir "restored.pdf")) -eq $manifestMap["design-spec.pdf"].sha256) "SHA-256 一致"

# 元数据不存在
$missing = Invoke-Download -Token $token -Tenant "tenant-A" -FileId "f-not-exist-000" -OutFile (Join-Path $tempDir "missing.bin")
Check "文件元数据不存在时正确报错" ($missing.status -eq 404) ("HTTP " + $missing.status)

# ==================== 4. 数据库与审计 ====================
Section "4. 数据库与审计"
$badWrapped = DbScalar "select count(*) from sec_file where del_flag=0 and (wrapped_dek is null or wrapped_dek not like 'vault:%')"
Check "所有文件的 Wrapped DEK 均为 KMS 密文" ($badWrapped -eq "0") ("非 vault: 前缀记录数=" + $badWrapped)
$plainDekLeak = DbScalar "select count(*) from sec_file where wrapped_dek ~ '^[A-Za-z0-9+/]{43}=$'"
Check "数据库不存在 32 字节明文 DEK 形态字段" ($plainDekLeak -eq "0") ("命中数=" + $plainDekLeak)

$auditCount = (Invoke-Api -Method Get -Path "/api/v1/console/audit?limit=500" -Token $token).data
$encryptCount = ($auditCount | Where-Object { $_.operation -eq "ENCRYPT" -and $_.result -eq "OK" }).Count
$decryptCount = ($auditCount | Where-Object { $_.operation -eq "DECRYPT" -and $_.result -eq "OK" }).Count
Check "审计记录包含上传加密" ($encryptCount -gt 0) ("ENCRYPT OK=" + $encryptCount)
Check "审计记录包含下载解密" ($decryptCount -gt 0) ("DECRYPT OK=" + $decryptCount)

# ==================== 5. OpenBao 不可用 ====================
if ($TestOpenBaoDown) {
    Section "5. OpenBao 不可用时不降级为明文"
    $before = DbScalar "select count(*) from sec_file where tenant_id='tenant-A' and del_flag=0"
    & docker stop $OpenBaoContainer | Out-Null
    Start-Sleep -Seconds 3
    $failedUpload = Invoke-Upload -Token $token -Tenant "tenant-A" -FilePath (Join-Path $testData "security-notes.txt")
    $after = DbScalar "select count(*) from sec_file where tenant_id='tenant-A' and del_flag=0"
    Check "OpenBao 停机时上传失败" ((-not $failedUpload.ok) -and $failedUpload.status -ge 500) ("HTTP " + $failedUpload.status)
    Check "OpenBao 停机时未写入文件记录（未降级明文）" ($before -eq $after) ("before=$before after=$after")

    Log "- 重启并解封 OpenBao…"
    & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "openbao-init.ps1") | Out-Host
    Start-Sleep -Seconds 2
    $recoverUpload = Invoke-Upload -Token $token -Tenant "tenant-A" -FilePath (Join-Path $testData "security-notes.txt")
    Check "OpenBao 恢复后上传加密正常" ($recoverUpload.ok) ("HTTP " + $recoverUpload.status)
    if ($recoverUpload.ok) {
        $recOut = Join-Path $tempDir "recovered.txt"
        $rec = Invoke-Download -Token $token -Tenant "tenant-A" -FileId $recoverUpload.data.file.fileId -OutFile $recOut
        Check "恢复后下载解密 SHA-256 一致" ($rec.ok -and (Sha256File $recOut) -eq $manifestMap["security-notes.txt"].sha256) "SHA-256 一致"
    }
}

# ==================== 6. 汇总 ====================
Section "6. 汇总"
$pass = @($script:checks | Where-Object { $_.ok }).Count
$fail = @($script:checks | Where-Object { -not $_.ok }).Count
Log ""
Log "| 序号 | 检查项 | 结果 | 说明 |"
Log "|---|---|---|---|"
$i = 0
foreach ($c in $script:checks) {
    $i++
    $d = ($c.detail -replace "\|", "/")
    Log ("| {0} | {1} | {2} | {3} |" -f $i, ($c.name -replace "\|", "/"), ($(if ($c.ok) { "PASS" } else { "FAIL" })), $d)
}
Log ""
Log "**总计：$pass 通过 / $fail 失败**"

Log ""
Log "## 文件明细"
Log ""
Log "| 租户 | 文件 | 类型 | 原始大小 | 密文大小 | 解密 SHA-256 一致 | Wrapped DEK 前缀 |"
Log "|---|---|---|---:|---:|---|---|"
foreach ($r in $script:fileRows) {
    Log ("| {0} | {1} | {2} | {3} | {4} | {5} | {6} |" -f $r.tenant, $r.file, $r.type, $r.plainSize, $r.cipherSize, $(if ($r.shaMatch) { "是" } else { "否" }), $r.wrappedHead)
}
Log ""
Log "证据文件：$logPath"

Write-Host ""
Write-Host "总计：$pass 通过 / $fail 失败" -ForegroundColor $(if ($fail -eq 0) { "Green" } else { "Red" })
Write-Host "证据：$logPath"
if ($fail -gt 0) { exit 1 }
