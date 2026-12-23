$ErrorActionPreference = 'Stop'
$client = Split-Path -Parent $PSScriptRoot
$version = (Get-Content (Join-Path $client 'src-tauri/tauri.conf.json') -Raw -Encoding UTF8 | ConvertFrom-Json).version
$release = Join-Path (Split-Path -Parent $client) "release/$version"
$name = 'plm-security-client.exe'
$output = Join-Path $release $name
if (Get-Process -Name 'plm-security-client' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $output }) {
    throw "Close $output before publishing."
}

Push-Location (Join-Path $client 'src-tauri')
try {
    npm.cmd --prefix ../ui run build
    if ($LASTEXITCODE) { throw 'UI build failed.' }
    $target = Join-Path $client 'target'
    cargo build --release --locked --features custom-protocol --target-dir $target
    if ($LASTEXITCODE) { throw 'Desktop build failed.' }
    New-Item -ItemType Directory -Path $release -Force | Out-Null
    $files = foreach ($item in @('WebView2Loader.dll', $name)) {
        $source = Join-Path $target "release/$item"
        $dest = Join-Path $release $item
        Copy-Item -LiteralPath $source -Destination $dest -Force
        if ((Get-FileHash $source).Hash -ne (Get-FileHash $dest).Hash) {
            throw "Published $item failed verification."
        }
        $dest
    }
    $zip = Join-Path $release 'plm-security-client-portable.zip'
    Compress-Archive -LiteralPath $files -DestinationPath $zip -Force
    Get-Item -LiteralPath $output, $zip | Select-Object FullName, Length, LastWriteTime
} finally {
    Pop-Location
}
