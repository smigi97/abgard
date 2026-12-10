# Generates random secrets for the example stack into .\secrets (Windows).
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force secrets | Out-Null
$dir = (Resolve-Path secrets).Path
function New-Secret {
    $b = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    -join ($b | ForEach-Object { $_.ToString('x2') })
}
foreach ($f in 'pepper','source_shop','token_nginx','token_app','token_ops','token_prometheus','pg_owner_password','pg_app_password','redis_password') {
    $p = Join-Path $dir $f
    if (-not (Test-Path $p) -or (Get-Item $p).Length -eq 0) {
        [System.IO.File]::WriteAllText($p, (New-Secret))
    }
}
$app = [System.IO.File]::ReadAllText((Join-Path $dir 'pg_app_password'))
$own = [System.IO.File]::ReadAllText((Join-Path $dir 'pg_owner_password'))
[System.IO.File]::WriteAllText((Join-Path $dir 'pg_dsn'), "postgres://abgard_app:$app@postgres:5432/abgard?sslmode=disable")
[System.IO.File]::WriteAllText((Join-Path $dir 'pg_migrate_dsn'), "postgres://abgard_owner:$own@postgres:5432/abgard?sslmode=disable")
Write-Host "secrets written to $dir"
