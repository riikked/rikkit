# rik//kit Loader - entschluesselt das Tool nur im Arbeitsspeicher und startet es.
# Start online:   irm <URL>/rikkit.ps1 | iex
# Start offline:  rikkit.bat  (rikkit.ps1 + rikkit.dat im selben Ordner)
$RikDataUrl = 'https://raw.githubusercontent.com/riikked/rikkit/main/rikkit.dat'

function Get-RikKeyMaterial([byte[]]$Password, [byte[]]$Salt) {
    $kdf = [Security.Cryptography.Rfc2898DeriveBytes]::new($Password, $Salt, 200000, [Security.Cryptography.HashAlgorithmName]::SHA256)
    try { return , $kdf.GetBytes(64) } finally { $kdf.Dispose() }
}

function Unprotect-RikData([string]$Base64, [byte[]]$Password) {
    # Format: 'RIK1' | Salt(16) | IV(16) | HMAC-SHA256(32) | AES-256-CBC(gzip(json))
    $blob = [Convert]::FromBase64String($Base64.Trim())
    if ($blob.Length -lt 84 -or [Text.Encoding]::ASCII.GetString($blob, 0, 4) -ne 'RIK1') { throw 'rikkit.dat ist beschaedigt oder kein rik//kit-Paket.' }
    $salt = [byte[]]$blob[4..19]
    $iv   = [byte[]]$blob[20..35]
    $tag  = [byte[]]$blob[36..67]
    $ct   = [byte[]]$blob[68..($blob.Length - 1)]
    $km   = Get-RikKeyMaterial $Password $salt

    $hmac = [Security.Cryptography.HMACSHA256]::new([byte[]]$km[32..63])
    $calc = $hmac.ComputeHash([byte[]]($salt + $iv + $ct))
    $hmac.Dispose()
    $diff = 0
    for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($calc[$i] -bxor $tag[$i]) }
    if ($diff -ne 0) { return $null }   # falsches Passwort (oder manipuliert)

    $aes = [Security.Cryptography.Aes]::Create()
    $aes.Key = [byte[]]$km[0..31]
    $aes.IV  = $iv
    $zipped  = $aes.CreateDecryptor().TransformFinalBlock($ct, 0, $ct.Length)
    $aes.Dispose()

    $gz     = [IO.Compression.GZipStream]::new([IO.MemoryStream]::new($zipped), [IO.Compression.CompressionMode]::Decompress)
    $reader = [IO.StreamReader]::new($gz, [Text.Encoding]::UTF8)
    $json   = $reader.ReadToEnd()
    $reader.Dispose()

    $files = @{}
    foreach ($p in (ConvertFrom-Json $json).PSObject.Properties) { $files[$p.Name] = [string]$p.Value }
    return $files
}

function Start-RikLoader([string]$Self) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $hasUrl  = $RikDataUrl -notlike '__RIK*'
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    if (-not $isAdmin) {
        Write-Host '  rik//kit braucht Adminrechte - starte neu ...' -ForegroundColor Yellow
        if ($Self) {
            Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$Self`""
        } elseif ($hasUrl) {
            $u = $RikDataUrl -replace 'rikkit\.dat$', 'rikkit.ps1'
            Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"irm '$u' | iex`""
        } else {
            Write-Host '  PowerShell bitte als Administrator starten.' -ForegroundColor Red
        }
        return
    }

    # Paket holen: zuerst neben der Datei, sonst online
    $dir      = if ($Self) { Split-Path -Parent $Self } else { $null }
    $datLocal = if ($dir) { Join-Path $dir 'rikkit.dat' } else { $null }
    try {
        if ($datLocal -and (Test-Path -LiteralPath $datLocal)) { $b64 = [IO.File]::ReadAllText($datLocal) }
        elseif ($hasUrl) { $b64 = Invoke-RestMethod -Uri $RikDataUrl -UseBasicParsing }
        else { Write-Host '  rikkit.dat nicht gefunden.' -ForegroundColor Red; return }
    } catch {
        Write-Host "  Paket konnte nicht geladen werden: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    Clear-Host
    Write-Host ''
    Write-Host '    rik//kit' -ForegroundColor Magenta -NoNewline
    Write-Host '   get rikked.' -ForegroundColor DarkMagenta
    Write-Host ''

    $files = $null
    for ($try = 1; $try -le 3 -and -not $files; $try++) {
        $sec  = Read-Host '  Passwort' -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
        try     { $pw = [Text.Encoding]::UTF8.GetBytes([Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        try {
            $files = Unprotect-RikData $b64 $pw
        } catch {
            Write-Host "  $($_.Exception.Message)" -ForegroundColor Red
            return
        } finally {
            [Array]::Clear($pw, 0, $pw.Length)
        }
        if (-not $files) { Write-Host '  Falsches Passwort.' -ForegroundColor Red }
    }
    if (-not $files) { return }

    $launcher = @()
    if ($Self) {
        $launcher += $Self
        foreach ($n in 'rikkit.dat', 'rikkit.bat') { $p = Join-Path $dir $n; if (Test-Path -LiteralPath $p) { $launcher += $p } }
    }

    New-Module -Name rikkit -ScriptBlock ([scriptblock]::Create($files['lib/rikkit.psm1'])) | Import-Module -Global -Force -DisableNameChecking
    try {
        Initialize-Rik -Files $files -Launcher $launcher
        Invoke-RikScript 'menu'
    } finally {
        Remove-Module rikkit -Force -ErrorAction SilentlyContinue
    }
}

Start-RikLoader $PSCommandPath
