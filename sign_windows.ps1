param(
    [Parameter(Mandatory = $true)]
    [string]$FilePath,

    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$DigestAlgorithm = "SHA256",
    [string]$CertificateThumbprint,
    [string]$PfxPath,
    [string]$PfxPassword
)

$ErrorActionPreference = "Stop"

$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
if (-not $signtool) {
    throw "signtool.exe was not found. Install the Windows SDK and retry."
}

if (-not (Test-Path $FilePath)) {
    throw "File not found: $FilePath"
}

$args = @(
    "sign",
    "/fd", $DigestAlgorithm,
    "/td", $DigestAlgorithm,
    "/tr", $TimestampUrl
)

if ($CertificateThumbprint) {
    $args += @("/sha1", $CertificateThumbprint)
} elseif ($PfxPath) {
    $args += @("/f", $PfxPath)
    if ($PfxPassword) {
        $args += @("/p", $PfxPassword)
    }
} else {
    throw "Provide either -CertificateThumbprint or -PfxPath."
}

$args += $FilePath

& $signtool.Source @args
& $signtool.Source verify /pa $FilePath

Write-Host ""
Write-Host "Signing complete: $FilePath"
