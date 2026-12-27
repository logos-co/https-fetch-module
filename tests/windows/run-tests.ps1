# tests/windows/run-tests.ps1: the module's tests on Windows. `nix build .#https-fetch-module-tests-windows` puts it beside
# the test programs and the DLL; copy that directory to a Windows machine and run it there:
#   powershell -NoProfile -ExecutionPolicy Bypass -File run-tests.ps1 [-Downloads]
# It changes no certificate store. Some rows need files in the folder where this OpenSSL would look for its configuration
# and its CAs, <drive>:\nix\store\<its build>\...: the script makes <drive>:\nix and removes it again. It does neither, and
# fails, when there is one already.
param([switch]$Downloads)   # real servers too; needs a network
$ErrorActionPreference = 'Continue'
$failed = 0
function Row([bool]$ok, [string]$what) { if ($ok) { "ok    $what" } else { "FAIL  $what"; $script:failed++ } }
function Run([string]$program, [string[]]$with) {
    $script:said = & (Join-Path $PSScriptRoot $program) $with 2>&1 | Out-String
    $script:code = $LASTEXITCODE
}

function PlantedFiles {
    '== files in the folder that is built into OpenSSL'
    Run 'test_tls.exe' @('--places')
    $version, $area, $file, $dir = $said.Trim() -split "`r?`n" | ForEach-Object { $_ -replace '[\\/]+(\./)?', '/' }
    foreach ($place in $area, $file, $dir) {
        if ($place -notmatch '^/nix/store/[a-z0-9]{32}-openssl-[^/]+/etc/ssl(/|$)') { Row $false "not a folder of the build: '$place'"; return }
    }
    $drive = [IO.Path]::GetPathRoot($PSScriptRoot)
    if ($drive -notmatch '^[A-Za-z]:\\$') { Row $false "not on a drive: $PSScriptRoot"; return }
    $made = "${drive}nix"
    if (Test-Path -LiteralPath $made) { Row $false "$made is there already: nothing planted"; return }
    "      OpenSSL $version, $drive$($area.TrimStart('/'))"
    $temp = Join-Path $PSScriptRoot 'one'
    $known = Join-Path $PSScriptRoot 'known.pem'
    try {
        New-Item -ItemType Directory -Force (Join-Path $drive $dir) | Out-Null
        $config = "openssl_conf = a`n[a]`nssl_conf = b`n[b]`nsystem_default = c`n[c]`nMinProtocol = TLSv1`nMaxProtocol = TLSv1.1`n"
        [IO.File]::WriteAllText((Join-Path $drive "$area/openssl.cnf"), $config)
        Push-Location $drive   # OpenSSL's paths have no drive: they are on the current one
        Run 'test_tls.exe' @('--one', $temp, 'config')
        Row ($code -ne 0) 'control: the planted configuration has its effect when it is read'
        Run 'test_tls.exe' @('--one', $temp, '-')
        Row ($code -eq 0) 'the planted configuration has no effect on the module'
        Run 'test_tls.exe' @('--make-known', $known)
        Copy-Item -LiteralPath $known (Join-Path $drive $file)
        Run 'test_tls.exe' @('--known-by-default', $known)
        Row ($code -eq 0) "control: OpenSSL's default paths take the planted CA"
        Run 'test_tls.exe' @('--known', $known)
        Row ($code -ne 0) 'the planted CA has no effect on the module'
        Pop-Location
    } finally {
        # Made above, by this run: it was not there before.
        Remove-Item -LiteralPath $made -Recurse
        foreach ($left in "$temp.pem", $known) { if (Test-Path -LiteralPath $left) { Remove-Item -LiteralPath $left } }
    }
}

Run 'test_https_fetch.exe' @(Join-Path $PSScriptRoot 'liblogos_https_fetch_module.dll')
$said.TrimEnd()
Row ($code -eq 0 -and $said.Contains('HTTPS_FETCH_TESTS_OK') -and -not $said.Contains('Skipping')) "test_https_fetch (exit code $code)"
$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($admin) { Row ($said.Contains('ok: a folder that another account made')) 'a folder that another account made' }
elseif ($said -match 'NOT TESTED.*') { "      $($matches[0])" }
Run 'test_tls.exe' @()
$said.TrimEnd()
Row ($code -eq 0 -and $said.Contains('TLS_TESTS_OK')) "test_tls (exit code $code)"
PlantedFiles

if ($Downloads) {
    '== real servers'
    foreach ($url in 'https://github.com/logos-co/logos-basecamp', 'https://raw.githubusercontent.com/logos-co/logos-basecamp/master/README.md',
                     'https://github.com/logos-co/logos-basecamp/archive/refs/heads/master.tar.gz', 'https://nixos.org/',
                     'https://1.1.1.1/') {
        Run 'test_tls.exe' @('--fetch', $url)
        Row ($code -eq 0) $said.Trim()
    }
    # The BadSSL project keeps these servers for tests like this one. Each has to be refused for its own fault. They often do
    # not answer, or end a connection; that is tried again, and shows nothing.
    $faults = [ordered]@{
        'expired.badssl.com' = '0x800B0101'; 'wrong.host.badssl.com' = '0x800B010F'; 'self-signed.badssl.com' = '0x800B0109'
        'untrusted-root.badssl.com' = '0x800B0109'; 'sha1-intermediate.badssl.com' = '0x80096004'
        'tls-v1-1.badssl.com:1011' = 'unsupported protocol'
    }
    foreach ($name in $faults.Keys) {
        foreach ($try in 1..8) {
            Run 'test_tls.exe' @('--fetch', "https://$name/")
            if ($code -eq 0 -or $said -notmatch 'the connection ended|failed to connect|timed out') { break }
            "      $($said.Trim())"
        }
        Row ($code -ne 0 -and $said.Contains($faults[$name])) $said.Trim()
    }
}
if ($failed -eq 0) { 'PASSED'; exit 0 }
"FAILED: $failed"; exit 1
