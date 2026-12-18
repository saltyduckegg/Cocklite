[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Remote,
    [string]$Domain = 'tunnel',
    [ValidateRange(1024,65535)][int]$HealthPort = 18081,
    [Parameter(Mandatory)][string]$LinuxBinary,
    [Parameter(Mandatory)][string]$Keys,
    [string]$Package,
    [switch]$Bootstrap,
    [int]$ConfirmRevision = -1
)
$ErrorActionPreference = 'Stop'
if ($Remote -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.@_-]+\z' -or $Domain -notmatch '^(tunnel|[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]+)\z') { throw 'Invalid SSH alias or domain' }
$stage = Join-Path $env:TEMP ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $stage | Out-Null
try {
    Copy-Item -LiteralPath $LinuxBinary -Destination "$stage/cocklite"
    Copy-Item -LiteralPath "$Keys/signer.pub" -Destination $stage
    foreach ($name in 'install.sh','cocklite.service','Caddyfile') { Copy-Item -LiteralPath "$PSScriptRoot/$name" -Destination $stage }
    $mode = 'bootstrap'
    if (!$Bootstrap) {
        $mode = 'deploy'
        Copy-Item -LiteralPath $Package -Destination "$stage/members.pack"
        Copy-Item -LiteralPath "$Keys/recipient.pub" -Destination $stage
    }
    $hashes = Get-ChildItem $stage -File | ForEach-Object { (Get-FileHash $_.FullName).Hash.ToLowerInvariant() + '  ' + $_.Name }
    [IO.File]::WriteAllText("$stage/SHA256SUMS", ($hashes -join "`n") + "`n", [Text.Encoding]::ASCII)
    & tar.exe -cf "$stage/transfer.tar" -C $stage @((Get-ChildItem $stage -File).Name)
    if ($LASTEXITCODE) { throw 'Archive failed' }
    # PowerShell 5 text pipelines corrupt binary stdin; use an explicit stream.
    $proc = New-Object Diagnostics.Process
    $proc.StartInfo.FileName = 'ssh.exe'
    $proc.StartInfo.UseShellExecute = $false
    $proc.StartInfo.RedirectStandardInput = $true
    $proc.StartInfo.Arguments = "-T -o BatchMode=yes -o StrictHostKeyChecking=yes $Remote `"set -eu; umask 077; d=`$(mktemp -d); trap 'rm -rf -- `$d' EXIT; cd `$d; tar -xf -; sudo -n bash install.sh $mode $Domain $ConfirmRevision $HealthPort`""
    $proc.Start() | Out-Null
    $file = [IO.File]::OpenRead("$stage/transfer.tar")
    try { $file.CopyTo($proc.StandardInput.BaseStream) } finally { $file.Dispose(); $proc.StandardInput.Close() }
    $proc.WaitForExit()
    if ($proc.ExitCode) { throw 'Remote operation failed' }
} finally { Remove-Item -LiteralPath $stage -Recurse -Force }
