[CmdletBinding()]
param(
    [Parameter(Mandatory, Position=0)] [ValidateSet('usb','list','provision','lan')] [string]$Transport,
    [string]$Port = 'COM3',
    [ValidateRange(1, 2147483647)] [int]$Baud = 115200,
    [string]$BoardIP,
    [ValidateRange(1, 65535)] [int]$TcpPort = 2323,
    [ValidateSet('zephyr','legacy','raw')] [string]$LanMode = 'zephyr',
    [switch]$PromptPsk,
    [string]$PskIdentity,
    [string]$LanInterface,
    [string[]]$Command
)
$ErrorActionPreference = 'Stop'
$pythonVenv = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$client = Join-Path $PSScriptRoot 'zephyr-board.py'
switch ($Transport) {
    usb { & $pythonVenv -X utf8 (Join-Path $PSScriptRoot 'zephyr-usb-terminal.py') -- $Port $Baud }
    list { & $pythonVenv -X utf8 -m serial.tools.list_ports -v }
    provision { & $pythonVenv $client provision --port $Port }
    lan {
        $python = 'E:\AI-Agent\Hermes\tools\python-3.14.9+20261021-win32-x64\python3.exe'
        if (!(Test-Path -LiteralPath $python)) { $python = (Get-Command python3.exe).Source }
        $options = @('lan', '--port', [string]$TcpPort, '--mode', $LanMode.ToLowerInvariant())
        if ($BoardIP) { $options += @('--host', $BoardIP) }
        if ($PromptPsk) { $options += '--prompt-psk' }
        if ($PskIdentity) { $options += @('--psk-identity', $PskIdentity) }
        if ($LanInterface) {
            $addresses = @(Get-NetIPAddress -InterfaceAlias $LanInterface -AddressFamily IPv4 -AddressState Preferred |
                Where-Object { $_.InterfaceAlias -eq $LanInterface -and !$_.SkipAsSource })
            if ($addresses.Count -ne 1) { throw "Expected one preferred IPv4 address on '$LanInterface'." }
            $options += @('--local-interface', [string]$addresses[0].InterfaceIndex,
                          "$($addresses[0].IPAddress)/$($addresses[0].PrefixLength)")
        }
        if ($Command.Count) {
            $OutputEncoding = [Text.UTF8Encoding]::new($false)
            ConvertTo-Json -InputObject @($Command) -Compress | & $python -X utf8 $client @options --command-json-stdin
        } else {
            & $python -X utf8 $client @options
        }
    }
}
exit $LASTEXITCODE
