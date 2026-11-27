# Start the Sentinel Core daemon and dashboard (Windows).
Set-Location $PSScriptRoot
py -m sentinelcore serve @args
