# Run the same verified installer in the WSL2 distribution that will serve files.
param(
    [Parameter(Mandatory = $true)][string]$ServingDistro,
    [Parameter(Mandatory = $true)][ValidateSet('config', 'pair', 'up', 'restart', 'stop')][string]$Action,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$KitOptions
)
$kitRoot = Split-Path -Parent $PSScriptRoot
& wsl.exe --distribution $ServingDistro --cd $kitRoot --exec sh install-kit/install.sh $Action @KitOptions
exit $LASTEXITCODE
