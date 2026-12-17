#!/bin/sh
set -eu

project_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
script="$project_dir/LogHarvest.ps1"

if [ ! -r "$script" ]; then
    printf '%s\n' "O arquivo $script nao foi encontrado ou nao pode ser lido." >&2
    exit 1
fi

if ! command -v pwsh >/dev/null 2>&1; then
    printf '%s\n' 'PowerShell 7 (pwsh) nao encontrado no PATH do Ubuntu.' \
        'Instalacao: https://learn.microsoft.com/powershell/scripting/install/install-ubuntu' >&2
    exit 127
fi

exec pwsh -NoLogo -NoProfile -File "$script" -Platform Ubuntu "$@"
