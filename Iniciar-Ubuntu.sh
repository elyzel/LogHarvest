#!/bin/sh
set -eu

project_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
script="$project_dir/LogHarvest.ps1"
install_dependencies=true
if [ "${1:-}" = '--sem-instalar' ]; then
    install_dependencies=false
    shift
fi

if [ ! -r "$script" ]; then
    printf '%s\n' "O arquivo $script nao foi encontrado ou nao pode ser lido." >&2
    exit 1
fi

if ! grep -Eq '^ID="?ubuntu"?$' /etc/os-release 2>/dev/null; then
    printf '%s\n' 'Execute este inicializador no Ubuntu.' >&2
    exit 1
fi

# A instalacao via Snap pode disponibilizar pwsh antes de o terminal atualizar o PATH.
export PATH="${PATH}:/snap/bin"

have() {
    command -v "$1" >/dev/null 2>&1
}

as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif have sudo; then
        sudo "$@"
    else
        printf '%s\n' 'Instale as dependencias com uma conta que tenha acesso ao sudo.' >&2
        return 1
    fi
}

# Nomes de pacotes fixos dos repositorios do Ubuntu.
packages=''
have sqlite3 || packages="$packages sqlite3"
if ! have ip || ! have ss; then packages="$packages iproute2"; fi
have ps || packages="$packages procps"
have ssh-keygen || packages="$packages openssh-client"
have find || packages="$packages findutils"
if ! have pwsh && ! have snap; then packages="$packages snapd"; fi

if "$install_dependencies"; then
    if [ -n "$packages" ]; then
        printf 'Instalando pacotes do Ubuntu:%s\n' "$packages"
        # A expansao divide a lista de nomes de pacotes fixos em argumentos.
        if ! as_root apt-get update || ! as_root apt-get install -y $packages; then
            printf '%s\n' 'Apt falhou. Confira a mensagem acima e execute o inicializador novamente.' >&2
            exit 1
        fi
    fi
    if ! have pwsh; then
        printf '%s\n' 'Instalando PowerShell pelo Snap...'
        if ! as_root snap install powershell --classic; then
            printf '%s\n' 'O Snap nao conseguiu instalar o PowerShell. Confira o erro acima.' >&2
            exit 1
        fi
    fi
elif ! have sqlite3; then
    printf '%s\n' 'SQLite ausente. A leitura do historico dos navegadores pode ficar incompleta.' >&2
fi

if ! have pwsh; then
    printf '%s\n' 'PowerShell 7 (pwsh) nao encontrado. Execute sem --sem-instalar ou confira /snap/bin.' >&2
    exit 127
fi

if [ "$#" -eq 0 ] || { [ "$#" -eq 1 ] && [ "$1" = '-Ascii' ]; }; then
    exec pwsh -NoLogo -NoProfile -File "$project_dir/UbuntuLogExtractor.ps1" "$@"
fi
exec pwsh -NoLogo -NoProfile -File "$script" -Platform Ubuntu "$@"
