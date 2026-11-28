#!/bin/sh
# Bootstrap only the interpreter; all application/dependency work is in launch.py.
set +x
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
READ_ONLY=0
NO_SYSTEM=0
HELP=0
YES=0
IGNORE_CONDA=0
UPGRADE_CONDA=0
UNKNOWN=0
PYTHON_OVERRIDE=
VALUE_FOR=

# This scan never rebuilds argv. Values, including passwords that resemble flags,
# are skipped; the common parser remains authoritative for every launch option.
for argument do
    if [ -n "$VALUE_FOR" ]; then
        if [ "$VALUE_FOR" = python ]; then PYTHON_OVERRIDE=$argument; fi
        VALUE_FOR=
        continue
    fi
    case "$argument" in
        --) break ;;
        -h|--help) HELP=1; READ_ONLY=1 ;;
        --no-install|--check-only) READ_ONLY=1 ;;
        --no-system-install) NO_SYSTEM=1 ;;
        --yes) YES=1 ;;
        --ignore-conda) IGNORE_CONDA=1 ;;
        --upgrade-conda) UPGRADE_CONDA=1 ;;
        --python) VALUE_FOR=python ;;
        --python=*) PYTHON_OVERRIDE=${argument#--python=} ;;
        --host|--server-port|--dashboard-port|--worker-port|--environment|--public-host|--public-url|--worker-url|--state-dir|--database-url|--organization-id|--organization-name|--default-admin-email|--default-admin-name|--default-admin-password|--default-admin-password-env|--default-admin-password-file|--mfa-output|--tls-cert|--tls-key|--api-ca|--smtp-host|--smtp-from|--smtp-port|--startup-timeout|--wg-backend|--wg-state-dir|--wg-endpoint|--wg-port|--wg-listen-port|--wg-interface|--wg-server-address|--wg-country-code|--wg-forwarding-mode|--wg-egress-interface)
            VALUE_FOR=value ;;
        --enable-mfa|--self-signed|--setup-only|--api-only|--open-browser|--wg|--enable-forwarding|--wg-dry-run) ;;
        --*=*) ;;
        *) UNKNOWN=1 ;;
    esac
done

fail() { printf '%s\n' "$1" >&2; exit 2; }

bootstrap_help() {
    printf '%s\n' \
        'Usage: launch.sh [launcher options]' \
        'Python >=3.11 is required. No software is installed by --help.' \
        'Options are forwarded unchanged to scripts/launch.py, including:' \
        '  --host --server-port --dashboard-port --worker-port --environment' \
        '  --wg --wg-backend --wg-endpoint --wg-port --api-only' \
        '  --default-admin-email --default-admin-name --default-admin-password-env' \
        '  --default-admin-password --enable-mfa --mfa-output --state-dir' \
        '  --python --ignore-conda --upgrade-conda --yes' \
        '  --no-install --no-system-install --check-only --setup-only'
    exit 0
}

# Do not leak the launcher's credential environment into probes or installers.
clean_run() {
    env -i PATH="${PATH-}" HOME="${HOME-}" USER="${USER-}" \
        SYSTEMROOT="${SYSTEMROOT-${SystemRoot-}}" WINDIR="${WINDIR-}" \
        LOCALAPPDATA="${LOCALAPPDATA-}" TEMP="${TEMP-/tmp}" TMP="${TMP-/tmp}" \
        LANG="${LANG-C}" NODE_TLS_REJECT_UNAUTHORIZED=1 \
        PYTHON_MANAGER_AUTOMATIC_INSTALL=false "$@"
}

PYTHON=
PY_SWITCH=
probe_python() {
    if [ -n "$PY_SWITCH" ]; then
        clean_run "$PYTHON" "$PY_SWITCH" -I -B -c 'import sys; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1
    else
        clean_run "$PYTHON" -I -B -c 'import sys; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1
    fi
}

select_fallback() {
    PY_SWITCH=
    for name in python3 python python3.11 python3.12; do
        if candidate=$(command -v "$name" 2>/dev/null); then
            PYTHON=$candidate
            if probe_python; then return 0; fi
        fi
    done
    if candidate=$(command -v py 2>/dev/null); then
        PYTHON=$candidate
        PY_SWITCH=-3
        if probe_python; then return 0; fi
        PY_SWITCH=-3.11
        if probe_python; then return 0; fi
    fi
    if [ -n "${LOCALAPPDATA-}" ] && [ -f "$LOCALAPPDATA/Programs/Python/Python311/python.exe" ]; then
        PYTHON=$LOCALAPPDATA/Programs/Python/Python311/python.exe
        PY_SWITCH=
        if probe_python; then return 0; fi
    fi
    PYTHON=
    PY_SWITCH=
    return 1
}

if [ -n "${CONDA_PREFIX-}" ] && [ "$IGNORE_CONDA" = 0 ]; then
    if [ ! -d "$CONDA_PREFIX/conda-meta" ]; then
        if [ "$HELP" = 1 ]; then bootstrap_help; fi
        fail 'CONDA_PREFIX is invalid. Activate the intended Conda environment or use --ignore-conda; it will not be silently ignored.'
    fi
    for relative in python.exe bin/python Scripts/python.exe; do
        if [ -f "$CONDA_PREFIX/$relative" ]; then PYTHON=$CONDA_PREFIX/$relative; break; fi
    done
    if [ -n "$PYTHON_OVERRIDE" ]; then PYTHON=$PYTHON_OVERRIDE; fi
    if [ -z "$PYTHON" ] || ! clean_run "$PYTHON" -I -B -c 'import os,sys; sys.exit(os.path.normcase(os.path.realpath(sys.prefix)) != os.path.normcase(os.path.realpath(sys.argv[1])))' "$CONDA_PREFIX" >/dev/null 2>&1; then
        if [ "$HELP" = 1 ]; then bootstrap_help; fi
        fail 'The selected Python does not belong to CONDA_PREFIX. Repair/activate it or explicitly use --ignore-conda.'
    fi
    if ! probe_python; then
        if [ "$HELP" = 1 ]; then bootstrap_help; fi
        if [ "$READ_ONLY" = 1 ] || [ "$UPGRADE_CONDA" = 0 ] || [ "$YES" = 0 ]; then
            fail 'Active Conda Python is older than 3.11. Upgrade requires explicit --upgrade-conda --yes consent; read-only modes never upgrade it.'
        fi
        if [ "$UNKNOWN" = 1 ] || [ -n "$VALUE_FOR" ]; then fail 'Cannot bootstrap before unknown/incomplete launcher arguments are validated.'; fi
        conda_command=${CONDA_EXE-}
        if [ -z "$conda_command" ]; then conda_command=$(command -v conda 2>/dev/null || true); fi
        if [ -z "$conda_command" ]; then fail 'Conda is unavailable. Upgrade this active environment explicitly to Python >=3.11.'; fi
        printf '%s\n' 'Upgrading only the explicitly selected active Conda Python with consent.' >&2
        if ! clean_run "$conda_command" install --prefix "$CONDA_PREFIX" python=3.11 --yes >/dev/null 2>&1; then
            fail 'The consented Conda Python upgrade failed. No other environment or system interpreter will be substituted.'
        fi
        if ! probe_python; then fail 'Conda still does not provide Python >=3.11. Complete the upgrade and reopen the shell.'; fi
    fi
elif [ -n "$PYTHON_OVERRIDE" ]; then
    PYTHON=$PYTHON_OVERRIDE
    if ! probe_python; then
        if [ "$HELP" = 1 ]; then bootstrap_help; fi
        fail '--python must identify a working Python >=3.11 interpreter; it will not be silently replaced.'
    fi
elif ! select_fallback; then
    if [ "$HELP" = 1 ]; then bootstrap_help; fi
    if [ "$READ_ONLY" = 1 ] || [ "$NO_SYSTEM" = 1 ]; then fail 'Python >=3.11 is missing. --no-install, --no-system-install, and --check-only never install it.'; fi
    if [ "$UNKNOWN" = 1 ] || [ -n "$VALUE_FOR" ]; then fail 'Cannot bootstrap before unknown/incomplete launcher arguments are validated.'; fi
    if [ "$YES" = 0 ]; then
        if [ ! -t 0 ] || [ ! -r /dev/tty ]; then fail 'Python >=3.11 is missing. Install it through the OS package manager or supply explicit --yes consent.'; fi
        printf '%s' 'Install Python >=3.11 through the available OS package manager? [y/N] ' >/dev/tty
        answer=
        read -r answer </dev/tty || true
        case "$answer" in y|Y|yes|YES) ;; *) fail 'Python installation was not authorized.' ;; esac
    fi
    manager=
    if candidate=$(command -v winget 2>/dev/null); then
        manager=$candidate
        if ! clean_run "$manager" install --id Python.Python.3.11 --exact --source winget --scope user --accept-source-agreements --accept-package-agreements --disable-interactivity >/dev/null 2>&1; then
            fail 'The consented official Windows Python installation failed. Complete it manually and reopen the shell.'
        fi
    elif [ "$(uname -s)" = Darwin ] && candidate=$(command -v brew 2>/dev/null); then
        manager=$candidate
        if ! clean_run "$manager" install python@3.11 >/dev/null 2>&1; then fail 'The consented Homebrew Python installation failed.'; fi
    else
        sudo_command=
        if [ "$(id -u)" != 0 ]; then
            sudo_command=$(command -v sudo 2>/dev/null || true)
            if [ -z "$sudo_command" ]; then fail 'Python installation requires administrator permission; use the OS package manager explicitly.'; fi
        fi
        for name in apt-get dnf yum pacman zypper apk; do
            if candidate=$(command -v "$name" 2>/dev/null); then manager=$candidate; break; fi
        done
        if [ -z "$manager" ]; then fail 'No supported official OS package manager is available. Install Python >=3.11 explicitly.'; fi
        install_python() {
            case "$name" in
                apt-get) clean_run "$@" "$manager" install -y python3 python3-venv ;;
                dnf|yum) clean_run "$@" "$manager" install -y python3 ;;
                pacman) clean_run "$@" "$manager" -S --needed --noconfirm python ;;
                zypper) clean_run "$@" "$manager" --non-interactive install python311 python311-pip ;;
                apk) clean_run "$@" "$manager" add python3 py3-pip ;;
            esac
        }
        if [ -n "$sudo_command" ]; then
            if ! install_python "$sudo_command" -n >/dev/null 2>&1; then fail 'Python installation failed. Authorize administrator package installation explicitly, then retry.'; fi
        elif ! install_python >/dev/null 2>&1; then
            fail 'The consented OS Python installation failed. Check the distribution repository and install Python >=3.11 explicitly.'
        fi
    fi
    if ! select_fallback; then fail 'Python >=3.11 is still unavailable. Reopen the shell or use --python; installation will not be repeated.'; fi
fi

if [ -n "$PY_SWITCH" ]; then
    exec env NODE_TLS_REJECT_UNAUTHORIZED=1 PYTHON_MANAGER_AUTOMATIC_INSTALL=false "$PYTHON" "$PY_SWITCH" -B "$ROOT/scripts/launch.py" "$@"
fi
exec env NODE_TLS_REJECT_UNAUTHORIZED=1 PYTHON_MANAGER_AUTOMATIC_INSTALL=false "$PYTHON" -B "$ROOT/scripts/launch.py" "$@"
