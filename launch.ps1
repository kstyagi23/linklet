# All launcher arguments remain unbound: --host must not bind PowerShell's $Host.
$ErrorActionPreference = 'Stop'
$forwardArguments = [string[]] @($args)
$rootDirectory = $PSScriptRoot
$secretEnvironmentNames = @('LINKLET_BOOTSTRAP_PASSWORD', 'LINKLET_LAUNCH_ADMIN_PASSWORD', 'INSECURE_PASS')

function ConvertTo-NativeArgument {
    param([AllowEmptyString()][string] $Value)
    $builder = New-Object System.Text.StringBuilder
    $null = $builder.Append([char]34)
    $slashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq [char]92) { $slashes++; continue }
        if ($character -eq [char]34) {
            $null = $builder.Append([char]92, (2 * $slashes + 1))
        } else {
            $null = $builder.Append([char]92, $slashes)
        }
        $null = $builder.Append($character)
        $slashes = 0
    }
    $null = $builder.Append([char]92, (2 * $slashes))
    $null = $builder.Append([char]34)
    return $builder.ToString()
}

function Invoke-ForegroundChild {
    param([string] $Executable, [string[]] $Arguments, [bool] $Capture = $true)
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = $Executable
    # Windows PowerShell 5.1 cannot reliably pass literal quotes/empty values with
    # native splatting. Apply the CRT quoting rules once, without shell evaluation.
    $quoted = [string[]] @($Arguments | ForEach-Object { ConvertTo-NativeArgument $_ })
    $start.Arguments = [string]::Join(' ', $quoted)
    $start.WorkingDirectory = (Get-Location).ProviderPath
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $false
    $start.RedirectStandardOutput = $Capture
    $start.RedirectStandardError = $Capture
    $start.EnvironmentVariables['NODE_TLS_REJECT_UNAUTHORIZED'] = '1'
    $start.EnvironmentVariables['PYTHON_MANAGER_AUTOMATIC_INSTALL'] = 'false'
    if ($Capture) {
        foreach ($key in @($start.EnvironmentVariables.Keys)) {
            $uri = $null
            $credentialUrl = [Uri]::TryCreate($start.EnvironmentVariables[$key], [UriKind]::Absolute, [ref] $uri) -and $uri.UserInfo
            if ($key -match 'PASSWORD|TOKEN|SECRET|CREDENTIAL|(^|_)KEY($|_)' -or
                $key -like 'LINKLET_*' -or $key -in $secretEnvironmentNames -or $credentialUrl -or
                $key -in @('PYTHONHOME', 'PYTHONPATH', 'NODE_OPTIONS', 'ESBUILD_BINARY_PATH')) {
                $start.EnvironmentVariables.Remove($key)
            }
        }
    }
    $child = New-Object System.Diagnostics.Process
    $child.StartInfo = $start
    try {
        $null = $child.Start()
        if ($Capture) {
            $output = $child.StandardOutput.ReadToEndAsync()
            $errors = $child.StandardError.ReadToEndAsync()
            if (-not $child.WaitForExit(1200000)) {
                $child.Kill()
                $child.WaitForExit()
                throw 'Child timeout'
            }
            return [PSCustomObject] @{ Code = $child.ExitCode; Output = $output.Result }
        }
        # No Start-Process, shell command string, or detached process. Python owns
        # service supervision and receives console signals in this foreground.
        $child.WaitForExit()
        return [PSCustomObject] @{ Code = $child.ExitCode; Output = '' }
    } finally {
        $child.Dispose()
    }
}

function Find-Executable {
    param([string] $Name)
    $found = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue
    if ($found) { return @($found)[0].Source }
    return $null
}

function Get-PythonInfo {
    param([string] $Executable, [string[]] $PrefixArguments = @())
    if (-not $Executable -or $Executable -like '*\Microsoft\WindowsApps\python*.exe') { return $null }
    try {
        $probe = 'import json,sys; print(json.dumps({"version":list(sys.version_info[:3]),"prefix":sys.prefix}))'
        $result = Invoke-ForegroundChild $Executable ([string[]] @($PrefixArguments + @('-I', '-B', '-c', $probe)))
        if ($result.Code -eq 0) { return ConvertFrom-Json $result.Output }
    } catch { }
    return $null
}

function Test-CurrentPython {
    param($Info)
    return $Info -and ($Info.version[0] -gt 3 -or ($Info.version[0] -eq 3 -and $Info.version[1] -ge 11))
}

function Find-Python {
    foreach ($name in @('python3', 'python', 'python3.11', 'python3.12')) {
        $candidate = Find-Executable $name
        if (Test-CurrentPython (Get-PythonInfo $candidate)) {
            return [PSCustomObject] @{ Executable = $candidate; Prefix = [string[]] @() }
        }
    }
    $candidate = Find-Executable 'py'
    foreach ($selector in @('-3', '-3.11')) {
        if (Test-CurrentPython (Get-PythonInfo $candidate @($selector))) {
            return [PSCustomObject] @{ Executable = $candidate; Prefix = [string[]] @($selector) }
        }
    }
    if ($env:LOCALAPPDATA) {
        $candidate = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
        if ((Test-Path -LiteralPath $candidate -PathType Leaf) -and (Test-CurrentPython (Get-PythonInfo $candidate))) {
            return [PSCustomObject] @{ Executable = $candidate; Prefix = [string[]] @() }
        }
    }
    return $null
}

function Show-BootstrapHelp {
    [Console]::WriteLine('Usage: launch.ps1 [launcher options]')
    [Console]::WriteLine('Python >=3.11 is required. --help never installs software.')
    [Console]::WriteLine('All options are forwarded unchanged to scripts/launch.py, including:')
    [Console]::WriteLine('  --host --server-port --dashboard-port --worker-port --environment')
    [Console]::WriteLine('  --wg --wg-backend --wg-endpoint --wg-port --api-only')
    [Console]::WriteLine('  --default-admin-email --default-admin-name --default-admin-password-env')
    [Console]::WriteLine('  --default-admin-password --enable-mfa --mfa-output --state-dir')
    [Console]::WriteLine('  --python --ignore-conda --upgrade-conda --yes')
    [Console]::WriteLine('  --no-install --no-system-install --check-only --setup-only')
}

try {
    $readOnly = $false
    $noSystemInstall = $false
    $helpRequested = $false
    $consented = $false
    $ignoreConda = $false
    $upgradeConda = $false
    $unknown = $false
    $pythonOverride = $null
    $valueFor = $null
    $valueOptions = @('--host', '--server-port', '--dashboard-port', '--worker-port', '--environment',
        '--public-host', '--public-url', '--worker-url', '--state-dir', '--database-url', '--organization-id',
        '--organization-name', '--default-admin-email', '--default-admin-name', '--default-admin-password',
        '--default-admin-password-env', '--default-admin-password-file', '--mfa-output', '--tls-cert', '--tls-key',
        '--api-ca', '--smtp-host', '--smtp-from', '--smtp-port', '--startup-timeout', '--wg-backend', '--wg-state-dir',
        '--wg-endpoint', '--wg-port', '--wg-listen-port', '--wg-interface', '--wg-server-address', '--wg-country-code',
        '--wg-forwarding-mode', '--wg-egress-interface')
    $plainOptions = @('--enable-mfa', '--self-signed', '--setup-only', '--api-only', '--open-browser', '--wg',
        '--enable-forwarding', '--wg-dry-run')
    foreach ($argument in $forwardArguments) {
        if ($valueFor) {
            if ($valueFor -eq 'python') { $pythonOverride = $argument }
            if ($valueFor -eq 'password-env') { $secretEnvironmentNames += $argument }
            $valueFor = $null
            continue
        }
        if ($argument -eq '--') { break }
        switch -Exact ($argument) {
            '-h' { $helpRequested = $true; $readOnly = $true; continue }
            '--help' { $helpRequested = $true; $readOnly = $true; continue }
            '--no-install' { $readOnly = $true; continue }
            '--no-system-install' { $noSystemInstall = $true; continue }
            '--check-only' { $readOnly = $true; continue }
            '--yes' { $consented = $true; continue }
            '--ignore-conda' { $ignoreConda = $true; continue }
            '--upgrade-conda' { $upgradeConda = $true; continue }
            '--python' { $valueFor = 'python'; continue }
        }
        if ($argument.StartsWith('--python=')) { $pythonOverride = $argument.Substring(9) }
        elseif ($argument.StartsWith('--default-admin-password-env=')) { $secretEnvironmentNames += $argument.Substring(29) }
        elseif ($argument -eq '--default-admin-password-env') { $valueFor = 'password-env' }
        elseif ($argument -in $valueOptions) { $valueFor = 'value' }
        elseif ($argument -notin $plainOptions -and $argument -notlike '--*=*' -and
                $argument -notin @('-h', '--help', '--no-install', '--no-system-install', '--check-only', '--yes',
                                  '--ignore-conda', '--upgrade-conda', '--python')) { $unknown = $true }
    }

    $selection = $null
    if ($env:CONDA_PREFIX -and -not $ignoreConda) {
        if (-not (Test-Path -LiteralPath (Join-Path $env:CONDA_PREFIX 'conda-meta') -PathType Container)) {
            if ($helpRequested) { Show-BootstrapHelp; exit 0 }
            [Console]::Error.WriteLine('CONDA_PREFIX is invalid. Activate the intended environment or explicitly use --ignore-conda.')
            exit 2
        }
        $candidate = $null
        foreach ($relative in @('python.exe', 'bin\python', 'Scripts\python.exe')) {
            $path = Join-Path $env:CONDA_PREFIX $relative
            if (Test-Path -LiteralPath $path -PathType Leaf) { $candidate = $path; break }
        }
        if ($pythonOverride) { $candidate = $pythonOverride }
        $info = Get-PythonInfo $candidate
        $expected = [IO.Path]::GetFullPath($env:CONDA_PREFIX).TrimEnd([char]92, [char]47)
        if (-not $info -or [IO.Path]::GetFullPath($info.prefix).TrimEnd([char]92, [char]47) -ne $expected) {
            if ($helpRequested) { Show-BootstrapHelp; exit 0 }
            [Console]::Error.WriteLine('Selected Python does not belong to CONDA_PREFIX. Repair/activate it or explicitly use --ignore-conda.')
            exit 2
        }
        if (-not (Test-CurrentPython $info)) {
            if ($helpRequested) { Show-BootstrapHelp; exit 0 }
            if ($readOnly -or -not $upgradeConda -or -not $consented) {
                [Console]::Error.WriteLine('Active Conda Python is older than 3.11. Upgrade requires explicit --upgrade-conda --yes; read-only modes never upgrade it.')
                exit 2
            }
            if ($unknown -or $valueFor) { throw 'Unvalidated arguments' }
            $conda = $env:CONDA_EXE
            if (-not $conda) { $conda = Find-Executable 'conda' }
            if (-not $conda) { throw 'Conda unavailable' }
            [Console]::Error.WriteLine('Upgrading only the explicitly selected active Conda Python with consent.')
            $result = Invoke-ForegroundChild $conda @('install', '--prefix', $env:CONDA_PREFIX, 'python=3.11', '--yes')
            if ($result.Code -ne 0 -or -not (Test-CurrentPython (Get-PythonInfo $candidate))) {
                [Console]::Error.WriteLine('The consented Conda upgrade did not provide Python >=3.11. No other environment will be substituted.')
                exit 2
            }
        }
        $selection = [PSCustomObject] @{ Executable = $candidate; Prefix = [string[]] @() }
    } elseif ($pythonOverride) {
        if (Test-CurrentPython (Get-PythonInfo $pythonOverride)) {
            $selection = [PSCustomObject] @{ Executable = $pythonOverride; Prefix = [string[]] @() }
        } elseif (-not $helpRequested) {
            [Console]::Error.WriteLine('--python must identify a working Python >=3.11 interpreter; it will not be silently replaced.')
            exit 2
        }
    } else {
        $selection = Find-Python
    }
    if (-not $selection) {
        if ($helpRequested) { Show-BootstrapHelp; exit 0 }
        if ($readOnly -or $noSystemInstall) {
            [Console]::Error.WriteLine('Python >=3.11 is missing. --no-install, --no-system-install, and --check-only never install it.')
            exit 2
        }
        if ($unknown -or $valueFor) { throw 'Unvalidated arguments' }
        if (-not $consented) {
            if ([Console]::IsInputRedirected) {
                [Console]::Error.WriteLine('Python >=3.11 is missing. Install it through the OS package manager or supply explicit --yes consent.')
                exit 2
            }
            $answer = Read-Host 'Install Python >=3.11 using official winget? [y/N]'
            if ($answer -notin @('y', 'Y', 'yes', 'YES')) { exit 2 }
        }
        $winget = Find-Executable 'winget'
        if (-not $winget) {
            [Console]::Error.WriteLine('Official winget is unavailable. Install Python >=3.11 through the OS package manager explicitly.')
            exit 2
        }
        $result = Invoke-ForegroundChild $winget @('install', '--id', 'Python.Python.3.11', '--exact', '--source', 'winget',
            '--scope', 'user', '--accept-source-agreements', '--accept-package-agreements', '--disable-interactivity')
        if ($result.Code -ne 0) {
            [Console]::Error.WriteLine('The consented official Python installation failed. Complete installation and reopen the shell.')
            exit 2
        }
        $selection = Find-Python
        if (-not $selection) {
            [Console]::Error.WriteLine('Python >=3.11 is still unavailable. Reopen the shell or use --python; installation will not be repeated.')
            exit 2
        }
    }
    $launcher = Join-Path $rootDirectory 'scripts\launch.py'
    $result = Invoke-ForegroundChild $selection.Executable ([string[]] @($selection.Prefix + @('-B', $launcher) + $forwardArguments)) $false
    exit $result.Code
} catch {
    # Never print exceptions: native failures can include command lines/passwords.
    [Console]::Error.WriteLine('Launcher interpreter/bootstrap failed. Check Python >=3.11, explicit install consent, and interpreter permissions; no argument values were logged.')
    exit 2
}
