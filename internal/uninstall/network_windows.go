package uninstall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/peerimeter/peerimeter-agent/internal/helperprocess"
	"github.com/peerimeter/peerimeter-agent/internal/hostfile"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"golang.org/x/sys/windows"
)

var removePeerimeterHostsEntries = hostfile.RemoveAllAt

// WireGuardNT adapters created by this process are handle-scoped; stopping the
// service and obtaining its persistent lock establishes that tunnel cleanup has
// completed. Never remove another program's adapter by a cosmetic name, and do
// not call WireGuardDeleteDriver: the installed system driver can be shared.
func cleanupOwnedNetwork(ctx context.Context, _ installstate.Profile, hostsFilePath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return removePeerimeterHostsEntries(hostsFilePath)
}

func setHandleSecurityDescriptor(file *os.File, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	owner, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, acl, nil)
}

func setSecurityDescriptor(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	owner, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, acl, nil)
}

func protectHelperDirectory(path string) error {
	return setSecurityDescriptor(path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

func receiptSDDL() string {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tokenUser == nil || tokenUser.User.Sid == nil {
		return "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	}
	// Grant the invoking user read and delete rights only; the parent
	// directory remains administrator-only so the file cannot be replaced.
	return "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRSD;;;" + tokenUser.User.Sid.String() + ")"
}

func trustedOutputDir(fallback string) string {
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	sysTemp := filepath.Join(systemRoot, "Temp")
	if err := installstate.CheckDirectory(sysTemp); err == nil {
		return sysTemp
	}
	return fallback
}

func createProtectedOutputFile(path string, data []byte, sddl string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		name,
		windows.GENERIC_WRITE|windows.WRITE_DAC|windows.WRITE_OWNER,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	if err := setHandleSecurityDescriptor(file, sddl); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if len(data) > 0 {
		if _, err := file.Write(data); err != nil {
			_ = file.Close()
			_ = os.Remove(path)
			return nil, err
		}
	}
	return file, nil
}

func removeIfEmpty(file *os.File, path string) bool {
	if file != nil {
		if info, err := file.Stat(); err != nil || info.Size() != 0 {
			return false
		}
	} else if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		return false
	}
	return os.Remove(path) == nil
}
func scheduleRemoval(plan removalPlan) (string, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return "", errors.New("full Windows uninstall requires an elevated administrator terminal")
	}
	// Keep deferred code and diagnostics beneath the already-validated
	// installation parent, outside the tree being removed. A private child ACL
	// alone cannot protect a helper beneath a hostile TEMP ancestor.
	helperParent := filepath.Dir(plan.InstallDir)
	if err := installstate.CheckDirectory(helperParent); err != nil {
		return "", err
	}
	work, err := os.MkdirTemp(helperParent, ".peerimeter-uninstall-")
	if err != nil {
		return "", err
	}
	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(work)
		}
	}()
	if err := protectHelperDirectory(work); err != nil {
		return "", err
	}
	outputBase := filepath.Join(trustedOutputDir(helperParent), filepath.Base(work))
	outputSDDL := receiptSDDL()
	plan.ResultFile = outputBase + ".result.json"
	pending, _ := json.Marshal(report{State: "pending", Message: "Waiting for the initiating agent process to exit."})
	receiptFile, err := createProtectedOutputFile(plan.ResultFile, append(pending, '\n'), outputSDDL)
	if err != nil {
		return "", err
	}
	_ = receiptFile.Close()
	planPath := filepath.Join(work, "plan.json")
	scriptPath := filepath.Join(work, "remove.ps1")
	data, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(planPath, data, 0600); err != nil {
		return "", err
	}
	if err := os.WriteFile(scriptPath, []byte(windowsRemovalScript), 0600); err != nil {
		return "", err
	}
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	cmd := exec.Command(filepath.Join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath, "-Plan", planPath, "-Receipt", plan.ResultFile)
	// The caller may have been started from inside InstallDir. Windows keeps
	// the current directory open, which prevents the deferred helper from
	// removing that directory after the caller exits.
	cmd.Dir = helperParent
	cmd.SysProcAttr = helperProcessAttributes()
	logPath := outputBase + ".helper.log"
	logFile, err := createProtectedOutputFile(logPath, nil, outputSDDL)
	if err != nil {
		_ = os.Remove(plan.ResultFile)
		return "", err
	}
	defer func() {
		if !success {
			removeIfEmpty(logFile, logPath)
		}
		_ = logFile.Close()
	}()
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return "", err
	}
	// Confirm PowerShell parsed/initialized while the parent still owns all
	// removal guards. The helper cannot delete installation data before parent
	// exit, so terminating an uninitialized child leaves managed data untouched.
	// Starting Windows PowerShell can take longer on cold or busy Windows hosts.
	// The helper cannot remove managed files until the parent exits.
	if !helperprocess.WaitUntilReady(cmd, plan.ResultFile) {
		remaining := []string{}
		for _, f := range plan.Files {
			if _, e := os.Lstat(f.Path); e == nil {
				remaining = append(remaining, f.Path)
			}
		}
		for _, path := range []string{plan.Inventory, plan.Lock, plan.DataLock} {
			if path == "" {
				continue
			}
			if _, e := os.Lstat(path); e == nil {
				remaining = append(remaining, path)
			}
		}
		failed, _ := json.Marshal(report{State: "failed", Remaining: remaining, Message: "Removal helper could not initialize; managed files were preserved. Inspect the sibling .helper.log for the cause."})
		_ = os.WriteFile(plan.ResultFile, append(failed, '\n'), 0600)
		if removeIfEmpty(logFile, logPath) {
			return "", fmt.Errorf("Windows removal helper could not initialize; installation remains incomplete; inspect %s", plan.ResultFile)
		}
		return "", fmt.Errorf("Windows removal helper could not initialize; installation remains incomplete; inspect %s and %s", plan.ResultFile, logPath)
	}
	// No inherited output pipes tie the helper to the invoking shell.
	_ = cmd.Process.Release()
	removeIfEmpty(logFile, logPath)
	success = true
	return plan.ResultFile, nil
}

const windowsRemovalScript = `param([Parameter(Mandatory=$true)][string]$Plan,[Parameter(Mandatory=$true)][string]$Receipt)
$ErrorActionPreference = 'Stop'
trap {
    try { [IO.File]::WriteAllText($Receipt,(@{state='failed';remaining=@($Plan);message=$_.Exception.Message} | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false)) } catch {}
    exit 1
}
$p = Get-Content -LiteralPath $Plan -Raw | ConvertFrom-Json
$work = Split-Path -Parent $Plan
$handles = [Collections.Generic.List[IO.FileStream]]::new()
$removed = [Collections.Generic.List[string]]::new()
$refused = [Collections.Generic.List[string]]::new()
$state = 'failed'; $message = ''; $remaining = @()
$watch = [Diagnostics.Stopwatch]::StartNew()
function Exists([string]$Path) { return [IO.File]::Exists($Path) -or [IO.Directory]::Exists($Path) }
function Add-RefusedPath([string]$Path) { if (-not $refused.Contains($Path)) { $refused.Add($Path) } }
function No-Reparse([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'An owned resource became a reparse point' }
}
function Remove-Leaf([string]$Path) {
    while (Exists $Path) {
        No-Reparse $Path
        if (Test-Path -LiteralPath $Path -PathType Container) { throw 'An owned file became a directory' }
        try { Remove-Item -LiteralPath $Path -Force; $removed.Add($Path); return } catch {
            if ($watch.Elapsed.TotalSeconds -ge 45) { throw }
            Start-Sleep -Milliseconds 200
        }
    }
}
function Is-ApprovedPurgePath([string]$Root,[string]$Candidate) {
    foreach ($preserved in @($p.purge_preserve)) {
        if ([String]::Equals([string]$preserved,$Candidate,[StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    $property = @($p.purge_contents.PSObject.Properties | Where-Object { [String]::Equals($_.Name,$Root,[StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1)
    if ($property.Count -eq 0) { return $false }
    foreach ($approved in @($property[0].Value)) {
        if ([String]::Equals([string]$approved,$Candidate,[StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
function Purge-Directory([string]$Path,[bool]$Top,[string]$Root) {
    if (-not (Exists $Path)) { return }
    No-Reparse $Path
    foreach ($item in Get-ChildItem -LiteralPath $Path -Force) {
        $scheduledMarker = @($p.files | Where-Object { $_.marker -and $_.path -ieq $item.FullName }).Count -gt 0
        $scheduledPreserve = @($p.purge_preserve | Where-Object { $_ -ieq $item.FullName }).Count -gt 0
        if (($Top -and $scheduledMarker) -or $scheduledPreserve) { continue }
        if (-not (Is-ApprovedPurgePath $Root $item.FullName)) { Add-RefusedPath $item.FullName; continue }
        No-Reparse $item.FullName
        if ($item.PSIsContainer) {
            Purge-Directory $item.FullName $false $Root
            if (@(Get-ChildItem -LiteralPath $item.FullName -Force).Count -eq 0) {
                Remove-Item -LiteralPath $item.FullName -Force
                $removed.Add($item.FullName)
            }
        } else {
            Remove-Item -LiteralPath $item.FullName -Force
            $removed.Add($item.FullName)
        }
    }
}
function Find-UnapprovedPurgePaths([string]$Path,[string]$Root) {
    if (-not (Exists $Path)) { return }
    foreach ($item in Get-ChildItem -LiteralPath $Path -Force) {
        if (-not (Is-ApprovedPurgePath $Root $item.FullName)) { Add-RefusedPath $item.FullName; continue }
        if ($item.PSIsContainer) { Find-UnapprovedPurgePaths $item.FullName $Root }
    }
}
function File-SHA256([string]$Path) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($Path)
    try { return [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
    finally { $stream.Dispose(); $algorithm.Dispose() }
}
function Remove-MachinePath([string]$Directory) {
    $mutex = [Threading.Mutex]::new($false,'Global\PeerimeterAgentMachinePath')
    $acquired = $false
    try {
        try { $acquired = $mutex.WaitOne(30000) } catch [Threading.AbandonedMutexException] { $acquired = $true }
        if (-not $acquired) { throw 'Timed out waiting to update the machine PATH' }
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment',$true)
        if (-not $key) { throw 'Could not open the machine environment registry key' }
        $changed = $false
        try {
            $old = [string]$key.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $parts = @($old -split ';' | Where-Object { -not [string]::Equals($_.TrimEnd('\'),$Directory.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase) })
            $next = $parts -join ';'
            if ($next -ne $old) { $key.SetValue('Path',$next,$key.GetValueKind('Path')); $changed = $true }
        } finally { $key.Dispose() }
        if ($changed) {
            if (-not ('PeerimeterEnvironmentNotifier' -as [type])) {
                Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class PeerimeterEnvironmentNotifier { [DllImport("user32.dll", CharSet=CharSet.Auto, SetLastError=true)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, IntPtr wParam, string lParam, uint flags, uint timeout, out IntPtr result); }'
            }
            $result = [IntPtr]::Zero
            [PeerimeterEnvironmentNotifier]::SendMessageTimeout([IntPtr]0xffff,0x001A,[IntPtr]::Zero,'Environment',0x0002,5000,[ref]$result) | Out-Null
        }
    } finally { if ($acquired) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
}
function Lock-Existing([string]$Path) {
    if (-not [IO.File]::Exists($Path)) { return }
    No-Reparse $Path
    $f = [IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try { $f.Lock(0,1) } catch { $f.Dispose(); throw 'A manager or installer is still using the recorded resources' }
    $handles.Add($f)
}
try {
    [IO.File]::WriteAllText($Receipt,(@{state='pending';helper_ready=$true;remaining=@()} | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
    $parent = Get-Process -Id $p.parent_pid -ErrorAction SilentlyContinue
    if ($parent -and -not $parent.WaitForExit(30000)) { throw 'Initiating agent did not exit within 30 seconds; files preserved' }
    Lock-Existing $p.update_lock
    Lock-Existing $p.lock
    if ($p.data_lock) { Lock-Existing $p.data_lock }
    foreach ($profile in $p.profiles) {
        if (Test-Path -LiteralPath $profile.state_dir) {
            No-Reparse $profile.state_dir
            $markerPath = Join-Path $profile.state_dir '.profile'
            if (Test-Path -LiteralPath $markerPath) {
                No-Reparse $markerPath
                $marker = Get-Content -LiteralPath $markerPath -Raw | ConvertFrom-Json
                if ($marker.installation_id -ne $p.installation_id -or $marker.profile_id -ne $profile.id) { throw 'Profile ownership changed before deferred removal' }
            }
            Lock-Existing (Join-Path $profile.state_dir 'agent.lock')
        }
    }
    # Recheck all immutable program hashes before deleting any installation data.
    foreach ($f in $p.files) {
        if (Exists $f.path) {
            No-Reparse $f.path
            if ($f.sha256 -and (File-SHA256 $f.path) -ne $f.sha256) { throw 'Inventoried program changed before deferred removal' }
        }
    }
    # Preserve the inventory and references if machine PATH cannot be updated.
    Remove-MachinePath $p.install_dir
    foreach ($f in $p.files) {
        if ($f.marker -or [IO.Path]::GetFileName($f.path) -eq 'agent.lock') { continue }
        Remove-Leaf $f.path
    }
    # Delete the coordination names while their exclusive ranges remain held.
    # FILE_SHARE_DELETE makes deletion pending, so new openers cannot replace a
    # live manager's lock between guard release and unlink.
    foreach ($f in $p.files) { if ([IO.Path]::GetFileName($f.path) -eq 'agent.lock') { Remove-Leaf $f.path } }
    foreach ($dir in $p.purge_directories) {
        Purge-Directory $dir $true $dir
        Find-UnapprovedPurgePaths $dir $dir
    }
    if ($refused.Count -ne 0) { throw 'Purge contents changed after confirmation; refused paths remain.' }
    foreach ($f in $p.files) { if ($f.marker) { Remove-Leaf $f.path } }
    Remove-Leaf $p.lock
    if ($p.data_lock) { Remove-Leaf $p.data_lock }
    Remove-Leaf $p.inventory
    if ($p.update_lock) { Remove-Leaf $p.update_lock }
    foreach ($h in $handles) { $h.Dispose() }; $handles.Clear()
    foreach ($dir in $p.directories) {
        if (Test-Path -LiteralPath $dir) {
            No-Reparse $dir
            if (@(Get-ChildItem -LiteralPath $dir -Force).Count -eq 0) { Remove-Item -LiteralPath $dir -Force }
        }
    }
    $state = 'removed'
} catch { $message = $_.Exception.Message }
finally {
    foreach ($h in $handles) { $h.Dispose() }
    foreach ($f in $p.files) { if (Exists $f.path) { $remaining += $f.path } }
    foreach ($f in @($p.inventory,$p.lock,$p.data_lock,$p.update_lock)) { if ($f -and (Exists $f)) { $remaining += $f } }
    try { Remove-Item -LiteralPath $Plan -Force; Remove-Item -LiteralPath $PSCommandPath -Force; Remove-Item -LiteralPath $work -Force } catch {
        $state = 'failed'; $remaining += $work; $message += ' Temporary helper cleanup was incomplete.'
    }
    if ($remaining.Count -ne 0) { $state = 'failed' }
    $removed.Sort()
    $result = @{state=$state;paths=@($removed.ToArray());remaining=@($remaining);refused=@($refused.ToArray());message=$message} | ConvertTo-Json -Depth 6
    [IO.File]::WriteAllText($p.result_file,$result,[Text.UTF8Encoding]::new($false))
}
`
