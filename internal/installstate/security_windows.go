package installstate

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"golang.org/x/sys/windows"
)

// TrustSudoUserForRun is a no-op on Windows; run-specific owner trust applies
// only to Unix sudo installations.
func TrustSudoUserForRun()                         {}
func preserveRunOwner(*os.File, os.FileInfo) error { return nil }

func isReparse(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && st.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
func trustedSystemAlias(string, os.FileInfo) bool { return false }
func trustedSIDs() ([]*windows.SID, error) {
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return nil, e
	}
	a, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	s, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	t, _ := windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
	return []*windows.SID{u.User.Sid, a, s, t}, nil
}
func trusted(sid *windows.SID, all []*windows.SID) bool {
	if sid == nil || !sid.IsValid() {
		return false
	}
	for _, s := range all {
		if s != nil && sid.Equals(s) {
			return true
		}
	}
	return false
}
func checkACL(path string, private, directory bool) error {
	return checkACLWithPolicy(path, private, directory, false)
}
func checkACLWithPolicy(path string, private, directory, allowInsecureDirectory bool) error {
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return diagnostic.WithResource(
			errors.New("installation security descriptor unavailable (re-run with --debug to see the path)"),
			path,
			e.Error(),
		)
	}
	all, e := trustedSIDs()
	if e != nil {
		return e
	}
	owner, _, e := sd.Owner()
	if e != nil || !trusted(owner, all) {
		return diagnostic.WithResource(
			errors.New("installation resource has an untrusted Windows owner (expected current user, SYSTEM, or Administrators; re-run with --debug to see the path)"),
			path,
			"",
		)
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil {
		return diagnostic.WithResource(
			errors.New("installation resource requires a restrictive Windows ACL (re-run with --debug to see the path)"),
			path,
			"",
		)
	}

	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &a) != nil {
			return diagnostic.WithResource(
				errors.New("cannot inspect installation Windows ACL (re-run with --debug to see the path)"),
				path,
				"",
			)
		}
		if a.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || a.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if a.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return diagnostic.WithResource(
				errors.New("unsupported installation Windows ACL entry (re-run with --debug to see the path)"),
				path,
				fmt.Sprintf("ace_type=%d", a.Header.AceType),
			)
		}
		if trusted((*windows.SID)(unsafe.Pointer(&a.SidStart)), all) {
			continue
		}
		if allowInsecureDirectory && directory && !private {
			continue
		}
		if !allowedUntrustedAccess(uint32(a.Mask), path, directory, private) {
			return diagnostic.WithResource(
				errors.New("installation resource grants unsafe Windows access outside current user, SYSTEM, and Administrators (re-run with --debug to see the path)"),
				path,
				fmt.Sprintf("mask=0x%x", a.Mask),
			)
		}
	}
	return nil
}
func allowedUntrustedAccess(mask uint32, path string, directory, private bool) bool {
	const readOnly = windows.GENERIC_READ | windows.GENERIC_EXECUTE | windows.READ_CONTROL | windows.SYNCHRONIZE | windows.FILE_READ_DATA | windows.FILE_READ_ATTRIBUTES | windows.FILE_READ_EA | windows.FILE_EXECUTE
	allowed := uint32(readOnly)
	clean := filepath.Clean(path)
	// Standard shared system roots grant child creation and root metadata writes,
	// but must never grant deletion of protected children or ACL/owner changes.
	programData := filepath.Clean(os.Getenv("ProgramData"))
	applicationRoot := filepath.Join(programData, "Peerimeter")
	if directory && !private && (filepath.Dir(clean) == clean || strings.EqualFold(clean, programData) || strings.EqualFold(clean, applicationRoot)) {
		allowed |= windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES
	}
	return mask == 0 || !private && mask & ^allowed == 0
}

func checkTrust(path string, info os.FileInfo, directory bool) error {
	return checkTrustWithPolicy(path, info, directory, false)
}
func checkAncestorDirectoryTrust(path string, info os.FileInfo) error {
	return checkTrustWithPolicy(path, info, true, false)
}
func checkTrustWithPolicy(path string, info os.FileInfo, directory, allowInsecureDirectory bool) error {
	if !directory {
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return err
		}
		h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return err
		}
		var metadata windows.ByHandleFileInformation
		err = windows.GetFileInformationByHandle(h, &metadata)
		windows.CloseHandle(h)
		if err != nil || metadata.NumberOfLinks != 1 || metadata.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
			return diagnostic.WithResource(
				errors.New("installation files must not have hard links or reparse points (re-run with --debug to see the path)"),
				path,
				"",
			)
		}
	}
	if allowInsecureDirectory && directory {
		return checkACLWithPolicy(path, false, directory, true)
	}
	return checkACL(path, false, directory)
}
func checkPrivate(path string, info os.FileInfo) error { return checkACL(path, true, false) }
func protect(path string) error {
	sd, owner, e := privateSecurityDescriptor()
	if e != nil {
		return e
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	flags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if owner != nil {
		flags |= windows.OWNER_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, flags, owner, nil, acl, nil)
}
func privateSecurityDescriptor() (*windows.SECURITY_DESCRIPTOR, *windows.SID, error) {
	all, e := trustedSIDs()
	if e != nil {
		return nil, nil, e
	}
	who := all[0]
	owner := (*windows.SID)(nil)
	if windows.GetCurrentProcessToken().IsElevated() {
		who = all[1]
		owner = who
	}
	sd, e := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + who.String() + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if e != nil {
		return nil, nil, e
	}
	return sd, owner, nil
}
func protectCreatedTemp(path string) error { return protect(path) }
func CreatePrivateTempDir(parent, prefix string) (string, error) {
	sd, _, err := privateSecurityDescriptor()
	if err != nil {
		return "", err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	for attempt := 0; attempt < 10; attempt++ {
		var suffix [12]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return "", err
		}
		path := filepath.Join(parent, prefix+hex.EncodeToString(suffix[:]))
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return "", err
		}
		if err := windows.CreateDirectory(name, &attrs); err == nil {
			return path, nil
		} else if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return "", err
		}
	}
	return "", errors.New("could not create a unique protected temporary directory")
}
func renamePrivateFile(source, target string) error {
	from, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
func syncInventoryDirectory(string) error { return nil }
func lockInventory(path string) (*os.File, error) {
	existed := false
	if info, err := os.Lstat(path); err == nil {
		existed = true
		if err := CheckFile(path); err != nil {
			return nil, err
		}
		if err := checkPrivate(path, info); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	name, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return nil, e
	}
	h, e := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(h), "installation-lock")
	info, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, e
	}
	if !info.Mode().IsRegular() || isReparse(info) {
		f.Close()
		return nil, diagnostic.WithResource(
			errors.New("installation lock must not be a reparse point (re-run with --debug to see the path)"),
			path,
			"",
		)
	}
	if !existed {
		if e := protect(path); e != nil {
			f.Close()
			return nil, e
		}
	}
	var o windows.Overlapped
	if lockErr := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &o); lockErr != nil {
		f.Close()
		if errors.Is(lockErr, windows.ERROR_LOCK_VIOLATION) {
			return nil, fmt.Errorf("%w: another installation inventory operation is running", ErrLockBusy)
		}
		return nil, fmt.Errorf("lock installation inventory: %w", lockErr)
	}
	return f, nil
}
