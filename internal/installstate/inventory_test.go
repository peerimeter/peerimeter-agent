package installstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
)

func TestPrivateFileDisappearedDuringInspection(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".runtime")
	wrappedENOENT := fmt.Errorf("cannot verify extended permissions: %w", syscall.ENOENT)
	if !privateFileDisappeared(path, wrappedENOENT) {
		t.Fatal("wrapped ENOENT after the inspected file disappeared should be retried")
	}
	if privateFileDisappeared(path, &os.PathError{Op: "lstat", Path: path, Err: syscall.ENOENT}) {
		t.Fatal("an initial Lstat miss must remain a not-exist result")
	}
	if err := os.WriteFile(path, []byte("marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if privateFileDisappeared(path, wrappedENOENT) {
		t.Fatal("must not retry when the inspected path exists again")
	}
	if privateFileDisappeared(path, errors.New("unrelated inspection failure")) {
		t.Fatal("must not retry unrelated inspection failures")
	}
}

func TestCheckDirectoryRejectsWritableAncestor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode-bit trust check")
	}
	parent := filepath.Join(t.TempDir(), "writable-parent")
	child := filepath.Join(parent, "trusted-child")
	if err := os.MkdirAll(child, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0707); err != nil {
		t.Fatal(err)
	}
	t.Setenv(AllowInsecureDirsEnv, "false")
	err := CheckDirectory(child)
	if err == nil {
		t.Fatal("trusted child directory accepted an attacker-writable ancestor")
	}
	res, detail, ok := diagnostic.Resource(err)
	canonicalParent, canonicalErr := Canonical(parent)
	if canonicalErr != nil {
		t.Fatal(canonicalErr)
	}
	if !ok || res != canonicalParent || detail == "" {
		t.Fatalf("diagnostic.Resource(err) = (%q, %q, %v), want (%q, non-empty, true)", res, detail, ok, canonicalParent)
	}
	t.Setenv(AllowInsecureDirsEnv, "1")
	if err := CheckDirectory(child); err != nil {
		t.Fatalf("CheckDirectory() with %s=1 failed: %v", AllowInsecureDirsEnv, err)
	}
}

func TestCheckFileAllowsOnlyLocalPmaSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses a pma.cmd wrapper")
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "peerimeter-agent")
	if err := os.WriteFile(binary, []byte("agent"), 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "pma")
	if err := os.Symlink("peerimeter-agent", alias); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(alias); err != nil {
		t.Fatalf("valid pma symlink rejected: %v", err)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", alias); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(alias); err == nil {
		t.Fatal("pma symlink to an unrelated file accepted")
	}
}

func TestCreatePrivateTempDirProtectsChildren(t *testing.T) {
	parent := t.TempDir()
	dir, err := CreatePrivateTempDir(parent, ".private-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := CheckDirectory(dir); err != nil {
		t.Fatalf("private temporary directory failed trust check: %v", err)
	}
	file := filepath.Join(dir, "child")
	if err := os.WriteFile(file, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(file); err != nil {
		t.Fatalf("private child inherited an unsafe ACL: %v", err)
	}
}

func fixtureInstall(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "installed agent")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range ProgramNames() {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("public fixture program "+name), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := Register(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRegisterRejectsStaleReferenceWithoutReplacingInventory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "program")
	docDir := filepath.Join(root, "documentation")
	dataDir := filepath.Join(root, "data")
	lockDir := filepath.Join(root, "locks")
	for _, path := range []string{dir, docDir, dataDir, lockDir} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range ProgramNames() {
		resourceDir, mode := dir, os.FileMode(0755)
		if name == "peerimeter-agent.NOTICES.txt" {
			resourceDir, mode = docDir, 0644
		}
		if err := os.WriteFile(filepath.Join(resourceDir, name), []byte("fixture "+name), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := RegisterWithDirectories(dir, docDir, dataDir, lockDir, false); err != nil {
		t.Fatal(err)
	}
	before, _, err := readInventory(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := json.Marshal(installReference{DataDir: filepath.Join(root, "missing-data")})
	if err != nil {
		t.Fatal(err)
	}
	if err := WritePrivate(filepath.Join(dir, ReferenceFilename), ref); err != nil {
		t.Fatal(err)
	}

	if err := RegisterWithDirectories(dir, docDir, dataDir, lockDir, false); err == nil {
		t.Fatal("registration accepted a reference to a missing inventory")
	}
	after, _, err := readInventory(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("registration replaced the existing inventory after finding a stale reference")
	}
}

func TestLoadRejectsInventoryWithoutCommandAlias(t *testing.T) {
	dir := fixtureInstall(t)
	inv, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	aliasPath := filepath.Join(dir, commandAliasName())
	if err := os.Remove(aliasPath); err != nil {
		t.Fatal(err)
	}
	legacyFiles := inv.Files[:0]
	for _, file := range inv.Files {
		if file.Name != commandAliasName() {
			legacyFiles = append(legacyFiles, file)
		}
	}
	inv.Files = legacyFiles
	if err := save(inv); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("inventory without its current command alias was accepted")
	}
}

func TestLoadRejectsLegacyAliasInPlaceOfRequiredWindowsProgram(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows legacy alias validation")
	}
	dir := fixtureInstall(t)
	inv, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	legacyAlias := File{Name: "pma.exe", Dir: dir}
	remainingFiles := make([]File, 0, len(inv.Files))
	for _, file := range inv.Files {
		if file.Name == "pma.cmd" {
			legacyAlias.SHA256 = file.SHA256
		}
		if file.Name != "peerimeter-agent.exe" {
			remainingFiles = append(remainingFiles, file)
		}
	}
	inv.Files = append(remainingFiles, legacyAlias)
	if err := save(inv); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("inventory missing the primary executable was accepted")
	}
}

func fixtureProfile(t *testing.T) Profile {
	t.Helper()
	root := t.TempDir()
	p := Profile{ConfigDir: filepath.Join(root, "configuration"), StateDir: filepath.Join(root, "persistent state"), RuntimeDir: filepath.Join(root, "runtime")}
	for _, d := range []string{p.ConfigDir, p.StateDir, p.RuntimeDir} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return p
}
func TestInventoryUpgradeAndProfileMerge(t *testing.T) {
	dir := fixtureInstall(t)
	initial, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := fixtureProfile(t)
	foreground := p
	foreground.ConfigDir = ""
	if err := RegisterProfile(dir, foreground); err != nil {
		t.Fatal(err)
	}
	p.Service = true
	if err := RegisterProfile(dir, p); err != nil {
		t.Fatal(err)
	}
	if err := RegisterProfile(dir, foreground); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ProgramNames()[0]), []byte("verified next package"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := Register(dir); err != nil {
		t.Fatal(err)
	}
	after, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	canonicalConfig, _ := Canonical(p.ConfigDir)
	if after.ID != initial.ID || len(after.Profiles) != 1 || after.Profiles[0].ConfigDir != canonicalConfig || !after.Profiles[0].Service {
		t.Fatal("upgrade or foreground registration lost installation/profile ownership")
	}
	if err := VerifyProfile(after, after.Profiles[0]); err != nil {
		t.Fatal(err)
	}
}

func TestRegistrationUpgradePreservesStoredInsecureDirectoryPolicy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode-bit trust check")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "install")
	docDir := filepath.Join(root, "docs")
	dataDir := filepath.Join(root, "state")
	lockDir := filepath.Join(root, "locks")
	for _, path := range []string{dir, docDir, dataDir, lockDir} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range ProgramNames() {
		resourceDir, mode := dir, os.FileMode(0755)
		if name == "peerimeter-agent.NOTICES.txt" {
			resourceDir, mode = docDir, 0644
		}
		if err := os.WriteFile(filepath.Join(resourceDir, name), []byte("public fixture program "+name), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := RegisterWithDirectories(dir, docDir, dataDir, lockDir, false); err != nil {
		t.Fatal(err)
	}
	inv, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	inv.AllowInsecureInstallDir = true
	if err := save(inv); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, docDir, dataDir, lockDir} {
		if err := os.Chmod(path, 0770); err != nil {
			t.Fatal(err)
		}
	}

	if err := RegisterWithDirectories(dir, docDir, dataDir, lockDir, false); err != nil {
		t.Fatalf("upgrade rejected directories allowed by stored policy: %v", err)
	}
	upgraded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !upgraded.AllowInsecureInstallDir {
		t.Fatal("upgrade lost the stored insecure-directory policy")
	}
}

func TestUpdateProgramHashesPreservesProfileAndDirectories(t *testing.T) {
	dir := fixtureInstall(t)
	p := fixtureProfile(t)
	p.Service = true
	if err := RegisterProfile(dir, p); err != nil {
		t.Fatal(err)
	}
	before, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	hashes := make(map[string]string, len(before.Files))
	for _, f := range before.Files {
		hashes[f.Name] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	}
	if err := UpdateProgramHashesLocked(before, hashes); err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if before.ID != after.ID || before.InstallDir != after.InstallDir || before.DataDir != after.DataDir || before.DocDir != after.DocDir || before.LockDir != after.LockDir || len(before.Profiles) != len(after.Profiles) || before.Profiles[0] != after.Profiles[0] {
		t.Fatal("program hash update changed installation identity, directories or profile")
	}
	for _, f := range after.Files {
		if f.SHA256 != hashes[f.Name] {
			t.Fatalf("hash for %s was not updated", f.Name)
		}
	}
}
func TestForeignProfileAndChangedLayoutRefused(t *testing.T) {
	first, second := fixtureInstall(t), fixtureInstall(t)
	p := fixtureProfile(t)
	if err := RegisterProfile(first, p); err != nil {
		t.Fatal(err)
	}
	if err := RegisterProfile(second, p); err == nil {
		t.Fatal("another installation took over persistent profile")
	}
	p.RuntimeDir = filepath.Join(t.TempDir(), "new runtime")
	if err := os.Mkdir(p.RuntimeDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := RegisterProfile(first, p); err == nil {
		t.Fatal("implicit runtime migration accepted")
	}
}
func TestSourceBuildRegistrationDoesNotCreateInventory(t *testing.T) {
	dir := t.TempDir()
	p := fixtureProfile(t)
	if err := RegisterProfile(dir, p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, Filename)); !os.IsNotExist(err) {
		t.Fatal("source build registration created inventory")
	}
	if _, err := os.Lstat(filepath.Join(p.StateDir, MarkerFilename)); !os.IsNotExist(err) {
		t.Fatal("source build registration claimed unrelated state")
	}
}

func TestStartupLeaseAndRemovalGate(t *testing.T) {
	dir := fixtureInstall(t)
	p := fixtureProfile(t)
	if err := RegisterProfile(dir, p); err != nil {
		t.Fatal(err)
	}
	startup, err := CaptureStartup(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer startup.Close()
	if other, err := Lock(dir); err == nil {
		other.Close()
		t.Fatal("startup lease did not exclude removal before state acquisition")
	}
	if err := startup.Check(); err != nil {
		t.Fatal(err)
	}
	if err := startup.Close(); err != nil {
		t.Fatal(err)
	}
	inv, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkRemoving(inv); err != nil {
		t.Fatal(err)
	}
	lock.Close()
	if err := startup.Check(); err == nil {
		t.Fatal("captured installed process ignored durable removal gate")
	}
	if err := RegisterProfile(dir, p); err == nil {
		t.Fatal("new runtime registered during full removal")
	}
	if _, err := CaptureStartup(dir); err == nil {
		t.Fatal("new startup acquired a removal-gated installation")
	}
	if err := os.Remove(filepath.Join(dir, Filename)); err != nil {
		t.Fatal(err)
	}
	if err := startup.Check(); err == nil {
		t.Fatal("already-loaded installed process fell back to source mode after inventory deletion")
	}
}

func TestStartupRegistrationRetriesTransientInventoryLock(t *testing.T) {
	dir := fixtureInstall(t)
	p := fixtureProfile(t)
	if err := RegisterProfile(dir, p); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct {
		name string
		run  func() error
	}{
		{name: "capture startup", run: func() error {
			startup, err := CaptureStartup(dir)
			if err == nil {
				return startup.Close()
			}
			return err
		}},
		{name: "register runtime", run: func() error { return RegisterProfile(dir, p) }},
	} {
		t.Run(operation.name, func(t *testing.T) {
			lock, err := Lock(dir)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				time.Sleep(100 * time.Millisecond)
				_ = lock.Close()
				close(done)
			}()
			if err := operation.run(); err != nil {
				t.Fatalf("startup operation failed during transient inventory contention: %v", err)
			}
			<-done
		})
	}
}
func TestRuntimeClaimCannotTakeAnotherProfile(t *testing.T) {
	a, b := fixtureInstall(t), fixtureInstall(t)
	pa, pb := fixtureProfile(t), fixtureProfile(t)
	pb.RuntimeDir = pa.RuntimeDir
	if err := RegisterProfile(a, pa); err != nil {
		t.Fatal(err)
	}
	pa.ClaimRuntime = true
	if err := RegisterProfile(a, pa); err != nil {
		t.Fatal(err)
	}
	if err := RegisterProfile(b, pb); err != nil {
		t.Fatal(err)
	}
	pb.ClaimRuntime = true
	if err := RegisterProfile(b, pb); err == nil {
		t.Fatal("another profile took over the runtime marker")
	}
	ia, _ := Load(a)
	ib, _ := Load(b)
	if owned, e := VerifyRuntime(ia, ia.Profiles[0]); e != nil || !owned {
		t.Fatal("first profile lost runtime ownership")
	}
	if owned, e := VerifyRuntime(ib, ib.Profiles[0]); e != nil || owned {
		t.Fatal("planned second profile claimed the first runtime")
	}
	if ib.Profiles[0].RuntimeOwned {
		t.Fatal("failed runtime claim was persisted as owned")
	}
}

func TestUnregisteredSourceCannotAdoptInstalledState(t *testing.T) {
	installed := fixtureInstall(t)
	p := fixtureProfile(t)
	if err := RegisterProfile(installed, p); err != nil {
		t.Fatal(err)
	}
	sourceDir := t.TempDir()
	source, err := CaptureStartup(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	before, err := os.ReadFile(filepath.Join(p.StateDir, MarkerFilename))
	if err != nil {
		t.Fatal(err)
	}
	if err := source.RegisterProfile(Profile{StateDir: p.StateDir, RuntimeDir: p.RuntimeDir}); err == nil {
		t.Fatal("source build adopted installed ownership state")
	}
	after, err := os.ReadFile(filepath.Join(p.StateDir, MarkerFilename))
	if err != nil || string(before) != string(after) {
		t.Fatal("source build changed another installation's state")
	}
}
func TestConfigOwnershipCannotBeClaimedByPlannedForeignProfile(t *testing.T) {
	a, b := fixtureInstall(t), fixtureInstall(t)
	pa, pb := fixtureProfile(t), fixtureProfile(t)
	pb.ConfigDir = pa.ConfigDir
	for _, name := range []string{"service.yaml", "service.key"} {
		if err := os.WriteFile(filepath.Join(pa.ConfigDir, name), []byte("private installed snapshot"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := RegisterProfile(a, pa); err != nil {
		t.Fatal(err)
	}
	pa.ClaimConfig = true
	if err := RegisterProfile(a, pa); err != nil {
		t.Fatal(err)
	}
	if err := RegisterProfile(b, pb); err != nil {
		t.Fatal(err)
	}
	if err := ValidateConfigClaim(b, pb.StateDir, pb.ConfigDir); err == nil {
		t.Fatal("foreign config passed pre-provision validation")
	}
	pb.ClaimConfig = true
	if err := RegisterProfile(b, pb); err == nil {
		t.Fatal("foreign planned profile claimed config")
	}
	ia, _ := Load(a)
	ib, _ := Load(b)
	if owned, e := VerifyConfig(ia, ia.Profiles[0]); e != nil || !owned {
		t.Fatal("first installation lost config ownership")
	}
	if owned, e := VerifyConfig(ib, ib.Profiles[0]); e != nil || owned {
		t.Fatal("second planned installation owns foreign config")
	}
}

func TestClearServiceProfiles(t *testing.T) {
	dir := fixtureInstall(t)
	serviceProfile := fixtureProfile(t)
	serviceProfile.Service = true
	if err := RegisterProfile(dir, serviceProfile); err != nil {
		t.Fatal(err)
	}
	otherProfile := fixtureProfile(t)
	if err := RegisterProfile(dir, otherProfile); err != nil {
		t.Fatal(err)
	}

	if err := ClearServiceProfiles(dir); err != nil {
		t.Fatalf("ClearServiceProfiles() error = %v", err)
	}
	inv, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range inv.Profiles {
		if profile.Service {
			t.Fatalf("profile %s still marked as Service after ClearServiceProfiles", profile.ID)
		}
	}

	if err := ClearServiceProfiles(t.TempDir()); err != nil {
		t.Fatalf("ClearServiceProfiles(without inventory) error = %v, want nil", err)
	}
}

func TestReleaseProfileRejectsServiceConfigOwner(t *testing.T) {
	dir := fixtureInstall(t)
	profile := fixtureProfile(t)
	profile.Service = true
	profile.ConfigOwned = true
	if err := RegisterProfile(dir, profile); err != nil {
		t.Fatal(err)
	}
	inv, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	profile = inv.Profiles[0]

	if err := ValidateProfileRelease(dir, profile.StateDir, profile.RuntimeDir); err == nil {
		t.Fatal("ValidateProfileRelease() succeeded for a profile that owns service configuration")
	}
	if err := ReleaseProfile(dir, profile.StateDir, profile.RuntimeDir); err == nil {
		t.Fatal("ReleaseProfile() succeeded for a profile that owns service configuration")
	}
	after, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Profiles) != 1 || after.Profiles[0].ID != profile.ID {
		t.Fatal("service profile was removed despite owning configuration")
	}
}
