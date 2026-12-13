//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/sshagent"
	"agy-1pass/internal/tokenstore"
)

func TestTranslateWSLPath_PureGoAndDistroAndFallback(t *testing.T) {
	ctx := context.Background()
	wslCalls := 0
	fakeWslPath := func(_ context.Context, p string) (string, error) {
		wslCalls++
		return `\\wsl.localhost\Ubuntu\` + filepath.FromSlash(strings.TrimPrefix(p, "/")), nil
	}

	// 1. /mnt/<drive>/... translates in pure Go with 0 subprocess calls.
	got, err := translateWSLPath(ctx, "/mnt/c/Users/alice/repo/key.pub", func(string) string { return "" }, fakeWslPath)
	if err != nil || got != `C:\Users\alice\repo\key.pub` || wslCalls != 0 {
		t.Fatalf("/mnt/c translation = (%q, %v) calls=%d", got, err, wslCalls)
	}
	gotRoot, err := translateWSLPath(ctx, "/mnt/e", func(string) string { return "" }, fakeWslPath)
	if err != nil || gotRoot != `E:\` || wslCalls != 0 {
		t.Fatalf("/mnt/e translation = (%q, %v) calls=%d", gotRoot, err, wslCalls)
	}

	// 2. WSL_DISTRO_NAME translates /tmp/... and /home/... without spawning wsl.exe.
	gotDistro, err := translateWSLPath(ctx, "/tmp/.git_signing_key_tmp123", func(k string) string {
		if k == "WSL_DISTRO_NAME" {
			return "Ubuntu-24.04"
		}
		return ""
	}, fakeWslPath)
	if err != nil || gotDistro != `\\wsl.localhost\Ubuntu-24.04\tmp\.git_signing_key_tmp123` || wslCalls != 0 {
		t.Fatalf("WSL_DISTRO_NAME translation = (%q, %v) calls=%d", gotDistro, err, wslCalls)
	}

	// 3. Without WSL_DISTRO_NAME, falls back to runWslPath (wsl.exe -e wslpath -w).
	gotFallback, err := translateWSLPath(ctx, "/home/alice/.ssh/allowed_signers", func(string) string { return "" }, fakeWslPath)
	if err != nil || gotFallback != `\\wsl.localhost\Ubuntu\home\alice\.ssh\allowed_signers` || wslCalls != 1 {
		t.Fatalf("fallback translation = (%q, %v) calls=%d", gotFallback, err, wslCalls)
	}

	// 4. Native Windows paths and UNC paths are left completely untouched.
	for _, native := range []string{`C:\Users\alice\key.pub`, `\\wsl.localhost\Ubuntu\tmp\foo`, `//./pipe/test`, `relative/file.txt`} {
		out, err := translateWSLPath(ctx, native, func(string) string { return "" }, fakeWslPath)
		if err != nil || out != native {
			t.Fatalf("native path %q modified to (%q, %v)", native, out, err)
		}
	}
}

func TestPrepareGitSignArgsForHost_SignVerifyAndDesktopOPSSHSignWSL(t *testing.T) {
	ctx := context.Background()
	deps := cliDeps{
		getenv: func(string) string { return "" },
		runWslPath: func(_ context.Context, p string) (string, error) {
			return `\\wsl.localhost\Ubuntu\` + filepath.FromSlash(strings.TrimPrefix(p, "/")), nil
		},
	}

	// -Y sign translates -f and trailing positional payload, leaving -n untouched.
	signPrep, err := prepareGitSignArgsForHost(ctx, []string{
		"-Y", "sign", "-n", "git", "-f", "/mnt/c/work/key.pub", "/mnt/c/work/payload.txt",
	}, true, deps)
	if err != nil {
		t.Fatalf("prepareGitSignArgsForHost sign: %v", err)
	}
	defer signPrep.Cleanup()
	if !signPrep.hasWSLPaths {
		t.Fatalf("expected hasWSLPaths=true")
	}
	wantSign := []string{"-Y", "sign", "-n", "git", "-f", `C:\work\key.pub`, `C:\work\payload.txt`}
	if strings.Join(signPrep.args, "\x00") != strings.Join(wantSign, "\x00") {
		t.Fatalf("translated sign args = %v, want %v", signPrep.args, wantSign)
	}

	// -Y verify translates -f and -s without modifying -I or -n.
	verifyPrep, err := prepareGitSignArgsForHost(ctx, []string{
		"-Y", "verify", "-f", "/mnt/d/keys/allowed_signers", "-I", "alice@example.com", "-n", "git", "-s", "/mnt/d/keys/msg.sig",
	}, false, deps)
	if err != nil {
		t.Fatalf("prepareGitSignArgsForHost verify: %v", err)
	}
	defer verifyPrep.Cleanup()
	wantVerify := []string{"-Y", "verify", "-f", `D:\keys\allowed_signers`, "-I", "alice@example.com", "-n", "git", "-s", `D:\keys\msg.sig`}
	if strings.Join(verifyPrep.args, "\x00") != strings.Join(wantVerify, "\x00") {
		t.Fatalf("translated verify args = %v, want %v", verifyPrep.args, wantVerify)
	}

	// Desktop mode with WSL POSIX paths prefers op-ssh-sign-wsl.exe (with original POSIX args),
	// and falls back to op-ssh-sign.exe with translated args when op-ssh-sign-wsl.exe is missing.
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AuthMode:       policy.AuthModeDesktop,
		DefaultAccount: "Alice",
	}); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	var gotBin string
	var gotArgs []string
	t.Setenv(policy.EnvPluginData, tmpDir)
	desktopDeps := cliDeps{
		keyring:          newMemKeyring(),
		getenv:           func(string) string { return "" },
		findOPSSHSignWSL: func() (string, error) { return `C:\1Password\op-ssh-sign-wsl.exe`, nil },
		findOPSSHSign:    func() (string, error) { return `C:\1Password\op-ssh-sign.exe`, nil },
		execSubprocess: func(_ context.Context, bin string, args []string, _ []string, _ io.Reader, _, _ io.Writer) int {
			gotBin = bin
			gotArgs = append([]string(nil), args...)
			return 0
		},
	}

	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"-Y", "sign", "-n", "git", "-f", "/tmp/k.pub", "/tmp/buf"}, strings.NewReader(""), &stdout, &stderr, desktopDeps)
	if code != 0 || gotBin != `C:\1Password\op-ssh-sign-wsl.exe` || gotArgs[5] != "/tmp/k.pub" || gotArgs[6] != "/tmp/buf" {
		t.Fatalf("desktop WSL preference failed: code=%d bin=%q args=%v stderr=%q", code, gotBin, gotArgs, stderr.String())
	}

	// Fallback when op-ssh-sign-wsl.exe is absent -> op-ssh-sign.exe receives translated paths.
	desktopDeps.findOPSSHSignWSL = func() (string, error) { return "", errors.New("not found") }
	gotBin = ""
	gotArgs = nil
	code = runWithDeps([]string{"-Y", "sign", "-n", "git", "-f", "/mnt/c/tmp/k.pub", "/mnt/c/tmp/buf"}, strings.NewReader(""), &stdout, &stderr, desktopDeps)
	if code != 0 || gotBin != `C:\1Password\op-ssh-sign.exe` || gotArgs[5] != `C:\tmp\k.pub` || gotArgs[6] != `C:\tmp\buf` {
		t.Fatalf("desktop fallback translation failed: code=%d bin=%q args=%v stderr=%q", code, gotBin, gotArgs, stderr.String())
	}
}

// TestWSL_LiveWindowsSignAndVerifyEndToEnd exercises real WSL (`/tmp/...` inside Linux) +
// Windows `agy-1pass -Y sign` + real Windows `C:\Windows\System32\OpenSSH\ssh-keygen.exe` +
// ephemeral Windows named-pipe agent + `.sig` copy-back readable in WSL + both Windows and
// WSL `ssh-keygen -Y verify`.
func TestWSL_LiveWindowsSignAndVerifyEndToEnd(t *testing.T) {
	wslBin, err := exec.LookPath("wsl.exe")
	if err != nil {
		t.Skip("wsl.exe not installed on this Windows host")
	}
	// Check whether a default WSL Linux distro is configured and runnable.
	probeOut, probeErr := exec.Command(wslBin, "-e", "mktemp", "-d").CombinedOutput()
	if probeErr != nil {
		t.Skipf("no runnable WSL Linux distro available (%v: %s)", probeErr, strings.TrimSpace(string(probeOut)))
	}
	wslTmpDir := strings.TrimSpace(string(probeOut))
	if !strings.HasPrefix(wslTmpDir, "/") {
		t.Fatalf("unexpected WSL mktemp output: %q", wslTmpDir)
	}
	t.Cleanup(func() {
		_ = exec.Command(wslBin, "-e", "rm", "-rf", wslTmpDir).Run()
	})

	// Set up isolated policy + fake keyring + ephemeral Ed25519 key in t.TempDir().
	winTmp := t.TempDir()
	policyPath := filepath.Join(winTmp, "policy.json")
	kr := newMemKeyring()
	if err := tokenstore.New(policyPath, kr).Set("ops_wsl_test_token_1234567890"); err != nil {
		t.Fatalf("store.Set: %v", err)
	}
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AuthMode:      policy.AuthModeServiceAccount,
		AllowedVaults: []string{"Dev"},
	}); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	pubLine, _, privPEM := makeCLITestEd25519(t)
	const opRef = "op://v-dev/i-wsl/private_key?ssh-format=openssh"
	if err := sshagent.SaveCache(sshagent.CachePath(policyPath), &sshagent.Cache{
		Version:   sshagent.CacheVersion,
		UpdatedAt: time.Now().UTC(),
		Entries: []sshagent.CacheEntry{{
			PublicKey:  pubLine,
			VaultID:    "v-dev",
			VaultTitle: "Dev",
			ItemID:     "i-wsl",
			ItemTitle:  "WSL Live Test Key",
			OpRef:      opRef,
		}},
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	mockClient := &cliMockOpClient{
		resolvedSecrets: map[string]string{opRef: privPEM},
	}

	// Write public key, commit payload, and allowed_signers INSIDE WSL /tmp/...!
	wslPub := wslTmpDir + "/.git_signing_key_tmp1"
	wslPayload := wslTmpDir + "/.git_signing_buffer_tmp1"
	wslAllowed := wslTmpDir + "/allowed_signers"
	payloadBody := "tree deadbeef\nauthor WSL Test <wsl@example.com>\n\nSigned from WSL via Windows agy-1pass.exe\n"

	writeWSLFile := func(posixPath, content string) {
		t.Helper()
		cmd := exec.Command(wslBin, "-e", "sh", "-c", `cat > "$1"`, "_", posixPath)
		cmd.Stdin = strings.NewReader(content)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("write WSL file %q failed: %v (%s)", posixPath, err, string(out))
		}
	}
	writeWSLFile(wslPub, pubLine+"\n")
	writeWSLFile(wslPayload, payloadBody)
	writeWSLFile(wslAllowed, "wsl@example.com "+pubLine+"\n")

	t.Setenv(policy.EnvPluginData, winTmp)
	deps := cliDeps{
		keyring: kr,
		newOpClient: func(_ string, _ tokenstore.Keyring) opclient.Client {
			return mockClient
		},
		getenv: func(string) string { return "" },
	}

	// 1. Run `agy-1pass -Y sign` with POSIX WSL /tmp/... paths!
	var stdout, stderr bytes.Buffer
	code := runWithDeps(
		[]string{"-Y", "sign", "-n", "git", "-f", wslPub, wslPayload},
		strings.NewReader(""), &stdout, &stderr, deps,
	)
	if code != 0 {
		t.Fatalf("WSL -Y sign failed (code %d): stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if mockClient.resolveCalls != 1 {
		t.Fatalf("expected exactly 1 ResolveSecret call, got %d", mockClient.resolveCalls)
	}

	// 2. Verify <wslPayload>.sig exists and is readable INSIDE WSL!
	sigCheckOut, sigCheckErr := exec.Command(wslBin, "-e", "cat", wslPayload+".sig").CombinedOutput()
	if sigCheckErr != nil || !strings.Contains(string(sigCheckOut), "-----BEGIN SSH SIGNATURE-----") {
		t.Fatalf("expected readable SSH signature at %s.sig inside WSL: err=%v out=%q", wslPayload, sigCheckErr, string(sigCheckOut))
	}

	// 3. Verify via Windows `agy-1pass -Y verify` with POSIX WSL /tmp/... paths (0 extra API calls!).
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps(
		[]string{"-Y", "verify", "-f", wslAllowed, "-I", "wsl@example.com", "-n", "git", "-s", wslPayload + ".sig"},
		strings.NewReader(payloadBody), &stdout, &stderr, deps,
	)
	if code != 0 {
		t.Fatalf("WSL -Y verify via agy-1pass failed (code %d): stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if mockClient.resolveCalls != 1 {
		t.Fatalf("expected 0 extra ResolveSecret calls on -Y verify, got total %d", mockClient.resolveCalls)
	}

	// 4. Also verify natively inside WSL Linux using WSL's own `ssh-keygen -Y verify`!
	wslVerifyCmd := exec.Command(wslBin, "-e", "ssh-keygen", "-Y", "verify", "-f", wslAllowed, "-I", "wsl@example.com", "-n", "git", "-s", wslPayload+".sig")
	wslVerifyCmd.Stdin = strings.NewReader(payloadBody)
	if out, err := wslVerifyCmd.CombinedOutput(); err != nil {
		t.Fatalf("native WSL ssh-keygen -Y verify failed: %v\noutput:\n%s", err, string(out))
	}
}

func TestWSLHardening_UserOnlyNTFSDACL_PrivateKeyGuard_AndExclusiveSigWrite(t *testing.T) {
	// 1. Explicit current-user-SID-only protected NTFS DACL on staging directory.
	stageDir := filepath.Join(t.TempDir(), "stage")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatalf("mkdir stageDir: %v", err)
	}
	if err := applyUserOnlyNTFSDACL(stageDir); err != nil {
		t.Fatalf("applyUserOnlyNTFSDACL: %v", err)
	}

	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	userSID := tu.User.Sid.String()

	sd, err := windows.GetNamedSecurityInfo(stageDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	if err := verifyUserOnlyNTFSDACL(sd.String(), userSID); err != nil {
		t.Fatalf("NTFS DACL verification failed: %v", err)
	}

	// Unit-check verifyUserOnlyNTFSDACL across normal SIDs, GitHub windows-latest RID -500 ("LA"),
	// and rejection of any non-current-user trustee.
	if err := verifyUserOnlyNTFSDACL("D:PAI(A;;FA;;;LA)(A;OICIIO;GA;;;LA)", "S-1-5-21-305700462-3032579219-2959144209-500"); err != nil {
		t.Fatalf("expected RID -500 LA SDDL alias to pass: %v", err)
	}
	if err := verifyUserOnlyNTFSDACL("D:PAI(A;;FA;;;LA)", "S-1-5-21-1017445135-1474886333-1911273765-1001"); err == nil {
		t.Fatalf("expected LA trustee to fail when current user is not RID -500")
	}
	if err := verifyUserOnlyNTFSDACL("D:PAI(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FR;;;WD)", "S-1-5-21-1-2-3-1001"); err == nil {
		t.Fatalf("expected Everyone (WD) ACE to be rejected")
	}
	if err := verifyUserOnlyNTFSDACL("D:(A;;FA;;;S-1-5-21-1-2-3-1001)", "S-1-5-21-1-2-3-1001"); err == nil {
		t.Fatalf("expected unprotected DACL (missing D:P) to be rejected")
	}

	// 2. Reject any private key file passed to -f in -Y sign (both POSIX WSL & native paths).
	tmpDir := t.TempDir()
	privFile := filepath.Join(tmpDir, "id_ed25519")
	const syntheticPriv = "-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC_NOT_A_REAL_KEY\n-----END OPENSSH PRIVATE KEY-----\n"
	if err := os.WriteFile(privFile, []byte(syntheticPriv), 0o600); err != nil {
		t.Fatalf("write privFile: %v", err)
	}

	// Native Windows path to private key file is rejected.
	if _, err := prepareGitSignArgsForHost(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", privFile, "buf"}, true, cliDeps{}); err == nil || !strings.Contains(err.Error(), "refusing private key file") {
		t.Fatalf("expected native private key file rejection, got %v", err)
	}

	// WSL POSIX path resolving to private key file is rejected before staging.
	wslDeps := cliDeps{
		getenv: func(string) string { return "" },
		runWslPath: func(_ context.Context, _ string) (string, error) {
			return privFile, nil
		},
	}
	if _, err := prepareGitSignArgsForHost(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", "/tmp/id_ed25519", "/tmp/buf"}, true, wslDeps); err == nil || !strings.Contains(err.Error(), "refusing private key file") {
		t.Fatalf("expected WSL private key file rejection, got %v", err)
	}

	// 3. FinalizeSignOutputs uses O_CREATE|O_EXCL (0o600): succeeds on fresh path, fails if destination already exists!
	localPayload := filepath.Join(tmpDir, "local-payload")
	if err := os.WriteFile(localPayload+".sig", []byte("-----BEGIN SSH SIGNATURE-----\nTEST\n-----END SSH SIGNATURE-----\n"), 0o600); err != nil {
		t.Fatalf("write local sig: %v", err)
	}
	destSig := filepath.Join(tmpDir, "dest-payload.sig")
	prep := &wslSignPrep{
		stagedOutputs: []stagedSigCopy{{
			localPayloadPath: localPayload,
			destSigPath:      destSig,
		}},
	}
	if err := prep.FinalizeSignOutputs(); err != nil {
		t.Fatalf("FinalizeSignOutputs on fresh dest failed: %v", err)
	}
	written, err := os.ReadFile(destSig)
	if err != nil || !strings.Contains(string(written), "BEGIN SSH SIGNATURE") {
		t.Fatalf("unexpected written sig: (%q, %v)", string(written), err)
	}
	// Second write to existing destSig MUST fail closed via O_EXCL!
	if err := prep.FinalizeSignOutputs(); err == nil || !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected FinalizeSignOutputs to fail with os.ErrExist on existing file, got %v", err)
	}
}

// verifyUserOnlyNTFSDACL checks that gotSDDL is a protected DACL ("D:P") where EVERY
// ACE trustee strictly names userSID (or SDDL alias "LA" when userSID is the built-in
// RID -500 Local Administrator account, as on GitHub Actions windows-latest).
func verifyUserOnlyNTFSDACL(gotSDDL, userSID string) error {
	if !strings.Contains(gotSDDL, "D:P") {
		return fmt.Errorf("expected protected DACL (D:P), got %q", gotSDDL)
	}
	aceStart := strings.Index(gotSDDL, "(")
	if aceStart < 0 {
		return fmt.Errorf("expected at least 1 ACE in NTFS DACL, got %q", gotSDDL)
	}
	isLocalAdminRID := strings.HasSuffix(userSID, "-500")
	aceCount := 0
	for rest := gotSDDL[aceStart:]; len(rest) > 0; {
		end := strings.Index(rest, ")")
		if end < 0 {
			return fmt.Errorf("malformed ACE in SDDL %q", gotSDDL)
		}
		ace := rest[:end+1]
		aceCount++
		matchesUser := strings.HasSuffix(ace, ";;;"+userSID+")") || (isLocalAdminRID && strings.HasSuffix(ace, ";;;LA)"))
		if !matchesUser {
			return fmt.Errorf("unexpected non-current-user ACE %q in NTFS DACL %q (want only SID %q)", ace, gotSDDL, userSID)
		}
		rest = rest[end+1:]
	}
	if aceCount == 0 {
		return fmt.Errorf("expected at least 1 ACE in NTFS DACL, got %q", gotSDDL)
	}
	return nil
}
