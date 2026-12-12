//go:build windows

package sshagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
)

func TestWindowsCurrentUserOnlySDDL(t *testing.T) {
	sddl, err := currentUserOnlySDDL()
	if err != nil {
		t.Fatalf("currentUserOnlySDDL failed: %v", err)
	}
	if !strings.HasPrefix(sddl, "D:P(A;;GA;;;S-1-5-") || !strings.HasSuffix(sddl, ")") {
		t.Fatalf("unexpected Windows user-only SDDL format: %q", sddl)
	}
	// Must contain strictly ONE ACE (no Everyone/WD, no Administrators/BA, no SYSTEM/SY, no Users/BU).
	if strings.Count(sddl, "(") != 1 || strings.Count(sddl, ")") != 1 {
		t.Fatalf("expected strictly 1 ACE in user-only SDDL, got %q", sddl)
	}
	for _, forbidden := range []string{";;;WD)", ";;;BA)", ";;;SY)", ";;;BU)", ";;;AU)"} {
		if strings.Contains(sddl, forbidden) {
			t.Fatalf("SDDL %q must not grant access to %s", sddl, forbidden)
		}
	}
}

// TestWindowsOpenSSH_LivePipeSignVerifyAndSSHAuth runs REAL Windows OpenSSH binaries
// (`ssh-keygen.exe -Y sign`, `ssh-keygen.exe -Y verify`, `ssh.exe -G`, and `ssh.exe`
// authenticating against an in-process localhost SSH server) over our real SDDL-protected
// Windows named pipe with freshly generated ephemeral keys in t.TempDir().
func TestWindowsOpenSSH_LivePipeSignVerifyAndSSHAuth(t *testing.T) {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	sshKeygenPath := filepath.Join(sysRoot, "System32", "OpenSSH", "ssh-keygen.exe")
	sshPath := filepath.Join(sysRoot, "System32", "OpenSSH", "ssh.exe")
	if _, err := os.Stat(sshKeygenPath); err != nil {
		t.Fatalf("Windows OpenSSH ssh-keygen.exe not found at %q: %v", sshKeygenPath, err)
	}
	if _, err := os.Stat(sshPath); err != nil {
		t.Fatalf("Windows OpenSSH ssh.exe not found at %q: %v", sshPath, err)
	}

	dir := t.TempDir()
	cachePath := filepath.Join(dir, CacheFileName)
	kp := generateTestEd25519Key(t)
	otherKP := generateTestEd25519Key(t)

	const opRef = "op://v-dev/i-sign/private key?ssh-format=openssh"
	const otherRef = "op://v-dev/i-unused/private key?ssh-format=openssh"

	if err := SaveCache(cachePath, &Cache{
		Version:   CacheVersion,
		UpdatedAt: time.Now().UTC(),
		Entries: []CacheEntry{
			{
				PublicKey:  kp.pubLine,
				VaultID:    "v-dev",
				VaultTitle: "Dev",
				ItemID:     "i-sign",
				ItemTitle:  "Live Test Signing Key",
				OpRef:      opRef,
			},
			{
				PublicKey:  otherKP.pubLine,
				VaultID:    "v-dev",
				VaultTitle: "Dev",
				ItemID:     "i-unused",
				ItemTitle:  "Unused Second Key",
				OpRef:      otherRef,
			},
		},
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	client := &fakeOpClient{
		vaults: []opclient.VaultMetadata{{ID: "v-dev", Title: "Dev"}},
		resolvedSecrets: map[string]string{
			opRef:    kp.privPEM,
			otherRef: otherKP.privPEM,
		},
	}

	ag, err := NewAgent(context.Background(), AgentConfig{
		CachePath: cachePath,
		Client:    client,
		Policy:    &policy.Policy{AllowedVaults: []string{"Dev"}},
	})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}

	srv, err := StartServer(ag)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("srv.Close: %v", err)
		}
	}()

	if !strings.HasPrefix(srv.PipePath, `\\.\pipe\agy-1pass-ssh-`) {
		t.Fatalf("unexpected PipePath: %q", srv.PipePath)
	}
	if !strings.HasPrefix(srv.IdentityAgentArg, "//./pipe/agy-1pass-ssh-") {
		t.Fatalf("unexpected IdentityAgentArg: %q", srv.IdentityAgentArg)
	}

	// --- Part 1: Live `ssh-keygen.exe -Y sign` + `ssh-keygen.exe -Y verify` ---
	pubFile := filepath.Join(dir, "signing.pub")
	if err := os.WriteFile(pubFile, []byte(kp.pubLine+"\n"), 0o600); err != nil {
		t.Fatalf("write pubFile: %v", err)
	}
	payloadFile := filepath.Join(dir, "commit-payload.txt")
	if err := os.WriteFile(payloadFile, []byte("tree deadbeef\nauthor Test <test@example.com>\n\nSigned commit test\n"), 0o600); err != nil {
		t.Fatalf("write payloadFile: %v", err)
	}

	signCmd := exec.Command(sshKeygenPath, "-Y", "sign", "-f", pubFile, "-n", "git", payloadFile)
	signCmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+srv.PipePath)
	if out, err := signCmd.CombinedOutput(); err != nil {
		t.Fatalf("live ssh-keygen.exe -Y sign failed: %v\noutput:\n%s", err, string(out))
	}

	// Prove lazy signing: ResolveSecret called EXACTLY 1 time (only for kp, never for otherKP!).
	lv, disc, resolves := client.counts()
	if lv != 0 || disc != 0 || resolves != 1 {
		t.Fatalf("expected 0 discovery and exactly 1 ResolveSecret call during ssh-keygen -Y sign, got lv=%d disc=%d res=%d", lv, disc, resolves)
	}
	if client.lastResolvedRef != opRef {
		t.Fatalf("expected ResolveSecret(%q), got %q", opRef, client.lastResolvedRef)
	}

	sigFile := payloadFile + ".sig"
	if _, err := os.Stat(sigFile); err != nil {
		t.Fatalf("expected signature file %q to exist: %v", sigFile, err)
	}

	allowedSigners := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte("test@example.com "+kp.pubLine+"\n"), 0o600); err != nil {
		t.Fatalf("write allowed_signers: %v", err)
	}

	payloadBytes, err := os.ReadFile(payloadFile)
	if err != nil {
		t.Fatalf("read payloadFile: %v", err)
	}
	verifyCmd := exec.Command(sshKeygenPath, "-Y", "verify", "-f", allowedSigners, "-I", "test@example.com", "-n", "git", "-s", sigFile)
	verifyCmd.Stdin = bytes.NewReader(payloadBytes)
	if out, err := verifyCmd.CombinedOutput(); err != nil {
		t.Fatalf("live ssh-keygen.exe -Y verify failed: %v\noutput:\n%s", err, string(out))
	}

	// --- Part 2: Live `ssh.exe -G -o IdentityAgent=<IdentityAgentArg> git@github.com` ---
	cfgCmd := exec.Command(sshPath, "-G", "-o", "IdentityAgent="+srv.IdentityAgentArg, "git@github.com")
	cfgOut, err := cfgCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("live ssh.exe -G failed: %v\noutput:\n%s", err, string(cfgOut))
	}
	wantLine := "identityagent " + strings.ToLower(srv.IdentityAgentArg)
	if !strings.Contains(strings.ToLower(string(cfgOut)), wantLine) {
		t.Fatalf("expected ssh.exe -G output to contain %q; got:\n%s", wantLine, string(cfgOut))
	}

	// --- Part 3: Live `ssh.exe -o IdentityAgent=<IdentityAgentArg>` pubkey auth against localhost in-process SSH server ---
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	var authed atomic.Bool
	sshSrvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(pub.Marshal(), kp.pub.Marshal()) {
				authed.Store(true)
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unknown public key")
		},
	}
	sshSrvCfg.AddHostKey(hostSigner)

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen localhost ssh: %v", err)
	}
	defer tcpLn.Close()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		conn, err := tcpLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		sConn, chans, reqs, err := ssh.NewServerConn(conn, sshSrvCfg)
		if err != nil {
			return
		}
		defer sConn.Close()
		go ssh.DiscardRequests(reqs)
		for newChan := range chans {
			ch, chReqs, err := newChan.Accept()
			if err != nil {
				return
			}
			go func() {
				defer ch.Close()
				for req := range chReqs {
					if req.Type == "exec" {
						_ = req.Reply(true, nil)
						_, _ = ch.Write([]byte("AUTH_OK\n"))
						_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						return
					}
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}()
		}
	}()

	_, port, err := net.SplitHostPort(tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sshAuthCmd := exec.CommandContext(
		ctx,
		sshPath,
		"-F", "none",
		"-o", "IdentityAgent="+srv.IdentityAgentArg,
		"-o", "IdentitiesOnly=no",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=NUL",
		"-p", port,
		"git@127.0.0.1",
		"true",
	)
	// Deliberately omit SSH_AUTH_SOCK here so we PROVE `-o IdentityAgent=//./pipe/...` alone works!
	filteredEnv := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if strings.HasPrefix(strings.ToUpper(kv), "SSH_AUTH_SOCK=") {
			continue
		}
		filteredEnv = append(filteredEnv, kv)
	}
	sshAuthCmd.Env = filteredEnv
	authOut, err := sshAuthCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("live ssh.exe -o IdentityAgent=%s auth failed: %v\noutput:\n%s", srv.IdentityAgentArg, err, string(authOut))
	}
	if !authed.Load() || !strings.Contains(string(authOut), "AUTH_OK") {
		t.Fatalf("expected successful ssh.exe pubkey auth via named pipe IdentityAgent; authed=%v out=%q", authed.Load(), string(authOut))
	}

	// Total resolves should now be exactly 2 (1 for ssh-keygen -Y sign, 1 for ssh.exe auth; never otherKP!).
	_, _, totalResolves := client.counts()
	if totalResolves != 2 {
		t.Fatalf("expected exactly 2 total ResolveSecret calls across sign + ssh auth, got %d", totalResolves)
	}

	<-srvDone
	fmt.Printf("Live Windows OpenSSH test passed: pipe=%s identityAgent=%s resolves=%d\n", srv.PipePath, srv.IdentityAgentArg, totalResolves)
}
