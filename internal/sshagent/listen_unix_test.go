//go:build !windows

package sshagent

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
)

func TestUnixEphemeralSocketPermissionsAndCleanup(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, CacheFileName)
	kp := generateTestEd25519Key(t)
	const opRef = "op://v-dev/i-unix/private key?ssh-format=openssh"

	if err := SaveCache(cachePath, &Cache{
		Version:   CacheVersion,
		UpdatedAt: time.Now().UTC(),
		Entries: []CacheEntry{
			{
				PublicKey:  kp.pubLine,
				VaultID:    "v-dev",
				VaultTitle: "Dev",
				ItemID:     "i-unix",
				ItemTitle:  "Unix Test Key",
				OpRef:      opRef,
			},
		},
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	client := &fakeOpClient{
		vaults:          []opclient.VaultMetadata{{ID: "v-dev", Title: "Dev"}},
		resolvedSecrets: map[string]string{opRef: kp.privPEM},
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

	sockDir := filepath.Dir(srv.PipePath)
	dirInfo, err := os.Stat(sockDir)
	if err != nil {
		t.Fatalf("stat sockDir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected 0700 socket dir perms, got %04o", perm)
	}
	sockInfo, err := os.Stat(srv.PipePath)
	if err != nil {
		t.Fatalf("stat sockPath: %v", err)
	}
	if perm := sockInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 socket perms, got %04o", perm)
	}

	conn, err := net.Dial("unix", srv.PipePath)
	if err != nil {
		t.Fatalf("dial unix socket: %v", err)
	}
	defer conn.Close()

	c := agent.NewClient(conn)
	keys, err := c.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("List over unix socket failed: keys=%d err=%v", len(keys), err)
	}

	payload := []byte("unix agent sign payload")
	sig, err := c.Sign(kp.pub, payload)
	if err != nil {
		t.Fatalf("Sign over unix socket failed: %v", err)
	}
	if err := kp.pub.Verify(payload, sig); err != nil {
		t.Fatalf("verify unix signature: %v", err)
	}

	_ = conn.Close()
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	if _, err := os.Stat(sockDir); !os.IsNotExist(err) {
		t.Fatalf("expected temp socket dir %q to be removed on Close(), stat err=%v", sockDir, err)
	}
}
