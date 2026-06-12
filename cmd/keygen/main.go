package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

const (
	privateKeyFile = "key"
	publicKeyFile  = "key.pub"
)

func main() {
	// ── Determine config dir ──────────────────────────────────────────────────
	configDir, err := os.UserConfigDir()
	if err != nil {
		die("could not determine config directory: %v", err)
	}
	vaultDir := filepath.Join(configDir, "vaultSync")

	privPath := filepath.Join(vaultDir, privateKeyFile)
	pubPath  := filepath.Join(vaultDir, publicKeyFile)

	// ── Refuse to overwrite an existing key ───────────────────────────────────
	if _, err := os.Stat(privPath); err == nil {
		fmt.Fprintf(os.Stderr, "error: private key already exists at %s\n", privPath)
		fmt.Fprintf(os.Stderr, "       delete it manually if you really want to regenerate\n")
		os.Exit(1)
	}

	// ── Generate keypair ──────────────────────────────────────────────────────
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		die("key generation failed: %v", err)
	}

	// ── Create config dir with tight permissions ──────────────────────────────
	if err := os.MkdirAll(vaultDir, 0700); err != nil {
		die("could not create config directory %s: %v", vaultDir, err)
	}

	// ── Write private key as PEM, owner-read-only ─────────────────────────────
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "ED25519 PRIVATE KEY",
		Bytes: priv.Seed(), // 32-byte seed is the portable private key representation
	})
	if err := writeFile(privPath, privPEM, 0600); err != nil {
		die("could not write private key: %v", err)
	}

	// ── Write public key file (base64 raw, same format as authorized_keys.conf) 
	pubB64 := base64.RawStdEncoding.EncodeToString(pub)
	fp     := fingerprint(pub)

	pubContents := fmt.Sprintf("%s\n", pubB64)
	if err := writeFile(pubPath, []byte(pubContents), 0644); err != nil {
		die("could not write public key: %v", err)
	}

	// ── Print summary ─────────────────────────────────────────────────────────
	fmt.Println("keypair generated successfully")
	fmt.Println()
	fmt.Printf("  private key : %s  (chmod 600, never share this)\n", privPath)
	fmt.Printf("  public key  : %s\n", pubPath)
	fmt.Printf("  fingerprint : SHA256:%s\n", fp[:16]+"...")
	fmt.Println()
	fmt.Println("add this line to /etc/vaultSync/authorized_keys.conf on your server:")
	fmt.Println()

	// Get optional label from args
	label := "unnamed-device"
	if len(os.Args) > 1 {
		label = os.Args[1]
	}
	fmt.Printf("  %s  %s\n", pubB64, label)
	fmt.Println()
	fmt.Println("tip: pass a device label as an argument next time, e.g:")
	fmt.Println("  ./vaultkeygen gaming-pc")
}

// writeFile writes data to path atomically via a temp file.
func writeFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vaultkeygen_*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()

	defer func() {
		tmp.Close()
		os.Remove(tmpName) // no-op if rename succeeded
	}()

	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func fingerprint(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
