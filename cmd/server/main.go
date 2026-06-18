package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ── Config ────────────────────────────────────────────────────────────────────

const (
	defaultListenAddr    = "127.0.0.1:8080"
	defaultVaultPath     = "/var/lib/vaultSync/passwords.kdbx"
	defaultKeysPath      = "/etc/vaultSync/authorized_keys.conf"
	defaultManifest      = "/var/lib/vaultSync/manifest.json"
	defaultConfigPath    = "/etc/vaultSync/vaultsyncd.conf"
	maxRequestAge        = 30 * time.Second
)

type Config struct {
	ListenAddr   string `toml:"listen_addr"`
	VaultPath    string `toml:"vault_path"`
	KeysPath     string `toml:"keys_path"`
	ManifestPath string `toml:"manifest_path"`
}

func loadConfig() Config {
	cfg := Config{
		ListenAddr:   defaultListenAddr,
		VaultPath:    defaultVaultPath,
		KeysPath:     defaultKeysPath,
		ManifestPath: defaultManifest,
	}

	// 1. Load from config file if it exists
	if data, err := os.ReadFile(defaultConfigPath); err == nil {
		// simple TOML-ish parser — just handle key = "value" lines
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.SplitN(line, "=", 2)
			if len(parts) != 2 {
				continue
			}
			key := strings.TrimSpace(parts[0])
			val := strings.Trim(strings.TrimSpace(parts[1]), `"`)
			switch key {
			case "listen_addr":
				cfg.ListenAddr = val
			case "vault_path":
				cfg.VaultPath = val
			case "keys_path":
				cfg.KeysPath = val
			case "manifest_path":
				cfg.ManifestPath = val
			}
		}
		log.Printf("loaded config from %s", defaultConfigPath)
	}

	// 2. Env vars override config file
	if v := os.Getenv("VAULTSYNC_ADDR");     v != "" { cfg.ListenAddr = v }
	if v := os.Getenv("VAULTSYNC_VAULT");    v != "" { cfg.VaultPath = v }
	if v := os.Getenv("VAULTSYNC_KEYS");     v != "" { cfg.KeysPath = v }
	if v := os.Getenv("VAULTSYNC_MANIFEST"); v != "" { cfg.ManifestPath = v }

	return cfg
}

// ── Manifest ──────────────────────────────────────────────────────────────────

type Manifest struct {
	Hash      string `json:"hash"`
	Timestamp int64  `json:"timestamp"` // Unix seconds
	Size      int64  `json:"size"`
}

func readManifest(path string) (Manifest, error) {
	var m Manifest
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return m, nil // empty manifest is fine on first run
		}
		return m, err
	}
	return m, json.Unmarshal(data, &m)
}

func writeManifest(path string, m Manifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ── Key store ─────────────────────────────────────────────────────────────────
// authorized_keys.conf format:
//   # comment lines and blank lines are ignored
//   <base64-raw-ed25519-public-key> [optional label]
//   e.g:  abc123…  gaming-pc

type KeyStore struct {
	mu   sync.RWMutex
	path string
	keys map[string]string // fingerprint (hex sha256) → label
}

func newKeyStore(path string) *KeyStore {
	ks := &KeyStore{path: path, keys: map[string]string{}}
	if err := ks.reload(); err != nil {
		log.Printf("warning: could not load keys file: %v", err)
	}
	return ks
}

// reload re-reads the keys file. Call this on SIGHUP or at request time if
// you want hot-reload without restarting the server.
func (ks *KeyStore) reload() error {
	data, err := os.ReadFile(ks.path)
	if err != nil {
		return err
	}

	next := map[string]string{}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		keyB64 := parts[0]
		label := ""
		if len(parts) > 1 {
			label = strings.Join(parts[1:], " ")
		}

		pubBytes, err := base64.RawStdEncoding.DecodeString(keyB64)
		if err != nil {
			log.Printf("skipping malformed key entry %q: %v", keyB64[:min(len(keyB64), 16)], err)
			continue
		}
		if len(pubBytes) != ed25519.PublicKeySize {
			log.Printf("skipping key with wrong length %d (expected %d)", len(pubBytes), ed25519.PublicKeySize)
			continue
		}
		fp := fingerprint(pubBytes)
		next[fp] = label
	}

	ks.mu.Lock()
	ks.keys = next
	ks.mu.Unlock()
	log.Printf("loaded %d authorized key(s) from %s", len(next), ks.path)
	return nil
}

func (ks *KeyStore) authorized(pubBytes []byte) (string, bool) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	fp := fingerprint(pubBytes)
	label, ok := ks.keys[fp]
	return label, ok
}

func fingerprint(pub []byte) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ── Auth middleware ───────────────────────────────────────────────────────────
// Every request must include three headers:
//   X-Public-Key  : base64-raw ed25519 public key
//   X-Timestamp   : unix seconds (string)
//   X-Signature   : base64-raw signature over "METHOD:PATH:TIMESTAMP"
//
// This prevents replay attacks (timestamp window) and proves key possession.

func (s *server) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pubB64 := r.Header.Get("X-Public-Key")
		tsStr  := r.Header.Get("X-Timestamp")
		sigB64 := r.Header.Get("X-Signature")

		if pubB64 == "" || tsStr == "" || sigB64 == "" {
			http.Error(w, "missing auth headers", http.StatusUnauthorized)
			return
		}

		pubBytes, err := base64.RawStdEncoding.DecodeString(pubB64)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			http.Error(w, "invalid public key", http.StatusUnauthorized)
			return
		}

		tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
		if err != nil {
			http.Error(w, "invalid timestamp", http.StatusUnauthorized)
			return
		}
		age := time.Since(time.Unix(tsUnix, 0)).Abs()
		if age > maxRequestAge {
			http.Error(w, "request expired", http.StatusUnauthorized)
			return
		}

		sigBytes, err := base64.RawStdEncoding.DecodeString(sigB64)
		if err != nil {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}

		message := fmt.Sprintf("%s:%s:%s", r.Method, r.URL.Path, tsStr)
		if !ed25519.Verify(ed25519.PublicKey(pubBytes), []byte(message), sigBytes) {
			http.Error(w, "signature verification failed", http.StatusUnauthorized)
			return
		}

		label, ok := s.keys.authorized(pubBytes)
		if !ok {
			http.Error(w, "key not authorized", http.StatusForbidden)
			return
		}

		log.Printf("[%s] %s %s — authorized as %q", r.RemoteAddr, r.Method, r.URL.Path, label)
		next(w, r)
	}
}

// ── Server ────────────────────────────────────────────────────────────────────

type server struct {
	cfg  Config
	keys *KeyStore
	mu   sync.Mutex // serializes vault reads/writes
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /manifest", s.authMiddleware(s.handleGetManifest))
	mux.HandleFunc("GET /vault",    s.authMiddleware(s.handleGetVault))
	mux.HandleFunc("PUT /vault",    s.authMiddleware(s.handlePutVault))
	mux.HandleFunc("GET /health",   s.handleHealth) // unauthenticated, for local checks
	return mux
}

// GET /manifest — returns current hash + timestamp
func (s *server) handleGetManifest(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	m, err := readManifest(s.cfg.ManifestPath)
	s.mu.Unlock()

	if err != nil {
		http.Error(w, "failed to read manifest", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(m)
}

// GET /vault — streams the vault file to the client
func (s *server) handleGetVault(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f, err := os.Open(s.cfg.VaultPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.Error(w, "no vault stored yet", http.StatusNotFound)
			return
		}
		http.Error(w, "failed to open vault", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	io.Copy(w, f)
}

// PUT /vault — receives a new vault file, verifies it, writes atomically
func (s *server) handlePutVault(w http.ResponseWriter, r *http.Request) {
	// Read into a temp file first so we never partially overwrite
	dir := filepath.Dir(s.cfg.VaultPath)
	tmp, err := os.CreateTemp(dir, ".vault_upload_*")
	if err != nil {
		http.Error(w, "failed to create temp file", http.StatusInternalServerError)
		return
	}
	tmpName := tmp.Name()
	defer func() {
		tmp.Close()
		os.Remove(tmpName) // no-op if already renamed
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r.Body)
	if err != nil {
		http.Error(w, "failed to receive vault", http.StatusInternalServerError)
		return
	}
	tmp.Close()

	if n == 0 {
		http.Error(w, "empty vault upload rejected", http.StatusBadRequest)
		return
	}

	// Optional: client may send X-Vault-Hash header so we can verify integrity
	if clientHash := r.Header.Get("X-Vault-Hash"); clientHash != "" {
		serverHash := hex.EncodeToString(h.Sum(nil))
		if clientHash != serverHash {
			http.Error(w, "hash mismatch — upload corrupted", http.StatusBadRequest)
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.Rename(tmpName, s.cfg.VaultPath); err != nil {
		http.Error(w, "failed to commit vault", http.StatusInternalServerError)
		return
	}

	m := Manifest{
		Hash:      hex.EncodeToString(h.Sum(nil)),
		Timestamp: time.Now().Unix(),
		Size:      n,
	}
	if err := writeManifest(s.cfg.ManifestPath, m); err != nil {
		log.Printf("warning: vault written but manifest update failed: %v", err)
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(m)
}

// GET /health — simple liveness check, no auth
func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// ── Entry point ───────────────────────────────────────────────────────────────

func main() {
	cfg := loadConfig()

	// Ensure data directories exist
	for _, dir := range []string{
		filepath.Dir(cfg.VaultPath),
		filepath.Dir(cfg.ManifestPath),
		filepath.Dir(cfg.KeysPath),
	} {
		if err := os.MkdirAll(dir, 0750); err != nil {
			log.Fatalf("failed to create directory %s: %v", dir, err)
		}
	}

	// Warn if keys file doesn't exist yet rather than fataling —
	// operator may be setting up for the first time
	if _, err := os.Stat(cfg.KeysPath); errors.Is(err, os.ErrNotExist) {
		log.Printf("warning: keys file %s does not exist — no clients can authenticate until it is created", cfg.KeysPath)
	}

	srv := &server{
		cfg:  cfg,
		keys: newKeyStore(cfg.KeysPath),
	}

	httpSrv := &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      srv.routes(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// ── SIGHUP → reload keys file without restart ─────────────────────────────
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP)
	go func() {
		for range sigCh {
			log.Printf("SIGHUP received — reloading keys file")
			if err := srv.keys.reload(); err != nil {
				log.Printf("keys reload failed: %v", err)
			}
		}
	}()

	// ── Graceful shutdown on SIGINT/SIGTERM ───────────────────────────────────
	stopCh := make(chan os.Signal, 1)
	signal.Notify(stopCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stopCh
		log.Printf("shutting down…")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(ctx); err != nil {
			log.Printf("shutdown error: %v", err)
		}
	}()

	log.Printf("vaultSync server listening on %s", cfg.ListenAddr)
	log.Printf("vault:    %s", cfg.VaultPath)
	log.Printf("keys:     %s", cfg.KeysPath)
	log.Printf("manifest: %s", cfg.ManifestPath)

	if err := httpSrv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
	log.Printf("server stopped")
}
