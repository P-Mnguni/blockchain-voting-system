package keyceremony

import (
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blockchain-voting-system/pkg/crypto/shamir_scalar"
)

// --- Happy path ---

func TestSaveLoadScalarShareRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keyholder-1.share")

	share := &shamir_scalar.Share{
		ID:    big.NewInt(1),
		Value: mustBigInt("12345678901234567890"),
	}
	fingerprint := "abcdef1234567890"

	err := SaveScalarShare(
		path, "keyholder-1", "correct horse",
		CurveTypeSafePrime1024, share, fingerprint,
	)
	if err != nil {
		t.Fatalf("SaveScalarShare failed: %v", err)
	}

	loaded, curveType, loadedFP, err := LoadScalarShare(path, "correct horse")
	if err != nil {
		t.Fatalf("LoadScalarShare failed: %v", err)
	}

	if loaded.ID.Cmp(share.ID) != 0 {
		t.Errorf("share ID mismatch: got %s, want %s", loaded.ID, share.ID)
	}
	if loaded.Value.Cmp(share.Value) != 0 {
		t.Errorf("share value mismatch: got %s, want %s", loaded.Value, share.Value)
	}
	if curveType != CurveTypeSafePrime1024 {
		t.Errorf("curve type mismatch: got %s", curveType)
	}
	if loadedFP != fingerprint {
		t.Errorf("fingerprint mismatch: got %s", loadedFP)
	}
}

func TestSaveScalarShareCreatesParentDirectory(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "a", "b", "c", "share.txt")

	share := &shamir_scalar.Share{ID: big.NewInt(1), Value: big.NewInt(42)}
	err := SaveScalarShare(nested, "kh-1", "pass", CurveTypeSafePrime1024, share, "fp")
	if err != nil {
		t.Fatalf("SaveScalarShare failed: %v", err)
	}
	if _, err := os.Stat(nested); err != nil {
		t.Errorf("share file not created at nested path: %v", err)
	}
}

func TestSaveScalarShareOverwrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "share")

	first := &shamir_scalar.Share{ID: big.NewInt(1), Value: big.NewInt(100)}
	if err := SaveScalarShare(path, "kh-1", "pass", CurveTypeSafePrime1024, first, "fp1"); err != nil {
		t.Fatalf("first save failed: %v", err)
	}

	second := &shamir_scalar.Share{ID: big.NewInt(2), Value: big.NewInt(200)}
	if err := SaveScalarShare(path, "kh-2", "pass", CurveTypeSafePrime2048, second, "fp2"); err != nil {
		t.Fatalf("second save failed: %v", err)
	}

	loaded, curveType, fp, err := LoadScalarShare(path, "pass")
	if err != nil {
		t.Fatalf("LoadScalarShare failed: %v", err)
	}
	if loaded.ID.Cmp(second.ID) != 0 {
		t.Errorf("overwrite didn't take effect: got ID %s", loaded.ID)
	}
	if curveType != CurveTypeSafePrime2048 {
		t.Errorf("curve type not updated: got %s", curveType)
	}
	if fp != "fp2" {
		t.Errorf("fingerprint not updated: got %s", fp)
	}
}

// --- Failure modes ---

func TestLoadScalarShareWrongPassphrase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "share")

	share := &shamir_scalar.Share{ID: big.NewInt(1), Value: big.NewInt(42)}
	if err := SaveScalarShare(path, "kh-1", "correct", CurveTypeSafePrime1024, share, "fp"); err != nil {
		t.Fatalf("save failed: %v", err)
	}

	_, _, _, err := LoadScalarShare(path, "wrong")
	if err == nil {
		t.Fatal("expected error with wrong passphrase")
	}
	if !strings.Contains(err.Error(), "passphrase") && !strings.Contains(err.Error(), "decrypt") {
		t.Logf("error message: %v", err)
	}
}

func TestLoadScalarShareMissingFile(t *testing.T) {
	_, _, _, err := LoadScalarShare("/nonexistent/path/to/share", "pass")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadScalarShareCorruptedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "corrupt")

	if err := os.WriteFile(path, []byte("not json at all"), 0o600); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	_, _, _, err := LoadScalarShare(path, "any")
	if err == nil {
		t.Fatal("expected error with corrupted JSON")
	}
}

func TestLoadScalarShareUnsupportedKDF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad")
	body := `{"keyholderId":"x","kdf":"argon2id","iterations":1,"salt":"","nonce":"","ciphertext":"","curveType":"safeprime-1024","groupFingerprint":"fp"}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	_, _, _, err := LoadScalarShare(path, "any")
	if err == nil {
		t.Fatal("expected error for unsupported KDF")
	}
	if !strings.Contains(err.Error(), "KDF") {
		t.Errorf("error should mention KDF, got: %v", err)
	}
}

func TestLoadScalarShareUnsupportedCurveType(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad")
	body := `{"keyholderId":"x","kdf":"pbkdf2-sha256","iterations":1,"salt":"","nonce":"","ciphertext":"","curveType":"curve25519","groupFingerprint":"fp"}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	_, _, _, err := LoadScalarShare(path, "any")
	if err == nil {
		t.Fatal("expected error for unsupported curve type")
	}
	if !strings.Contains(err.Error(), "curve") {
		t.Errorf("error should mention curve type, got: %v", err)
	}
}

func TestLoadScalarShareTamperedCiphertext(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "share")

	share := &shamir_scalar.Share{ID: big.NewInt(5), Value: big.NewInt(999)}
	if err := SaveScalarShare(path, "kh-5", "pass", CurveTypeSafePrime1024, share, "fp"); err != nil {
		t.Fatalf("save failed: %v", err)
	}

	// Tamper with ciphertext
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	// Find the ciphertext bytes and flip one bit
	// (Simpler: unmarshal, mutate, remarshal)
	var record ShareRecord
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	record.Ciphertext[0] ^= 0xFF
	tampered, _ := json.Marshal(record)
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	_, _, _, err = LoadScalarShare(path, "pass")
	if err == nil {
		t.Fatal("expected error for tampered ciphertext (GCM auth should fail)")
	}
}

// --- Validation ---

func TestSaveScalarShareRejectsNilShare(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "share")
	if err := SaveScalarShare(path, "kh", "pass", CurveTypeSafePrime1024, nil, "fp"); err == nil {
		t.Error("nil share should fail")
	}
}

func TestSaveScalarShareRejectsEmptyPassphrase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "share")
	share := &shamir_scalar.Share{ID: big.NewInt(1), Value: big.NewInt(2)}
	if err := SaveScalarShare(path, "kh", "", CurveTypeSafePrime1024, share, "fp"); err == nil {
		t.Error("empty passphrase should fail")
	}
}

func TestSaveScalarShareRejectsUnsupportedCurveType(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "share")
	share := &shamir_scalar.Share{ID: big.NewInt(1), Value: big.NewInt(2)}
	if err := SaveScalarShare(path, "kh", "pass", "curve25519", share, "fp"); err == nil {
		t.Error("unsupported curve type should fail on save")
	}
}

// --- File permissions ---

func TestSaveScalarShareFilePermissions(t *testing.T) {
	if os.Getenv("CI") != "" {
		t.Skip("skipping permission check in CI")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "share")
	share := &shamir_scalar.Share{ID: big.NewInt(1), Value: big.NewInt(42)}
	if err := SaveScalarShare(path, "kh", "pass", CurveTypeSafePrime1024, share, "fp"); err != nil {
		t.Fatalf("save failed: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	mode := info.Mode().Perm()
	if mode&0o077 != 0 {
		t.Errorf("share file has overly permissive mode: %o (expected 0600)", mode)
	}
}

// --- Encryption checks ---

func TestSavedScalarShareIsEncrypted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "share")

	secretValue, _ := new(big.Int).SetString("98765432109876543210", 10)
	share := &shamir_scalar.Share{ID: big.NewInt(7), Value: secretValue}
	if err := SaveScalarShare(path, "kh-7", "pass", CurveTypeSafePrime1024, share, "fp"); err != nil {
		t.Fatalf("save failed: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}

	// The plaintext share value should NOT appear in the raw file bytes
	if strings.Contains(string(raw), secretValue.String()) {
		t.Error("plaintext share value found in encrypted file — encryption is broken")
	}
}

func TestDifferentSaltEachSave(t *testing.T) {
	dir := t.TempDir()
	share := &shamir_scalar.Share{ID: big.NewInt(1), Value: big.NewInt(42)}

	path1 := filepath.Join(dir, "s1.share")
	path2 := filepath.Join(dir, "s2.share")

	if err := SaveScalarShare(path1, "kh-1", "samepass", CurveTypeSafePrime1024, share, "fp"); err != nil {
		t.Fatalf("save 1 failed: %v", err)
	}
	if err := SaveScalarShare(path2, "kh-1", "samepass", CurveTypeSafePrime1024, share, "fp"); err != nil {
		t.Fatalf("save 2 failed: %v", err)
	}

	d1, _ := os.ReadFile(path1)
	d2, _ := os.ReadFile(path2)

	var r1, r2 ShareRecord
	_ = json.Unmarshal(d1, &r1)
	_ = json.Unmarshal(d2, &r2)

	if string(r1.Salt) == string(r2.Salt) {
		t.Error("salt is identical across saves — randomness is broken")
	}
	if string(r1.Ciphertext) == string(r2.Ciphertext) {
		t.Error("ciphertext identical across saves — nonce reuse or broken encryption")
	}
}

// --- findScalarShares ---

func TestFindScalarShares(t *testing.T) {
	dir := t.TempDir()

	// Create a few share files and some noise
	for _, name := range []string{"keyholder-1.share", "keyholder-2.share", "keyholder-3.share"} {
		share := &shamir_scalar.Share{ID: big.NewInt(1), Value: big.NewInt(2)}
		if err := SaveScalarShare(
			filepath.Join(dir, name), "test", "pass",
			CurveTypeSafePrime1024, share, "fp",
		); err != nil {
			t.Fatalf("save %s: %v", name, err)
		}
	}

	// Noise: a non-share file
	if err := os.WriteFile(filepath.Join(dir, "publickey.json"), []byte("{}"), 0o644); err != nil {
		t.Fatalf("noise file: %v", err)
	}

	paths, err := findScalarShares(dir)
	if err != nil {
		t.Fatalf("findScalarShares: %v", err)
	}
	if len(paths) != 3 {
		t.Errorf("expected 3 shares, got %d", len(paths))
	}
	for i, p := range paths {
		expected := filepath.Join(dir, "keyholder-"+itoa(i+1)+".share")
		if p != expected {
			t.Errorf("path %d: got %s, want %s", i, p, expected)
		}
	}
}

// itoa is a tiny helper to avoid importing strconv for one call.
func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return "10+" // not needed for our test sizes
}

// mustBigInt parses a decimal string into a *big.Int, panicking on error.
// Used only in tests with literal known-valid strings.
func mustBigInt(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("invalid bigint literal: " + s)
	}
	return n
}
