package keyceremony

import (
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/blockchain-voting-system/pkg/crypto/elgamal"
	"github.com/blockchain-voting-system/pkg/crypto/shamir_scalar"
)

// testConfig512 returns a fast config for tests. 512-bit safe primes keep
// generation time under ~10s (vs ~30-60s for 1024-bit).
func testConfig512(dir string) Config {
	return Config{
		OutputDir:        dir,
		Threshold:        3,
		Total:            5,
		KeySizeBits:      512,
		PassphrasePrefix: "test-pass-",
	}
}

// --- Ceremony generation ---

func TestRunTrustedDealer(t *testing.T) {
	dir := t.TempDir()

	result, err := RunTrustedDealer(testConfig512(dir))
	if err != nil {
		t.Fatalf("RunTrustedDealer failed: %v", err)
	}

	if len(result.SharePaths) != 5 {
		t.Errorf("expected 5 shares, got %d", len(result.SharePaths))
	}
	if result.Threshold != 3 || result.Total != 5 {
		t.Errorf("threshold/total: %d/%d, want 3/5", result.Threshold, result.Total)
	}

	// Verify all files were created
	for _, path := range result.SharePaths {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("share file missing: %s", path)
		}
	}
	for _, name := range []string{"publickey.json", "ceremony.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s missing: %v", name, err)
		}
	}
}

func TestRunTrustedDealerInvalidConfig(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
	}{
		{"missing OutputDir", Config{Threshold: 3, Total: 5, PassphrasePrefix: "x"}},
		{"threshold < 2", Config{OutputDir: "/tmp", Threshold: 1, Total: 5, PassphrasePrefix: "x"}},
		{"threshold > total", Config{OutputDir: "/tmp", Threshold: 6, Total: 5, PassphrasePrefix: "x"}},
		{"KeySizeBits odd", Config{OutputDir: "/tmp", Threshold: 3, Total: 5, KeySizeBits: 1023, PassphrasePrefix: "x"}},
		{"KeySizeBits too small", Config{OutputDir: "/tmp", Threshold: 3, Total: 5, KeySizeBits: 256, PassphrasePrefix: "x"}},
		{"missing PassphrasePrefix", Config{OutputDir: "/tmp", Threshold: 3, Total: 5, KeySizeBits: 512}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := RunTrustedDealer(c.cfg); err == nil {
				t.Error("expected error, got nil")
			}
		})
	}
}

// --- Metadata and group loading ---

func TestLoadCeremonyMetadata(t *testing.T) {
	dir := t.TempDir()

	_, err := RunTrustedDealer(testConfig512(dir))
	if err != nil {
		t.Fatalf("RunTrustedDealer failed: %v", err)
	}

	meta, err := LoadCeremonyMetadata(dir)
	if err != nil {
		t.Fatalf("LoadCeremonyMetadata failed: %v", err)
	}

	if meta.Threshold != 3 || meta.Total != 5 {
		t.Errorf("threshold/total: %d/%d, want 3/5", meta.Threshold, meta.Total)
	}
	if meta.KeySizeBits != 512 {
		t.Errorf("KeySizeBits: %d, want 512", meta.KeySizeBits)
	}
	if meta.CurveType != "safeprime-512" {
		t.Errorf("CurveType: %s, want safeprime-512", meta.CurveType)
	}
	if meta.GroupFingerprint == "" {
		t.Error("GroupFingerprint missing")
	}
	if meta.P == "" || meta.Q == "" || meta.G == "" {
		t.Error("group parameters missing")
	}
	if meta.CreatedAt == 0 {
		t.Error("CreatedAt not set")
	}
}

func TestLoadCeremonyGroup(t *testing.T) {
	dir := t.TempDir()

	_, err := RunTrustedDealer(testConfig512(dir))
	if err != nil {
		t.Fatalf("RunTrustedDealer failed: %v", err)
	}

	grp, err := LoadCeremonyGroup(dir)
	if err != nil {
		t.Fatalf("LoadCeremonyGroup failed: %v", err)
	}

	if err := grp.Validate(); err != nil {
		t.Errorf("loaded group invalid: %v", err)
	}

	if grp.P.BitLen() != 512 {
		t.Errorf("P bit length: %d, want 512", grp.P.BitLen())
	}
}

func TestLoadPublicKey(t *testing.T) {
	dir := t.TempDir()

	result, err := RunTrustedDealer(testConfig512(dir))
	if err != nil {
		t.Fatalf("RunTrustedDealer failed: %v", err)
	}

	pk, err := LoadPublicKey(filepath.Join(dir, "publickey.json"))
	if err != nil {
		t.Fatalf("LoadPublicKey failed: %v", err)
	}

	if pk.G.Cmp(result.PublicKey.G) != 0 {
		t.Error("G mismatch")
	}
	if pk.P.Cmp(result.PublicKey.P) != 0 {
		t.Error("P mismatch")
	}
	if pk.Y.Cmp(result.PublicKey.Y) != 0 {
		t.Error("Y mismatch")
	}
}

// --- Share loading ---

func TestLoadScalarSharesFromCeremony(t *testing.T) {
	dir := t.TempDir()

	result, err := RunTrustedDealer(testConfig512(dir))
	if err != nil {
		t.Fatalf("RunTrustedDealer failed: %v", err)
	}

	fingerprint := result.Group.Fingerprint()

	for i, path := range result.SharePaths {
		passphrase := "test-pass-" + itoa(i+1)
		share, curveType, fp, err := LoadScalarShare(path, passphrase)
		if err != nil {
			t.Fatalf("LoadScalarShare[%d] failed: %v", i, err)
		}
		if share == nil {
			t.Errorf("share %d is nil", i)
		}
		if curveType != "safeprime-512" {
			t.Errorf("share %d curve type: %s, want safeprime-512", i, curveType)
		}
		if fp != fingerprint {
			t.Errorf("share %d fingerprint mismatch: got %s, want %s", i, fp, fingerprint)
		}
	}
}

// --- End-to-end: ceremony → threshold decryption ---

func TestCeremonyThenThresholdDecrypt(t *testing.T) {
	dir := t.TempDir()

	result, err := RunTrustedDealer(testConfig512(dir))
	if err != nil {
		t.Fatalf("RunTrustedDealer failed: %v", err)
	}

	grp := result.Group

	// Load 3 of 5 shares
	shares := make([]*shamir_scalar.Share, 3)
	for i := 0; i < 3; i++ {
		passphrase := "test-pass-" + itoa(i+1)
		share, _, _, err := LoadScalarShare(result.SharePaths[i], passphrase)
		if err != nil {
			t.Fatalf("LoadScalarShare[%d]: %v", i, err)
		}
		shares[i] = share
	}

	// Encrypt a test vote with the ceremony public key
	ct, err := result.PublicKey.EncryptVote(1)
	if err != nil {
		t.Fatalf("EncryptVote: %v", err)
	}

	// Partial decryptions
	partials := make([]*elgamal.PartialDecryption, len(shares))
	for i, share := range shares {
		pd, err := elgamal.PartialDecrypt(ct, share, grp.P)
		if err != nil {
			t.Fatalf("PartialDecrypt[%d]: %v", i, err)
		}
		partials[i] = pd
	}

	// Combine and recover
	sum, err := elgamal.ThresholdDecryptVote(ct, partials, grp.Q, grp.P, grp.G, 10)
	if err != nil {
		t.Fatalf("ThresholdDecryptVote: %v", err)
	}
	if sum != 1 {
		t.Errorf("got %d, want 1", sum)
	}
}

func TestCeremonyThenThresholdDecryptHomomorphic(t *testing.T) {
	dir := t.TempDir()

	result, err := RunTrustedDealer(testConfig512(dir))
	if err != nil {
		t.Fatalf("RunTrustedDealer failed: %v", err)
	}

	grp := result.Group

	// Load 3 shares
	shares := make([]*shamir_scalar.Share, 3)
	for i := 0; i < 3; i++ {
		passphrase := "test-pass-" + itoa(i+1)
		share, _, _, err := LoadScalarShare(result.SharePaths[i], passphrase)
		if err != nil {
			t.Fatalf("LoadScalarShare[%d]: %v", i, err)
		}
		shares[i] = share
	}

	// Encrypt 3 votes, all for candidate A (vote=1)
	var ciphertexts []*elgamal.Ciphertext
	for i := 0; i < 3; i++ {
		ct, _ := result.PublicKey.EncryptVote(1)
		ciphertexts = append(ciphertexts, ct)
	}

	// Homomorphic sum
	sum, err := elgamal.AddMany(ciphertexts, grp.P)
	if err != nil {
		t.Fatalf("AddMany: %v", err)
	}

	// Threshold decrypt
	partials := make([]*elgamal.PartialDecryption, len(shares))
	for i, share := range shares {
		pd, err := elgamal.PartialDecrypt(sum, share, grp.P)
		if err != nil {
			t.Fatalf("PartialDecrypt[%d]: %v", i, err)
		}
		partials[i] = pd
	}

	result3, err := elgamal.ThresholdDecryptVote(sum, partials, grp.Q, grp.P, grp.G, 10)
	if err != nil {
		t.Fatalf("ThresholdDecryptVote: %v", err)
	}
	if result3 != 3 {
		t.Errorf("got %d, want 3", result3)
	}
}

// --- ReconstructScalar (temporary bridge) ---

func TestReconstructScalar(t *testing.T) {
	dir := t.TempDir()

	result, err := RunTrustedDealer(testConfig512(dir))
	if err != nil {
		t.Fatalf("RunTrustedDealer failed: %v", err)
	}

	grp := result.Group

	// Load 3 shares
	shares := make([]*shamir_scalar.Share, 3)
	for i := 0; i < 3; i++ {
		passphrase := "test-pass-" + itoa(i+1)
		share, _, _, err := LoadScalarShare(result.SharePaths[i], passphrase)
		if err != nil {
			t.Fatalf("LoadScalarShare[%d]: %v", i, err)
		}
		shares[i] = share
	}

	// Reconstruct x
	x, err := ReconstructScalar(shares, grp.Q)
	if err != nil {
		t.Fatalf("ReconstructScalar failed: %v", err)
	}
	if x.Sign() <= 0 {
		t.Error("reconstructed x is not positive")
	}

	// Verify: reconstruct should produce a scalar that decrypts correctly
	sk := &elgamal.PrivateKey{
		PublicKey: *result.PublicKey,
		X:         x,
	}
	ct, _ := result.PublicKey.EncryptVote(1)
	plain, err := sk.DecryptVote(ct, 10)
	if err != nil {
		t.Fatalf("DecryptVote with reconstructed key: %v", err)
	}
	if plain != 1 {
		t.Errorf("got %d, want 1", plain)
	}

	// Verify x matches y = g^x mod p
	expectedY := new(big.Int).Exp(grp.G, x, grp.P)
	if expectedY.Cmp(result.PublicKey.Y) != 0 {
		t.Error("reconstructed x does not satisfy y = g^x mod p")
	}
}

func TestReconstructScalarRejectsNil(t *testing.T) {
	q := big.NewInt(1000003)
	_, err := ReconstructScalar([]*shamir_scalar.Share{nil, nil, nil}, q)
	if err == nil {
		t.Error("nil shares should fail")
	}
}

// --- Different thresholds ---

func TestCeremony2of3(t *testing.T) {
	dir := t.TempDir()

	result, err := RunTrustedDealer(Config{
		OutputDir:        dir,
		Threshold:        2,
		Total:            3,
		KeySizeBits:      512,
		PassphrasePrefix: "test-pass-",
	})
	if err != nil {
		t.Fatalf("RunTrustedDealer 2-of-3: %v", err)
	}

	if result.Threshold != 2 || result.Total != 3 {
		t.Errorf("threshold/total: %d/%d, want 2/3", result.Threshold, result.Total)
	}

	// Verify 2 shares decrypt correctly
	shares := make([]*shamir_scalar.Share, 2)
	for i := 0; i < 2; i++ {
		passphrase := "test-pass-" + itoa(i+1)
		share, _, _, err := LoadScalarShare(result.SharePaths[i], passphrase)
		if err != nil {
			t.Fatalf("LoadScalarShare[%d]: %v", i, err)
		}
		shares[i] = share
	}

	ct, _ := result.PublicKey.EncryptVote(1)
	partials := make([]*elgamal.PartialDecryption, 2)
	for i, share := range shares {
		pd, _ := elgamal.PartialDecrypt(ct, share, result.Group.P)
		partials[i] = pd
	}

	sum, err := elgamal.ThresholdDecryptVote(ct, partials, result.Group.Q, result.Group.P, result.Group.G, 10)
	if err != nil {
		t.Fatalf("ThresholdDecryptVote: %v", err)
	}
	if sum != 1 {
		t.Errorf("got %d, want 1", sum)
	}
}
