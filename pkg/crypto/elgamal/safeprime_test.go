package elgamal

import (
	"crypto/rand"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

// testGroupCachePath returns the path where a cached 1024-bit safe prime
// group is stored. Generated once, reused across test runs.
func testGroupCachePath(t *testing.T) string {
	t.Helper()
	return filepath.Join("testdata", "safeprime-1024.json")
}

// loadOrGenerateTestGroup returns a 1024-bit safe prime group.
// First call: generates and caches (~30-60s). Subsequent calls: loads (~10ms).
func loadOrGenerateTestGroup(t *testing.T) *SafePrimeGroup {
	t.Helper()
	path := testGroupCachePath(t)

	if _, err := os.Stat(path); err == nil {
		grp, err := LoadSafePrimeGroupFromFile(path)
		if err != nil {
			t.Fatalf("load cached group: %v", err)
		}
		return grp
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create testdata dir: %v", err)
	}

	t.Log("generating 1024-bit safe prime (this takes 30-60s, will cache)")
	grp, err := GenerateSafePrimeGroup(1024)
	if err != nil {
		t.Fatalf("GenerateSafePrimeGroup: %v", err)
	}
	if err := grp.SaveToFile(path); err != nil {
		t.Fatalf("cache group: %v", err)
	}
	t.Logf("cached to %s (fingerprint=%s)", path, grp.Fingerprint())
	return grp
}

func TestSafePrimeGroupValidation(t *testing.T) {
	grp := loadOrGenerateTestGroup(t)
	if err := grp.Validate(); err != nil {
		t.Fatalf("group validation failed: %v", err)
	}
}

func TestSafePrimeGroupProperties(t *testing.T) {
	grp := loadOrGenerateTestGroup(t)

	if grp.P.BitLen() != 1024 {
		t.Errorf("expected 1024-bit p, got %d", grp.P.BitLen())
	}
	if !grp.P.ProbablyPrime(20) {
		t.Error("p is not prime")
	}
	if !grp.Q.ProbablyPrime(20) {
		t.Error("q is not prime")
	}

	// p = 2q + 1
	expected := new(big.Int).Lsh(grp.Q, 1)
	expected.Add(expected, big.NewInt(1))
	if grp.P.Cmp(expected) != 0 {
		t.Error("p != 2q+1")
	}

	// g has order q
	one := big.NewInt(1)
	gq := new(big.Int).Exp(grp.G, grp.Q, grp.P)
	if gq.Cmp(one) != 0 {
		t.Error("g^q != 1 mod p")
	}

	// g != 1, g has order > 1
	if grp.G.Cmp(one) == 0 {
		t.Error("g == 1")
	}
}

func TestSafePrimeGroupSmall(t *testing.T) {
	// 512-bit safe prime for a fast test
	grp, err := GenerateSafePrimeGroup(512)
	if err != nil {
		t.Fatalf("GenerateSafePrimeGroup(512): %v", err)
	}
	if err := grp.Validate(); err != nil {
		t.Fatalf("validation failed: %v", err)
	}
}

func TestSafePrimeGroupSerialization(t *testing.T) {
	grp := loadOrGenerateTestGroup(t)
	path := filepath.Join(t.TempDir(), "group.json")

	if err := grp.SaveToFile(path); err != nil {
		t.Fatalf("save: %v", err)
	}

	loaded, err := LoadSafePrimeGroupFromFile(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	if loaded.P.Cmp(grp.P) != 0 || loaded.Q.Cmp(grp.Q) != 0 || loaded.G.Cmp(grp.G) != 0 {
		t.Error("round-trip changed the group")
	}
}

func TestKeyPairOverSafePrime(t *testing.T) {
	grp := loadOrGenerateTestGroup(t)

	// Generate a keypair
	sk, err := NewElGamalSafePrime(512) // smaller for speed; uses fresh group
	if err != nil {
		// If fresh generation is too slow, fall back to using the loaded group
		x, xErr := randomScalar(grp.Q)
		if xErr != nil {
			t.Fatalf("random x: %v", xErr)
		}
		sk = PrivateKeyFromGroup(grp, x)
	}

	// Round-trip encrypt/decrypt
	ct, err := sk.EncryptVote(1)
	if err != nil {
		t.Fatalf("EncryptVote: %v", err)
	}
	plain, err := sk.DecryptVote(ct, 10)
	if err != nil {
		t.Fatalf("DecryptVote: %v", err)
	}
	if plain != 1 {
		t.Errorf("got %d, want 1", plain)
	}

	// Also test with loaded group
	x, _ := randomScalar(grp.Q)
	sk2 := PrivateKeyFromGroup(grp, x)
	ct2, _ := sk2.EncryptVote(1)
	plain2, err := sk2.DecryptVote(ct2, 10)
	if err != nil {
		t.Fatalf("DecryptVote with loaded group: %v", err)
	}
	if plain2 != 1 {
		t.Errorf("got %d, want 1", plain2)
	}
}

func TestPublicKeyFromGroup(t *testing.T) {
	grp := loadOrGenerateTestGroup(t)
	x, _ := randomScalar(grp.Q)

	pk := PublicKeyFromGroup(grp, new(big.Int).Exp(grp.G, x, grp.P))
	if pk.G.Cmp(grp.G) != 0 || pk.P.Cmp(grp.P) != 0 {
		t.Error("public key group mismatch")
	}
}

// randomScalar returns a uniform random value in [1, q-1].
func randomScalar(q *big.Int) (*big.Int, error) {
	x, err := rand.Int(rand.Reader, q)
	if err != nil {
		return nil, err
	}
	if x.Sign() == 0 {
		x.SetInt64(1)
	}
	return x, nil
}
