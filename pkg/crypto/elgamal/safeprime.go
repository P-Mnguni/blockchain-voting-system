package elgamal

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
)

// SafePrimeGroup holds a safe prime p, its Sophie Germain prime q = (p-1)/2,
// and a generator g of the order-q subgroup of Z_p*.
//
// Safe primes are required for threshold ElGamal because Lagrange
// interpolation happens over Z_q (a prime field), not Z_{p-1} (which is
// generally composite and not a field).
type SafePrimeGroup struct {
	P *big.Int // safe prime
	Q *big.Int // (P-1)/2, prime
	G *big.Int // generator of the order-Q subgroup
}

// GenerateSafePrimeGroup produces a safe prime p of the given bit length,
// its Sophie Germain prime q, and a generator g of the order-q subgroup.
//
// For a 1024-bit p, generation takes 30-60 seconds on a typical machine.
// For 512-bit p, generation is a few seconds. Use caching for tests.
func GenerateSafePrimeGroup(bits int) (*SafePrimeGroup, error) {
	if bits < 512 {
		return nil, fmt.Errorf("bits must be >= 512 for safe prime generation")
	}
	if bits%2 != 0 {
		return nil, fmt.Errorf("bits must be even")
	}

	for {
		// Generate candidate q of (bits-1) length
		q, err := rand.Prime(rand.Reader, bits-1)
		if err != nil {
			return nil, fmt.Errorf("generate q: %w", err)
		}

		// p = 2q + 1
		p := new(big.Int).Lsh(q, 1)
		p.Add(p, big.NewInt(1))

		// Check p has exactly 'bits' bits
		if p.BitLen() != bits {
			continue
		}

		// Check p is prime
		if !p.ProbablyPrime(20) {
			continue
		}

		// Find generator of order q
		g, err := findGeneratorOfOrderQ(p, q)
		if err != nil {
			// Shouldn't happen if p and q are prime; retry
			continue
		}

		return &SafePrimeGroup{P: p, Q: q, G: g}, nil
	}
}

// findGeneratorOfOrderQ finds the smallest positive integer g whose
// multiplicative order mod p is exactly q. Requires p = 2q+1 safe prime.
func findGeneratorOfOrderQ(p, q *big.Int) (*big.Int, error) {
	one := big.NewInt(1)
	pm1 := new(big.Int).Sub(p, one)

	for h := int64(2); h < 1000; h++ {
		g := big.NewInt(h)
		if g.Cmp(pm1) >= 0 {
			return nil, fmt.Errorf("no generator found under h=1000")
		}

		// g must not be 1 or p-1
		if g.Cmp(one) == 0 {
			continue
		}

		// g must not be p-1 (which has order 2)
		if g.Cmp(pm1) == 0 {
			continue
		}

		// Check g^q mod p == 1
		gq := new(big.Int).Exp(g, q, p)
		if gq.Cmp(one) != 0 {
			continue
		}

		// For safe prime, if g != 1 and g != p-1 and g^q == 1, then
		// ord(g) is either 1 or q. Since g != 1, ord(g) = q.
		return g, nil
	}

	return nil, fmt.Errorf("no suitable generator found")
}

// PublicKeyFromGroup constructs an ElGamal public key over the given group.
func PublicKeyFromGroup(grp *SafePrimeGroup, y *big.Int) *PublicKey {
	return &PublicKey{G: grp.G, P: grp.P, Y: y}
}

// PrivateKeyFromGroup constructs an ElGamal private key over the given group.
// The private scalar x must be in [1, Q-1].
func PrivateKeyFromGroup(grp *SafePrimeGroup, x *big.Int) *PrivateKey {
	y := new(big.Int).Exp(grp.G, x, grp.P)
	return &PrivateKey{
		PublicKey: PublicKey{G: grp.G, P: grp.P, Y: y},
		X:         x,
	}
}

// NewElGamalSafePrime generates an ElGamal keypair over a fresh safe prime
// group of the given bit length. The private scalar x is in [1, Q-1].
//
// For 1024-bit safe primes, this takes 30-60s. For 512-bit, a few seconds.
// Use GenerateSafePrimeGroup + PrivateKeyFromGroup if you already have a
// group and want to generate multiple keypairs over it.
func NewElGamalSafePrime(bits int) (*PrivateKey, error) {
	grp, err := GenerateSafePrimeGroup(bits)
	if err != nil {
		return nil, err
	}

	// x uniform in [1, Q-1]
	x, err := rand.Int(rand.Reader, grp.Q)
	if err != nil {
		return nil, fmt.Errorf("generate x: %w", err)
	}
	if x.Sign() == 0 {
		x.SetInt64(1)
	}

	return PrivateKeyFromGroup(grp, x), nil
}

// --- serialization ---

// groupJSON is the on-disk format for a SafePrimeGroup.
type groupJSON struct {
	P string `json:"p"`
	Q string `json:"q"`
	G string `json:"g"`
}

// SaveToFile writes the group to a JSON file.
func (grp *SafePrimeGroup) SaveToFile(path string) error {
	data, err := json.MarshalIndent(groupJSON{
		P: grp.P.String(),
		Q: grp.Q.String(),
		G: grp.G.String(),
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal group: %w", err)
	}
	return os.WriteFile(path, data, 0o644)
}

// LoadSafePrimeGroupFromFile reads a group from a JSON file.
func LoadSafePrimeGroupFromFile(path string) (*SafePrimeGroup, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read group file: %w", err)
	}
	var raw groupJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse group: %w", err)
	}
	p, ok := new(big.Int).SetString(raw.P, 10)
	if !ok {
		return nil, fmt.Errorf("invalid p")
	}
	q, ok := new(big.Int).SetString(raw.Q, 10)
	if !ok {
		return nil, fmt.Errorf("invalid q")
	}
	g, ok := new(big.Int).SetString(raw.G, 10)
	if !ok {
		return nil, fmt.Errorf("invalid g")
	}
	return &SafePrimeGroup{P: p, Q: q, G: g}, nil
}

// Fingerprint returns a short hash of the group parameters for logging.
func (grp *SafePrimeGroup) Fingerprint() string {
	h := sha256.New()
	h.Write(grp.P.Bytes())
	h.Write(grp.Q.Bytes())
	h.Write(grp.G.Bytes())
	sum := h.Sum(nil)
	return fmt.Sprintf("%x", sum[:8])
}

// Validate checks basic properties: p = 2q+1, both prime, g has order q.
func (grp *SafePrimeGroup) Validate() error {
	if grp.P == nil || grp.Q == nil || grp.G == nil {
		return fmt.Errorf("nil field")
	}

	// p = 2q + 1
	expectedP := new(big.Int).Lsh(grp.Q, 1)
	expectedP.Add(expectedP, big.NewInt(1))
	if grp.P.Cmp(expectedP) != 0 {
		return fmt.Errorf("p != 2q+1")
	}

	// p and q prime
	if !grp.P.ProbablyPrime(20) {
		return fmt.Errorf("p is not prime")
	}
	if !grp.Q.ProbablyPrime(20) {
		return fmt.Errorf("q is not prime")
	}

	// 1 < g < p-1
	one := big.NewInt(1)
	pm1 := new(big.Int).Sub(grp.P, one)
	if grp.G.Cmp(one) <= 0 || grp.G.Cmp(pm1) >= 0 {
		return fmt.Errorf("g out of range")
	}

	// g^q = 1 mod p
	gq := new(big.Int).Exp(grp.G, grp.Q, grp.P)
	if gq.Cmp(one) != 0 {
		return fmt.Errorf("g^q != 1 mod p")
	}

	return nil
}
