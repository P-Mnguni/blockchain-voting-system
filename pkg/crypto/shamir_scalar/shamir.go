// Package shamir_scalar implements Shamir's Secret Sharing over the
// multiplicative group of integers modulo a prime q.
//
// This is distinct from pkg/crypto/shamir, which operates byte-wise over
// GF(256). That package splits secrets as byte vectors, reconstructing the
// original bytes. This package splits a scalar (big.Int) over Z_q, which
// is required for threshold cryptography because Lagrange interpolation
// must happen over a prime field.
//
// Usage:
//
//	shares := Split(secret, 5, 3, q)   // 3-of-5 threshold over Z_q
//	secret := Combine(shares[:3], q)   // any 3 shares reconstruct
//
// The LagrangeCoefficient function is used by threshold ElGamal: each
// keyholder computes partial_i = C1^{s_i}, and the combiner raises each
// partial to lambda_i, then multiplies them to obtain C1^x.
package shamir_scalar

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
)

// Share is one piece of a split secret.
//
// The pair (ID, Value) corresponds to (x, f(x)) for the polynomial f
// evaluated at x = ID. All arithmetic is mod q.
type Share struct {
	ID    *big.Int // x-coordinate, in [1, n]
	Value *big.Int // y-coordinate, f(ID) mod q
}

// Split divides secret into n shares, requiring 'threshold' shares to
// reconstruct.
//
// The polynomial is f(z) = secret + a_1·z + ... + a_{threshold-1}·z^{t-1} mod q,
// where the a_i are uniformly random in Z_q.
//
// Secret must be in [0, q-1]; n must be >= threshold; threshold >= 2.
func Split(secret *big.Int, n, threshold int, q *big.Int) ([]Share, error) {
	if secret == nil || q == nil {
		return nil, errors.New("secret and q are required")
	}
	if secret.Sign() < 0 || secret.Cmp(q) >= 0 {
		return nil, errors.New("secret must be in [0, q-1]")
	}
	if threshold < 2 {
		return nil, errors.New("threshold must be at least 2")
	}
	if n < threshold {
		return nil, errors.New("n must be >= threshold")
	}
	if n > 0xFFFF {
		return nil, errors.New("n must be <= 65535")
	}

	// Build polynomial: coeffs[0] = secret, coeffs[1..t-1] random.
	coeffs := make([]*big.Int, threshold)
	coeffs[0] = new(big.Int).Set(secret)
	for i := 1; i < threshold; i++ {
		c, err := randInRange(q)
		if err != nil {
			return nil, fmt.Errorf("generate coefficient %d: %w", i, err)
		}
		coeffs[i] = c
	}

	// Evaluate f(z) at z = 1, 2, ..., n.
	shares := make([]Share, n)
	for i := 0; i < n; i++ {
		x := big.NewInt(int64(i + 1))
		y := evalPolynomial(coeffs, x, q)
		shares[i] = Share{ID: x, Value: y}
	}

	return shares, nil
}

// Combine reconstructs the secret from at least 'threshold' shares using
// Lagrange interpolation at zero.
//
// If fewer shares are given than the original threshold, the result will
// not equal the secret (and no error is returned — this is by design, since
// the threshold isn't recorded in the shares themselves).
func Combine(shares []Share, q *big.Int) (*big.Int, error) {
	if q == nil {
		return nil, errors.New("q is required")
	}
	if len(shares) == 0 {
		return nil, errors.New("at least one share is required")
	}
	if err := validateShares(shares, q); err != nil {
		return nil, err
	}

	result := big.NewInt(0)
	for i, share := range shares {
		lambda, err := LagrangeCoefficient(share.ID, shareIDs(shares), q)
		if err != nil {
			return nil, fmt.Errorf("lagrange coefficient for share %d: %w", i, err)
		}

		term := new(big.Int).Mul(lambda, share.Value)
		term.Mod(term, q)
		result.Add(result, term)
		result.Mod(result, q)
	}

	return result, nil
}

// LagrangeCoefficient computes the Lagrange basis coefficient at x=0 for
// the share with the given ID, given all share IDs in the set.
//
// For share set {i_1, i_2, ..., i_t}, the coefficient for share i_j is:
//
//	lambda_j = prod_{m != j} (0 - i_m) / (i_j - i_m)  mod q
//
// This is what threshold ElGamal uses: each keyholder's partial decryption
// is raised to lambda_j, and the products are combined.
func LagrangeCoefficient(id *big.Int, ids []*big.Int, q *big.Int) (*big.Int, error) {
	if id == nil || q == nil {
		return nil, errors.New("id and q are required")
	}
	if len(ids) < 2 {
		return nil, errors.New("need at least 2 share IDs for Lagrange")
	}

	// Verify id is in the set
	found := false
	for _, other := range ids {
		if other.Cmp(id) == 0 {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("id %s not in the ID set", id)
	}

	numerator := big.NewInt(1)
	denominator := big.NewInt(1)

	for _, other := range ids {
		if other.Cmp(id) == 0 {
			continue
		}

		// numerator *= (0 - other) = -other
		numerator.Mul(numerator, new(big.Int).Neg(other))
		numerator.Mod(numerator, q)

		// denominator *= (id - other)
		diff := new(big.Int).Sub(id, other)
		denominator.Mul(denominator, diff)
		denominator.Mod(denominator, q)
	}

	// lambda = numerator * denominator^{-1} mod q
	denInv := new(big.Int).ModInverse(denominator, q)
	if denInv == nil {
		return nil, fmt.Errorf("denominator not invertible mod q")
	}

	lambda := new(big.Int).Mul(numerator, denInv)
	lambda.Mod(lambda, q)
	if lambda.Sign() < 0 {
		lambda.Add(lambda, q)
	}

	return lambda, nil
}

// --- internal helpers ---

// evalPolynomial evaluates f(x) mod q using Horner's method.
func evalPolynomial(coeffs []*big.Int, x *big.Int, q *big.Int) *big.Int {
	result := new(big.Int).Set(coeffs[len(coeffs)-1])
	for i := len(coeffs) - 2; i >= 0; i-- {
		result.Mul(result, x)
		result.Mod(result, q)
		result.Add(result, coeffs[i])
		result.Mod(result, q)
	}
	return result
}

// randInRange returns a uniform random value in [0, max-1].
func randInRange(max *big.Int) (*big.Int, error) {
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return nil, err
	}
	return n, nil
}

// shareIDs extracts the ID field from a slice of shares.
func shareIDs(shares []Share) []*big.Int {
	ids := make([]*big.Int, len(shares))
	for i, s := range shares {
		ids[i] = s.ID
	}
	return ids
}

// validateShares checks for nil fields and duplicate IDs.
func validateShares(shares []Share, q *big.Int) error {
	seen := make(map[string]bool, len(shares))
	for i, s := range shares {
		if s.ID == nil || s.Value == nil {
			return fmt.Errorf("share %d has nil field", i)
		}
		if s.ID.Sign() <= 0 || s.ID.Cmp(q) >= 0 {
			return fmt.Errorf("share %d ID out of range", i)
		}
		if s.Value.Sign() < 0 || s.Value.Cmp(q) >= 0 {
			return fmt.Errorf("share %d Value out of range", i)
		}
		key := s.ID.String()
		if seen[key] {
			return fmt.Errorf("duplicate share ID %s", key)
		}
		seen[key] = true
	}
	return nil
}
