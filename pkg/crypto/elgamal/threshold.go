package elgamal

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/blockchain-voting-system/pkg/crypto/shamir_scalar"
)

// PartialDecryption is one keyholder's contribution to threshold decryption.
//
// For ciphertext (C1, C2) and share s_j, the keyholder computes
// D_j = C1^{s_j} mod p. The combiner raises each D_j to the appropriate
// Lagrange coefficient and multiplies to obtain C1^x.
type PartialDecryption struct {
	ShareID *big.Int // the ID of the keyholder who produced this
	D       *big.Int // C1^{share_value} mod p
}

// PartialDecrypt computes a keyholder's partial decryption of the ciphertext.
//
// The keyholder needs only their own share — they never see the full
// private key x. The output D_j = C1^{s_j} mod p is safe to share with
// the combiner: on its own it reveals nothing about x or the plaintext.
//
// Parameters:
//   - ct:    the ciphertext (only C1 is used for partial decryption)
//   - share: the keyholder's Shamir share (ID + Value)
//   - p:     the safe prime modulus
func PartialDecrypt(ct *Ciphertext, share *shamir_scalar.Share, p *big.Int) (*PartialDecryption, error) {
	if ct == nil || ct.C1 == nil {
		return nil, errors.New("ciphertext is nil")
	}
	if share == nil || share.ID == nil || share.Value == nil {
		return nil, errors.New("share is nil")
	}
	if p == nil {
		return nil, errors.New("p is required")
	}
	if share.Value.Sign() < 0 {
		return nil, errors.New("share value must be non-negative")
	}

	d := new(big.Int).Exp(ct.C1, share.Value, p)

	return &PartialDecryption{
		ShareID: new(big.Int).Set(share.ID),
		D:       d,
	}, nil
}

// CombinePartials reconstructs C1^x from a set of partial decryptions.
//
// Uses Lagrange coefficients over Z_q (the subgroup order) to weight each
// partial, then multiplies them in the exponent.
//
// The result is the decryption factor C1^x mod p. To recover the plaintext,
// the caller computes m = C2 · (C1^x)^{-1} mod p.
//
// Parameters:
//   - partials: at least 'threshold' partial decryptions (all from distinct shares)
//   - q:        the subgroup order (from the safe prime: p = 2q + 1)
//   - p:        the safe prime modulus
func CombinePartials(partials []*PartialDecryption, q, p *big.Int) (*big.Int, error) {
	if q == nil || p == nil {
		return nil, errors.New("q and p are required")
	}
	if len(partials) == 0 {
		return nil, errors.New("at least one partial is required")
	}

	// Validate: no nil fields, no duplicate IDs, no zero or out-of-range D.
	seen := make(map[string]bool, len(partials))
	ids := make([]*big.Int, len(partials))
	for i, pd := range partials {
		if pd == nil || pd.ShareID == nil || pd.D == nil {
			return nil, fmt.Errorf("partial %d has nil field", i)
		}
		if pd.D.Sign() <= 0 || pd.D.Cmp(p) >= 0 {
			return nil, fmt.Errorf("partial %d D out of range", i)
		}
		key := pd.ShareID.String()
		if seen[key] {
			return nil, fmt.Errorf("duplicate share ID %s", key)
		}
		seen[key] = true
		ids[i] = pd.ShareID
	}

	// Combine: C1^x = ∏ D_j^{λ_j} mod p
	result := big.NewInt(1)
	for _, pd := range partials {
		lambda, err := shamir_scalar.LagrangeCoefficient(pd.ShareID, ids, q)
		if err != nil {
			return nil, fmt.Errorf("lagrange coefficient for share %s: %w", pd.ShareID, err)
		}

		term := new(big.Int).Exp(pd.D, lambda, p)
		result.Mul(result, term)
		result.Mod(result, p)
	}

	return result, nil
}

// ThresholdDecrypt is the convenience function: combine partials and recover
// the plaintext.
//
// Returns m = C2 · (C1^x)^{-1} mod p, which for our encoding (votes as g^v)
// equals g^sum. To recover the integer sum, use DecryptVote on a PrivateKey
// with the same group parameters (or call BruteForceDiscreteLog directly).
func ThresholdDecrypt(ct *Ciphertext, partials []*PartialDecryption, q, p *big.Int) (*big.Int, error) {
	if ct == nil || ct.C2 == nil {
		return nil, errors.New("ciphertext is nil")
	}

	factor, err := CombinePartials(partials, q, p)
	if err != nil {
		return nil, err
	}

	inv := new(big.Int).ModInverse(factor, p)
	if inv == nil {
		return nil, errors.New("decryption factor not invertible mod p")
	}

	m := new(big.Int).Mul(ct.C2, inv)
	m.Mod(m, p)
	return m, nil
}

// ThresholdDecryptVote recovers the integer vote sum from a ciphertext
// using threshold decryption.
//
// Parameters:
//   - ct:      the ciphertext
//   - partials: at least 'threshold' partial decryptions
//   - q:       the subgroup order
//   - p:       the safe prime modulus
//   - g:       the group generator
//   - maxSum:  upper bound for the DLOG search
func ThresholdDecryptVote(ct *Ciphertext, partials []*PartialDecryption, q, p, g *big.Int, maxSum int64) (int64, error) {
	m, err := ThresholdDecrypt(ct, partials, q, p)
	if err != nil {
		return 0, err
	}

	current := big.NewInt(1)
	for i := int64(0); i <= maxSum; i++ {
		if current.Cmp(m) == 0 {
			return i, nil
		}
		current.Mul(current, g)
		current.Mod(current, p)
	}
	return 0, errors.New("discrete log not found within maxSum")
}
