package shamir_scalar

import (
	"math/big"
	"testing"
)

// testQ is a small prime for fast tests. In production, q is the group
// order from a safe prime (p = 2q + 1).
func testQ() *big.Int {
	// 2^127 - 1 (Mersenne prime, definitely prime, sufficient for tests)
	q, _ := new(big.Int).SetString("170141183460469231731687303715884105727", 10)
	return q
}

func TestSplitCombine(t *testing.T) {
	q := testQ()
	secret := big.NewInt(1234567890)

	shares, err := Split(secret, 5, 3, q)
	if err != nil {
		t.Fatalf("Split failed: %v", err)
	}
	if len(shares) != 5 {
		t.Fatalf("expected 5 shares, got %d", len(shares))
	}

	// Reconstruct from first 3
	reconstructed, err := Combine(shares[:3], q)
	if err != nil {
		t.Fatalf("Combine failed: %v", err)
	}
	if reconstructed.Cmp(secret) != 0 {
		t.Errorf("reconstructed %s, want %s", reconstructed, secret)
	}
}

func TestArbitrarySubsets(t *testing.T) {
	q := testQ()
	secret, _ := new(big.Int).SetString("98765432109876543210", 10)

	shares, err := Split(secret, 5, 3, q)
	if err != nil {
		t.Fatalf("Split failed: %v", err)
	}

	subsets := [][]int{
		{0, 1, 2}, {0, 1, 3}, {0, 1, 4},
		{0, 2, 3}, {0, 2, 4}, {0, 3, 4},
		{1, 2, 3}, {1, 2, 4}, {1, 3, 4},
		{2, 3, 4},
	}
	for _, subset := range subsets {
		selected := []Share{shares[subset[0]], shares[subset[1]], shares[subset[2]]}
		reconstructed, err := Combine(selected, q)
		if err != nil {
			t.Errorf("Combine failed for %v: %v", subset, err)
			continue
		}
		if reconstructed.Cmp(secret) != 0 {
			t.Errorf("subset %v gave wrong secret", subset)
		}
	}
}

func TestAllSharesReconstruct(t *testing.T) {
	q := testQ()
	secret := big.NewInt(42)

	shares, _ := Split(secret, 3, 3, q)
	reconstructed, err := Combine(shares, q)
	if err != nil {
		t.Fatalf("Combine failed: %v", err)
	}
	if reconstructed.Cmp(secret) != 0 {
		t.Errorf("got %s, want %s", reconstructed, secret)
	}
}

func TestInsufficientShares(t *testing.T) {
	q := testQ()
	secret := big.NewInt(1234567890)

	shares, _ := Split(secret, 5, 3, q)

	// Only 2 shares — below threshold
	reconstructed, err := Combine(shares[:2], q)
	if err != nil {
		// An error is also acceptable
		t.Logf("Combine with 2 shares returned error (acceptable): %v", err)
		return
	}

	// If no error, the result must NOT equal the secret
	if reconstructed.Cmp(secret) == 0 {
		t.Error("reconstruction with insufficient shares produced the correct secret — Shamir is broken")
	}
}

func TestLagrangeCoefficients(t *testing.T) {
	q := testQ()
	// For share IDs {1, 2, 3}, Lagrange coefficients at x=0 are:
	//   λ_1 = (0-2)(0-3) / ((1-2)(1-3)) = 6/2 = 3
	//   λ_2 = (0-1)(0-3) / ((2-1)(2-3)) = 3/(-1) = -3 mod q
	//   λ_3 = (0-1)(0-2) / ((3-1)(3-2)) = 2/2 = 1
	ids := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3)}

	l1, err := LagrangeCoefficient(big.NewInt(1), ids, q)
	if err != nil {
		t.Fatalf("LagrangeCoefficient(1): %v", err)
	}
	if l1.Cmp(big.NewInt(3)) != 0 {
		t.Errorf("λ_1 = %s, want 3", l1)
	}

	l2, err := LagrangeCoefficient(big.NewInt(2), ids, q)
	if err != nil {
		t.Fatalf("LagrangeCoefficient(2): %v", err)
	}
	expectedL2 := new(big.Int).Sub(q, big.NewInt(3)) // -3 mod q
	if l2.Cmp(expectedL2) != 0 {
		t.Errorf("λ_2 = %s, want %s", l2, expectedL2)
	}

	l3, err := LagrangeCoefficient(big.NewInt(3), ids, q)
	if err != nil {
		t.Fatalf("LagrangeCoefficient(3): %v", err)
	}
	if l3.Cmp(big.NewInt(1)) != 0 {
		t.Errorf("λ_3 = %s, want 1", l3)
	}
}

func TestLagrangeCombinesToOne(t *testing.T) {
	// For any set of share IDs, the sum of Lagrange coefficients should be 1.
	// This is a fundamental property: reconstructing the polynomial at x=0
	// from f(i_1)...f(i_t) must yield the constant term.
	q := testQ()

	for _, ids := range [][]int64{
		{1, 2, 3},
		{1, 2, 5},
		{3, 7, 11},
		{5, 10, 15, 20},
	} {
		idBig := make([]*big.Int, len(ids))
		for i, id := range ids {
			idBig[i] = big.NewInt(id)
		}

		sum := big.NewInt(0)
		for _, id := range idBig {
			lambda, err := LagrangeCoefficient(id, idBig, q)
			if err != nil {
				t.Fatalf("LagrangeCoefficient(%s): %v", id, err)
			}
			sum.Add(sum, lambda)
			sum.Mod(sum, q)
		}

		if sum.Cmp(big.NewInt(1)) != 0 {
			t.Errorf("sum of λ for %v = %s, want 1", ids, sum)
		}
	}
}

func TestSplitRejectsInvalidInput(t *testing.T) {
	q := testQ()

	// Nil secret
	if _, err := Split(nil, 5, 3, q); err == nil {
		t.Error("nil secret should fail")
	}

	// Secret out of range
	tooBig := new(big.Int).Add(q, big.NewInt(1))
	if _, err := Split(tooBig, 5, 3, q); err == nil {
		t.Error("secret >= q should fail")
	}

	// Threshold too small
	if _, err := Split(big.NewInt(1), 5, 1, q); err == nil {
		t.Error("threshold < 2 should fail")
	}

	// n < threshold
	if _, err := Split(big.NewInt(1), 2, 3, q); err == nil {
		t.Error("n < threshold should fail")
	}
}

func TestCombineRejectsDuplicates(t *testing.T) {
	q := testQ()
	shares, _ := Split(big.NewInt(100), 5, 3, q)

	// Duplicate the first share
	bad := []Share{shares[0], shares[0], shares[1]}
	_, err := Combine(bad, q)
	if err == nil {
		t.Error("duplicate share IDs should fail")
	}
}

func TestSecretZero(t *testing.T) {
	q := testQ()
	secret := big.NewInt(0)

	shares, err := Split(secret, 5, 3, q)
	if err != nil {
		t.Fatalf("Split(0): %v", err)
	}

	reconstructed, err := Combine(shares[:3], q)
	if err != nil {
		t.Fatalf("Combine: %v", err)
	}
	if reconstructed.Sign() != 0 {
		t.Errorf("got %s, want 0", reconstructed)
	}
}

func TestLargeSecret(t *testing.T) {
	q := testQ()
	// A secret close to q
	secret := new(big.Int).Sub(q, big.NewInt(1))

	shares, err := Split(secret, 5, 3, q)
	if err != nil {
		t.Fatalf("Split: %v", err)
	}

	reconstructed, err := Combine(shares[:3], q)
	if err != nil {
		t.Fatalf("Combine: %v", err)
	}
	if reconstructed.Cmp(secret) != 0 {
		t.Errorf("got %s, want %s", reconstructed, secret)
	}
}

func TestSharesAreDistinct(t *testing.T) {
	q := testQ()
	shares, _ := Split(big.NewInt(12345), 5, 3, q)

	for i := 0; i < len(shares); i++ {
		for j := i + 1; j < len(shares); j++ {
			if shares[i].Value.Cmp(shares[j].Value) == 0 {
				t.Errorf("shares %d and %d have the same value", i, j)
			}
		}
	}
}

func TestLagrangeThresholdT(t *testing.T) {
	q := testQ()
	secret := big.NewInt(777)

	for threshold := 2; threshold <= 5; threshold++ {
		shares, _ := Split(secret, 5, threshold, q)
		reconstructed, err := Combine(shares[:threshold], q)
		if err != nil {
			t.Fatalf("threshold=%d: Combine failed: %v", threshold, err)
		}
		if reconstructed.Cmp(secret) != 0 {
			t.Errorf("threshold=%d: got %s, want %s", threshold, reconstructed, secret)
		}
	}
}
