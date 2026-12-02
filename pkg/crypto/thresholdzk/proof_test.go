package thresholdzk

import (
	"crypto/rand"
	"math/big"
	"os"
	"testing"

	"github.com/blockchain-voting-system/pkg/crypto/elgamal"
	"github.com/blockchain-voting-system/pkg/crypto/shamir_scalar"
)

var cachedGroup *elgamal.SafePrimeGroup

func TestMain(m *testing.M) {
	var err error
	cachedGroup, err = elgamal.GenerateSafePrimeGroup(512)
	if err != nil {
		panic("failed to generate test safe prime: " + err.Error())
	}
	if err := cachedGroup.Validate(); err != nil {
		panic("generated test group is invalid: " + err.Error())
	}
	os.Exit(m.Run())
}

func testGroup(t *testing.T) *elgamal.SafePrimeGroup {
	t.Helper()
	return cachedGroup
}

func randomInRange(t *testing.T, max *big.Int) *big.Int {
	t.Helper()
	v, err := rand.Int(rand.Reader, max)
	if err != nil {
		t.Fatalf("random: %v", err)
	}
	if v.Sign() == 0 {
		v.SetInt64(1)
	}
	return v
}

func TestSingleKeyholderProof(t *testing.T) {
	// Degenerate case: threshold = 1, one keyholder. Should work with
	// lambda = 1, share = x, etc. Proves the protocol reduces correctly.
	grp := testGroup(t)

	// "Keyholder" with the full key (synthetic 1-of-1)
	x := randomInRange(t, grp.Q)
	y := new(big.Int).Exp(grp.G, x, grp.P)

	// Encrypt a vote (m = g^1 = g)
	ct, err := (&elgamal.PublicKey{G: grp.G, P: grp.P, Y: y}).EncryptVote(1)
	if err != nil {
		t.Fatalf("EncryptVote: %v", err)
	}
	m := new(big.Int).Set(grp.G) // g^1

	// Round 1: commit
	r := randomInRange(t, grp.Q)
	lambda := big.NewInt(1) // single share, coefficient = 1
	A, B, err := Commit(r, lambda, grp.G, ct.C1, grp.P, grp.Q)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Aggregate: with one commitment, A and B are just A_j and B_j
	commitments := []*KeyholderCommitment{
		{ShareID: big.NewInt(1), A: A, B: B},
	}
	aggA, aggB, err := AggregateCommitments(commitments, grp.P)
	if err != nil {
		t.Fatalf("AggregateCommitments: %v", err)
	}

	// C2/m
	mInv := new(big.Int).ModInverse(m, grp.P)
	c2OverM := new(big.Int).Mul(ct.C2, mInv)
	c2OverM.Mod(c2OverM, grp.P)

	// Challenge
	c, err := Challenge(grp.G, y, ct.C1, c2OverM, aggA, aggB, grp.P, grp.Q)
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}

	// Response
	S, err := Respond(r, lambda, x, c, grp.Q)
	if err != nil {
		t.Fatalf("Respond: %v", err)
	}

	responses := []*KeyholderResponse{
		{ShareID: big.NewInt(1), S: S},
	}
	aggS, err := AggregateResponses(responses, grp.Q)
	if err != nil {
		t.Fatalf("AggregateResponses: %v", err)
	}

	// Verify
	if !Verify(grp.G, y, ct.C1, c2OverM, aggA, aggB, aggS, grp.P, grp.Q) {
		t.Fatal("proof verification failed for single-keyholder case")
	}
}

func TestThreshold2of3(t *testing.T) {
	grp := testGroup(t)

	// Generate a keypair
	x := randomInRange(t, grp.Q)
	pk := &elgamal.PublicKey{G: grp.G, P: grp.P, Y: new(big.Int).Exp(grp.G, x, grp.P)}

	// Split x into 3 shares, threshold 2
	shares, err := shamir_scalar.Split(x, 3, 2, grp.Q)
	if err != nil {
		t.Fatalf("Split: %v", err)
	}

	// Encrypt a vote
	ct, err := pk.EncryptVote(1)
	if err != nil {
		t.Fatalf("EncryptVote: %v", err)
	}
	m := new(big.Int).Set(grp.G)

	// Use shares 0 and 2 (arbitrary subset)
	selected := []shamir_scalar.Share{shares[0], shares[2]}

	// Compute Lagrange coefficients for the selected subset
	ids := []*big.Int{selected[0].ID, selected[1].ID}
	lambdas := make([]*big.Int, len(selected))
	for i, share := range selected {
		lambda, err := shamir_scalar.LagrangeCoefficient(share.ID, ids, grp.Q)
		if err != nil {
			t.Fatalf("LagrangeCoefficient[%d]: %v", i, err)
		}
		lambdas[i] = lambda
	}

	// Round 1: each keyholder commits
	commitments := make([]*KeyholderCommitment, len(selected))
	rs := make([]*big.Int, len(selected))
	for i, share := range selected {
		rs[i] = randomInRange(t, grp.Q)
		a, b, err := Commit(rs[i], lambdas[i], grp.G, ct.C1, grp.P, grp.Q)
		if err != nil {
			t.Fatalf("Commit[%d]: %v", i, err)
		}
		commitments[i] = &KeyholderCommitment{ShareID: share.ID, A: a, B: b}
	}

	// Round 2: aggregate commitments
	aggA, aggB, err := AggregateCommitments(commitments, grp.P)
	if err != nil {
		t.Fatalf("AggregateCommitments: %v", err)
	}

	// Round 3: challenge
	mInv := new(big.Int).ModInverse(m, grp.P)
	c2OverM := new(big.Int).Mul(ct.C2, mInv)
	c2OverM.Mod(c2OverM, grp.P)
	c, err := Challenge(grp.G, pk.Y, ct.C1, c2OverM, aggA, aggB, grp.P, grp.Q)
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}

	// Round 4: each keyholder responds
	responses := make([]*KeyholderResponse, len(selected))
	for i, share := range selected {
		sj, err := Respond(rs[i], lambdas[i], share.Value, c, grp.Q)
		if err != nil {
			t.Fatalf("Respond[%d]: %v", i, err)
		}
		responses[i] = &KeyholderResponse{ShareID: share.ID, S: sj}
	}

	// Round 5: aggregate responses
	aggS, err := AggregateResponses(responses, grp.Q)
	if err != nil {
		t.Fatalf("AggregateResponses: %v", err)
	}

	// Verify
	if !Verify(grp.G, pk.Y, ct.C1, c2OverM, aggA, aggB, aggS, grp.P, grp.Q) {
		t.Fatal("proof verification failed for 2-of-3")
	}
}

func TestThresholdProofAllSubsets(t *testing.T) {
	grp := testGroup(t)

	x := randomInRange(t, grp.Q)
	pk := &elgamal.PublicKey{G: grp.G, P: grp.P, Y: new(big.Int).Exp(grp.G, x, grp.P)}

	shares, err := shamir_scalar.Split(x, 5, 3, grp.Q)
	if err != nil {
		t.Fatalf("Split: %v", err)
	}

	ct, err := pk.EncryptVote(1)
	if err != nil {
		t.Fatalf("EncryptVote: %v", err)
	}
	m := new(big.Int).Set(grp.G)
	mInv := new(big.Int).ModInverse(m, grp.P)
	c2OverM := new(big.Int).Mul(ct.C2, mInv)
	c2OverM.Mod(c2OverM, grp.P)

	// All 10 subsets of size 3
	subsets := [][]int{
		{0, 1, 2}, {0, 1, 3}, {0, 1, 4},
		{0, 2, 3}, {0, 2, 4}, {0, 3, 4},
		{1, 2, 3}, {1, 2, 4}, {1, 3, 4},
		{2, 3, 4},
	}

	for _, subset := range subsets {
		t.Run("", func(t *testing.T) {
			selected := make([]shamir_scalar.Share, len(subset))
			for i, idx := range subset {
				selected[i] = shares[idx]
			}

			ids := make([]*big.Int, len(selected))
			for i, s := range selected {
				ids[i] = s.ID
			}
			lambdas := make([]*big.Int, len(selected))
			for i, s := range selected {
				lambda, err := shamir_scalar.LagrangeCoefficient(s.ID, ids, grp.Q)
				if err != nil {
					t.Fatalf("Lagrange[%d]: %v", i, err)
				}
				lambdas[i] = lambda
			}

			commitments := make([]*KeyholderCommitment, len(selected))
			rs := make([]*big.Int, len(selected))
			for i, s := range selected {
				rs[i] = randomInRange(t, grp.Q)
				a, b, _ := Commit(rs[i], lambdas[i], grp.G, ct.C1, grp.P, grp.Q)
				commitments[i] = &KeyholderCommitment{ShareID: s.ID, A: a, B: b}
			}

			aggA, aggB, _ := AggregateCommitments(commitments, grp.P)
			c, _ := Challenge(grp.G, pk.Y, ct.C1, c2OverM, aggA, aggB, grp.P, grp.Q)

			responses := make([]*KeyholderResponse, len(selected))
			for i, s := range selected {
				sj, _ := Respond(rs[i], lambdas[i], s.Value, c, grp.Q)
				responses[i] = &KeyholderResponse{ShareID: s.ID, S: sj}
			}

			aggS, _ := AggregateResponses(responses, grp.Q)
			if !Verify(grp.G, pk.Y, ct.C1, c2OverM, aggA, aggB, aggS, grp.P, grp.Q) {
				t.Errorf("subset %v failed verification", subset)
			}
		})
	}
}

func TestTamperedResponseFails(t *testing.T) {
	grp := testGroup(t)

	x := randomInRange(t, grp.Q)
	pk := &elgamal.PublicKey{G: grp.G, P: grp.P, Y: new(big.Int).Exp(grp.G, x, grp.P)}

	shares, _ := shamir_scalar.Split(x, 3, 2, grp.Q)
	ct, _ := pk.EncryptVote(1)
	m := new(big.Int).Set(grp.G)
	mInv := new(big.Int).ModInverse(m, grp.P)
	c2OverM := new(big.Int).Mul(ct.C2, mInv)
	c2OverM.Mod(c2OverM, grp.P)

	selected := shares[:2]
	ids := []*big.Int{selected[0].ID, selected[1].ID}
	lambdas := make([]*big.Int, 2)
	for i, s := range selected {
		lambdas[i], _ = shamir_scalar.LagrangeCoefficient(s.ID, ids, grp.Q)
	}

	commitments := make([]*KeyholderCommitment, 2)
	rs := make([]*big.Int, 2)
	for i, s := range selected {
		rs[i] = randomInRange(t, grp.Q)
		a, b, _ := Commit(rs[i], lambdas[i], grp.G, ct.C1, grp.P, grp.Q)
		commitments[i] = &KeyholderCommitment{ShareID: s.ID, A: a, B: b}
	}

	aggA, aggB, _ := AggregateCommitments(commitments, grp.P)
	c, _ := Challenge(grp.G, pk.Y, ct.C1, c2OverM, aggA, aggB, grp.P, grp.Q)

	responses := make([]*KeyholderResponse, 2)
	for i, s := range selected {
		sj, _ := Respond(rs[i], lambdas[i], s.Value, c, grp.Q)
		// Tamper with the first response
		if i == 0 {
			sj = new(big.Int).Add(sj, big.NewInt(1))
		}
		responses[i] = &KeyholderResponse{ShareID: s.ID, S: sj}
	}

	aggS, _ := AggregateResponses(responses, grp.Q)
	if Verify(grp.G, pk.Y, ct.C1, c2OverM, aggA, aggB, aggS, grp.P, grp.Q) {
		t.Error("tampered response should fail verification")
	}
}

func TestTamperedCommitmentFails(t *testing.T) {
	grp := testGroup(t)

	x := randomInRange(t, grp.Q)
	pk := &elgamal.PublicKey{G: grp.G, P: grp.P, Y: new(big.Int).Exp(grp.G, x, grp.P)}

	shares, _ := shamir_scalar.Split(x, 3, 2, grp.Q)
	ct, _ := pk.EncryptVote(1)
	m := new(big.Int).Set(grp.G)
	mInv := new(big.Int).ModInverse(m, grp.P)
	c2OverM := new(big.Int).Mul(ct.C2, mInv)
	c2OverM.Mod(c2OverM, grp.P)

	selected := shares[:2]
	ids := []*big.Int{selected[0].ID, selected[1].ID}
	lambdas := make([]*big.Int, 2)
	for i, s := range selected {
		lambdas[i], _ = shamir_scalar.LagrangeCoefficient(s.ID, ids, grp.Q)
	}

	commitments := make([]*KeyholderCommitment, 2)
	rs := make([]*big.Int, 2)
	for i, s := range selected {
		rs[i] = randomInRange(t, grp.Q)
		a, b, _ := Commit(rs[i], lambdas[i], grp.G, ct.C1, grp.P, grp.Q)
		// Tamper with the first commitment's A
		if i == 0 {
			a = new(big.Int).Add(a, big.NewInt(1))
		}
		commitments[i] = &KeyholderCommitment{ShareID: s.ID, A: a, B: b}
	}

	aggA, aggB, _ := AggregateCommitments(commitments, grp.P)
	c, _ := Challenge(grp.G, pk.Y, ct.C1, c2OverM, aggA, aggB, grp.P, grp.Q)

	responses := make([]*KeyholderResponse, 2)
	for i, s := range selected {
		sj, _ := Respond(rs[i], lambdas[i], s.Value, c, grp.Q)
		responses[i] = &KeyholderResponse{ShareID: s.ID, S: sj}
	}

	aggS, _ := AggregateResponses(responses, grp.Q)
	if Verify(grp.G, pk.Y, ct.C1, c2OverM, aggA, aggB, aggS, grp.P, grp.Q) {
		t.Error("tampered commitment should fail verification")
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	grp := testGroup(t)

	x := randomInRange(t, grp.Q)
	pk := &elgamal.PublicKey{G: grp.G, P: grp.P, Y: new(big.Int).Exp(grp.G, x, grp.P)}

	shares, _ := shamir_scalar.Split(x, 3, 2, grp.Q)
	ct, _ := pk.EncryptVote(1)
	m := new(big.Int).Set(grp.G)
	mInv := new(big.Int).ModInverse(m, grp.P)
	c2OverM := new(big.Int).Mul(ct.C2, mInv)
	c2OverM.Mod(c2OverM, grp.P)

	selected := shares[:2]
	ids := []*big.Int{selected[0].ID, selected[1].ID}
	lambdas := make([]*big.Int, 2)
	for i, s := range selected {
		lambdas[i], _ = shamir_scalar.LagrangeCoefficient(s.ID, ids, grp.Q)
	}

	commitments := make([]*KeyholderCommitment, 2)
	rs := make([]*big.Int, 2)
	for i, s := range selected {
		rs[i] = randomInRange(t, grp.Q)
		a, b, _ := Commit(rs[i], lambdas[i], grp.G, ct.C1, grp.P, grp.Q)
		commitments[i] = &KeyholderCommitment{ShareID: s.ID, A: a, B: b}
	}

	aggA, aggB, _ := AggregateCommitments(commitments, grp.P)
	c, _ := Challenge(grp.G, pk.Y, ct.C1, c2OverM, aggA, aggB, grp.P, grp.Q)

	responses := make([]*KeyholderResponse, 2)
	for i, s := range selected {
		sj, _ := Respond(rs[i], lambdas[i], s.Value, c, grp.Q)
		responses[i] = &KeyholderResponse{ShareID: s.ID, S: sj}
	}

	aggS, _ := AggregateResponses(responses, grp.Q)

	// Tamper with the ciphertext C1
	tamperedC1 := new(big.Int).Add(ct.C1, big.NewInt(1))
	if Verify(grp.G, pk.Y, tamperedC1, c2OverM, aggA, aggB, aggS, grp.P, grp.Q) {
		t.Error("tampered ciphertext should fail verification")
	}
}

func TestWrongClaimedPlaintextFails(t *testing.T) {
	grp := testGroup(t)

	x := randomInRange(t, grp.Q)
	pk := &elgamal.PublicKey{G: grp.G, P: grp.P, Y: new(big.Int).Exp(grp.G, x, grp.P)}

	shares, _ := shamir_scalar.Split(x, 3, 2, grp.Q)
	ct, _ := pk.EncryptVote(1)

	// Real plaintext is g^1
	mReal := new(big.Int).Set(grp.G)
	mInv := new(big.Int).ModInverse(mReal, grp.P)
	c2OverM := new(big.Int).Mul(ct.C2, mInv)
	c2OverM.Mod(c2OverM, grp.P)

	selected := shares[:2]
	ids := []*big.Int{selected[0].ID, selected[1].ID}
	lambdas := make([]*big.Int, 2)
	for i, s := range selected {
		lambdas[i], _ = shamir_scalar.LagrangeCoefficient(s.ID, ids, grp.Q)
	}

	commitments := make([]*KeyholderCommitment, 2)
	rs := make([]*big.Int, 2)
	for i, s := range selected {
		rs[i] = randomInRange(t, grp.Q)
		a, b, _ := Commit(rs[i], lambdas[i], grp.G, ct.C1, grp.P, grp.Q)
		commitments[i] = &KeyholderCommitment{ShareID: s.ID, A: a, B: b}
	}

	aggA, aggB, _ := AggregateCommitments(commitments, grp.P)
	c, _ := Challenge(grp.G, pk.Y, ct.C1, c2OverM, aggA, aggB, grp.P, grp.Q)

	responses := make([]*KeyholderResponse, 2)
	for i, s := range selected {
		sj, _ := Respond(rs[i], lambdas[i], s.Value, c, grp.Q)
		responses[i] = &KeyholderResponse{ShareID: s.ID, S: sj}
	}

	aggS, _ := AggregateResponses(responses, grp.Q)

	// Verify with the WRONG plaintext (g^0 = 1 instead of g^1)
	mFake := big.NewInt(1)
	mInvFake := new(big.Int).ModInverse(mFake, grp.P)
	c2OverMFake := new(big.Int).Mul(ct.C2, mInvFake)
	c2OverMFake.Mod(c2OverMFake, grp.P)

	if Verify(grp.G, pk.Y, ct.C1, c2OverMFake, aggA, aggB, aggS, grp.P, grp.Q) {
		t.Error("proof should fail for wrong plaintext")
	}
}

func TestAggregateRejectsDuplicates(t *testing.T) {
	grp := testGroup(t)
	id := big.NewInt(1)
	c := &KeyholderCommitment{ShareID: id, A: grp.G, B: grp.G}
	if _, _, err := AggregateCommitments([]*KeyholderCommitment{c, c}, grp.P); err == nil {
		t.Error("duplicate commitment IDs should fail")
	}
}

func TestRespondRejectsNil(t *testing.T) {
	if _, err := Respond(nil, big.NewInt(1), big.NewInt(1), big.NewInt(1), big.NewInt(11)); err == nil {
		t.Error("nil r should fail")
	}
}
