package keyceremony

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/blockchain-voting-system/pkg/crypto/elgamal"
	"github.com/blockchain-voting-system/pkg/crypto/shamir_scalar"
)

// Config controls a single trusted-dealer ceremony.
type Config struct {
	OutputDir        string // where to write shares + public key + metadata
	Threshold        int    // e.g. 3
	Total            int    // e.g. 5
	KeySizeBits      int    // safe prime size: 512 for tests, 1024/2048 for production
	PassphrasePrefix string // e.g. "dev-keyholder-"
}

// Result describes what the ceremony produced.
type Result struct {
	PublicKey    *elgamal.PublicKey
	Group        *elgamal.SafePrimeGroup
	SharePaths   []string
	KeyholderIDs []string
	Threshold    int
	Total        int
}

// CeremonyMetadata is written to ceremony.json.
//
// It records the group parameters (p, q, g) and the threshold so the tally
// service can reconstruct the group without needing a separate group file.
// The private key is NEVER written here — it doesn't exist after the
// ceremony returns.
type CeremonyMetadata struct {
	Threshold        int    `json:"threshold"`
	Total            int    `json:"total"`
	KeySizeBits      int    `json:"keySizeBits"`
	CurveType        string `json:"curveType"`
	GroupFingerprint string `json:"groupFingerprint"`
	P                string `json:"p"`
	Q                string `json:"q"`
	G                string `json:"g"`
	CreatedAt        int64  `json:"createdAt"`
}

// RunTrustedDealer generates a safe prime group, an ElGamal keypair over it,
// and shares of the private scalar.
//
// The private key x exists only transiently inside this function. It is:
//  1. Generated as a random scalar in [1, Q-1]
//  2. Split into Shamir shares over Z_Q
//  3. Encrypted to disk (each share with its own passphrase)
//  4. Dropped when this function returns
//
// No caller ever has access to x. This is a "trusted dealer" model: the
// dealer briefly had x in memory, but did not store it and does not return
// it. Production replaces this with a distributed key generation protocol
// where no single party ever has x, even transiently.
func RunTrustedDealer(cfg Config) (*Result, error) {
	if cfg.OutputDir == "" {
		return nil, errors.New("output directory is required")
	}
	if cfg.Threshold < 2 || cfg.Threshold > cfg.Total {
		return nil, errors.New("threshold must be in [2, total]")
	}
	if cfg.KeySizeBits == 0 {
		cfg.KeySizeBits = 1024
	}
	if cfg.KeySizeBits < 512 || cfg.KeySizeBits%2 != 0 {
		return nil, errors.New("KeySizeBits must be >= 512 and even")
	}
	if cfg.PassphrasePrefix == "" {
		return nil, errors.New("passphrase prefix is required")
	}

	curveType := curveTypeForBits(cfg.KeySizeBits)

	// 1. Generate safe prime group (p = 2q+1, g has order q)
	grp, err := elgamal.GenerateSafePrimeGroup(cfg.KeySizeBits)
	if err != nil {
		return nil, fmt.Errorf("generate safe prime group: %w", err)
	}

	// 2. Generate private scalar x in [1, Q-1]
	x, err := randomScalar(grp.Q)
	if err != nil {
		return nil, fmt.Errorf("generate private scalar: %w", err)
	}

	// 3. Compute public key y = g^x mod p
	sk := elgamal.PrivateKeyFromGroup(grp, x)

	// 4. Split x into Shamir shares over Z_Q
	shares, err := shamir_scalar.Split(x, cfg.Total, cfg.Threshold, grp.Q)
	if err != nil {
		return nil, fmt.Errorf("split scalar: %w", err)
	}

	// 5. Write encrypted shares to disk
	if err := os.MkdirAll(cfg.OutputDir, 0o700); err != nil {
		return nil, fmt.Errorf("create output dir: %w", err)
	}

	fingerprint := grp.Fingerprint()
	sharePaths := make([]string, len(shares))
	keyholderIDs := make([]string, len(shares))
	for i := range shares {
		id := fmt.Sprintf("keyholder-%d", i+1)
		keyholderIDs[i] = id
		path := filepath.Join(cfg.OutputDir, id+".share")
		sharePaths[i] = path

		passphrase := cfg.PassphrasePrefix + fmt.Sprintf("%d", i+1)
		if err := SaveScalarShare(path, id, passphrase, curveType, &shares[i], fingerprint); err != nil {
			return nil, fmt.Errorf("save share %d: %w", i+1, err)
		}
	}

	// 6. Write public key (unencrypted, it's public)
	pkJSON, err := marshalPublicKey(sk.PublicKey)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(cfg.OutputDir, "publickey.json"), pkJSON, 0o644); err != nil {
		return nil, fmt.Errorf("write public key: %w", err)
	}

	// 7. Write ceremony metadata (includes group parameters, so the tally
	//    service can reconstruct the group from this file alone)
	meta := CeremonyMetadata{
		Threshold:        cfg.Threshold,
		Total:            cfg.Total,
		KeySizeBits:      cfg.KeySizeBits,
		CurveType:        curveType,
		GroupFingerprint: fingerprint,
		P:                grp.P.String(),
		Q:                grp.Q.String(),
		G:                grp.G.String(),
		CreatedAt:        time.Now().Unix(),
	}
	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal ceremony metadata: %w", err)
	}
	if err := os.WriteFile(filepath.Join(cfg.OutputDir, "ceremony.json"), metaJSON, 0o644); err != nil {
		return nil, fmt.Errorf("write ceremony metadata: %w", err)
	}

	// x is now out of scope. It will be garbage-collected.
	_ = sk

	return &Result{
		PublicKey:    &sk.PublicKey,
		Group:        grp,
		SharePaths:   sharePaths,
		KeyholderIDs: keyholderIDs,
		Threshold:    cfg.Threshold,
		Total:        cfg.Total,
	}, nil
}

// LoadPublicKey reads a public key written by RunTrustedDealer.
func LoadPublicKey(path string) (*elgamal.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	var raw struct{ G, P, Y string }
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	g, ok := newBigInt(raw.G)
	if !ok {
		return nil, errors.New("invalid G")
	}
	p, ok := newBigInt(raw.P)
	if !ok {
		return nil, errors.New("invalid P")
	}
	y, ok := newBigInt(raw.Y)
	if !ok {
		return nil, errors.New("invalid Y")
	}
	return &elgamal.PublicKey{G: g, P: p, Y: y}, nil
}

// LoadCeremonyMetadata reads ceremony.json from the given directory.
func LoadCeremonyMetadata(dir string) (*CeremonyMetadata, error) {
	data, err := os.ReadFile(filepath.Join(dir, "ceremony.json"))
	if err != nil {
		return nil, fmt.Errorf("read ceremony metadata: %w", err)
	}
	var meta CeremonyMetadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("parse ceremony metadata: %w", err)
	}
	return &meta, nil
}

// LoadCeremonyGroup reads the safe prime group from the ceremony directory.
// Group parameters are public, so this is safe to call without passphrases.
func LoadCeremonyGroup(ceremonyDir string) (*elgamal.SafePrimeGroup, error) {
	meta, err := LoadCeremonyMetadata(ceremonyDir)
	if err != nil {
		return nil, err
	}
	p, ok := newBigInt(meta.P)
	if !ok {
		return nil, errors.New("invalid P in ceremony metadata")
	}
	q, ok := newBigInt(meta.Q)
	if !ok {
		return nil, errors.New("invalid Q in ceremony metadata")
	}
	g, ok := newBigInt(meta.G)
	if !ok {
		return nil, errors.New("invalid G in ceremony metadata")
	}
	return &elgamal.SafePrimeGroup{P: p, Q: q, G: g}, nil
}

// --- temporary bridge for Milestone 5A.1d ---
//
// ReconstructScalar combines scalar shares to recover the original private
// scalar x. This is provided for backward compatibility with the current
// tally service (which still expects a full private key for ZK proof
// generation).
//
// THIS FUNCTION IS DEPRECATED and will be removed in 5A.1e when the tally
// service is rewritten to use true threshold decryption with distributed
// ZK proofs. Do not use it in new code.
func ReconstructScalar(shares []*shamir_scalar.Share, q *big.Int) (*big.Int, error) {
	// shamir_scalar.Combine expects []Share (values), but we take
	// []*Share (pointers) for the ceremony API symmetry with
	// LoadScalarShare. Dereference here.
	values := make([]shamir_scalar.Share, len(shares))
	for i, s := range shares {
		if s == nil {
			return nil, fmt.Errorf("nil share at index %d", i)
		}
		values[i] = *s
	}
	return shamir_scalar.Combine(values, q)
}

// --- helpers ---

func marshalPublicKey(pk elgamal.PublicKey) ([]byte, error) {
	return json.Marshal(map[string]string{
		"G": pk.G.String(),
		"P": pk.P.String(),
		"Y": pk.Y.String(),
	})
}

// randomScalar returns uniform x in [1, q-1].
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

func newBigInt(s string) (*big.Int, bool) {
	if s == "" {
		return nil, false
	}
	return new(big.Int).SetString(s, 10)
}
