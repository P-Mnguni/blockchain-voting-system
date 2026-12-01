package keyceremony

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/blockchain-voting-system/pkg/crypto/shamir_scalar"
)

// curveTypeForBits returns the curve type string for a given safe prime bit length.
func curveTypeForBits(bits int) string {
	return fmt.Sprintf("safeprime-%d", bits)
}

// Convenience constants for the standard curve types.
const (
	CurveTypeSafePrime1024 = "safeprime-1024"
	CurveTypeSafePrime2048 = "safeprime-2048"
)

// isSupportedCurveType reports whether the curve type string has a
// safeprime-<N> shape with a positive integer N.
func isSupportedCurveType(s string) bool {
	if !strings.HasPrefix(s, "safeprime-") {
		return false
	}
	rest := strings.TrimPrefix(s, "safeprime-")
	if rest == "" {
		return false
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ShareRecord is the on-disk envelope for an encrypted keyholder share.
//
// The ciphertext field holds the encrypted (AES-GCM) serialization of a
// sharePlaintext value. The envelope's outer fields are unencrypted so that
// loading doesn't require the passphrase until the final decrypt step.
type ShareRecord struct {
	KeyholderID      string `json:"keyholderId"`
	KDF              string `json:"kdf"`
	Iterations       int    `json:"iterations"`
	Salt             []byte `json:"salt"`
	Nonce            []byte `json:"nonce"`
	Ciphertext       []byte `json:"ciphertext"`
	CurveType        string `json:"curveType"`
	GroupFingerprint string `json:"groupFingerprint"`
}

// sharePlaintext is what gets encrypted inside the envelope.
type sharePlaintext struct {
	ShareID    string `json:"shareId"`
	ShareValue string `json:"shareValue"` // decimal string of big.Int
}

// SaveScalarShare encrypts and writes a scalar share to disk.
//
// The share is a shamir_scalar.Share over Z_q. It's encrypted with AES-GCM
// using a PBKDF2-SHA256-derived key from the passphrase. The curve type and
// group fingerprint are stored in the plaintext envelope so a loader can
// verify the share belongs to the expected ceremony before decrypting.
func SaveScalarShare(
	path string,
	keyholderID string,
	passphrase string,
	curveType string,
	share *shamir_scalar.Share,
	groupFingerprint string,
) error {
	if share == nil || share.ID == nil || share.Value == nil {
		return errors.New("share is nil")
	}
	if passphrase == "" {
		return errors.New("passphrase is required")
	}
	if !isSupportedCurveType(curveType) {
		return fmt.Errorf("unsupported curve type: %s", curveType)
	}

	plain := sharePlaintext{
		ShareID:    share.ID.String(),
		ShareValue: share.Value.String(),
	}
	plainBytes, err := json.Marshal(plain)
	if err != nil {
		return fmt.Errorf("marshal share: %w", err)
	}

	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return fmt.Errorf("generate salt: %w", err)
	}

	const iterations = 100000
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, iterations, 32)
	if err != nil {
		return fmt.Errorf("derive key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("create GCM: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plainBytes, nil)

	record := ShareRecord{
		KeyholderID:      keyholderID,
		KDF:              "pbkdf2-sha256",
		Iterations:       iterations,
		Salt:             salt,
		Nonce:            nonce,
		Ciphertext:       ciphertext,
		CurveType:        curveType,
		GroupFingerprint: groupFingerprint,
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create share directory: %w", err)
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal record: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write share: %w", err)
	}
	// Force 0600 in case umask stripped bits or the file pre-existed.
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod share: %w", err)
	}
	return nil
}

// LoadScalarShare reads and decrypts a scalar share from disk.
//
// Returns the share, the curve type, and the group fingerprint recorded in
// the envelope. The caller should verify the fingerprint matches the
// ceremony group.
func LoadScalarShare(path, passphrase string) (*shamir_scalar.Share, string, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", "", fmt.Errorf("read share file: %w", err)
	}
	var record ShareRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, "", "", fmt.Errorf("parse share record: %w", err)
	}

	if record.KDF != "pbkdf2-sha256" {
		return nil, "", "", fmt.Errorf("unsupported KDF: %s", record.KDF)
	}
	if !isSupportedCurveType(record.CurveType) {
		return nil, "", "", fmt.Errorf("unsupported curve type: %s", record.CurveType)
	}

	key, err := pbkdf2.Key(sha256.New, passphrase, record.Salt, record.Iterations, 32)
	if err != nil {
		return nil, "", "", fmt.Errorf("derive key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, "", "", fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", "", fmt.Errorf("create GCM: %w", err)
	}

	plainBytes, err := gcm.Open(nil, record.Nonce, record.Ciphertext, nil)
	if err != nil {
		return nil, "", "", fmt.Errorf("decrypt share (wrong passphrase?): %w", err)
	}

	var plain sharePlaintext
	if err := json.Unmarshal(plainBytes, &plain); err != nil {
		return nil, "", "", fmt.Errorf("parse share payload: %w", err)
	}

	id, ok := new(big.Int).SetString(plain.ShareID, 10)
	if !ok {
		return nil, "", "", errors.New("invalid share ID")
	}
	value, ok := new(big.Int).SetString(plain.ShareValue, 10)
	if !ok {
		return nil, "", "", errors.New("invalid share value")
	}

	share := &shamir_scalar.Share{ID: id, Value: value}
	return share, record.CurveType, record.GroupFingerprint, nil
}

// findScalarShares returns sorted *.share file paths in a ceremony directory.
func findScalarShares(ceremonyDir string) ([]string, error) {
	entries, err := os.ReadDir(ceremonyDir)
	if err != nil {
		return nil, fmt.Errorf("read ceremony dir: %w", err)
	}
	var paths []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".share") {
			paths = append(paths, filepath.Join(ceremonyDir, e.Name()))
		}
	}
	// Sort lexicographically so keyholder-1 comes before keyholder-2.
	// (For keyholder-10+, this would need numeric sorting; fine for the
	// 5-of-9 and 3-of-5 cases we use.)
	sortStrings(paths)
	return paths, nil
}

// sortStrings is a tiny wrapper to avoid importing sort in this file.
// We only ever call it with small slices, so insertion sort is fine.
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}
