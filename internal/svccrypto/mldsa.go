package svccrypto

import (
	"crypto"
	"crypto/mldsa"
	"fmt"
)

// KeyAlgorithm selects the long-term certificate signature algorithm.
//
// Ed25519 is the current default. ML-DSA-65 (FIPS 204) is the post-quantum
// candidate; both are provided by the Go standard library, no custom
// cryptography is involved.
type KeyAlgorithm string

const (
	// AlgorithmEd25519 is the existing long-term identity algorithm.
	AlgorithmEd25519 KeyAlgorithm = "ed25519"
	// AlgorithmMLDSA65 is the NIST category-3 post-quantum signature algorithm.
	AlgorithmMLDSA65 KeyAlgorithm = "ml-dsa-65"
)

// KeyAlgorithmFromString normalises a configuration value; empty means Ed25519.
func KeyAlgorithmFromString(s string) (KeyAlgorithm, error) {
	switch KeyAlgorithm(s) {
	case "", AlgorithmEd25519:
		return AlgorithmEd25519, nil
	case AlgorithmMLDSA65:
		return AlgorithmMLDSA65, nil
	default:
		return "", fmt.Errorf("svccrypto: unsupported identity algorithm %q", s)
	}
}

// NewSignerWith returns a fresh private key for alg.
func NewSignerWith(alg KeyAlgorithm) (crypto.Signer, error) {
	switch alg {
	case "", AlgorithmEd25519:
		return NewSigner()
	case AlgorithmMLDSA65:
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, fmt.Errorf("svccrypto: generate ml-dsa-65 key: %w", err)
		}
		return key, nil
	default:
		return nil, fmt.Errorf("svccrypto: unsupported identity algorithm %q", alg)
	}
}
