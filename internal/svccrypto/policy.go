// Package nvpcrypto contains the certificate, pinning and negotiation-policy
// glue for StellaVC. It deliberately contains no novel cryptography: every
// primitive is a Go standard library implementation of a published standard.
package svccrypto

import (
	"crypto/tls"
	"fmt"
)

// Policy is the key-exchange security policy enforced on a connection.
type Policy uint8

const (
	// ClassicalOnly permits classical ECDHE groups only. It exists for
	// explicit compatibility mode and must always be reported to operators.
	ClassicalOnly Policy = 0
	// Preferred offers the hybrid group first and permits a visible,
	// auditable fallback to classical groups.
	Preferred Policy = 1
	// Required offers only hybrid ML-KEM groups; a peer that cannot negotiate
	// one fails the handshake.
	Required Policy = 2
)

func (p Policy) String() string {
	switch p {
	case ClassicalOnly:
		return "classical-only"
	case Preferred:
		return "hybrid-preferred"
	case Required:
		return "hybrid-required"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(p))
	}
}

// Valid reports whether p is a known policy value.
func (p Policy) Valid() bool { return p <= Required }

// HybridCurves is the set of TLS 1.3 groups that combine a classical key
// exchange with ML-KEM. These are standardised hybrid groups
// (draft-ietf-tls-ecdhe-mlkem); the shared secret is combined by the TLS 1.3
// key schedule with full transcript binding, not by application code.
var HybridCurves = map[tls.CurveID]bool{
	tls.X25519MLKEM768:     true, // 0x11EC
	tls.SecP256r1MLKEM768:  true, // 0x11EB
	tls.SecP384r1MLKEM1024: true, // 0x11ED
	tls.MLKEM1024:          true, // 0x0202
}

// IsHybrid reports whether the negotiated group provides post-quantum
// protection for the key exchange.
func IsHybrid(c tls.CurveID) bool { return HybridCurves[c] }

// CurvePreferences returns the TLS group list for the policy. Order matters:
// the hybrid group is always preferred where permitted.
func (p Policy) CurvePreferences() []tls.CurveID {
	switch p {
	case Required:
		// A single hybrid group. No classical offer means no downgrade is
		// possible, even if a middlebox rewrites the ClientHello.
		return []tls.CurveID{tls.X25519MLKEM768}
	case ClassicalOnly:
		return []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	default:
		return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	}
}

// EnforceNegotiated verifies that the group actually negotiated satisfies the
// policy. It must be called after the handshake on both peers: TLS itself will
// already have failed for Required, but Preferred must detect a silent
// fallback so it can be recorded and, where configured, refused.
func (p Policy) EnforceNegotiated(c tls.CurveID) error {
	if !p.Valid() {
		return fmt.Errorf("nvpcrypto: invalid policy %d", uint8(p))
	}
	if p == ClassicalOnly {
		if IsHybrid(c) {
			// Hybrid is still cryptographically fine; nothing to enforce.
			return nil
		}
		return nil
	}
	if !IsHybrid(c) {
		if p == Required {
			return fmt.Errorf("nvpcrypto: hybrid key exchange required, negotiated %s", c)
		}
		return &DowngradeError{Negotiated: c}
	}
	return nil
}

// DowngradeError signals a negotiated classical group while the policy prefers
// hybrid. Callers decide whether to reject (pinned device) or record.
type DowngradeError struct{ Negotiated tls.CurveID }

func (e *DowngradeError) Error() string {
	return fmt.Sprintf("nvpcrypto: hybrid downgraded to classical group %s", e.Negotiated)
}

// IsDowngrade reports whether err is a downgrade signal.
func IsDowngrade(err error) bool {
	_, ok := err.(*DowngradeError)
	return ok
}
