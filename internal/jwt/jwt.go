package jwt

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"os"

	jwtv5 "github.com/golang-jwt/jwt/v5"
)

// Claims is the RBAC service's view of the token. user_id is a ULID string
// minted and signed by user_service.
type Claims struct {
	UserID string `json:"user_id"`
	jwtv5.RegisteredClaims
}

// Validator verifies RS256-signed tokens using a public key loaded from disk.
// Constructed once at boot; safe for concurrent use.
type Validator struct {
	publicKey *rsa.PublicKey
}

// NewValidatorFromKey wraps an already-parsed RSA public key. Useful in tests.
func NewValidatorFromKey(pub *rsa.PublicKey) *Validator {
	return &Validator{publicKey: pub}
}

// NewValidator loads an RSA public key (PKCS#1 or PKIX PEM) from publicKeyPath.
func NewValidator(publicKeyPath string) (*Validator, error) {
	pemBytes, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return nil, fmt.Errorf("jwt: read public key %q: %w", publicKeyPath, err)
	}
	pub, err := jwtv5.ParseRSAPublicKeyFromPEM(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("jwt: parse public key: %w", err)
	}
	return &Validator{publicKey: pub}, nil
}

// Validate parses tokenStr, enforces RS256, checks expiry, and requires a
// non-empty user_id claim. Returns the claims on success.
func (v *Validator) Validate(tokenStr string) (*Claims, error) {
	claims := &Claims{}
	tok, err := jwtv5.ParseWithClaims(tokenStr, claims, func(t *jwtv5.Token) (interface{}, error) {
		// Pin RS256 — prevents alg=none and HS256-with-public-key downgrade attacks.
		if t.Method.Alg() != jwtv5.SigningMethodRS256.Alg() {
			return nil, fmt.Errorf("unexpected signing method: %s", t.Method.Alg())
		}
		return v.publicKey, nil
	})
	if err != nil {
		return nil, fmt.Errorf("jwt: %w", err)
	}
	if !tok.Valid {
		return nil, errors.New("jwt: invalid token")
	}
	if claims.UserID == "" {
		return nil, errors.New("jwt: missing user_id claim")
	}
	return claims, nil
}
