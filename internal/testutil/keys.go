package testutil

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
)

// GenerateTestKeyPair returns a fresh 2048-bit RSA key pair. Never persist these.
func GenerateTestKeyPair(t *testing.T) (*rsa.PrivateKey, *rsa.PublicKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return priv, &priv.PublicKey
}

// SignTestToken mints an RS256 JWT with the given user_id and expiry duration.
// Pass a negative expiry to produce an already-expired token.
// Uses jwtv5.MapClaims to avoid importing internal/jwt (prevents import cycles).
func SignTestToken(t *testing.T, userID string, priv *rsa.PrivateKey, expiry time.Duration) string {
	t.Helper()
	now := time.Now()
	claims := jwtv5.MapClaims{
		"user_id": userID,
		"iat":     now.Unix(),
		"exp":     now.Add(expiry).Unix(),
	}
	tok := jwtv5.NewWithClaims(jwtv5.SigningMethodRS256, claims)
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}
