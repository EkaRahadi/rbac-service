package jwt_test

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	internaljwt "github.com/EkaRahadi/rbac-service/internal/jwt"
	"github.com/EkaRahadi/rbac-service/internal/testutil"
	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidate_ValidToken(t *testing.T) {
	priv, pub := testutil.GenerateTestKeyPair(t)
	v := internaljwt.NewValidatorFromKey(pub)
	tok := testutil.SignTestToken(t, "01JVALIDUSERIDXXX1234567", priv, time.Hour)

	claims, err := v.Validate(tok)
	require.NoError(t, err)
	assert.Equal(t, "01JVALIDUSERIDXXX1234567", claims.UserID)
}

func TestValidate_ExpiredToken(t *testing.T) {
	priv, pub := testutil.GenerateTestKeyPair(t)
	v := internaljwt.NewValidatorFromKey(pub)
	tok := testutil.SignTestToken(t, "user1", priv, -time.Minute)

	_, err := v.Validate(tok)
	require.Error(t, err)
}

func TestValidate_WrongKey(t *testing.T) {
	priv1, _ := testutil.GenerateTestKeyPair(t)
	_, pub2 := testutil.GenerateTestKeyPair(t)
	v := internaljwt.NewValidatorFromKey(pub2)
	tok := testutil.SignTestToken(t, "user1", priv1, time.Hour)

	_, err := v.Validate(tok)
	require.Error(t, err)
}

func TestValidate_TamperedPayload(t *testing.T) {
	priv, pub := testutil.GenerateTestKeyPair(t)
	v := internaljwt.NewValidatorFromKey(pub)
	tok := testutil.SignTestToken(t, "user1", priv, time.Hour)

	// Flip one char in the payload segment (middle part).
	parts := strings.Split(tok, ".")
	require.Len(t, parts, 3)
	payload := []byte(parts[1])
	payload[0] ^= 0x01
	tampered := parts[0] + "." + string(payload) + "." + parts[2]

	_, err := v.Validate(tampered)
	require.Error(t, err)
}

func TestValidate_MissingUserID(t *testing.T) {
	priv, pub := testutil.GenerateTestKeyPair(t)
	v := internaljwt.NewValidatorFromKey(pub)
	tok := testutil.SignTestToken(t, "", priv, time.Hour)

	_, err := v.Validate(tok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing user_id")
}

// TestValidate_AlgDowngrade guards against the HS256-with-public-key attack:
// an attacker could forge tokens by treating the RS256 public key as an HMAC
// secret and signing with HS256. The validator must reject this by checking
// the signing method before trusting the key.
func TestValidate_AlgDowngrade(t *testing.T) {
	_, pub := testutil.GenerateTestKeyPair(t)
	v := internaljwt.NewValidatorFromKey(pub)

	pubBytes := x509.MarshalPKCS1PublicKey(pub)
	forged := jwtv5.NewWithClaims(jwtv5.SigningMethodHS256, jwtv5.MapClaims{
		"user_id": "attacker",
		"exp":     time.Now().Add(time.Hour).Unix(),
	})
	signed, err := forged.SignedString(pubBytes)
	require.NoError(t, err, "forging HS256 token should succeed (attack setup)")

	_, err = v.Validate(signed)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected signing method")
}
