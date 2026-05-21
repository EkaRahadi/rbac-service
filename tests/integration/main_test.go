//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"log"
	"os"
	"testing"

	internaljwt "github.com/EkaRahadi/rbac-service/internal/jwt"
	"github.com/EkaRahadi/rbac-service/internal/testutil"
)

var (
	sharedDB  *testutil.TestDB
	testPriv  *rsa.PrivateKey
	validator *internaljwt.Validator
)

func TestMain(m *testing.M) {
	ctx := context.Background()

	tdb, cleanup, err := testutil.StartPostgres(ctx)
	if err != nil {
		log.Fatalf("start postgres: %v", err)
	}
	sharedDB = tdb

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		cleanup()
		log.Fatalf("generate rsa key: %v", err)
	}
	testPriv = priv
	validator = internaljwt.NewValidatorFromKey(&priv.PublicKey)

	code := m.Run()
	cleanup()
	os.Exit(code)
}
