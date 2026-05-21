//go:build integration

package testutil

import (
	"net/http/httptest"
	"testing"

	"github.com/EkaRahadi/rbac-service/internal/api"
	"github.com/EkaRahadi/rbac-service/internal/check"
	"github.com/EkaRahadi/rbac-service/internal/db"
	"github.com/EkaRahadi/rbac-service/internal/jwt"
	"github.com/EkaRahadi/rbac-service/internal/permissions"
	"github.com/EkaRahadi/rbac-service/internal/roles"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestServer wraps an httptest.Server with wired services for assertions.
type TestServer struct {
	URL      string
	PermsSvc *permissions.Service
	RolesSvc *roles.Service
}

// NewTestServer wires the full chi router with real repos against the supplied pool,
// starts an httptest.Server, and registers a cleanup via t.Cleanup.
func NewTestServer(t *testing.T, pool *pgxpool.Pool, validator *jwt.Validator) *TestServer {
	t.Helper()
	database := &db.DB{Pool: pool}
	rolesRepo := roles.NewRepository(pool)
	permsRepo := permissions.NewRepository(pool)
	rolesSvc := roles.NewService(rolesRepo)
	permsSvc := permissions.NewService(permsRepo)
	rolesH := roles.NewHandler(rolesSvc)
	permsH := permissions.NewHandler(permsSvc)
	checkH := check.NewHandler(permsSvc, rolesSvc, database)

	h := api.New(validator, permsSvc, rolesH, permsH, checkH)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	return &TestServer{
		URL:      srv.URL,
		PermsSvc: permsSvc,
		RolesSvc: rolesSvc,
	}
}
