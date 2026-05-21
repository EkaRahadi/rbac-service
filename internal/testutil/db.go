//go:build integration

package testutil

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/EkaRahadi/rbac-service/migrations"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5/pgxpool"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

// TestDB wraps a pgx pool connected to the ephemeral test container.
type TestDB struct {
	Pool *pgxpool.Pool
	DSN  string
}

// StartPostgres boots a postgres:16-alpine container, applies all migrations,
// and returns a connected pool. The returned cleanup func terminates the container.
func StartPostgres(ctx context.Context) (*TestDB, func(), error) {
	pg, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("rbac_test"),
		tcpostgres.WithUsername("test"),
		tcpostgres.WithPassword("test"),
		tcpostgres.BasicWaitStrategies(),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("start postgres container: %w", err)
	}

	dsn, err := pg.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = pg.Terminate(ctx)
		return nil, nil, fmt.Errorf("get dsn: %w", err)
	}

	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		_ = pg.Terminate(ctx)
		return nil, nil, fmt.Errorf("iofs source: %w", err)
	}
	m, err := migrate.NewWithSourceInstance("iofs", src, dsn)
	if err != nil {
		_ = pg.Terminate(ctx)
		return nil, nil, fmt.Errorf("migrate init: %w", err)
	}
	defer m.Close()
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		_ = pg.Terminate(ctx)
		return nil, nil, fmt.Errorf("migrate up: %w", err)
	}

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		_ = pg.Terminate(ctx)
		return nil, nil, fmt.Errorf("create pool: %w", err)
	}

	cleanup := func() {
		pool.Close()
		_ = pg.Terminate(ctx)
	}
	return &TestDB{Pool: pool, DSN: dsn}, cleanup, nil
}

// Truncate wipes all RBAC tables. Call at the start of each test for isolation.
func (tdb *TestDB) Truncate(t *testing.T) {
	t.Helper()
	_, err := tdb.Pool.Exec(context.Background(),
		`TRUNCATE user_roles, role_permissions, permissions, roles RESTART IDENTITY CASCADE`)
	if err != nil {
		t.Fatalf("truncate tables: %v", err)
	}
}

// MustExec is a test helper for raw SQL with no return value.
func (tdb *TestDB) MustExec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := tdb.Pool.Exec(context.Background(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

// MustQueryScalar executes a query that returns a single string column.
func (tdb *TestDB) MustQueryScalar(t *testing.T, query string, args ...any) string {
	t.Helper()
	var result string
	if err := tdb.Pool.QueryRow(context.Background(), query, args...).Scan(&result); err != nil {
		t.Fatalf("query scalar %q: %v", query, err)
	}
	return result
}

