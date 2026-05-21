package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/EkaRahadi/rbac-service/config"
	"github.com/EkaRahadi/rbac-service/internal/db"
	"github.com/EkaRahadi/rbac-service/internal/ulid"
)

var seedPermissions = []struct{ resource, action, description string }{
	{"roles", "read", "List and read roles"},
	{"roles", "create", "Create new roles"},
	{"roles", "update", "Modify roles"},
	{"roles", "delete", "Delete roles"},
	{"roles", "assign-permissions", "Attach permissions to roles"},
	{"permissions", "read", "List and read permissions"},
	{"permissions", "create", "Create new permissions"},
	{"permissions", "delete", "Delete permissions"},
	{"users", "assign-roles", "Assign or remove roles from users"},
	{"users", "read-roles", "List roles for any user"},
}

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	database, err := db.New(cfg)
	if err != nil {
		log.Fatalf("db: %v", err)
	}
	defer database.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool := database.Pool

	// Upsert permissions — DO UPDATE forces RETURNING to fire on reruns.
	permIDs := make([]string, 0, len(seedPermissions))
	for _, p := range seedPermissions {
		var id string
		err := pool.QueryRow(ctx, `
			INSERT INTO permissions (id, resource, action, description)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (resource, action) DO UPDATE SET description = EXCLUDED.description
			RETURNING id`,
			ulid.New(), p.resource, p.action, p.description).Scan(&id)
		if err != nil {
			log.Fatalf("upsert permission %s:%s: %v", p.resource, p.action, err)
		}
		permIDs = append(permIDs, id)
	}

	// Upsert super-admin role.
	var roleID string
	err = pool.QueryRow(ctx, `
		INSERT INTO roles (id, name, description)
		VALUES ($1, $2, $3)
		ON CONFLICT (name) DO UPDATE SET description = EXCLUDED.description
		RETURNING id`,
		ulid.New(), "super-admin", "Full administrative access to rbac-service").Scan(&roleID)
	if err != nil {
		log.Fatalf("upsert role: %v", err)
	}

	// Link all permissions to super-admin (idempotent).
	for _, pid := range permIDs {
		if _, err := pool.Exec(ctx, `
			INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)
			ON CONFLICT DO NOTHING`, roleID, pid); err != nil {
			log.Fatalf("link role->permission: %v", err)
		}
	}

	// Bootstrap: pre-assign super-admin to a known user_id so the first admin
	// doesn't require a manual DB insert. Safe to rerun — ON CONFLICT DO NOTHING.
	if cfg.SeedAdminUserID != "" {
		if err := ulid.Validate(cfg.SeedAdminUserID); err != nil {
			log.Fatalf("invalid SEED_ADMIN_USER_ID %q: %v", cfg.SeedAdminUserID, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)
			ON CONFLICT DO NOTHING`, cfg.SeedAdminUserID, roleID); err != nil {
			log.Fatalf("assign super-admin to %s: %v", cfg.SeedAdminUserID, err)
		}
		log.Printf("granted super-admin to user_id=%s", cfg.SeedAdminUserID)
	}

	adminNote := fmt.Sprintf(`
To bootstrap the first admin, set SEED_ADMIN_USER_ID in .env and re-run:
  make seed

Or for emergency access, insert directly:
  INSERT INTO user_roles (user_id, role_id) VALUES ('<user_id>', '%s');
`, roleID)
	if cfg.SeedAdminUserID != "" {
		adminNote = fmt.Sprintf("\n  bootstrap admin: %s\n", cfg.SeedAdminUserID)
	}

	fmt.Fprintf(os.Stdout, `Seed complete.

  super-admin role id: %s
  permissions seeded:  %d
%s
Get all role ids any time via:
  GET /api/v1/roles
`, roleID, len(permIDs), adminNote)
}
