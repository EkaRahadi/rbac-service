package permissions

import (
	"context"
	"errors"

	"github.com/EkaRahadi/rbac-service/internal/models"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound = errors.New("permissions: not found")
	ErrConflict = errors.New("permissions: conflict")
)

type Repository interface {
	Create(ctx context.Context, id, resource, action, description string) (*models.Permission, error)
	GetByID(ctx context.Context, id string) (*models.Permission, error)
	List(ctx context.Context) ([]*models.Permission, error)
	Delete(ctx context.Context, id string) error
	GetUserPermissions(ctx context.Context, userID string) ([]*models.Permission, error)
	// UserHasPermission satisfies middleware.PermissionChecker — single EXISTS query.
	UserHasPermission(ctx context.Context, userID, resource, action string) (bool, error)
}

type repo struct {
	pool *pgxpool.Pool
}

func NewRepository(pool *pgxpool.Pool) Repository {
	return &repo{pool: pool}
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (r *repo) Create(ctx context.Context, id, resource, action, description string) (*models.Permission, error) {
	row := r.pool.QueryRow(ctx, `
		INSERT INTO permissions (id, resource, action, description)
		VALUES ($1, $2, $3, NULLIF($4, ''))
		RETURNING id, resource, action, COALESCE(description, ''), created_at`,
		id, resource, action, description)
	out := &models.Permission{}
	if err := row.Scan(&out.ID, &out.Resource, &out.Action, &out.Description, &out.CreatedAt); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return out, nil
}

func (r *repo) GetByID(ctx context.Context, id string) (*models.Permission, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT id, resource, action, COALESCE(description, ''), created_at
		FROM permissions WHERE id = $1`, id)
	out := &models.Permission{}
	if err := row.Scan(&out.ID, &out.Resource, &out.Action, &out.Description, &out.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return out, nil
}

func (r *repo) List(ctx context.Context) ([]*models.Permission, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, resource, action, COALESCE(description, ''), created_at
		FROM permissions ORDER BY resource, action`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]*models.Permission, 0)
	for rows.Next() {
		out := &models.Permission{}
		if err := rows.Scan(&out.ID, &out.Resource, &out.Action, &out.Description, &out.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, out)
	}
	return result, rows.Err()
}

func (r *repo) Delete(ctx context.Context, id string) error {
	ct, err := r.pool.Exec(ctx, `DELETE FROM permissions WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// GetUserPermissions returns all permissions a user holds across all their roles.
// DISTINCT handles the case where multiple roles grant the same permission.
func (r *repo) GetUserPermissions(ctx context.Context, userID string) ([]*models.Permission, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT DISTINCT p.id, p.resource, p.action, COALESCE(p.description, ''), p.created_at
		FROM permissions p
		JOIN role_permissions rp ON rp.permission_id = p.id
		JOIN user_roles ur       ON ur.role_id        = rp.role_id
		WHERE ur.user_id = $1
		ORDER BY p.resource, p.action`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]*models.Permission, 0)
	for rows.Next() {
		out := &models.Permission{}
		if err := rows.Scan(&out.ID, &out.Resource, &out.Action, &out.Description, &out.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, out)
	}
	return result, rows.Err()
}

// UserHasPermission runs a single EXISTS query — O(1) regardless of role/permission count.
func (r *repo) UserHasPermission(ctx context.Context, userID, resource, action string) (bool, error) {
	var allowed bool
	err := r.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM user_roles ur
			JOIN role_permissions rp ON ur.role_id      = rp.role_id
			JOIN permissions p       ON rp.permission_id = p.id
			WHERE ur.user_id = $1 AND p.resource = $2 AND p.action = $3
		)`, userID, resource, action).Scan(&allowed)
	return allowed, err
}
