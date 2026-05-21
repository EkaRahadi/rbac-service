package roles

import (
	"context"
	"errors"

	"github.com/EkaRahadi/rbac-service/internal/models"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound = errors.New("roles: not found")
	ErrConflict = errors.New("roles: conflict")
)

type Repository interface {
	Create(ctx context.Context, id, name, description string) (*models.Role, error)
	GetByID(ctx context.Context, id string) (*models.Role, error)
	List(ctx context.Context) ([]*models.Role, error)
	Update(ctx context.Context, id, name, description string) (*models.Role, error)
	Delete(ctx context.Context, id string) error

	AssignPermission(ctx context.Context, roleID, permissionID string) error
	RemovePermission(ctx context.Context, roleID, permissionID string) error
	GetPermissions(ctx context.Context, roleID string) ([]*models.Permission, error)

	AssignUser(ctx context.Context, userID, roleID string) error
	RemoveUser(ctx context.Context, userID, roleID string) error
	GetUserRoles(ctx context.Context, userID string) ([]*models.Role, error)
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

func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

func (r *repo) Create(ctx context.Context, id, name, description string) (*models.Role, error) {
	row := r.pool.QueryRow(ctx, `
		INSERT INTO roles (id, name, description)
		VALUES ($1, $2, NULLIF($3, ''))
		RETURNING id, name, COALESCE(description, ''), created_at, updated_at`,
		id, name, description)
	out := &models.Role{}
	if err := row.Scan(&out.ID, &out.Name, &out.Description, &out.CreatedAt, &out.UpdatedAt); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return out, nil
}

func (r *repo) GetByID(ctx context.Context, id string) (*models.Role, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT id, name, COALESCE(description, ''), created_at, updated_at
		FROM roles WHERE id = $1`, id)
	out := &models.Role{}
	if err := row.Scan(&out.ID, &out.Name, &out.Description, &out.CreatedAt, &out.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return out, nil
}

func (r *repo) List(ctx context.Context) ([]*models.Role, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, name, COALESCE(description, ''), created_at, updated_at
		FROM roles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]*models.Role, 0)
	for rows.Next() {
		out := &models.Role{}
		if err := rows.Scan(&out.ID, &out.Name, &out.Description, &out.CreatedAt, &out.UpdatedAt); err != nil {
			return nil, err
		}
		result = append(result, out)
	}
	return result, rows.Err()
}

func (r *repo) Update(ctx context.Context, id, name, description string) (*models.Role, error) {
	row := r.pool.QueryRow(ctx, `
		UPDATE roles SET name = $2, description = NULLIF($3, ''), updated_at = NOW()
		WHERE id = $1
		RETURNING id, name, COALESCE(description, ''), created_at, updated_at`,
		id, name, description)
	out := &models.Role{}
	if err := row.Scan(&out.ID, &out.Name, &out.Description, &out.CreatedAt, &out.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return out, nil
}

func (r *repo) Delete(ctx context.Context, id string) error {
	ct, err := r.pool.Exec(ctx, `DELETE FROM roles WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *repo) AssignPermission(ctx context.Context, roleID, permissionID string) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO role_permissions (role_id, permission_id)
		VALUES ($1, $2) ON CONFLICT DO NOTHING`, roleID, permissionID)
	if isFKViolation(err) {
		return ErrNotFound
	}
	return err
}

func (r *repo) RemovePermission(ctx context.Context, roleID, permissionID string) error {
	ct, err := r.pool.Exec(ctx, `
		DELETE FROM role_permissions WHERE role_id = $1 AND permission_id = $2`,
		roleID, permissionID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *repo) GetPermissions(ctx context.Context, roleID string) ([]*models.Permission, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT p.id, p.resource, p.action, COALESCE(p.description, ''), p.created_at
		FROM permissions p
		JOIN role_permissions rp ON rp.permission_id = p.id
		WHERE rp.role_id = $1
		ORDER BY p.resource, p.action`, roleID)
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

func (r *repo) AssignUser(ctx context.Context, userID, roleID string) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO user_roles (user_id, role_id)
		VALUES ($1, $2) ON CONFLICT DO NOTHING`, userID, roleID)
	if isFKViolation(err) {
		return ErrNotFound
	}
	return err
}

func (r *repo) RemoveUser(ctx context.Context, userID, roleID string) error {
	ct, err := r.pool.Exec(ctx, `
		DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2`,
		userID, roleID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *repo) GetUserRoles(ctx context.Context, userID string) ([]*models.Role, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT r.id, r.name, COALESCE(r.description, ''), r.created_at, r.updated_at
		FROM roles r
		JOIN user_roles ur ON ur.role_id = r.id
		WHERE ur.user_id = $1
		ORDER BY r.name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]*models.Role, 0)
	for rows.Next() {
		out := &models.Role{}
		if err := rows.Scan(&out.ID, &out.Name, &out.Description, &out.CreatedAt, &out.UpdatedAt); err != nil {
			return nil, err
		}
		result = append(result, out)
	}
	return result, rows.Err()
}
