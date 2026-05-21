package roles

import (
	"context"

	"github.com/EkaRahadi/rbac-service/internal/models"
	"github.com/EkaRahadi/rbac-service/internal/ulid"
)

type Service struct {
	repo Repository
}

func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

func (s *Service) Create(ctx context.Context, name, description string) (*models.Role, error) {
	return s.repo.Create(ctx, ulid.New(), name, description)
}

// GetByID hydrates the role with its assigned permissions.
func (s *Service) GetByID(ctx context.Context, id string) (*models.Role, error) {
	role, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	perms, err := s.repo.GetPermissions(ctx, id)
	if err != nil {
		return nil, err
	}
	role.Permissions = derefPerms(perms)
	return role, nil
}

func (s *Service) List(ctx context.Context) ([]*models.Role, error) {
	return s.repo.List(ctx)
}

func (s *Service) Update(ctx context.Context, id, name, description string) (*models.Role, error) {
	return s.repo.Update(ctx, id, name, description)
}

func (s *Service) Delete(ctx context.Context, id string) error {
	return s.repo.Delete(ctx, id)
}

func (s *Service) AssignPermission(ctx context.Context, roleID, permID string) error {
	return s.repo.AssignPermission(ctx, roleID, permID)
}

func (s *Service) RemovePermission(ctx context.Context, roleID, permID string) error {
	return s.repo.RemovePermission(ctx, roleID, permID)
}

func (s *Service) AssignUser(ctx context.Context, userID, roleID string) error {
	return s.repo.AssignUser(ctx, userID, roleID)
}

func (s *Service) RemoveUser(ctx context.Context, userID, roleID string) error {
	return s.repo.RemoveUser(ctx, userID, roleID)
}

func (s *Service) GetUserRoles(ctx context.Context, userID string) ([]*models.Role, error) {
	return s.repo.GetUserRoles(ctx, userID)
}

func derefPerms(ps []*models.Permission) []models.Permission {
	out := make([]models.Permission, len(ps))
	for i, p := range ps {
		out[i] = *p
	}
	return out
}
