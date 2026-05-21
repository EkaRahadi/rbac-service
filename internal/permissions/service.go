package permissions

import (
	"context"

	"github.com/EkaRahadi/rbac-service/internal/models"
	"github.com/EkaRahadi/rbac-service/internal/ulid"
)

// Service wraps Repository and satisfies middleware.PermissionChecker via
// UserHasPermission. TASK-16 passes *Service directly to RequirePermission.
type Service struct {
	repo Repository
}

func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

func (s *Service) Create(ctx context.Context, resource, action, description string) (*models.Permission, error) {
	return s.repo.Create(ctx, ulid.New(), resource, action, description)
}

func (s *Service) GetByID(ctx context.Context, id string) (*models.Permission, error) {
	return s.repo.GetByID(ctx, id)
}

func (s *Service) List(ctx context.Context) ([]*models.Permission, error) {
	return s.repo.List(ctx)
}

func (s *Service) Delete(ctx context.Context, id string) error {
	return s.repo.Delete(ctx, id)
}

func (s *Service) GetUserPermissions(ctx context.Context, userID string) ([]*models.Permission, error) {
	return s.repo.GetUserPermissions(ctx, userID)
}

func (s *Service) UserHasPermission(ctx context.Context, userID, resource, action string) (bool, error) {
	return s.repo.UserHasPermission(ctx, userID, resource, action)
}
