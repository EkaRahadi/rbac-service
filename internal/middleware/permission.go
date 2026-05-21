package middleware

import (
	"context"
	"net/http"

	"github.com/EkaRahadi/rbac-service/internal/response"
)

// PermissionChecker is satisfied by the permissions repository (TASK-13).
// Defined here to keep middleware decoupled from the data layer.
//
// The concrete query (single EXISTS):
//
//	SELECT EXISTS (
//	  SELECT 1 FROM user_roles ur
//	  JOIN role_permissions rp ON ur.role_id = rp.role_id
//	  JOIN permissions p ON rp.permission_id = p.id
//	  WHERE ur.user_id = $1 AND p.resource = $2 AND p.action = $3
//	)
type PermissionChecker interface {
	UserHasPermission(ctx context.Context, userID, resource, action string) (bool, error)
}

// RequirePermission returns a middleware that allows the request through only
// if the authenticated user has the given (resource, action) permission.
// Must be chained AFTER Auth.
func RequirePermission(checker PermissionChecker, resource, action string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userID, err := GetUserID(r.Context())
			if err != nil {
				response.Error(w, http.StatusUnauthorized, response.ErrUnauthorized, "missing authentication")
				return
			}
			allowed, err := checker.UserHasPermission(r.Context(), userID, resource, action)
			if err != nil {
				response.Error(w, http.StatusInternalServerError, response.ErrInternal, "permission check failed")
				return
			}
			if !allowed {
				response.Error(w, http.StatusForbidden, response.ErrForbidden, "permission denied")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
