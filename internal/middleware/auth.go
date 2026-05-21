package middleware

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/EkaRahadi/rbac-service/internal/jwt"
	"github.com/EkaRahadi/rbac-service/internal/response"
)

type contextKey string

const UserIDKey contextKey = "user_id"

// Auth returns a middleware that extracts a Bearer RS256 JWT, validates it,
// and injects the user_id claim into the request context.
func Auth(validator *jwt.Validator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHdr := r.Header.Get("Authorization")
			if authHdr == "" {
				unauthorized(w, "missing Authorization header")
				return
			}
			const prefix = "Bearer "
			if !strings.HasPrefix(authHdr, prefix) {
				unauthorized(w, "Authorization header must be Bearer")
				return
			}
			tokenStr := strings.TrimSpace(authHdr[len(prefix):])
			if tokenStr == "" {
				unauthorized(w, "empty bearer token")
				return
			}
			claims, err := validator.Validate(tokenStr)
			if err != nil {
				unauthorized(w, "invalid or expired token")
				return
			}
			ctx := context.WithValue(r.Context(), UserIDKey, claims.UserID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func unauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="rbac-service"`)
	response.Error(w, http.StatusUnauthorized, response.ErrUnauthorized, msg)
}

// GetUserID returns the authenticated user's ULID from the request context.
// Returns an error if Auth middleware did not run or the key is missing.
func GetUserID(ctx context.Context) (string, error) {
	v, ok := ctx.Value(UserIDKey).(string)
	if !ok || v == "" {
		return "", errors.New("middleware: user_id not present in context")
	}
	return v, nil
}
