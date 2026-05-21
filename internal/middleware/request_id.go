package middleware

import (
	"context"
	"net/http"

	"github.com/EkaRahadi/rbac-service/internal/ulid"
)

const RequestIDKey contextKey = "request_id"
const RequestIDHeader = "X-Request-ID"

// RequestID injects an X-Request-ID ULID into context and the response header.
// If the client sent one, prefer it (useful for tracing across services).
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(RequestIDHeader)
		if id == "" {
			id = ulid.New()
		}
		w.Header().Set(RequestIDHeader, id)
		ctx := context.WithValue(r.Context(), RequestIDKey, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// GetRequestID returns the request ID from context, or empty string if not set.
func GetRequestID(ctx context.Context) string {
	if v, ok := ctx.Value(RequestIDKey).(string); ok {
		return v
	}
	return ""
}
