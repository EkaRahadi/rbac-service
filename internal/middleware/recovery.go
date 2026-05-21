package middleware

import (
	"log/slog"
	"net/http"
	"runtime/debug"

	"github.com/EkaRahadi/rbac-service/internal/response"
)

// Recovery catches panics from downstream handlers, logs the stack trace, and
// returns a 500 instead of crashing the connection.
func Recovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("panic recovered",
					"panic", rec,
					"stack", string(debug.Stack()),
					"method", r.Method,
					"path", r.URL.Path,
					"request_id", GetRequestID(r.Context()),
				)
				response.Error(w, http.StatusInternalServerError, response.ErrInternal, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}
