package api

import (
	"net/http"

	"github.com/EkaRahadi/rbac-service/internal/check"
	"github.com/EkaRahadi/rbac-service/internal/jwt"
	"github.com/EkaRahadi/rbac-service/internal/middleware"
	"github.com/EkaRahadi/rbac-service/internal/permissions"
	"github.com/EkaRahadi/rbac-service/internal/roles"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/cors"
	httpSwagger "github.com/swaggo/http-swagger"
)

// New builds the chi router with all 19 routes and the global middleware chain.
func New(
	validator *jwt.Validator,
	permsSvc *permissions.Service,
	rolesHandler *roles.Handler,
	permsHandler *permissions.Handler,
	checkHandler *check.Handler,
) http.Handler {
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(middleware.Logger)
	r.Use(middleware.Recovery)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"*"},
		AllowedMethods:   []string{"GET", "POST", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-Request-ID"},
		ExposedHeaders:   []string{"X-Request-ID"},
		AllowCredentials: false,
		MaxAge:           300,
	}))

	r.Get("/docs/*", httpSwagger.Handler(
		httpSwagger.URL("/docs/doc.json"),
	))

	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/health", checkHandler.Health)

		r.Group(func(r chi.Router) {
			r.Use(middleware.Auth(validator))

			r.Post("/check", checkHandler.Check)
			r.Get("/me/permissions", checkHandler.MePermissions)
			r.Get("/me/roles", checkHandler.MeRoles)

			r.Group(func(r chi.Router) {
				r.With(middleware.RequirePermission(permsSvc, "roles", "read")).Get("/roles", rolesHandler.List)
				r.With(middleware.RequirePermission(permsSvc, "roles", "create")).Post("/roles", rolesHandler.Create)
				r.With(middleware.RequirePermission(permsSvc, "roles", "read")).Get("/roles/{id}", rolesHandler.Get)
				r.With(middleware.RequirePermission(permsSvc, "roles", "update")).Patch("/roles/{id}", rolesHandler.Update)
				r.With(middleware.RequirePermission(permsSvc, "roles", "delete")).Delete("/roles/{id}", rolesHandler.Delete)
				r.With(middleware.RequirePermission(permsSvc, "roles", "assign-permissions")).Post("/roles/{id}/permissions", rolesHandler.AssignPermission)
				r.With(middleware.RequirePermission(permsSvc, "roles", "assign-permissions")).Delete("/roles/{id}/permissions/{permId}", rolesHandler.RemovePermission)
			})

			r.Group(func(r chi.Router) {
				r.With(middleware.RequirePermission(permsSvc, "permissions", "read")).Get("/permissions", permsHandler.List)
				r.With(middleware.RequirePermission(permsSvc, "permissions", "create")).Post("/permissions", permsHandler.Create)
				r.With(middleware.RequirePermission(permsSvc, "permissions", "read")).Get("/permissions/{id}", permsHandler.Get)
				r.With(middleware.RequirePermission(permsSvc, "permissions", "delete")).Delete("/permissions/{id}", permsHandler.Delete)
			})

			r.Group(func(r chi.Router) {
				r.With(middleware.RequirePermission(permsSvc, "users", "read-roles")).Get("/users/{userID}/roles", rolesHandler.GetUserRoles)
				r.With(middleware.RequirePermission(permsSvc, "users", "assign-roles")).Post("/users/{userID}/roles", rolesHandler.AssignUserRole)
				r.With(middleware.RequirePermission(permsSvc, "users", "assign-roles")).Delete("/users/{userID}/roles/{roleID}", rolesHandler.RemoveUserRole)
			})
		})
	})

	return r
}
