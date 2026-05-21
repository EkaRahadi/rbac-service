package check

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/EkaRahadi/rbac-service/internal/db"
	"github.com/EkaRahadi/rbac-service/internal/middleware"
	"github.com/EkaRahadi/rbac-service/internal/models"
	"github.com/EkaRahadi/rbac-service/internal/permissions"
	"github.com/EkaRahadi/rbac-service/internal/response"
	"github.com/EkaRahadi/rbac-service/internal/roles"
	"github.com/go-playground/validator/v10"
)

var Version = "1.0.0"

type Handler struct {
	perms    *permissions.Service
	roles    *roles.Service
	db       *db.DB
	validate *validator.Validate
}

func NewHandler(perms *permissions.Service, rolesSvc *roles.Service, database *db.DB) *Handler {
	return &Handler{
		perms:    perms,
		roles:    rolesSvc,
		db:       database,
		validate: validator.New(),
	}
}

type CheckResponse struct {
	Allowed  bool   `json:"allowed"`
	Resource string `json:"resource"`
	Action   string `json:"action"`
	UserID   string `json:"user_id"`
}

type PermissionRefResponse struct {
	Resource string `json:"resource"`
	Action   string `json:"action"`
}

type MePermissionsResponse struct {
	UserID      string                  `json:"user_id"`
	Roles       []string                `json:"roles"`
	Permissions []PermissionRefResponse `json:"permissions"`
}

type MeRolesResponse struct {
	UserID string   `json:"user_id"`
	Roles  []string `json:"roles"`
}

type HealthResponse struct {
	Status  string `json:"status"`
	DB      string `json:"db"`
	Version string `json:"version"`
}

// Check godoc
// @Summary      Check permission
// @Description  Evaluates whether the authenticated user has the given resource:action permission. Always returns HTTP 200 — the allowed boolean carries the authorization decision.
// @Tags         check
// @Accept       json
// @Produce      json
// @Param        body  body      models.CheckRequest  true  "resource and action to check"
// @Success      200   {object}  CheckResponse
// @Failure      400   {object}  response.Response
// @Failure      401   {object}  response.Response
// @Failure      500   {object}  response.Response
// @Security     BearerAuth
// @Router       /check [post]
func (h *Handler) Check(w http.ResponseWriter, r *http.Request) {
	userID, err := middleware.GetUserID(r.Context())
	if err != nil {
		response.Error(w, http.StatusUnauthorized, response.ErrUnauthorized, "user_id missing from context")
		return
	}
	var req models.CheckRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid JSON body")
		return
	}
	if err := h.validate.Struct(req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, err.Error())
		return
	}
	allowed, err := h.perms.UserHasPermission(r.Context(), userID, req.Resource, req.Action)
	if err != nil {
		response.Error(w, http.StatusInternalServerError, response.ErrInternal, err.Error())
		return
	}
	response.JSON(w, http.StatusOK, CheckResponse{
		Allowed:  allowed,
		Resource: req.Resource,
		Action:   req.Action,
		UserID:   userID,
	})
}

// MePermissions godoc
// @Summary      Get caller's permissions
// @Description  Returns all roles and permissions for the authenticated user derived from their assigned roles.
// @Tags         me
// @Produce      json
// @Success      200  {object}  MePermissionsResponse
// @Failure      401  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /me/permissions [get]
func (h *Handler) MePermissions(w http.ResponseWriter, r *http.Request) {
	userID, err := middleware.GetUserID(r.Context())
	if err != nil {
		response.Error(w, http.StatusUnauthorized, response.ErrUnauthorized, "user_id missing from context")
		return
	}
	userRoles, err := h.roles.GetUserRoles(r.Context(), userID)
	if err != nil {
		response.Error(w, http.StatusInternalServerError, response.ErrInternal, err.Error())
		return
	}
	perms, err := h.perms.GetUserPermissions(r.Context(), userID)
	if err != nil {
		response.Error(w, http.StatusInternalServerError, response.ErrInternal, err.Error())
		return
	}
	roleNames := make([]string, 0, len(userRoles))
	for _, role := range userRoles {
		roleNames = append(roleNames, role.Name)
	}
	permRefs := make([]PermissionRefResponse, 0, len(perms))
	for _, p := range perms {
		permRefs = append(permRefs, PermissionRefResponse{Resource: p.Resource, Action: p.Action})
	}
	response.JSON(w, http.StatusOK, MePermissionsResponse{
		UserID:      userID,
		Roles:       roleNames,
		Permissions: permRefs,
	})
}

// MeRoles godoc
// @Summary      Get caller's roles
// @Description  Returns the list of role names assigned to the authenticated user.
// @Tags         me
// @Produce      json
// @Success      200  {object}  MeRolesResponse
// @Failure      401  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /me/roles [get]
func (h *Handler) MeRoles(w http.ResponseWriter, r *http.Request) {
	userID, err := middleware.GetUserID(r.Context())
	if err != nil {
		response.Error(w, http.StatusUnauthorized, response.ErrUnauthorized, "user_id missing from context")
		return
	}
	userRoles, err := h.roles.GetUserRoles(r.Context(), userID)
	if err != nil {
		response.Error(w, http.StatusInternalServerError, response.ErrInternal, err.Error())
		return
	}
	roleNames := make([]string, 0, len(userRoles))
	for _, role := range userRoles {
		roleNames = append(roleNames, role.Name)
	}
	response.JSON(w, http.StatusOK, MeRolesResponse{UserID: userID, Roles: roleNames})
}

// Health godoc
// @Summary      Health check
// @Description  Returns 200 when the service and database are healthy, 503 when the DB is unreachable.
// @Tags         health
// @Produce      json
// @Success      200  {object}  HealthResponse
// @Failure      503  {object}  HealthResponse
// @Router       /health [get]
func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := h.db.Ping(ctx); err != nil {
		response.JSON(w, http.StatusServiceUnavailable, HealthResponse{
			Status:  "degraded",
			DB:      "error",
			Version: Version,
		})
		return
	}
	response.JSON(w, http.StatusOK, HealthResponse{
		Status:  "ok",
		DB:      "ok",
		Version: Version,
	})
}
