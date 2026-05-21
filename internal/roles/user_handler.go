package roles

// Admin endpoints for user-role assignment. The user_id is a trusted ULID
// from user_service — no existence check is performed (intentional decoupling).
// TASK-16 gates these with RequirePermission("users","assign-roles"|"read-roles").

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/EkaRahadi/rbac-service/internal/models"
	"github.com/EkaRahadi/rbac-service/internal/response"
	"github.com/EkaRahadi/rbac-service/internal/ulid"
	"github.com/go-chi/chi/v5"
)

// GetUserRoles godoc
// @Summary      List roles assigned to a user
// @Tags         users
// @Produce      json
// @Param        userID  path      string  true  "target user ULID"
// @Success      200     {array}   models.Role
// @Failure      400     {object}  response.Response
// @Failure      401     {object}  response.Response
// @Failure      403     {object}  response.Response
// @Failure      500     {object}  response.Response
// @Security     BearerAuth
// @Router       /users/{userID}/roles [get]
func (h *Handler) GetUserRoles(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "userID")
	if err := ulid.Validate(userID); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid user id")
		return
	}
	roles, err := h.svc.GetUserRoles(r.Context(), userID)
	if err != nil {
		st, c := translateErr(err)
		response.Error(w, st, c, err.Error())
		return
	}
	response.JSON(w, http.StatusOK, roles)
}

// AssignUserRole godoc
// @Summary      Assign a role to a user
// @Tags         users
// @Accept       json
// @Param        userID  path  string                  true  "target user ULID"
// @Param        body    body  models.AssignRoleRequest  true  "role to assign"
// @Success      204
// @Failure      400  {object}  response.Response
// @Failure      401  {object}  response.Response
// @Failure      403  {object}  response.Response
// @Failure      404  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /users/{userID}/roles [post]
func (h *Handler) AssignUserRole(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "userID")
	if err := ulid.Validate(userID); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid user id")
		return
	}
	var req models.AssignRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid JSON body")
		return
	}
	if err := h.validate.Struct(req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, err.Error())
		return
	}
	if err := ulid.Validate(req.RoleID); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid role id")
		return
	}
	if err := h.svc.AssignUser(r.Context(), userID, req.RoleID); err != nil {
		if errors.Is(err, ErrNotFound) {
			response.Error(w, http.StatusNotFound, response.ErrNotFound, "role not found")
			return
		}
		response.Error(w, http.StatusInternalServerError, response.ErrInternal, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RemoveUserRole godoc
// @Summary      Remove a role from a user
// @Tags         users
// @Param        userID  path  string  true  "target user ULID"
// @Param        roleID  path  string  true  "role ULID"
// @Success      204
// @Failure      400  {object}  response.Response
// @Failure      401  {object}  response.Response
// @Failure      403  {object}  response.Response
// @Failure      404  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /users/{userID}/roles/{roleID} [delete]
func (h *Handler) RemoveUserRole(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "userID")
	roleID := chi.URLParam(r, "roleID")
	if err := ulid.Validate(userID); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid user id")
		return
	}
	if err := ulid.Validate(roleID); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid role id")
		return
	}
	if err := h.svc.RemoveUser(r.Context(), userID, roleID); err != nil {
		st, c := translateErr(err)
		response.Error(w, st, c, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
