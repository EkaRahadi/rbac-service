package roles

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/EkaRahadi/rbac-service/internal/models"
	"github.com/EkaRahadi/rbac-service/internal/response"
	"github.com/EkaRahadi/rbac-service/internal/ulid"
	"github.com/go-chi/chi/v5"
	"github.com/go-playground/validator/v10"
)

type Handler struct {
	svc      *Service
	validate *validator.Validate
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc, validate: validator.New()}
}

func translateErr(err error) (int, string) {
	switch {
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, response.ErrNotFound
	case errors.Is(err, ErrConflict):
		return http.StatusConflict, response.ErrConflict
	default:
		return http.StatusInternalServerError, response.ErrInternal
	}
}

// List godoc
// @Summary      List roles
// @Tags         roles
// @Produce      json
// @Success      200  {array}   models.Role
// @Failure      401  {object}  response.Response
// @Failure      403  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /roles [get]
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	roles, err := h.svc.List(r.Context())
	if err != nil {
		st, c := translateErr(err)
		response.Error(w, st, c, err.Error())
		return
	}
	response.JSON(w, http.StatusOK, roles)
}

// Create godoc
// @Summary      Create a role
// @Tags         roles
// @Accept       json
// @Produce      json
// @Param        body  body      models.CreateRoleRequest  true  "role name and optional description"
// @Success      201   {object}  models.Role
// @Failure      400   {object}  response.Response
// @Failure      401   {object}  response.Response
// @Failure      403   {object}  response.Response
// @Failure      409   {object}  response.Response
// @Failure      500   {object}  response.Response
// @Security     BearerAuth
// @Router       /roles [post]
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	var req models.CreateRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid JSON body")
		return
	}
	if err := h.validate.Struct(req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, err.Error())
		return
	}
	role, err := h.svc.Create(r.Context(), req.Name, req.Description)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			response.Error(w, http.StatusConflict, response.ErrConflict, "role name already exists")
			return
		}
		response.Error(w, http.StatusInternalServerError, response.ErrInternal, err.Error())
		return
	}
	response.JSON(w, http.StatusCreated, role)
}

// Get godoc
// @Summary      Get a role by ID
// @Tags         roles
// @Produce      json
// @Param        id   path      string  true  "role ULID"
// @Success      200  {object}  models.Role
// @Failure      400  {object}  response.Response
// @Failure      401  {object}  response.Response
// @Failure      403  {object}  response.Response
// @Failure      404  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /roles/{id} [get]
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := ulid.Validate(id); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid role id")
		return
	}
	role, err := h.svc.GetByID(r.Context(), id)
	if err != nil {
		st, c := translateErr(err)
		response.Error(w, st, c, err.Error())
		return
	}
	response.JSON(w, http.StatusOK, role)
}

// Update godoc
// @Summary      Update a role
// @Tags         roles
// @Accept       json
// @Produce      json
// @Param        id    path      string                    true  "role ULID"
// @Param        body  body      models.CreateRoleRequest  true  "new name and/or description"
// @Success      200   {object}  models.Role
// @Failure      400   {object}  response.Response
// @Failure      401   {object}  response.Response
// @Failure      403   {object}  response.Response
// @Failure      404   {object}  response.Response
// @Failure      500   {object}  response.Response
// @Security     BearerAuth
// @Router       /roles/{id} [patch]
func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := ulid.Validate(id); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid role id")
		return
	}
	var req models.CreateRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid JSON body")
		return
	}
	if err := h.validate.Struct(req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, err.Error())
		return
	}
	role, err := h.svc.Update(r.Context(), id, req.Name, req.Description)
	if err != nil {
		st, c := translateErr(err)
		response.Error(w, st, c, err.Error())
		return
	}
	response.JSON(w, http.StatusOK, role)
}

// Delete godoc
// @Summary      Delete a role
// @Tags         roles
// @Param        id  path  string  true  "role ULID"
// @Success      204
// @Failure      400  {object}  response.Response
// @Failure      401  {object}  response.Response
// @Failure      403  {object}  response.Response
// @Failure      404  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /roles/{id} [delete]
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := ulid.Validate(id); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid role id")
		return
	}
	if err := h.svc.Delete(r.Context(), id); err != nil {
		st, c := translateErr(err)
		response.Error(w, st, c, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AssignPermission godoc
// @Summary      Assign a permission to a role
// @Tags         roles
// @Accept       json
// @Param        id    path  string                       true  "role ULID"
// @Param        body  body  models.AssignPermissionRequest  true  "permission to assign"
// @Success      204
// @Failure      400  {object}  response.Response
// @Failure      401  {object}  response.Response
// @Failure      403  {object}  response.Response
// @Failure      404  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /roles/{id}/permissions [post]
func (h *Handler) AssignPermission(w http.ResponseWriter, r *http.Request) {
	roleID := chi.URLParam(r, "id")
	if err := ulid.Validate(roleID); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid role id")
		return
	}
	var req models.AssignPermissionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid JSON body")
		return
	}
	if err := h.validate.Struct(req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, err.Error())
		return
	}
	if err := ulid.Validate(req.PermissionID); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid permission id")
		return
	}
	if err := h.svc.AssignPermission(r.Context(), roleID, req.PermissionID); err != nil {
		st, c := translateErr(err)
		response.Error(w, st, c, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RemovePermission godoc
// @Summary      Remove a permission from a role
// @Tags         roles
// @Param        id      path  string  true  "role ULID"
// @Param        permId  path  string  true  "permission ULID"
// @Success      204
// @Failure      400  {object}  response.Response
// @Failure      401  {object}  response.Response
// @Failure      403  {object}  response.Response
// @Failure      404  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /roles/{id}/permissions/{permId} [delete]
func (h *Handler) RemovePermission(w http.ResponseWriter, r *http.Request) {
	roleID := chi.URLParam(r, "id")
	permID := chi.URLParam(r, "permId")
	if err := ulid.Validate(roleID); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid role id")
		return
	}
	if err := ulid.Validate(permID); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid permission id")
		return
	}
	if err := h.svc.RemovePermission(r.Context(), roleID, permID); err != nil {
		st, c := translateErr(err)
		response.Error(w, st, c, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
