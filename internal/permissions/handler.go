package permissions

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
// @Summary      List permissions
// @Tags         permissions
// @Produce      json
// @Success      200  {array}   models.Permission
// @Failure      401  {object}  response.Response
// @Failure      403  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /permissions [get]
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	perms, err := h.svc.List(r.Context())
	if err != nil {
		st, c := translateErr(err)
		response.Error(w, st, c, err.Error())
		return
	}
	response.JSON(w, http.StatusOK, perms)
}

// Create godoc
// @Summary      Create a permission
// @Tags         permissions
// @Accept       json
// @Produce      json
// @Param        body  body      models.CreatePermissionRequest  true  "resource, action, and optional description"
// @Success      201   {object}  models.Permission
// @Failure      400   {object}  response.Response
// @Failure      401   {object}  response.Response
// @Failure      403   {object}  response.Response
// @Failure      409   {object}  response.Response
// @Failure      500   {object}  response.Response
// @Security     BearerAuth
// @Router       /permissions [post]
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	var req models.CreatePermissionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid JSON body")
		return
	}
	if err := h.validate.Struct(req); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, err.Error())
		return
	}
	perm, err := h.svc.Create(r.Context(), req.Resource, req.Action, req.Description)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			response.Error(w, http.StatusConflict, response.ErrConflict, "resource/action already exists")
			return
		}
		response.Error(w, http.StatusInternalServerError, response.ErrInternal, err.Error())
		return
	}
	response.JSON(w, http.StatusCreated, perm)
}

// Get godoc
// @Summary      Get a permission by ID
// @Tags         permissions
// @Produce      json
// @Param        id   path      string  true  "permission ULID"
// @Success      200  {object}  models.Permission
// @Failure      400  {object}  response.Response
// @Failure      401  {object}  response.Response
// @Failure      403  {object}  response.Response
// @Failure      404  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /permissions/{id} [get]
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := ulid.Validate(id); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid permission id")
		return
	}
	perm, err := h.svc.GetByID(r.Context(), id)
	if err != nil {
		st, c := translateErr(err)
		response.Error(w, st, c, err.Error())
		return
	}
	response.JSON(w, http.StatusOK, perm)
}

// Delete godoc
// @Summary      Delete a permission
// @Tags         permissions
// @Param        id  path  string  true  "permission ULID"
// @Success      204
// @Failure      400  {object}  response.Response
// @Failure      401  {object}  response.Response
// @Failure      403  {object}  response.Response
// @Failure      404  {object}  response.Response
// @Failure      500  {object}  response.Response
// @Security     BearerAuth
// @Router       /permissions/{id} [delete]
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := ulid.Validate(id); err != nil {
		response.Error(w, http.StatusBadRequest, response.ErrValidation, "invalid permission id")
		return
	}
	if err := h.svc.Delete(r.Context(), id); err != nil {
		st, c := translateErr(err)
		response.Error(w, st, c, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
