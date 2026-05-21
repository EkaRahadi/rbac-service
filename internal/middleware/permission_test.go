package middleware_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/EkaRahadi/rbac-service/internal/middleware"
	"github.com/EkaRahadi/rbac-service/internal/response"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockChecker struct {
	allowed bool
	err     error
}

func (m mockChecker) UserHasPermission(_ context.Context, _, _, _ string) (bool, error) {
	return m.allowed, m.err
}

func ctxWithUserID(r *http.Request, userID string) *http.Request {
	ctx := context.WithValue(r.Context(), middleware.UserIDKey, userID)
	return r.WithContext(ctx)
}

func applyPermMiddleware(checker middleware.PermissionChecker) func(*http.Request) *httptest.ResponseRecorder {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := middleware.RequirePermission(checker, "articles", "read")(next)
	return func(r *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
}

func TestRequirePermission_Allowed(t *testing.T) {
	serve := applyPermMiddleware(mockChecker{allowed: true})
	r := ctxWithUserID(httptest.NewRequest(http.MethodGet, "/", nil), "user1")

	rec := serve(r)
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestRequirePermission_Denied(t *testing.T) {
	serve := applyPermMiddleware(mockChecker{allowed: false})
	r := ctxWithUserID(httptest.NewRequest(http.MethodGet, "/", nil), "user1")

	rec := serve(r)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	var resp response.Response
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, response.ErrForbidden, resp.Error.Code)
}

func TestRequirePermission_DBError(t *testing.T) {
	serve := applyPermMiddleware(mockChecker{err: errors.New("db boom")})
	r := ctxWithUserID(httptest.NewRequest(http.MethodGet, "/", nil), "user1")

	rec := serve(r)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)

	var resp response.Response
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, response.ErrInternal, resp.Error.Code)
}

func TestRequirePermission_MissingUserID(t *testing.T) {
	serve := applyPermMiddleware(mockChecker{allowed: true})
	r := httptest.NewRequest(http.MethodGet, "/", nil) // no UserIDKey in ctx

	rec := serve(r)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	var resp response.Response
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, response.ErrUnauthorized, resp.Error.Code)
}
