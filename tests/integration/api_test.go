//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/EkaRahadi/rbac-service/internal/response"
	"github.com/EkaRahadi/rbac-service/internal/testutil"
	"github.com/EkaRahadi/rbac-service/internal/ulid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---- helpers ----------------------------------------------------------------

func signFor(t *testing.T, userID string) string {
	t.Helper()
	return "Bearer " + testutil.SignTestToken(t, userID, testPriv, time.Hour)
}

func seedPermission(t *testing.T, resource, action string) string {
	t.Helper()
	return sharedDB.MustQueryScalar(t, `
		INSERT INTO permissions (id, resource, action) VALUES ($1, $2, $3) RETURNING id`,
		ulid.New(), resource, action)
}

func seedRole(t *testing.T, name string) string {
	t.Helper()
	return sharedDB.MustQueryScalar(t, `
		INSERT INTO roles (id, name) VALUES ($1, $2) RETURNING id`,
		ulid.New(), name)
}

func linkRolePerm(t *testing.T, roleID, permID string) {
	t.Helper()
	sharedDB.MustExec(t,
		`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		roleID, permID)
}

func assignUserRole(t *testing.T, userID, roleID string) {
	t.Helper()
	sharedDB.MustExec(t,
		`INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		userID, roleID)
}

func do(t *testing.T, method, url string, body any, header ...string) *http.Response {
	t.Helper()
	var bodyBytes []byte
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		bodyBytes = b
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(bodyBytes))
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	return resp
}

func decodeBody(t *testing.T, resp *http.Response) response.Response {
	t.Helper()
	defer resp.Body.Close()
	var r response.Response
	r.Data = new(map[string]any) // decode Data as raw map
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&r))
	return r
}

func dataMap(t *testing.T, r response.Response) map[string]any {
	t.Helper()
	m, ok := r.Data.(*map[string]any)
	require.True(t, ok, "expected Data to be a map")
	return *m
}

// ---- TASK-19-C: /check ------------------------------------------------------

func TestCheck_NoRoles(t *testing.T) {
	sharedDB.Truncate(t)
	srv := testutil.NewTestServer(t, sharedDB.Pool, validator)
	userID := ulid.New()

	resp := do(t, http.MethodPost, srv.URL+"/api/v1/check",
		map[string]string{"resource": "orders", "action": "create"},
		"Authorization", signFor(t, userID))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decodeBody(t, resp)
	assert.True(t, body.Success)
	assert.False(t, dataMap(t, body)["allowed"].(bool))
}

func TestCheck_WithGrantedPermission(t *testing.T) {
	sharedDB.Truncate(t)
	srv := testutil.NewTestServer(t, sharedDB.Pool, validator)
	userID := ulid.New()

	permID := seedPermission(t, "orders", "create")
	roleID := seedRole(t, "shopper")
	linkRolePerm(t, roleID, permID)
	assignUserRole(t, userID, roleID)

	resp := do(t, http.MethodPost, srv.URL+"/api/v1/check",
		map[string]string{"resource": "orders", "action": "create"},
		"Authorization", signFor(t, userID))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decodeBody(t, resp)
	assert.True(t, body.Success)
	assert.True(t, dataMap(t, body)["allowed"].(bool))
}

// ---- TASK-19-D: /me/permissions --------------------------------------------

func TestMePermissions(t *testing.T) {
	sharedDB.Truncate(t)
	srv := testutil.NewTestServer(t, sharedDB.Pool, validator)
	userID := ulid.New()

	p1 := seedPermission(t, "articles", "read")
	p2 := seedPermission(t, "articles", "update")
	roleID := seedRole(t, "editor")
	linkRolePerm(t, roleID, p1)
	linkRolePerm(t, roleID, p2)
	assignUserRole(t, userID, roleID)

	resp := do(t, http.MethodGet, srv.URL+"/api/v1/me/permissions", nil,
		"Authorization", signFor(t, userID))
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var outer struct {
		Data struct {
			UserID      string `json:"user_id"`
			Roles       []string
			Permissions []struct {
				Resource string `json:"resource"`
				Action   string `json:"action"`
			}
		} `json:"data"`
	}
	defer resp.Body.Close()
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&outer))
	assert.Equal(t, userID, outer.Data.UserID)
	assert.Contains(t, outer.Data.Roles, "editor")
	assert.Len(t, outer.Data.Permissions, 2)
}

// ---- TASK-19-E: /me/roles --------------------------------------------------

func TestMeRoles(t *testing.T) {
	sharedDB.Truncate(t)
	srv := testutil.NewTestServer(t, sharedDB.Pool, validator)
	userID := ulid.New()

	r1 := seedRole(t, "viewer")
	r2 := seedRole(t, "editor")
	assignUserRole(t, userID, r1)
	assignUserRole(t, userID, r2)

	resp := do(t, http.MethodGet, srv.URL+"/api/v1/me/roles", nil,
		"Authorization", signFor(t, userID))
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var outer struct {
		Data struct {
			UserID string   `json:"user_id"`
			Roles  []string `json:"roles"`
		} `json:"data"`
	}
	defer resp.Body.Close()
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&outer))
	assert.Equal(t, userID, outer.Data.UserID)
	assert.ElementsMatch(t, []string{"viewer", "editor"}, outer.Data.Roles)
}

// ---- TASK-19-F: Roles CRUD -------------------------------------------------

func TestRolesCRUD(t *testing.T) {
	sharedDB.Truncate(t)
	srv := testutil.NewTestServer(t, sharedDB.Pool, validator)

	// Seed an admin user who has roles:* permissions.
	adminID := ulid.New()
	for _, action := range []string{"read", "create", "update", "delete", "assign-permissions"} {
		pid := seedPermission(t, "roles", action)
		rid := seedRole(t, fmt.Sprintf("admin-%s", action))
		linkRolePerm(t, rid, pid)
		assignUserRole(t, adminID, rid)
	}
	auth := signFor(t, adminID)

	// Create
	resp := do(t, http.MethodPost, srv.URL+"/api/v1/roles",
		map[string]string{"name": "testrole"},
		"Authorization", auth)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	body := decodeBody(t, resp)
	roleID, _ := dataMap(t, body)["id"].(string)
	require.NotEmpty(t, roleID)

	// Get
	resp = do(t, http.MethodGet, srv.URL+"/api/v1/roles/"+roleID, nil, "Authorization", auth)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Update
	resp = do(t, http.MethodPatch, srv.URL+"/api/v1/roles/"+roleID,
		map[string]string{"name": "testrole-updated"},
		"Authorization", auth)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Duplicate name → 409
	resp = do(t, http.MethodPost, srv.URL+"/api/v1/roles",
		map[string]string{"name": "testrole-updated"},
		"Authorization", auth)
	assert.Equal(t, http.StatusConflict, resp.StatusCode)

	// Delete
	resp = do(t, http.MethodDelete, srv.URL+"/api/v1/roles/"+roleID, nil, "Authorization", auth)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)

	// Get after delete → 404
	resp = do(t, http.MethodGet, srv.URL+"/api/v1/roles/"+roleID, nil, "Authorization", auth)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// ---- TASK-19-G: Auth enforcement -------------------------------------------

func TestAuthEnforcement(t *testing.T) {
	sharedDB.Truncate(t)
	srv := testutil.NewTestServer(t, sharedDB.Pool, validator)

	// No Authorization header → 401
	resp := do(t, http.MethodGet, srv.URL+"/api/v1/me/roles", nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.NotEmpty(t, resp.Header.Get("WWW-Authenticate"))
	resp.Body.Close()

	// Valid token but user has no roles:read permission → 403
	userID := ulid.New()
	resp = do(t, http.MethodGet, srv.URL+"/api/v1/roles", nil,
		"Authorization", signFor(t, userID))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	resp.Body.Close()
}

// ---- TASK-19-H: Full RBAC flow ---------------------------------------------

func TestFullFlow(t *testing.T) {
	sharedDB.Truncate(t)
	srv := testutil.NewTestServer(t, sharedDB.Pool, validator)

	// Bootstrap: give superAdmin all permissions they need to act as admin.
	superAdminID := ulid.New()
	for _, rec := range []struct{ r, a string }{
		{"permissions", "create"},
		{"roles", "create"},
		{"roles", "assign-permissions"},
		{"users", "assign-roles"},
	} {
		pid := seedPermission(t, rec.r, rec.a)
		rid := seedRole(t, fmt.Sprintf("sa-%s-%s", rec.r, rec.a))
		linkRolePerm(t, rid, pid)
		assignUserRole(t, superAdminID, rid)
	}
	saAuth := signFor(t, superAdminID)

	// 1. Create a permission via API.
	resp := do(t, http.MethodPost, srv.URL+"/api/v1/permissions",
		map[string]string{"resource": "invoices", "action": "approve"},
		"Authorization", saAuth)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	permID, _ := dataMap(t, decodeBody(t, resp))["id"].(string)
	require.NotEmpty(t, permID)

	// 2. Create a role via API.
	resp = do(t, http.MethodPost, srv.URL+"/api/v1/roles",
		map[string]string{"name": "accountant"},
		"Authorization", saAuth)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	roleID, _ := dataMap(t, decodeBody(t, resp))["id"].(string)
	require.NotEmpty(t, roleID)

	// 3. Assign permission to role via API.
	resp = do(t, http.MethodPost,
		fmt.Sprintf("%s/api/v1/roles/%s/permissions", srv.URL, roleID),
		map[string]string{"permission_id": permID},
		"Authorization", saAuth)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp.Body.Close()

	// 4. Assign role to target user via API.
	targetUserID := ulid.New()
	resp = do(t, http.MethodPost,
		fmt.Sprintf("%s/api/v1/users/%s/roles", srv.URL, targetUserID),
		map[string]string{"role_id": roleID},
		"Authorization", saAuth)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp.Body.Close()

	// 5. Check: target user now has invoices:approve.
	resp = do(t, http.MethodPost, srv.URL+"/api/v1/check",
		map[string]string{"resource": "invoices", "action": "approve"},
		"Authorization", signFor(t, targetUserID))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := decodeBody(t, resp)
	assert.True(t, body.Success)
	assert.True(t, dataMap(t, body)["allowed"].(bool), "target user should be allowed")

	// 6. Check: unrelated permission still denied.
	resp = do(t, http.MethodPost, srv.URL+"/api/v1/check",
		map[string]string{"resource": "invoices", "action": "delete"},
		"Authorization", signFor(t, targetUserID))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body2 := decodeBody(t, resp)
	assert.False(t, dataMap(t, body2)["allowed"].(bool), "ungranted permission must be denied")

}
