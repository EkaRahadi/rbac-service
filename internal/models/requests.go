package models

type CreateRoleRequest struct {
	Name        string `json:"name"        validate:"required,min=2,max=100"`
	Description string `json:"description" validate:"max=500"`
}

type CreatePermissionRequest struct {
	Resource    string `json:"resource"    validate:"required,min=2,max=100"`
	Action      string `json:"action"      validate:"required,min=2,max=100"`
	Description string `json:"description" validate:"max=500"`
}

type AssignPermissionRequest struct {
	PermissionID string `json:"permission_id" validate:"required"`
}

type AssignRoleRequest struct {
	RoleID string `json:"role_id" validate:"required"`
}

type CheckRequest struct {
	Resource string `json:"resource" validate:"required"`
	Action   string `json:"action"   validate:"required"`
}
