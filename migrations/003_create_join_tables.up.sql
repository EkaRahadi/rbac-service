-- user_id is a CHAR(26) ULID from user_service — intentionally no FK constraint
CREATE TABLE user_roles (
    user_id     CHAR(26) NOT NULL,
    role_id     CHAR(26) NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, role_id)
);
CREATE INDEX idx_user_roles_user_id ON user_roles (user_id);

CREATE TABLE role_permissions (
    role_id       CHAR(26) NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id CHAR(26) NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    assigned_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (role_id, permission_id)
);
