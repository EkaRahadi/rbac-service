CREATE TABLE permissions (
    id          CHAR(26) PRIMARY KEY,
    resource    VARCHAR(100) NOT NULL,
    action      VARCHAR(100) NOT NULL,
    description TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (resource, action)
);
CREATE INDEX idx_permissions_resource_action ON permissions (resource, action);
