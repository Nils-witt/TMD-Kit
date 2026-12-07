-- The tables of the static token feature (tmd-kit tokens). No IF NOT
-- EXISTS: a service drops its own older token tables first (they share
-- these names), and creating them must fail loudly if one is left.

-- +goose Up
CREATE TABLE api_tokens (
    id           uuid PRIMARY KEY,
    owner        text        NOT NULL,
    owner_kind   text        NOT NULL CHECK (owner_kind IN ('user', 'service')),
    name         text        NOT NULL CHECK (name <> '' AND length(name) <= 200),
    hash         bytea       NOT NULL UNIQUE CHECK (length(hash) = 32),
    hint         text        NOT NULL,
    created_by   text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,
    last_used_at timestamptz,
    revoked_at   timestamptz,
    CHECK ((owner_kind = 'service') = (owner LIKE 'service:%'))
);

CREATE INDEX api_tokens_owner_active ON api_tokens (owner) WHERE revoked_at IS NULL;

CREATE TABLE mcp_tokens (
    id           uuid PRIMARY KEY,
    owner        text        NOT NULL,
    owner_kind   text        NOT NULL CHECK (owner_kind IN ('user', 'service')),
    name         text        NOT NULL CHECK (name <> '' AND length(name) <= 200),
    hash         bytea       NOT NULL UNIQUE CHECK (length(hash) = 32),
    hint         text        NOT NULL,
    created_by   text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,
    last_used_at timestamptz,
    revoked_at   timestamptz,
    CHECK ((owner_kind = 'service') = (owner LIKE 'service:%'))
);

CREATE INDEX mcp_tokens_owner_active ON mcp_tokens (owner) WHERE revoked_at IS NULL;

CREATE TABLE mcp_token_scopes (
    token_id uuid NOT NULL REFERENCES mcp_tokens (id) ON DELETE CASCADE,
    scope    text NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (token_id, scope)
);

-- +goose Down
DROP TABLE mcp_token_scopes;
DROP TABLE mcp_tokens;
DROP TABLE api_tokens;
