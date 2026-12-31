-- AWS access from workspaces, used only with the deckhand-aws add-on (services/aws-credential-broker). The broker writes
-- connections and profiles; workspace-gateway chooses which workspaces a profile is on, and deletes.

-- One sign-in to AWS. ciphertext holds what mints credentials (an IAM key, a refresh token), sealed for the user; only
-- the broker reads it. A pending row is a sign-in the user has not finished.
CREATE TABLE aws_connections (
    id            text PRIMARY KEY,
    user_id       text NOT NULL REFERENCES users ON DELETE CASCADE,
    kind          text NOT NULL CHECK (kind IN ('sso', 'login', 'key')),
    label         text NOT NULL,
    status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ok', 'reauth')),
    identity      text NOT NULL DEFAULT '', -- the caller's ARN, or the Identity Center start URL
    account       text NOT NULL DEFAULT '', -- '' for Identity Center, which reaches several
    region        text NOT NULL,            -- where the sign-in service is, and the default for new profiles
    ciphertext    bytea,
    created       timestamptz NOT NULL DEFAULT now(),
    disconnect_at timestamptz,              -- the user's own limit; NULL: until AWS ends it
    version       bigint NOT NULL DEFAULT 1,
    lease_until   timestamptz,              -- a replica is refreshing until then, as in github_tokens
    UNIQUE (id, user_id)
);
CREATE INDEX aws_connections_user ON aws_connections (user_id);

-- A named AWS profile, as `aws --profile <name>` uses it.
CREATE TABLE aws_profiles (
    user_id       text NOT NULL REFERENCES users ON DELETE CASCADE,
    name          text NOT NULL,
    connection_id text NOT NULL,
    account       text NOT NULL,
    role          text NOT NULL DEFAULT '', -- a role's name (sso) or ARN (key, login); '' is the signed-in identity
    region        text NOT NULL,
    access        text NOT NULL CHECK (access IN ('read', 'write')),
    duration_s    integer NOT NULL DEFAULT 0 CHECK (duration_s >= 0), -- 0: as long as AWS allows
    PRIMARY KEY (user_id, name),
    FOREIGN KEY (connection_id, user_id) REFERENCES aws_connections (id, user_id) ON DELETE CASCADE
);

-- Which workspaces a profile is on. A new workspace has none. workspace is '' for the main one.
CREATE TABLE aws_workspace_profiles (
    user_id   text NOT NULL,
    workspace text NOT NULL,
    profile   text NOT NULL,
    PRIMARY KEY (user_id, workspace, profile),
    FOREIGN KEY (user_id, workspace) REFERENCES workspaces (user_id, name) ON DELETE CASCADE,
    FOREIGN KEY (user_id, profile) REFERENCES aws_profiles (user_id, name) ON DELETE CASCADE
);
