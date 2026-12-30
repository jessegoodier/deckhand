-- Who accepted which IBM Bob license text, and when (workspace-gateway bob_license.go). license_sha256 is of license.txt,
-- so a new text is a new acceptance and the earlier rows stay as the record.
CREATE TABLE bob_licenses (
    user_id        text NOT NULL REFERENCES users ON DELETE CASCADE,
    license_sha256 text NOT NULL,
    accepted       timestamptz NOT NULL,
    PRIMARY KEY (user_id, license_sha256)
);
