-- Last successful key retrieval for workspace egress. Unknown for older requests.
ALTER TABLE api_keys ADD COLUMN last_used timestamptz;
