CREATE TABLE user_accounts (
    id UUID PRIMARY KEY,
    username VARCHAR(32) UNIQUE,
    display_name VARCHAR(80) NOT NULL,
    password_hash VARCHAR(256),
    google_subject VARCHAR(255) UNIQUE,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT account_identity CHECK (
        (username IS NOT NULL AND password_hash IS NOT NULL AND google_subject IS NULL)
        OR (username IS NULL AND password_hash IS NULL AND google_subject IS NOT NULL)
    )
);

-- Legacy analyses stay unassigned and inaccessible to ordinary accounts.
ALTER TABLE analyses ADD COLUMN owner_id UUID REFERENCES user_accounts(id);
CREATE INDEX analyses_owner_history_idx ON analyses(owner_id, created_at DESC, id DESC);
