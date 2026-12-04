ALTER TABLE user_accounts ADD COLUMN account_role varchar(16) NOT NULL DEFAULT 'USER';
ALTER TABLE user_accounts ADD CONSTRAINT user_accounts_role_check CHECK (account_role IN ('USER', 'TECHNICAL'));
COMMENT ON COLUMN user_accounts.account_role IS 'TECHNICAL grants aggregate usage telemetry only; assignment is an operator action, never public registration.';
