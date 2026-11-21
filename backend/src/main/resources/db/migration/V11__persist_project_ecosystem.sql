ALTER TABLE analyses ADD COLUMN project_ecosystem varchar(16) NOT NULL DEFAULT 'maven';
ALTER TABLE analyses ADD CONSTRAINT analyses_project_ecosystem_check CHECK (project_ecosystem IN ('maven', 'pypi'));
