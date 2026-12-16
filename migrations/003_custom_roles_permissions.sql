-- Additive custom role and scoped Tournament Manager permissions.
CREATE TABLE IF NOT EXISTS role_definitions (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 name TEXT NOT NULL UNIQUE,
 description TEXT NOT NULL DEFAULT '',
 is_system BOOLEAN NOT NULL DEFAULT false,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS role_permissions (
 role_id UUID NOT NULL REFERENCES role_definitions(id) ON DELETE CASCADE,
 permission_key TEXT NOT NULL CHECK(permission_key IN ('event.create','scoring.manage','live.view')),
 PRIMARY KEY(role_id,permission_key)
);
ALTER TABLE tm_accounts ADD COLUMN IF NOT EXISTS role_id UUID REFERENCES role_definitions(id);
CREATE TABLE IF NOT EXISTS tm_sport_assignments (
 email TEXT NOT NULL REFERENCES tm_accounts(email) ON DELETE CASCADE,
 sport_id UUID NOT NULL REFERENCES sports(id) ON DELETE CASCADE,
 PRIMARY KEY(email,sport_id)
);
CREATE INDEX IF NOT EXISTS tm_accounts_role_idx ON tm_accounts(role_id);
INSERT INTO role_definitions(name,description,is_system) VALUES
 ('Tournament Manager','Can create events under assigned sports, configure scoring for assigned events, and view live information.',true),
 ('Custom Role','New custom roles start with no permissions.',false)
ON CONFLICT(name) DO NOTHING;
UPDATE tm_accounts SET role_id=(SELECT id FROM role_definitions WHERE name='Tournament Manager') WHERE role_id IS NULL;
INSERT INTO role_permissions(role_id,permission_key) SELECT id,'event.create' FROM role_definitions WHERE name='Tournament Manager' ON CONFLICT DO NOTHING;
INSERT INTO role_permissions(role_id,permission_key) SELECT id,'scoring.manage' FROM role_definitions WHERE name='Tournament Manager' ON CONFLICT DO NOTHING;
INSERT INTO role_permissions(role_id,permission_key) SELECT id,'live.view' FROM role_definitions WHERE name='Tournament Manager' ON CONFLICT DO NOTHING;
INSERT INTO tm_sport_assignments(email,sport_id)
SELECT DISTINCT a.email,e.sport_id FROM tm_event_assignments a JOIN events e ON e.id=a.event_id
WHERE e.sport_id IS NOT NULL ON CONFLICT DO NOTHING;
