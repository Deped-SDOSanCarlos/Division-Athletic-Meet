-- Provincial Athletic Meet: additive multi-delegation and dual-scoring foundation.
-- Existing teams, events, results, and scoring_rules are intentionally retained.
CREATE TABLE IF NOT EXISTS delegations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL UNIQUE,
  code TEXT,
  color TEXT NOT NULL DEFAULT '#D7A94B',
  active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO delegations(name)
SELECT DISTINCT COALESCE(NULLIF(BTRIM(division), ''), 'Unassigned Delegation')
FROM teams
ON CONFLICT(name) DO NOTHING;

ALTER TABLE teams ADD COLUMN IF NOT EXISTS delegation_id UUID REFERENCES delegations(id);
UPDATE teams t SET delegation_id=d.id
FROM delegations d
WHERE t.delegation_id IS NULL
  AND d.name=COALESCE(NULLIF(BTRIM(t.division), ''), 'Unassigned Delegation');

ALTER TABLE events ADD COLUMN IF NOT EXISTS competition_type TEXT NOT NULL DEFAULT 'team'
  CHECK (competition_type IN ('individual','team'));

CREATE TABLE IF NOT EXISTS athletes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  delegation_id UUID NOT NULL REFERENCES delegations(id),
  athlete_no TEXT,
  first_name TEXT NOT NULL,
  middle_name TEXT NOT NULL DEFAULT '',
  last_name TEXT NOT NULL,
  suffix TEXT NOT NULL DEFAULT '',
  gender TEXT NOT NULL DEFAULT '',
  birth_date DATE,
  school TEXT NOT NULL DEFAULT '',
  active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(delegation_id, athlete_no)
);
CREATE INDEX IF NOT EXISTS athletes_delegation_idx ON athletes(delegation_id, last_name, first_name);

CREATE TABLE IF NOT EXISTS athlete_event_registrations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  athlete_id UUID NOT NULL REFERENCES athletes(id),
  event_id UUID NOT NULL REFERENCES events(id),
  category TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'registered' CHECK(status IN ('registered','withdrawn')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(athlete_id,event_id)
);

CREATE TABLE IF NOT EXISTS team_event_registrations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  team_id UUID NOT NULL REFERENCES teams(id),
  event_id UUID NOT NULL REFERENCES events(id),
  status TEXT NOT NULL DEFAULT 'registered' CHECK(status IN ('registered','withdrawn')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(team_id,event_id)
);

CREATE TABLE IF NOT EXISTS scoring_profiles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  competition_type TEXT NOT NULL CHECK(competition_type IN ('individual','team')),
  sport_id UUID REFERENCES sports(id) ON DELETE SET NULL,
  category TEXT NOT NULL DEFAULT '',
  is_default BOOLEAN NOT NULL DEFAULT false,
  active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(name,competition_type)
);

CREATE TABLE IF NOT EXISTS scoring_profile_rules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  profile_id UUID NOT NULL REFERENCES scoring_profiles(id) ON DELETE CASCADE,
  place INTEGER NOT NULL CHECK(place BETWEEN 1 AND 20),
  points NUMERIC(10,2) NOT NULL DEFAULT 0 CHECK(points >= 0),
  medal TEXT NOT NULL DEFAULT '',
  UNIQUE(profile_id,place)
);

CREATE TABLE IF NOT EXISTS event_scoring_assignments (
  event_id UUID PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
  profile_id UUID NOT NULL REFERENCES scoring_profiles(id),
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS individual_results (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id UUID NOT NULL REFERENCES events(id),
  athlete_id UUID NOT NULL REFERENCES athletes(id),
  place INTEGER NOT NULL CHECK(place BETWEEN 1 AND 20),
  points NUMERIC(10,2) NOT NULL DEFAULT 0 CHECK(points >= 0),
  medal TEXT NOT NULL DEFAULT '',
  performance TEXT NOT NULL DEFAULT '',
  remarks TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
  submitted_by TEXT NOT NULL,
  submitted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  reviewed_by TEXT,
  reviewed_at TIMESTAMPTZ,
  review_note TEXT
);
CREATE INDEX IF NOT EXISTS individual_results_status_idx ON individual_results(status);
CREATE INDEX IF NOT EXISTS individual_results_event_idx ON individual_results(event_id);

CREATE TABLE IF NOT EXISTS team_results (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id UUID NOT NULL REFERENCES events(id),
  team_id UUID NOT NULL REFERENCES teams(id),
  place INTEGER NOT NULL CHECK(place BETWEEN 1 AND 20),
  points NUMERIC(10,2) NOT NULL DEFAULT 0 CHECK(points >= 0),
  medal TEXT NOT NULL DEFAULT '',
  performance TEXT NOT NULL DEFAULT '',
  remarks TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
  submitted_by TEXT NOT NULL,
  submitted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  reviewed_by TEXT,
  reviewed_at TIMESTAMPTZ,
  review_note TEXT
);
CREATE INDEX IF NOT EXISTS team_results_status_idx ON team_results(status);
CREATE INDEX IF NOT EXISTS team_results_event_idx ON team_results(event_id);

CREATE TABLE IF NOT EXISTS scoring_adjustments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  delegation_id UUID NOT NULL REFERENCES delegations(id),
  points NUMERIC(10,2) NOT NULL,
  reason TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS standings_snapshots (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  snapshot_type TEXT NOT NULL CHECK(snapshot_type IN ('medals','points')),
  standings JSONB NOT NULL,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Default profiles are separate so the two competition types can evolve independently.
INSERT INTO scoring_profiles(name,competition_type,is_default)
VALUES ('Default Individual Scoring','individual',true),
       ('Default Team Scoring','team',true)
ON CONFLICT(name,competition_type) DO NOTHING;

INSERT INTO scoring_profile_rules(profile_id,place,points,medal)
SELECT p.id,v.place,
       CASE WHEN p.competition_type='individual' THEN v.individual_points ELSE v.team_points END,
       v.medal
FROM scoring_profiles p
CROSS JOIN (VALUES
 (1,10::numeric,20::numeric,'Gold'),
 (2,8::numeric,16::numeric,'Silver'),
 (3,6::numeric,12::numeric,'Bronze'),
 (4,5::numeric,10::numeric,''),
 (5,4::numeric,8::numeric,''),
 (6,3::numeric,6::numeric,''),
 (7,2::numeric,4::numeric,''),
 (8,1::numeric,2::numeric,'')
) AS v(place,individual_points,team_points,medal)
WHERE p.name IN ('Default Individual Scoring','Default Team Scoring')
ON CONFLICT(profile_id,place) DO NOTHING;

-- Existing events are retained and receive the legacy-compatible team profile.
INSERT INTO event_scoring_assignments(event_id,profile_id,updated_by)
SELECT e.id,p.id,'system-migration'
FROM events e
JOIN scoring_profiles p ON p.name='Default Team Scoring' AND p.competition_type='team'
WHERE NOT EXISTS (SELECT 1 FROM event_scoring_assignments a WHERE a.event_id=e.id)
ON CONFLICT(event_id) DO NOTHING;
