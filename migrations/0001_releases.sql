CREATE TABLE targets (
  application TEXT NOT NULL,
  industry TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL,
  PRIMARY KEY (application, industry)
);

INSERT INTO targets VALUES
  ('business-suite', '', 'Yenkasa Business Suite Core'),
  ('business-suite', 'school-management', 'School Management'),
  ('business-suite', 'block-factory', 'Block Factory Manufacturing'),
  ('business-suite', 'builders-stock', 'Builders Stock'),
  ('business-suite', 'farming-stock', 'Farming Stock'),
  ('business-suite', 'welding-management', 'Welding Management'),
  ('business-suite', 'water-drinks-manufacturing', 'Water and Drinks Manufacturing'),
  ('builders-stock', '', 'Yenkasa Builders Stock');

CREATE TABLE releases (
  id TEXT PRIMARY KEY,
  application TEXT NOT NULL,
  industry TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL,
  channel TEXT NOT NULL CHECK (channel IN ('stable','beta','development')),
  os TEXT NOT NULL,
  arch TEXT NOT NULL,
  manifest TEXT NOT NULL CHECK (json_valid(manifest)),
  key_id TEXT NOT NULL,
  signature TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','published','withdrawn','revoked')),
  released_at TEXT NOT NULL,
  state_changed_at TEXT NOT NULL,
  actor TEXT NOT NULL,
  FOREIGN KEY (application, industry) REFERENCES targets(application, industry),
  UNIQUE(application, industry, version, channel, os, arch)
);
CREATE INDEX release_candidates ON releases(application, industry, channel, os, arch, state);

CREATE TABLE release_audit (
  id INTEGER PRIMARY KEY,
  release_id TEXT NOT NULL REFERENCES releases(id),
  actor TEXT NOT NULL,
  old_state TEXT,
  new_state TEXT NOT NULL,
  at TEXT NOT NULL
);

CREATE TRIGGER draft_audit AFTER INSERT ON releases
BEGIN
  INSERT INTO release_audit(release_id,actor,new_state,at) VALUES(NEW.id,NEW.actor,NEW.state,NEW.state_changed_at);
END;

CREATE TRIGGER release_state_guard BEFORE UPDATE OF state ON releases
WHEN NOT (
  (OLD.state = 'draft' AND NEW.state IN ('published','revoked'))
  OR (OLD.state = 'published' AND NEW.state IN ('withdrawn','revoked'))
  OR (OLD.state = 'withdrawn' AND NEW.state = 'revoked')
)
BEGIN
  SELECT RAISE(ABORT,'invalid release state transition');
END;

CREATE TRIGGER release_audit_log AFTER UPDATE OF state ON releases
BEGIN
  INSERT INTO release_audit(release_id,actor,old_state,new_state,at)
  VALUES(NEW.id,NEW.actor,OLD.state,NEW.state,NEW.state_changed_at);
END;
