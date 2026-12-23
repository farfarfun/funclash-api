CREATE TABLE IF NOT EXISTS profiles (
  id INTEGER PRIMARY KEY, type TEXT NOT NULL, label TEXT NOT NULL, current_group_name TEXT,
  url TEXT NOT NULL, airport_url TEXT, age_secret_key TEXT, last_update_date INTEGER,
  extend_type TEXT NOT NULL, script_id INTEGER, match_target TEXT,
  auto_update_duration_millis INTEGER NOT NULL, subscription_info TEXT,
  auto_update INTEGER NOT NULL CHECK (auto_update IN (0, 1)), selected_map TEXT NOT NULL,
  unfold_set TEXT NOT NULL, "order" INTEGER, overrides TEXT
);
CREATE TABLE IF NOT EXISTS scripts (
  id INTEGER PRIMARY KEY, label TEXT NOT NULL, last_update_time INTEGER NOT NULL, url TEXT, "order" INTEGER
);
CREATE TABLE IF NOT EXISTS rules (
  id INTEGER PRIMARY KEY, profile_id INTEGER REFERENCES profiles(id) ON DELETE CASCADE,
  rule_action TEXT NOT NULL, content TEXT, rule_target TEXT, rule_provider TEXT, sub_rule TEXT,
  no_resolve INTEGER NOT NULL DEFAULT 0 CHECK (no_resolve IN (0, 1)),
  src INTEGER NOT NULL DEFAULT 0 CHECK (src IN (0, 1)), "order" TEXT
);
CREATE TABLE IF NOT EXISTS disabled_rules (
  profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  rule_id INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
  PRIMARY KEY(profile_id, rule_id)
);
CREATE TABLE IF NOT EXISTS proxy_groups (
  id INTEGER PRIMARY KEY, profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  name TEXT NOT NULL, type TEXT NOT NULL, proxies TEXT, "use" TEXT, definition TEXT NOT NULL DEFAULT '{}', "order" TEXT
);
CREATE TABLE IF NOT EXISTS clash_providers (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL, url TEXT NOT NULL,
  behavior TEXT, format TEXT, "order" INTEGER
);
CREATE TABLE IF NOT EXISTS custom_proxies (
  id INTEGER PRIMARY KEY, definition TEXT NOT NULL, "order" TEXT, empty_options TEXT
);
CREATE TABLE IF NOT EXISTS proxy_dialers (
  profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  proxy_id INTEGER NOT NULL REFERENCES custom_proxies(id) ON DELETE CASCADE,
  target TEXT NOT NULL, PRIMARY KEY(profile_id, proxy_id)
);
CREATE TABLE IF NOT EXISTS icon_records (url TEXT NOT NULL PRIMARY KEY, last_accessed INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS icon_sets (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, icons TEXT NOT NULL,
  last_update_time INTEGER, "order" INTEGER
);
CREATE INDEX IF NOT EXISTS last_accessed_url ON icon_records(last_accessed, url);
CREATE INDEX IF NOT EXISTS idx_rule_target ON rules(rule_target);
CREATE INDEX IF NOT EXISTS idx_rules_profile_order ON rules(profile_id, "order");
CREATE INDEX IF NOT EXISTS idx_proxy_groups_profile_order ON proxy_groups(profile_id, "order");
