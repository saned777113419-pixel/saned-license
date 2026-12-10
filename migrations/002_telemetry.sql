CREATE TABLE IF NOT EXISTS device_telemetry (
  license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  device_hash TEXT NOT NULL,
  last_seen BIGINT NOT NULL,
  app_version TEXT NOT NULL DEFAULT '',
  saned_version TEXT NOT NULL DEFAULT '',
  lic_exp BIGINT NOT NULL DEFAULT 0,
  features JSONB NOT NULL DEFAULT '{}'::jsonb,
  hooks_captured BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (license_id, device_hash)
);

CREATE INDEX IF NOT EXISTS idx_device_telemetry_last_seen
  ON device_telemetry(last_seen DESC);
