CREATE TABLE IF NOT EXISTS device_diagnostics (
  id BIGSERIAL PRIMARY KEY,
  license_id TEXT NOT NULL,
  device_hash TEXT NOT NULL,
  ts BIGINT NOT NULL,
  type TEXT NOT NULL,
  code TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '' CHECK (char_length(detail) <= 160),
  CONSTRAINT fk_diagnostics_device
    FOREIGN KEY (license_id, device_hash)
    REFERENCES activations (license_id, device_hash) ON DELETE CASCADE,
  CONSTRAINT uq_diagnostics_event
    UNIQUE (license_id, device_hash, ts, type, code, detail),
  CONSTRAINT ck_diagnostics_type
    CHECK (type IN ('install', 'error', 'health')),
  CONSTRAINT ck_diagnostics_code CHECK (code IN (
    'pine_load', 'hook_start', 'hook_installed', 'stealth_installed',
    'esp_capture', 'bridge_ready', 'token_captured', 'jni_error', 'npe',
    'anr', 'crash', 'callback_error', 'license_invalid', 'network_error'
  ))
);

CREATE INDEX IF NOT EXISTS idx_diagnostics_device_ts
  ON device_diagnostics(device_hash, ts DESC);
CREATE INDEX IF NOT EXISTS idx_diagnostics_ts
  ON device_diagnostics(ts DESC);
