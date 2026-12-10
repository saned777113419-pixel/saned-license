CREATE TABLE IF NOT EXISTS remote_feature_controls (
  id UUID PRIMARY KEY,
  license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  device_hash TEXT NULL,
  feature TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  updated_at BIGINT NOT NULL,
  CONSTRAINT remote_feature_controls_name_check
    CHECK (feature IN ('accept', 'reject', 'menu', 'spoof')),
  CONSTRAINT remote_feature_controls_device_hash_check
    CHECK (device_hash IS NULL OR device_hash ~ '^[0-9a-f]{64}$'),
  CONSTRAINT remote_feature_controls_device_fk
    FOREIGN KEY (license_id, device_hash)
    REFERENCES activations(license_id, device_hash) ON DELETE CASCADE
);

-- الصف العام (device_hash IS NULL) وصفوف الأجهزة تشترك في هوية منطقية واحدة.
-- معرّف UUID يبقى المفتاح المادي؛ هذا الفهرس يمنع تكرار السياسة للهدف نفسه.
CREATE UNIQUE INDEX IF NOT EXISTS uq_remote_feature_controls_target
  ON remote_feature_controls (license_id, feature, COALESCE(device_hash, ''));

CREATE INDEX IF NOT EXISTS idx_remote_feature_controls_device
  ON remote_feature_controls(license_id, device_hash);
