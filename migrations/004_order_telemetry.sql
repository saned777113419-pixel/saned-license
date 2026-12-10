-- بيانات قياس مستقلة تماماً عن التفعيلات والنسخ الاحتياطي وسجل النشاط.
-- لا يوجد عمود requestId الخام ولا إحداثيات أو أسماء عملاء/مورّدين.
CREATE TABLE IF NOT EXISTS order_telemetry (
  id BIGSERIAL PRIMARY KEY,
  license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  device_hash TEXT NOT NULL,
  ts BIGINT NOT NULL,
  direction TEXT NOT NULL CHECK (direction IN ('accept', 'reject', 'ignore')),
  request_id_hash CHAR(64) NOT NULL CHECK (request_id_hash ~ '^[0-9a-f]{64}$'),
  http_code INTEGER CHECK (http_code BETWEEN 100 AND 599),
  filter_reason VARCHAR(32) CHECK (
    filter_reason IS NULL OR filter_reason ~ '^[a-z][a-z0-9_]{0,31}$'
  ),
  delivery_price DOUBLE PRECISION CHECK (delivery_price >= 0 AND delivery_price <= 1000000),
  trip_km DOUBLE PRECISION CHECK (trip_km >= 0 AND trip_km <= 10000),
  pickup_km DOUBLE PRECISION CHECK (pickup_km >= 0 AND pickup_km <= 10000)
);

CREATE INDEX IF NOT EXISTS idx_order_telemetry_license_ts
  ON order_telemetry(license_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_order_telemetry_ts
  ON order_telemetry(ts DESC);
