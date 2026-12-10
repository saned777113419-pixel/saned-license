-- إعداد عام واحد لتحديث الرفيق؛ لا يحتوي على مفاتيح أو أسرار ترخيص.
CREATE TABLE IF NOT EXISTS release_config (
  id TEXT PRIMARY KEY CHECK (id = 'net.jahez.lsposed'),
  latest_version TEXT NOT NULL DEFAULT '0.1.0',
  latest_code INTEGER NOT NULL DEFAULT 1 CHECK (latest_code > 0),
  required BOOLEAN NOT NULL DEFAULT FALSE,
  minimum_supported_code INTEGER NOT NULL DEFAULT 1 CHECK (minimum_supported_code > 0),
  release_notes_ar TEXT NOT NULL DEFAULT '',
  download_url TEXT NOT NULL DEFAULT 'https://github.com/saned777113419-pixel/saned-license/releases',
  updated_at BIGINT NOT NULL DEFAULT 0,
  CHECK (minimum_supported_code <= latest_code)
);

-- القيم الافتراضية تطابق الإصدار الحالي 0.1.0 (versionCode=1)، ولا تفرض تحديثاً.
INSERT INTO release_config
  (id, latest_version, latest_code, required, minimum_supported_code, release_notes_ar, download_url, updated_at)
VALUES
  ('net.jahez.lsposed', '0.1.0', 1, FALSE, 1, '',
   'https://github.com/saned777113419-pixel/saned-license/releases', 0)
ON CONFLICT (id) DO NOTHING;
