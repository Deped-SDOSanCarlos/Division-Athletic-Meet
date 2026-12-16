-- Store one administrator-managed public bulletin MP4 in the persistent PostgreSQL database.
-- The single-row table keeps video data independent from Render's ephemeral application filesystem.
CREATE TABLE IF NOT EXISTS live_bulletin_video (
  id SMALLINT PRIMARY KEY CHECK (id = 1),
  file_name TEXT NOT NULL,
  mime_type TEXT NOT NULL DEFAULT 'video/mp4' CHECK (mime_type = 'video/mp4'),
  size_bytes BIGINT NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 41943040),
  video_data BYTEA NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_by TEXT NOT NULL
);
