-- Add retired_at timestamp to support bounded key-rotation grace windows
ALTER TABLE project_keys ADD COLUMN retired_at INTEGER;

CREATE INDEX IF NOT EXISTS idx_project_keys_project_retired
  ON project_keys(project_id, retired_at);
