-- Add base64 SHA-512 for electron-updater generic provider compatibility.
-- Nullable so all existing rows remain valid; only releases published after
-- this migration will expose Electron Updater feed entries.
ALTER TABLE releases ADD COLUMN sha512 TEXT;
