CREATE TABLE IF NOT EXISTS items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nama TEXT NOT NULL UNIQUE,
  kategori TEXT NOT NULL,
  jumlah TEXT NOT NULL,
  status TEXT DEFAULT 'Wajib',
  checked INTEGER DEFAULT 0,
  catatan TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_items_nama ON items(nama);

-- ini kuncinya, kalo nama udah ada, dia bakal di-skip, gak bikin duplikat
INSERT OR IGNORE INTO items (nama, kategori, jumlah, status) VALUES
('MacBook (OBS/vMix)', 'core', '1 unit', 'Wajib'),
('Adaptor Angker + Cadangan', 'core', '2 buah', 'Wajib'),
('Cooling Pad', 'core', '1 buah', 'Wajib'),
('Video Capture 3 biji', 'video', '3 biji', 'Wajib'),
('USB to USB / Hub', 'video', '1 buah', 'Wajib'),
('Kabel HDMI 3 ekor', 'video', '3 ekor', 'Wajib'),
('Kamera Mirrorless/DSLR', 'video', '3 unit', 'Wajib'),
('Tripod + Clamp', 'video', '3 unit', 'Wajib'),
('SD Card + Baterai Cadangan', 'video', '3 set', 'Wajib'),
('Mixer + Adaptor 12V', 'audio', '1 set', 'Wajib'),
('Earphone Monitoring Sound', 'audio', '1 buah', 'Wajib'),
('Orbit + LAN + 【entity-Telkomsel¦canonical_name=Telkomsel】 / Starlink', 'network', '1 set', 'Wajib'),
('Roll Kabel + Stop Kontak', 'power', '1 set', 'Wajib'),
('HT Walkie Talkie', 'support', '3 unit', 'Wajib'),
('Lakban Hitam / Gaffer + Toolkit', 'support', '1 set', 'Wajib');

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  auto_logout INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
