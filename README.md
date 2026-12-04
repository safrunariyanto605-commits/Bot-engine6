# BOT SNIPER 6 — Spot Sniper Terminal (LIVE V2)

Sistem otak (robot.js) dan dashboard (index.html) untuk pemantauan harga spot, manajemen slot bertahap (TP1 -> TP2 -> TP3 & SL), pemindai CA manual (SYMBOL:ADDRESS), dan visualisasi Jaring Laba-Laba wallet dev.

## Struktur Berkas
- robot.js — Server API (/api/state, /api/config), koneksi bursa, eksekusi order spot, TP/SL, dan persistensi atomic.
- index.html — Antarmuka terminal & visualisasi jaring / grafik.
- ecosystem.config.js — Konfigurasi proses pm2.
- .env.example — Template variabel lingkungan.

## Langkah Instalasi di VPS
1. Clone repositori dan masuk ke folder proyek:
   ```bash
   git clone <URL_REPO_ANDA>
   cd <FOLDER_PROYEK>
   npm install
