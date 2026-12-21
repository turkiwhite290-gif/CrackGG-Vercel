# CrackGG – FiveM + Discord (Vercel + Neon)

Backend CrackGG został przeniesiony z SQLite na PostgreSQL (Neon). Express działa jako funkcja serverless na Vercel, a schemat tabel tworzy się automatycznie przy pierwszym żądaniu.

## Wdrożenie backendu

1. Utwórz projekt PostgreSQL w Neon i skopiuj **pooled connection string** (włącz SSL).
2. Zaimportuj repozytorium/projekt na Vercel.
3. W Vercel → Settings → Environment Variables dodaj:
   - `DATABASE_URL` – pooled connection string z Neon,
   - `JWT_SECRET` – losowy sekret o długości co najmniej 32 znaków,
   - `ADMIN_PASSWORD_HASH` – hash bcrypt hasła administratora,
   - `FIVEM_INGEST_TOKEN` – losowy sekret używany przez zasób FiveM,
   - `CRACKGG_BOT_TOKEN` – osobny losowy sekret bota Discord,
   - opcjonalnie `PG_POOL_MAX=5`.
4. Wdróż projekt z katalogu głównego repozytorium. Wszystkie ścieżki są kierowane do funkcji `api/index.js`, która uruchamia Express; tabele utworzą się automatycznie przy pierwszym żądaniu API.
5. Lokalnie: `npm install`, skopiuj `.env.example` do `.env`, uzupełnij `DATABASE_URL` i uruchom `npm run setup -- TWOJE_SILNE_HASLO_ADMINA`, a następnie `npm run dev`.

## FiveM

W `fivem/crackgg_anticheat/config.lua` ustaw:
- `Config.ApiBase` – adres HTTPS wdrożenia Vercel,
- `Config.LicenseKey` – aktywny klucz licencji,
- `Config.IngestToken` – wartość `FIVEM_INGEST_TOKEN`.

Dodaj `ensure crackgg_anticheat` do `server.cfg`.

## Discord – ważne ograniczenie

Obecny `discord-bot/bot.js` korzysta z Discord Gateway (stałe połączenie WebSocket). Funkcje Vercel są uruchamiane na żądanie i nie utrzymują stale działającego procesu, więc **tego procesu bota nie da się uruchomić jako zwykłej funkcji Vercel**. Pliki bota i jego API zostały zachowane; bot wymaga osobnego, stale działającego środowiska. Nie jest to ograniczenie Neon ani migracji bazy.

W `discord-bot/.env` ustaw `DISCORD_TOKEN`, `DISCORD_CLIENT_ID`, `DISCORD_GUILD_ID`, `API_BASE_URL` (adres Vercel) oraz `CRACKGG_BOT_TOKEN`. Komendy: `/licencja`, `/ticket`, `/ticket-zamknij`.

## API i bezpieczeństwo

Zachowane zostały dotychczasowe ścieżki API, cookies JWT, limity prób, walidacje, tokeny integracji FiveM/Discord oraz statyczny interfejs. Sekrety trzymaj wyłącznie w zmiennych środowiskowych; nie commituj `.env`.
