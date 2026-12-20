// Generates secrets and a bcrypt hash for local .env configuration.
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const pw = process.argv[2];
if (!pw || pw.length < 12) {
  console.error('Podaj silne hasło admina (min. 12 znaków): npm run setup -- TWOJE_HASLO');
  process.exit(1);
}
const hash = bcrypt.hashSync(pw, 12);
const existing = fs.existsSync('.env') ? fs.readFileSync('.env', 'utf8') : '';
const get = (key) => existing.match(new RegExp('^' + key + '=(.*)$','m'))?.[1];
const lines = [
  'DATABASE_URL=' + (get('DATABASE_URL') || 'UZUPELNIJ_CONNECTION_STRING_Z_NEON'),
  'JWT_SECRET=' + crypto.randomBytes(32).toString('hex'),
  'ADMIN_PASSWORD_HASH=' + hash,
  'FIVEM_INGEST_TOKEN=' + crypto.randomBytes(32).toString('hex'),
  'CRACKGG_BOT_TOKEN=' + crypto.randomBytes(32).toString('hex'),
  'PG_POOL_MAX=5',
  'NODE_ENV=development'
];
fs.writeFileSync('.env', lines.join('\n') + '\n', { mode: 0o600 });
console.log('Utworzono .env. Uzupełnij DATABASE_URL adresem Neon.');
