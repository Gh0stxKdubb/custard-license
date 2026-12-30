'use strict';
// Entry point for the CustardClient license server.
// Env: PORT (default 10000), DATABASE_URL, ADMIN_TOKEN, LICENSE_SECRET, PUBLIC_BASE_URL (optional).

const http = require('node:http');
const { Pool } = require('pg');
const { createApp } = require('./app');

function makePool(env) {
  const connectionString = env.DATABASE_URL;
  if (!connectionString) {
    console.error('[custard] DATABASE_URL is not set');
    process.exit(1);
  }
  const useSsl = !/sslmode=disable/i.test(connectionString) && !/localhost|127\.0\.0\.1/i.test(connectionString);
  return new Pool({
    connectionString,
    ssl: useSsl ? { rejectUnauthorized: false } : false,
    max: 5,
  });
}

const env = process.env;
const pool = makePool(env);
const app = createApp({ pool, env });
const port = Number(env.PORT || 10000);

const server = http.createServer(app);
server.listen(port, '0.0.0.0', () => {
  console.log('[custard] license server listening on port ' + port);
});

// Keep watching for schema issues at start.
pool
  .query('SELECT 1')
  .then(() => console.log('[custard] database connected'))
  .catch((e) => console.error('[custard] database connection failed:', e.message));
