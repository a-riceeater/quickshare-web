import { loadConfig } from './config.js';
import { createApp } from './app.js';

// Load ./.env when present. Variables already set in the environment take precedence.
try {
  process.loadEnvFile();
} catch (err) {
  if (err.code !== 'ENOENT') throw err;
}

const config = loadConfig();
const { app, cleanup, close } = createApp(config);

const server = app.listen(config.port, config.host, () => {
  console.log(`quicktransfer listening on http://${config.host}:${config.port}`);
  console.log(`storage: ${config.storageDir}  database: ${config.dbPath}`);
  if (!config.uploadPassword) console.log('UPLOAD_PASSWORD is not set: anyone who can reach this server can upload.');
});
server.requestTimeout = config.requestTimeout * 1000;
server.headersTimeout = 60_000;
server.keepAliveTimeout = 65_000; // longer than typical reverse proxy idle timeouts

const runCleanup = () => cleanup()
  .then(({ removed, orphans }) => {
    if (removed || orphans) console.log(`cleanup: removed ${removed} transfer(s), ${orphans} orphaned file(s)`);
  })
  .catch((err) => console.error(`cleanup failed: ${err.message}`));
runCleanup();
const timer = setInterval(runCleanup, config.cleanupInterval * 1000);

function shutdown() {
  clearInterval(timer);
  server.close(() => { close(); process.exit(0); });
  setTimeout(() => process.exit(0), 10_000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
