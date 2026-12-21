import { loadConfig } from "./config.js";
import { createDb, migrate } from "./lib/db.js";
import { bootstrapAdmin, expireSessions } from "./lib/auth.js";
import { Connections } from "./lib/connections.js";
import { buildApp } from "./app.js";
import { MetricsCollector } from "./lib/collector.js";

const config = loadConfig();
const db = createDb(config.databaseUrl);
await migrate(db);
await bootstrapAdmin(db, config.bootstrapAdmin);
const connections = new Connections(db, config.masterKey, config.gatewayPolicy);
const b = config.bootstrapConnection;
await connections.bootstrap(b ? { ...b, readOnly: false } : null);
const app = await buildApp({ config, db, connections });
// Traffic metrics for the dashboard (spec admin-console-metrics.md).
const collector = new MetricsCollector(db, connections, app.log);
collector.start();

let sweep: Promise<void> | undefined;
const sweepTimer = setInterval(() => {
  if (sweep) return;
  sweep = expireSessions(db, config.sessionIdleMs, config.oidcSessionMaxMs)
    .catch(() => { app.log.error({ reason: "session_expiry_sweep_failed" }, "Could not expire sessions"); })
    .finally(() => { sweep = undefined; });
}, 30_000);
sweepTimer.unref();
app.addHook("onClose", async () => {
  clearInterval(sweepTimer);
  await sweep;
});

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => { collector.stop(); void app.close().then(() => connections.close()).then(() => db.end()).then(() => process.exit(0)); });
}
await app.listen({ port: config.port, host: config.host });
