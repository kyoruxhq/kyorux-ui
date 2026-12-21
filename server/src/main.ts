import { loadConfig } from "./config.js";
import { createDb, migrate } from "./lib/db.js";
import { bootstrapAdmin, expireSessions } from "./lib/auth.js";
import { Connections } from "./lib/connections.js";
import { buildApp } from "./app.js";
import { MetricsCollector } from "./lib/collector.js";
import { expirePasswordFailures } from "./lib/login-failures.js";

const config = loadConfig();
const db = createDb(config.databaseUrl);
await migrate(db);
await bootstrapAdmin(db, config.bootstrapAdmin);
const connections = new Connections(db, config.masterKey, config.gatewayPolicy);
const b = config.bootstrapConnection;
await connections.bootstrap(b ? { ...b, readOnly: false } : null);
const app = await buildApp({ config, db, connections });
if (!config.gatewayPolicy.hasAllowlist) app.log.warn("No gateway origin or CIDR allowlist configured");
// Traffic metrics for the dashboard (spec admin-console-metrics.md).
const collector = new MetricsCollector(db, connections, app.log);
collector.start();

let sweep: Promise<void> | undefined;
const sweepTimer = setInterval(() => {
  if (sweep) return;
  sweep = Promise.all([
    expireSessions(db, config.sessionIdleMs, config.oidcSessionMaxMs)
      .catch(() => { app.log.error({ reason: "session_expiry_sweep_failed" }, "Could not expire sessions"); }),
    expirePasswordFailures(db)
      .catch(() => { app.log.error({ reason: "password_expiry_sweep_failed" }, "Could not expire password failures"); }),
  ]).then(() => undefined)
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
