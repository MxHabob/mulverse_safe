// Runs a disposable loopback server and feeds synthetic events through the public SDK.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { createSafeClient, type Observation } from "../packages/sdk/src/index";

const preview = process.argv.includes("--preview");
const port = preview ? 8018 : 18018;
const baseUrl = "http://127.0.0.1:" + port;
const device = randomUUID();
const organization = randomUUID();
const correlation = randomUUID();
const keys = Array.from({ length: 4 }, () => randomBytes(32).toString("hex"));
const roles = [
  "reader",
  "gateway",
  { endpoint: device },
  { analyst: randomUUID() },
];
const credentials = roles.map((role, i) => ({
  role,
  sha256: createHash("sha256").update(keys[i]).digest("hex"),
}));
const dir = await mkdtemp(join(tmpdir(), "safe-monitor-"));
const config = join(dir, "tenants.json");
const [reader, gateway, endpoint, analyst] = keys.map((key) =>
  createSafeClient({
    baseUrl,
    headers: () => ({ Authorization: "Bearer " + key }),
  }),
);
let child: ReturnType<typeof Bun.spawn> | undefined;
try {
  await writeFile(
    config,
    JSON.stringify([
      {
        organization_id: organization,
        retention_days: 7,
        policy_version: 1,
        auto_isolate: true,
        credentials,
      },
    ]),
    { mode: 0o600 },
  );
  child = Bun.spawn(
    [join(import.meta.dir, "../apps/api-rust/target/debug/safe-server")],
    {
      env: {
        ...process.env,
        SAFE_TENANTS_FILE: config,
        SAFE_DATA_DIR: dir,
        MULVERSE_API_URL: "http://127.0.0.1:1",
        BIND_HOST: "127.0.0.1",
        PORT: String(port),
      },
      stdout: "ignore",
      stderr: "inherit",
    },
  );
  let ready = false;
  for (let attempt = 0; attempt < 100; attempt++) {
    await Bun.sleep(75);
    if (child.exitCode !== null)
      throw new Error("Local test server unavailable");
    try {
      const result = await reader.listDevices({ throwOnError: true });
      if (result.data.length === 0) {
        ready = true;
        break;
      }
    } catch {
      continue;
    }
  }
  assert.equal(child.exitCode, null);
  assert.ok(ready, "Local test server did not become ready");
  const now = new Date().toISOString();
  const send = (source: typeof gateway, payload: Observation) =>
    source.ingestEvent({
      body: { event_id: randomUUID(), payload },
      throwOnError: true,
    });
  await send(endpoint, {
    device: {
      id: device,
      hostname: "LAB-01",
      ip_address: "192.0.2.10",
      mac_address: "02:00:00:00:00:10",
      os_fingerprint: "Windows",
      risk_score: 85,
      last_seen_at: now,
    },
  });
  await send(gateway, {
    alert: {
      id: randomUUID(),
      uid: "lab-1",
      signature: "Synthetic DNS alert",
      protocol: "DNS",
      source_ip: "192.0.2.10",
      destination_ip: "192.0.2.20",
      destination_port: 53,
      severity: "high",
      detected_at: now,
    },
  });
  await send(gateway, {
    session: {
      id: randomUUID(),
      interface_name: "lab0",
      packet_count: 3,
      bytes_captured: 256,
      status: "completed",
      started_at: now,
    },
  });
  const finding = {
    device_id: device,
    correlation_id: correlation,
    observed_at: now,
  };
  await send(gateway, {
    finding: { ...finding, kind: "confirmed_malicious_connection" },
  });
  await send(endpoint, {
    finding: { ...finding, kind: "malicious_execution" },
  });
  const incidents = (await reader.listIncidents({ throwOnError: true })).data;
  assert.equal(incidents.length, 1);
  assert.equal(incidents[0].assessment?.recommendation, "isolate_device");
  assert.equal(incidents[0].status, "open");
  assert.equal(
    (await reader.listDevices({ throwOnError: true })).data.length,
    1,
  );
  assert.equal(
    (await reader.listZeekAlerts({ throwOnError: true })).data.length,
    1,
  );
  assert.equal(
    (await reader.listPcapSessions({ throwOnError: true })).data.length,
    1,
  );
  const path = { id: correlation };
  const history = (await analyst.incidentHistory({ path, throwOnError: true }))
    .data;
  assert.equal(history.can_manage, true);
  assert.equal(
    (await reader.incidentHistory({ path, throwOnError: true })).data
      .can_manage,
    false,
  );
  if (!preview) {
    const changed = await analyst.updateIncident({
      path,
      body: {
        expected_revision: history.revision,
        status: "investigating",
        note: "SDK test",
      },
      throwOnError: true,
    });
    assert.equal(changed.data.status, "investigating");
    assert.equal(
      (await reader.incidentHistory({ path, throwOnError: true })).data.changes
        .length,
      1,
    );
  }
  console.log("SDK and API verified with an isolated synthetic tenant.");
  if (preview) {
    console.log("Temporary synthetic workspace analyst key", keys[3]);
    await new Promise<void>((resolve) => {
      function finish() {
        clearTimeout(timer);
        process.off("SIGINT", finish);
        process.off("SIGTERM", finish);
        resolve();
      }
      const timer = setTimeout(finish, 15 * 60_000);
      process.once("SIGINT", finish);
      process.once("SIGTERM", finish);
    });
  }
} finally {
  if (child) {
    child.kill();
    await child.exited;
  }
  await rm(dir, { recursive: true, force: true });
}
