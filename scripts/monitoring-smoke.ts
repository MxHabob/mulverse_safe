// Runs a disposable loopback server and feeds synthetic events through the public SDK.
import {
  generateKeyPairSync,
  createHash,
  randomBytes,
  randomUUID,
} from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import {
  createSafeClient,
  type Observation,
  type TelemetryEvent,
} from "../packages/sdk/src/index";

const withAgent = process.argv.includes("--agent");
const preview = process.argv.includes("--preview");
const port = preview ? 8018 : 18018;
const baseUrl = "http://127.0.0.1:" + port;
const device = randomUUID();
const organization = randomUUID();
let correlation: string = randomUUID();
const sampleHash = createHash("sha256")
  .update("harmless test fixture")
  .digest("hex");
const keys = Array.from({ length: 4 }, () => randomBytes(32).toString("hex"));
const roles = [
  "reader",
  "gateway",
  { endpoint: device },
  withAgent ? { responder: randomUUID() } : { analyst: randomUUID() },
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
const signingFile = join(dir, "signing.key");
const agentFile = join(dir, "agent.json");
async function simulate() {
  const proc = Bun.spawn(
    [
      join(import.meta.dir, "../apps/api-rust/target/debug/safe-agent"),
      "--simulate-once",
      agentFile,
    ],
    { stdout: "ignore", stderr: "inherit" },
  );
  assert.equal(await proc.exited, 0, "Agent simulation failed");
}
try {
  if (withAgent) {
    const pair = generateKeyPairSync("ed25519");
    const priv = pair.privateKey.export({ format: "jwk" });
    const pub = pair.publicKey.export({ format: "jwk" });
    assert.ok(priv.d && pub.x);
    await writeFile(
      signingFile,
      Buffer.from(priv.d, "base64url").toString("hex"),
      { mode: 0o600 },
    );
    await writeFile(
      agentFile,
      JSON.stringify({
        api_url: baseUrl,
        management_ip: "127.0.0.1",
        organization_id: organization,
        device_id: device,
        policy_public_key: Buffer.from(pub.x, "base64url").toString("hex"),
        minimum_policy_version: 1,
        endpoint_key: keys[2],
        detection: {
          malicious_sha256: [sampleHash],
          malicious_ips: ["192.0.2.20"],
          protected_files: ["C:\\Lab\\config.ini"],
        },
        allow_isolation: true,
        enforce: false,
      }),
      { mode: 0o600 },
    );
  }
  await writeFile(
    config,
    JSON.stringify([
      {
        organization_id: organization,
        retention_days: 7,
        policy_version: 1,
        auto_isolate: true,
        response_devices: withAgent ? [device] : [],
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
        SAFE_POLICY_KEY_FILE: withAgent ? signingFile : undefined,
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
  if (withAgent) {
    const guid = randomUUID();
    const paths = [];
    for (const [id, fields] of [
      [11, '<Data Name="TargetFilename">C:\\Lab\\config.ini</Data>'],
      [1, '<Data Name="Hashes">SHA256=' + sampleHash + "</Data>"],
      [
        3,
        '<Data Name="Initiated">true</Data><Data Name="DestinationIp">192.0.2.20</Data>',
      ],
    ] as const) {
      const path = join(dir, "event-" + id + ".xml");
      await writeFile(
        path,
        '<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel>' +
          '<TimeCreated SystemTime="' +
          now +
          '"/><EventRecordID>' +
          id +
          "</EventRecordID><EventID>" +
          id +
          '</EventID></System><EventData><Data Name="ProcessGuid">{' +
          guid +
          "}</Data>" +
          fields +
          "</EventData></Event>",
      );
      paths.push(path);
    }
    const replay = Bun.spawnSync([
      join(import.meta.dir, "../apps/api-rust/target/debug/safe-agent"),
      "--inspect-log",
      agentFile,
      ...paths,
    ]);
    assert.equal(replay.exitCode, 0, replay.stderr.toString());
    const output = replay.stdout.toString();
    assert.ok(
      !output.includes(guid) &&
        !output.includes("config.ini") &&
        !output.includes(sampleHash),
    );
    const events: TelemetryEvent[] = output
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    assert.equal(events.length, 3);
    for (const [i, body] of events.entries()) {
      const receipt = await endpoint.ingestEvent({ body, throwOnError: true });
      assert.equal(receipt.data.duplicate, false);
      if (i === 1) {
        assert.ok(receipt.data.incident_id);
        correlation = receipt.data.incident_id;
        const pending = await reader.listIncidents({ throwOnError: true });
        assert.ok(
          pending.data.every(
            (item) => item.assessment?.recommendation === "investigate",
          ),
        );
        await simulate();
        const panel = await analyst.responsePanel({
          path: { id: correlation },
          throwOnError: true,
        });
        assert.equal(panel.data.records.length, 0);
      }
      if (i === 2) assert.equal(receipt.data.incident_id, correlation);
      const duplicate = await endpoint.ingestEvent({
        body,
        throwOnError: true,
      });
      assert.equal(duplicate.data.duplicate, true);
    }
  } else {
    const finding = {
      device_id: device,
      correlation_id: correlation,
      observed_at: now,
    };
    await send(gateway, {
      finding: {
        ...finding,
        kind: "confirmed_malicious_connection",
        destination_ip: "192.0.2.20",
      },
    });
    await send(endpoint, {
      finding: { ...finding, kind: "malicious_execution" },
    });
  }
  const incidents = (await reader.listIncidents({ throwOnError: true })).data;
  assert.equal(incidents.length, withAgent ? 2 : 1);
  const linked = incidents.find((item) => item.id === correlation);
  assert.equal(linked?.assessment?.recommendation, "isolate_device");
  assert.equal(linked?.status, "open");
  if (withAgent) {
    const file = incidents.find((item) => item.id !== correlation);
    assert.deepEqual(file?.assessment?.evidence, ["protected_file_change"]);
    assert.deepEqual(
      linked?.assessment?.sysmon_records?.map((ref) => ref.record_id),
      [1, 3],
    );
    assert.equal(file?.assessment?.sysmon_records?.[0].record_id, 11);
    assert.equal(file?.assessment?.recommendation, "investigate");
    console.log(
      "Local file, process, connection and duplicate-event handling verified.",
    );
  }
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
  if (withAgent) {
    const readPanel = async () =>
      (await analyst.responsePanel({ path, throwOnError: true })).data;
    await simulate();
    let panel = await readPanel();
    assert.equal(panel.contact?.mode, "simulate");
    const agents = await reader.listAgents({ throwOnError: true });
    assert.equal(agents.data.length, 1);
    assert.equal(agents.data[0].device_id, device);
    assert.equal(panel.records[0].command.action, "isolate");
    assert.equal(panel.records[0].outcome, "simulated");
    if (!preview) {
      for (const action of ["release", "block_ip", "release"] as const) {
        assert.ok(panel.available.includes(action));
        const { data } = await analyst.requestResponse({
          path,
          body: {
            action,
            expected_revision: history.revision,
            previous_id: panel.records[0].command.id,
          },
          throwOnError: true,
        });
        await simulate();
        panel = await readPanel();
        assert.equal(panel.records[0].command.id, data.id);
        assert.equal(panel.records[0].outcome, "simulated");
      }
      assert.equal(panel.records.length, 4);
    }
    console.log(
      "Signed device policy and simulated acknowledgements verified.",
    );
  }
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
      const poll = withAgent
        ? setInterval(() => {
            void simulate().catch(() =>
              console.error("Simulation unavailable"),
            );
          }, 5000)
        : undefined;
      function finish() {
        clearInterval(poll);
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
