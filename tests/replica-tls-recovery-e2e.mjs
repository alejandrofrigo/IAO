import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import "fake-indexeddb/auto";

globalThis.window = globalThis;
const root = process.cwd();
const ports = [];
const stateDirs = ["/tmp/iao-replica-tls-peer-a", "/tmp/iao-replica-tls-peer-b"];
const children = new Map();
const caFile = process.env.IAO_TEST_TLS_CA;
if (!caFile) throw new Error("IAO_TEST_TLS_CA_REQUIRED");

async function freePort() {
  const server = createServer();
  await new Promise((ok, fail) => server.listen(0, "127.0.0.1", ok).once("error", fail));
  const port = server.address().port;
  await new Promise(ok => server.close(ok));
  return port;
}
async function startPeer(index) {
  const port = ports[index];
  const child = spawn("python", ["-m", "uvicorn", "apps.replica.main:app", "--host", "127.0.0.1",
    "--port", String(port), "--ssl-keyfile", process.env.IAO_TEST_TLS_KEY,
    "--ssl-certfile", process.env.IAO_TEST_TLS_CERT], {
    cwd: root,
    env: { ...process.env, IAO_REPLICA_NODE_ENABLED: "true", IAO_REPLICA_STATE_DIR: stateDirs[index] },
    stdio: ["ignore", "pipe", "pipe"]
  });
  let logs = "";
  child.stdout.on("data", chunk => logs += chunk.toString());
  child.stderr.on("data", chunk => logs += chunk.toString());
  children.set(index, { child, getLogs: () => logs });
  const until = Date.now() + 20000;
  while (Date.now() < until) {
    if (child.exitCode !== null) throw new Error("replica process exited: " + logs);
    try {
      const response = await fetch(`https://localhost:${port}/v1/replica/status`);
      if (response.ok) return await response.json();
    } catch {}
    await delay(200);
  }
  throw new Error("TLS replica startup timeout: " + logs);
}
async function stopPeer(index) {
  const item = children.get(index);
  if (!item) return;
  item.child.kill("SIGTERM");
  await Promise.race([new Promise(resolveExit => item.child.once("exit", resolveExit)), delay(5000)]);
  children.delete(index);
}
function adapter(index, peerId) {
  return new IAOGPTHttpReplicaAdapter({ endpoint: `https://localhost:${ports[index]}`, peerId });
}
async function deleteBrowserStore() {
  await new Promise((resolveDelete, reject) => {
    const request = indexedDB.deleteDatabase("iaogpt-replicated-store-v1");
    request.onsuccess = () => resolveDelete();
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error("INDEXEDDB_DELETE_BLOCKED"));
  });
}
async function expectRejected(promise, marker) {
  try { await promise; } catch (error) {
    if (String(error).includes(marker)) return true;
    throw error;
  }
  throw new Error("EXPECTED_REJECTION_NOT_OBSERVED: " + marker);
}

try {
  ports.push(await freePort(), await freePort());
  const statusA = await startPeer(0);
  const statusB = await startPeer(1);
  if (statusA.peerId === statusB.peerId) throw new Error("REPLICA_PEER_IDS_NOT_DISTINCT");

  const fs = await import("node:fs/promises");
  const adapterSource = await fs.readFile(resolve(root, "web/hostless-replica-http-adapter.js"), "utf8");
  const storeSource = await fs.readFile(resolve(root, "web/hostless-replicated-store.js"), "utf8");
  (0, eval)(adapterSource);
  (0, eval)(storeSource);

  // The adapter uses Node's native fetch with NODE_EXTRA_CA_CERTS loaded at
  // process start. No URL rewriting, custom fetch shim, or TLS bypass is used.
  const replicas = [adapter(0, statusA.peerId), adapter(1, statusB.peerId)];
  const identity = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const store = await new IAOGPTReplicatedStore({
    identity, replicas, quorum: 2, retentionMs: 120000
  }).open();
  const written = await store.put({ kind: "strict-tls-recovery", value: "origin-can-disappear" });
  if (written.state !== "QUORUM_CONFIRMED" || written.durableReceipts !== 2) {
    throw new Error("SIGNED_RECEIPT_QUORUM_FAILED: " + JSON.stringify(written));
  }
  const cid = written.cid;
  const initialReads = await Promise.all(replicas.map(replica => replica.fetchBlock(cid)));
  if (initialReads.some(block => !block || block.cid !== cid)) throw new Error("TLS_INITIAL_READBACK_FAILED");

  // A modified author signature must be rejected by each independent server.
  const altered = { ...initialReads[0], signature: initialReads[0].signature.slice(0, -2) + "AA" };
  await expectRejected(replicas[0].storeBlock(altered, { retentionUntil: Date.now() + 60000, durable: true }), "HTTP_400");

  store.db.close();
  await deleteBrowserStore();
  await stopPeer(0);
  await stopPeer(1);
  const restartedA = await startPeer(0);
  const restartedB = await startPeer(1);
  if (restartedA.peerId !== statusA.peerId || restartedB.peerId !== statusB.peerId) {
    throw new Error("PEER_IDENTITY_NOT_PERSISTENT_AFTER_RESTART");
  }
  const recoveryReplica = adapter(1, restartedB.peerId);
  const recoveryStore = await new IAOGPTReplicatedStore({
    identity, replicas: [recoveryReplica], quorum: 1, retentionMs: 60000
  }).open();
  let appliedCount = 0;
  recoveryStore.onApply = async item => {
    if (item.idempotencyKey !== "iaogpt:" + cid) throw new Error("IDEMPOTENCY_KEY_MISMATCH");
    appliedCount += 1;
  };
  const recovered = await recoveryStore.rehydrate(cid, [recoveryReplica]);
  if (!recovered.restored || !recovered.applied || appliedCount !== 1) {
    throw new Error("TLS_REHYDRATION_FAILED: " + JSON.stringify(recovered));
  }
  const replay = await recoveryStore.rehydrate(cid, [recoveryReplica]);
  if (!replay.restored || replay.applied || appliedCount !== 1) {
    throw new Error("TLS_REHYDRATION_NOT_IDEMPOTENT: " + JSON.stringify(replay));
  }

  // Re-audit both replica endpoints after restart; retention lease must still
  // be live and both replicas must return the same content-addressed block.
  const postRestartReads = await Promise.all([
    adapter(0, restartedA.peerId).fetchBlock(cid),
    recoveryReplica.fetchBlock(cid)
  ]);
  if (postRestartReads.some(block => !block || block.cid !== cid)) throw new Error("POST_RESTART_RETENTION_AUDIT_FAILED");

  const evidence = {
    result: "PASS",
    transport: "native HTTPS fetch; strict certificate and hostname validation",
    trustAnchor: "ephemeral test CA via NODE_EXTRA_CA_CERTS",
    urlRewritingOrTlsBypass: false,
    independentUvicornProcesses: 2,
    distinctPeerIds: true,
    signedReceiptQuorum: written.durableReceipts,
    cid,
    tamperedAuthorSignatureRejected: true,
    originBrowserStoreDeleted: true,
    bothReplicaProcessesRestarted: true,
    peerIdentityStable: true,
    recoveryFromReplicaB: recovered.restored,
    idempotentApply: appliedCount === 1,
    postRestartAvailabilityAudit: postRestartReads.length === 2,
    retentionLeaseRequestedMs: 120000,
    retentionLeaseRecheckedAfterRestart: true,
    limitation: "Both TLS peers still run on one GitHub-hosted runner; this does not prove cross-host Internet reachability or long-term retention."
  };
  await mkdir("artifacts/replica-tls-audit", { recursive: true });
  await writeFile("artifacts/replica-tls-audit/summary.json", JSON.stringify(evidence, null, 2) + "\n");
  console.log(JSON.stringify(evidence, null, 2));
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await stopPeer(0);
  await stopPeer(1);
}
