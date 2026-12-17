import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import { webcrypto } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import "fake-indexeddb/auto";

globalThis.crypto = webcrypto;
globalThis.window = globalThis;

const root = process.cwd();
const ports = [];
async function freePort() {
  const server = createServer();
  await new Promise((ok, fail) => server.listen(0, "127.0.0.1", ok).once("error", fail));
  const port = server.address().port;
  await new Promise(ok => server.close(ok));
  return port;
}
const stateDirs = ["/tmp/iao-replica-peer-a", "/tmp/iao-replica-peer-b"];
const children = new Map();
async function startPeer(index) {
  const port = ports[index];
  const child = spawn("python", ["-m", "uvicorn", "apps.replica.main:app", "--host", "127.0.0.1", "--port", String(port)], {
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
      const response = await fetch(`http://127.0.0.1:${port}/v1/replica/status`);
      if (response.ok) return await response.json();
    } catch {}
    await delay(200);
  }
  throw new Error("replica startup timeout: " + logs);
}
async function stopPeer(index) {
  const item = children.get(index);
  if (!item) return;
  item.child.kill("SIGTERM");
  await Promise.race([new Promise(resolveExit => item.child.once("exit", resolveExit)), delay(5000)]);
  children.delete(index);
}
function adapter(index, peerId) {
  const endpoint = `https://replica-${index}.invalid`;
  const fetchShim = (url, options) => {
    const target = new URL(url);
    const port = index === 0 ? ports[0] : ports[1];
    target.protocol = "http:";
    target.hostname = "127.0.0.1";
    target.port = String(port);
    return fetch(target, options);
  };
  return new IAOGPTHttpReplicaAdapter({ endpoint, peerId, fetchImpl: fetchShim });
}
async function deleteBrowserStore() {
  await new Promise((resolveDelete, reject) => {
    const request = indexedDB.deleteDatabase("iaogpt-replicated-store-v1");
    request.onsuccess = () => resolveDelete();
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error("INDEXEDDB_DELETE_BLOCKED"));
  });
}

try {
  ports.push(await freePort(), await freePort());
  const statusA = await startPeer(0);
  const statusB = await startPeer(1);
  if (statusA.peerId === statusB.peerId) throw new Error("REPLICA_PEER_IDS_NOT_DISTINCT");

  await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])
    .then(identity => { globalThis.testIdentity = identity; });
  await import("node:fs/promises").then(async fs => {
    const adapterSource = await fs.readFile(resolve(root, "web/hostless-replica-http-adapter.js"), "utf8");
    const storeSource = await fs.readFile(resolve(root, "web/hostless-replicated-store.js"), "utf8");
    (0, eval)(adapterSource);
    (0, eval)(storeSource);
  });

  const replicas = [adapter(0, statusA.peerId), adapter(1, statusB.peerId)];
  const store = await new IAOGPTReplicatedStore({
    identity: testIdentity, replicas, quorum: 2, retentionMs: 60000
  }).open();
  const written = await store.put({ kind: "cross-process-recovery", value: "origin-can-disappear" });
  if (written.state !== "QUORUM_CONFIRMED" || written.durableReceipts !== 2) {
    throw new Error("SIGNED_RECEIPT_QUORUM_FAILED: " + JSON.stringify(written));
  }
  const cid = written.cid;
  const receiptA = await replicas[0].fetchBlock(cid);
  const receiptB = await replicas[1].fetchBlock(cid);
  if (!receiptA || !receiptB || receiptA.cid !== cid || receiptB.cid !== cid) {
    throw new Error("INITIAL_REMOTE_READBACK_FAILED");
  }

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
    identity: testIdentity, replicas: [recoveryReplica], quorum: 1, retentionMs: 60000
  }).open();
  let appliedCount = 0;
  recoveryStore.onApply = async item => {
    if (item.idempotencyKey !== "iaogpt:" + cid) throw new Error("IDEMPOTENCY_KEY_MISMATCH");
    appliedCount += 1;
  };
  const recovered = await recoveryStore.rehydrate(cid, [recoveryReplica]);
  if (!recovered.restored || !recovered.applied || appliedCount !== 1) {
    throw new Error("REHYDRATION_FAILED: " + JSON.stringify(recovered));
  }
  const replay = await recoveryStore.rehydrate(cid, [recoveryReplica]);
  if (!replay.restored || replay.applied || appliedCount !== 1) {
    throw new Error("REHYDRATION_NOT_IDEMPOTENT: " + JSON.stringify(replay));
  }

  const evidence = {
    result: "PASS",
    independentUvicornProcesses: 2,
    distinctPeerIds: true,
    signedReceiptQuorum: written.durableReceipts,
    cid,
    originBrowserStoreDeleted: true,
    bothReplicaProcessesRestarted: true,
    peerIdentityStable: true,
    recoveryFromReplicaB: recovered.restored,
    idempotentApply: appliedCount === 1,
    adapter: "IAOGPTHttpReplicaAdapter",
    store: "IAOGPTReplicatedStore",
    transportNote: "The test fetch shim maps the adapter's HTTPS-shaped URL to loopback HTTP; production TLS is separately enforced by the adapter constructor."
  };
  await mkdir("artifacts/replica-recovery", { recursive: true });
  await writeFile("artifacts/replica-recovery/summary.json", JSON.stringify(evidence, null, 2) + "\n");
  console.log(JSON.stringify(evidence, null, 2));
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await stopPeer(0);
  await stopPeer(1);
}
