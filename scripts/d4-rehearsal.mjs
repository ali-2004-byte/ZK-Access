// Isolated D4 dual-service rehearsal: provisions temp secrets/DBs, spawns real app + issuer servers, runs T-final, and verifies restart recovery.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { groth16 } from 'snarkjs';
import { closeProofEngine } from '../src/app/proof-engine.mjs';
import { bootstrapAdmins } from '../src/auth/bootstrap.mjs';
import { hashPassword } from '../src/auth/password.mjs';
import { accountDatabasePath } from '../src/db/account-store.mjs';
import { openServiceDatabase } from '../src/db/service-database.mjs';
import { requestTag } from '../src/zk/poseidon.mjs';

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const wasmPath = path.join(projectRoot, 'zk', 'artifacts', 'age18.wasm');
const zkeyPath = path.join(projectRoot, 'zk', 'artifacts', 'age18_final.zkey');
const DUMMY_PROOF = {
  pi_a: ['1', '2', '1'],
  pi_b: [['3', '4'], ['5', '6'], ['1', '0']],
  pi_c: ['7', '8', '1'],
  protocol: 'groth16',
  curve: 'bn128',
};

async function findFreePorts(count) {
  const servers = await Promise.all(Array.from({ length: count }, async () => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    return server;
  }));
  const ports = servers.map((server) => server.address().port);
  await Promise.all(servers.map((server) => new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  })));
  for (const port of ports) assert.ok(Number.isInteger(port) && port >= 1 && port <= 65535);
  return ports;
}

function createClient(origin) {
  const client = { cookie: null, csrfToken: null };
  client.request = async (method, route, body) => {
    const headers = {};
    if (client.cookie) headers.cookie = client.cookie;
    if (client.csrfToken) headers['x-csrf-token'] = client.csrfToken;
    if (body !== undefined) headers['content-type'] = 'application/json';
    const response = await fetch(`${origin}${route}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const setCookie = response.headers.get('set-cookie');
    if (setCookie) {
      const pair = setCookie.split(';', 1)[0];
      client.cookie = pair.endsWith('=') ? null : pair;
    }
    const text = await response.text();
    const contentType = response.headers.get('content-type') ?? '';
    const json = text && contentType.includes('application/json') ? JSON.parse(text) : null;
    if (json?.csrfToken) client.csrfToken = json.csrfToken;
    return { status: response.status, json, text, contentType };
  };
  client.login = (username, password) => client.request('POST', '/api/session/login', { username, password });
  return client;
}

function provisionSecrets(tempRoot) {
  const issuerDir = path.join(tempRoot, '.local', 'issuer');
  const appDir = path.join(tempRoot, '.local', 'app');
  mkdirSync(issuerDir, { recursive: true, mode: 0o700 });
  mkdirSync(appDir, { recursive: true, mode: 0o700 });

  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const serviceToken = randomBytes(32).toString('base64url');
  writeFileSync(path.join(issuerDir, 'signing-private.pem'), privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  writeFileSync(path.join(appDir, 'trusted-issuer-public.pem'), publicKey.export({ format: 'pem', type: 'spki' }), { mode: 0o600 });
  writeFileSync(path.join(issuerDir, 'service-token'), serviceToken, { mode: 0o600 });
  writeFileSync(path.join(appDir, 'issuer-service-token'), serviceToken, { mode: 0o600 });
  writeFileSync(path.join(issuerDir, 'audit-identifier-key'), randomBytes(32).toString('base64url'), { mode: 0o600 });
  writeFileSync(path.join(appDir, 'audit-identifier-key'), randomBytes(32).toString('base64url'), { mode: 0o600 });
}

async function provisionAccounts(tempRoot, password) {
  const issuerDb = openServiceDatabase('issuer', { root: tempRoot });
  const appDb = openServiceDatabase('app', { root: tempRoot });
  try {
    await bootstrapAdmins({
      appDb,
      issuerDb,
      appAdmin: { username: 'demo-admin', password },
      issuerAdmin: { username: 'demo-issuer-admin', password },
    });
    const record = await hashPassword(password);
    const createdAt = Math.floor(Date.now() / 1000);
    const insert = appDb.prepare('INSERT INTO accounts (id, username_normalized, password_record, role, created_at_unix) VALUES (?, ?, ?, ?, ?)');
    insert.run(randomUUID(), 'demo-operator', record, 'operator', createdAt);
    insert.run(randomUUID(), 'demo-viewer', record, 'viewer', createdAt);
  } finally {
    appDb.close();
    issuerDb.close();
  }
}

function spawnService(scriptRelativePath, env) {
  const child = spawn(process.execPath, [path.join(projectRoot, scriptRelativePath)], {
    cwd: projectRoot,
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const logs = [];
  child.stdout.on('data', (chunk) => logs.push(chunk.toString('utf8')));
  child.stderr.on('data', (chunk) => logs.push(chunk.toString('utf8')));
  child.getLogs = () => logs.join('');
  return child;
}

async function waitForHealth(child, origin, expectedService) {
  const deadline = performance.now() + 10_000;
  while (performance.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`Service ${expectedService} exited early (${child.exitCode}):\n${child.getLogs()}`);
    }
    try {
      const response = await fetch(`${origin}/health`);
      if (response.status === 200) {
        const json = await response.json();
        if (json.service === expectedService && json.status === 'ok') return;
      }
    } catch {
      // Listener not bound yet; retry briefly.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`Timed out waiting for ${expectedService} health at ${origin}:\n${child.getLogs()}`);
}

async function stopChild(child) {
  if (!child) return;
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = once(child, 'exit');
  child.kill('SIGTERM');
  const timer = setTimeout(() => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  }, 3000);
  try {
    await exited;
  } finally {
    clearTimeout(timer);
  }
}

async function buildSubmission(file, challenge) {
  const { proof, publicSignals } = await groth16.fullProve({
    birthDate: file.birthDate.replaceAll('-', ''),
    salt: file.salt,
    commitment: file.commitment,
    cutoff: challenge.cutoff,
    challengeHash: challenge.challengeHash,
  }, wasmPath, zkeyPath, undefined, undefined, { singleThread: true });
  return {
    version: '1',
    challengeId: challenge.challengeId,
    credential: {
      credentialId: file.credentialId,
      commitment: file.commitment,
      issuedAt: file.issuedAt,
      expiresAt: file.expiresAt,
      issuerName: file.issuerName,
      signature: file.signature,
    },
    proof,
    publicSignals,
  };
}

async function main() {
  const startedAt = performance.now();
  const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'zk-access-d4-'));
  const demoPassword = `D4-${randomBytes(12).toString('base64url')}`;
  let issuerChild = null;
  let appChild = null;

  try {
    // Confirm invalid relative ZK_ACCESS_ROOT fails closed before starting real services.
    const badEnvCheck = spawnService('src/app/server.mjs', { ZK_ACCESS_ROOT: 'relative-path' });
    const [badCode] = await once(badEnvCheck, 'exit');
    assert.notEqual(badCode, 0, 'Relative ZK_ACCESS_ROOT must fail closed');

    provisionSecrets(tempRoot);
    await provisionAccounts(tempRoot, demoPassword);

    // Confirm invalid ISSUER_PORT fails closed on app startup too.
    const badPortCheck = spawnService('src/app/server.mjs', { ZK_ACCESS_ROOT: tempRoot, ISSUER_PORT: 'not-a-port' });
    const [badPortCode] = await once(badPortCheck, 'exit');
    assert.notEqual(badPortCode, 0, 'Invalid ISSUER_PORT must fail closed');
    const [issuerPort, appPort] = await findFreePorts(2);
    const issuerOrigin = `http://127.0.0.1:${issuerPort}`;
    const appOrigin = `http://127.0.0.1:${appPort}`;
    const childEnv = {
      ZK_ACCESS_ROOT: tempRoot,
      ISSUER_PORT: String(issuerPort),
      APP_PORT: String(appPort),
    };

    issuerChild = spawnService('src/issuer/server.mjs', childEnv);
    await waitForHealth(issuerChild, issuerOrigin, 'zk-access-issuer');
    appChild = spawnService('src/app/server.mjs', childEnv);
    await waitForHealth(appChild, appOrigin, 'zk-access-app');

    const issuerAdmin = createClient(issuerOrigin);
    assert.equal((await issuerAdmin.login('demo-issuer-admin', demoPassword)).status, 200);
    const operator = createClient(appOrigin);
    assert.equal((await operator.login('demo-operator', demoPassword)).status, 200);
    const viewer = createClient(appOrigin);
    assert.equal((await viewer.login('demo-viewer', demoPassword)).status, 200);
    const admin = createClient(appOrigin);
    assert.equal((await admin.login('demo-admin', demoPassword)).status, 200);

    // 1. Issue synthetic adult and minor credentials.
    const adultRes = await issuerAdmin.request('POST', '/api/credentials', {
      version: '1',
      birthDate: '2000-01-01',
      salt: '111111111',
    });
    assert.equal(adultRes.status, 201);
    const adult = adultRes.json;

    const minorRes = await issuerAdmin.request('POST', '/api/credentials', {
      version: '1',
      birthDate: '2015-01-01',
      salt: '222222222',
    });
    assert.equal(minorRes.status, 201);
    const minor = minorRes.json;

    // 2. Adult proof succeeds once and replay is denied.
    const c1 = (await operator.request('POST', '/api/challenges', { credentialId: adult.credentialId })).json;
    const validSubmission = await buildSubmission(adult, c1);
    const allowRes = await operator.request('POST', '/api/verifications', validSubmission);
    assert.equal(allowRes.status, 200);
    assert.equal(allowRes.json.decision, 'allow');
    assert.equal(allowRes.json.reasonCode, 'PROOF_VALID');

    const replayRes = await operator.request('POST', '/api/verifications', validSubmission);
    assert.equal(replayRes.status, 200);
    assert.equal(replayRes.json.decision, 'deny');
    assert.equal(replayRes.json.reasonCode, 'CHALLENGE_REPLAYED');

    // 3. Underage credential cannot prove age >= 18; invalid proof fails closed.
    const cMinor = (await operator.request('POST', '/api/challenges', { credentialId: minor.credentialId })).json;
    await assert.rejects(buildSubmission(minor, cMinor));
    const minorDenied = await operator.request('POST', '/api/verifications', {
      version: '1',
      challengeId: cMinor.challengeId,
      credential: {
        credentialId: minor.credentialId,
        commitment: minor.commitment,
        issuedAt: minor.issuedAt,
        expiresAt: minor.expiresAt,
        issuerName: minor.issuerName,
        signature: minor.signature,
      },
      proof: DUMMY_PROOF,
      publicSignals: [requestTag(cMinor.challengeHash, minor.commitment), minor.commitment, cMinor.cutoff, cMinor.challengeHash],
    });
    assert.equal(minorDenied.status, 200);
    assert.equal(minorDenied.json.decision, 'deny');
    assert.equal(minorDenied.json.reasonCode, 'PROOF_INVALID');

    // 4. Revoked adult credential is denied after issuer revocation.
    const revokeRes = await issuerAdmin.request('POST', `/api/credentials/${adult.credentialId}/revoke`);
    assert.equal(revokeRes.status, 200);
    assert.equal(revokeRes.json.status, 'revoked');
    const cRevoked = (await operator.request('POST', '/api/challenges', { credentialId: adult.credentialId })).json;
    const revokedDenied = await operator.request('POST', '/api/verifications', await buildSubmission(adult, cRevoked));
    assert.equal(revokedDenied.status, 200);
    assert.equal(revokedDenied.json.decision, 'deny');
    assert.equal(revokedDenied.json.reasonCode, 'CREDENTIAL_REVOKED');

    // 5. Viewer can read sanitized results without measurements and is denied export.
    const viewerExport = await viewer.request('GET', '/api/reports/export?format=csv');
    assert.equal(viewerExport.status, 403);
    assert.deepEqual(viewerExport.json, { code: 'AUTH_DENIED' });
    const viewerResults = await viewer.request('GET', '/api/results');
    assert.equal(viewerResults.status, 200);
    assert.ok(viewerResults.json.results.length >= 3);
    assert.equal('decisionLatencyMs' in viewerResults.json.results[0], false);

    // 6. Admin high-impact rule change needs confirmation, then restores minimumAge 18.
    const needConfirm = await admin.request('PUT', '/api/rules', {
      minimumAge: 16,
      challengeLifetimeSeconds: 300,
      confirm: false,
    });
    assert.equal(needConfirm.status, 409);
    assert.deepEqual(needConfirm.json, { code: 'CONFIRMATION_REQUIRED' });
    const lowered = await admin.request('PUT', '/api/rules', {
      minimumAge: 16,
      challengeLifetimeSeconds: 300,
      confirm: true,
    });
    assert.equal(lowered.status, 200);
    assert.equal(lowered.json.minimumAge, 16);
    const restored = await admin.request('PUT', '/api/rules', {
      minimumAge: 18,
      challengeLifetimeSeconds: 300,
      confirm: false,
    });
    assert.equal(restored.status, 200);
    assert.equal(restored.json.minimumAge, 18);

    // 7. Operator exports sanitized CSV report.
    const csvExport = await operator.request('GET', '/api/reports/export?format=csv');
    assert.equal(csvExport.status, 200);
    assert.ok(csvExport.contentType.includes('text/csv'));
    assert.ok(csvExport.text.includes('PROOF_VALID'));
    assert.ok(csvExport.text.includes('CREDENTIAL_REVOKED'));
    assert.equal(csvExport.text.includes('2000-01-01') || csvExport.text.includes('2015-01-01') || csvExport.text.includes('111111111'), false);

    // 8. Restart recovery: preserve active sessions/used challenges and reset in-flight verifying claims.
    const adult2 = (await issuerAdmin.request('POST', '/api/credentials', {
      version: '1',
      birthDate: '2000-01-01',
      salt: '333333333',
    })).json;
    const cUnused = (await operator.request('POST', '/api/challenges', { credentialId: adult2.credentialId })).json;
    const cStuck = (await operator.request('POST', '/api/challenges', { credentialId: adult2.credentialId })).json;

    await stopChild(appChild);
    appChild = null;

    const offlineDb = new DatabaseSync(accountDatabasePath('app', tempRoot));
    try {
      const updated = offlineDb.prepare("UPDATE challenges SET state = 'verifying' WHERE challenge_id = ?").run(cStuck.challengeId);
      assert.equal(updated.changes, 1);
    } finally {
      offlineDb.close();
    }

    appChild = spawnService('src/app/server.mjs', childEnv);
    await waitForHealth(appChild, appOrigin, 'zk-access-app');

    const persistedSession = await operator.request('GET', '/api/session');
    assert.equal(persistedSession.status, 200);
    assert.equal(persistedSession.json.role, 'operator');
    assert.ok(typeof persistedSession.json.csrfToken === 'string' && persistedSession.json.csrfToken.length > 0);

    const postRestartReplay = await operator.request('POST', '/api/verifications', validSubmission);
    assert.equal(postRestartReplay.status, 200);
    assert.equal(postRestartReplay.json.reasonCode, 'CHALLENGE_REPLAYED');

    const unusedPostRestart = await operator.request('POST', '/api/verifications', await buildSubmission(adult2, cUnused));
    assert.equal(unusedPostRestart.status, 200);
    assert.equal(unusedPostRestart.json.reasonCode, 'PROOF_VALID');

    const recoveredPostRestart = await operator.request('POST', '/api/verifications', await buildSubmission(adult2, cStuck));
    assert.equal(recoveredPostRestart.status, 200);
    assert.equal(recoveredPostRestart.json.reasonCode, 'PROOF_VALID');

    console.log(JSON.stringify({
      status: 'passed',
      isolatedRootMode: 'os.tmpdir',
      durationMs: Math.round(performance.now() - startedAt),
      checks: {
        relativeRootRejected: true,
        dualServiceHealth: true,
        adultAllow: allowRes.json.reasonCode,
        replayDenied: replayRes.json.reasonCode,
        minorWitnessRejected: true,
        invalidProofDenied: minorDenied.json.reasonCode,
        revokedDenied: revokedDenied.json.reasonCode,
        viewerExportDenied: viewerExport.status,
        ruleConfirmationEnforced: needConfirm.status,
        ruleRestoredVersion: restored.json.ruleVersion,
        sanitizedCsvExport: true,
        sessionSurvivedRestart: persistedSession.json.role === 'operator',
        usedChallengePreserved: postRestartReplay.json.reasonCode,
        unusedChallengePreserved: unusedPostRestart.json.reasonCode,
        crashedClaimRecovered: recoveredPostRestart.json.reasonCode,
      },
    }, null, 2));
  } finally {
    await stopChild(appChild);
    await stopChild(issuerChild);
    await closeProofEngine();
    rmSync(tempRoot, { recursive: true, force: true });
  }
}

try {
  await main();
} catch (error) {
  console.error(error);
  process.exitCode = 1;
}
