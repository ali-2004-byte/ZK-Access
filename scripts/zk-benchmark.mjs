// Repeatable synthetic benchmark for Groth16 proof generation time, verification time, and proof JSON size.
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { groth16 } from 'snarkjs';
import { checkIssuerStatus } from '../src/app/issuer-status-client.mjs';
import { closeProofEngine, ENGINE_VERSION, verifyAgeProof } from '../src/app/proof-engine.mjs';
import { createApp } from '../src/app/server.mjs';
import { SESSION_ABSOLUTE_MS } from '../src/app/session-policy.mjs';
import { hashPassword } from '../src/auth/password.mjs';
import { openServiceDatabase } from '../src/db/service-database.mjs';
import { createIssuer } from '../src/issuer/server.mjs';
import { challengeHashFromNonce } from '../src/zk/challenge-hash.mjs';
import { credentialCommitment, requestTag } from '../src/zk/poseidon.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const wasmPath = path.join(root, 'zk', 'artifacts', 'age18.wasm');
const zkeyPath = path.join(root, 'zk', 'artifacts', 'age18_final.zkey');
const defaultOutPath = path.join(root, 'docs', 'benchmarks', 'zk-benchmark-results.json');

function parseNumberFlag(name, fallback) {
  const prefix = `--${name}=`;
  const arg = process.argv.find((entry) => entry.startsWith(prefix));
  if (!arg) return fallback;
  const parsed = Number(arg.slice(prefix.length));
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new RangeError(`Invalid --${name} value`);
  }
  return parsed;
}

function summarize(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, value) => acc + value, 0);
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 === 0
    ? (sorted[mid - 1] + sorted[mid]) / 2
    : sorted[mid];
  return {
    min: Number(sorted[0].toFixed(2)),
    median: Number(median.toFixed(2)),
    mean: Number((sum / sorted.length).toFixed(2)),
    max: Number(sorted[sorted.length - 1].toFixed(2)),
  };
}

async function runSingle(index) {
  const nonce = Buffer.alloc(32, (index % 250) + 1);
  const challengeHash = challengeHashFromNonce(nonce);
  const birthDate = '20081109';
  const salt = String(100000000 + index);
  const commitment = credentialCommitment(birthDate, salt);
  const input = {
    birthDate,
    salt,
    commitment,
    cutoff: '20081109',
    challengeHash,
  };

  const proveStart = performance.now();
  const { proof, publicSignals } = await groth16.fullProve(input, wasmPath, zkeyPath, undefined, undefined, { singleThread: true });
  const proofGenerationMs = Number((performance.now() - proveStart).toFixed(2));

  const verifyStart = performance.now();
  const verified = await verifyAgeProof(publicSignals, proof);
  const verificationMs = Number((performance.now() - verifyStart).toFixed(2));
  assert.equal(verified, true, 'Benchmark proof must verify');

  const proofSizeBytes = Buffer.byteLength(JSON.stringify(proof), 'utf8');
  const publicSignalsSizeBytes = Buffer.byteLength(JSON.stringify(publicSignals), 'utf8');
  return { proofGenerationMs, verificationMs, proofSizeBytes, publicSignalsSizeBytes };
}

function createHttpClient(origin) {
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
    return { status: response.status, json };
  };
  client.login = (username, password) => client.request('POST', '/api/session/login', { username, password });
  return client;
}

async function closeServer(server) {
  if (!server) return;
  server.closeIdleConnections?.();
  server.closeAllConnections?.();
  await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
}

async function runHttpBenchmark(warmupCount, sampleCount) {
  const identifierKey = randomBytes(32);
  const serviceToken = randomBytes(32).toString('base64url');
  const { privateKey: signingKey, publicKey: trustedIssuerKey } = generateKeyPairSync('ed25519');
  const clock = { now: Date.now() };
  const now = () => clock.now;
  const password = 'synthetic-benchmark-password';
  const passwordRecord = await hashPassword(password);
  const issuerDb = openServiceDatabase('issuer', { file: ':memory:' });
  const appDb = openServiceDatabase('app', { file: ':memory:' });
  let issuerServer;
  let appServer;

  try {
    issuerDb.prepare('INSERT INTO accounts (id, username_normalized, password_record, role, created_at_unix) VALUES (?, ?, ?, ?, ?)')
      .run('bench-issuer', 'benchissuer', passwordRecord, 'issuer_admin', 1);
    appDb.prepare('INSERT INTO accounts (id, username_normalized, password_record, role, created_at_unix) VALUES (?, ?, ?, ?, ?)')
      .run('bench-operator', 'benchoperator', passwordRecord, 'operator', 1);

    issuerServer = createIssuer({ db: issuerDb, identifierKey, signingKey, serviceToken, now }).listen(0, '127.0.0.1');
    await once(issuerServer, 'listening');
    const issuerOrigin = `http://127.0.0.1:${issuerServer.address().port}`;

    appServer = createApp({
      db: appDb,
      identifierKey,
      trustedIssuerKey,
      checkStatus: (credential) => checkIssuerStatus(credential, { serviceToken, issuerOrigin }),
      now,
    }).listen(0, '127.0.0.1');
    await once(appServer, 'listening');
    const appOrigin = `http://127.0.0.1:${appServer.address().port}`;

    const issuerClient = createHttpClient(issuerOrigin);
    assert.equal((await issuerClient.login('benchissuer', password)).status, 200);
    const issued = await issuerClient.request('POST', '/api/credentials', {
      version: '1',
      birthDate: '2000-01-01',
      salt: '123456789',
    });
    assert.equal(issued.status, 201);
    const file = issued.json;
    const publicCredential = {
      credentialId: file.credentialId,
      commitment: file.commitment,
      issuedAt: file.issuedAt,
      expiresAt: file.expiresAt,
      issuerName: file.issuerName,
      signature: file.signature,
    };

    const operatorClient = createHttpClient(appOrigin);
    assert.equal((await operatorClient.login('benchoperator', password)).status, 200);
    let sessionCreatedAt = clock.now;
    let challengeCount = 0;

    const totalRuns = warmupCount + sampleCount;
    const httpSamples = [];
    for (let i = 0; i < totalRuns; i++) {
      if (challengeCount > 0 && challengeCount % 9 === 0) {
        clock.now += 61_000;
      }
      if (clock.now - sessionCreatedAt >= SESSION_ABSOLUTE_MS - 10 * 60_000) {
        assert.equal((await operatorClient.login('benchoperator', password)).status, 200);
        sessionCreatedAt = clock.now;
      }
      const challengeRes = await operatorClient.request('POST', '/api/challenges', {
        credentialId: file.credentialId,
      });
      assert.equal(challengeRes.status, 201);
      challengeCount += 1;
      const challenge = challengeRes.json;

      const { proof, publicSignals } = await groth16.fullProve({
        birthDate: file.birthDate.replaceAll('-', ''),
        salt: file.salt,
        commitment: file.commitment,
        cutoff: challenge.cutoff,
        challengeHash: challenge.challengeHash,
      }, wasmPath, zkeyPath, undefined, undefined, { singleThread: true });
      assert.equal(publicSignals[0], requestTag(challenge.challengeHash, file.commitment));

      const verifyStart = performance.now();
      const verifyRes = await operatorClient.request('POST', '/api/verifications', {
        version: '1',
        challengeId: challenge.challengeId,
        credential: publicCredential,
        proof,
        publicSignals,
      });
      const endToEndHttpMs = Number((performance.now() - verifyStart).toFixed(2));
      assert.equal(verifyRes.status, 200);
      assert.equal(verifyRes.json.reasonCode, 'PROOF_VALID');
      assert.equal(Number.isSafeInteger(verifyRes.json.decisionLatencyMs), true);

      if (i >= warmupCount) {
        httpSamples.push({
          sample: i - warmupCount + 1,
          decisionLatencyMs: verifyRes.json.decisionLatencyMs,
          endToEndHttpMs,
        });
      }
    }

    return {
      methodology: {
        fixtureType: 'synthetic',
        warmupRuns: warmupCount,
        sampleCount,
        transport: 'loopback-http',
        clockMode: 'injectable-synthetic',
      },
      summary: {
        decisionLatencyMs: summarize(httpSamples.map((s) => s.decisionLatencyMs)),
        endToEndHttpMs: summarize(httpSamples.map((s) => s.endToEndHttpMs)),
      },
      samples: httpSamples,
    };
  } finally {
    await closeServer(appServer);
    await closeServer(issuerServer);
    appDb.close();
    issuerDb.close();
  }
}

async function main() {
  const warmupCount = parseNumberFlag('warmup', 2);
  const sampleCount = parseNumberFlag('samples', 10);
  if (sampleCount < 1) throw new RangeError('samples must be at least 1');

  const packageJson = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8'));
  const cpus = os.cpus();

  for (let i = 0; i < warmupCount; i++) {
    await runSingle(i);
  }

  const samples = [];
  for (let i = 0; i < sampleCount; i++) {
    const measurement = await runSingle(warmupCount + i);
    samples.push({ sample: i + 1, ...measurement });
  }
  const httpEndToEnd = await runHttpBenchmark(warmupCount, sampleCount);

  const report = {
    generatedAtUtc: new Date().toISOString(),
    engineVersion: ENGINE_VERSION,
    snarkjsVersion: packageJson.dependencies?.snarkjs ?? 'unknown',
    environment: {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      cpuModel: cpus[0]?.model ?? 'unknown',
      cpuCount: cpus.length,
      totalMemoryMB: Math.round(os.totalmem() / (1024 * 1024)),
    },
    methodology: {
      fixtureType: 'synthetic',
      warmupRuns: warmupCount,
      sampleCount,
      singleThreadProver: true,
    },
    summary: {
      proofGenerationMs: summarize(samples.map((s) => s.proofGenerationMs)),
      verificationMs: summarize(samples.map((s) => s.verificationMs)),
      proofSizeBytes: summarize(samples.map((s) => s.proofSizeBytes)),
      publicSignalsSizeBytes: summarize(samples.map((s) => s.publicSignalsSizeBytes)),
    },
    samples,
    httpEndToEnd,
  };

  if (process.argv.includes('--write')) {
    await mkdir(path.dirname(defaultOutPath), { recursive: true });
    await writeFile(defaultOutPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  }

  console.log(JSON.stringify(report, null, 2));
}

try {
  await main();
  await closeProofEngine();
  process.exit(0);
} catch (error) {
  console.error(error);
  await closeProofEngine();
  process.exit(1);
}
