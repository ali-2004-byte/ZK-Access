import assert from 'node:assert/strict';
import test from 'node:test';
import express from 'express';
import { parseVerificationRequest, publicSignalsMatchChallenge } from '../src/app/verification-request.mjs';
import { mountFallbacks } from '../src/http/endpoints.mjs';
import { rawJsonBody } from '../src/http/json-body.mjs';
import { BN254_FIELD_MODULUS } from '../src/zk/field.mjs';
import { requestTag } from '../src/zk/poseidon.mjs';
import { withServer } from './http-helpers.mjs';

const credential = {
  credentialId: 'synthetic-1',
  commitment: '123',
  issuedAt: '1794268800',
  expiresAt: '1802044800',
  issuerName: 'ZK Access Demo Issuer',
  signature: Buffer.alloc(64, 0x5a).toString('base64url'),
};
const challenge = { credentialId: 'synthetic-1', cutoff: '20081109', challengeHash: '7' };
const submission = {
  version: '1',
  challengeId: 'opaque-challenge-id',
  credential,
  proof: {
    pi_a: ['1', '2', '1'],
    pi_b: [['3', '4'], ['5', '6'], ['1', '0']],
    pi_c: ['7', '8', '1'],
    protocol: 'groth16',
    curve: 'bn128',
  },
  publicSignals: [requestTag('7', '123'), '123', '20081109', '7'],
};

test('strict public request has the exact shape and snarkjs signal order', () => {
  const parsed = parseVerificationRequest(JSON.stringify(submission));
  assert.equal(publicSignalsMatchChallenge(parsed, challenge), true);
  assert.equal(publicSignalsMatchChallenge(parsed, { ...challenge, challengeHash: '8' }), false);
  assert.equal(publicSignalsMatchChallenge(parsed, { ...challenge, cutoff: '20081108' }), false);
  assert.equal(publicSignalsMatchChallenge(parsed, { ...challenge, credentialId: 'other' }), false);
  const changed = { ...submission, publicSignals: [submission.publicSignals[1], submission.publicSignals[0], '20081109', '7'] };
  assert.equal(publicSignalsMatchChallenge(parseVerificationRequest(JSON.stringify(changed)), challenge), false);
});

test('duplicate keys at every depth and private fields are rejected', () => {
  const json = JSON.stringify(submission);
  assert.throws(() => parseVerificationRequest(json.replace('"version":"1"', '"version":"1","version":"1"')));
  assert.throws(() => parseVerificationRequest(json.replace('"credentialId":"synthetic-1"', '"credentialId":"synthetic-1","credentialId":"other"')));
  assert.throws(() => parseVerificationRequest(json.replace('"protocol":"groth16"', '"protocol":"groth16","protocol":"groth16"')));
  assert.throws(() => parseVerificationRequest(JSON.stringify({ ...submission, birthDate: '2008-11-09' })), /PRIVATE_FIELD_SUBMITTED/);
  assert.throws(() => parseVerificationRequest(JSON.stringify({ ...submission, credential: { ...credential, salt: '1' } })), /PRIVATE_FIELD_SUBMITTED/);
  assert.throws(() => parseVerificationRequest(JSON.stringify({ ...submission, proof: { ...submission.proof, salt: '1' } })), /PRIVATE_FIELD_SUBMITTED/);
});

test('missing, extra, wrongly typed, and oversized request bodies are rejected', () => {
  const { challengeId: _challengeId, ...missing } = submission;
  assert.throws(() => parseVerificationRequest(JSON.stringify(missing)));
  assert.throws(() => parseVerificationRequest(JSON.stringify({ ...submission, extra: true })));
  assert.throws(() => parseVerificationRequest(JSON.stringify({ ...submission, challengeId: 7 })));
  assert.throws(() => parseVerificationRequest(JSON.stringify({ ...submission, version: '2' })));
  assert.throws(() => parseVerificationRequest(JSON.stringify({ ...submission, credential: { ...credential, extra: 'x' } })));
  assert.throws(() => parseVerificationRequest(JSON.stringify({ ...submission, proof: { ...submission.proof, extra: 'x' } })));
  assert.throws(() => parseVerificationRequest(JSON.stringify({ ...submission, publicSignals: ['1', '2', '3'] })));
  assert.throws(() => parseVerificationRequest(JSON.stringify({ ...submission, publicSignals: ['1', '2', 3, '4'] })));
  assert.throws(() => parseVerificationRequest(JSON.stringify(submission) + ' '.repeat(16 * 1024)));
});

test('public signal bounds and optional clientMeasurements are strictly validated', () => {
  const withTiming = { ...submission, clientMeasurements: { proofGenerationMs: 1234 } };
  assert.equal(parseVerificationRequest(JSON.stringify(withTiming)).clientMeasurements.proofGenerationMs, 1234);

  for (const badTiming of [
    { proofGenerationMs: -1 },
    { proofGenerationMs: 12.5 },
    { proofGenerationMs: 600_001 },
    { proofGenerationMs: 100, extra: 1 },
    {},
  ]) {
    assert.throws(() => parseVerificationRequest(JSON.stringify({ ...submission, clientMeasurements: badTiming })));
  }

  assert.throws(
    () => parseVerificationRequest(JSON.stringify({
      ...submission,
      clientMeasurements: { proofGenerationMs: 100, birthDate: '2008-11-09' },
    })),
    /PRIVATE_FIELD_SUBMITTED/,
  );

  // Field/range bounds for [requestTag, commitment, cutoff, challengeHash]
  assert.throws(() => parseVerificationRequest(JSON.stringify({
    ...submission,
    publicSignals: [BN254_FIELD_MODULUS.toString(), '123', '20081109', '7'],
  })));
  assert.throws(() => parseVerificationRequest(JSON.stringify({
    ...submission,
    publicSignals: [submission.publicSignals[0], BN254_FIELD_MODULUS.toString(), '20081109', '7'],
  })));
  assert.throws(() => parseVerificationRequest(JSON.stringify({
    ...submission,
    publicSignals: [submission.publicSignals[0], '123', String(1n << 32n), '7'],
  })));
  assert.throws(() => parseVerificationRequest(JSON.stringify({
    ...submission,
    publicSignals: [submission.publicSignals[0], '123', '20081109', String(1n << 248n)],
  })));
});

test('rawJsonBody runs onError once and does not misclassify TypeError from onError as 400', async () => {
  let calls = 0;
  const app = express();
  app.post('/probe', ...rawJsonBody(64, {
    onError: async () => {
      calls += 1;
      throw new TypeError('audit sink failed');
    },
  }), (_request, response) => response.json({ ok: true }));
  mountFallbacks(app);

  await withServer(app, async (origin) => {
    const res = await fetch(`${origin}/probe`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: '{}',
    });
    assert.equal(res.status, 500);
    assert.deepEqual(await res.json(), { code: 'INTERNAL_ERROR' });
    assert.equal(calls, 1);
  });
});
