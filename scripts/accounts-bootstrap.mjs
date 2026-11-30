import process from 'node:process';
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { bootstrapAdmins, existingAdmin } from '../src/auth/bootstrap.mjs';
import { normalizeUsername } from '../src/auth/username.mjs';
import { openAccountDatabase } from '../src/db/account-store.mjs';
import { resolveAccessRoot } from '../src/listen-local.mjs';

function promptOutput() {
  const state = { hidden: false };
  const output = new Writable({
    write(chunk, encoding, callback) {
      if (!state.hidden) process.stdout.write(chunk, encoding);
      callback();
    },
  });
  output.isTTY = true;
  Object.defineProperty(output, 'columns', { get: () => process.stdout.columns ?? 80 });
  return { output, state };
}

async function hiddenQuestion(terminal, state, label) {
  process.stdout.write(label);
  state.hidden = true;
  try {
    return await terminal.question('');
  } finally {
    state.hidden = false;
    process.stdout.write('\n');
  }
}

async function newPassword(terminal, state, serviceName) {
  while (true) {
    const password = await hiddenQuestion(terminal, state, `${serviceName} admin password: `);
    if ([...password].length < 12) {
      process.stdout.write('Use at least 12 characters.\n');
      continue;
    }
    const confirmation = await hiddenQuestion(terminal, state, `Confirm ${serviceName} password: `);
    if (confirmation === password) return password;
    process.stdout.write('Passwords did not match; try again.\n');
  }
}

async function newUsername(terminal, label, otherUsername = null) {
  while (true) {
    const username = await terminal.question(`${label} (3-32 letters/digits/._-): `);
    let normalized;
    try {
      normalized = normalizeUsername(username);
    } catch {
      process.stdout.write('Use 3-32 ASCII letters or digits, with only . _ - as optional symbols; no spaces.\n');
      continue;
    }
    if (normalized === otherUsername) {
      process.stdout.write('App and issuer admin usernames must differ.\n');
      continue;
    }
    return { username, normalized };
  }
}

async function main() {
  const root = resolveAccessRoot();
  const appDb = openAccountDatabase('app', root);
  const issuerDb = openAccountDatabase('issuer', root);
  try {
    const appExisting = existingAdmin(appDb, 'admin');
    const issuerExisting = existingAdmin(issuerDb, 'issuer_admin');
    if (appExisting && issuerExisting) {
      process.stdout.write('Both admin accounts already exist; no account was changed.\n');
      return;
    }
    if (!process.stdin.isTTY || !process.stdout.isTTY) {
      throw new Error('Admin setup requires an interactive terminal');
    }
    const prompt = promptOutput();
    const terminal = createInterface({ input: process.stdin, output: prompt.output, terminal: true });
    let appUsername = appExisting?.username_normalized;
    let issuerUsername = issuerExisting?.username_normalized;
    try {
      if (!appExisting) {
        appUsername = (await newUsername(terminal, 'App admin username', issuerUsername)).username;
      }
      if (!issuerExisting) {
        issuerUsername = (await newUsername(terminal, 'Issuer admin username', normalizeUsername(appUsername))).username;
      }
      const appAdmin = appExisting ? null : { username: appUsername, password: await newPassword(terminal, prompt.state, 'App') };
      const issuerAdmin = issuerExisting ? null : { username: issuerUsername, password: await newPassword(terminal, prompt.state, 'Issuer') };
      const result = await bootstrapAdmins({ appDb, issuerDb, appAdmin, issuerAdmin });
      process.stdout.write(`Admin setup complete: ${Number(result.appCreated) + Number(result.issuerCreated)} account(s) created.\n`);
    } finally {
      terminal.close();
    }
  } finally {
    appDb.close();
    issuerDb.close();
  }
}

try {
  await main();
} catch (error) {
  process.stderr.write(`Admin setup failed: ${error.message}\n`);
  process.exitCode = 1;
}
