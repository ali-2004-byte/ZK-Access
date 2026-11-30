import { birthDateNumberForProof, parsePrivateCredentialJson } from './shared/credential-json.mjs';
import { formatVerificationOutcome, loadVerifiedArtifacts, runBrowserProofWorkflow } from './prover-client.mjs';
import { apiJson, byId, createPager, initResultControls, loadResults, pageQuery, requireRole, ROLE_PATHS, setNotice, utcTime } from './ui-common.mjs';

const page = document.body.dataset.page;

async function initLogin() {
  try {
    const session = await apiJson('/api/session');
    if (ROLE_PATHS[session.role]) { location.replace(ROLE_PATHS[session.role]); return; }
  } catch { /* No active app session. */ }
  byId('login-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const feedback = byId('feedback');
    try {
      const username = byId('username').value;
      const password = byId('password').value;
      const session = await apiJson('/api/session/login', { method: 'POST', body: { username, password } });
      byId('password').value = '';
      location.replace(ROLE_PATHS[session.role] ?? '/');
    } catch (error) {
      byId('password').value = '';
      setNotice(feedback, error.message === 'LOGIN_LOCKED' ? 'Sign-in temporarily limited. Try again later.' : 'Sign-in failed. Check your credentials.', 'error');
    }
  });
}

function outcomeTone(outcome) {
  if (outcome.ok) return 'allow';
  return outcome.category === 'unavailable' ? 'warn' : 'deny';
}

function displayOutcome(outcome, result) {
  const lines = [outcome.title, outcome.detail];
  if (outcome.reasonCode) lines.push(`Reason: ${outcome.reasonCode}`);
  if (outcome.code) lines.push(`Code: ${outcome.code}`);
  if (result?.decision) lines.push(`Decision: ${result.decision}`);
  if (result?.ruleName) lines.push(`Rule: ${result.ruleName} · version ${result.ruleVersion}`);
  if (result?.nonceStatus) lines.push(`Nonce: ${result.nonceStatus}`);
  if (result?.credentialExpiryStatus) lines.push(`Credential expiry: ${result.credentialExpiryStatus}`);
  if (Number.isInteger(result?.proofGenerationMs)) lines.push(`Proof generation: ${result.proofGenerationMs} ms`);
  if (Number.isInteger(result?.verificationMs)) lines.push(`Verification: ${result.verificationMs} ms`);
  if (Number.isInteger(result?.proofSizeBytes)) lines.push(`Proof size: ${result.proofSizeBytes} bytes`);
  setNotice(byId('outcome-box'), lines.join('\n'), outcomeTone(outcome));
}

async function submitRetry(submission, csrfToken) {
  const response = await fetch('/api/verifications', {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
    body: JSON.stringify(submission),
  });
  const body = await response.json().catch(() => null);
  return { outcome: formatVerificationOutcome(response.status, body), body };
}

async function initOperator(session) {
  const state = { credential: null, artifactsPromise: null, retrySubmission: null, lastCompletedSubmission: null };
  const summary = byId('credential-summary');
  const prove = byId('prove-submit');
  const retry = byId('retry-submit');
  const replayPanel = byId('replay-panel');
  const replay = byId('replay-submit');
  const fileInput = byId('credential-file');
  const textInput = byId('credential-json');
  const importButton = byId('import-text');

  function setBusy(busy) {
    for (const control of [fileInput, textInput, importButton, retry, replay]) control.disabled = busy;
    prove.disabled = busy || !state.credential;
  }

  function clearCredential() {
    state.credential = null;
    state.retrySubmission = null;
    state.lastCompletedSubmission = null;
    retry.hidden = true;
    replayPanel.hidden = true;
    setNotice(byId('outcome-box'), '');
  }

  function importText(text) {
    try {
      const credential = parsePrivateCredentialJson(text);
      state.credential = credential;
      setNotice(summary, `Imported credential ${credential.credentialId} from ${credential.issuerName}. Private values remain in this browser session.`);
      return true;
    } catch {
      setNotice(summary, 'Invalid private credential. Check the nine-field JSON format, calendar date, and 4 KB limit.', 'error');
      return false;
    }
  }

  fileInput.addEventListener('change', async () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    setBusy(true);
    clearCredential();
    try {
      if (file.size > 4096) {
        setNotice(summary, 'Credential file exceeds the 4 KB limit.', 'error');
        fileInput.value = '';
        return;
      }
      setNotice(summary, 'Reading credential file…');
      if (!importText(await file.text())) fileInput.value = '';
      textInput.value = '';
    } catch {
      setNotice(summary, 'Could not read the credential file.', 'error');
      fileInput.value = '';
    } finally { setBusy(false); }
  });
  importButton.addEventListener('click', () => {
    clearCredential();
    fileInput.value = '';
    if (importText(textInput.value)) textInput.value = '';
    setBusy(false);
  });

  prove.addEventListener('click', async () => {
    if (!state.credential) return;
    setBusy(true);
    retry.hidden = true;
    state.retrySubmission = null;
    state.lastCompletedSubmission = null;
    replayPanel.hidden = true;
    setNotice(byId('outcome-box'), 'Loading proof artifacts and generating the proof…');
    try {
      state.artifactsPromise ??= loadVerifiedArtifacts();
      let artifacts;
      try { artifacts = await state.artifactsPromise; }
      catch (error) { state.artifactsPromise = null; throw error; }
      const run = await runBrowserProofWorkflow({
        credential: state.credential, csrfToken: session.csrfToken,
        encodeBirthDateNumber: birthDateNumberForProof, artifacts,
      });
      displayOutcome(run.outcome, run.responseBody);
      if (run.outcome.reasonCode === 'PROOF_VALID' && run.submission) {
        state.lastCompletedSubmission = run.submission;
        replayPanel.hidden = false;
      }
      if (run.outcome.reasonCode === 'ISSUER_UNAVAILABLE' && run.submission) {
        state.retrySubmission = run.submission;
        retry.hidden = false;
      }
      await loadResults('operator');
    } catch {
      setNotice(byId('outcome-box'), 'Proof generation failed. Check the credential and try again with a new challenge.', 'error');
    } finally { setBusy(false); }
  });

  retry.addEventListener('click', async () => {
    if (!state.retrySubmission) return;
    setBusy(true);
    try {
      const response = await submitRetry(state.retrySubmission, session.csrfToken);
      displayOutcome(response.outcome, response.body);
      if (response.outcome.reasonCode === 'PROOF_VALID') {
        state.lastCompletedSubmission = state.retrySubmission;
        replayPanel.hidden = false;
      }
      if (response.outcome.reasonCode !== 'ISSUER_UNAVAILABLE') {
        state.retrySubmission = null;
        retry.hidden = true;
      }
      await loadResults('operator');
    } catch { setNotice(byId('outcome-box'), 'Could not retry verification. Check the service connection.', 'error'); }
    finally { setBusy(false); }
  });

  replay.addEventListener('click', async () => {
    if (!state.lastCompletedSubmission) return;
    setBusy(true);
    try {
      const response = await submitRetry(state.lastCompletedSubmission, session.csrfToken);
      displayOutcome(response.outcome, response.body);
      if (response.outcome.reasonCode === 'CHALLENGE_REPLAYED') {
        state.lastCompletedSubmission = null;
        replayPanel.hidden = true;
      }
      await loadResults('operator');
    } catch { setNotice(byId('outcome-box'), 'Could not run the replay check. Check the service connection.', 'error'); }
    finally { setBusy(false); }
  });
}

async function loadRule() {
  const rule = await apiJson('/api/rules');
  byId('minimum-age').value = rule.minimumAge;
  byId('challenge-seconds').value = rule.challengeLifetimeSeconds;
  return rule;
}

async function loadUsers() {
  const { users } = await apiJson('/api/users');
  const target = byId('users-body');
  target.replaceChildren();
  for (const user of users) {
    const row = document.createElement('tr');
    for (const value of [user.username, user.role, user.disabled ? 'Disabled' : 'Active']) {
      const td = document.createElement('td'); td.textContent = value; row.append(td);
    }
    if (user.role !== 'admin') {
      const td = document.createElement('td');
      const button = document.createElement('button');
      button.className = 'button secondary'; button.type = 'button';
      button.textContent = user.disabled ? 'Enable' : 'Disable';
      button.addEventListener('click', async () => {
        try {
          await apiJson(`/api/users/${encodeURIComponent(user.accountId)}`, {
            method: 'PATCH', body: { disabled: !user.disabled }, csrfToken: currentSession.csrfToken,
          });
          await loadUsers();
        } catch (error) { setNotice(byId('user-feedback'), `User update failed: ${error.message}`, 'error'); }
      });
      td.append(button); row.append(td);
    }
    target.append(row);
  }
}

let auditPager;
let auditRequest = 0;

async function loadAudit(requestedPage) {
  const request = ++auditRequest;
  auditPager.setBusy(true);
  try {
    const { events, pagination } = await apiJson(`/api/audit-events?${pageQuery(requestedPage)}`);
    if (request !== auditRequest) return;
    const target = byId('audit-body'); target.replaceChildren();
    for (const event of events) {
      const row = document.createElement('tr');
      for (const value of [utcTime(event.occurredAt), event.type, event.outcome, event.code ?? '—']) {
        const td = document.createElement('td'); td.textContent = value; row.append(td);
      }
      target.append(row);
    }
    setNotice(byId('audit-feedback'), events.length ? '' : 'No audit events yet.');
    auditPager.show(pagination);
  } catch (error) {
    if (request === auditRequest) setNotice(byId('audit-feedback'), `Could not load audit events: ${error.message}`, 'error');
  } finally {
    if (request === auditRequest) auditPager.setBusy(false);
  }
}

let currentSession;
async function initAdmin(session) {
  currentSession = session;
  auditPager = createPager('audit-pagination', loadAudit);
  let rule;
  try { rule = await loadRule(); }
  catch (error) { setNotice(byId('rule-feedback'), `Could not load rule: ${error.message}`, 'error'); }
  byId('rule-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const minimumAge = Number(byId('minimum-age').value);
    const challengeLifetimeSeconds = Number(byId('challenge-seconds').value);
    const highImpact = rule && (minimumAge < rule.minimumAge || challengeLifetimeSeconds > rule.challengeLifetimeSeconds);
    const confirm = !highImpact || window.confirm('This change lowers the age threshold or lengthens the challenge lifetime. Apply it?');
    if (!confirm) return;
    try {
      rule = await apiJson('/api/rules', { method: 'PUT', csrfToken: session.csrfToken,
        body: { minimumAge, challengeLifetimeSeconds, confirm: highImpact } });
      await loadRule();
      setNotice(byId('rule-feedback'), `Rule saved as version ${rule.ruleVersion}.`);
      await loadAudit();
    } catch (error) { setNotice(byId('rule-feedback'), `Rule update failed: ${error.message}`, 'error'); }
  });
  byId('user-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      await apiJson('/api/users', { method: 'POST', csrfToken: session.csrfToken,
        body: { username: byId('new-username').value, password: byId('new-password').value, role: byId('new-role').value } });
      byId('new-password').value = '';
      byId('new-username').value = '';
      setNotice(byId('user-feedback'), 'User created.');
      await loadUsers(); await loadAudit();
    } catch (error) {
      byId('new-password').value = '';
      setNotice(byId('user-feedback'), `User creation failed: ${error.message}`, 'error');
    }
  });
  try { await loadUsers(); }
  catch (error) { setNotice(byId('user-feedback'), `Could not load users: ${error.message}`, 'error'); }
  await loadAudit();
}

async function main() {
  if (page === 'login') { await initLogin(); return; }
  if (!Object.hasOwn(ROLE_PATHS, page)) return;
  const session = await requireRole(page);
  if (!session) return;
  initResultControls(page);
  await loadResults(page);
  if (page === 'operator') await initOperator(session);
  if (page === 'admin') await initAdmin(session);
}

main().catch(() => { const feedback = byId('feedback') ?? byId('results-feedback'); setNotice(feedback, 'The page could not load. Refresh to retry.', 'error'); });
