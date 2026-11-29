// Append-only SQLite audit table shared in shape by the app and issuer databases.
import { pageWindow } from './page-window.mjs';

const COLUMNS = 'event_id, service, type, occurred_at_ms, actor_kind, actor_account_id, actor_role, outcome, code, context_json';

// Create the audit table and block in-place edits; only the retention purge may delete rows.
export function initializeAuditSchema(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    service TEXT NOT NULL CHECK (service IN ('app', 'issuer')),
    type TEXT NOT NULL,
    occurred_at_ms INTEGER NOT NULL,
    actor_kind TEXT NOT NULL CHECK (actor_kind IN ('account', 'anonymous', 'system', 'service')),
    actor_account_id TEXT,
    actor_role TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
    code TEXT,
    context_json TEXT NOT NULL
  ) STRICT`);
  db.exec('CREATE INDEX IF NOT EXISTS audit_events_time ON audit_events (occurred_at_ms)');
  db.exec(`CREATE TRIGGER IF NOT EXISTS audit_events_append_only BEFORE UPDATE ON audit_events
    BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END`);
  // The purge inserts a guard row holding its cutoff; deletes outside that window are refused.
  db.exec('CREATE TABLE IF NOT EXISTS retention_guard (audit_cutoff_ms INTEGER NOT NULL) STRICT');
  db.exec(`CREATE TRIGGER IF NOT EXISTS audit_events_retention_only BEFORE DELETE ON audit_events
    WHEN NOT EXISTS (SELECT 1 FROM retention_guard WHERE OLD.occurred_at_ms < audit_cutoff_ms)
    BEGIN SELECT RAISE(ABORT, 'audit events are deleted only by the retention purge'); END`);
}

// Convert a stored row back into the audit event shape.
function rowToEvent(row) {
  const actor = row.actor_kind === 'account' ?
    { kind: 'account', accountId: row.actor_account_id, role: row.actor_role } : { kind: row.actor_kind };
  return {
    eventId: row.event_id,
    service: row.service,
    type: row.type,
    occurredAt: row.occurred_at_ms,
    actor,
    outcome: row.outcome,
    code: row.code,
    context: JSON.parse(row.context_json),
  };
}

function auditWhere({ type, from, to }, snapshot) {
  const clauses = [];
  const params = [];
  if (type !== undefined) { clauses.push('type = ?'); params.push(type); }
  if (from !== undefined) { clauses.push('occurred_at_ms >= ?'); params.push(from); }
  if (to !== undefined) { clauses.push('occurred_at_ms <= ?'); params.push(to); }
  if (snapshot !== undefined) { clauses.push('rowid <= ?'); params.push(snapshot); }
  return { where: clauses.length ? `WHERE ${clauses.join(' AND ')}` : '', params };
}

function readEvents(db, { where, params }, limit, offset = 0) {
  return db.prepare(`SELECT ${COLUMNS} FROM audit_events ${where} ORDER BY occurred_at_ms DESC, rowid DESC LIMIT ? OFFSET ?`)
    .all(...params, limit, offset).map(rowToEvent);
}

// Store events built by createAuditEvent and read them newest first.
export function createAuditStore(db) {
  const insert = db.prepare(`INSERT INTO audit_events (${COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
  return {
    append(event) {
      insert.run(event.eventId, event.service, event.type, event.occurredAt, event.actor.kind,
        event.actor.accountId ?? null, event.actor.role ?? null, event.outcome, event.code,
        JSON.stringify(event.context));
    },
    list(filters = {}) {
      return readEvents(db, auditWhere(filters), filters.limit ?? 100);
    },
    page(filters, requestedPage) {
      const snapshot = requestedPage.snapshot ?? db.prepare(
        'SELECT COALESCE(MAX(rowid), 0) AS boundary FROM audit_events').get().boundary;
      const selection = auditWhere(filters, snapshot);
      const { total } = db.prepare(`SELECT COUNT(*) AS total FROM audit_events ${selection.where}`).get(...selection.params);
      const pagination = pageWindow(requestedPage, total, snapshot);
      const events = readEvents(db, selection, pagination.limit, (pagination.page - 1) * pagination.limit);
      return { events, pagination };
    },
  };
}
