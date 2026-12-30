// A scheduler delivers one closed interval repeatedly, one verified page per process.
import { abortable, createSandboxClient, downloadAuditSegment, validatedBaseUrl } from '../dist/index.js';
import { caller, JobError, ledger, load, requireThat, sha, stdinJob, uuid } from './job-ledger.mjs';

// Hash values independently of object property order. Retain the response exactly as received.
function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}

function prepare(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS audit_segments (
      scan TEXT NOT NULL, page INTEGER NOT NULL, digest TEXT NOT NULL, body BLOB NOT NULL,
      saved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(scan, page)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS audit_records (
      scope TEXT NOT NULL, occurred_at TEXT NOT NULL, id TEXT NOT NULL,
      fingerprint TEXT NOT NULL, scan TEXT NOT NULL, page INTEGER NOT NULL,
      PRIMARY KEY(scope, occurred_at, id)
    ) STRICT;`);
}

// The page and its cursor share one durable commit. The network read never holds a writer lock.
function store(db, job, scan, scope, { segment, bytes, contentDigest }) {
  const { state, save } = job;
  const page = (state.pages ?? 0) + 1;
  let added = state.added ?? 0;
  let conflicts = 0;
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare('INSERT INTO audit_segments(scan,page,digest,body) VALUES (?,?,?,?)')
      .run(scan, page, contentDigest, bytes);
    const insert = db.prepare(`INSERT INTO audit_records VALUES (?,?,?,?,?,?)
      ON CONFLICT(scope,occurred_at,id) DO NOTHING`);
    const existing = db.prepare('SELECT fingerprint FROM audit_records WHERE scope=? AND occurred_at=? AND id=?');
    for (const item of segment.items) {
      const key = [scope, item.occurred_at, item.id];
      const fingerprint = sha(canonical(item));
      if (insert.run(...key, fingerprint, scan, page).changes) added++;
      else if (existing.get(...key).fingerprint !== fingerprint) conflicts++;
    }
    // A conflict keeps both original segments and the old checkpoint for operator review.
    const phase = conflicts ? 'CONFLICT' : segment.next ? 'MORE' : 'COMPLETE';
    save(phase, { pages: page, added, conflicts, next: conflicts ? state.next ?? null : segment.next });
    db.exec('COMMIT');
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}

export async function advanceAuditArchive(transport, request) {
  const { directory, jobId, scope, projectId, from, until } = request;
  transport = { ...transport };
  const { tenantId, tokenProvider } = transport;
  requireThat(uuid(jobId) && uuid(tenantId) && typeof from === 'string' && typeof until === 'string' &&
    (scope === 'project' ? uuid(projectId) : scope === 'tenant' && projectId === undefined), 'INVALID_JOB');
  const base = validatedBaseUrl(transport).href;
  const signal = AbortSignal.timeout(5000);
  const token = await abortable(tokenProvider.getToken({ forceRefresh: false, signal }), signal);
  const namespace = sha(JSON.stringify([base, tenantId, scope, projectId ?? null]));
  const fingerprint = sha(JSON.stringify([namespace, caller(token), from, until]));
  const scan = 'audit:' + jobId;
  const db = ledger(directory);
  try {
    const job = load(db, scan, fingerprint);
    const { state } = job;
    if (state.phase === 'PREFLIGHT' || state.phase === 'MORE') {
      prepare(db);
      const client = createSandboxClient({
        ...transport, maxAttempts: 1, tokenProvider: { async getToken() { return token; } },
      });
      const result = await downloadAuditSegment(client, {
        tenantId, scope, ...(projectId ? { projectId } : {}), until,
        from: state.next?.from ?? from, fromId: state.next?.from_id,
      });
      store(db, job, scan, namespace, result);
    }
    const { phase, pages, added, conflicts, next } = state;
    requireThat(['MORE', 'COMPLETE', 'CONFLICT'].includes(phase), 'INVALID_PHASE');
    return { jobId, phase, pages, added, conflicts, next, until };
  } finally { db.close(); }
}

if (import.meta.main) {
  try {
    const [directory, baseUrl] = process.argv.slice(2);
    requireThat(directory && baseUrl && process.argv.length === 4, 'INVALID_INPUT');
    const { token, tenantId, jobId, scope, projectId, from, until } = await stdinJob();
    const result = await advanceAuditArchive({
      baseUrl, tenantId, tokenProvider: { async getToken() { return token; } },
    }, { directory, jobId, scope, projectId, from, until });
    process.stdout.write(JSON.stringify(result) + '\n');
    if (result.phase === 'CONFLICT') process.exitCode = 2;
  } catch (error) {
    console.error(error instanceof JobError ? error.message : 'ARCHIVE_FAILED');
    process.exitCode = 1;
  }
}
