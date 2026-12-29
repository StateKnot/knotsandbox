import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync } from 'node:fs';
import { join, isAbsolute } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
export const sha = bytes => createHash('sha256').update(bytes).digest('hex');
export const uuid = value => typeof value === 'string' && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(value);
export const version = value => Number.isSafeInteger(value) && value > 0;
export class JobError extends Error {}

export function requireThat(condition, code = 'UNEXPECTED_RECEIPT') {
  if (!condition) throw new JobError(code);
}

// The API verifies the JWT. This local fingerprint only prevents accidental cross-principal retries.
export function caller(token) {
  const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
  const fields = [claims.iss, claims.sub, claims.client_id ?? claims.azp];
  requireThat(fields.every(s => typeof s === 'string' && s.length), 'INVALID_CALLER');
  return sha(JSON.stringify(fields));
}

export function ledger(directory) {
  const owned = (stat, mode) => stat.uid === process.getuid() && (stat.mode & 0o777) === mode;
  const dir = lstatSync(directory);
  requireThat(isAbsolute(directory) && dir.isDirectory() && owned(dir, 0o700), 'PRIVATE_DIRECTORY_REQUIRED');
  const path = join(directory, 'jobs.sqlite');
  const fd = openSync(path, constants.O_RDWR | constants.O_CREAT | constants.O_NOFOLLOW, 0o600);
  try {
    const file = fstatSync(fd);
    requireThat(file.isFile() && file.nlink === 1 && owned(file, 0o600), 'PRIVATE_FILE_REQUIRED');
  } finally { closeSync(fd); }
  return new DatabaseSync(path, { timeout: 2000 });
}

export function load(db, jobId, fingerprint) {
  db.exec(`PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS jobs (
      job TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, revision INTEGER NOT NULL, state TEXT NOT NULL
    ) STRICT`);
  db.prepare('INSERT INTO jobs VALUES (?, ?, 0, ?) ON CONFLICT(job) DO NOTHING')
    .run(jobId, fingerprint, JSON.stringify({ phase: 'PREFLIGHT', operations: {} }));
  const row = db.prepare('SELECT * FROM jobs WHERE job=?').get(jobId);
  requireThat(row.fingerprint === fingerprint, 'JOB_CONFLICT');
  const state = JSON.parse(row.state);
  // Never hold a transaction across network IO. Only one worker can arm the single PUT.
  function save(phase, changes = {}) {
    Object.assign(state, { phase }, changes);
    const result = db.prepare('UPDATE jobs SET state=?, revision=revision+1 WHERE job=? AND revision=?')
      .run(JSON.stringify(state), jobId, row.revision);
    requireThat(result.changes === 1, 'CONCURRENT_DELIVERY');
    row.revision++;
  }
  return { state, save };
}

export async function read(request, expected = 200) {
  const result = await request;
  requireThat(result.response.status === expected && result.data, 'HTTP_' + result.response.status);
  return result;
}

export async function stdinJob() {
  const chunks = [];
  let length = 0;
  for await (const chunk of process.stdin) {
    length += chunk.length;
    requireThat(length <= 2 * 1024 * 1024, 'INVALID_INPUT');
    chunks.push(chunk);
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
}
