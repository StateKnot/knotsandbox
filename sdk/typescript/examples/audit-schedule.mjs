// One invocation handles at most one page. A periodic job supplies a fresh
// service token on stdin. Only verified bytes cross into the archive vault.
import { randomUUID } from 'node:crypto';
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  realpathSync,
  linkSync,
  lstatSync,
  openSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { abortable, validatedBaseUrl, verifyAuditSegment } from '../dist/index.js';
import { advanceAuditArchive } from './audit-archive.mjs';
import { caller, JobError, ledger, load, requireThat, sha, stdinJob, uuid } from './job-ledger.mjs';

const hour = 3600_000;
const iso = (ms) => new Date(ms).toISOString();
function checkVault(directory) {
  const stat = lstatSync(directory);
  requireThat(
    isAbsolute(directory) &&
      stat.isDirectory() &&
      stat.uid === process.getuid() &&
      (stat.mode & 0o777) === 0o700,
    'PRIVATE_VAULT_REQUIRED',
  );
}
function readObject(vault, digest) {
  requireThat(typeof digest === 'string' && /^[a-f0-9]{64}$/.test(digest), 'INVALID_OBJECT');
  const fd = openSync(
    join(vault, digest + '.json'),
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const stat = fstatSync(fd);
    requireThat(stat.isFile() && stat.size > 0 && stat.size <= 8 * 1024 * 1024, 'INVALID_OBJECT');
    const data = readFileSync(fd);
    requireThat(sha(data) === digest, 'ARCHIVE_CORRUPT');
    return data;
  } finally {
    closeSync(fd);
  }
}

// Link after fsync. A retry can reuse identical content but cannot overwrite an old object.
function publish(vault, data) {
  const digest = sha(data);
  const temp = join(vault, '.' + randomUUID());
  const fd = openSync(temp, 'wx', 0o400);
  try {
    writeFileSync(fd, data);
    fsyncSync(fd);
    try {
      linkSync(temp, join(vault, digest + '.json'));
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
    }
    readObject(vault, digest);
  } finally {
    closeSync(fd);
    unlinkSync(temp);
  }
  const dir = openSync(vault, constants.O_DIRECTORY | constants.O_RDONLY);
  try {
    fsyncSync(dir);
  } finally {
    closeSync(dir);
  }
  return digest;
}

function digestHeader(digest) {
  return 'sha-256=:' + Buffer.from(digest, 'hex').toString('base64') + ':';
}

// The manifest ID is obtained from an independently kept receipt. No live API
// credential or local SQLite database participates in this check.
export async function verifyWindow(vault, manifest) {
  checkVault(vault);
  const receipt = JSON.parse(readObject(vault, manifest));
  requireThat(
    receipt.format === 'knotsandbox.audit-window.v1' &&
      Array.isArray(receipt.pages) &&
      receipt.pages.length > 0 &&
      receipt.pages.length <= 100000,
    'INVALID_MANIFEST',
  );
  let next = { from: receipt.from },
    count = 0;
  for (const digest of receipt.pages) {
    requireThat(next, 'TRAILING_PAGE');
    const { segment } = await verifyAuditSegment(
      {
        tenantId: receipt.tenantId,
        scope: receipt.scope,
        projectId: receipt.projectId,
        from: next.from,
        fromId: next.from_id,
        until: receipt.until,
      },
      readObject(vault, digest),
      digestHeader(digest),
    );
    count += segment.items.length;
    next = segment.next;
  }
  requireThat(next === null && count === receipt.records, 'INCOMPLETE_WINDOW');
  return receipt;
}

export async function advanceSchedule(transport, request, now = Date.now()) {
  const { directory, vault, scheduleId, start, scope, projectId, retentionDays, maxLagSeconds } = request;
  const { tenantId } = transport;
  const origin = validatedBaseUrl(transport).href;
  const floor = Date.parse(start);
  // Five minutes to settle. Re-scan the preceding hour for late commits.
  const cutoff = Math.floor((now - 300000) / hour) * hour;
  checkVault(vault);
  requireThat(
    realpathSync(directory) !== realpathSync(vault) &&
      uuid(tenantId) &&
      uuid(scheduleId) &&
      (scope === 'tenant' ? projectId === undefined : scope === 'project' && uuid(projectId)) &&
      Number.isSafeInteger(floor) &&
      start === iso(floor) &&
      floor % hour === 0 &&
      floor <= cutoff &&
      Number.isSafeInteger(retentionDays) &&
      retentionDays >= 1 &&
      retentionDays <= 3650 &&
      Number.isSafeInteger(maxLagSeconds) &&
      maxLagSeconds > 0 &&
      maxLagSeconds <= 31536000,
    'INVALID_SCHEDULE',
  );
  const signal = AbortSignal.timeout(5000);
  const token = await abortable(transport.tokenProvider.getToken({ forceRefresh: false, signal }), signal);
  const identity = { origin, tenantId, scope, projectId, scheduleId };
  const fingerprint = sha(
    JSON.stringify([identity, caller(token), floor, realpathSync(vault), retentionDays]),
  );
  const db = ledger(directory);
  try {
    const job = load(db, 'audit-schedule:' + scheduleId, fingerprint);
    const { state } = job;
    let covered = state.covered ?? floor;
    requireThat(covered <= cutoff, 'CLOCK_REGRESSION');
    const status = (phase, added = 0) => ({
      scheduleId,
      phase,
      coveredUntil: iso(covered),
      lagSeconds: (cutoff - covered) / 1000,
      alarm: phase === 'CONFLICT' || cutoff - covered >= maxLagSeconds * 1000,
      added,
      manifest: state.manifest ?? null,
      retainUntil: state.retainUntil ?? null,
    });
    if (covered === cutoff) return status('CURRENT');
    if (!state.active) job.save('SCANNING', { active: randomUUID() });
    const from = iso(Math.max(floor, covered - hour)),
      until = iso(covered + hour);
    const result = await advanceAuditArchive(
      {
        ...transport,
        tokenProvider: {
          async getToken() {
            return token;
          },
        },
      },
      { directory, jobId: state.active, scope, projectId, from, until },
    );
    const scan = 'audit:' + state.active;
    const last = db
      .prepare('SELECT digest,body FROM audit_segments WHERE scan=? AND page=?')
      .get(scan, result.pages);
    requireThat(last && digestHeader(sha(last.body)) === last.digest, 'LOCAL_ARCHIVE_CORRUPT');
    publish(vault, last.body);
    if (result.phase !== 'COMPLETE') return status(result.phase);
    const pages = [];
    let records = 0;
    // Re-read every original, including pages committed before a process exit.
    // Bound work per completed window independently of the spool's age.
    requireThat(result.pages <= 100000, 'WINDOW_TOO_LARGE');
    for (const row of db
      .prepare('SELECT page,digest,body FROM audit_segments WHERE scan=? ORDER BY page')
      .iterate(scan)) {
      const digest = sha(row.body);
      requireThat(
        row.page === pages.length + 1 && digestHeader(digest) === row.digest,
        'LOCAL_ARCHIVE_CORRUPT',
      );
      try {
        readObject(vault, digest);
      } catch (e) {
        if (e.code !== 'ENOENT') throw e;
        publish(vault, row.body);
      }
      pages.push(digest);
      records += JSON.parse(Buffer.from(row.body)).record_count;
    }
    requireThat(pages.length === result.pages, 'INCOMPLETE_WINDOW');
    const retainUntil = iso(now + retentionDays * 86400000);
    const manifest = publish(
      vault,
      Buffer.from(
        JSON.stringify({
          format: 'knotsandbox.audit-window.v1',
          ...identity,
          from,
          until,
          retainUntil,
          pages,
          records,
          previous: state.manifest ?? null,
        }),
      ),
    );
    await verifyWindow(vault, manifest);
    covered += hour;
    job.save('ARCHIVED', { covered, active: null, manifest, retainUntil });
    return status(covered < cutoff ? 'BEHIND' : 'CURRENT', result.added);
  } finally {
    db.close();
  }
}

if (import.meta.main) {
  try {
    const [mode, vault, arg, baseUrl] = process.argv.slice(2);
    if (mode === 'verify' && process.argv.length === 5) {
      const { records, until, retainUntil, previous } = await verifyWindow(vault, arg);
      console.log(JSON.stringify({ verified: arg, records, until, retainUntil, previous }));
    } else {
      requireThat(mode === 'run' && process.argv.length === 6, 'INVALID_INPUT');
      const { token, tenantId, ...input } = await stdinJob();
      const result = await advanceSchedule(
        {
          baseUrl,
          tenantId,
          tokenProvider: {
            async getToken() {
              return token;
            },
          },
        },
        { ...input, directory: arg, vault },
      );
      console.log(JSON.stringify(result));
      if (result.alarm) process.exitCode = 2;
    }
  } catch (e) {
    console.error(e instanceof JobError ? e.message : 'ARCHIVE_UNAVAILABLE');
    process.exitCode = 1;
  }
}
