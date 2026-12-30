import assert from 'node:assert/strict';
import { randomUUID, createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { advanceAuditArchive } from '../examples/audit-archive.mjs';

const row = JSON.parse(readFileSync(new URL('fixtures/tenant-audit-page.json', import.meta.url))).items[0];
const tenantId = row.tenant_id;
const from = '2026-10-11T00:00:00.000001Z';
const until = '2026-10-11T01:00:00Z';
const items = Array.from({ length: 101 }, (_, offset) => ({
  ...row, occurred_at: from, id: row.id.slice(0, -4) + offset.toString(16).padStart(4, '0'),
}));
function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'audit-test-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const job = { directory, jobId: randomUUID(), scope: 'tenant', from, until };
  const claims = Buffer.from(JSON.stringify({ iss: 'issuer', sub: 'worker', client_id: 'audit' })).toString('base64url');
  const queries = [];
  const transport = {
    tenantId, baseUrl: 'https://control.example.test',
    tokenProvider: { async getToken() { return 'test.' + claims + '.fixture'; } },
  };
  const run = (page, options = job, corrupt = false) => advanceAuditArchive({ ...transport, fetch: async request => {
    const url = new URL(request.url);
    const q = url.searchParams;
    queries.push(Object.fromEntries(q));
    const project = q.get('project_id');
    assert.equal(url.pathname, project ? '/v1/audit-records/export' : '/v1/tenant-audit-records/export');
    const bytes = JSON.stringify({
      format: 'knotsandbox.audit.v1', tenant_id: tenantId, project_id: project, from: q.get('from'),
      from_id: q.get('from_id'), until, record_count: Math.min(100, page.length),
      items: page.slice(0, 100).map(item => ({ ...item, project_id: project })),
      next: page.length > 100 ? { from, from_id: page[100].id } : null,
    }, null, 2);
    const hash = createHash('sha256').update(bytes).digest('base64');
    return new Response(bytes, { headers: { 'content-type': 'application/json',
      'content-digest': corrupt ? 'invalid' : 'sha-256=:' + hash + ':' } });
  } }, options);
  return { job, queries, run, open: () => new DatabaseSync(join(directory, 'jobs.sqlite')) };
}

test('one atomic page per delivery, resume at the full inclusive key and replay completion without another read', async t => {
  const { run, queries, open, job } = fixture(t);
  const first = await run(items);
  assert.equal(first.phase, 'MORE');
  assert.equal(first.added, 100);
  await assert.rejects(run(items.slice(100), job, true), /AUDIT_DIGEST_MISMATCH/);
  const final = await run(items.slice(100));
  assert.deepEqual(queries[1], { from, until, from_id: items[100].id });
  assert.deepEqual(queries[1], queries[2]);
  assert.equal(final.phase, 'COMPLETE');
  assert.equal(final.added, 101);
  assert.equal(final.pages, 2);
  assert.deepEqual(await run([]), final);
  await assert.rejects(run([], { ...job, until: '2026-10-11T02:00:00Z' }), /JOB_CONFLICT/);
  assert.equal(queries.length, 3);
  const db = open();
  try {
    const segments = db.prepare('SELECT * FROM audit_segments ORDER BY page').all();
    assert.equal(segments.length, 2);
    for (const s of segments) {
      assert.equal(s.digest, 'sha-256=:' + createHash('sha256').update(s.body).digest('base64') + ':');
      assert.ok(Buffer.from(s.body).toString().startsWith('{\n  "format"'));
    }
  } finally { db.close(); }
});

test('a storage failure rolls back records and checkpoint together', async t => {
  const { run, open, queries, job } = fixture(t);
  await assert.rejects(run(items, job, true), /AUDIT_DIGEST_MISMATCH/);
  const db = open();
  try {
    db.exec("CREATE TRIGGER fail_write BEFORE UPDATE ON jobs BEGIN SELECT RAISE(ABORT,'storage failure'); END");
    await assert.rejects(run([items[1]]), /storage failure/);
    for (const name of ['audit_segments', 'audit_records'])
      assert.equal(db.prepare('SELECT count(*) n FROM ' + name).get().n, 0);
    db.exec('DROP TRIGGER fail_write');
  } finally { db.close(); }
  assert.equal((await run([items[1]])).added, 1);
  assert.deepEqual(queries[1], queries[2]);
});

test('overlap picks up late records, isolates scopes and retains both versions of a conflicting event', async t => {
  const { run, job, open } = fixture(t);
  await run([items[2]]);
  const another = () => ({ ...job, jobId: randomUUID() });
  const late = await run([items[1], items[2]], another());
  assert.equal(late.added, 1);
  const project = await run([items[2]], { ...another(), scope: 'project', projectId: randomUUID() });
  assert.equal(project.added, 1);
  const conflict = another();
  const stopped = await run([{ ...items[2], outcome: 'DENIED' }], conflict);
  assert.equal(stopped.phase, 'CONFLICT');
  assert.equal(stopped.conflicts, 1);
  assert.deepEqual(await run([], conflict), stopped);
  const db = open();
  try {
    assert.equal(db.prepare('SELECT count(*) n FROM audit_segments').get().n, 4);
    assert.equal(db.prepare('SELECT count(*) n FROM audit_records').get().n, 3);
  } finally { db.close(); }
});

test('racing deliveries of the same page commit only one receipt', async t => {
  const { run, open } = fixture(t);
  const results = await Promise.allSettled([run(items), run(items)]);
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 1);
  const db = open();
  try {
    assert.equal(db.prepare('SELECT count(*) n FROM audit_segments').get().n, 1);
    assert.equal(db.prepare('SELECT count(*) n FROM audit_records').get().n, 100);
  } finally { db.close(); }
  assert.equal((await run(items.slice(100))).added, 101);
});

test('scheduled archive compensates late commits and verifies a vault with no local ledger', async t => {
  const { advanceSchedule, verifyWindow } = await import('../examples/audit-schedule.mjs');
  const state = fixture(t).job.directory;
  const vault = fixture(t).job.directory;
  const request = { directory: state, vault, scope: 'tenant', scheduleId: randomUUID(),
    start: '2026-10-11T00:00:00.000Z', retentionDays: 90, maxLagSeconds: 3600 };
  const calls = [];
  const token = 'x.' + Buffer.from(JSON.stringify({iss:'issuer', sub:'ops', client_id:'audit'})).toString('base64url') + '.y';
  const transport = { tenantId, baseUrl:'https://control.example.test', tokenProvider:{async getToken(){return token;}},
    async fetch(req){
      const q=new URL(req.url).searchParams;
      calls.push([q.get('from'),q.get('until')]);
      const page = calls.length===1 ? items.slice(0,1) : items.slice(0,2);
      const body=JSON.stringify({format:'knotsandbox.audit.v1',tenant_id:tenantId,project_id:null,from:q.get('from'),from_id:null,
        until:q.get('until'),record_count:page.length,items:page,next:null});
      return new Response(body,{headers:{'content-type':'application/json','content-digest':'sha-256=:'+createHash('sha256').update(body).digest('base64')+':'}});
    }};
  const now=Date.parse('2026-10-11T02:30:00Z');
  await assert.rejects(advanceSchedule({...transport,async fetch(){return new Response('down',{status:503});}},request,now));
  const first=await advanceSchedule(transport,request,now);
  assert.equal(first.alarm,true);
  assert.equal(first.phase,'BEHIND');
  assert.equal(first.lagSeconds,3600);
  assert.equal(first.added,1);
  assert.equal(first.retainUntil,'2027-01-09T02:30:00.000Z');
  const next=await advanceSchedule(transport,request,now);
  assert.deepEqual(calls,[[request.start,'2026-10-11T01:00:00.000Z'],[request.start,'2026-10-11T02:00:00.000Z']]);
  assert.equal(next.phase,'CURRENT');
  assert.equal(next.alarm,false);
  assert.equal(next.added,1);
  assert.equal((await advanceSchedule(transport,request,now)).lagSeconds,0);
  assert.equal(calls.length,2);
  await assert.rejects(advanceSchedule(transport,{...request,retentionDays:1},now),/JOB_CONFLICT/);
  rmSync(state,{recursive:true});
  const recovered=await verifyWindow(vault,next.manifest);
  assert.equal(recovered.previous,first.manifest);
  assert.equal(recovered.records,2);
  const { chmodSync,writeFileSync }=await import('node:fs');
  chmodSync(join(vault,recovered.pages[0]+".json"),0o600);
  writeFileSync(join(vault,recovered.pages[0]+'.json'),'{}');
  await assert.rejects(verifyWindow(vault,next.manifest),/ARCHIVE_CORRUPT/);
});
