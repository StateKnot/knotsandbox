// Test-only Node preload. Exit after the real mutation 202 and before the CLI can persist it.
import { writeSync } from 'node:fs';

const send = globalThis.fetch;
globalThis.fetch = async request => {
  const response = await send(request);
  if (['POST', 'DELETE'].includes(request.method) && response.status === 202) {
    const { resource, operation } = await response.json();
    writeSync(1, JSON.stringify({ instanceId: operation.instance_id, resourceId: resource.id, operationId: operation.id, kind: operation.kind }));
    process.exit(73);
  }
  return response;
};

// Exercise the public reader against inconsistent receipts using a closed copy
// of the checkpoint. No test with a substituted response may issue a mutation.
const fault = process.env.LIFECYCLE_TEST_FAULT;
if (fault) globalThis.fetch = async request => {
  if (request.method !== 'GET' || fault === 'offline') process.exit(74);
  const response = await send(request);
  const url = new URL(request.url);
  if (fault === 'manual' && url.pathname.startsWith('/v1/operations/')) {
    return Response.json({ ...await response.json(), status: 'WAITING', stage: 'WAITING_OPERATOR_REVIEW',
      error: { code: 'OPERATION_FAILED', retryable: false } });
  }
  if (!url.pathname.endsWith('/resource-accounting') || url.searchParams.has('launch_id')) return response;
  const data = await response.json();
  const rows = data.receipts.items;
  const release = rows.find(r => r.dimension === 'CPU_MILLIS' && r.status === 'RELEASED');
  const bytes = rows.find(r => r.dimension === 'FILE_TRANSFER_BYTES');
  const id = crypto.randomUUID();
  switch (fault) {
    case 'missing-allocation': data.receipts.items = rows.filter(r => r.dimension !== 'INSTANCES' || r.status !== 'ALLOCATED'); break;
    case 'wrong-launch': release.launch_id = id; break;
    case 'missing-upload': data.receipts.items = rows.filter(r => r !== bytes); break;
    case 'foreign-upload': bytes.resource_id = id; break;
    case 'changed-account': release.quota_account_id = id; break;
    case 'bad-transition': release.previous_status = 'PENDING'; break;
    case 'duplicate-id': release.id = bytes.id; break;
    case 'swapped-storage':
      for (const row of rows) if (row.dimension === 'WORKSPACE_GIB' && row.account_scope === 'PROJECT') row.reservation_id = id;
      break;
    default: process.exit(75);
  }
  return Response.json(data);
};
