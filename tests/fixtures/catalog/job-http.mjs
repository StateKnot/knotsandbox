// Test-only Node preload. Exit after the real create 202 and before the CLI can persist it.
import { writeSync } from 'node:fs';

const send = globalThis.fetch;
globalThis.fetch = async request => {
  const response = await send(request);
  if (request.method === 'POST' && new URL(request.url).pathname === '/v1/instances' && response.status === 202) {
    const { resource, operation } = await response.json();
    writeSync(1, JSON.stringify({ instanceId: resource.id, operationId: operation.id }));
    process.exit(73);
  }
  return response;
};
