// Inputs are passed over a private pipe. Never print credentials or guest data.
import { openTerminal, openPortSession } from '../../sdk/typescript/dist/index.js';

let stage = 'input';
try {
  let json = '';
  for await (const chunk of process.stdin) json += chunk;
  const { baseUrl, tenantId, instanceId, ifMatch, tokens, approvalId } = JSON.parse(json);
  stage = 'connect';
  const messages = [];
  const open = approvalId ? openPortSession : openTerminal;
  const session = await open({
    baseUrl, tenantId, tokenProvider: { getToken: async () => tokens.shift() },
  }, {
    ...(approvalId ? { approvalId, port: 8080 } : {}),
    instanceId, ifMatch, idempotencyKey: 'terminal-node-round-trip', durationSeconds: 45,
    onOutput(bytes) { messages.push(Buffer.from(bytes)); },
  });
  stage = 'io';
  const input = Buffer.of(3, 0, 255, 13);
  if (!approvalId) await session.resize(113, 42);
  await session.write(input);
  if (approvalId) await session.end();
  else await session.write(Buffer.from('exit'));
  stage = 'close';
  const expected = approvalId ? [input, Buffer.from('tail')] : [Buffer.from('resized'), input];
  if (await session.closed !== 'peer_closed' || tokens.length !== 0 || messages.length !== 2 ||
      messages.some((m, i) => !m.equals(expected[i]))) throw new Error();
  process.stdout.write('TERMINAL_SDK_ROUND_TRIP');
} catch (error) {
  const code = /^[A-Z_]{1,48}$/.test(error?.code) ? error.code : 'UNKNOWN';
  process.stderr.write('TERMINAL_SDK_FAILED_' + stage + '_' + code);
  process.exitCode = 1;
}
