// Inputs are passed over a private pipe. Never print credentials or guest data.
import { openTerminal } from '../../sdk/typescript/dist/index.js';

let stage = 'input';
try {
  let json = '';
  for await (const chunk of process.stdin) json += chunk;
  const { baseUrl, tenantId, instanceId, ifMatch, tokens } = JSON.parse(json);
  stage = 'connect';
  const messages = [];
  const session = await openTerminal({
    baseUrl, tenantId, tokenProvider: { getToken: async () => tokens.shift() },
  }, {
    instanceId, ifMatch, idempotencyKey: 'terminal-node-round-trip', durationSeconds: 45,
    onOutput(bytes) { messages.push(Buffer.from(bytes)); },
  });
  stage = 'io';
  const input = Buffer.of(3, 0, 255, 13);
  await session.resize(113, 42);
  await session.write(input);
  await session.write(Buffer.from('exit'));
  stage = 'close';
  if (await session.closed !== 'peer_closed' || tokens.length !== 0 || messages.length !== 2 ||
      messages[0].toString() !== 'resized' || !messages[1].equals(input)) throw new Error();
  process.stdout.write('TERMINAL_SDK_ROUND_TRIP');
} catch (error) {
  const code = /^[A-Z_]{1,48}$/.test(error?.code) ? error.code : 'UNKNOWN';
  process.stderr.write('TERMINAL_SDK_FAILED_' + stage + '_' + code);
  process.exitCode = 1;
}
