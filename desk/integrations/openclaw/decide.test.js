// node --test   (no OpenClaw needed: a stand-in `tame` prints canned answers)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decide } from './decide.js';

function fakeTame(script) {
  const path = join(mkdtempSync(join(tmpdir(), 'tame-fake-')), 'tame');
  writeFileSync(path, `#!/bin/sh\n${script}\n`);
  chmodSync(path, 0o755);
  return path;
}
const exec = { toolName: 'exec', params: { command: 'ls' } };
const stranger = { requester: { channel: 'whatsapp', senderIsOwner: false } };

test('sends tool, channel and owner to tame, and returns its block', async () => {
  const sent = join(mkdtempSync(join(tmpdir(), 'tame-sent-')), 'payload.json');
  const tamePath = fakeTame(`cat > '${sent}'; echo '{"block":true,"blockReason":"WS-AGT-02: x"}'`);
  assert.deepEqual(await decide(exec, stranger, { tamePath }), { block: true, blockReason: 'WS-AGT-02: x' });
  const payload = JSON.parse(readFileSync(sent, 'utf8'));
  assert.deepEqual([payload.tool_name, payload.tool_input.command, payload.channel, payload.sender_is_owner], ['exec', 'ls', 'whatsapp', false]);
});

test('maps approval and allow', async () => {
  const ask = fakeTame(`cat > /dev/null; echo '{"requireApproval":{"title":"t","description":"WS-AGT-07"}}'`);
  const r = await decide(exec, {}, { tamePath: ask });
  assert.equal(r.requireApproval.description, 'WS-AGT-07');
  assert.equal(await decide(exec, {}, { tamePath: fakeTame('cat > /dev/null') }), undefined);
});

test('fails closed', async () => {
  assert.equal((await decide(exec, {}, { tamePath: '/nonexistent/tame' })).block, true);
  assert.equal((await decide(exec, {}, { tamePath: fakeTame('exit 3') })).block, true);
  assert.equal((await decide(exec, {}, { tamePath: fakeTame('echo not-json') })).block, true);
  assert.equal((await decide(exec, {}, { tamePath: fakeTame('sleep 2'), timeoutMs: 200 })).block, true);
});
