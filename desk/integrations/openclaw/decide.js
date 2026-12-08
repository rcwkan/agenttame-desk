import { spawn } from 'node:child_process';

/**
 * Ask `tame hook openclaw` about one tool call and return OpenClaw's before_tool_call result:
 * `{ block, blockReason }`, `{ requireApproval }`, or `undefined` to leave OpenClaw's own policy in charge.
 * Fails closed: if the check cannot run or answer, the call is blocked.
 */
export function decide(event, ctx = {}, cfg = {}) {
  const requester = ctx.requester || {};
  const payload = {
    hook_event_name: 'before_tool_call',
    tool_name: event.toolName,
    tool_input: event.params || {},
    session_id: ctx.sessionKey || ctx.sessionId || '',
    agent_id: ctx.agentId || '',
    // Where the triggering message came from, and whether the owner sent it: the goal-hijack signals.
    channel: requester.channel || '',
    sender_is_owner: typeof requester.senderIsOwner === 'boolean' ? requester.senderIsOwner : undefined,
    trigger: ctx.trigger || '',
    cwd: process.cwd(),
  };
  return new Promise((resolve) => {
    const block = (why) => resolve({ block: true, blockReason: `WS-FAIL-00: governance check failed (${why})` });
    let out = '';
    let child;
    try {
      child = spawn(cfg.tamePath || 'tame', ['hook', 'openclaw'], {
        stdio: ['pipe', 'pipe', 'ignore'],
        timeout: cfg.timeoutMs || 5000,
        signal: ctx.abortSignal,
      });
    } catch (e) {
      return block(e.message);
    }
    child.on('error', (e) => block(e.message));
    // Killed at the deadline: answer now, even if a stray grandchild still holds stdout open.
    child.on('exit', (code, signal) => { if (signal) block(`stopped by ${signal}`); });
    child.stdout.on('data', (chunk) => { out += chunk; });
    child.on('close', (code) => {
      if (code !== 0) return block(`exit ${code}`);
      if (!out.trim()) return resolve(undefined);
      try {
        const answer = JSON.parse(out);
        if (answer.block) return resolve({ block: true, blockReason: answer.blockReason });
        if (answer.requireApproval) return resolve({ requireApproval: { timeoutMs: 120000, ...answer.requireApproval } });
        return resolve(undefined);
      } catch {
        return block('unreadable answer');
      }
    });
    child.stdin.on('error', () => {}); // the child may exit before reading; 'close' decides
    child.stdin.end(JSON.stringify(payload));
  });
}
