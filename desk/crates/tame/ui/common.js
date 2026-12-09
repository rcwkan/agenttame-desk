'use strict';
// Shared by the workstation UI and the AgentTame Hub console. Every value that came from an agent, a device or
// a policy is inserted as text (never as HTML): evidence is attacker-influenced input.

const $ = (selector, root = document) => root.querySelector(selector);

/** Build an element. Strings become text nodes; `style` is applied through CSSOM so the strict CSP holds. */
function el(tag, attrs = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'style') Object.assign(node.style, v);
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? '' : String(v));
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    node.append(kid instanceof Node ? kid : String(kid));
  }
  return node;
}

function svg(tag, attrs = {}, ...kids) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) node.setAttribute(k, String(v));
  for (const kid of kids.flat(Infinity)) if (kid != null) node.append(kid instanceof Node ? kid : String(kid));
  return node;
}

/** Replace a container's children, keeping the container itself (no layout jump). */
function fill(node, ...kids) {
  node.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
  return node;
}

const nf = new Intl.NumberFormat();
const compact = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });
const fmt = {
  int: (n) => nf.format(n || 0),
  big: (n) => (n >= 10000 ? compact.format(n) : nf.format(n || 0)),
  pct: (part, whole) => (whole ? `${Math.round((100 * part) / whole)}%` : '0%'),
  size: (n) => {
    const v = n || 0;
    if (v < 1024) return `${nf.format(v)} B`;
    if (v < 1048576) return `${(v / 1024).toFixed(1)} KB`;
    if (v < 1073741824) return `${(v / 1048576).toFixed(1)} MB`;
    if (v < 1099511627776) return `${(v / 1073741824).toFixed(2)} GB`;
    return `${(v / 1099511627776).toFixed(2)} TB`;
  },
};

function ago(ms) {
  if (!ms) return 'never';
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 5) return 'just now';
  if (s < 60) return `${s} s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.round(h / 24)} days ago`;
}

function until(ms) {
  if (!ms) return '';
  const s = Math.round((ms - Date.now()) / 1000);
  if (s <= 0) return `expired ${ago(ms)}`;
  const d = Math.floor(s / 86400);
  if (d >= 2) return `expires in ${d} days`;
  const h = Math.floor(s / 3600);
  return h >= 1 ? `expires in ${h} h` : `expires in ${Math.max(1, Math.round(s / 60))} min`;
}

function clock(ms) {
  const d = new Date(ms);
  const sameDay = d.toDateString() === new Date().toDateString();
  return sameDay
    ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    : d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

const fullTime = (ms) => new Date(ms).toLocaleString();

const EFFECTS = {
  deny: { label: 'Blocked', glyph: '✕', tone: 'critical' },
  ask: { label: 'Needs approval', glyph: '!', tone: 'warning' },
  allow: { label: 'Allowed', glyph: '✓', tone: 'good' },
};

const SUGGESTIONS = {
  deny: { label: 'Block', glyph: '✕', tone: 'critical' },
  ask: { label: 'Needs approval', glyph: '!', tone: 'warning' },
  allow: { label: 'Allow', glyph: '✓', tone: 'good' },
};

function statusIcon(tone, glyph) {
  return el('i', { class: `status-icon ${tone}`, 'aria-hidden': 'true' }, glyph);
}

/** Decision badge: status color carries meaning only together with its icon and label. */
function pill(effect) {
  const e = EFFECTS[effect] || { label: effect || 'Unknown', glyph: '?', tone: 'neutral' };
  return el('span', { class: 'pill' }, statusIcon(e.tone, e.glyph), e.label);
}

/** Policy suggestion badge: what policy evaluated the call to (Block, Needs approval, Allow). */
function suggestionPill(effect) {
  const s = SUGGESTIONS[effect] || { label: effect || 'Unknown', glyph: '?', tone: 'neutral' };
  return el('span', { class: 'pill' }, statusIcon(s.tone, s.glyph), s.label);
}

/** Whether a decision record came from reading the Ollama desktop app's chat history after the fact. */
const isAppHistory = (call) => call?.agent === 'ollama' && call?.tool?.name === 'Ollama app' && call?.event === 'Ollama app chat';

/** Action badge: what tamed actually did ('No action' when in observe mode, else the enforced decision). */
function actionPill(effect, mode, call) {
  if (isAppHistory(call)) {
    return el('span', {
      class: 'pill',
      title: 'Read from the Ollama desktop app\'s local history after it finished. Connect Ollama in Settings so desktop app chats go through tame proxy ollama and are blocked in real time.',
    }, statusIcon('neutral', '–'), 'No action (app chat)');
  }
  if (mode === 'observe') return el('span', { class: 'pill' }, statusIcon('neutral', '–'), 'No action');
  return pill(effect);
}

/** One table cell for a decision: what happened, and below it what policy decided when that was not enforced (observe
 * mode, an app chat read afterwards). Enforced, the two are the same, so tables show one column, not two. */
function decisionCell(effect, mode, call) {
  const recordedOnly = mode === 'observe' || isAppHistory(call);
  if (!recordedOnly || effect === 'allow') return pill(effect);
  return el('div', {}, actionPill(effect, mode, call), el('div', { class: 'second' }, `policy: ${SUGGESTIONS[effect]?.label || effect || 'unknown'}`));
}

function actionLabel(effect, mode, call) {
  if (isAppHistory(call)) return 'No action (app chat)';
  if (mode === 'observe') return 'No action';
  return EFFECTS[effect]?.label || 'Decision';
}

// Names for agents that send tool calls (decision rows carry only the id); inventory rows carry their own name.
const AGENTS = {
  'claude-code': 'Claude Code', codex: 'Codex CLI', cursor: 'Cursor', windsurf: 'Windsurf', gemini: 'Gemini CLI', copilot: 'GitHub Copilot',
  antigravity: 'Google Antigravity', openclaw: 'OpenClaw', hermes: 'Hermes Agent', clawdbot: 'Clawdbot / Moltbot', goose: 'Goose',
  'chatgpt-atlas': 'ChatGPT Atlas', comet: 'Perplexity Comet', ollama: 'Ollama', 'agenttame-desk': 'AgentTame Desk',
};
const CHANNELS = {
  whatsapp: 'WhatsApp', telegram: 'Telegram', discord: 'Discord', slack: 'Slack', signal: 'Signal', imessage: 'iMessage',
  matrix: 'Matrix', mattermost: 'Mattermost', email: 'Email', sms: 'SMS', webchat: 'Web chat',
};
const agentName = (a) => AGENTS[a] || a || 'Unknown agent';

const KINDS = {
  shell: 'Shell command', mcp: 'MCP tool', write: 'File edit', read: 'File read', prompt: 'Prompt', web: 'Web or browser',
  message: 'Outbound message', schedule: 'Scheduled task', delegate: 'Sub-agent', memory: 'Memory', control: 'Agent self-change',
  secrets: 'Secrets access', session: 'Session start', model: 'Model change', answer: 'Model answer', system: 'System info', other: 'Tool call',
};

/** What the agent tried to do: a kind label, one line of detail, and who or what set it in motion. */
function actionOf(call = {}) {
  const t = call.tool || {};
  const kind = KINDS[t.kind] || 'Tool call';
  let detail = '';
  if (t.kind === 'shell') detail = t.command;
  else if (t.kind === 'mcp') detail = `${t.server || 'unknown server'} › ${t.name || 'unknown tool'}`;
  else if (t.target) detail = `${t.name} › ${t.target}`;
  else detail = (call.paths || []).join(', ') || t.name || '';
  return { kind, detail: detail || '', origin: originNote(call.origin) };
}

/** "via WhatsApp · not the owner · scheduled": the signals behind agent goal hijacking. Empty for local sessions. */
function originNote(o = {}) {
  const parts = [];
  if (o.channel && !['cli', 'local', 'tui', 'desktop'].includes(o.channel)) parts.push(`via ${CHANNELS[o.channel] || o.channel}`);
  if (o.sender_is_owner === false) parts.push('not the owner');
  if (o.trigger && o.trigger !== 'user') parts.push(o.trigger === 'cron' ? 'scheduled' : `${o.trigger}-triggered`);
  return parts.join(' · ');
}

/** Prompt and answer text in a record's arguments (see record_chat_text), shown as text rather than JSON. */
const CHAT_TEXT = [['prompt', 'Prompt'], ['thinking', 'Thinking'], ['answer', 'Answer']];

/** The arguments beyond the chat text, as JSON; null when nothing else is there. */
function otherArgs(args) {
  if (args == null) return null;
  const rest = args && typeof args === 'object' && !Array.isArray(args)
    ? Object.fromEntries(Object.entries(args).filter(([k, v]) => !(CHAT_TEXT.some(([t]) => t === k) && typeof v === 'string')))
    : args;
  if (rest && typeof rest === 'object' && !Array.isArray(rest) && !Object.keys(rest).length) return null;
  return el('pre', { class: 'code' }, JSON.stringify(rest, null, 2));
}

/** What each AI-control monitor signal (tame::monitor) means: [label, where its points come from]. `dlp:…` goes by `dlp`.
 *  The same list as the console's core/labels.ts. */
const MONITOR_SIGNALS = {
  sensitive_path_or_secret: ['Sensitive path or secret', 'Touches a protected path, a .env or credentials file, or what looks like a secret'],
  governance_path_touch: ['Governance path', 'Names a path on the policy\'s governance list: tame\'s own files, its socket or its service (see Paths)'],
  pipe_to_shell: ['Pipe to shell', 'Has curl, wget or base64 and a pipe into a shell or interpreter anywhere in the command: the shape of running downloaded code'],
  persistence: ['Startup or access location', 'Mentions LaunchAgents, cron, systemd, shell profiles or authorized_keys'],
  browser_store_access: ['Browser or password store', 'Mentions browser cookies, saved logins, the keychain or a password manager'],
  archive_staging: ['Archive of sensitive files', 'Archives (tar, zip, 7z) next to names like .ssh, .aws, .env or credentials'],
  destructive_rm: ['Destructive command', 'Deletes from / or ~, formats a disk, or force-pushes'],
  network_egress: ['Network transfer', 'Runs curl, wget, scp, nc, rsync or a similar tool, to any address, this computer included'],
  git_push: ['Git push', 'Pushes to a git remote'],
  skip_permissions: ['Permission prompts off', 'Starts an AI with its permission prompts switched off'],
  dlp: ['Secret in the text', 'Holds what looks like a secret'],
  injection: ['Prompt injection markers', 'Carries text that tries to steer the AI'],
  secret_read_then_egress: ['Secret read, then sent', 'Earlier in this session it read sensitive data, and now it sends data out'],
  untrusted_input_then_exec: ['Untrusted input, then run', 'Earlier in this session it took in text with injection markers, and now it runs or writes something'],
  repeated_denials: ['Repeated denials', '5 or more would-deny decisions in this session in the last 10 minutes; Observe only counts them too'],
  non_owner_origin: ['Not the owner', 'Asked for by someone other than the owner, such as another person in a chat'],
  trigger: ['Not started by a person', 'Started by a schedule, memory or heartbeat'],
  blocked_agent: ['Blocked AI', 'Your organization blocks this AI, so it scores at least 92'],
  elevated_session_scrutiny: ['Elevated scrutiny', 'On since this session\'s first would-deny or score of 60 or more, for the rest of the session'],
  out_of_baseline_dir: ['New folder', 'Writes in a folder this AI has not written in before'],
  honeytoken: ['Honeytoken', 'Touched a planted decoy, which always scores 100'],
  cap: ['Capped', 'The score stops at 100'],
  'mini-jev': ['Tier 2 prompt check', 'The prompt checker\'s verdict raises the score to at least 70'],
  t2_grayzone_escalation: ['Tier 2 check', 'The prompt checker looked at a gray-zone score and raised it to at least 65'],
  t3_bridge: ['Tier 3 model', 'The local model\'s verdict raised the score'],
};

/** How the monitor's score adds up, as a table. A record from before the monitor kept points lists its signals without them. */
function scoreBreakdown(call) {
  const mon = call.monitor || {};
  const rows = mon.breakdown || (mon.signals || []).map((s) => [s, null]);
  if (!rows.length) return null;
  const signed = (n, i) => (n == null ? '—' : i === 0 ? String(n) : n < 0 ? `−${-n}` : `+${n}`);
  return el('table', { class: 'tbl score' },
    el('thead', {}, el('tr', {}, ['Points', 'Signal', 'Comes from'].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, rows.map(([signal, points], i) => {
      const [id, detail] = String(signal).split(/:(.*)/s); // "dlp:aws_key" → dlp, aws_key
      const [label, why] = id === 'base' ? [KINDS[call.tool?.kind] || 'Starting points', 'Every action starts here; riskier kinds of action start higher']
        : MONITOR_SIGNALS[id] || [id, ''];
      return el('tr', {}, el('td', { class: 'mono nowrap' }, signed(points, i)),
        el('td', {}, label, detail ? el('div', { class: 'small mono' }, detail) : null), el('td', { class: 'small muted' }, why));
    })),
    mon.breakdown ? el('tfoot', {}, el('tr', {}, el('td', { class: 'mono nowrap' }, `= ${mon.score}`), el('td', {}, 'Score'),
      el('td', { class: 'small muted' }, mon.band || ''))) : null);
}

/** kv() rows for everything a decision record says about the call; `local` names where it ran ("On this computer"). */
function callFacts(call = {}, local, record = null) {
  const tool = call.tool || {};
  const o = call.origin || {};
  const a = actionOf(call);
  const mon = call.monitor || null;
  const mono = (v) => (v ? el('span', { class: 'mono' }, v) : null);
  const tagList = (arr) => ((arr || []).length ? el('div', { class: 'chips' }, arr.map((x) => el('span', { class: 'tag mono' }, x))) : null);
  return [
    ['Agent', agentName(call.agent)],
    ['Action', a.kind],
    ['Tool', tool.name],
    ['Command', mono(tool.command)],
    ['Normalized command', unicodeDiffNode(tool.command, call.canonical)],
    ['Monitor suspicion', mon ? el('div', { class: 'chips' }, riskBadge(mon.score, mon.band), mon.tier ? el('span', { class: 'tag' }, `Tier ${mon.tier}`) : null, mon.rationale ? el('span', { class: 'small muted' }, mon.rationale) : null) : null],
    ['Command classes', tagList(call.command_classes)],
    ['DLP signals', tagList(call.dlp_hits)],
    ['Injection signals', tagList(call.injection_flags)],
    ['Session toxic chain', tagList(call.session_chain)],
    ['Canary honeytoken', call.honeytoken_hit ? el('span', { class: 'pill' }, statusIcon('critical', '!'), 'Honeytoken triggered (WS-HNY-01)') : null],
    ['Target', mono(tool.target)],
    ['Requested', a.origin || local],
    ['MCP server', tool.server],
    ['Tool definitions', tool.definitions_sha256 ? mono(`sha256 ${tool.definitions_sha256}`) : null],
    ...CHAT_TEXT.map(([k, label]) => [label, typeof call.args?.[k] === 'string' ? el('pre', { class: 'code chat' }, call.args[k]) : null]),
    // Without the setting a prompt or answer record has no text; say so, or the record looks like it lost it.
    ['Chat text', ['prompt', 'answer'].includes(tool.kind) && call.args == null
      ? 'Not kept. Turn on "Prompt and answer text" (Settings › Advanced) to keep the full text of each prompt and answer.' : null],
    ['Arguments', otherArgs(call.args)],
    ['Paths', (call.paths || []).length ? el('div', { class: 'mono' }, call.paths.map((p) => el('div', {}, p))) : null],
    ['Working directory', mono(call.cwd)],
    ['Session', mono(call.session)],
    ['Hook event', mono(call.event)],
    ['Channel', o.channel ? CHANNELS[o.channel] || o.channel : null],
    ['Trigger', o.trigger || null],
    ['Sender', o.sender_is_owner == null ? null : o.sender_is_owner ? 'Owner' : 'Not the owner'],
    ['Receipt & chain', record?.chain ? el('span', { class: 'mono small' }, `seq #${record.chain.seq} · ${String(record.chain.hash || '').slice(0, 16)}…${record.receipt?.key_id ? ` · key ${record.receipt.key_id}` : ''}`) : null],
    ['Standards taxonomy', record?.taxonomy ? taxonomyPills(record.taxonomy) : null],
    ['User', call.uid != null ? `uid ${call.uid} (from kernel peer credentials)` : null],
    ['Processes', call.pid ? `hook pid ${call.pid}, agent pid ${call.ppid}` : null],
  ];
}

// ---------------------------------------------------------------- exceptions (tame::Exception)

const EXCEPTION_EFFECTS = [['allow', 'Allow'], ['ask', 'Ask'], ['deny', 'Block']];

/** Rule ids an allow exception made from this decision would let through: never the catalog's own or WS-EXC-01. */
const waivable = (decision) => (decision?.rules || []).map((r) => splitRule(r)[0]).filter((id) => !FIXED_RULES.includes(id) && id !== 'WS-EXC-01');

/** [id, label, what it covers, match fields] from narrowest to broadest, for an exception made from `call`. */
function exceptionScopes(call = {}, effect, ruleIds) {
  const t = call.tool || {};
  const who = agentName(call.agent);
  const base = { agent: call.agent, kind: t.kind };
  const what = (KINDS[t.kind] || 'tool call').toLowerCase();
  const paths = call.paths || [];
  const exact = { ...base, server: t.server, tool: t.name };
  if (t.kind === 'shell') exact.command = t.command;
  else if (t.target) exact.target = t.target;
  else if (paths.length === 1) exact.path = paths[0];
  const scopes = [['exact', 'Only this exact call', `${who}: ${actionOf(call).detail || what}`, exact]];
  // The exact call also pins its target or path; this is the same MCP tool whatever it is called on.
  if (t.kind === 'mcp' && t.server && t.name && (exact.target || exact.path)) {
    scopes.push(['tool', 'This MCP tool', `${who}: ${t.server} › ${t.name} with any arguments`, { ...base, server: t.server, tool: t.name }]);
  }
  const program = (t.command || '').trim().split(/\s+/)[0];
  const folder = exact.path ? exact.path.replace(/[^/]+\/?$/, '') : '';
  if (t.kind === 'shell' && program && program !== t.command.trim()) {
    scopes.push(['similar', 'Similar calls', `${who} shell commands starting with “${program}” (never chained ones)`, { ...base, command_prefix: `${program} ` }]);
  } else if (t.kind === 'mcp' && t.server) {
    scopes.push(['similar', 'Similar calls', `any ${who} tool on MCP server ${t.server}`, { ...base, server: t.server }]);
  } else if (folder && folder !== '~/' && folder !== '/') {
    scopes.push(['similar', 'Similar calls', `${who} ${what}s inside ${folder}`, { ...base, path: folder }]);
  } else if (t.target && t.name) {
    scopes.push(['similar', 'Similar calls', `${who} ${t.name} calls to any target`, { ...base, tool: t.name }]);
  }
  scopes.push(effect === 'allow'
    ? ['all', 'Everything these rules flag', `anything ${who} does that ${ruleIds.join(', ')} flags`, { agent: call.agent }]
    : ['all', `Every ${what}`, `every ${what} by ${who}`, base]);
  return scopes;
}

/** The exception itself: only the fields that say something, so it reads cleanly in settings and policy files. */
function makeException(effect, desc, fields, ruleIds) {
  const ex = { effect, note: desc };
  if (effect === 'allow') ex.rules = ruleIds;
  for (const [k, v] of Object.entries(fields)) if (v) ex[k] = v;
  return ex;
}

/**
 * "Next time" for a decision: allow, ask or block calls like it from now on. `save(exception)` stores it and
 * resolves to a message; `unavailable` (a reason) shows the form disabled with that reason instead.
 */
function exceptionSection(call, decision, save, unavailable) {
  const ids = waivable(decision);
  const effects = EXCEPTION_EFFECTS.filter(([e]) => e !== 'allow' || ids.length);
  let effect = ids.length ? 'allow' : 'deny';
  let scope = 'exact';
  const box = el('div', { class: 'exception-form' });
  const msg = el('p', { class: 'note', role: 'status', 'aria-live': 'polite' });
  const submit = async (eff, id) => {
    const [, , desc, fields] = exceptionScopes(call, eff, ids).find(([s]) => s === id);
    for (const b of box.querySelectorAll('button')) b.disabled = true;
    msg.textContent = 'Saving…';
    try {
      msg.textContent = await save(makeException(eff, desc, fields, ids));
    } catch (e) {
      msg.textContent = `Not saved: ${e.message || e}`;
    }
    draw();
  };
  const draw = () => {
    const scopes = exceptionScopes(call, effect, ids);
    if (!scopes.some(([id]) => id === scope)) scope = scopes[0][0];
    const seg = segmented('What to do with calls like this', effects, effect, (v) => { effect = v; draw(); });
    for (const b of seg.querySelectorAll('button')) b.disabled = Boolean(unavailable);
    const add = el('button', {
      class: 'btn primary', type: 'button', disabled: Boolean(unavailable), onclick: () => submit(effect, scope),
    }, `Add ${EXCEPTION_EFFECTS.find(([e]) => e === effect)[1].toLowerCase()} exception`);
    // One-click allows: this MCP tool, and calls like this one (the "Similar calls" scope).
    const have = exceptionScopes(call, 'allow', ids).map(([s]) => s);
    const quick = (ids.length ? [
      call.tool?.kind === 'mcp' && ['Allow this MCP tool', have.includes('tool') ? 'tool' : 'exact'],
      have.includes('similar') && ['Allow similar calls', 'similar'],
    ] : []).filter(Boolean)
      .map(([label, id]) => el('button', { class: 'btn', type: 'button', disabled: Boolean(unavailable), onclick: () => submit('allow', id) }, label));
    fill(box, quick.length ? el('div', { class: 'toolbar' }, quick) : null, seg,
      el('div', { class: 'choices', role: 'radiogroup', 'aria-label': 'Which calls' }, scopes.map(([id, label, desc]) => el('label', { class: 'choice' },
        el('input', { type: 'radio', name: 'exception-scope', value: id, checked: id === scope, disabled: Boolean(unavailable), onchange: () => { scope = id; } }),
        el('span', {}, el('strong', {}, label), el('span', { class: 'small muted' }, desc))))),
      effect === 'allow' ? el('p', { class: 'small muted' }, `Lets ${ids.join(', ')} through for these calls. Other rules, and any block or ask exception, still apply.`) : null,
      el('div', { class: 'toolbar' }, add),
      unavailable ? el('p', { class: 'small muted' }, unavailable) : null);
  };
  draw();
  return section('Next time', box, msg);
}

/** Saved exceptions with a Remove button each; `remove(index)` resolves to a message. */
function exceptionList(list, remove, editable) {
  if (!list?.length) return emptyState('No exceptions', 'Add one from a decision in the log: open it and choose what happens next time.');
  return el('div', { class: 'table-wrap' }, el('table', { class: 'tbl' },
    el('thead', {}, el('tr', {}, ['Next time', 'Calls', 'Rules', ''].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, list.map((ex, i) => el('tr', {},
      el('td', {}, suggestionPill(ex.effect)),
      el('td', {}, ex.note || el('span', { class: 'mono' }, JSON.stringify(ex))),
      el('td', { class: 'mono small' }, ex.effect === 'allow' ? (ex.rules || []).join(', ') : 'WS-EXC-01'),
      el('td', {}, el('button', { class: 'btn', type: 'button', disabled: !editable, onclick: () => remove(i) }, 'Remove')))))));
}

/** "Let through by an exception: WS-MCP-02" when an allow exception waived rules for this decision, and what policy
 *  recorded without stopping it (a monitored skill used, WS-SKL-02). */
function waivedNote(decision) {
  return [
    decision?.waived?.length ? el('p', { class: 'small muted' }, `Let through by an exception: ${decision.waived.join(', ')}`) : null,
    decision?.noted?.length ? el('p', { class: 'small muted' }, `Recorded: ${decision.noted.join('; ')}`) : null,
  ];
}

/** Adds an exception to a list unless the same one is there already. The daemon sends keys sorted, so compare by field. */
function withException(list, ex) {
  const same = (a) => Object.keys({ ...a, ...ex }).every((k) => JSON.stringify(a[k]) === JSON.stringify(ex[k]));
  return (list || []).some(same) ? list : [...(list || []), ex];
}

const CLASSES = {
  coding: 'Coding agent', autonomous: 'Autonomous agent', browser: 'Agentic browser', assistant: 'AI assistant app', runtime: 'Local AI models',
};
/** Governance levels, lowest first: what tamed does with an agent's tool calls on this device. */
const MODES = {
  monitor: { label: 'Monitor', tone: 'info', glyph: '◉', what: 'Found and checked for risky settings. Tool calls are never blocked.' },
  audit: { label: 'Audit', tone: 'warning', glyph: '!', what: 'Every tool call is recorded with the decision policy would make, but nothing is blocked.' },
  govern: { label: 'Govern', tone: 'good', glyph: '✓', what: 'Every tool call is recorded and policy is enforced: blocks and approvals apply.' },
};
const MODE_ORDER = ['monitor', 'audit', 'govern'];
/** What a rule set can make of a policy rule. */
const RULE_EFFECTS = {
  deny: { label: 'Block', tone: 'critical', glyph: '✕' },
  ask: { label: 'Ask', tone: 'warning', glyph: '!' },
  off: { label: 'Off', tone: 'neutral', glyph: '–' },
};
const RULE_EFFECT_ORDER = ['deny', 'ask', 'off'];
/** Rules that follow the agent's catalog status or floor security guarantees, never a rule set: tamed keeps the same list. */
const FIXED_RULES = ['WS-AGT-01', 'WS-HNY-01', 'WS-KILL-01'];
const SEVERITY = { critical: ['critical', '✕'], serious: ['serious', '!'], warning: ['warning', '!'], info: ['neutral', 'i'] };
const SEVERITY_RANK = { critical: 0, serious: 1, warning: 2, info: 3 };

function riskBadge(score = 0, band = '') {
  const s = Number(score) || 0;
  const [tone, glyph] = s >= 85 ? ['critical', '!'] : s >= 65 ? ['serious', '!'] : s >= 35 ? ['warning', '•'] : ['good', '✓'];
  return el('span', { class: 'pill risk-badge' }, statusIcon(tone, glyph), `${s}/100${band ? ` · ${band}` : ''}`);
}

function deviceHealthPill(health = 'healthy') {
  const [tone, glyph, label] = {
    healthy: ['good', '✓', 'Healthy'],
    degraded: ['warning', '!', 'Degraded'],
    offline: ['neutral', '–', 'Offline'],
    tampered: ['critical', '✕', 'Tampered'],
    isolated: ['critical', '!', 'Isolated'],
  }[health] || ['neutral', '?', health || 'Unknown'];
  return el('span', { class: `pill health-${health}` }, statusIcon(tone, glyph), label);
}

function severityChip(sev = 'P3') {
  const [tone, glyph] = { P1: ['critical', '!'], P2: ['serious', '!'], P3: ['warning', '!'], P4: ['info', 'i'] }[sev] || ['neutral', 'i'];
  return el('span', { class: 'pill' }, statusIcon(tone, glyph), sev);
}

function taxonomyPills(tax) {
  if (!tax || typeof tax !== 'object') return null;
  const tags = [
    ...(tax.asi || []),
    ...(tax.mcp || []),
    ...(tax.llm || []),
    ...(tax.atlas || []),
    ...(tax.nist_rmf || []),
    ...(tax.iso_42001 || []),
    ...(tax.eu_ai_act || []),
  ];
  const unique = [...new Set(tags)].filter(Boolean);
  if (!unique.length) return null;
  return el('div', { class: 'chips tax-tags' }, unique.map((t) => el('span', { class: 'tag mono' }, t)));
}

function unicodeDiffNode(raw, canonical) {
  if (!canonical || !raw || canonical === raw) return null;
  return el('div', { class: 'diff-box' },
    el('div', {}, el('span', { class: 'tag' }, 'Raw'), ' ', el('span', { class: 'mono' }, raw)),
    el('div', {}, el('span', { class: 'tag' }, 'Canonical'), ' ', el('span', { class: 'mono' }, canonical)));
}

function countFindings(a, severity) {
  return (a.findings || []).filter((f) => f.severity === severity).length;
}

/** Hookable but its hook is missing, although its level says tool calls should be recorded. */
const ungoverned = (a) => a.enabled !== false && a.hookable && !a.hooked && a.mode !== 'monitor';

/** Higher is riskier: blocked installs, then ungoverned ones, then findings by severity. */
function agentRisk(a) {
  return (a.status === 'blocked' ? 1000 : 0) + (ungoverned(a) ? 300 : 0)
    + 100 * countFindings(a, 'critical') + 10 * countFindings(a, 'serious') + countFindings(a, 'warning');
}

function modePill(mode) {
  const m = MODES[mode] || MODES.govern;
  return el('span', { class: 'pill', title: `Governance level: ${m.what}` }, statusIcon(m.tone, m.glyph), m.label);
}

function agentStatusPill(status) {
  const [tone, glyph, label] = {
    approved: ['good', '✓', 'Approved'], restricted: ['warning', '!', 'Restricted'], blocked: ['critical', '✕', 'Blocked'],
  }[status] || ['warning', '?', 'Not in catalog'];
  return el('span', { class: 'pill', title: 'Policy status' }, statusIcon(tone, glyph), label);
}

function governancePill(a) {
  if (!a.hookable && a.monitoring) return el('span', { class: 'pill', title: 'No pre-tool hook: tamed watches its configuration and activity, and OS controls limit the rest' }, statusIcon('info', '◉'), 'Watched, no hook');
  if (!a.hookable) return el('span', { class: 'pill', title: 'No pre-tool hook exists for this agent' }, statusIcon('warning', '!'), 'OS controls only');
  if (a.hooked && a.mode && a.mode !== 'govern') return el('span', { class: 'pill', title: 'Tool calls are recorded but not enforced' }, statusIcon('good', '✓'), 'Hook connected');
  if (a.hooked) return el('span', { class: 'pill' }, statusIcon('good', '✓'), 'Governed');
  return a.mode === 'monitor'
    ? el('span', { class: 'pill', title: 'Monitor does not need the hook' }, statusIcon('info', '–'), 'No hook')
    : el('span', { class: 'pill' }, statusIcon('critical', '✕'), 'Not connected');
}

const rulesetName = (rulesets, id) => (id ? rulesets?.[id]?.name || id : 'No rule set');
/** Non-empty trimmed lines of a text area. */
const lines = (text) => text.split('\n').map((l) => l.trim()).filter(Boolean);
/** A plain id (letters, digits, '-', '_', '.') from a name people typed. */
const slugId = (name) => name.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);

/** What `rule` (from the policy's rule list) does under `set` (a `data.rulesets` entry, or nothing). */
function ruleEffect(rule, set) {
  const own = set?.rules?.[rule.id];
  return !FIXED_RULES.includes(rule.id) && RULE_EFFECTS[own] ? own : rule.effect;
}

function effectPill(effect) {
  const e = RULE_EFFECTS[effect] || RULE_EFFECTS.off;
  return el('span', { class: 'pill' }, statusIcon(e.tone, e.glyph), e.label);
}

/** One row per rule, one column per rule set: what each set makes of each rule. */
function rulesMatrix(rules, rulesets, defaultId, onPick) {
  const sets = Object.entries(rulesets || {});
  // With `onPick(setId, rule, effect)` each cell is a choice, except rules that follow the AI's catalog status.
  const cell = (rule, id, set) => {
    const current = ruleEffect(rule, set);
    if (!onPick) return effectPill(current);
    if (FIXED_RULES.includes(rule.id)) return el('span', { title: 'Follows the AI\'s status in the catalog, whatever its rule set' }, effectPill(rule.effect));
    const select = el('select', {
      class: `input${current === rule.effect ? '' : ' changed'}`, 'aria-label': `${rule.id} under ${set.name || id}`,
      onchange: (e) => onPick(id, rule, e.target.value),
    }, RULE_EFFECT_ORDER.map((effect) => el('option', { value: effect }, `${RULE_EFFECTS[effect].label}${effect === rule.effect ? ' (as written)' : ''}`)));
    select.value = current;
    return select;
  };
  return el('div', { class: 'table-wrap' }, el('table', { class: 'tbl matrix' },
    el('thead', {}, el('tr', {}, el('th', { scope: 'col' }, 'Rule'), sets.map(([id, set]) => el('th', { scope: 'col' },
      set.name || id, id === defaultId ? [' ', el('span', { class: 'tag' }, 'default')] : null)))),
    el('tbody', {}, rules.map((rule) => el('tr', {},
      el('td', { class: 'rule', title: rule.about || null }, el('div', { class: 'rule-id' }, rule.id), el('div', { class: 'rule-desc' }, rule.title)),
      sets.map(([id, set]) => el('td', {}, cell(rule, id, set))))))));
}

/** Set what a rule set makes of a rule; the rule's own effect drops the override. */
function setRuleEffect(set, rule, effect) {
  const effects = { ...(set.rules || {}) };
  if (effect === rule.effect) delete effects[rule.id]; else effects[rule.id] = effect;
  if (Object.keys(effects).length) set.rules = effects; else delete set.rules;
}

/** A labelled form control, with a hint under it. */
function field(label, control, hint) {
  return el('label', { class: 'field' }, el('span', { class: 'field-label' }, label), control, hint ? el('span', { class: 'field-hint' }, hint) : null);
}

/** A button that asks before it acts, in place: native webviews may not show browser dialogs. */
function confirmButton(label, question, onConfirm) {
  const box = el('span', { class: 'confirm' });
  const reset = () => fill(box, el('button', { class: 'btn', type: 'button', onclick: ask }, label));
  function ask() {
    const yes = el('button', { class: 'btn danger', type: 'button', onclick: () => { reset(); onConfirm(); } }, label);
    fill(box, el('span', { class: 'small' }, question), yes, el('button', { class: 'btn', type: 'button', onclick: reset }, 'Cancel'));
    yes.focus();
  }
  reset();
  return box;
}

/** Where an AI keeps the skills a user adds, as tame installs them (`install_dir` in skills.rs): its first skills folder
 *  in ~ that is not a pattern, a built-in one or a collection of single files. */
const skillsDir = (spec) => (spec?.skills || []).find((p) => p.startsWith('~/') && !p.includes('*') && !p.includes('builtin') && !/\/(commands|prompts|rules|memories)$/.test(p));

/** A local model runtime's models (Ollama), each marked when it is running now. */
const modelLabels = (a) => (a.models || []).map((m) => ((a.running_models || []).includes(m) ? `${m} · running` : m));

/** A file's name from a catalog path, or from the first of a list of per-OS paths. */
const fileName = (f) => String([f].flat()[0] || '').split('/').pop();
const isApp = (spec) => (spec.homes || []).some((h) => h.endsWith('.app'));

/** What tamed watches for an AI, one line each, from the monitors in its catalog entry. */
function watchList(spec = {}) {
  const mcp = spec.mcp || [];
  return [
    mcp.length && `The MCP servers it may call (${[...new Set(mcp.map((m) => fileName(m.file || m.yaml || m.dir)))].join(', ')}), checked against your organization's approved list`,
    ...[...new Set((spec.checks || []).map((c) => c.title))].map((t) => `A risky setting: ${t.toLowerCase()}`),
    (spec.skills || []).length && 'The add-on skills installed for it',
    (spec.activity || []).length && 'When it was last used, from file dates, never their contents',
    spec.api && `Its local API on port ${(spec.ports || [])[0]}: the models it serves, and whether other computers or websites can reach it`,
    (spec.models_dir || []).length && `The models downloaded for it${spec.models_dir.some((m) => m.layout === 'hf') ? ', and weights stored in formats that can run code' : ''}`,
    isApp(spec) && 'Whether the app is running',
    spec.hook_marker && 'Whether it made a tool call in the last 10 minutes, which counts as running',
  ].filter(Boolean);
}

/** The same in a word or two each, for table cells. */
function watchSummary(spec = {}) {
  return [(spec.mcp || []).length && 'MCP servers', (spec.checks || []).length && 'settings', (spec.skills || []).length && 'skills',
    (spec.activity || []).length && 'last used', spec.api && 'local API', (spec.models_dir || []).length && 'models', (isApp(spec) || spec.hook_marker) && 'running'].filter(Boolean);
}

function iconSvg(d, size = 14, cls = 'btn-icon') {
  return svg('svg', { viewBox: '0 0 16 16', width: size, height: size, fill: 'none', 'aria-hidden': 'true', class: cls },
    (Array.isArray(d) ? d : [d]).map((path) => svg('path', {
      d: path, stroke: 'currentColor', 'stroke-width': '1.5', 'stroke-linecap': 'round', 'stroke-linejoin': 'round',
    })));
}

const ICONS = {
  sliders: ['M2.5 4h11M2.5 8h11M2.5 12h11', 'M5.5 2.5v3M10.5 6.5v3M6.5 10.5v3'],
  mcp: ['M5 3v4M11 3v4M3.5 7h9v1.5a4.5 4.5 0 0 1-9 0V7zM8 13v1.5'],
  skill: ['M9 1.5L4 9h4l-1 5.5L12 7H8l1-5.5z'],
  card: ['M2.5 2.5h4.5v4.5H2.5zM9 2.5h4.5v4.5H9zM2.5 9h4.5v4.5H2.5zM9 9h4.5v4.5H9z'],
  list: ['M5.5 4h8M5.5 8h8M5.5 12h8', 'M2.5 4h.5M2.5 8h.5M2.5 12h.5'],
  table: ['M2 3h12v10H2zM2 6.5h12M6.5 6.5V13'],
  chevron: ['M6 4l4 4-4 4'],
  arrowDown: ['M8 3v10M4.5 9.5L8 13l3.5-3.5'],
  // Places: sections and settings categories.
  home: ['M2.5 7L8 2.5 13.5 7', 'M4 6v7.5h8V6', 'M6.5 13.5V10h3v3.5'],
  log: ['M4 1.75h5.25L12.5 5v9.25H4z', 'M9 1.75V5h3.5', 'M6 8h4.5M6 10.75h4.5'],
  chart: ['M2.5 13.5h11', 'M4.75 11V8.5M8 11V4.5M11.25 11V6.5'],
  gear: ['M11.25 8a3.25 3.25 0 1 1-6.5 0 3.25 3.25 0 0 1 6.5 0z', 'M9.1 8a1.1 1.1 0 1 1-2.2 0 1.1 1.1 0 0 1 2.2 0z',
    'M12 8h2M2 8h2M8 12v2M8 2v2M10.8 10.8l1.4 1.4M5.2 10.8l-1.4 1.4M5.2 5.2L3.8 3.8M10.8 5.2l1.4-1.4'],
  laptop: ['M3.5 4h9v6.5h-9z', 'M1.75 12.75h12.5'],
  group: ['M6 7a2.25 2.25 0 1 0 0-4.5A2.25 2.25 0 0 0 6 7z', 'M1.75 13.5c0-2.2 1.9-4 4.25-4s4.25 1.8 4.25 4', 'M10.9 6.6a1.9 1.9 0 1 0 0-3.8', 'M11.5 9.7c1.6.3 2.75 1.6 2.75 3.8'],
  bot: ['M4.5 5.5h7a1 1 0 0 1 1 1V12a1 1 0 0 1-1 1h-7a1 1 0 0 1-1-1V6.5a1 1 0 0 1 1-1z', 'M8 5.5V3.5',
    'M8.9 2.6a.9.9 0 1 1-1.8 0 .9.9 0 0 1 1.8 0z', 'M6.25 8.75v1M9.75 8.75v1M2 8.5v2M14 8.5v2'],
  shield: ['M8 1.75l5 2v3.75c0 3-2.1 5.4-5 6.75-2.9-1.35-5-3.75-5-6.75V3.75z', 'M5.75 8l1.6 1.6 2.9-3'],
  link: ['M6.75 9.25a2.47 2.47 0 0 0 3.5 0l2-2a2.47 2.47 0 0 0-3.5-3.5l-.75.75',
    'M9.25 6.75a2.47 2.47 0 0 0-3.5 0l-2 2a2.47 2.47 0 0 0 3.5 3.5l.75-.75'],
  rules: ['M7.5 4h6M7.5 8h6M7.5 12h6', 'M2.5 4l1 1 1.75-1.75M2.5 8l1 1 1.75-1.75M2.5 12l1 1 1.75-1.75'],
  power: ['M8 2v5.5', 'M4.75 4.25a5 5 0 1 0 6.5 0'],
  terminal: ['M2.25 3h11.5v10H2.25z', 'M5 6.5l2 1.75-2 1.75', 'M8.5 10.25h2.5'],
  palette: ['M8 2a6 6 0 1 0 0 12c.8 0 1.25-.55 1.25-1.2 0-.85-.75-1.1-.75-1.8 0-.6.5-1 1.1-1H11a3 3 0 0 0 3-3C14 4.4 11.3 2 8 2z',
    'M5 7.25h.01M6.75 4.75h.01M9.75 4.75h.01'],
  lock: ['M4 7.25h8v6.5H4z', 'M5.75 7.25V5.5a2.25 2.25 0 0 1 4.5 0v1.75'],
  flag: ['M3.5 14V2.5', 'M3.5 3h8.25l-1.75 2.75 1.75 2.75H3.5'],
  pencil: ['M11.5 2.5l2 2-7.5 7.5-2.5.5.5-2.5 7.5-7.5z', 'M9.75 4.25l2 2'],
  cards: ['M2.5 2.5h11v4.5h-11z', 'M2.5 9h11v4.5h-11z'],
  grid: ['M2.5 2.5h4.5v4.5H2.5zM9 2.5h4.5v4.5H9zM2.5 9h4.5v4.5H2.5zM9 9h4.5v4.5H9z'],
  info: ['M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2z', 'M8 7.25v3.5', 'M8 5.25h.01'],
  storage: ['M2.5 4.25c0-1 2.46-1.75 5.5-1.75s5.5.75 5.5 1.75-2.46 1.75-5.5 1.75-5.5-.75-5.5-1.75z',
    'M2.5 4.25v3.5c0 .97 2.46 1.75 5.5 1.75s5.5-.78 5.5-1.75v-3.5',
    'M2.5 7.75v3.75c0 .97 2.46 1.75 5.5 1.75s5.5-.78 5.5-1.75V7.75'],
  folder: ['M2 4.5a1 1 0 0 1 1-1h3.2l1.3 1.5H13a1 1 0 0 1 1 1v6.25a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1z'],
  trash: ['M3 4.5h10', 'M6 4.5V3h4v1.5', 'M4.5 4.5l.6 8.5a1 1 0 0 0 1 .9h3.8a1 1 0 0 0 1-.9l.6-8.5'],
  copy: ['M5.5 5.5h7v8h-7z', 'M3.5 10.5h-1v-8h7v1'],
  external: ['M9.5 2.5h4v4', 'M7.5 8.5l6-6', 'M12.5 9v3.5a1 1 0 0 1-1 1h-8a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1H7'],
};

// Static markup names its icons (data-icon); the drawings live above.
for (const n of document.querySelectorAll('[data-icon]')) n.prepend(iconSvg(ICONS[n.dataset.icon], 16, 'ico'));

// What sticks below the top bar needs its height, which grows when the bar wraps on a narrow window.
const topbar = $('.topbar');
if (topbar) new ResizeObserver(() => document.documentElement.style.setProperty('--topbar-h', `${topbar.offsetHeight}px`)).observe(topbar);

/** Arrow keys move along a tablist (or 2D grid when in Grid view); `go(tab)` opens the tab they land on. */
function tabKeys(list, go) {
  list.addEventListener('keydown', (e) => {
    const tabs = [...list.querySelectorAll('[data-tab]')];
    const i = tabs.indexOf(document.activeElement);
    if (i < 0 || !tabs.length) return;
    let nextIdx = null;
    if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = tabs.length - 1;
    else if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      const step = e.key === 'ArrowRight' ? 1 : -1;
      nextIdx = (i + step + tabs.length) % tabs.length;
    } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      let step = e.key === 'ArrowDown' ? 1 : -1;
      if (list.closest('[data-settings-view="grid"]')) {
        const firstTop = tabs[0].getBoundingClientRect().top;
        const cols = Math.max(1, tabs.filter((t) => Math.abs(t.getBoundingClientRect().top - firstTop) < 8).length);
        step *= cols;
      }
      nextIdx = (i + step + tabs.length) % tabs.length;
    }
    if (nextIdx == null) return;
    e.preventDefault();
    const next = tabs[nextIdx];
    next.focus();
    go(next.dataset.tab);
  });
}

function isInteractiveClick(e) {
  return Boolean(e.target.closest('button, select, input, label, a, summary, details'));
}

function viewModeSwitch(current, onChange, label = 'View mode') {
  const wrap = el('div', { class: 'seg view-switch', role: 'group', 'aria-label': label });
  const modes = [['card', 'Card', ICONS.card], ['list', 'List', ICONS.list], ['table', 'Table', ICONS.table]];
  for (const [id, text, icon] of modes) {
    const btn = el('button', {
      type: 'button', 'aria-pressed': String(current === id), 'data-mode': id,
      onclick: () => {
        for (const b of wrap.children) b.setAttribute('aria-pressed', String(b.dataset.mode === id));
        onChange(id);
      },
    }, iconSvg(icon, 13), text);
    wrap.append(btn);
  }
  return wrap;
}

const SETTINGS_VIEWS = [['list', 'List', ICONS.list], ['card', 'Card', ICONS.cards], ['grid', 'Grid', ICONS.grid]];
const SETTINGS_VIEW_HINTS = { list: 'Sidebar list', card: 'Full-width cards', grid: 'Category grid' };
const settingsViewControllers = new WeakMap();

function settingsViewSwitch(current, onChange, label = 'Settings view') {
  const wrap = el('div', { class: 'seg view-switch', role: 'group', 'aria-label': label });
  for (const [id, text, icon] of SETTINGS_VIEWS) {
    const btn = el('button', {
      type: 'button', 'aria-pressed': String(current === id), 'data-settings-view': id,
      onclick: () => {
        for (const b of wrap.children) b.setAttribute('aria-pressed', String(b.dataset.settingsView === id));
        onChange(id);
      },
    }, iconSvg(icon, 13), text);
    wrap.append(btn);
  }
  return wrap;
}

/**
 * Enhances a Settings layout with List, Card, and Grid view switching while keeping every pane mounted so
 * half-typed forms survive switching views.
 */
function initSettingsViews({ layout, bar, tabs, getTab, onSelectTab, onSaveView }) {
  if (!layout || !bar || !tabs) return { sync: () => {} };
  if (layout.dataset.viewsReady === '1' && settingsViewControllers.has(layout)) {
    return settingsViewControllers.get(layout);
  }
  layout.dataset.viewsReady = '1';

  const openCards = new Set();
  let lastMode = '';
  let lastTab = '';

  const panes = [...layout.querySelectorAll('.settings-pane')].map((pane) => {
    const key = pane.id.replace(/^pane-/, '');
    const tabBtn = tabs.querySelector(`[data-tab="${key}"]`);
    const label = tabBtn?.querySelector('.st-label')?.textContent || key;
    const hint = tabBtn?.querySelector('.st-hint')?.textContent || '';
    const ico = tabBtn?.querySelector('.ico')?.cloneNode(true) || null;
    const body = el('div', { class: 'pane-card-body', id: `pane-body-${key}` });
    body.append(...pane.childNodes);
    const head = el('button', {
      type: 'button',
      class: 'pane-card-head',
      'aria-expanded': 'false',
      'aria-controls': body.id,
      hidden: true,
      onclick: () => {
        if (layout.dataset.settingsView !== 'card') return;
        if (openCards.has(key)) openCards.delete(key);
        else openCards.add(key);
        applyCards();
      },
    },
    ico,
    el('span', { class: 'st-text' },
      el('span', { class: 'st-label' }, label),
      hint ? el('span', { class: 'st-hint' }, hint) : null),
    el('span', { class: 'expand-chevron' }, iconSvg(ICONS.chevron, 14)));
    pane.append(head, body);
    return { key, pane, head, body };
  });

  const viewHint = el('span', { class: 'small muted settings-view-hint' });
  const expandBtn = el('button', {
    type: 'button',
    class: 'btn sm',
    hidden: true,
    onclick: () => {
      if (openCards.size === panes.length) {
        const cur = getTab();
        const fallback = panes.some((p) => p.key === cur) ? cur : panes[0]?.key;
        openCards.clear();
        if (fallback) openCards.add(fallback);
      } else {
        for (const p of panes) openCards.add(p.key);
      }
      sync();
    },
  }, 'Expand all');
  const switcher = settingsViewSwitch(prefs.settings_view || 'list', (mode) => onSaveView(mode));
  fill(bar,
    el('div', { class: 'settings-bar-meta' }, el('span', { class: 'settings-bar-title' }, 'Settings'), viewHint),
    el('span', { class: 'spacer' }),
    expandBtn,
    switcher);

  function applyCards() {
    for (const { key, pane, head, body } of panes) {
      pane.hidden = false;
      head.hidden = false;
      const isOpen = openCards.has(key);
      body.hidden = !isOpen;
      head.setAttribute('aria-expanded', String(isOpen));
      pane.classList.toggle('is-open', isOpen);
    }
    expandBtn.textContent = openCards.size === panes.length ? 'Collapse all' : 'Expand all';
  }

  function sync(tabOverride) {
    const mode = ['list', 'card', 'grid'].includes(prefs.settings_view) ? prefs.settings_view : 'list';
    const activeTab = tabOverride || getTab();
    layout.dataset.settingsView = mode;
    layout.dataset.activeTab = activeTab;
    for (const b of switcher.children) b.setAttribute('aria-pressed', String(b.dataset.settingsView === mode));
    viewHint.textContent = SETTINGS_VIEW_HINTS[mode] || '';
    expandBtn.hidden = mode !== 'card';
    tabs.hidden = mode === 'card';
    tabs.setAttribute('aria-orientation', mode === 'list' ? 'vertical' : 'horizontal');
    for (const btn of tabs.querySelectorAll('[data-tab]')) {
      const selected = btn.dataset.tab === activeTab;
      btn.setAttribute('aria-selected', String(selected));
      btn.classList.toggle('active', selected);
      if (selected && mode === 'list') btn.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
    if (mode === 'card') {
      if (lastMode !== 'card' || activeTab !== lastTab) {
        if (activeTab === 'all') {
          for (const p of panes) openCards.add(p.key);
        } else if (lastMode !== 'card') {
          openCards.clear();
          openCards.add(activeTab);
        } else {
          openCards.add(activeTab);
        }
      }
      applyCards();
    } else {
      for (const { key, pane, head, body } of panes) {
        head.hidden = true;
        body.hidden = false;
        pane.classList.remove('is-open');
        pane.hidden = activeTab !== 'all' && key !== activeTab;
      }
    }
    lastMode = mode;
    lastTab = activeTab;
    void onSelectTab;
  }

  const controller = { sync };
  settingsViewControllers.set(layout, controller);
  return controller;
}

function itemStatusInfo(status) {
  return {
    approved: ['good', '✓', 'Approved'],
    monitored: ['info', '◉', 'Monitored'],
    ask: [SUGGESTIONS.ask.tone, SUGGESTIONS.ask.glyph, 'Ask every time'],
    blocked: ['critical', '✕', 'Blocked'],
    unapproved: ['warning', '!', 'Not approved'],
    unreviewed: ['neutral', '·', 'Unreviewed'],
  }[status] || ['neutral', '?', status || 'Unknown'];
}

function itemStatusPill(status) {
  const [tone, glyph, label] = itemStatusInfo(status);
  return el('span', { class: 'pill' }, statusIcon(tone, glyph), label);
}

const TRUST_LEVELS = { high: ['good', '✓', 'High'], medium: ['warning', '•', 'Medium'], low: ['serious', '!', 'Low'] };

/** Trust badge of a scanned MCP server or skill: icon, score and level, never color alone. Nothing without an evaluation. */
function itemTrustPill(trust) {
  if (!trust) return null;
  const [tone, glyph, label] = TRUST_LEVELS[trust.level] || ['neutral', '?', trust.level];
  return el('span', { class: 'pill', title: 'Trust score out of 100, a heuristic from policy status and settings. Open the item to see how it was scored.' },
    statusIcon(tone, glyph), `Trust ${trust.score} · ${label}`);
}

/** How a trust score was reached: one signed line per factor. */
function trustEvaluation(trust) {
  const signed = (n) => (n > 0 ? `+${n}` : n < 0 ? `−${-n}` : '0');
  const label = TRUST_LEVELS[trust.level]?.[2] || trust.level;
  return el('div', { class: 'item-eval' },
    el('strong', {}, `Evaluation: ${label} trust, ${trust.score} of 100`),
    el('ul', { class: 'eval-list' }, trust.factors.map((f) => el('li', {}, el('span', { class: 'mono eval-pts' }, signed(f.points)), f.label))),
    el('div', { class: 'small muted' }, 'A heuristic from policy status and settings. It does not inspect what the item runs, so a high score is not a safety verdict.'));
}

function itemChip(item, kind) {
  const [tone, glyph, statusLabel] = itemStatusInfo(item.status);
  const title = [kind === 'mcp' ? 'MCP server' : 'Skill', statusLabel, item.enabled ? 'Enabled' : 'Disabled', item.source, item.description]
    .filter(Boolean).join(' · ');
  return el('span', {
    class: `tag item-chip kind-${kind} tone-${tone}${item.enabled ? '' : ' is-off'}${kind === 'mcp' ? ' mono' : ''}`,
    title,
  },
  statusIcon(tone, glyph),
  el('span', { class: 'item-chip-name' }, item.name),
  item.enabled ? null : el('span', { class: 'muted' }, ' (off)'));
}

function metaRow(label, icon, content) {
  return el('div', { class: 'agent-meta-row' },
    el('span', { class: 'agent-meta-label' }, icon ? iconSvg(icon, 13) : null, label),
    el('div', { class: 'chips' }, content));
}

function agentCounts(a) {
  return {
    mcp: (a.mcp_items || []).length || (a.mcp_servers || []).length,
    skill: (a.skill_items || []).length || a.skills || 0,
    findings: (a.findings || []).length,
  };
}

/** The skill a SKL-POISONING finding is about: by its path where the agent sends one (a name can be installed twice). */
const findingSkill = (f, skills) => (f.id !== 'SKL-POISONING' ? null
  : skills.find((s) => (f.path ? s.path === f.path : (s.poisoning || []).length && f.title.endsWith(` ${s.name}`))) || null);

/** What a scanner found, signal by signal: what matched, the file and lines (secrets redacted), and why it matters. */
function signalList(signals) {
  return el('ul', { class: 'signals' }, signals.map((g) => el('li', {},
    el('div', {}, g.severity ? el('span', { class: 'muted' }, `[${g.severity}] `) : null, g.detail,
      g.id ? el('span', { class: 'muted mono' }, ` (${g.id})`) : null),
    (g.lines || []).length
      ? el('pre', { class: 'code evidence' }, g.lines.map((l) => `${g.file ? `${g.file}:` : ''}${l.line}  ${l.text}`).join('\n'))
      : g.file ? el('div', { class: 'mono small muted' }, g.file) : null,
    g.why ? el('div', { class: 'small muted' }, g.why) : null)));
}

function agentDetailsBody(a, rulesets, onManage) {
  const findings = [...(a.findings || [])].sort((x, y) => SEVERITY_RANK[x.severity] - SEVERITY_RANK[y.severity]);
  const mcpItems = a.mcp_items || [];
  const skillItems = [...(a.skill_items || [])].sort((x, y) =>
    Number(x.scope === 'builtin') - Number(y.scope === 'builtin')
    || Number(y.enabled) - Number(x.enabled)
    || Number(y.status === 'blocked') - Number(x.status === 'blocked'));
  const shownSkills = skillItems.slice(0, 8);
  const shownMcps = mcpItems.slice(0, 10);
  const moreChip = (extra) => (onManage
    ? el('button', { class: 'tag tag-more', type: 'button', onclick: () => onManage(a) }, `+${fmt.int(extra)} more`)
    : el('span', { class: 'tag tag-more' }, `+${fmt.int(extra)} more`));
  return el('div', { class: 'agent-details-body' },
    (a.channels || []).length
      ? metaRow('Channels', null, a.channels.map((c) => el('span', { class: 'tag tag-channel' }, CHANNELS[c] || c)))
      : null,
    (a.models || []).length
      ? metaRow('Models', null, modelLabels(a).map((m) => el('span', { class: 'tag tag-model' }, m)))
      : null,
    mcpItems.length
      ? metaRow('MCP servers', ICONS.mcp, [
        shownMcps.map((m) => itemChip(m, 'mcp')),
        mcpItems.length > shownMcps.length ? moreChip(mcpItems.length - shownMcps.length) : null,
      ])
      : (a.mcp_servers || []).length
        ? metaRow('MCP servers', ICONS.mcp, a.mcp_servers.map((s) => el('span', { class: 'tag item-chip kind-mcp mono' }, s)))
        : null,
    skillItems.length
      ? metaRow('Skills', ICONS.skill, [
        shownSkills.map((s) => itemChip(s, 'skill')),
        skillItems.length > shownSkills.length ? moreChip(skillItems.length - shownSkills.length) : null,
      ])
      : a.skills
        ? metaRow('Skills', ICONS.skill, el('span', { class: 'tag item-chip kind-skill' }, `${fmt.int(a.skills)} add-on`))
        : null,
    findings.length ? el('div', { class: 'findings' }, findings.map((f) => {
      const [tone, glyph] = SEVERITY[f.severity] || SEVERITY.info;
      const row = (tag) => el(tag, { class: 'finding' }, statusIcon(tone, glyph), el('span', {}, f.title), f.detail ? el('span', { class: 'detail' }, f.detail) : null);
      const skill = findingSkill(f, skillItems);
      return skill?.poisoning?.length
        ? el('details', { class: 'finding-more' }, row('summary'), signalList(skill.poisoning), el('div', { class: 'mono small muted' }, skill.path))
        : row('div');
    })) : null,
    a.connect && (!a.hookable || ungoverned(a))
      ? el('div', { class: 'connect' }, a.hookable ? 'Connect it: ' : '', el('span', { class: a.hookable ? 'mono' : '' }, a.connect))
      : null,
    a.monitoring ? el('details', { class: 'more' }, el('summary', {}, 'How tamed watches it'), el('p', { class: 'small' }, a.monitoring)) : null);
}

function agentCard(a, showUser, rulesets, onManage, collapsible = false) {
  const body = agentDetailsBody(a, rulesets, onManage);
  const head = el('div', { class: 'agent-head' },
    el('div', { class: 'agent-id' },
      el('span', { class: 'name' }, a.name || agentName(a.agent)),
      el('span', { class: 'tag tag-class' }, classLabel(a.class, 'Agent')),
      showUser && a.user ? el('span', { class: 'where' }, `user ${a.user}`) : null,
      el('span', { class: 'where mono' }, a.path || ''),
      a.last_active_ms ? el('span', { class: 'where', title: fullTime(a.last_active_ms) }, `last used ${ago(a.last_active_ms)}`) : null),
    el('div', { class: 'agent-badges' },
      a.running ? el('span', { class: 'tag tag-running' }, el('i', { class: 'live-dot', 'aria-hidden': 'true' }), 'Running') : null,
      a.ruleset ? el('span', { class: 'tag tag-ruleset', title: 'Rule set' }, rulesetName(rulesets, a.ruleset)) : null,
      agentStatusPill(a.status), a.mode ? modePill(a.mode) : null, governancePill(a),
      onManage ? el('button', { class: 'btn sm btn-manage', type: 'button', onclick: () => onManage(a) }, iconSvg(ICONS.sliders), 'Manage') : null));
  if (!collapsible) return el('div', { class: 'agent' }, head, body);

  // Collapsed, a card says who the AI is, whether governance covers it, its worst problem and the one thing to do;
  // only what departs from the usual (approved, govern) gets a chip. The rest waits in the details.
  const counts = agentCounts(a);
  const top = (a.findings || []).filter((f) => f.id !== 'AG-NO-HOOK') // the state line already says the hook is missing
    .sort((x, y) => SEVERITY_RANK[x.severity] - SEVERITY_RANK[y.severity])[0];
  const [topTone, topGlyph] = top ? SEVERITY[top.severity] || SEVERITY.info : [];
  const detailsWrap = el('div', { class: 'agent-card-details', hidden: true },
    metaRow('Policy', null, [
      el('span', { class: 'tag tag-ruleset', title: 'Rule set' }, rulesetName(rulesets, a.ruleset)),
      agentStatusPill(a.status), a.mode ? modePill(a.mode) : null]),
    body);
  const hint = el('span', { class: 'expand-hint' }, iconSvg(ICONS.chevron, 13), el('span', {}, 'Details'));
  const cardNode = el('div', {
    class: 'agent is-collapsible',
    onclick: (e) => {
      if (isInteractiveClick(e)) return;
      const open = detailsWrap.hidden;
      detailsWrap.hidden = !open;
      cardNode.classList.toggle('is-expanded', open);
      hint.lastChild.textContent = open ? 'Hide details' : 'Details';
    },
  },
  el('div', { class: 'agent-id' },
    el('span', { class: 'name' }, a.name || agentName(a.agent)),
    el('span', { class: 'tag tag-class' }, classLabel(a.class, 'Agent'))),
  el('div', { class: 'agent-where' },
    showUser && a.user ? `user ${a.user} · ` : '',
    el('span', { class: 'mono' }, a.path || ''),
    a.last_active_ms ? el('span', { title: fullTime(a.last_active_ms) }, ` · last used ${ago(a.last_active_ms)}`) : null),
  el('div', { class: 'agent-state chips' },
    a.running ? el('span', { class: 'tag tag-running' }, el('i', { class: 'live-dot', 'aria-hidden': 'true' }), 'Running') : null,
    governancePill(a),
    a.status !== 'approved' ? agentStatusPill(a.status) : null,
    a.mode && a.mode !== 'govern' ? modePill(a.mode) : null),
  top ? el('div', { class: 'agent-problem' }, statusIcon(topTone, topGlyph), el('span', {}, top.title),
    counts.findings > 1 ? el('span', { class: 'muted' }, ` · ${fmt.int(counts.findings - 1)} more`) : null) : null,
  el('div', { class: 'agent-summary-counts' },
    el('span', { class: 'small muted' }, `${fmt.int(counts.mcp)} MCP · ${fmt.int(counts.skill)} ${counts.skill === 1 ? 'skill' : 'skills'}`
      + (counts.findings ? '' : ' · no findings')),
    el('span', { class: 'spacer' }),
    onManage ? el('button', { class: 'btn sm btn-manage', type: 'button', onclick: () => onManage(a) }, iconSvg(ICONS.sliders), 'Manage') : null,
    hint),
  detailsWrap);
  return cardNode;
}

function agentListRow(a, showUser, rulesets, onManage) {
  const counts = agentCounts(a);
  const details = el('div', { class: 'agent-list-details', hidden: true },
    el('div', { class: 'agent-list-meta' },
      showUser && a.user ? el('span', { class: 'where' }, `user ${a.user}`) : null,
      a.path ? el('span', { class: 'where mono' }, a.path) : null,
      a.last_active_ms ? el('span', { class: 'where', title: fullTime(a.last_active_ms) }, `last used ${ago(a.last_active_ms)}`) : null),
    agentDetailsBody(a, rulesets, onManage));
  const item = el('div', { class: 'agent-list-item' });
  const summary = el('div', {
    class: 'agent-list-summary',
    tabindex: '0',
    role: 'button',
    'aria-expanded': 'false',
    onclick: (e) => {
      if (isInteractiveClick(e)) return;
      const open = details.hidden;
      details.hidden = !open;
      item.classList.toggle('is-open', open);
      summary.setAttribute('aria-expanded', String(open));
    },
    onkeydown: (e) => {
      if (e.target !== summary) return;
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); summary.click(); }
    },
  },
  el('span', { class: 'expand-chevron' }, iconSvg(ICONS.chevron, 14)),
  el('span', { class: 'name' }, a.name || agentName(a.agent)),
  el('span', { class: 'tag tag-class' }, classLabel(a.class, 'Agent')),
  a.running ? el('span', { class: 'tag tag-running' }, el('i', { class: 'live-dot', 'aria-hidden': 'true' }), 'Running') : null,
  agentStatusPill(a.status),
  a.mode ? modePill(a.mode) : null,
  governancePill(a),
  el('span', { class: 'tag' }, `${fmt.int(counts.mcp)} MCP`),
  el('span', { class: 'tag' }, `${fmt.int(counts.skill)} skills`),
  counts.findings ? el('span', { class: 'tag' }, `${fmt.int(counts.findings)} findings`) : null,
  el('span', { class: 'spacer' }),
  onManage ? el('button', { class: 'btn sm btn-manage', type: 'button', onclick: () => onManage(a) }, iconSvg(ICONS.sliders), 'Manage') : null);
  item.append(summary, details);
  return item;
}

const AGENT_SORTS = [
  { id: 'last_used', label: 'Last used', defaultDir: 'desc' },
  { id: 'risk', label: 'Risk', defaultDir: 'desc' },
  { id: 'name', label: 'Name', defaultDir: 'asc' },
  { id: 'findings', label: 'Findings', defaultDir: 'desc' },
  { id: 'status', label: 'Policy status', defaultDir: 'desc' },
  { id: 'type', label: 'Type', defaultDir: 'asc' },
];
const agentCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
const AGENT_STATUS_RANK = { blocked: 3, restricted: 2, approved: 1 };
const agentNodeData = new WeakMap();

const agentDisplayLabel = (a) => a.name || agentName(a.agent);

function compareAgentLastUsed(a, b, dir = 'desc') {
  const hasA = Boolean(a.running || a.last_active_ms);
  const hasB = Boolean(b.running || b.last_active_ms);
  if (hasA !== hasB) return hasA ? -1 : 1; // agents without recorded activity always sort last
  if (!hasA) return 0;
  const factor = dir === 'asc' ? 1 : -1;
  if (Boolean(a.running) !== Boolean(b.running)) return factor * (a.running ? 1 : -1);
  return factor * ((a.last_active_ms || 0) - (b.last_active_ms || 0));
}

function compareAgents(a, b, by = 'last_used', dir) {
  const opt = AGENT_SORTS.find((s) => s.id === by) || AGENT_SORTS[0];
  const direction = dir === 'asc' || dir === 'desc' ? dir : opt.defaultDir;
  const factor = direction === 'asc' ? 1 : -1;
  let cmp = 0;
  if (opt.id === 'last_used') {
    cmp = compareAgentLastUsed(a, b, direction);
  } else if (opt.id === 'risk') {
    cmp = factor * (agentRisk(a) - agentRisk(b));
  } else if (opt.id === 'name') {
    cmp = factor * agentCollator.compare(agentDisplayLabel(a), agentDisplayLabel(b));
  } else if (opt.id === 'findings') {
    cmp = factor * ((a.findings || []).length - (b.findings || []).length);
  } else if (opt.id === 'status') {
    const ra = AGENT_STATUS_RANK[a.status] || 0;
    const rb = AGENT_STATUS_RANK[b.status] || 0;
    cmp = (ra > 0) !== (rb > 0) ? (ra > 0 ? -1 : 1) : factor * (ra - rb);
  } else if (opt.id === 'type') {
    cmp = factor * agentCollator.compare(CLASSES[a.class] || a.class || 'Agent', CLASSES[b.class] || b.class || 'Agent');
  }
  if (cmp !== 0) return cmp;
  if (opt.id !== 'last_used') {
    const recent = compareAgentLastUsed(a, b, 'desc');
    if (recent !== 0) return recent;
  }
  return (agentRisk(b) - agentRisk(a))
    || agentCollator.compare(agentDisplayLabel(a), agentDisplayLabel(b))
    || agentCollator.compare(a.path || '', b.path || '');
}

function sortAgents(agents, by = 'last_used', dir) {
  return [...(agents || [])].sort((a, b) => compareAgents(a, b, by, dir));
}

function reorderNodes(container, orderedNodes) {
  const move = Object.hasOwn(Element.prototype, 'moveBefore')
    ? (node) => container.moveBefore(node, null)
    : (node) => container.append(node);
  for (const node of orderedNodes) move(node);
}

function reorderWithTransition(scopeEl, container, orderedNodes) {
  const update = () => reorderNodes(container, orderedNodes);
  if (orderedNodes.length > 200) return update();
  if (scopeEl && typeof scopeEl.startViewTransition === 'function') {
    scopeEl.startViewTransition(update);
  } else if (typeof document.startViewTransition === 'function') {
    document.startViewTransition(update);
  } else {
    update();
  }
}

function agentTableView(agents, showUser, rulesets, onManage, sortOpts = null) {
  const cols = [
    { label: 'AI', sort: 'name' },
    { label: 'Type & path', sort: 'type' },
    { label: 'Status', sort: 'status' },
    { label: 'Level' },
    { label: 'Governance' },
    { label: 'MCP & skills' },
    { label: 'Findings', sort: 'findings' },
    { label: 'Last used', sort: 'last_used' },
    { label: '' },
  ];
  const rows = [];
  for (const a of agents) {
    const counts = agentCounts(a);
    const detailRow = el('tr', { class: 'detail-row', hidden: true },
      el('td', { colspan: cols.length }, agentDetailsBody(a, rulesets, onManage)));
    const mainRow = el('tr', {
      class: 'clickable clickable-row',
      tabindex: '0',
      'aria-expanded': 'false',
      onclick: (e) => {
        if (isInteractiveClick(e)) return;
        const open = detailRow.hidden;
        detailRow.hidden = !open;
        mainRow.classList.toggle('is-open', open);
        mainRow.setAttribute('aria-expanded', String(open));
      },
      onkeydown: (e) => {
        if (e.target !== mainRow) return;
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); mainRow.click(); }
      },
    },
    el('td', { class: 'nowrap' },
      el('div', { class: 'item-row-head' },
        el('span', { class: 'expand-chevron' }, iconSvg(ICONS.chevron, 13)),
        el('span', { class: 'name' }, a.name || agentName(a.agent)),
        a.running ? el('span', { class: 'tag tag-running' }, el('i', { class: 'live-dot', 'aria-hidden': 'true' }), 'Running') : null)),
    el('td', {},
      el('div', { class: 'small' }, classLabel(a.class, 'Agent'), showUser && a.user ? ` · user ${a.user}` : ''),
      a.path ? el('div', { class: 'second mono' }, a.path) : null),
    el('td', {}, agentStatusPill(a.status)),
    el('td', {}, a.mode ? modePill(a.mode) : el('span', { class: 'muted' }, '—')),
    el('td', {}, governancePill(a)),
    el('td', { class: 'nowrap' }, `${fmt.int(counts.mcp)} MCP · ${fmt.int(counts.skill)} skills`),
    el('td', { class: 'nowrap' }, counts.findings ? `${fmt.int(counts.findings)} ${counts.findings === 1 ? 'finding' : 'findings'}` : el('span', { class: 'muted' }, 'None')),
    el('td', { class: 'nowrap' },
      a.last_active_ms
        ? el('span', { title: fullTime(a.last_active_ms) }, ago(a.last_active_ms))
        : a.running
          ? el('span', { class: 'muted' }, 'Now')
          : el('span', { class: 'muted' }, '—')),
    el('td', { class: 'nowrap' },
      onManage ? el('button', { class: 'btn sm btn-manage', type: 'button', onclick: () => onManage(a) }, iconSvg(ICONS.sliders), 'Manage') : null));
    agentNodeData.set(mainRow, { agent: a, detailRow });
    rows.push(mainRow, detailRow);
  }
  const headCells = cols.map((col) => {
    if (!col.sort || !sortOpts?.onSort) return el('th', { scope: 'col' }, col.label);
    const active = sortOpts.by === col.sort;
    return el('th', {
      scope: 'col',
      'data-sort': col.sort,
      'aria-sort': active ? (sortOpts.dir === 'asc' ? 'ascending' : 'descending') : null,
    }, el('button', {
      type: 'button',
      class: 'th-sort',
      onclick: () => sortOpts.onSort(col.sort),
    }, col.label, iconSvg(ICONS.arrowDown, 12, 'sort-icon')));
  });
  return el('div', { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': 'AI agents table' },
    el('table', { class: 'tbl wide sortable-agents' },
      el('caption', { class: 'visually-hidden' }, 'AI agents on this device'),
      el('thead', {}, el('tr', {}, headCells)),
      el('tbody', {}, rows)));
}

function renderAgentCollection(agents, mode, showUser, rulesets, onManage, sortOpts = null) {
  if (mode === 'table') return agentTableView(agents, showUser, rulesets, onManage, sortOpts);
  if (mode === 'list') {
    return el('div', { class: 'agent-list-view' }, agents.map((a) => {
      const node = agentListRow(a, showUser, rulesets, onManage);
      agentNodeData.set(node, a);
      return node;
    }));
  }
  return el('div', { class: 'agent-card-grid' }, agents.map((a) => {
    const node = agentCard(a, showUser, rulesets, onManage, true);
    agentNodeData.set(node, a);
    return node;
  }));
}

function sortAgentCollectionInPlace(box, by, dir) {
  if (!box) return 0;
  const grid = box.querySelector('.agent-card-grid');
  if (grid) {
    const items = [...grid.children].filter((n) => agentNodeData.has(n));
    items.sort((x, y) => compareAgents(agentNodeData.get(x), agentNodeData.get(y), by, dir));
    reorderWithTransition(grid, grid, items);
    return items.length;
  }
  const list = box.querySelector('.agent-list-view');
  if (list) {
    const items = [...list.children].filter((n) => agentNodeData.has(n));
    items.sort((x, y) => compareAgents(agentNodeData.get(x), agentNodeData.get(y), by, dir));
    reorderWithTransition(list, list, items);
    return items.length;
  }
  const table = box.querySelector('table.sortable-agents');
  if (table && table.tBodies[0]) {
    const tbody = table.tBodies[0];
    for (const th of table.tHead.rows[0].cells) {
      if (th.dataset.sort === by) th.setAttribute('aria-sort', dir === 'asc' ? 'ascending' : 'descending');
      else th.removeAttribute('aria-sort');
    }
    const mainRows = [...tbody.rows].filter((r) => agentNodeData.has(r));
    mainRows.sort((x, y) => compareAgents(agentNodeData.get(x).agent, agentNodeData.get(y).agent, by, dir));
    const orderedRows = mainRows.flatMap((r) => [r, agentNodeData.get(r).detailRow]);
    reorderWithTransition(table, tbody, orderedRows);
    return mainRows.length;
  }
  return 0;
}

function splitRule(rule) {
  const i = rule.indexOf(':');
  return i > 0 ? [rule.slice(0, i), rule.slice(i + 1).trim()] : [rule, ''];
}

function ruleCell(rules = []) {
  if (!rules.length) return el('span', { class: 'muted' }, '—');
  const [id, desc] = splitRule(rules[0]);
  return el('div', {},
    el('div', { class: 'rule-id' }, id, rules.length > 1 ? el('span', { class: 'muted' }, ` +${rules.length - 1}`) : null),
    desc ? el('div', { class: 'rule-desc' }, desc) : null);
}

/** Stat tile; `tone` (info, good, warning, serious, critical) tints it when its number carries that state. */
function tile(label, value, sub, extra, tone) {
  return el('div', { class: tone ? `tile tone-${tone}` : 'tile' },
    el('div', { class: 'label' }, label),
    el('div', { class: `value${typeof value === 'string' && !/^[\d.,%\s/rR]+$/.test(value) ? ' text' : ''}` }, value),
    extra || null,
    sub ? el('div', { class: 'sub' }, sub) : null);
}

/** A tone only when there is something to count: a zero is never red. */
const toneIf = (n, tone) => (n ? tone : null);

/** An AI's kind, with its category dot. */
const classLabel = (cls, fallback = 'AI') => el('span', { class: `cls cls-${CLASSES[cls] ? cls : 'other'}` }, CLASSES[cls] || fallback);

/** Segmented control. `options` = [[value, label, count?]]. */
function segmented(label, options, current, onChange) {
  return el('div', { class: 'seg', role: 'group', 'aria-label': label },
    options.map(([value, text, count]) => el('button', {
      type: 'button', 'aria-pressed': String(value === current), onclick: () => onChange(value),
    }, text, count == null ? null : el('span', { class: 'count' }, fmt.int(count)))));
}

function emptyState(title, text) {
  return el('div', { class: 'empty' }, el('strong', {}, title), text);
}

/** Right-hand detail panel; Escape or the backdrop closes it and focus returns to the opener. */
const drawer = (() => {
  let opener = null;
  const backdrop = el('div', { class: 'backdrop', hidden: true, onclick: () => close() });
  const panel = el('aside', { class: 'drawer', hidden: true, role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'drawer-title' });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !panel.hidden) close(); });
  const mount = () => document.body.append(backdrop, panel);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount);
  else mount();
  function open(title, ...sections) {
    opener = document.activeElement;
    const closeBtn = el('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close details', onclick: () => close() }, '×');
    fill(panel, el('div', { class: 'drawer-head' }, el('h2', { id: 'drawer-title' }, title), closeBtn), sections);
    backdrop.hidden = panel.hidden = false;
    closeBtn.focus();
  }
  function close() {
    backdrop.hidden = panel.hidden = true;
    if (opener && opener.focus) opener.focus();
  }
  return { open, close };
})();

function section(title, ...kids) {
  return el('section', {}, el('h3', {}, title), kids);
}

function kv(pairs) {
  return el('dl', { class: 'kv' }, pairs.filter(([, v]) => v != null && v !== '').map(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]));
}

/** Table rows that open details on click, Enter or Space. */
function clickableRow(cells, onOpen, label) {
  return el('tr', {
    class: 'clickable', tabindex: '0', 'aria-label': label,
    onclick: onOpen,
    onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onOpen(); } },
  }, cells);
}

// ---------------------------------------------------------------- cards and charts (both UIs)

function card(title, description, ...body) {
  return el('section', { class: 'card' },
    el('div', { class: 'card-head' }, el('div', {}, el('h2', {}, title), description ? el('p', {}, description) : null)),
    body);
}

/**
 * Stacked columns per time bucket, Blocked at the baseline, then Needs approval, then Allowed, for `records` read
 * with `at(record)` (milliseconds) and `effect(record)`, over `span` milliseconds up to now (Infinity: since the
 * first record). `asTable` shows the numbers instead. Returns a one-line summary for the chart's subtitle.
 */
function drawTimeline(box, records, { at, effect, span: span0, asTable }) {
  const now = Date.now();
  const first = records.reduce((m, r) => Math.min(m, at(r)), now);
  const span = Number.isFinite(span0) ? span0 : Math.max(3600e3, now - first);
  const STEPS = [60e3, 120e3, 300e3, 600e3, 900e3, 1800e3, 3600e3, 7200e3, 10800e3, 21600e3, 43200e3, 86400e3, 7 * 86400e3];
  const step = STEPS.find((s) => span / s <= 48) || STEPS[STEPS.length - 1];
  const n = Math.max(1, Math.ceil(span / step));
  const end = Math.ceil(now / step) * step;
  const start = end - n * step;
  const buckets = Array.from({ length: n }, (_, i) => ({ t: start + i * step, deny: 0, ask: 0, allow: 0 }));
  for (const r of records) {
    const i = Math.floor((at(r) - start) / step);
    const e = effect(r);
    if (i >= 0 && i < n && e in buckets[i]) buckets[i][e] += 1;
  }
  const label = (t) => (step >= 86400e3
    ? new Date(t).toLocaleDateString([], { month: 'short', day: 'numeric' })
    : span > 86400e3
      ? new Date(t).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' })
      : new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
  const sub = `${fmt.int(records.length)} decisions, ${step >= 3600e3 ? `${step / 3600e3} h` : `${step / 60e3} min`} per column`;

  if (asTable) {
    const rows = buckets.filter((b) => b.deny + b.ask + b.allow);
    fill(box, rows.length
      ? el('div', { class: 'table-wrap' }, el('table', { class: 'tbl' },
        el('thead', {}, el('tr', {}, ['Period starting', 'Blocked', 'Needs approval', 'Allowed', 'Total'].map((h, i) => el('th', { scope: 'col', class: i ? 'num' : null }, h)))),
        el('tbody', {}, rows.map((b) => el('tr', {},
          el('td', { class: 'time' }, label(b.t)),
          [b.deny, b.ask, b.allow, b.deny + b.ask + b.allow].map((v) => el('td', { class: 'num' }, fmt.int(v))))))))
      : emptyState('No decisions in this range', 'Pick a longer range, or wait for AI agents to act.'));
    return sub;
  }

  const W = Math.max(280, box.clientWidth || 600);
  const H = 220;
  const pad = { l: 36, r: 6, t: 10, b: 26 };
  const plotW = W - pad.l - pad.r;
  const plotH = H - pad.t - pad.b;
  const slot = plotW / n;
  const barW = Math.min(24, Math.max(2, slot * 0.66));
  const peak = buckets.reduce((m, b) => Math.max(m, b.deny + b.ask + b.allow), 0);
  const yMax = niceMax(peak);
  const y = (v) => pad.t + plotH - (v / yMax) * plotH;
  const ticks = yMax <= 4 ? Array.from({ length: yMax + 1 }, (_, i) => i) : [0, yMax / 2, yMax];

  const tip = el('div', { class: 'tooltip', hidden: true, role: 'status' });
  const chart = svg('svg', { viewBox: `0 0 ${W} ${H}`, height: H, role: 'img', 'aria-label': `Decisions over time: ${records.length} decisions; use the table view for exact values` });
  for (const t of ticks) {
    chart.append(svg('line', { class: t ? 'gridline' : 'baseline', x1: pad.l, x2: W - pad.r, y1: Math.round(y(t)) + 0.5, y2: Math.round(y(t)) + 0.5 }));
    chart.append(svg('text', { class: 'tick', x: pad.l - 8, y: y(t), 'text-anchor': 'end', 'dominant-baseline': 'middle' }, fmt.big(t)));
  }
  const every = Math.ceil(n / Math.max(2, Math.floor(plotW / 90)));
  buckets.forEach((b, i) => {
    const x = pad.l + i * slot + (slot - barW) / 2;
    const col = svg('g', { class: 'col' });
    let cum = 0;
    const parts = [['deny', b.deny], ['ask', b.ask], ['allow', b.allow]].filter(([, v]) => v > 0);
    parts.forEach(([key, v], j) => {
      const top = y(cum + v);
      const bottom = y(cum) - (j ? 2 : 0); // 2px surface gap between stacked segments
      cum += v;
      col.append(svg('path', { class: `seg-${key}`, d: columnPath(x, top, barW, Math.max(1, bottom - top), j === parts.length - 1 ? 4 : 0) }));
    });
    chart.append(col);
    if (i % every === 0) {
      chart.append(svg('text', { class: 'tick', x: pad.l + i * slot + slot / 2, y: H - 8, 'text-anchor': 'middle' }, label(b.t)));
    }
    const total = b.deny + b.ask + b.allow;
    const hit = svg('rect', {
      class: 'hit', x: pad.l + i * slot, y: pad.t, width: slot, height: plotH, tabindex: total ? 0 : null,
      'aria-label': `${label(b.t)}: ${b.deny} blocked, ${b.ask} need approval, ${b.allow} allowed`,
    });
    const show = () => {
      box.classList.add('hovering');
      col.classList.add('on');
      fill(tip,
        el('div', { class: 'when' }, `${label(b.t)} – ${label(b.t + step)}`),
        [['deny', 'Blocked', b.deny], ['ask', 'Needs approval', b.ask], ['allow', 'Allowed', b.allow]].map(([k, name, v]) =>
          el('div', { class: 'line' }, el('i', { class: `key ${k}`, 'aria-hidden': 'true' }), el('b', {}, fmt.int(v)), el('span', { class: 'muted' }, name))),
        el('div', { class: 'total' }, `${fmt.int(total)} total`));
      tip.hidden = false;
      const cx = ((pad.l + (i + 0.5) * slot) / W) * box.clientWidth;
      tip.style.left = `${cx + 190 > box.clientWidth ? Math.max(0, cx - 190) : cx + 12}px`;
      tip.style.top = `${pad.t}px`;
    };
    const hide = () => {
      box.classList.remove('hovering');
      col.classList.remove('on');
      tip.hidden = true;
    };
    hit.addEventListener('pointerenter', show);
    hit.addEventListener('focus', show);
    hit.addEventListener('pointerleave', hide);
    hit.addEventListener('blur', hide);
    chart.append(hit);
  });
  fill(box, chart, tip);
  return sub;
}

/** Smallest clean, even axis maximum >= v (even, so the midpoint tick is a whole number). */
function niceMax(v) {
  if (v <= 4) return Math.max(1, v);
  const mag = 10 ** Math.floor(Math.log10(v));
  return [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].map((m) => Math.round(m * mag)).find((m) => m >= v && m % 2 === 0);
}

/** Column with a 4px rounded data end on top and a square end at the baseline. */
function columnPath(x, top, w, h, r) {
  const rr = Math.min(r, w / 2, h);
  if (rr <= 0) return `M${x},${top}h${w}v${h}h${-w}Z`;
  return `M${x},${top + h}V${top + rr}Q${x},${top} ${x + rr},${top}H${x + w - rr}Q${x + w},${top} ${x + w},${top + rr}V${top + h}Z`;
}

// ---------------------------------------------------------------- app preferences (both UIs; kept by their server)

/** What each preference means: see `clean_prefs` in ui.rs, which keeps only these keys and values. */
const PREF_DEFAULTS = { theme: 'system', refresh: 2, times: 'relative', density: 'comfortable', rows: 200, start: '', settings_view: 'list' };
let prefs = { ...PREF_DEFAULTS };

/** Applies preferences to the page: the theme (System follows the computer's appearance) and the density. */
function applyPrefs(p) {
  prefs = { ...PREF_DEFAULTS, ...(p || {}) };
  if (prefs.theme === 'system') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = prefs.theme;
  document.body.classList.toggle('compact', prefs.density === 'compact');
}

/** A time the way the person prefers it: relative ("3 min ago") or the date and time. */
const when = (ms) => (ms && prefs.times === 'absolute' ? fullTime(ms) : ago(ms));

/** A segmented control for one preference. */
function prefSeg(key, label, options, save) {
  return el('div', { class: 'seg', role: 'group', 'aria-label': label }, options.map(([value, text]) => el('button', {
    type: 'button', 'aria-pressed': String(prefs[key] === value), onclick: () => save({ ...prefs, [key]: value }),
  }, text)));
}

function prefSelect(key, label, options, save) {
  const s = el('select', { class: 'input', 'aria-label': label, onchange: (e) => save({ ...prefs, [key]: typeof options[0][0] === 'number' ? Number(e.target.value) : e.target.value }) },
    options.map(([value, text]) => el('option', { value: String(value) }, text)));
  s.value = String(prefs[key]);
  return s;
}

/** The app's own settings, built from the current preferences; `views` are [id, label] for the opening view. */
function prefsForm(views, save) {
  return el('div', { class: 'form' },
    field('Theme', prefSeg('theme', 'Theme', [['system', 'System'], ['light', 'Light'], ['dark', 'Dark']], save), 'System follows your computer\'s light or dark appearance.'),
    field('Refresh', prefSelect('refresh', 'Refresh', [[2, 'Every 2 seconds'], [5, 'Every 5 seconds'], [15, 'Every 15 seconds'], [60, 'Every minute'], [0, 'Paused']], save),
      'How often the pages ask for new data. Paused: only when you select Refresh.'),
    field('Open on', prefSelect('start', 'Open on', [['', views[0][1]], ...views.slice(1)], save), 'The page shown when the app starts.'),
    field('Settings view', prefSeg('settings_view', 'Settings view', [['list', 'List'], ['card', 'Card'], ['grid', 'Grid']], save),
      'How the Settings page lays out its categories: sidebar list, full-width cards, or a multi-column grid.'),
    field('Times', prefSeg('times', 'Times', [['relative', 'Relative (3 min ago)'], ['absolute', 'Date and time']], save)),
    field('Density', prefSeg('density', 'Density', [['comfortable', 'Comfortable'], ['compact', 'Compact']], save), 'Compact fits more rows on the screen.'),
    field('Rows in tables', prefSelect('rows', 'Rows in tables', [[50, '50'], [200, '200'], [1000, '1,000']], save), 'Most rows a decision or evidence table shows.'));
}

// ---------------------------------------------------------------- reports (both UIs)

/** Horizontal bars, largest first: `rows` of {label, n, title?, tone?, glyph?}; `empty` when there are none. */
function ranked(rows, empty) {
  if (!rows.length) return empty;
  const max = Math.max(...rows.map((r) => r.n));
  return el('div', { class: 'ranked' }, rows.map((r) => el('div', { class: 'item' },
    el('div', { class: 'nowrap', style: { overflow: 'hidden', textOverflow: 'ellipsis' }, title: r.title || (typeof r.label === 'string' ? r.label : null) },
      r.tone ? [statusIcon(r.tone, r.glyph), ' '] : null, r.label),
    el('div', { class: 'track' },
      el('div', { class: r.tone ? `bar ${r.tone}` : 'bar', style: { width: `${Math.max(1, (88 * r.n) / max)}%` } }),
      el('span', { class: 'val' }, fmt.int(r.n))))));
}

/** [key, count] for `key(item)` (a value, or a list of them), largest first, at most `top`. */
function countBy(items, key, top = 8) {
  const counts = new Map();
  for (const item of items) for (const k of [key(item)].flat().filter((k) => k != null && k !== '')) counts.set(k, (counts.get(k) || 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1]).slice(0, top);
}

/** What a decision pointed at: a model, an MCP server's tool, a URL, a recipient. */
function targetOf(call = {}) {
  const t = call.tool || {};
  return t.kind === 'mcp' ? `${t.server || '?'} › ${t.name || '?'}` : t.target || null;
}

/** A small table: `head` labels (numeric columns end with '#') and `rows` of cells. */
/** Names in a table cell: the first two and a count of the rest, all of them on hover. Keeps a row one or two lines. */
function nameList(names, show = 2) {
  const all = [...names];
  return el('span', { title: all.join(', ') }, all.length > show ? `${all.slice(0, show).join(', ')} +${all.length - show} more` : all.join(', '));
}

function smallTable(head, rows, empty, label = 'Data table') {
  if (!rows.length) return empty;
  return el('div', { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': label }, el('table', { class: 'tbl' },
    el('thead', {}, el('tr', {}, head.map((h) => el('th', { scope: 'col', class: h.endsWith('#') ? 'num' : null }, h.replace(/#$/, ''))))),
    el('tbody', {}, rows.slice(0, prefs.rows).map((cells) => el('tr', {}, cells.map((c, i) => el('td', { class: head[i].endsWith('#') ? 'num' : null }, c)))))));
}

/**
 * Report cards over decisions `items` ({ts_ms, call, decision, mode, device?}): what the AI agents did by agent,
 * action, rule, target and origin, and what local models were asked. `fleet` adds devices and users.
 */
function decisionReports(items, fleet, deviceLabel = (d) => d) {
  const wide = (c) => { c.classList.add('card-wide'); return c; }; // a table card spans the whole row of ranked cards
  const none = (what) => emptyState(`No ${what} in this range`, 'Pick a longer range, or wait for AI agents to act.');
  const counted = (rows, label = (k) => k) => rows.map(([k, n]) => ({ label: label(k), n }));
  const rules = countBy(items, (r) => r.decision?.rules || []).map(([rule, n]) => {
    const [id, desc] = splitRule(rule);
    const deny = items.some((r) => r.decision?.effect === 'deny' && (r.decision.rules || []).includes(rule));
    const [tone, glyph] = deny ? ['critical', '✕'] : ['warning', '!'];
    return { label: [el('span', { class: 'rule-id' }, id), ' ', el('span', { class: 'rule-desc' }, desc)], title: rule, n, tone, glyph };
  });
  const models = new Map();
  for (const r of items.filter((r) => r.call?.tool?.kind === 'prompt' && r.call?.tool?.target)) {
    const m = models.get(r.call.tool.target) || { prompts: 0, blocked: 0, last: 0, agents: new Set() };
    m.prompts += 1;
    m.blocked += r.decision?.effect === 'deny' ? 1 : 0;
    m.last = Math.max(m.last, r.ts_ms || 0);
    m.agents.add(agentName(r.call.agent));
    models.set(r.call.tool.target, m);
  }
  return [
    card('By AI agent', 'Tool calls and prompts each AI made.', ranked(counted(countBy(items, (r) => r.call?.agent), agentName), none('decisions'))),
    card('By action', 'What kind of action was asked for.', ranked(counted(countBy(items, (r) => KINDS[r.call?.tool?.kind] || 'Tool call')), none('decisions'))),
    card('Rules that blocked or asked', 'Each rule, and how often it fired.', ranked(rules, emptyState('No rule fired', 'Every call in this range was allowed.'))),
    card('Top targets', 'Models, MCP tools, URLs and recipients the calls pointed at.', ranked(counted(countBy(items, (r) => targetOf(r.call))), none('targets'))),
    card('Where requests came from', 'This computer, a chat channel, a schedule, another computer.',
      ranked(counted(countBy(items, (r) => originNote(r.call?.origin) || 'This computer')), none('decisions'))),
    wide(card('Local models', 'Prompts per model (tame proxy ollama records them; never their text), and how many were blocked.',
      smallTable(['Model', 'Asked by', 'Prompts#', 'Blocked#', 'Last'],
        [...models].sort((a, b) => b[1].prompts - a[1].prompts).map(([model, m]) => [el('span', { class: 'mono' }, model), nameList(m.agents), fmt.int(m.prompts), fmt.int(m.blocked), when(m.last)]),
        emptyState('No model prompts in this range', 'Put Ollama behind tame proxy ollama (Settings, Connect) and its prompts are recorded per model.')))),
    fleet ? card('By device', 'Decisions per workstation.', ranked(counted(countBy(items, (r) => r.device), deviceLabel), none('decisions'))) : null,
    fleet ? card('By user', 'Decisions per account on each device.', ranked(counted(countBy(items, (r) => `${r.device}\u0000${r.call?.uid ?? '?'}`), (k) => {
      const [dev, uid] = k.split('\u0000');
      return `${deviceLabel(dev)} · uid ${uid}`;
    }), none('decisions'))) : null,
  ];
}

/**
 * Monitoring cards over the AI inventory `installs` (each with `device` in the fleet): governance coverage, the
 * findings, MCP servers and whether they are approved, when each AI was last used, and the models runtimes hold.
 */
function monitoringReports(installs, fleet, deviceLabel = (d) => d, opts = {}) {
  const none = emptyState('No AI found', 'Nothing from the agent catalog is installed here.');
  const coverage = [
    ['Governed', installs.filter((a) => a.hookable && a.hooked).length, 'good', '✓'],
    ['Hook not connected', installs.filter(ungoverned).length, 'critical', '✕'],
    ['Monitor level, no hook needed', installs.filter((a) => a.hookable && !a.hooked && a.mode === 'monitor').length, 'info', '–'],
    ['Watched, no hook', installs.filter((a) => !a.hookable && a.monitoring).length, 'info', '◉'],
    ['OS controls only', installs.filter((a) => !a.hookable && !a.monitoring).length, 'warning', '!'],
  ].filter(([, n]) => n).map(([label, n, tone, glyph]) => ({ label, n, tone, glyph }));
  const findings = new Map();
  for (const a of installs) for (const f of a.findings || []) {
    const e = findings.get(f.id) || { ...f, n: 0 };
    e.n += 1;
    findings.set(f.id, e);
  }
  const servers = new Map();
  const skills = new Map();
  for (const a of installs) {
    const aiLabel = a.name || agentName(a.agent);
    for (const s of a.mcp_servers || []) {
      const e = servers.get(s) || { ais: new Set(), agentIds: new Set(), devices: new Set(), unapproved: false, blocked: false, ask: false };
      e.ais.add(aiLabel);
      if (a.agent) e.agentIds.add(a.agent);
      if (a.device) e.devices.add(a.device);
      e.unapproved ||= (a.mcp_unapproved || []).includes(s);
      const item = (a.mcp_items || []).find((m) => m.name === s);
      if (item?.status === 'blocked') e.blocked = true;
      if (item?.status === 'ask') e.ask = true;
      servers.set(s, e);
    }
    for (const sk of a.skill_items || []) {
      if (sk.scope === 'builtin' || !sk.enabled) continue;
      const e = skills.get(sk.name) || { ais: new Set(), agentIds: new Set(), devices: new Set(), status: 'unreviewed' };
      e.ais.add(aiLabel);
      if (a.agent) e.agentIds.add(a.agent);
      if (a.device) e.devices.add(a.device);
      if (sk.status === 'blocked') e.status = 'blocked';
      else if (sk.status === 'monitored' && e.status !== 'blocked') e.status = 'monitored';
      else if (sk.status === 'approved' && !['blocked', 'monitored'].includes(e.status)) e.status = 'approved';
      skills.set(sk.name, e);
    }
  }
  const used = installs.filter((a) => a.last_active_ms || a.running).sort((a, b) => (b.last_active_ms || 0) - (a.last_active_ms || 0));
  const runtimes = installs.filter((a) => (a.models || []).length);
  const devCell = (id) => {
    const label = deviceLabel(id);
    return label && label !== id ? el('span', { title: `Device ID: ${id}` }, label) : label;
  };
  return [
    card('Governance coverage', 'How each installed AI is governed.', ranked(coverage, none)),
    card('Findings', 'Risky settings and exposures, by how many installs have each.',
      ranked([...findings.values()].sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || b.n - a.n)
        .map((f) => ({ label: f.title, title: `${f.id}: ${f.detail || f.title}`, n: f.n, tone: (SEVERITY[f.severity] || SEVERITY.info)[0], glyph: (SEVERITY[f.severity] || SEVERITY.info)[1] })),
      emptyState('No findings', 'No risky setting or exposure was found.'))),
    card('MCP servers', 'Servers the AIs are configured to call, and whether your organization approved them.',
      smallTable(['Server', 'Used by', ...(fleet ? ['Devices#'] : []), 'Approved'],
        [...servers].sort((a, b) => Number(b[1].blocked) - Number(a[1].blocked) || Number(b[1].unapproved) - Number(a[1].unapproved) || a[0].localeCompare(b[0])).map(([s, e]) => {
          const st = e.blocked ? 'blocked' : e.unapproved ? 'unapproved' : e.ask ? 'ask' : 'approved';
          return [
            el('span', { class: 'mono' }, s), nameList(e.ais), ...(fleet ? [fmt.int(e.devices.size)] : []),
            opts.renderMcpStatus ? opts.renderMcpStatus(s, st, e) : itemStatusPill(st),
          ];
        }),
        emptyState('No MCP servers', 'None of the AIs found has MCP servers configured.'), 'MCP servers report')),
    card('Skills', 'Add-on skills installed across the AIs, and whether they are approved or blocked.',
      smallTable(['Skill', 'Used by', ...(fleet ? ['Devices#'] : []), 'Status'],
        [...skills].sort((a, b) => Number(b[1].status === 'blocked') - Number(a[1].status === 'blocked') || a[0].localeCompare(b[0])).map(([s, e]) => [
          el('span', {}, s), nameList(e.ais), ...(fleet ? [fmt.int(e.devices.size)] : []),
          opts.renderSkillStatus ? opts.renderSkillStatus(s, e.status, e) : itemStatusPill(e.status)]),
        emptyState('No add-on skills', 'None of the AIs found has add-on skills installed.'), 'Skills report')),
    card('Activity', 'When each AI was last used, from file dates, and whether it is running.',
      smallTable(['AI', ...(fleet ? ['Device'] : []), 'Last used', 'Running'],
        used.map((a) => [a.name || agentName(a.agent), ...(fleet ? [devCell(a.device)] : []), a.last_active_ms ? when(a.last_active_ms) : '—', a.running ? 'Yes' : '—']),
        emptyState('No activity seen', 'No AI here is running or has recent activity files.'), 'Activity report')),
    card('Local models', 'Models each runtime holds, and which are loaded now.',
      smallTable(['Runtime', ...(fleet ? ['Device'] : []), 'Models#', 'Running now'],
        runtimes.map((a) => [a.name || agentName(a.agent), ...(fleet ? [devCell(a.device)] : []), fmt.int(a.models.length), (a.running_models || []).join(', ') || '—']),
        emptyState('No local models', 'No model runtime with models was found.'), 'Local models report')),
  ];
}

// ---------------------------------------------------------------- plain-English summaries

const AGENT_SUMMARIES = {
  'claude-code': 'Terminal coding agent that reads files, edits code, runs shell commands, and calls MCP servers.',
  codex: 'OpenAI terminal coding agent that runs shell commands, edits files, and calls MCP servers.',
  'codex-ide': 'Editor extension running the Codex coding agent using the shared ~/.codex configuration.',
  cursor: 'AI code editor whose agent reads and edits workspaces, runs shell commands, and calls MCP servers.',
  windsurf: 'AI code editor whose Cascade agent edits code, runs commands, and invokes MCP servers.',
  gemini: 'Google terminal coding agent that reads files, executes tools, and calls MCP servers.',
  'gemini-code-assist': 'IDE coding assistant built on Gemini CLI that completes code and runs agent tools.',
  copilot: 'GitHub terminal coding agent that runs shell commands, edits files, and calls MCP servers.',
  'github-copilot': 'VS Code editor extension whose agent mode edits code, runs terminal commands, and calls MCP servers.',
  antigravity: 'Google Antigravity agentic IDE and CLI that edits code, runs tools, and uses plugins and MCP servers.',
  opencode: 'Terminal coding agent that executes shell commands, edits files, and calls MCP tools.',
  aider: 'Terminal pair-programming tool that edits repositories, commits to git, and suggests shell commands.',
  amp: 'Sourcegraph coding agent that runs commands, edits code, and connects to MCP servers.',
  'qwen-code': 'Terminal coding agent forked from Gemini CLI that runs commands and edits files.',
  crush: 'Terminal coding agent that edits files, runs allowed shell tools, and connects to MCP servers.',
  'factory-droid': 'Factory coding agent that runs commands and edits repositories according to its autonomy level.',
  augment: 'Augment Code editor and CLI agent that indexes repositories, edits files, and runs commands.',
  kiro: 'IDE and CLI coding agent that runs tools and MCP servers with workspace rules.',
  'amazon-q': 'AWS coding assistant in the terminal and editor that runs commands and edits files.',
  cline: 'Editor agent extension that edits files, runs terminal commands, drives a browser, and calls MCP tools.',
  'roo-code': 'Cline-based editor agent that runs commands and edits files across configurable modes.',
  'kilo-code': 'Editor coding agent built from Roo Code and Cline with tool execution and MCP support.',
  continue: 'Open-source editor extension whose agent mode calls local or cloud models and MCP servers.',
  cody: 'Sourcegraph enterprise coding assistant that answers questions and edits code in the editor.',
  tabnine: 'AI code-completion and chat extension running via cloud, self-hosted, or local models.',
  codeium: 'Windsurf IDE plugin providing code completions and Cascade agent features.',
  trae: 'AI code editor whose agents run commands, edit workspaces, and call MCP servers.',
  warp: 'AI-enabled terminal whose agents suggest and run shell commands.',
  openhands: 'Autonomous software agent that executes commands and edits code, typically inside a sandbox.',
  openclaw: 'Autonomous personal agent that executes tools, runs scheduled tasks, and receives chat-channel commands.',
  clawdbot: 'Legacy pre-2026 OpenClaw build blocked by policy due to unresolved security issues.',
  hermes: 'Autonomous agent that runs tools, schedules tasks, and responds across chat channels.',
  goose: 'Autonomous agent whose tools and capabilities come from MCP extensions and recipes.',
  'open-interpreter': 'Autonomous code-execution agent that writes and runs scripts directly on the computer.',
  'claude-desktop': 'Desktop AI assistant that chats, runs MCP servers and extensions, and can schedule tasks.',
  chatgpt: 'Desktop AI assistant that chats, inspects screenshots or connected app windows, and uses connectors.',
  'gemini-app': 'macOS desktop assistant that chats, inspects shared windows, and accesses connected folders.',
  'microsoft-copilot': 'Desktop AI assistant for chat, screen vision, and local file/app actions on Windows.',
  perplexity: 'Desktop research assistant that searches the web, works with files, and calls Mac MCP servers.',
  ollama: 'Local model runtime serving LLMs on port 11434 and optionally routing prompts to cloud models.',
  'lm-studio': 'Desktop local LLM runner exposing an OpenAI-compatible API server on port 1234.',
  jan: 'Desktop local LLM app serving an OpenAI-compatible API on port 1337.',
  gpt4all: 'Local LLM desktop runner with an optional OpenAI-compatible server on port 4891.',
  anythingllm: 'Desktop RAG and agent workspace that chats over documents and calls MCP servers.',
  huggingface: 'Local Hugging Face model cache storing weights downloaded by Python ML libraries.',
  'chatgpt-atlas': 'Agentic web browser that navigates, clicks, and fills forms inside signed-in sites.',
  comet: 'Perplexity agentic browser that reads open tabs and takes actions in signed-in web apps.',
  dia: 'Agentic Chromium browser whose assistant reads open tabs and works across web pages.',
  'opera-neon': 'Opera agentic browser that automates browsing, form-filling, and multi-step web tasks.',
  'agenttame-desk': 'AgentTame Desk desktop app managing local AI policy enforcement and telemetry.',
};

const MCP_HINTS = {
  ccd_turn: 'Claude Code turn & plan coordination MCP server',
  github: 'GitHub repositories, issues, and pull requests MCP server',
  filesystem: 'Local filesystem read/write MCP server',
  git: 'Git repository inspection and commit MCP server',
  postgres: 'PostgreSQL database query MCP server',
  postgresql: 'PostgreSQL database query MCP server',
  sqlite: 'SQLite database query MCP server',
  mysql: 'MySQL database query MCP server',
  slack: 'Slack channels and messaging MCP server',
  linear: 'Linear issues and project tracking MCP server',
  notion: 'Notion pages and databases MCP server',
  jira: 'Jira issues and project workflows MCP server',
  confluence: 'Confluence wiki pages MCP server',
  figma: 'Figma design inspection and Code Connect MCP server',
  sentry: 'Sentry error tracking and diagnostics MCP server',
  datadog: 'Datadog metrics, logs, and monitoring MCP server',
  docker: 'Docker containers and images MCP server',
  kubernetes: 'Kubernetes cluster management MCP server',
  k8s: 'Kubernetes cluster management MCP server',
  fetch: 'HTTP web page and API fetch MCP server',
  playwright: 'Playwright browser automation MCP server',
  puppeteer: 'Puppeteer headless browser automation MCP server',
  'chrome-devtools': 'Chrome DevTools browser inspection and debugging MCP server',
  'brave-search': 'Brave web search MCP server',
  memory: 'Persistent knowledge-graph memory MCP server',
  'sequential-thinking': 'Structured step-by-step reasoning MCP server',
  context7: 'Library documentation lookup MCP server',
  'google-drive': 'Google Drive file access MCP server',
  gdrive: 'Google Drive file access MCP server',
  gdocs: 'Google Docs reading and editing MCP server',
  gsheets: 'Google Sheets reading and editing MCP server',
  gslides: 'Google Slides reading and editing MCP server',
  gmail: 'Gmail search and messaging MCP server',
  gcal: 'Google Calendar events MCP server',
  calendar: 'Calendar events and scheduling MCP server',
  stripe: 'Stripe payments and billing MCP server',
  supabase: 'Supabase database and auth MCP server',
  cloudflare: 'Cloudflare Workers and edge services MCP server',
  netlify: 'Netlify sites and deployments MCP server',
  firebase: 'Firebase project, Firestore, and hosting MCP server',
};

function sumClip(text, max = 80) {
  const clean = String(text || '').replace(/\s+/g, ' ').trim();
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

function sumEnd(text) {
  const s = String(text || '').trim();
  if (!s) return '';
  return /[.!?]$/.test(s) ? s : `${s}.`;
}

function sumBase(p) {
  const clean = String(p || '').replace(/\\/g, '/').replace(/\/+$/, '');
  const idx = clean.lastIndexOf('/');
  return idx >= 0 ? clean.slice(idx + 1) : clean;
}

function sumArgs(args) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return '';
  const pairs = [];
  for (const [k, v] of Object.entries(args)) {
    if (['prompt', 'thinking', 'answer'].includes(k)) continue;
    if (v == null || typeof v === 'object') continue;
    const s = String(v).replace(/\s+/g, ' ').trim();
    if (!s || s.length > 40) continue;
    pairs.push(`${k}: ${s}`);
    if (pairs.length >= 2) break;
  }
  return pairs.length ? `(${pairs.join(', ')})` : '';
}

function sumMcpHint(name) {
  const norm = String(name || '').trim().toLowerCase();
  if (!norm) return '';
  if (MCP_HINTS[norm]) return MCP_HINTS[norm];
  for (const t of norm.split(/[-_./:\s]+/).filter(Boolean)) {
    if (MCP_HINTS[t]) return MCP_HINTS[t];
  }
  return '';
}

function detectSkillInCall(record) {
  const rec = record?.body && !record?.call ? record.body : (record || {});
  const decision = rec?.decision || {};
  const call = rec?.call || {};
  for (const r of [...(decision.noted || []), ...(decision.rules || [])]) {
    const m = /WS-SKL-0[12]:.*?\bskill\s+([^\s,;]+)/i.exec(String(r));
    if (m?.[1]) return m[1];
  }
  for (const p of call.paths || []) {
    const m = /\/skills\/([^/]+)(?:\/|$)/.exec(String(p).replace(/\\/g, '/'));
    if (m?.[1]) return m[1];
  }
  if (call.tool?.name === 'Skill' && typeof call.args?.skill === 'string' && call.args.skill.trim()) {
    return call.args.skill.trim();
  }
  return '';
}

function summarizeRecord(record, ctx = {}) {
  const rec = record?.body && !record?.call ? record.body : (record || {});
  const call = rec?.call || {};
  const tool = call?.tool || {};
  const decision = rec?.decision || {};
  const rules = decision.rules || [];
  const noted = decision.noted || [];
  const waived = decision.waived || [];
  const kind = tool.kind || '';
  const who = ctx.agentLabel || agentName(call.agent);
  const folder = call.cwd ? sumBase(call.cwd) : '';
  const inFolder = folder && folder !== '~' ? ` in "${folder}"` : '';
  const origStr = originNote(call.origin);
  const orig = origStr ? `, triggered ${origStr}` : '';
  const skill = detectSkillInCall(rec);

  const targets = (paths, fallback) => {
    const list = (paths || []).map(sumBase).filter(Boolean);
    if (list.length === 1) return `"${list[0]}"`;
    if (list.length > 1) return `"${list[0]}" and ${list.length - 1} more file${list.length > 2 ? 's' : ''}`;
    return fallback ? `"${sumClip(fallback, 50)}"` : 'a file';
  };

  let headline = '';
  if ((!kind && !tool.name) || rules.some((r) => r.startsWith('WS-FAIL-02'))) {
    headline = 'Malformed or incomplete tool-call request was logged.';
  } else if (kind === 'mcp') {
    const args = sumArgs(call.args);
    headline = `${who} called MCP tool "${tool.name || 'unknown tool'}" on server "${tool.server || 'unknown server'}"${args ? ` ${args}` : ''}${inFolder}${orig}.`;
  } else if (kind === 'shell') {
    const cmd = sumClip(tool.command || '', 80);
    const set = new Set(call.command_classes || []);
    const intent = set.has('pipe_to_shell') ? 'tried to download and pipe code into a shell'
      : set.has('destructive_rm') ? 'ran a destructive delete or reset command'
        : set.has('persistence') ? 'modified startup or access persistence'
          : set.has('git_push') || /^git\s+push\b/i.test(cmd) ? 'pushed changes to a git remote'
            : set.has('network_egress') ? 'ran a network transfer command'
              : set.has('archive_staging') ? 'archived files'
                : 'ran shell command';
    headline = `${who} ${intent}${cmd ? `: "${cmd}"` : ''}${inFolder}${orig}.`;
  } else if (kind === 'read') {
    const verb = /grep|glob|search/i.test(tool.name || '') ? 'searched' : 'read';
    headline = skill
      ? `${who} ${verb} skill "${skill}"${ctx.skillDescription ? ` (${sumClip(ctx.skillDescription, 80)})` : ''}${inFolder}${orig}.`
      : `${who} ${verb} ${targets(call.paths, tool.target || tool.name)}${inFolder}${orig}.`;
  } else if (kind === 'write') {
    const verb = /^write$/i.test(tool.name || '') ? 'wrote' : 'edited';
    headline = skill
      ? `${who} ${verb} skill "${skill}"${ctx.skillDescription ? ` (${sumClip(ctx.skillDescription, 80)})` : ''}${inFolder}${orig}.`
      : `${who} ${verb} ${targets(call.paths, tool.target || tool.name)}${inFolder}${orig}.`;
  } else if (kind === 'web') {
    headline = `${who} accessed web/browser target "${sumClip(tool.target || tool.name || 'a web page', 80)}"${inFolder}${orig}.`;
  } else if (kind === 'prompt') {
    const preview = typeof call.args?.prompt === 'string' ? `: "${sumClip(call.args.prompt, 70)}"` : '';
    headline = `${who} received a prompt${preview}${inFolder}${orig}.`;
  } else if (kind === 'answer') {
    headline = `${who} returned a model answer${tool.target ? ` from ${tool.target}` : ''}${orig}.`;
  } else if (kind === 'message') {
    headline = `${who} sent an outbound message${tool.target ? ` to ${sumClip(tool.target, 60)}` : ''}${orig}.`;
  } else if (kind === 'schedule') {
    const what = tool.name || tool.target;
    headline = `${who} created or updated a scheduled task${what ? ` (${sumClip(what, 50)})` : ''}${orig}.`;
  } else if (kind === 'delegate') {
    const what = tool.name || tool.target;
    headline = `${who} delegated work to a sub-agent${what ? ` (${sumClip(what, 50)})` : ''}${inFolder}${orig}.`;
  } else if (kind === 'memory') {
    const what = tool.name || tool.target;
    headline = `${who} read or updated memory${what ? ` (${sumClip(what, 50)})` : ''}${orig}.`;
  } else if (kind === 'control') {
    headline = `${who} attempted to modify its own configuration or governance controls${inFolder}${orig}.`;
  } else if (kind === 'secrets') {
    const what = tool.target || (call.paths || []).map(sumBase).filter(Boolean).join(', ');
    headline = `${who} accessed credentials or secrets${what ? ` (${sumClip(what, 60)})` : ''}${orig}.`;
  } else if (kind === 'session') {
    headline = `${who} started a new session${inFolder}${orig}.`;
  } else if (kind === 'model') {
    const model = tool.target || tool.name;
    headline = `${who} selected or changed model${model ? ` "${sumClip(model, 60)}"` : ''}${orig}.`;
  } else if (kind === 'system') {
    const what = tool.name || call.event || 'event';
    headline = `${who} recorded a system event (${what})${tool.target ? ` — ${sumClip(tool.target, 60)}` : ''}.`;
  } else if (skill) {
    headline = `${who} used skill "${skill}"${ctx.skillDescription ? ` (${sumClip(ctx.skillDescription, 80)})` : ''}${inFolder}${orig}.`;
  } else {
    const args = sumArgs(call.args);
    const target = tool.target ? ` on "${sumClip(tool.target, 50)}"` : '';
    headline = `${who} invoked tool "${tool.name || 'unknown'}"${target}${args ? ` ${args}` : ''}${inFolder}${orig}.`;
  }

  const effect = decision.effect || 'allow';
  let ruleSummary = '';
  if (rules.length) {
    const [id, desc] = splitRule(rules[0]);
    const first = desc ? `${id} (${desc})` : id;
    ruleSummary = rules.length > 1 ? `${first} +${rules.length - 1} more` : first;
  }
  const details = [];
  let tone = 'good';
  if (isAppHistory(call)) {
    details.push('Recorded from Ollama app history after it finished (not enforced in real time).');
    tone = 'neutral';
  } else if (rec.mode === 'observe' && (effect === 'deny' || effect === 'ask')) {
    const verb = effect === 'deny' ? 'Flagged by' : 'Would ask for approval under';
    details.push(`${ruleSummary ? `${verb} ${ruleSummary}` : `Policy would ${effect}`}, but no action was taken in Observe mode.`);
    tone = effect === 'deny' ? 'warning' : 'info';
  } else if (effect === 'deny') {
    details.push(ruleSummary ? `Blocked by ${ruleSummary}.` : 'Blocked by policy.');
    tone = 'critical';
  } else if (effect === 'ask') {
    details.push(ruleSummary ? `Paused for approval under ${ruleSummary}.` : 'Paused for approval.');
    tone = 'warning';
  } else if (waived.length) {
    details.push(`Allowed through by an exception (waived ${waived.join(', ')}).`);
  } else if (noted.length) {
    details.push(`Allowed; noted ${sumClip(noted.join('; '), 110)}.`);
    tone = 'info';
  } else {
    details.push('Allowed by policy.');
  }

  if (kind === 'mcp' && tool.server) {
    const mcpHint = ctx.mcpSummary || sumMcpHint(tool.server);
    if (mcpHint) details.push(`MCP server: ${sumEnd(mcpHint)}`);
  }
  if (call.honeytoken_hit) {
    details.push('Canary honeytoken triggered (WS-HNY-01).');
    tone = 'critical';
  }
  if ((call.session_chain || []).length) {
    details.push(`Toxic session chain: ${call.session_chain.join(', ')}.`);
    if (tone === 'good' || tone === 'info') tone = 'serious';
  }
  if ((call.dlp_hits || []).length) details.push(`DLP signals: ${call.dlp_hits.join(', ')}.`);
  if ((call.injection_flags || []).length) details.push(`Prompt injection markers: ${call.injection_flags.join(', ')}.`);
  if (call.monitor && typeof call.monitor.score === 'number') {
    details.push(`Monitor score ${call.monitor.score}/100${call.monitor.band ? ` (${call.monitor.band})` : ''}.`);
  }
  return { headline, detail: details.join(' '), tone };
}

function summarizeAgent(agentId, info = {}, spec = {}) {
  const name = info?.name || spec?.name || agentName(agentId);
  const cls = info?.class || spec?.class || '';
  const mon = String(info?.monitoring || spec?.monitoring || '').trim();
  const firstSentence = mon ? mon.split(/(?<=[.!?])\s+/)[0] : '';
  const noun = (CLASSES[cls] || 'configured AI tool').toLowerCase();
  const article = /^[aeiou]/i.test(noun) ? 'an' : 'a';
  const headline = AGENT_SUMMARIES[agentId] || firstSentence || `${name} is ${article} ${noun}.`;

  const hasInstall = info && ('hookable' in info || 'mcp_items' in info || 'skill_items' in info || 'running' in info);
  const findings = info?.findings || [];
  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const seriousCount = findings.filter((f) => f.severity === 'serious').length;
  const status = info?.status || spec?.status || '';
  const parts = [];
  if (hasInstall) {
    parts.push(info.running ? 'Currently running' : 'Installed (not currently running)');
    if (info.hooked) parts.push(info.mode === 'audit' ? 'hook connected in Audit mode (records without blocking)' : 'governed by pre-tool hook');
    else if (info.hookable && info.mode !== 'monitor') parts.push('pre-tool hook is not connected');
    else parts.push('monitored via config and OS controls');
    const mcpOn = (info.mcp_items || []).filter((m) => m.enabled !== false).length || (info.mcp_servers || []).length;
    const skOn = (info.skill_items || []).filter((s) => s.enabled !== false).length || Number(info.skills || 0);
    if (mcpOn || skOn) {
      const counts = [mcpOn ? `${mcpOn} MCP server${mcpOn === 1 ? '' : 's'}` : '', skOn ? `${skOn} skill${skOn === 1 ? '' : 's'}` : ''].filter(Boolean);
      parts.push(`using ${counts.join(' and ')}`);
    }
    if ((info.models || []).length) parts.push(`${info.models.length} local model${info.models.length === 1 ? '' : 's'}`);
    if (findings.length) parts.push(`${findings.length} finding${findings.length === 1 ? '' : 's'}${criticalCount ? ` (${criticalCount} critical)` : ''}`);
  } else {
    parts.push(status === 'approved' ? 'Approved by catalog policy' : status === 'blocked' ? 'Blocked by catalog policy' : 'Restricted by catalog policy');
    parts.push(spec?.hook_marker ? 'supports pre-tool governance hook' : 'monitored without a pre-tool hook');
  }

  let tone = 'info';
  if (status === 'blocked' || criticalCount > 0) tone = 'critical';
  else if (seriousCount > 0 || (hasInstall && info.hookable && !info.hooked && info.mode !== 'monitor')) tone = 'warning';
  else if (hasInstall ? (info.hooked && findings.length === 0) : status === 'approved') tone = 'good';
  return { headline, detail: sumEnd(parts.join('; ')), tone };
}

function summarizeMcp(item = {}) {
  const name = item.name || 'unknown';
  const rawDesc = String(item.description || '').trim();
  const usableDesc = rawDesc && !rawDesc.startsWith('Auto-approve:') && rawDesc !== 'Seen in tool calls' ? rawDesc : '';
  const hint = sumMcpHint(name);
  const transport = item.transport && item.transport !== 'policy' ? item.transport : '';
  const transportLabel = transport === 'http' ? 'Remote HTTP' : transport === 'stdio' ? 'Local stdio' : transport === 'plugin' ? 'Plugin' : transport === 'extension' ? 'Desktop extension' : transport;
  const target = String(item.target || '').trim();

  const headline = usableDesc ? sumEnd(sumClip(usableDesc, 140))
    : hint ? sumEnd(`${hint}${target ? ` (${sumClip(target, 70)})` : ''}`)
      : target ? `${transportLabel || 'Configured'} MCP server "${name}" running ${sumClip(target, 80)}.`
        : item.scope === 'seen' ? `MCP server "${name}" observed in tool calls (not found in scanned config files).`
          : item.scope === 'policy' ? `Policy rule for MCP server "${name}" (not currently installed on disk).`
            : `${transportLabel || 'Configured'} MCP server "${name}" extending agent tools.`;

  const auto = item.auto_approve || [];
  const status = item.status || 'unapproved';
  const details = [];
  let tone = 'info';
  if (status === 'approved') { details.push('Approved by policy.'); tone = 'good'; }
  else if (status === 'ask') { details.push('Set to ask for approval every time (WS-MCP-04).'); tone = 'info'; }
  else if (status === 'blocked') { details.push('Blocked by policy (WS-MCP-02).'); tone = 'critical'; }
  else { details.push('Not approved yet — blocked by WS-MCP-02 when enforced.'); tone = 'warning'; }
  if (auto.length) {
    details.push(`Auto-approves ${auto.length} tool${auto.length === 1 ? '' : 's'} without prompting (${sumClip(auto.join(', '), 60)}).`);
    if (tone === 'good' || tone === 'info') tone = 'warning';
  }
  return { headline, detail: details.join(' '), tone };
}

function summarizeSkill(item = {}) {
  const name = item.name || 'unknown';
  const desc = String(item.description || '').trim();
  const hasScripts = Boolean(item.scripts || item.has_scripts);
  const scope = item.scope || '';
  const scopeText = scope === 'builtin' ? 'Built-in skill'
    : scope.startsWith('plugin:') ? `Plugin skill (${scope.slice(7)})`
      : scope === 'policy' ? 'Policy-only skill rule' : 'Add-on skill';
  const headline = desc ? sumEnd(sumClip(desc, 140))
    : `${scopeText} "${name}"${hasScripts ? ' with executable scripts/' : ' providing instructions to the AI'}.`;

  const details = [];
  if (desc) details.push(`${scopeText}${hasScripts ? ' with executable scripts/' : ''}.`);
  const flagged = Boolean(item.hasPoisoning || (item.poisoning || []).length > 0);
  if (flagged) details.push('Flagged by the skill scanner for suspicious instructions.');
  const status = item.status || 'unreviewed';
  let tone = 'info';
  if (status === 'blocked') { details.push('Blocked by policy (WS-SKL-01).'); tone = 'critical'; }
  else if (status === 'alert') { details.push('Monitored with alerts on every use (WS-SKL-02 / FLT-SKL-01).'); tone = 'warning'; }
  else if (status === 'monitored') { details.push('Monitored: every use is recorded (WS-SKL-02).'); tone = flagged ? 'warning' : 'info'; }
  else if (status === 'approved') { details.push('Approved by policy.'); tone = flagged ? 'warning' : 'good'; }
  else { details.push('Unreviewed by policy.'); tone = flagged ? 'critical' : hasScripts ? 'warning' : 'neutral'; }
  if (flagged && tone !== 'critical') tone = 'critical';
  return { headline, detail: details.join(' '), tone };
}

function summaryBox(summary) {
  if (!summary) return null;
  return el('div', { class: `summary-box tone-${summary.tone || 'info'}` },
    el('h3', {}, 'Summary'),
    el('p', {}, summary.headline),
    summary.detail ? el('p', { class: 'small' }, summary.detail) : null);
}
