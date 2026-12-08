'use strict';
// AgentTame Hub console: tails evidence from tamehub (/api/evidence?after=), plus device check-ins and the live bundle.

const RANGES = [['1h', 'Last hour', 3600e3], ['24h', '24 hours', 86400e3], ['7d', '7 days', 7 * 86400e3], ['all', 'All time', Infinity]];
const MAX_RECORDS = 50000;
const STALE_MS = 5 * 60e3;
const OS_NAMES = { darwin: 'macOS', linux: 'Linux', windows: 'Windows', android: 'Android', ios: 'iOS' };
const isMobileOs = (os) => ['android', 'ios'].includes(String(os || '').toLowerCase());

const state = {
  records: [], offset: 0, evidenceEpoch: null, devices: [], deviceNames: {}, bundle: null, inventory: {},
  ok: 0, error: '', sig: '',
  view: '', range: '24h', device: '', effect: '', q: '', chartTable: false, reportDevice: '', reportMsg: '',
  // Settings: the policy folder's draft as last loaded, the bundle it was compared with, the last message, search.
  draft: null, draftFor: null, settingsMsg: '', catalogQuery: '', enrollSig: '',
  // Policy: per-device assignments table.
  assignDevice: '', assignScope: 'here', assignQuery: '', assignSig: '',
  // Groups: the group open in the editor, which AIs its table lists, and what was last drawn.
  groupId: '', groupScope: 'here', groupQuery: '', groupSig: '',
  // Agents: fleet-wide skills & MCP filter, the device it is narrowed to and where a change in policy applies.
  itemsAgent: '', itemsKind: 'all', itemsStatus: '', itemsScope: 'all', itemsQuery: '', itemsSig: '', itemsDevice: '', itemsWhere: 'device',
  // Devices: the one open for management, and what was last drawn for it.
  deviceId: '', deviceSig: '',
  // Requests from workstations (tame.request evidence, by device and id) and the console's answers to them.
  requests: new Map(), decided: [],
  // Cluster: what /api/cluster last said, and what was last drawn of it.
  cluster: null, clusterSig: '',
  auth: { checked: false, mode: 'local', auth_required: false, authenticated: true, user: null },
  authUsers: null,
  alerts: [], alertSummary: { total: 0, open: 0, p1: 0, p2: 0, p3: 0 }, killSwitches: {},
  alertSev: '', alertStatus: '', complianceFw: 'nist_ai_rmf',
  compliancePack: null, sessionsData: null, honeytokensData: null, auditData: null, evalData: null,
};

// ---------------------------------------------------------------- data

const SESSION_KEY = 'tamehub_token';
function getToken() {
  try { return sessionStorage.getItem(SESSION_KEY) || ''; } catch { return ''; }
}
function setToken(token) {
  try {
    if (token) sessionStorage.setItem(SESSION_KEY, token);
    else sessionStorage.removeItem(SESSION_KEY);
  } catch {}
}
function authHeaders(extra = {}) {
  const tok = getToken();
  return tok ? { ...extra, 'x-tame-session': tok } : extra;
}
function clearSignedInState() {
  setToken('');
  clearTimeout(pollTimer);
  pollTimer = 0;
  state.auth = { checked: true, mode: state.auth.mode, auth_required: true, authenticated: false, user: null };
  state.authUsers = null;
  state.draft = null;
  state.sig = '';
  state.ok = 0;
  state.error = '';
  state.records = [];
  state.offset = 0;
  state.evidenceEpoch = null;
  state.devices = [];
  state.deviceNames = {};
  state.bundle = null;
  state.inventory = {};
  state.requests.clear();
  state.decided = [];
}
function handleUnauthorized() {
  clearSignedInState();
  renderAuthChrome();
  renderLogin();
}

async function getJSON(url) {
  const res = await fetch(url, { cache: 'no-store', headers: authHeaders() });
  const body = await res.json().catch(() => ({}));
  if (res.status === 401 && url !== '/api/auth/session') {
    handleUnauthorized();
    throw new Error(body.error || 'Authentication required');
  }
  if (!res.ok && res.status !== 404) throw new Error(body.error || `HTTP ${res.status}`);
  return res.ok ? body : null;
}

async function poll() {
  if (state.auth.auth_required && !state.auth.authenticated) return;
  try {
    for (;;) { // drain any backlog in chunks
      const q = state.evidenceEpoch != null ? `after=${state.offset}&epoch=${state.evidenceEpoch}` : `after=${state.offset}`;
      const ev = await getJSON(`/api/evidence?${q}`);
      if (ev.reset) {
        state.records = [];
        state.inventory = {};
        state.requests.clear();
      }
      if (ev.epoch != null) state.evidenceEpoch = ev.epoch;
      for (const r of ev.records) {
        if (r.body?.event === 'tame.inventory') {
          state.inventory[deviceOf(r)] = { ts: ts(r), os: r.resource?.['os.type'] || '', items: r.body.inventory || [] };
        }
        else if (r.body?.event === 'tame.request') addRequest(r);
        else if (r.body?.call) state.records.push(r);
      }
      state.offset = ev.next;
      if (ev.records.length < 5000) break;
    }
    if (state.records.length > MAX_RECORDS) state.records = state.records.slice(-MAX_RECORDS);
    state.devices = (await getJSON('/api/devices')) || [];
    state.deviceNames = (await getJSON('/api/devices/names'))?.names || {};
    state.bundle = await getJSON('/api/bundle');
    state.decided = (await getJSON('/api/requests'))?.decided || [];
    const al = await getJSON('/api/alerts').catch(() => null);
    if (al) {
      state.alerts = al.alerts || [];
      state.alertSummary = al.summary || state.alertSummary;
    }
    const ks = await getJSON('/api/kill-switches').catch(() => null);
    if (ks) state.killSwitches = ks.kill_switches || {};
    if (clusterShown()) state.cluster = await getJSON('/api/cluster');
    state.ok = Date.now();
    state.error = '';
  } catch (e) {
    if (state.auth.auth_required && !state.auth.authenticated) return;
    state.error = e.message || String(e);
  }
  if (state.auth.auth_required && !state.auth.authenticated) return;
  renderLive();
  // Evidence ignores check-in timestamps so its table (and the row in focus) is not rebuilt every poll.
  const sig = state.view === 'evidence'
    ? JSON.stringify([state.view, state.records.length, state.evidenceEpoch, state.devices.map((d) => d.device_id), state.deviceNames])
    : JSON.stringify([state.view, state.records.length, state.evidenceEpoch, state.devices, state.deviceNames, state.bundle?.sha256, Object.values(state.inventory).map((i) => i.ts), state.requests.size, state.decided.length, clusterShown() ? state.cluster : null]);
  if (sig !== state.sig) {
    state.sig = sig;
    update();
  }
}

const ts = (r) => r.body?.ts_ms || r.received_ms || 0;

/** A request a workstation sent, from its evidence: untrusted text, kept short, and only ever shown as text. */
function addRequest(r) {
  const q = r.body.request || {};
  if (typeof q.id !== 'string' || !/^[0-9a-f]{16}$/.test(q.id) || typeof q.name !== 'string' || !q.name) return;
  state.requests.set(`${deviceOf(r)}\u0000${q.id}`, {
    id: q.id, device: deviceOf(r), uid: q.uid, by: String(q.by || '').slice(0, 128), kind: q.kind === 'skill' ? 'skill' : 'mcp', agent: String(q.agent || ''),
    name: q.name.slice(0, 128), reason: String(q.reason || '').slice(0, 500), ts: ts(r),
  });
  if (state.requests.size > 5000) state.requests.delete(state.requests.keys().next().value); // oldest first
}
const effectOf = (r) => r.body?.decision?.effect;
const deviceOf = (r) => r.resource?.['device.id'] || 'unknown';
const deviceName = (id) => (id && state.deviceNames?.[id]) || id || 'unknown';
const hasCustomDeviceName = (id) => Boolean(id && state.deviceNames?.[id] && state.deviceNames[id] !== id);
const deviceOptionLabel = (id) => (hasCustomDeviceName(id) ? `${state.deviceNames[id]} (${id})` : id);
const canManageDevices = () => state.auth.mode !== 'web' || state.auth.user?.role === 'admin';
const canRenameDevices = canManageDevices;

function inRange(records) {
  const span = RANGES.find(([k]) => k === state.range)[2];
  const since = Date.now() - span;
  return Number.isFinite(span) ? records.filter((r) => ts(r) >= since) : records;
}

function deviceRows(records) {
  const map = new Map();
  const row = (id) => {
    if (!map.has(id)) map.set(id, { id, revision: null, seen: 0, address: '', os: '', decisions: 0, blocked: 0, asked: 0, agents: new Set(), users: new Set() });
    return map.get(id);
  };
  // `via`: the cluster node a device polls, when it is not this one (its revision is in that node's numbering, so left out).
  for (const d of state.devices) Object.assign(row(d.device_id), { revision: d.revision, seen: d.last_seen_ms, address: d.address || '', via: d.via || '', health: d.health || 'healthy', isolated: Boolean(d.isolated), tampered: Boolean(d.tampered) });
  for (const [id, inv] of Object.entries(state.inventory)) {
    const d = row(id);
    if (inv.os) d.os = OS_NAMES[inv.os] || inv.os || d.os;
    for (const invItem of inv.items || []) {
      const label = invItem.name || agentName(invItem.agent);
      if (label) d.agents.add(label);
    }
    d.seen = Math.max(d.seen || 0, inv.ts || 0);
  }
  for (const r of state.records) {
    const d = row(deviceOf(r));
    if (!d.os && r.resource?.['os.type']) d.os = OS_NAMES[r.resource['os.type']] || r.resource['os.type'];
  }
  for (const r of records) {
    const d = row(deviceOf(r));
    d.os = OS_NAMES[r.resource?.['os.type']] || r.resource?.['os.type'] || d.os;
    d.decisions += 1;
    if (effectOf(r) === 'deny') d.blocked += 1;
    if (effectOf(r) === 'ask') d.asked += 1;
    d.agents.add(agentName(r.body.call.agent));
    if (r.body.call.uid != null) d.users.add(r.body.call.uid);
    if (d.revision == null) d.revision = r.body.revision; // device never checked in: fall back to its evidence
    d.seen = Math.max(d.seen || 0, r.received_ms || 0);
  }
  return [...map.values()].sort((a, b) => b.seen - a.seen);
}

async function syncLogs(device = '', msgId = '') {
  const msg = msgId ? $(msgId) : null;
  if (msg) msg.textContent = 'Syncing logs from workstation…';
  try {
    const r = await consolePost('/api/sync', { device });
    state.sig = '';
    await poll();
    if (msg) {
      const label = device ? deviceName(device) : 'workstation';
      msg.textContent = r.synced
        ? `Synced ${fmt.int(r.synced)} new records from ${label}.`
        : `Sync requested${device ? ` for ${label}` : ''}; workstation logs will upload on check-in.`;
    }
  } catch (e) {
    if (msg) msg.textContent = `Sync failed: ${e.message || e}`;
  }
}

// ---------------------------------------------------------------- shell

function renderLive() {
  if (state.auth.auth_required && !state.auth.authenticated) return;
  const pulse = $('#pulse');
  pulse.classList.toggle('off', Boolean(state.error) || !state.ok);
  $('#updated').textContent = state.error
    ? `Connection lost: ${state.error}. Retrying…`
    : state.ok ? `Live · updated ${ago(state.ok)}` : 'Connecting…';
  $('#main').classList.toggle('stale', Boolean(state.error));
}

function readOnlyReason(d) {
  if (d?.error) return d.error;
  if (d?.role === 'viewer' || (state.auth.mode === 'web' && state.auth.user?.role === 'viewer')) {
    return 'You are signed in as a viewer (read-only). Sign in as an administrator to edit or publish policy.';
  }
  return 'This AgentTame Hub was started without a data folder, so its policy cannot be edited here.';
}

const VIEWS = { overview: mountOverview, alerts: mountAlerts, reports: mountReports, devices: mountDevices, sessions: mountSessions, groups: mountGroups, agents: mountAgents, evidence: mountEvidence, compliance: mountCompliance, policy: mountPolicy, settings: mountSettings };
const UPDATES = { overview: updateOverview, alerts: updateAlerts, reports: updateReports, devices: updateDevices, sessions: updateSessions, groups: updateGroups, agents: updateAgents, evidence: updateEvidence, compliance: updateCompliance, policy: updatePolicy, settings: updateSettings };

function renderAuthChrome() {
  const locked = state.auth.auth_required && !state.auth.authenticated;
  const tabs = $('#nav-tabs');
  const live = $('#live-status');
  const bar = $('#auth-bar');
  const footer = $('#footer');
  if (tabs) tabs.hidden = locked;
  if (live) live.hidden = locked;
  if (bar) {
    bar.hidden = locked || state.auth.mode !== 'web';
    if (!bar.hidden) {
      const userLabel = state.auth.user ? `${state.auth.user.username} (${state.auth.user.role})` : 'signed in';
      fill(bar,
        el('span', { class: 'pill', title: 'Signed-in console account' }, iconSvg(ICONS.lock, 13, 'ico'), userLabel),
        state.auth.user?.username && state.auth.user.username !== 'token'
          ? el('button', { class: 'btn', type: 'button', onclick: logoutNow }, 'Sign out')
          : null);
    } else {
      fill(bar);
    }
  }
  if (footer) {
    const web = state.auth.mode === 'web';
    footer.textContent = locked
      ? (web ? 'AgentTame Hub · server web deployment mode (authentication required)' : 'AgentTame Hub · local console (one-time key required)')
      : web
        ? 'Server web deployment mode: signed in with role-based access.'
        : 'Local console: loopback only, opened with this window’s one-time key.';
  }
}

async function logoutNow() {
  try { await consolePost('/api/auth/logout', {}); } catch {}
  clearSignedInState();
  renderAuthChrome();
  renderLogin();
}

function renderLogin(message = '') {
  state.view = '';
  document.body.dataset.view = 'overview';
  if (state.auth.mode === 'local') {
    return fill($('#main'), el('div', { class: 'auth-wrap' },
      el('section', { class: 'card auth-card', 'aria-labelledby': 'login-title' },
        el('h2', { id: 'login-title' }, 'Open this console from its app'),
        el('p', { class: 'small muted' }, 'This AgentTame Hub only answers the window that started it. Open it from the AgentTame Hub app, '
          + 'or at the address tamehub serve printed: it ends in #t= followed by a one-time key.'),
        message ? el('p', { class: 'small auth-error', role: 'alert' }, message) : null)));
  }
  const err = el('p', { class: 'small auth-error', role: 'alert' }, message);
  const userIn = el('input', { class: 'input', type: 'text', name: 'username', autocomplete: 'username', required: true, placeholder: 'admin' });
  const passIn = el('input', { class: 'input', type: 'password', name: 'password', autocomplete: 'current-password', required: true });
  const btn = el('button', { class: 'btn primary', type: 'submit' }, 'Sign in');
  const form = el('form', {
    class: 'form',
    onsubmit: async (e) => {
      e.preventDefault();
      err.textContent = '';
      btn.disabled = true;
      try {
        const res = await consolePost('/api/auth/login', { username: userIn.value.trim(), password: passIn.value });
        if (res.token) setToken(res.token);
        state.auth = { checked: true, mode: 'web', auth_required: true, authenticated: true, user: res.user || null };
        state.sig = '';
        await completeSignIn();
      } catch (ex) {
        err.textContent = ex.message || String(ex);
        btn.disabled = false;
      }
    },
  },
  field('Username', userIn),
  field('Password', passIn),
  err,
  btn);
  fill($('#main'), el('div', { class: 'auth-wrap' },
    el('section', { class: 'card auth-card', 'aria-labelledby': 'login-title' },
      el('h2', { id: 'login-title' }, 'Sign in to AgentTame Hub'),
      el('p', { class: 'small muted' }, 'This server is running in web deployment mode. Sign in with your administrator or viewer account.'),
      form)));
  setTimeout(() => userIn.focus(), 0);
}

async function completeSignIn() {
  renderAuthChrome();
  applyPrefs(await getJSON('/api/prefs').catch(() => ({})));
  if (!location.hash && VIEWS[prefs.start]) location.hash = `#${prefs.start}`;
  route();
  await poll();
  schedulePoll();
}

/** A local console's one-time key arrives in the fragment (#t=…): kept for this tab only, and taken out of the address so
 * it is not left in history or on screen. True when there was one. */
function takeKeyFromUrl() {
  const key = new URLSearchParams(location.hash.slice(1)).get('t');
  if (!key) return false;
  setToken(key);
  history.replaceState(null, '', location.pathname + location.search);
  return true;
}

function route() {
  if (takeKeyFromUrl()) return location.reload(); // a key pasted into an open page: sign in with it from the start
  if (state.auth.auth_required && !state.auth.authenticated) {
    renderAuthChrome();
    return renderLogin();
  }
  const [name, tab] = location.hash.slice(1).split('/');
  if (name === 'cluster') return location.replace(settingsHref('cluster')); // the Cluster page moved into Settings
  const view = VIEWS[name] ? name : 'overview';
  document.body.dataset.view = view; // the page takes the open section's color
  for (const a of document.querySelectorAll('.tabs a')) {
    if (a.getAttribute('href') === `#${view}`) {
      a.setAttribute('aria-current', 'page');
      a.scrollIntoView({ block: 'nearest', inline: 'nearest' }); // a narrow window scrolls the tabs, not the page
    } else a.removeAttribute('aria-current');
  }
  if (view !== state.view) {
    state.view = view;
    settingsViews = null;
    fill($('#main'));
    VIEWS[view]($('#main'));
  }
  const place = view === 'settings' ? `settings/${showSettingsTab(tab)}` : view;
  if (state.place && place !== state.place) window.scrollTo(0, 0); // a newly opened page starts at its top
  state.place = place;
  update();
}

function update() {
  if (state.auth.auth_required && !state.auth.authenticated) return;
  UPDATES[state.view]?.();
}

// ---------------------------------------------------------------- overview

function mountOverview(main) {
  const range = el('div', { class: 'seg', role: 'group', 'aria-label': 'Time range' },
    RANGES.map(([key, label]) => el('button', {
      type: 'button', 'aria-pressed': String(key === state.range), 'data-range': key,
      onclick: () => {
        state.range = key;
        for (const b of range.children) b.setAttribute('aria-pressed', String(b.dataset.range === key));
        update();
      },
    }, label)));
  const toggle = el('button', {
    class: 'btn', type: 'button', id: 'chart-toggle',
    onclick: () => { state.chartTable = !state.chartTable; update(); },
  });
  const legend = el('div', { class: 'legend', 'aria-label': 'Legend' },
    [['deny', 'Blocked'], ['ask', 'Needs approval'], ['allow', 'Allowed']].map(([k, label]) => el('span', {}, el('i', { class: `swatch ${k}`, 'aria-hidden': 'true' }), label)));
  fill(main,
    el('div', { class: 'kill-banner', id: 'fleet-kill-banner', hidden: true }),
    el('div', { class: 'toolbar' }, range, el('span', { class: 'spacer' }), el('div', { id: 'fleet-kill-controls' })),
    el('section', { class: 'kpis', id: 'kpis', 'aria-label': 'Fleet summary' }),
    el('section', { class: 'card', 'aria-labelledby': 'timeline-title' },
      el('div', { class: 'card-head' },
        el('div', {}, el('h2', { id: 'timeline-title' }, 'Decisions over time'), el('p', { id: 'timeline-sub' })),
        legend, toggle),
      el('div', { class: 'chart', id: 'timeline' })),
    el('div', { class: 'row' },
      card('Most triggered rules', 'Rules that blocked or asked in this range.', el('div', { id: 'rules' })),
      card('Latest blocks', 'Newest blocked tool calls across the fleet.', el('div', { id: 'blocks' }))));
}

function updateOverview() {
  const records = inRange(state.records);
  const devices = deviceRows(records);
  const blocked = records.filter((r) => effectOf(r) === 'deny').length;
  const asked = records.filter((r) => effectOf(r) === 'ask').length;
  const agents = new Set(records.map((r) => r.body.call.agent));
  const active = devices.filter((d) => Date.now() - d.seen < STALE_MS).length;
  const current = state.bundle?.revision;
  const here = devices.filter((d) => !d.via); // devices that poll another node of the cluster run that node's revision
  const onCurrent = here.filter((d) => current && d.revision === current).length;
  const rollout = current
    ? tile('Policy rollout', `${onCurrent} / ${here.length}`, `on revision ${current}, published ${ago(state.bundle.created_ms)}`,
      el('div', { class: 'meter', role: 'img', 'aria-label': `${onCurrent} of ${here.length} devices on revision ${current}` },
        el('span', { style: { width: `${here.length ? (100 * onCurrent) / here.length : 0}%` } })))
    : tile('Policy rollout', 'None', 'No bundle published yet');
  const installs = inventoryRows();
  const notGoverned = installs.filter(ungoverned).length;
  const critical = installs.reduce((n, a) => n + countFindings(a, 'critical'), 0);
  const fleetKs = Boolean(state.killSwitches?.['*']?.active);
  const banner = $('#fleet-kill-banner');
  if (banner) {
    banner.hidden = !fleetKs;
    if (fleetKs) {
      fill(banner,
        el('div', {}, statusIcon('critical', '⊘'), ' ', el('strong', {}, 'FLEET-WIDE KILL SWITCH ACTIVE'),
          el('span', { class: 'small muted' }, ` — ${state.killSwitches['*'].reason || 'All enrolled workstations isolated'}`)),
        canManageDevices()
          ? el('button', {
            class: 'btn', type: 'button',
            onclick: async () => {
              await consolePost('/api/devices/kill-switch', { target: '*', active: false, reason: 'Fleet kill switch released' });
              await poll();
            },
          }, 'Release Fleet Kill Switch')
          : null);
    }
  }
  const ksControls = $('#fleet-kill-controls');
  if (ksControls && !fleetKs && canManageDevices() && !ksControls.firstChild) {
    fill(ksControls, el('button', {
      class: 'btn danger', type: 'button',
      onclick: () => openFleetKillDialog(),
    }, 'Fleet Kill Switch'));
  } else if (ksControls && (fleetKs || !canManageDevices())) {
    fill(ksControls);
  }
  const openAlerts = state.alertSummary?.open || 0;
  const p1Alerts = state.alertSummary?.p1 || 0;
  const isolatedCount = devices.filter((d) => d.isolated).length;
  const tamperedCount = devices.filter((d) => d.tampered).length;
  fill($('#kpis'),
    tile('Devices', fmt.int(devices.length), `${fmt.int(active)} active · ${isolatedCount} isolated · ${tamperedCount} tampered`, null,
      tamperedCount || isolatedCount ? 'critical' : 'info'),
    tile('Open alerts', fmt.int(openAlerts), `${fmt.int(p1Alerts)} P1 critical · ${fmt.int(state.alertSummary?.p2 || 0)} P2`, null,
      p1Alerts ? 'critical' : openAlerts ? 'warning' : 'good'),
    tile('AI agents', fmt.int(installs.length), `${fmt.int(notGoverned)} not governed · ${fmt.int(critical)} critical`, null,
      critical ? 'critical' : notGoverned ? 'serious' : installs.length ? 'good' : null),
    tile('Decisions', fmt.big(records.length), `from ${fmt.int(agents.size)} agent${agents.size === 1 ? '' : 's'}`, null, 'info'),
    tile('Blocked', fmt.big(blocked), `${fmt.pct(blocked, records.length)} of decisions`, null, toneIf(blocked, 'critical')),
    tile('Needs approval', fmt.big(asked), `${fmt.pct(asked, records.length)} of decisions`, null, toneIf(asked, 'warning')),
    rollout);
  $('#chart-toggle').textContent = state.chartTable ? 'Show chart' : 'Show table';
  $('#timeline-sub').textContent = drawTimeline($('#timeline'), records,
    { at: ts, effect: effectOf, span: RANGES.find(([k]) => k === state.range)[2], asTable: state.chartTable });
  drawRules($('#rules'), records);
  drawBlocks($('#blocks'), records);
}

function drawRules(box, records) {
  const counts = new Map();
  for (const r of records) {
    for (const rule of r.body.decision?.rules || []) {
      const c = counts.get(rule) || { rule, n: 0, effect: effectOf(r) };
      c.n += 1;
      counts.set(rule, c);
    }
  }
  const top = [...counts.values()].sort((a, b) => b.n - a.n).slice(0, 6);
  if (!top.length) return fill(box, emptyState('No rules triggered', 'Every tool call in this range was allowed.'));
  const max = top[0].n;
  fill(box, el('div', { class: 'ranked' }, top.map(({ rule, n, effect }) => {
    const [id, desc] = splitRule(rule);
    const e = EFFECTS[effect] || EFFECTS.deny;
    return el('div', { class: 'item' },
      el('div', { class: 'nowrap', style: { overflow: 'hidden', textOverflow: 'ellipsis' }, title: rule },
        statusIcon(e.tone, e.glyph), ' ', el('span', { class: 'rule-id' }, id), ' ', el('span', { class: 'rule-desc' }, desc)),
      el('div', { class: 'track' },
        el('div', { class: 'bar', style: { width: `${Math.max(1, (88 * n) / max)}%` } }),
        el('span', { class: 'val' }, fmt.int(n))));
  })));
}

function drawBlocks(box, records) {
  const blocks = records.filter((r) => effectOf(r) === 'deny').slice(-6).reverse();
  if (!blocks.length) return fill(box, emptyState('Nothing blocked', 'No tool call was blocked in this range.'));
  fill(box, el('div', { class: 'list' }, blocks.map((r) => {
    const a = actionOf(r.body.call);
    const [id] = splitRule(r.body.decision.rules?.[0] || '');
    return el('div', { class: 'li' },
      statusIcon('critical', '✕'),
      el('span', { class: 'rule-id' }, id || 'Blocked'),
      el('span', { class: 'time small' }, ago(ts(r))),
      el('div', { class: 'meta', title: a.detail }, `${deviceName(deviceOf(r))} · ${agentName(r.body.call.agent)} · ${a.detail}`));
  })));
}

// ---------------------------------------------------------------- reports

function mountReports(main) {
  const range = el('div', { class: 'seg', role: 'group', 'aria-label': 'Time range' },
    RANGES.map(([key, label]) => el('button', {
      type: 'button', 'aria-pressed': String(key === state.range), 'data-range': key,
      onclick: () => {
        state.range = key;
        for (const b of range.children) b.setAttribute('aria-pressed', String(b.dataset.range === key));
        update();
      },
    }, label)));
  const device = el('select', { class: 'input', id: 'report-device', 'aria-label': 'Device', onchange: (e) => { state.reportDevice = e.target.value; update(); } });
  const save = async (format) => {
    $('#report-msg').textContent = 'Working…';
    try {
      const span = RANGES.find(([k]) => k === state.range)[2];
      const r = await consolePost('/api/export', {
        format, device: state.reportDevice,
        since_ms: Number.isFinite(span) ? Date.now() - span : 0,
        download: state.auth.mode === 'web',
      });
      if (r.content != null && r.filename) {
        const mime = { html: 'text/html;charset=utf-8', json: 'application/json', ocsf: 'application/x-ndjson' }[format] || 'text/csv;charset=utf-8';
        const blob = new Blob([r.content], { type: mime });
        const url = URL.createObjectURL(blob);
        const a = el('a', { href: url, download: r.filename });
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        $('#report-msg').textContent = `Downloaded ${fmt.int(r.count)} decisions as ${r.filename}.`;
      } else {
        $('#report-msg').textContent = `Saved ${fmt.int(r.count)} decisions to ${r.path}.`;
      }
    } catch (e) {
      $('#report-msg').textContent = `Not saved: ${e.message || e}`;
    }
  };
  const legend = el('div', { class: 'legend', 'aria-label': 'Legend' },
    [['deny', 'Blocked'], ['ask', 'Needs approval'], ['allow', 'Allowed']].map(([k, label]) => el('span', {}, el('i', { class: `swatch ${k}`, 'aria-hidden': 'true' }), label)));
  fill(main,
    el('div', { class: 'toolbar' }, range, device, el('span', { class: 'spacer' }),
      el('button', { class: 'btn primary', type: 'button', onclick: () => save('html') }, 'Export HTML'),
      el('button', { class: 'btn', type: 'button', onclick: () => save('ocsf') }, 'Export OCSF SIEM'),
      el('button', { class: 'btn', type: 'button', onclick: () => save('csv') }, 'Export CSV'),
      el('button', { class: 'btn', type: 'button', onclick: () => save('json') }, 'Export JSON')),
    el('p', { class: 'note', id: 'report-msg', role: 'status', 'aria-live': 'polite' }),
    el('section', { class: 'kpis', id: 'report-kpis', 'aria-label': 'Report summary' }),
    el('section', { class: 'card', 'aria-labelledby': 'report-timeline-title' },
      el('div', { class: 'card-head' }, el('div', {}, el('h2', { id: 'report-timeline-title' }, 'Decisions over time'), el('p', { id: 'report-timeline-sub' })), legend),
      el('div', { class: 'chart', id: 'report-timeline' })),
    el('h2', { class: 'section-title' }, 'What the AI agents did'),
    el('div', { class: 'row', id: 'report-decisions' }),
    el('h2', { class: 'section-title' }, 'Monitoring'),
    el('div', { class: 'row row-tables', id: 'report-monitoring' }));
}

function updateReports() {
  const picker = $('#report-device');
  const devices = [...new Set([...state.records.map(deviceOf), ...Object.keys(state.inventory)])].sort();
  fill(picker, el('option', { value: '' }, 'All devices'), devices.map((d) => el('option', { value: d }, deviceOptionLabel(d))));
  picker.value = devices.includes(state.reportDevice) ? state.reportDevice : '';
  const mine = (d) => !picker.value || d === picker.value;
  const items = inRange(state.records).filter((r) => mine(deviceOf(r))).map((r) => ({ ...r.body, device: deviceOf(r) }));
  const installs = inventoryRows().filter((a) => mine(a.device));
  const count = (e) => items.filter((r) => r.decision?.effect === e).length;
  fill($('#report-kpis'),
    tile('Decisions', fmt.big(items.length), `on ${fmt.int(new Set(items.map((r) => r.device)).size)} devices`, null, 'info'),
    tile('Blocked', fmt.big(count('deny')), `${fmt.pct(count('deny'), items.length)} of decisions`, null, toneIf(count('deny'), 'critical')),
    tile('Needed approval', fmt.big(count('ask')), `${fmt.pct(count('ask'), items.length)} of decisions`, null, toneIf(count('ask'), 'warning')),
    tile('Users', fmt.int(new Set(items.map((r) => `${r.device}/${r.call?.uid}`)).size), 'accounts with decisions', null, 'info'),
    tile('AI installs', fmt.int(installs.length), `${fmt.int(installs.filter(ungoverned).length)} not governed`, null, toneIf(installs.filter(ungoverned).length, 'serious')));
  $('#report-timeline-sub').textContent = drawTimeline($('#report-timeline'), items,
    { at: (r) => r.ts_ms, effect: (r) => r.decision?.effect, span: RANGES.find(([k]) => k === state.range)[2], asTable: false });
  fill($('#report-decisions'), decisionReports(items, !picker.value, deviceName));
  fill($('#report-monitoring'), monitoringReports(installs, !picker.value, deviceName));
}

// ---------------------------------------------------------------- devices

function mountDevices(main) {
  fill(main,
    el('div', { class: 'toolbar' },
      el('button', { class: 'btn', type: 'button', onclick: () => syncLogs('', '#devices-msg') }, 'Sync logs'),
      el('span', { class: 'note', id: 'devices-msg', role: 'status', 'aria-live': 'polite' })),
    card('Devices', 'Each device checks in on every policy poll. Select a device to see its evidence, Manage it to rename it or set its governance and level, or Remove it from AgentTame Hub.', el('div', { id: 'devtable' })),
    el('div', { id: 'device-editor' }),
    el('section', { class: 'card publish', id: 'publish', 'aria-live': 'polite' }));
  state.draft = null;
  state.draftFor = undefined; // updateDevices loads the draft
  state.deviceSig = '';
}

/** `over` laid onto `base`: objects key by key, anything else replaces (`merge` in lib.rs). */
function deepMerge(base, over) {
  for (const [k, v] of Object.entries(over || {})) {
    base[k] = v && typeof v === 'object' && !Array.isArray(v) ? deepMerge(base[k] && typeof base[k] === 'object' ? base[k] : {}, v) : v;
  }
  return base;
}

/** The device settings `dev` takes from the AgentTame Hub, layered as `for_device` in lib.rs does: the organization's, its
 *  group's over them, its own over those; none at all when it manages itself. `inherited` is what its own layer sits on. */
function settingsFor(data, dev) {
  if (data.workstations?.[dev]?.manage === 'self') return { self: true, settings: {}, inherited: {} };
  const inherited = deepMerge(deepMerge({}, data.device), groupOf(data, dev)?.[1].device);
  return { self: false, settings: deepMerge(deepMerge({}, inherited), data.workstations?.[dev]?.device), inherited };
}

/** What stands out about how the AgentTame Hub manages `dev`, as small tags. */
function managedTags(data, dev) {
  const { self, settings } = settingsFor(data, dev);
  if (self) return [el('span', { class: 'tag', title: 'This workstation decides its own level, enforcement and governance' }, 'Self-managed')];
  return [
    settings.governance === false ? el('span', { class: 'tag', title: 'Governance is switched off: its tool calls pass unrecorded' }, 'Governance off') : null,
    settings.default_mode ? el('span', { class: 'tag' }, `Level: ${MODES[settings.default_mode]?.label || settings.default_mode}`) : null,
    settings.observe ? el('span', { class: 'tag' }, 'Observe only') : null,
  ].filter(Boolean);
}

async function saveDeviceName(dev, rawName) {
  const res = await consolePost('/api/devices/names', { device_id: dev, name: rawName });
  state.deviceNames = res.names || state.deviceNames;
  state.sig = '';
  state.deviceSig = '';
  update();
  return res;
}

let confirmDialogEl = null;
function confirmDialog({ title, body, note = '', confirmLabel = 'Confirm' }) {
  if (!confirmDialogEl) {
    confirmDialogEl = el('dialog', {
      id: 'confirm-dialog',
      class: 'confirm-dialog',
      'aria-labelledby': 'confirm-dialog-title',
    });
    document.body.append(confirmDialogEl);
  }
  if (confirmDialogEl.open) return Promise.resolve(false);
  fill(confirmDialogEl,
    el('h2', { id: 'confirm-dialog-title' }, title),
    el('p', {}, body),
    note ? el('p', { class: 'small muted' }, note) : null,
    el('form', { method: 'dialog', class: 'dialog-actions' },
      el('button', { class: 'btn', type: 'submit', value: 'cancel', autofocus: true }, 'Cancel'),
      el('button', { class: 'btn danger-solid', type: 'submit', value: 'confirm' }, confirmLabel)));
  confirmDialogEl.returnValue = '';
  return new Promise((resolve) => {
    confirmDialogEl.addEventListener('close', () => {
      const choice = confirmDialogEl.returnValue;
      confirmDialogEl.returnValue = '';
      resolve(choice === 'confirm');
    }, { once: true });
    confirmDialogEl.showModal();
  });
}

async function removeDevice(dev) {
  if (!canManageDevices()) return;
  const label = deviceName(dev);
  const identity = label === dev ? dev : `${label} (${dev})`;
  const confirmed = await confirmDialog({
    title: `Remove ${label}?`,
    body: `Remove ${identity} from AgentTame Hub? This deletes its check-in record, stored evidence and inventory, custom display name, and any per-device draft policy settings or group membership.`,
    note: 'If the workstation is still linked, unlink it on that device as well or it will reappear on its next check-in.',
    confirmLabel: 'Remove device',
  });
  if (!confirmed) return;
  const msg = $('#devices-msg');
  if (msg) msg.textContent = `Removing ${label}…`;
  try {
    const res = await consolePost('/api/devices/remove', { device_id: dev });
    state.devices = state.devices.filter((d) => d.device_id !== dev);
    if (res.names) {
      state.deviceNames = res.names;
    } else if (state.deviceNames?.[dev]) {
      const nextNames = { ...state.deviceNames };
      delete nextNames[dev];
      state.deviceNames = nextNames;
    }
    state.offset = 0;
    state.evidenceEpoch = null;
    state.records = [];
    state.inventory = {};
    state.requests.clear();
    if (state.deviceId === dev) state.deviceId = '';
    if (state.device === dev) state.device = '';
    if (state.reportDevice === dev) state.reportDevice = '';
    if (state.assignDevice === dev) state.assignDevice = '';
    if (state.itemsDevice === dev) state.itemsDevice = '';
    state.sig = '';
    state.deviceSig = '';
    state.itemsSig = '';
    state.inboxSig = '';
    state.assignSig = '';
    state.groupSig = '';
    if (res.draft_changed) {
      state.draft = null;
      state.draftFor = undefined;
      await loadDraft();
    }
    await poll();
    renderDeviceEditor(true);
    update();
    if (msg) {
      msg.textContent = res.draft_changed
        ? `Removed ${identity}. Policy draft updated — publish to apply to the fleet.`
        : `Removed ${identity}.`;
    }
  } catch (e) {
    if (msg) msg.textContent = `Could not remove ${label}: ${e.message || e}`;
  }
}

function deviceRenameForm(dev, { idPrefix, onDone, compact = false } = {}) {
  const inputId = `${idPrefix}-input`;
  const hintId = `${idPrefix}-hint`;
  const msgId = `${idPrefix}-msg`;
  const input = el('input', {
    class: 'input grow',
    id: inputId,
    name: 'name',
    type: 'text',
    maxlength: '128',
    enterkeyhint: 'done',
    placeholder: dev,
    'aria-describedby': `${hintId} ${msgId}`,
  });
  input.value = state.deviceNames?.[dev] || '';
  const msg = el('p', { class: 'note', id: msgId, role: 'status', 'aria-live': 'polite' });
  const saveBtn = el('button', { class: 'btn primary', type: 'submit' }, 'Save name');
  const resetBtn = hasCustomDeviceName(dev)
    ? el('button', { class: 'btn', type: 'button', onclick: () => submitValue('') }, 'Reset to ID')
    : null;
  const validate = (raw) => {
    const trimmed = raw.trim();
    if ([...trimmed].length > 128 || /[\x00-\x1f\x7f]/.test(trimmed)) {
      return 'Device name must be at most 128 characters with no control characters.';
    }
    return '';
  };
  input.addEventListener('input', () => {
    input.removeAttribute('aria-invalid');
    input.setCustomValidity('');
  });
  async function submitValue(raw) {
    const err = validate(raw);
    if (err) {
      input.setAttribute('aria-invalid', 'true');
      msg.textContent = err;
      input.focus();
      return;
    }
    input.removeAttribute('aria-invalid');
    saveBtn.disabled = true;
    if (resetBtn) resetBtn.disabled = true;
    msg.textContent = 'Saving…';
    try {
      const res = await saveDeviceName(dev, raw.trim());
      msg.textContent = res.name ? `Renamed to ${res.name}.` : `Reset name to ${dev}.`;
      if (onDone) onDone(res);
    } catch (ex) {
      saveBtn.disabled = false;
      if (resetBtn) resetBtn.disabled = false;
      input.setAttribute('aria-invalid', 'true');
      msg.textContent = `Not saved: ${ex.message || ex}`;
      input.focus();
    }
  }
  const form = el('form', {
    class: compact ? 'device-rename-block' : 'form',
    onsubmit: (e) => {
      e.preventDefault();
      submitValue(input.value);
    },
  },
  el('div', { class: 'field' },
    el('label', { class: 'field-label', for: inputId }, 'Display name'),
    el('div', { class: 'toolbar' }, input, saveBtn, resetBtn),
    el('span', { class: 'field-hint', id: hintId }, `Shown across AgentTame Hub. Leave blank to use the device ID (${dev}).`)),
  msg);
  return { form, input };
}

function openRenameDeviceDrawer(dev) {
  const { form, input } = deviceRenameForm(dev, {
    idPrefix: 'drawer-device-name',
    onDone: (res) => {
      drawer.close();
      const msg = $('#devices-msg');
      if (msg) msg.textContent = res.name ? `Renamed ${dev} to ${res.name}.` : `Reset name for ${dev} to its device ID.`;
    },
  });
  drawer.open(`Rename ${deviceName(dev)}`,
    section('Identity', kv([['Device ID', el('span', { class: 'mono' }, dev)]])),
    section('Display name', form));
  input.focus();
  input.select();
}

function manageDevice(id) {
  state.deviceId = id;
  renderDeviceEditor(true);
  $('#device-editor')?.scrollIntoView({ block: 'start', behavior: 'smooth' });
}

/** Manage one workstation: display name, who decides its device settings, and (while the AgentTame Hub does) those settings. */
function renderDeviceEditor(force) {
  const box = $('#device-editor');
  const d = state.draft;
  if (!box) return;
  const dev = state.deviceId;
  if (!dev) return fill(box);
  const data = d?.data || {};
  const w = data.workstations?.[dev] || {};
  const group = groupOf(data, dev);
  const seen = state.devices.find((x) => x.device_id === dev);
  const currentName = state.deviceNames?.[dev] || '';
  const canRename = canRenameDevices();
  const policyEditable = Boolean(d?.editable && !d?.error);
  const sig = JSON.stringify([dev, currentName, canRename, policyEditable, d?.error || '', d?.role || '', w, data.device, group, seen?.revision, seen?.address || '', state.bundle?.revision]);
  if (!force && sig === state.deviceSig) return;
  state.deviceSig = sig;
  const self = w.manage === 'self';
  const mobile = isMobileOs(seen?.os);
  const deviceKind = mobile ? 'mobile device' : 'workstation';
  const deviceLabel = mobile ? 'This mobile device' : 'This workstation';
  const save = (edit, done) => saveDraft((n) => {
    const e = ((n.workstations ||= {})[dev] ||= {});
    edit(e);
    if (!Object.keys(e).length) delete n.workstations[dev];
    if (!Object.keys(n.workstations).length) delete n.workstations;
  }, done);
  const go = (label, hash, before) => el('button', { class: 'btn', type: 'button', onclick: () => { before(); location.hash = hash; } }, label);
  const renameSection = canRename
    ? deviceRenameForm(dev, {
      idPrefix: 'editor-device-name',
      compact: true,
      onDone: (res) => {
        const msg = $('#devices-msg');
        if (msg) msg.textContent = res.name ? `Renamed ${dev} to ${res.name}.` : `Reset name for ${dev} to its device ID.`;
      },
    }).form
    : null;
  const policySection = policyEditable
    ? [
      el('div', { class: 'level-row' }, el('span', { class: 'rule-id' }, 'Who decides'),
        segmented(`Who decides this ${deviceKind}'s device settings`, [['cc', 'AgentTame Hub'], ['self', deviceLabel]], self ? 'self' : 'cc',
          (k) => save((e) => { if (k === 'self') e.manage = 'self'; else delete e.manage; },
            k === 'self' ? `${deviceName(dev)} will manage its own device settings once you publish.` : `The AgentTame Hub will manage ${deviceName(dev)}'s device settings once you publish.`)),
        el('span', { class: 'small muted' }, 'for level, enforcement, governance, scan interval, history and prompt and answer text')),
      self
        ? el('p', { class: 'note' }, mobile
          ? 'This mobile device decides all of those for itself: its user (in the AgentTame Go app) can change them, observe only included, '
            + 'which stops it enforcing even the minimum levels the catalog sets. It can also add its own exceptions from its log, allows included, which let through '
            + 'what the organization\'s rules flag; the catalog\'s fixed rules and the organization\'s block and ask exceptions still win. '
            + 'Rule sets, protected paths, MCP servers and skills stay the organization\'s to set. Grant it to mobile devices you trust.'
          : 'This workstation decides all of those for itself: its administrator (or the signed-in user, in the desktop app) can change them, observe only included, '
            + 'which stops it enforcing even the minimum levels the catalog sets. It can also add its own exceptions from its log, allows included, which let through '
            + 'what the organization\'s rules flag; the catalog\'s fixed rules and the organization\'s block and ask exceptions still win. '
            + 'Rule sets, protected paths, MCP servers and skills stay the organization\'s to set. Grant it to workstations you trust.')
        : deviceSettingsForm(w.device || {}, settingsFor(data, dev).inherited, (edit) => save((e) => {
          const next = { ...(e.device || {}) };
          edit(next);
          if (Object.keys(next).length) e.device = next; else delete e.device;
        }, `Saved for ${deviceName(dev)} in the draft. Publish it to send it to this ${deviceKind}.`), deviceKind),
    ]
    : (d
      ? emptyState(d.error ? 'The policy folder could not be read' : (d.role === 'viewer' ? 'Viewer account (read-only)' : 'Policy is read-only here'), readOnlyReason(d))
      : el('p', { class: 'small muted' }, 'Loading device settings…'));
  fill(box, el('section', { class: 'card settings', 'aria-labelledby': 'device-title' },
    el('div', { class: 'card-head' },
      el('div', {}, el('h2', { id: 'device-title' }, `Manage ${deviceName(dev)}`),
        el('p', {}, `Rename this ${deviceKind}, set its governance, level and the rest of its device settings from here, or let it manage them itself. Policy changes reach it when you publish.`)),
      el('div', { class: 'toolbar' },
        go('Evidence', '#evidence', () => { state.device = dev; }),
        go('AI assignments', '#policy', () => { state.assignDevice = dev; }),
        go('MCP servers & skills', '#agents', () => { state.itemsDevice = dev; }),
        el('button', { class: 'btn', type: 'button', onclick: () => syncLogs(dev, '#devices-msg') }, 'Sync logs'),
        canManageDevices()
          ? el('button', { class: 'btn danger', type: 'button', onclick: () => removeDevice(dev) }, 'Remove')
          : null,
        el('button', { class: 'btn', type: 'button', onclick: () => { state.deviceId = ''; renderDeviceEditor(true); } }, 'Done'))),
    kv([
      ['Device ID', el('span', { class: 'mono' }, dev)],
      seen?.address ? ['Address', seen.address] : null,
      ['Group', group ? el('a', { href: '#groups', onclick: () => { state.groupId = group[0]; } }, group[1].name) : 'None: it follows the organization\'s device settings'],
      ['Policy', seen?.via ? `Polls ${seen.via}, another node of the cluster` : seen?.revision != null ? `Runs revision ${seen.revision}` : 'Not seen yet'],
    ]),
    renameSection,
    policySection));
}

function updateDevices() {
  if ((state.bundle?.sha256 || null) !== state.draftFor) loadDraft();
  else renderDeviceEditor();
  const records = inRange(state.records);
  const rows = deviceRows(records);
  const current = state.bundle?.revision;
  const box = $('#devtable');
  if (!rows.length) return fill(box, emptyState('No devices yet', 'Devices appear when tamed polls this AgentTame Hub or uploads evidence.'));
  fill(box, el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide' },
    el('thead', {}, el('tr', {}, ['Device', 'Health', 'OS', 'Group', 'Managed', 'Policy', 'Last check-in', 'Decisions', 'Blocked', 'Agents', 'Users', ''].map((h, i) => el('th', { scope: 'col', class: i === 7 || i === 8 ? 'num' : null }, h)))),
    el('tbody', {}, rows.map((d) => {
      const stale = Date.now() - d.seen > STALE_MS;
      const group = groupOf(state.bundle?.data, d.id)?.[1]; // the published one: what the device runs
      const label = deviceName(d.id);
      const custom = hasCustomDeviceName(d.id);
      let policy = el('span', { class: 'muted' }, d.via ? `Polls ${d.via}` : 'Unknown');
      if (d.revision != null) {
        const ok = current && d.revision === current;
        policy = el('span', { class: 'pill' }, ok ? statusIcon('good', '✓') : statusIcon('warning', '!'), `Revision ${d.revision}${ok ? '' : current ? ' · behind' : ''}`);
      }
      return clickableRow([
        el('td', {},
          el('div', { class: 'device-name-cell' },
            el('span', { class: 'rule-id' }, label),
            canRenameDevices()
              ? el('button', {
                class: 'icon-btn sm', type: 'button',
                title: `Rename ${label}`, 'aria-label': `Rename ${label}`,
                onkeydown: (e) => e.stopPropagation(),
                onclick: (e) => { e.stopPropagation(); openRenameDeviceDrawer(d.id); },
              }, iconSvg(ICONS.pencil, 13, 'btn-icon'))
              : null),
          custom || d.address
            ? el('div', { class: 'rule-desc nowrap' },
              custom ? el('span', { class: 'mono' }, d.id) : null,
              custom && d.address ? ' · ' : null,
              d.address || null)
            : null),
        el('td', { class: 'nowrap' }, deviceHealthPill(d.health || (stale ? 'offline' : 'healthy'))),
        el('td', { class: 'nowrap' }, d.os || '—'),
        el('td', { class: 'nowrap' }, group ? el('a', { href: '#groups', onkeydown: (e) => e.stopPropagation(), onclick: (e) => { e.stopPropagation(); state.groupId = groupOf(state.bundle.data, d.id)[0]; } }, group.name) : el('span', { class: 'muted' }, '—')),
        el('td', {}, managedTags(state.bundle?.data || {}, d.id).length ? el('div', { class: 'chips' }, managedTags(state.bundle?.data || {}, d.id)) : el('span', { class: 'muted' }, '—')),
        el('td', {}, policy),
        el('td', { class: 'nowrap' }, d.seen ? ago(d.seen) : 'never', stale && d.seen ? [' ', el('span', { class: 'tag' }, 'stale')] : null),
        el('td', { class: 'num' }, fmt.int(d.decisions)),
        el('td', { class: 'num' }, fmt.int(d.blocked)),
        el('td', {}, el('div', { class: 'chips' }, [...d.agents].map((a) => el('span', { class: 'tag' }, a)))),
        el('td', { class: 'nowrap' }, d.users.size ? [...d.users].map((u) => `uid ${u}`).join(', ') : '—'),
        el('td', { class: 'nowrap' },
          el('div', { class: 'device-actions' },
            canManageDevices()
              ? el('button', {
                class: d.isolated ? 'btn' : 'btn danger',
                type: 'button',
                onkeydown: (e) => e.stopPropagation(),
                onclick: async (e) => {
                  e.stopPropagation();
                  await consolePost('/api/devices/kill-switch', {
                    target: d.id, active: !d.isolated,
                    reason: d.isolated ? 'Released from Console' : `Isolated ${label} from Console`,
                  });
                  await poll();
                },
              }, d.isolated ? 'Release' : 'Isolate')
              : null,
            el('button', { class: 'btn', type: 'button', 'aria-label': `Manage ${label}`, onkeydown: (e) => e.stopPropagation(), onclick: (e) => { e.stopPropagation(); manageDevice(d.id); } }, 'Manage'),
            canManageDevices()
              ? el('button', { class: 'btn danger', type: 'button', 'aria-label': `Remove ${label}`, onkeydown: (e) => e.stopPropagation(), onclick: (e) => { e.stopPropagation(); removeDevice(d.id); } }, 'Remove')
              : null)),
      ], () => { state.device = d.id; location.hash = '#evidence'; }, `Device ${label}`);
    })))),
    el('p', { class: 'note' }, `Decision counts cover: ${RANGES.find(([k]) => k === state.range)[1].toLowerCase()} (change it on Overview).`));
}

// ---------------------------------------------------------------- agents (coding, autonomous, agentic browsers)

function inventoryRows() {
  const rows = [];
  for (const [device, inv] of Object.entries(state.inventory)) for (const a of inv.items) rows.push({ device, seen: inv.ts, ...a });
  return rows.sort((x, y) => agentRisk(y) - agentRisk(x));
}

function mountAgents(main) {
  fill(main,
    el('section', { class: 'kpis', id: 'agent-kpis', 'aria-label': 'AI agent summary' }),
    card('By agent', 'Each catalog agent found on at least one device.', el('div', { id: 'by-agent' })),
    card('Installations', 'One row per installation, highest risk first. Select a row for its findings, skills, MCP servers and how to connect it.',
      el('div', { id: 'agent-table' })),
    card('Requests from workstations', 'What people on linked workstations asked to have approved, and what people here asked for. Approve or block it for their device, its group or all workstations, then publish: they see the answer in the policy their device runs. Dismiss takes one off the list and sends no reply.',
      requestForm(),
      el('div', { id: 'requests-inbox' }),
      el('p', { class: 'note', id: 'requests-msg', role: 'status', 'aria-live': 'polite' })),
    card('Skills & MCP servers across the fleet', 'Every MCP server and skill reported by linked workstations, and the MCP servers their AIs called, plus draft policy rules. Approve or block globally or per AI, then publish. Pick a device to see what it has and set policy for it, its group or everyone.',
      el('div', { class: 'toolbar filters', id: 'fleet-items-filters' }),
      el('div', { class: 'toolbar filters', id: 'fleet-items-where' }),
      el('div', { class: 'toolbar filters', id: 'fleet-items-add' }),
      el('div', { id: 'fleet-items' }),
      el('p', { class: 'note', id: 'fleet-items-msg', role: 'status', 'aria-live': 'polite' })),
    el('section', { class: 'card publish', id: 'publish', 'aria-live': 'polite' }));
  state.draft = null;
  state.draftFor = undefined;
  state.itemsSig = '';
  state.inboxSig = '';
}

function ccItemPolicyChoice(data, agentId, kind, name) {
  const spec = data?.agents?.[agentId] || {};
  const reg = (kind === 'mcp' ? data?.mcp_registry : data?.skills_registry) || {};
  const appKey = kind === 'mcp' ? 'mcp_approved' : 'skills_approved';
  const blkKey = kind === 'mcp' ? 'mcp_blocked' : 'skills_blocked';
  const inArr = (arr) => Array.isArray(arr) && arr.includes(name);
  const entry = reg[name];
  const applies = entry && (!Array.isArray(entry.agents) || !entry.agents.length || entry.agents.includes(agentId));
  if (inArr(spec[blkKey])) return 'agent:blocked';
  if (applies && entry.status === 'blocked') return 'global:blocked';
  if (kind === 'mcp' && inArr(spec.mcp_ask)) return 'agent:ask';
  if (inArr(spec[appKey])) return 'agent:approved';
  if (kind === 'mcp' && applies && entry.status === 'ask') return 'global:ask';
  if (applies && entry.status !== 'blocked') return 'global:approved';
  return '';
}

function ccSaveItemPolicy(agentId, kind, name, choice, where, onDone) {
  return saveDraft((n) => {
    const appKey = kind === 'mcp' ? 'mcp_approved' : 'skills_approved';
    const blkKey = kind === 'mcp' ? 'mcp_blocked' : 'skills_blocked';
    const regKey = kind === 'mcp' ? 'mcp_registry' : 'skills_registry';
    const dropFromAgent = (id) => {
      const a = n.agents?.[id];
      if (!a) return;
      for (const k of [appKey, blkKey, 'mcp_ask']) {
        if (!Array.isArray(a[k])) continue;
        const next = a[k].filter((x) => x !== name);
        if (next.length) a[k] = next; else delete a[k];
      }
    };
    const ensureReg = () => { n[regKey] = n[regKey] || {}; return n[regKey]; };
    if (['agent:approved', 'agent:ask', 'agent:blocked'].includes(choice)) {
      if (!n.agents[agentId]) return;
      dropFromAgent(agentId);
      const k = { 'agent:approved': appKey, 'agent:ask': 'mcp_ask', 'agent:blocked': blkKey }[choice];
      n.agents[agentId][k] = [...new Set([...(n.agents[agentId][k] || []), name])];
      // A global block would still win over this AI's own choice; a global ask loses to it, so it stays for the others.
      if (choice !== 'agent:blocked' && n[regKey]?.[name]?.status === 'blocked') delete n[regKey][name];
    } else if (['global:approved', 'global:ask', 'global:blocked'].includes(choice)) {
      for (const id of Object.keys(n.agents || {})) dropFromAgent(id);
      const reg = ensureReg();
      const prev = reg[name] || {};
      if (choice === 'global:approved') {
        reg[name] = kind === 'mcp' ? { sha256: prev.sha256 || '' } : { status: 'approved' };
      } else {
        reg[name] = { ...(prev.sha256 ? { sha256: prev.sha256 } : {}), status: choice === 'global:ask' ? 'ask' : 'blocked' };
      }
    } else {
      dropFromAgent(agentId);
      if (n[regKey]?.[name]) {
        delete n[regKey][name];
        if (!Object.keys(n[regKey]).length && regKey === 'skills_registry') delete n[regKey];
      }
    }
  }, 'Saved in the draft. Publish it to enforce on linked workstations.').then((ok) => {
    const elMsg = where ? $(where) : null;
    if (elMsg) elMsg.textContent = state.settingsMsg;
    if (ok && onDone) onDone();
    return ok;
  });
}

function ccItemPolicySelect(data, agentId, kind, name, editable, where, onDone) {
  const choice = ccItemPolicyChoice(data, agentId, kind, name);
  // Only where the policy folder's toolcall.rego has the rule: it is copied once, so an older AgentTame Hub lacks it,
  // and devices would block "this AI" and pass "all AIs" unasked.
  const canAsk = kind === 'mcp' && ((state.draft?.rules || []).some((r) => r.id === 'WS-MCP-04') || choice.endsWith(':ask'));
  const s = el('select', {
    class: `input${choice ? ' changed' : ''}`,
    'aria-label': `Draft policy for ${name} on ${agentName(agentId)}`,
    disabled: !editable,
    onchange: (e) => ccSaveItemPolicy(agentId, kind, name, e.target.value, where, onDone),
  }, [
    ['', kind === 'mcp' ? 'Unapproved' : 'Unreviewed'],
    ['agent:approved', 'Approved (this AI)'],
    ...(canAsk ? [['agent:ask', 'Ask every time (this AI)']] : []),
    ['agent:blocked', 'Blocked (this AI)'],
    ['global:approved', 'Approved (all AIs)'],
    ...(canAsk ? [['global:ask', 'Ask every time (all AIs)']] : []),
    ['global:blocked', 'Blocked (all AIs)'],
  ].map(([v, t]) => el('option', { value: v }, t)));
  s.value = choice;
  return s;
}

const ITEM_LISTS = { mcp: { approved: 'mcp_approved', ask: 'mcp_ask', blocked: 'mcp_blocked' }, skill: { approved: 'skills_approved', blocked: 'skills_blocked' } };

/** An item's policy choice (see `ccItemPolicyChoice`) as `dev` runs it: the catalog's lists with its group's and its own
 *  added, as `for_device` in lib.rs does. `omit` leaves out the 'group' or 'device' layer: what applies without it. */
function effectiveChoice(data, dev, agentId, kind, name, omit) {
  const spec = { ...(data.agents?.[agentId] || {}) };
  const layers = [omit === 'group' ? null : groupOf(data, dev)?.[1].assignments?.[agentId], omit === 'device' ? null : data.assignments?.[dev]?.[agentId]];
  for (const layer of layers) {
    for (const key of Object.values(ITEM_LISTS[kind])) if (layer?.[key]?.length) spec[key] = [...new Set([...(spec[key] || []), ...layer[key]])];
  }
  return ccItemPolicyChoice({ ...data, agents: { ...data.agents, [agentId]: spec } }, agentId, kind, name);
}

/** The status word for a policy choice, as `itemStatusPill` takes it. */
const choiceStatus = (choice, kind) => choice.split(':')[1] || (kind === 'mcp' ? 'unapproved' : 'unreviewed');

/**
 * MCP servers AIs called, by device, as the name their tool calls carry (the one a rule must match). Some are in no config
 * file for a scan to find (the desktop app's own), so the evidence is the only place they show up.
 */
let seenCache = { key: '', rows: [] };
function seenMcp() {
  const key = `${state.records.length}:${state.records.length ? ts(state.records[state.records.length - 1]) : 0}`;
  if (seenCache.key === key) return seenCache.rows;
  const found = new Map();
  for (const r of state.records) {
    const t = r.body.call.tool;
    if (t?.kind === 'mcp' && t.server && r.body.call.agent) found.set(`${deviceOf(r)}\u0000${r.body.call.agent}\u0000${t.server}`, { device: deviceOf(r), agent: r.body.call.agent, name: String(t.server) });
  }
  seenCache = { key, rows: [...found.values()] };
  return seenCache.rows;
}

/** Where a change in policy applies for the device the table is narrowed to: it, its group, or everyone. */
function itemsScope(data) {
  const dev = state.itemsDevice;
  const group = dev ? groupOf(data, dev) : null;
  const where = state.itemsWhere === 'group' && !group ? 'device' : state.itemsWhere;
  return !dev || where === 'fleet' ? { kind: 'fleet' } : where === 'group' ? { kind: 'group', id: group[0] } : { kind: 'device', id: dev };
}

/** Sets one item's policy for a device or a group (`scope` is `{kind, id}`): '' leaves it to what it inherits. */
function setScopedItem(scope, agentId, kind, name, choice, where) {
  const lists = ITEM_LISTS[kind];
  const entry = (scope.kind === 'group' ? state.draft.data.groups?.[scope.id]?.assignments : state.draft.data.assignments?.[scope.id])?.[agentId] || {};
  const patch = Object.fromEntries(Object.values(lists).map((key) => [key, (entry[key] || []).filter((x) => x !== name)]));
  if (choice) patch[lists[choice]].push(name);
  return assign(scope.kind === 'group' ? { group: scope.id } : scope.id, agentId, patch).then((ok) => {
    const note = where ? $(where) : null;
    if (note) note.textContent = state.settingsMsg;
    return ok;
  });
}

/** An item's policy at a device or a group. Below the catalog nothing can lift a block, or an ask-every-time: a choice
 *  here can only add to what it inherits, so what cannot change the answer is not offered. */
function scopedPolicySelect(data, scope, agentId, kind, name, editable, where) {
  const lists = ITEM_LISTS[kind];
  const entry = (scope.kind === 'group' ? data.groups?.[scope.id]?.assignments : data.assignments?.[scope.id])?.[agentId] || {};
  const here = Object.keys(lists).find((c) => (entry[lists[c]] || []).includes(name)) || '';
  const inherited = effectiveChoice(data, state.itemsDevice, agentId, kind, name, scope.kind);
  const fixed = inherited.endsWith(':blocked');
  const known = Boolean(data.agents?.[agentId]);
  const options = [['', `Inherit (${itemStatusInfo(choiceStatus(inherited, kind))[2]})`],
    ...(fixed || inherited === 'agent:ask' ? [] : [['approved', 'Approved here']]),
    ...(kind === 'mcp' && !fixed ? [['ask', 'Ask every time here']] : []),
    ...(fixed ? [] : [['blocked', 'Blocked here']])];
  if (here && !options.some(([v]) => v === here)) options.push([here, `${here} here (no effect)`]);
  const s = el('select', {
    class: `input${here ? ' changed' : ''}`,
    'aria-label': `Policy for ${name} on ${scope.kind === 'group' ? 'the group' : deviceName(scope.id)}`,
    disabled: !editable || !known || (fixed && !here),
    title: !known ? 'This AI is not in the catalog, so only All workstations can set it.' : fixed ? 'Blocked for everyone: lift that under All workstations.' : null,
    onchange: (e) => setScopedItem(scope, agentId, kind, name, e.target.value, where),
  }, options.map(([v, t]) => el('option', { value: v }, t)));
  s.value = here;
  return s;
}

function ccFleetItems(data, installs, seen = [], dev = '') {
  const map = new Map();
  const add = (key, base) => {
    if (!map.has(key)) map.set(key, { ...base, devices: new Set(), on: 0, off: 0 });
    return map.get(key);
  };
  for (const r of installs) {
    const label = r.name || agentName(r.agent);
    for (const m of r.mcp_items || []) {
      const e = add(`mcp:${r.agent}:${m.name}`, {
        kind: 'mcp', agent: r.agent, agentLabel: label, name: m.name,
        scope: m.transport || 'stdio', description: (m.auto_approve || []).length ? `Auto-approve: ${m.auto_approve.join(', ')}` : '',
      });
      e.devices.add(r.device);
      if (m.enabled) e.on += 1; else e.off += 1;
    }
    for (const s of r.skill_items || []) {
      const e = add(`skill:${r.agent}:${s.name}`, {
        kind: 'skill', agent: r.agent, agentLabel: label, name: s.name,
        scope: s.scope || 'user', description: s.description || '', has_scripts: Boolean(s.has_scripts),
      });
      e.devices.add(r.device);
      if (s.enabled) e.on += 1; else e.off += 1;
    }
  }
  for (const m of seen) {
    const e = add(`mcp:${m.agent}:${m.name}`, { kind: 'mcp', agent: m.agent, agentLabel: data?.agents?.[m.agent]?.name || agentName(m.agent), name: m.name, scope: 'seen', description: 'Seen in tool calls' });
    e.devices.add(m.device);
  }
  const agents = dev ? {} : data?.agents || {}; // for one device: what it has, not every rule written down
  for (const [id, spec] of Object.entries(agents)) {
    const label = spec.name || agentName(id);
    for (const [kind, keys] of [['mcp', ['mcp_blocked', 'mcp_ask', 'mcp_approved']], ['skill', ['skills_blocked', 'skills_approved']]]) {
      for (const k of keys) {
        for (const name of spec[k] || []) {
          add(`${kind}:${id}:${name}`, { kind, agent: id, agentLabel: label, name, scope: 'policy', description: '' });
        }
      }
    }
  }
  for (const [kind, regKey] of dev ? [] : [['mcp', 'mcp_registry'], ['skill', 'skills_registry']]) {
    for (const name of Object.keys(data?.[regKey] || {})) {
      if (![...map.values()].some((e) => e.kind === kind && e.name === name)) {
        add(`${kind}::${name}`, { kind, agent: '', agentLabel: 'All AIs (global)', name, scope: 'policy', description: '' });
      }
    }
  }
  return [...map.values()].map((e) => {
    const regStatus = data?.[e.kind === 'mcp' ? 'mcp_registry' : 'skills_registry']?.[e.name]?.status;
    const catalogChoice = () => (dev ? effectiveChoice(data, dev, e.agent, e.kind, e.name) : ccItemPolicyChoice(data, e.agent, e.kind, e.name));
    const choice = e.agent ? catalogChoice() : `global:${['blocked', 'ask'].includes(regStatus) ? regStatus : 'approved'}`;
    const effStatus = ['blocked', 'ask', 'approved'].find((st) => choice.endsWith(`:${st}`)) || (e.kind === 'mcp' ? 'unapproved' : 'unreviewed');
    return { ...e, effStatus };
  }).sort((x, y) =>
    Number(x.scope === 'builtin') - Number(y.scope === 'builtin')
    || Number(y.effStatus === 'blocked') - Number(x.effStatus === 'blocked')
    || x.kind.localeCompare(y.kind)
    || x.name.localeCompare(y.name));
}

function renderFleetItems(force = false) {
  const box = $('#fleet-items');
  const filtersBox = $('#fleet-items-filters');
  const addBox = $('#fleet-items-add');
  if (!box || !filtersBox) return;
  const dev = state.itemsDevice;
  const installs = inventoryRows().filter((r) => !dev || r.device === dev);
  const seen = seenMcp().filter((s) => !dev || s.device === dev);
  const data = state.draft?.data || state.bundle?.data || {};
  const editable = Boolean(state.draft?.editable && !state.draft?.error);
  const catalogIds = Object.entries(data.agents || {})
    .sort(([, a], [, b]) => (a.name || '').localeCompare(b.name || ''))
    .map(([id, a]) => [id, a.name || id]);

  if (!filtersBox.firstChild) {
    const agentPick = el('select', {
      class: 'input', id: 'cc-items-agent', 'aria-label': 'Filter by AI agent',
      onchange: (e) => { state.itemsAgent = e.target.value; renderFleetItems(true); },
    });
    const kindOpts = [['all', 'All'], ['mcp', 'MCP servers'], ['skill', 'Skills']];
    const kindSeg = el('div', { class: 'seg', role: 'group', 'aria-label': 'Item type' },
      kindOpts.map(([v, text]) => el('button', {
        type: 'button', 'aria-pressed': String(v === state.itemsKind), 'data-kind': v,
        onclick: () => {
          state.itemsKind = v;
          for (const b of kindSeg.children) b.setAttribute('aria-pressed', String(b.dataset.kind === v));
          renderFleetItems(true);
        },
      }, text)));
    const statusPick = el('select', {
      class: 'input', 'aria-label': 'Filter by status',
      onchange: (e) => { state.itemsStatus = e.target.value; renderFleetItems(true); },
    }, [['', 'All statuses'], ['approved', 'Approved'], ['ask', 'Ask every time (MCP)'], ['blocked', 'Blocked'], ['unapproved', 'Unapproved (MCP)'], ['unreviewed', 'Unreviewed (Skills)']]
      .map(([v, t]) => el('option', { value: v }, t)));
    const scopePick = el('select', {
      class: 'input', 'aria-label': 'Filter by scope',
      onchange: (e) => { state.itemsScope = e.target.value; renderFleetItems(true); },
    }, [['all', 'All scopes'], ['addon', 'User & plugins only'], ['builtin', 'Built-in only']]
      .map(([v, t]) => el('option', { value: v }, t)));
    const search = el('input', {
      class: 'input', type: 'search', placeholder: 'Search skills or MCP servers', 'aria-label': 'Search fleet skills and MCP servers',
      value: state.itemsQuery,
      oninput: (e) => { state.itemsQuery = e.target.value; renderFleetItems(true); },
    });
    const devicePick = el('select', {
      class: 'input', id: 'cc-items-device', 'aria-label': 'Show one device',
      onchange: (e) => { state.itemsDevice = e.target.value; renderFleetItems(true); },
    });
    fill(filtersBox, devicePick, agentPick, kindSeg, statusPick, scopePick, search);

    const addKind = el('select', { class: 'input', 'aria-label': 'Rule type' },
      [['mcp', 'MCP server'], ['skill', 'Skill']].map(([v, t]) => el('option', { value: v }, t)));
    const addName = el('input', { class: 'input mono', placeholder: 'Name, e.g. github or weather', 'aria-label': 'Skill or MCP server name' });
    const addAgent = el('select', { class: 'input', id: 'cc-items-add-agent', 'aria-label': 'Target AI' });
    const addAct = el('select', { class: 'input', 'aria-label': 'Action' },
      [['approved', 'Approve'], ['blocked', 'Block']].map(([v, t]) => el('option', { value: v }, t)));
    const addBtn = el('button', { class: 'btn', type: 'submit', id: 'cc-items-add-btn' }, 'Add rule');
    fill(addBox, el('form', {
      class: 'toolbar',
      onsubmit: (e) => {
        e.preventDefault();
        const name = addName.value.trim();
        if (!name) return ($('#fleet-items-msg').textContent = 'Enter a skill or MCP server name.');
        const ag = addAgent.value;
        const choice = ag ? `agent:${addAct.value}` : `global:${addAct.value}`;
        addName.value = '';
        ccSaveItemPolicy(ag, addKind.value, name, choice, '#fleet-items-msg');
      },
    }, addKind, addName, addAgent, addAct, addBtn));
  }

  const deviceIds = [...new Set([...state.devices.map((x) => x.device_id), ...Object.keys(state.inventory)])].sort();
  const sig = JSON.stringify([catalogIds.map(([id]) => id), editable, state.bundle?.sha256, installs.length, seen.length, dev, state.itemsWhere, deviceIds, state.deviceNames]);
  if (!force && sig === state.itemsSig) return;
  state.itemsSig = sig;

  const devicePick = $('#cc-items-device');
  if (devicePick) {
    fill(devicePick, [['', 'All devices'], ...deviceIds.map((id) => [id, deviceOptionLabel(id)])].map(([v, t]) => el('option', { value: v }, t)));
    devicePick.value = deviceIds.includes(dev) ? dev : '';
    if (devicePick.value !== dev) state.itemsDevice = '';
  }
  const scope = itemsScope(data);
  const group = state.itemsDevice ? groupOf(data, state.itemsDevice) : null;
  fill($('#fleet-items-where'), state.itemsDevice
    ? [el('span', { class: 'small muted' }, 'A change in policy applies to'),
      segmented('Where a change applies', [['device', 'This device'], ...(group ? [['group', `Its group (${group[1].name})`]] : []), ['fleet', 'All workstations']],
        scope.kind, (k) => { state.itemsWhere = k; renderFleetItems(true); })]
    : null);

  const agentPick = $('#cc-items-agent');
  if (agentPick) {
    fill(agentPick, [['', 'All AIs'], ...catalogIds].map(([v, t]) => el('option', { value: v }, t)));
    agentPick.value = state.itemsAgent;
  }
  const addAgent = $('#cc-items-add-agent');
  if (addAgent) {
    const prev = addAgent.value;
    fill(addAgent, [['', 'All AIs (global)'], ...catalogIds].map(([v, t]) => el('option', { value: v }, t)));
    addAgent.value = prev;
  }
  if (addBox) for (const f of addBox.querySelectorAll('input, select, button')) f.disabled = !editable;

  const q = state.itemsQuery.trim().toLowerCase();
  const rows = ccFleetItems(data, installs, seen, state.itemsDevice).filter((e) => {
    if (state.itemsAgent && e.agent !== state.itemsAgent) return false;
    if (state.itemsKind !== 'all' && e.kind !== state.itemsKind) return false;
    if (state.itemsStatus && e.effStatus !== state.itemsStatus) return false;
    if (state.itemsScope === 'addon' && e.scope === 'builtin') return false;
    if (state.itemsScope === 'builtin' && e.scope !== 'builtin') return false;
    if (q && !`${e.name} ${e.agentLabel} ${e.description || ''} ${e.scope}`.toLowerCase().includes(q)) return false;
    return true;
  });

  if (!rows.length) {
    return fill(box, emptyState('No skills or MCP servers match', 'Linked devices report installed skills and MCP servers on every scan, or add a rule above.'));
  }
  const fallbackAgent = catalogIds[0]?.[0] || '';
  fill(box, el('div', { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': 'Fleet skills and MCP servers' },
    el('table', { class: 'tbl wide narrow' },
      el('thead', {}, el('tr', {}, (state.itemsDevice
        ? ['Type', 'Name', 'AI', 'On this device', `Policy: ${{ fleet: 'all workstations', group: 'its group', device: 'this device' }[scope.kind]}`, 'Status here']
        : ['Type', 'Name', 'AI', 'Devices', 'Policy', 'Status']).map((h) => el('th', { scope: 'col' }, h)))),
      el('tbody', {}, rows.slice(0, prefs.rows).map((e) => el('tr', {},
        el('td', { class: 'nowrap' }, el('span', { class: 'tag' }, e.kind === 'mcp' ? 'MCP' : 'Skill'), ' ', e.scope ? el('span', { class: 'tag' }, e.scope) : null),
        el('td', {},
          el('div', { class: e.kind === 'mcp' ? 'rule-id mono' : 'rule-id' }, e.name),
          e.description ? el('div', { class: 'item-desc' }, e.description) : null,
          e.has_scripts ? el('div', { class: 'item-meta' }, el('span', { class: 'tag' }, 'scripts/')) : null),
        el('td', { class: 'nowrap' }, e.agentLabel),
        el('td', { class: 'nowrap', title: [...e.devices].map(deviceName).join(', ') || null },
          state.itemsDevice ? (e.on ? 'On' : e.off ? 'Off' : 'Seen in tool calls')
            : e.on + e.off === 0 && e.devices.size ? `${fmt.int(e.devices.size)} (seen in tool calls)`
              : e.devices.size ? `${fmt.int(e.devices.size)} (${fmt.int(e.on)} on${e.off ? `, ${fmt.int(e.off)} off` : ''})` : 'Policy only'),
        el('td', {}, scope.kind === 'fleet'
          ? ccItemPolicySelect(data, e.agent || fallbackAgent, e.kind, e.name, editable, '#fleet-items-msg')
          : scopedPolicySelect(data, scope, e.agent, e.kind, e.name, editable, '#fleet-items-msg')),
        el('td', {}, itemStatusPill(e.effStatus))))))));
}

/** Requests nobody has answered: those the console has not decided, whose item is not already approved, asked about or
 *  blocked for that device, with the same thing asked twice as one. */
function pendingRequests(data) {
  const done = new Set(state.decided.map((d) => `${d.device}\u0000${d.id}`));
  const groups = new Map();
  for (const q of state.requests.values()) {
    if (done.has(`${q.device}\u0000${q.id}`)) continue;
    const key = [q.device, q.agent, q.kind, q.name].join('\u0000');
    const g = groups.get(key);
    if (!g) groups.set(key, { ...q, ids: [q.id] });
    else {
      g.ids.push(q.id);
      if (q.ts > g.ts) Object.assign(g, { ts: q.ts, reason: q.reason || g.reason, uid: q.uid });
    }
  }
  return [...groups.values()].filter((q) => !effectiveChoice(data, q.device, q.agent, q.kind, q.name)).sort((a, b) => b.ts - a.ts);
}

/** Evidence's device id for requests made in this console (see `CONSOLE_DEVICE` in cc.rs): not a workstation, so only "All workstations" fits. */
const CONSOLE_DEVICE = 'console';

/** Ask for an MCP server or a skill from here, any role: it joins the inbox below for an administrator to answer. */
function requestForm() {
  const kind = el('select', { class: 'input', id: 'request-kind', 'aria-label': 'What to ask for' }, el('option', { value: 'mcp' }, 'MCP server'), el('option', { value: 'skill' }, 'Skill'));
  const agent = el('select', { class: 'input', id: 'request-agent', 'aria-label': 'Which AI it is for' });
  const name = el('input', { class: 'input', id: 'request-name', placeholder: 'Name, e.g. github', maxlength: 128, required: true, 'aria-label': 'Name of the MCP server or skill' });
  const reason = el('input', { class: 'input', id: 'request-reason', placeholder: 'Why (optional)', maxlength: 500, size: 30, 'aria-label': 'Why it is needed' });
  const submit = async (e) => {
    e.preventDefault();
    const msg = $('#requests-msg');
    try {
      await consolePost('/api/requests/new', { kind: kind.value, agent: agent.value, name: name.value, reason: reason.value });
      name.value = reason.value = '';
      msg.textContent = 'Requested: it is in the list below.';
      await poll();
    } catch (err) {
      msg.textContent = `Not requested: ${err.message || err}`;
    }
  };
  return el('form', { class: 'toolbar', id: 'request-form', onsubmit: submit }, kind, agent, name, reason, el('button', { class: 'btn', type: 'submit' }, 'Make request'));
}

/** Offer the policy's AIs (the same catalog the server checks a request against), keeping the choice made. */
function fillRequestAgents(data) {
  const agent = $('#request-agent');
  const ids = Object.keys(data.agents || {});
  if (!agent || ids.join() === [...agent.options].map((o) => o.value).join()) return;
  const chosen = agent.value;
  fill(agent, ids.map((id) => el('option', { value: id }, data.agents[id].name || agentName(id))));
  if (ids.includes(chosen)) agent.value = chosen;
}

/** Approve or block one request where `scopeKey` says (device, group or fleet), then record that it was answered. */
async function answerRequest(q, status, scopeKey) {
  const data = state.draft.data;
  if (status !== 'dismissed') {
    const scope = scopeKey === 'group' ? { kind: 'group', id: groupOf(data, q.device)[0] } : { kind: 'device', id: q.device };
    const ok = scopeKey === 'fleet'
      ? await ccSaveItemPolicy(q.agent, q.kind, q.name, `agent:${status === 'approved' ? 'approved' : 'blocked'}`, '#requests-msg')
      : await setScopedItem(scope, q.agent, q.kind, q.name, status === 'approved' ? 'approved' : 'blocked', '#requests-msg');
    if (!ok) return;
  }
  try {
    for (const id of q.ids) await consolePost('/api/requests', { device: q.device, id, status, scope: status === 'dismissed' ? '' : scopeKey });
    state.decided = (await getJSON('/api/requests'))?.decided || state.decided;
  } catch (e) {
    $('#requests-msg').textContent = `Not recorded: ${e.message || e}`;
  }
  renderRequestsInbox(true);
}

function renderRequestsInbox(force = false) {
  const box = $('#requests-inbox');
  if (!box) return;
  const data = state.draft?.data || state.bundle?.data || {};
  const editable = Boolean(state.draft?.editable && !state.draft?.error);
  fillRequestAgents(data);
  const list = pendingRequests(data);
  const sig = JSON.stringify([list.map((q) => q.ids), editable, state.deviceNames]);
  if (!force && sig === state.inboxSig) return;
  state.inboxSig = sig;
  if (!list.length) return fill(box, emptyState('No requests waiting', 'When someone on a linked workstation asks for an MCP server or a skill, it shows up here.'));
  fill(box, el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide narrow' },
    el('thead', {}, el('tr', {}, ['Asked', 'Device', 'AI', 'Wants', 'Why', 'Answer'].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, list.slice(0, 100).map((q) => {
      const group = groupOf(data, q.device);
      const known = Boolean(data.agents?.[q.agent]) && q.device !== CONSOLE_DEVICE;
      const where = el('select', { class: 'input', 'aria-label': `Where to answer the request for ${q.name}` },
        [...(known ? [['device', 'This device'], ...(group ? [['group', `Its group (${group[1].name})`]] : [])] : []), ['fleet', 'All workstations']]
          .map(([v, t]) => el('option', { value: v }, t)));
      const approve = el('button', { class: 'btn primary', type: 'button', onclick: () => answerRequest(q, 'approved', where.value) }, 'Approve');
      const block = el('button', { class: 'btn', type: 'button', onclick: () => answerRequest(q, 'blocked', where.value) }, 'Block');
      const dismiss = el('button', { class: 'btn', type: 'button', title: 'Take it off this list. The person gets no reply.', onclick: () => answerRequest(q, 'dismissed', '') }, 'Dismiss');
      // Below the catalog an approval cannot lift a block or an ask-every-time, so it is only offered where it would count.
      const sync = () => {
        const inherited = where.value === 'fleet' ? '' : effectiveChoice(data, q.device, q.agent, q.kind, q.name, where.value);
        const cannot = inherited.endsWith(':blocked') || inherited === 'agent:ask';
        approve.disabled = !editable || cannot;
        block.disabled = !editable;
        dismiss.disabled = !editable;
        approve.title = cannot ? 'It is blocked or set to ask every time for everyone: approve it under All workstations.' : '';
      };
      where.addEventListener('change', sync);
      sync();
      const fromConsole = q.device === CONSOLE_DEVICE;
      const qSub = [hasCustomDeviceName(q.device) ? q.device : null, q.uid != null ? `uid ${q.uid}` : null, q.by ? `by ${q.by}` : null].filter(Boolean).join(' · ');
      return el('tr', {},
        el('td', { class: 'nowrap', title: fullTime(q.ts) }, ago(q.ts)),
        el('td', { class: 'nowrap' }, el('div', { class: 'rule-id' }, fromConsole ? 'AgentTame Hub' : deviceName(q.device)), qSub ? el('div', { class: 'second' }, qSub) : null),
        el('td', { class: 'nowrap' }, data.agents?.[q.agent]?.name || agentName(q.agent)),
        el('td', {}, el('span', { class: 'tag' }, q.kind === 'mcp' ? 'MCP' : 'Skill'), ' ', el('span', { class: q.kind === 'mcp' ? 'rule-id mono' : 'rule-id' }, q.name)),
        el('td', { class: 'small' }, q.reason || '—'),
        el('td', {}, el('div', { class: 'toolbar' }, where, approve, block, dismiss)));
    })))),
  list.length > 100 ? el('p', { class: 'note' }, `${fmt.int(list.length - 100)} older requests are not shown: answer these first.`) : null);
}

function updateAgents() {
  if ((state.bundle?.sha256 || null) !== state.draftFor) loadDraft();
  renderPublish();
  renderRequestsInbox();
  renderFleetItems();
  const rows = inventoryRows();
  const devicesOf = (list) => new Set(list.map((r) => r.device)).size;
  const hookable = rows.filter((r) => r.hookable && r.mode !== 'monitor');
  const notGoverned = rows.filter(ungoverned);
  const autonomous = rows.filter((r) => r.class === 'autonomous');
  const blocked = rows.filter((r) => r.status === 'blocked');
  fill($('#agent-kpis'),
    tile('Installations', fmt.int(rows.length), `on ${fmt.int(devicesOf(rows))} devices`),
    tile('Autonomous agents', fmt.int(autonomous.length), `on ${fmt.int(devicesOf(autonomous))} devices`),
    tile('Not governed', fmt.int(notGoverned.length), `of ${fmt.int(hookable.length)} set to audit or govern that support hooks`, null, toneIf(notGoverned.length, 'serious')),
    tile('Critical findings', fmt.int(rows.reduce((n, r) => n + countFindings(r, 'critical'), 0)), 'exposed gateways, open DMs, no auth', null,
      toneIf(rows.reduce((n, r) => n + countFindings(r, 'critical'), 0), 'critical')),
    tile('Blocked but installed', fmt.int(blocked.length), blocked.length ? 'remove from these devices' : 'none', null, toneIf(blocked.length, 'critical')));
  if (!rows.length) {
    const none = emptyState('No agent inventory yet', 'Devices report the AI agents they find within one scan interval.');
    fill($('#by-agent'), none);
    return fill($('#agent-table'), none.cloneNode(true));
  }

  const groups = new Map();
  for (const r of rows) {
    const g = groups.get(r.agent) || { ...r, installs: 0, devices: new Set(), governed: 0, critical: 0, running: 0 };
    g.installs += 1;
    g.devices.add(r.device);
    g.governed += r.hooked ? 1 : 0;
    g.critical += countFindings(r, 'critical');
    g.running += r.running ? 1 : 0;
    groups.set(r.agent, g);
  }
  fill($('#by-agent'), el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide narrow' },
    el('thead', {}, el('tr', {}, ['Agent', 'Policy', 'Devices', 'Governed', 'Critical findings', 'Running'].map((h, i) => el('th', { scope: 'col', class: i > 1 ? 'num' : null }, h)))),
    el('tbody', {}, [...groups.values()].sort((a, b) => agentRisk(b) - agentRisk(a)).map((g) => el('tr', {},
      el('td', {}, el('div', { class: 'rule-id' }, g.name), el('div', { class: 'second' }, classLabel(g.class, 'Agent'))),
      el('td', {}, agentStatusPill(g.status)),
      el('td', { class: 'num' }, fmt.int(g.devices.size)),
      el('td', { class: 'num' }, g.hookable ? `${fmt.int(g.governed)} of ${fmt.int(g.installs)}` : 'no hook'),
      el('td', { class: 'num' }, fmt.int(g.critical)),
      el('td', { class: 'num' }, fmt.int(g.running))))))));

  fill($('#agent-table'), el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide' },
    el('thead', {}, el('tr', {}, ['Device', 'Agent', 'Policy', 'Level', 'Governance', 'Takes commands from', 'Top finding'].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, rows.map((r) => {
      const top = [...(r.findings || [])].sort((x, y) => SEVERITY_RANK[x.severity] - SEVERITY_RANK[y.severity])[0];
      const [tone, glyph] = top ? SEVERITY[top.severity] || SEVERITY.info : [];
      const devLabel = deviceName(r.device);
      return clickableRow([
        el('td', { class: 'nowrap', title: hasCustomDeviceName(r.device) ? `Device ID: ${r.device}` : null }, devLabel, el('div', { class: 'second' }, r.user ? `user ${r.user}` : 'all users')),
        el('td', { class: 'nowrap' }, r.name, el('div', { class: 'second' }, [CLASSES[r.class], r.running ? 'running' : ''].filter(Boolean).join(' · '))),
        el('td', {}, agentStatusPill(r.status)),
        el('td', {}, r.mode ? modePill(r.mode) : el('span', { class: 'muted' }, '—')),
        el('td', {}, governancePill(r)),
        el('td', {}, (r.channels || []).length ? el('div', { class: 'chips' }, r.channels.map((c) => el('span', { class: 'tag' }, CHANNELS[c] || c))) : el('span', { class: 'muted' }, '—')),
        el('td', { class: 'rule' }, top
          ? el('div', { class: 'finding' }, statusIcon(tone, glyph), el('span', {}, top.title), (r.findings.length > 1) ? el('span', { class: 'detail' }, `+${r.findings.length - 1} more`) : null)
          : el('span', { class: 'muted' }, 'No findings')),
      ], () => openInstallationDrawer(r), `${r.name} on ${devLabel}`);
    })))));
}

function openInstallationDrawer(r) {
  const data = state.draft?.data || state.bundle?.data || {};
  const editable = Boolean(state.draft?.editable && !state.draft?.error);
  const where = '#inst-drawer-msg';
  const renderSectionItems = (items, kind) => (items.length
    ? el('div', { class: 'item-list' }, items.map((it) => el('div', { class: `item-row${it.enabled ? '' : ' item-off'}` },
      el('div', { class: 'item-row-head' },
        el('span', { class: kind === 'mcp' ? 'rule-id mono' : 'rule-id' }, it.name),
        itemStatusPill(it.status),
        el('span', { class: 'tag' }, it.enabled ? 'On' : 'Off')),
      el('div', { class: 'item-desc' }, (kind === 'mcp' ? summarizeMcp(it) : summarizeSkill(it)).headline),
      it.source ? el('div', { class: 'item-source mono' }, it.source) : null,
      el('div', { class: 'item-row-controls' },
        ccItemPolicySelect(data, r.agent, kind, it.name, editable, where, () => openInstallationDrawer(r))))))
    : el('p', { class: 'small muted' }, kind === 'mcp' ? 'No MCP servers reported.' : 'No skills reported.'));
  drawer.open(`${r.name} on ${deviceName(r.device)}`,
    summaryBox(summarizeAgent(r.agent, r, state.bundle?.data?.agents?.[r.agent])),
    section('Installation', agentCard(r, true, state.bundle?.data?.rulesets)),
    section('MCP servers', renderSectionItems(r.mcp_items || [], 'mcp')),
    section('Skills', renderSectionItems(r.skill_items || [], 'skill')),
    section('Last reported', el('p', { class: 'small' }, `${ago(r.seen)} (${fullTime(r.seen)})`)),
    el('p', { class: 'note', id: 'inst-drawer-msg', role: 'status', 'aria-live': 'polite' }),
    section('Raw record', el('pre', { class: 'code' }, JSON.stringify(r, null, 2))));
}

// ---------------------------------------------------------------- evidence

function mountEvidence(main) {
  const device = el('select', { class: 'input', id: 'f-device', 'aria-label': 'Device', onchange: (e) => { state.device = e.target.value; updateEvidence(); } });
  const effect = el('select', { class: 'input', 'aria-label': 'Decision', onchange: (e) => { state.effect = e.target.value; updateEvidence(); } },
    [['', 'All decisions'], ['deny', 'Blocked'], ['ask', 'Needs approval'], ['allow', 'Allowed']].map(([v, t]) => el('option', { value: v, selected: v === state.effect }, t)));
  const search = el('input', {
    class: 'input', type: 'search', placeholder: 'Search commands, paths, rules', 'aria-label': 'Search evidence', value: state.q,
    oninput: (e) => { state.q = e.target.value; updateEvidence(); },
  });
  fill(main,
    el('div', { class: 'toolbar' }, device, effect, search,
      el('button', { class: 'btn', type: 'button', onclick: () => syncLogs(state.device, '#evidence-msg') }, 'Sync logs')),
    el('p', { class: 'note', id: 'evidence-msg', role: 'status', 'aria-live': 'polite' }),
    card('Evidence', 'Every decision the fleet reported, newest first. Select a row for the full record.', el('div', { id: 'evtable' })));
}

function updateEvidence() {
  const select = $('#f-device');
  const ids = [...new Set([...state.devices.map((d) => d.device_id), ...state.records.map(deviceOf)])].sort();
  const options = [['', 'All devices'], ...ids.map((id) => [id, deviceOptionLabel(id)])];
  const optKey = JSON.stringify(options);
  if (select.dataset.key !== optKey) {
    select.dataset.key = optKey;
    fill(select, options.map(([v, t]) => el('option', { value: v }, t)));
  }
  select.value = state.device;
  const q = state.q.trim().toLowerCase();
  const rows = state.records.filter((r) => (!state.device || deviceOf(r) === state.device)
    && (!state.effect || effectOf(r) === state.effect)
    && (!q || JSON.stringify(r.body).toLowerCase().includes(q) || deviceName(deviceOf(r)).toLowerCase().includes(q)));
  const shown = rows.slice(-300).reverse();
  const box = $('#evtable');
  if (!shown.length) {
    return fill(box, state.records.length
      ? emptyState('Nothing matches', 'Try another device, decision or search term.')
      : emptyState('No evidence yet', 'Decisions appear here within one upload interval of happening on a device.'));
  }
  fill(box, el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide' },
    el('thead', {}, el('tr', {}, ['Time', 'Device', 'Agent', 'Detail', 'Decision', 'Rule', 'Rev.'].map((h, i) => el('th', { scope: 'col', class: i === 6 ? 'num' : null }, h)))),
    el('tbody', {}, shown.map((r) => {
      const call = r.body.call;
      const a = actionOf(call);
      const effect = effectOf(r);
      const devId = deviceOf(r);
      const devLabel = deviceName(devId);
      return clickableRow([
        el('td', { class: 'time' }, clock(ts(r))),
        el('td', { class: 'nowrap', title: hasCustomDeviceName(devId) ? `Device ID: ${devId}` : null }, devLabel, el('div', { class: 'second' }, call.uid != null ? `uid ${call.uid}` : 'user not attributed')),
        el('td', { class: 'agentcol' }, el('div', { class: 'nowrap' }, agentName(call.agent)), el('div', { class: 'second' }, [a.kind, a.origin].filter(Boolean).join(' · '))),
        el('td', { class: 'detail mono', title: a.detail }, a.detail || '—'),
        el('td', { class: 'fit' }, decisionCell(effect, r.body.mode, call)),
        el('td', { class: 'rule' }, ruleCell(r.body.decision?.rules)),
        el('td', { class: 'num' }, r.body.revision ?? '—'),
      ], () => openEvidence(r), `${actionLabel(effect, r.body.mode, call)} (suggestion: ${SUGGESTIONS[effect]?.label || 'Decision'}) on ${devLabel}: ${a.kind} ${a.detail}`);
    })))),
    rows.length > shown.length ? el('p', { class: 'note' }, `Showing the newest ${fmt.int(shown.length)} of ${fmt.int(rows.length)} matching records. Narrow the filters to see older ones.`) : null);
}

function openEvidence(r) {
  const call = r.body.call;
  const a = actionOf(call);
  const effect = effectOf(r);
  const rules = r.body.decision?.rules || [];
  const devId = deviceOf(r);
  const pool = Object.values(state.inventory || {}).flatMap((inv) => inv.items || []).filter((i) => !call.agent || i.agent === call.agent);
  const skillName = detectSkillInCall(r.body);
  const skillDescription = skillName
    ? pool.flatMap((i) => i.skill_items || []).find((s) => s.name === skillName && s.description)?.description || ''
    : '';
  const mcpItem = call.tool?.kind === 'mcp' && call.tool?.server
    ? pool.flatMap((i) => i.mcp_items || []).find((m) => m.name === call.tool.server && (m.target || m.description))
    : null;
  drawer.open(`${actionLabel(effect, r.body.mode, call)} · ${a.kind}`,
    summaryBox(summarizeRecord(r.body, {
      agentLabel: agentName(call.agent),
      skillDescription,
      mcpSummary: mcpItem ? summarizeMcp(mcpItem).headline : '',
    })),
    section('Decision',
      kv([
        ['Policy decided', suggestionPill(effect)],
        ['What happened', actionPill(effect, r.body.mode, call)],
      ]),
      rules.map((rule) => {
        const [id, desc] = splitRule(rule);
        return el('div', {}, el('div', { class: 'rule-id' }, id), el('div', { class: 'rule-desc' }, desc));
      }),
      r.body.decision?.ruleset ? el('p', { class: 'small muted' }, `Rule set: ${rulesetName(state.bundle?.data?.rulesets, r.body.decision.ruleset)}`) : null,
      waivedNote(r.body.decision)),
    // Organization exceptions live in the policy data: saved in the draft, sent to every device on Publish.
    exceptionSection(call, r.body.decision, async (ex) => {
      if (!state.draft) await loadDraft();
      if (!state.draft?.editable) throw new Error(readOnlyReason(state.draft));
      const ok = await saveDraft((n) => { n.exceptions = withException(n.exceptions, ex); }, 'Saved in the draft. Publish it under Settings to send it to every device.');
      if (!ok) throw new Error(state.settingsMsg.replace(/^Not saved: /, ''));
      return state.settingsMsg;
    }),
    section('Tool call', kv(callFacts(call, 'On the device', r.body))),
    section('Device', kv([
      ['Device', deviceName(devId)],
      hasCustomDeviceName(devId) ? ['Device ID', el('span', { class: 'mono' }, devId)] : null,
      ['OS', OS_NAMES[r.resource?.['os.type']] || r.resource?.['os.type']],
      ['Agent version', r.resource?.['service.version'] ? `tamed ${r.resource['service.version']}` : null],
    ])),
    section('Evidence', kv([
      ['Decided on device', fullTime(r.body.ts_ms)],
      ['Received here', r.received_ms ? fullTime(r.received_ms) : null],
      ['Policy revision', r.body.revision ? `Revision ${r.body.revision}` : 'Local bootstrap policy'],
      ['Mode', isAppHistory(call) ? 'After the fact (read from Ollama app history)'
        : r.body.mode === 'observe' ? 'Observe only (not enforced)' : 'Enforced'],
    ])),
    section('Raw record', el('pre', { class: 'code' }, JSON.stringify(r, null, 2))));
}

// ---------------------------------------------------------------- policy

function mountPolicy(main) {
  const scope = el('div', { class: 'seg', role: 'group', 'aria-label': 'Which AIs' },
    [['here', 'On this device'], ['all', 'All catalog AIs']].map(([key, label]) => el('button', {
      type: 'button', 'aria-pressed': String(key === state.assignScope), 'data-scope': key,
      onclick: () => {
        state.assignScope = key;
        for (const b of scope.children) b.setAttribute('aria-pressed', String(b.dataset.scope === key));
        renderAssignments(true);
      },
    }, label)));
  fill(main,
    el('section', { class: 'card settings', 'aria-labelledby': 'assign-title' },
      el('div', { class: 'card-head' }, el('div', {},
        el('h2', { id: 'assign-title' }, 'Assignments by device'),
        el('p', {}, 'Fine-tune each AI on one device: its status, the lowest governance level allowed and its rule set there. Anything left at Catalog follows the AI catalog under Settings, or its group under Groups. Changes reach the device when you publish.'))),
      el('div', { class: 'toolbar filters' },
        el('select', { class: 'input', id: 'assign-device', 'aria-label': 'Device', onchange: (e) => { state.assignDevice = e.target.value; renderAssignments(true); } }),
        scope,
        el('input', {
          class: 'input', type: 'search', placeholder: 'Find an AI', 'aria-label': 'Find an AI', value: state.assignQuery,
          oninput: (e) => { state.assignQuery = e.target.value; renderAssignments(true); },
        })),
      el('div', { class: 'level-row', id: 'assign-wide' }),
      el('div', { id: 'assign-table' })),
    el('section', { class: 'card publish', id: 'publish', 'aria-live': 'polite' }),
    el('div', { id: 'policy', style: { display: 'grid', gap: '16px' } }));
  state.draft = null;
  state.draftFor = undefined; // updatePolicy loads the draft
  state.assignSig = '';
}

/** The group a device is in, `[id, group]`, in policy `data` (`data.groups.<id>.devices`); a device is in one at most. */
const groupOf = (data, dev) => Object.entries(data?.groups || {}).find(([, g]) => (g.devices || []).includes(dev));

/** What an AI gets where `mine` (a device's or a group's assignments entry) applies: its own entry, the entry's
 *  "every AI" rule set, then (for a device) its group's choices, then the catalog's: the order `for_device` in
 *  lib.rs layers them. `inherited` is the rule set it gets without an entry of its own, `base` its status and
 *  minimum level then, and `via` the group's name where a choice comes from the group rather than the catalog. */
function effective(data, id, mine, group) {
  const theirs = group?.assignments || {};
  const own = mine[id] || {};
  const grp = theirs[id] || {};
  const a = data.agents?.[id] || {};
  const sets = data.rulesets || {};
  const inherited = [mine['*']?.ruleset, grp.ruleset, theirs['*']?.ruleset, a.ruleset, data.default_ruleset].find((r) => sets[r]) || '';
  const base = { status: grp.status || a.status || 'restricted', min_mode: grp.min_mode || a.min_mode || '' };
  const via = (own) => (own && group ? group.name : '');
  return {
    own, base, inherited,
    status: own.status || base.status, min_mode: own.min_mode || base.min_mode, ruleset: sets[own.ruleset] ? own.ruleset : inherited,
    via: { status: via(grp.status), min_mode: via(grp.min_mode), ruleset: via(!mine['*']?.ruleset && (grp.ruleset || theirs['*']?.ruleset)) },
  };
}

const effectiveOn = (data, dev, id) => effective(data, id, data.assignments?.[dev] || {}, groupOf(data, dev)?.[1]);

/** Set (or with no `patch`, clear) one AI's assignment in the draft, on a device (`where` is its ID) or in a group
 *  (`{ group: id }`); an empty value clears a field. The agent `*` is every AI. */
function assign(where, agent, patch) {
  const empty = (v) => v == null || v === '' || (Array.isArray(v) && !v.length);
  return saveDraft((n) => {
    const holder = typeof where === 'string' ? (n.assignments ||= {}) : n.groups[where.group];
    const key = typeof where === 'string' ? where : 'assignments';
    const mine = holder[key] || {};
    const a = patch ? { ...mine[agent] } : {};
    for (const [k, v] of Object.entries(patch || {})) if (empty(v)) delete a[k]; else a[k] = v;
    if (Object.keys(a).length) mine[agent] = a; else delete mine[agent];
    if (Object.keys(mine).length) holder[key] = mine; else delete holder[key];
    if (typeof where === 'string' && !Object.keys(holder).length) delete n.assignments;
  }, typeof where === 'string' ? `Saved for ${deviceName(where)} in the draft. Publish it to send it to the device.`
    : 'Saved for the group in the draft. Publish it to send it to its workstations.');
}

const LEVEL_FLOORS = [['monitor', 'No minimum'], ['audit', 'At least Audit'], ['govern', 'Govern']];
const statusLabel = (v) => CATALOG_STATUS.find(([k]) => k === v)?.[1] || 'Restricted';
const floorLabel = (v) => LEVEL_FLOORS.find(([k]) => k === v)?.[1] || 'No minimum';

/** A choice that can be left to what the AI inherits: `via` names where from, the catalog unless a group says. */
function assignSelect(label, options, inheritedLabel, value, onPick, via = '') {
  const s = el('select', { class: `input${value ? ' changed' : ''}`, 'aria-label': label, onchange: (e) => onPick(e.target.value) },
    el('option', { value: '' }, `${via || 'Catalog'} (${inheritedLabel})`), options.map(([v, t]) => el('option', { value: v }, t)));
  s.value = value || '';
  return s;
}

function renderAssignments(force) {
  const box = $('#assign-table');
  const d = state.draft;
  if (!box || !d) return;
  const picker = $('#assign-device');
  if (!d.editable || d.error) {
    for (const f of $('#assign-title').closest('section').querySelectorAll('.toolbar .input, .toolbar button')) f.disabled = true;
    fill($('#assign-wide'));
    return fill(box, emptyState(d.error ? 'The policy folder could not be read' : (d.role === 'viewer' ? 'Viewer account (read-only)' : 'Read-only here'),
      readOnlyReason(d)));
  }
  const data = d.data || {};
  const all = data.assignments || {};
  const ids = [...new Set([...state.devices.map((x) => x.device_id), ...Object.keys(state.inventory), ...Object.keys(all)])].sort();
  if (!ids.includes(state.assignDevice)) state.assignDevice = ids[0] || '';
  const dev = state.assignDevice;
  const devLabel = deviceName(dev);
  const found = new Map(inventoryRows().filter((r) => r.device === dev).map((r) => [r.agent, r]));
  const sig = JSON.stringify([ids, [...found.keys()], state.deviceNames]);
  if (!force && sig === state.assignSig) return;
  state.assignSig = sig;

  const count = (id) => Object.keys(all[id] || {}).length;
  fill(picker, ids.length ? ids.map((id) => el('option', { value: id }, count(id) ? `${deviceOptionLabel(id)} · ${count(id)} assigned` : deviceOptionLabel(id))) : el('option', { value: '' }, 'No devices yet'));
  picker.value = dev;
  if (!dev) {
    fill($('#assign-wide'));
    return fill(box, emptyState('No devices yet', 'Devices appear here once a linked workstation checks in or reports its AI inventory.'));
  }

  const mine = all[dev] || {};
  const sets = data.rulesets || {};
  const setOptions = Object.keys(sets).map((id) => [id, sets[id].name || id]);
  fill($('#assign-wide'),
    setOptions.length ? [el('span', { class: 'rule-id' }, 'Every AI on this device'),
      assignSelect(`Rule set for every AI on ${devLabel}`, setOptions, 'each AI\'s own', sets[mine['*']?.ruleset] ? mine['*'].ruleset : '',
        (v) => assign(dev, '*', { ruleset: v })),
      el('span', { class: 'small muted' }, 'rule set, unless an AI has its own below')] : null,
    groupOf(data, dev) ? el('span', { class: 'small muted' }, ['In group ', el('a', { href: '#groups', onclick: () => { state.groupId = groupOf(data, dev)[0]; } }, groupOf(data, dev)[1].name),
      ': its choices apply wherever one is left at the catalog here.']) : null,
    el('span', { class: 'spacer' }),
    Object.keys(mine).length ? confirmButton('Clear this device', `Remove every assignment for ${devLabel}?`, () => saveDraft((n) => {
      delete n.assignments[dev];
      if (!Object.keys(n.assignments).length) delete n.assignments;
    }, `Cleared ${devLabel} in the draft. Publish it to send it to the device.`)) : null);

  const q = state.assignQuery.trim().toLowerCase();
  const rows = Object.entries(data.agents || {})
    .filter(([id]) => state.assignScope === 'all' || found.has(id) || mine[id])
    .filter(([id, a]) => !q || `${id} ${a.name || ''} ${CLASSES[a.class] || ''}`.toLowerCase().includes(q))
    .sort(([x, a], [y, b]) => (Boolean(mine[y]) - Boolean(mine[x])) || (found.has(y) - found.has(x)) || (a.name || x).localeCompare(b.name || y));
  if (!rows.length) {
    return fill(box, emptyState(q ? 'Nothing matches' : 'No AI found on this device',
      q ? 'Try another name.' : 'Select All catalog AIs to assign one before it is installed here.'));
  }
  fill(box, el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide narrow matrix' },
    el('thead', {}, el('tr', {}, ['AI', 'On this device', 'Status', 'Minimum level', 'Rule set', ''].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, rows.map(([id, a]) => {
      const eff = effectiveOn(data, dev, id);
      const r = found.get(id);
      const name = a.name || id;
      return el('tr', {},
        el('td', { class: 'agentcol' },
          el('button', { class: 'linklike rule-id', type: 'button', title: 'What this AI may do on this device', onclick: () => openAssignment(dev, id) }, name),
          el('div', { class: 'second' }, classLabel(a.class))),
        el('td', {}, r ? governancePill(r) : el('span', { class: 'muted' }, 'Not found')),
        el('td', {}, assignSelect(`Status of ${name} on ${devLabel}`, CATALOG_STATUS, statusLabel(eff.base.status), eff.own.status, (v) => assign(dev, id, { status: v }), eff.via.status)),
        el('td', {}, eff.status === 'blocked'
          ? el('span', { class: 'small muted' }, 'Govern: blocked AIs always are')
          : assignSelect(`Minimum level for ${name} on ${devLabel}`, LEVEL_FLOORS, floorLabel(eff.base.min_mode), eff.own.min_mode, (v) => assign(dev, id, { min_mode: v }), eff.via.min_mode)),
        el('td', {}, setOptions.length
          ? assignSelect(`Rule set for ${name} on ${devLabel}`, setOptions, rulesetName(sets, eff.inherited), sets[eff.own.ruleset] ? eff.own.ruleset : '', (v) => assign(dev, id, { ruleset: v }), eff.via.ruleset)
          : el('span', { class: 'small muted' }, 'No rule sets')),
        el('td', {}, mine[id] ? el('button', { class: 'btn', type: 'button', 'aria-label': `Reset ${name} on ${devLabel} to the catalog`, onclick: () => assign(dev, id, null) }, 'Reset') : null));
    })))),
    el('p', { class: 'note' }, `${fmt.int(rows.length)} AI${rows.length === 1 ? '' : 's'} shown. Highlighted choices are set for ${devLabel} only.`));
}

/** One AI on one device: where each choice comes from, and what every rule does to it there. */
function openAssignment(dev, id) {
  const data = state.draft.data;
  const a = data.agents[id];
  const eff = effectiveOn(data, dev, id);
  const sets = data.rulesets || {};
  const devLabel = deviceName(dev);
  const from = (own, via) => el('span', { class: 'small muted' }, own ? ` · set for ${devLabel}` : via ? ` · from the group ${via}` : ' · from the catalog');
  const r = inventoryRows().find((x) => x.device === dev && x.agent === id);
  drawer.open(`${a.name || id} on ${devLabel}`,
    section('In force after publishing', kv([
      ['Status', [agentStatusPill(eff.status), from(eff.own.status, eff.via.status)]],
      ['Minimum level', eff.status === 'blocked' ? ['Govern', el('span', { class: 'small muted' }, ' · blocked AIs always are')]
        : [floorLabel(eff.min_mode), from(eff.own.min_mode, eff.via.min_mode)]],
      ['Rule set', [rulesetName(sets, eff.ruleset), from(eff.own.ruleset, eff.via.ruleset), data.assignments?.[dev]?.['*']?.ruleset && !eff.own.ruleset ? el('span', { class: 'small muted' }, ' (device-wide)') : null]],
      ['Found here', r ? [governancePill(r), r.mode ? [' ', modePill(r.mode)] : null] : 'Not reported by this device'],
    ])),
    (state.draft.rules || []).length ? section(`Rules under ${rulesetName(sets, eff.ruleset)}`, el('div', { class: 'rules-list' },
      state.draft.rules.map((rule) => el('div', { class: 'rule-line' },
        effectPill(rule.id === 'WS-AGT-01' && eff.status !== 'blocked' ? 'off' : ruleEffect(rule, sets[eff.ruleset])),
        el('div', {}, el('div', { class: 'rule-id' }, rule.id), el('div', { class: 'rule-desc' }, rule.title)))))) : null);
}

function updatePolicy() {
  // A revision published elsewhere changes what counts as unpublished; otherwise only new devices redraw the table.
  if ((state.bundle?.sha256 || null) !== state.draftFor) loadDraft();
  else renderAssignments();
  const box = $('#policy');
  const b = state.bundle;
  const arg = (path, placeholder) => (!path ? placeholder : /\s/.test(path) ? `"${path}"` : path);
  const publish = (s) => card('Publish a new revision',
    'Change rule sets and the AI catalog under Settings and publish there, or edit the policy folder and run this. Agents pick it up on their next poll. Older revisions are refused, so a rollback is a new revision with the old rules.',
    copyBlock(`tamehub publish --key ${arg(s?.key, '<signing.pk8>')} --policy ${arg(s?.policy_dir, '<policy dir>')} --bundles ${arg(s?.bundles_dir, '<bundles dir>')}`));
  if (!b) return fill(box, card('No policy bundle yet', 'Devices enforce their local bootstrap policy until one is published.'), publish(null));
  const devices = deviceRows(state.records).filter((d) => !d.via); // another node's devices run that node's revision
  const behind = devices.filter((d) => d.revision !== b.revision);
  const onCurrent = devices.length - behind.length;
  const data = b.data || {};
  const paths = data.sensitive_path_prefixes || [];
  const registry = Object.entries(data.mcp_registry || {});
  fill(box,
    el('div', { class: 'row' },
      card('Live bundle', `Revision ${b.revision}`, kv([
        ['Published', `${ago(b.created_ms)} (${fullTime(b.created_ms)})`],
        ['Validity', `${until(b.expires_ms)} (${fullTime(b.expires_ms)})`],
        ['SHA-256', el('span', { class: 'mono' }, b.sha256)],
        ['Signature', el('span', { class: 'mono' }, `${b.signature}…  ECDSA P-256`)],
      ])),
      card('Rollout', `${onCurrent} of ${devices.length} devices run revision ${b.revision}.`,
        el('div', { class: 'meter', role: 'img', 'aria-label': `${onCurrent} of ${devices.length} devices current` },
          el('span', { style: { width: `${devices.length ? (100 * onCurrent) / devices.length : 0}%` } })),
        behind.length
          ? el('div', { class: 'list' }, behind.map((d) => el('div', { class: 'li' }, statusIcon('warning', '!'),
            el('span', { class: 'rule-id', title: hasCustomDeviceName(d.id) ? `Device ID: ${d.id}` : null }, deviceName(d.id)),
            el('span', { class: 'time small' }, d.revision == null ? 'unknown' : `revision ${d.revision}`))))
          : el('p', { class: 'note' }, devices.length ? 'Every device is current.' : 'No devices have checked in yet.'))),
    el('div', { class: 'row' },
      card('Sensitive paths', 'Agents may not read or touch these.',
        paths.length ? el('div', { class: 'chips' }, paths.map((p) => el('span', { class: 'tag mono' }, p))) : el('p', { class: 'muted' }, 'None configured.')),
      card('Approved MCP servers', 'Calls to any other MCP server are blocked.',
        registry.length
          ? el('div', { class: 'table-wrap' }, el('table', { class: 'tbl' },
            el('thead', {}, el('tr', {}, el('th', { scope: 'col' }, 'Server'), el('th', { scope: 'col' }, 'Tool definitions'))),
            el('tbody', {}, registry.map(([name, entry]) => el('tr', {}, el('td', { class: 'rule-id' }, name),
              el('td', {}, entry?.sha256 ? el('span', { class: 'mono' }, `pinned ${entry.sha256.slice(0, 12)}…`) : el('span', { class: 'muted' }, 'not pinned yet')))))))
          : el('p', { class: 'muted' }, 'No MCP servers approved.'))),
    card('Policy source', `${Object.keys(b.policies || {}).length} file(s) in this bundle.`,
      Object.entries(b.policies || {}).map(([name, src]) => el('div', { style: { display: 'grid', gap: '6px', marginBottom: '12px' } },
        el('span', { class: 'rule-id mono' }, name), el('pre', { class: 'code' }, src)))),
    publish(b));
}

// ---------------------------------------------------------------- groups
// Workstations in a group run the group's rule sets, skills and settings in place of the catalog's (`data.groups`;
// `for_device` in lib.rs says in what order). Edits go to the draft like every other setting, and publishing is the
// sync: each member picks the new revision up on its next check.

function mountGroups(main) {
  const name = el('input', { class: 'input', id: 'new-group', placeholder: 'New group, e.g. Contractors', 'aria-label': 'Name of the new group' });
  const folder = el('input', { class: 'input mono', placeholder: '~/skills/pdf-tools', 'aria-label': 'Folder of the skill to import', size: '34' });
  const label = el('input', { class: 'input', placeholder: 'Name (optional)', 'aria-label': 'Name for the skill in the library' });
  fill(main,
    el('section', { class: 'card settings', 'aria-labelledby': 'groups-title' },
      el('div', { class: 'card-head' }, el('div', {},
        el('h2', { id: 'groups-title' }, 'Groups'),
        el('p', {}, 'Give workstations their own rule sets, skills and settings. A workstation is in one group at most; one in no group follows the catalog under Settings. Changes reach a group when you publish: its workstations pick the new revision up on their next check.'))),
      el('form', { class: 'toolbar', onsubmit: (e) => { e.preventDefault(); createGroup(name); } },
        name, el('button', { class: 'btn primary', type: 'submit' }, 'Create group')),
      el('div', { id: 'group-list' })),
    el('div', { id: 'group-editor', style: { display: 'grid', gap: '16px' } }),
    el('section', { class: 'card settings', 'aria-labelledby': 'library-title' },
      el('div', { class: 'card-head' }, el('div', {},
        el('h2', { id: 'library-title' }, 'Skill library'),
        el('p', {}, 'Skills a group can install on its workstations, under Skills for an AI above. Import a folder that has a SKILL.md in it, on the computer this AgentTame Hub runs on. A workstation checks each skill against the hash in the signed policy before it installs it, and removes it again when no group installs it. Import a folder again to update its skill.'))),
      el('form', { class: 'toolbar', id: 'import-skill', onsubmit: (e) => { e.preventDefault(); importSkill(folder, label); } },
        folder, label, el('button', { class: 'btn', type: 'submit' }, 'Import skill')),
      el('div', { id: 'skill-library' })),
    el('section', { class: 'card publish', id: 'publish', 'aria-live': 'polite' }));
  state.draft = null;
  state.draftFor = undefined; // updateGroups loads the draft
  state.groupSig = '';
}

/** Imports a skill folder into the library (the AgentTame Hub reads it and keeps its package), then saves its entry in the draft. */
async function importSkill(folder, label) {
  if (!folder.value.trim()) return setMsg('Give the folder of the skill: it has a SKILL.md in it.');
  setMsg('Importing…');
  try {
    const { name, ...entry } = await consolePost('/api/skills', { path: folder.value.trim(), name: label.value.trim() });
    folder.value = '';
    label.value = '';
    return await saveDraft((n) => { (n.skill_library ||= {})[name] = entry; },
      `Imported ${name}: ${fmt.int(entry.files)} file${entry.files === 1 ? '' : 's'}. Add it to an AI in a group under Skills, then publish.`);
  } catch (e) {
    return setMsg(`Not imported: ${e.message || e}`);
  }
}

/** A skill and every mention of it, out of the draft. */
const removeSkill = (name) => saveDraft((n) => {
  delete n.skill_library[name];
  if (!Object.keys(n.skill_library).length) delete n.skill_library;
  const holders = [...Object.values(n.agents || {}), ...Object.values(n.assignments || {}).flatMap((dev) => Object.values(dev)),
    ...Object.values(n.groups || {}).flatMap((g) => Object.values(g.assignments || {}))];
  for (const h of holders) {
    if (!Array.isArray(h.skills_install)) continue;
    h.skills_install = h.skills_install.filter((x) => x !== name);
    if (!h.skills_install.length) delete h.skills_install;
  }
  // What that leaves empty goes too, so a group or device is not left "differing" by nothing.
  const tidy = (entries) => { for (const [k, v] of Object.entries(entries)) if (!Object.keys(v).length) delete entries[k]; return Object.keys(entries).length; };
  for (const g of Object.values(n.groups || {})) if (g.assignments && !tidy(g.assignments)) delete g.assignments;
  for (const [dev, entries] of Object.entries(n.assignments || {})) if (!tidy(entries)) delete n.assignments[dev];
  if (n.assignments && !Object.keys(n.assignments).length) delete n.assignments;
}, `Removed ${name} from the library. Workstations remove it when you publish.`);

function skillLibrary(data) {
  const lib = data.skill_library || {};
  const names = Object.keys(lib).sort();
  if (!names.length) return emptyState('No skills yet', 'Import a folder, then add its skill to an AI in a group.');
  const pushedTo = (name) => {
    const has = (a) => (a?.skills_install || []).includes(name);
    return [
      Object.values(data.agents || {}).some(has) ? 'every workstation' : null,
      ...Object.values(data.groups || {}).filter((g) => Object.values(g.assignments || {}).some(has)).map((g) => g.name),
      Object.values(data.assignments || {}).some((dev) => Object.values(dev).some(has)) ? 'some devices' : null,
    ].filter(Boolean);
  };
  const size = (n) => (n < 1024 ? `${fmt.int(n)} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
  return el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide' },
    el('thead', {}, el('tr', {}, ['Skill', 'Files', 'Size', 'Installed by', ''].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, names.map((name) => el('tr', {},
      el('td', {}, el('div', { class: 'rule-id' }, name), lib[name].description ? el('div', { class: 'rule-desc' }, lib[name].description) : null),
      el('td', { class: 'nowrap' }, fmt.int(lib[name].files || 0)),
      el('td', { class: 'nowrap' }, size(lib[name].size || 0)),
      el('td', {}, pushedTo(name).length ? el('div', { class: 'chips' }, pushedTo(name).map((w) => el('span', { class: 'tag' }, w))) : el('span', { class: 'muted' }, 'No one')),
      el('td', {}, confirmButton('Remove', `Remove ${name}? Workstations that got it remove it with the next revision.`, () => removeSkill(name))))))));
}

function updateGroups() {
  // A revision published elsewhere changes what counts as unpublished; otherwise only new check-ins redraw.
  if ((state.bundle?.sha256 || null) !== state.draftFor) loadDraft();
  else renderGroups();
}

function createGroup(input) {
  const label = input.value.trim();
  const id = slugId(label);
  const groups = state.draft?.data?.groups || {};
  if (!id) return setMsg('Give the group a name.');
  if (groups[id]) return setMsg(`There is already a group called ${groups[id].name || id}.`);
  input.value = '';
  state.groupId = id;
  return saveDraft((n) => { (n.groups ||= {})[id] = { name: label, devices: [] }; }, `Created ${label} in the draft. Add workstations to it, then publish.`);
}

function renderGroups(force) {
  const list = $('#group-list');
  const d = state.draft;
  if (!list || !d) return;
  const readOnly = !d.editable || Boolean(d.error);
  for (const f of [...$('#new-group').form.elements, ...$('#import-skill').elements]) f.disabled = readOnly;
  if (readOnly) {
    fill($('#group-editor'), null);
    fill($('#skill-library'));
    return fill(list, emptyState(d.error ? 'The policy folder could not be read' : (d.role === 'viewer' ? 'Viewer account (read-only)' : 'Read-only here'),
      readOnlyReason(d)));
  }
  const data = d.data || {};
  const groups = data.groups || {};
  const ids = Object.keys(groups).sort((x, y) => (groups[x].name || x).localeCompare(groups[y].name || y));
  if (!groups[state.groupId]) state.groupId = ids[0] || '';
  const published = state.bundle?.data?.groups || {};
  const sig = JSON.stringify([data, state.groupId, state.groupScope, state.bundle?.revision, published, state.deviceNames,
    state.devices.map((x) => [x.device_id, x.revision]), Object.entries(state.inventory).map(([dev, i]) => [dev, i.ts])]);
  if (!force && sig === state.groupSig) return;
  state.groupSig = sig;

  const current = state.bundle?.revision;
  const seen = new Map(state.devices.map((x) => [x.device_id, x]));
  const sets = data.rulesets || {};
  const open = (id) => { state.groupId = id; renderGroups(true); };
  fill(list, ids.length ? el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide' },
    el('thead', {}, el('tr', {}, ['Group', 'Workstations', 'Rule set', 'Differs from the catalog', 'Sync'].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, ids.map((id) => {
      const g = groups[id];
      const live = (published[id]?.devices || []).filter((m) => (g.devices || []).includes(m));
      const here = live.filter((m) => !seen.get(m)?.via); // the ones that poll this node
      const synced = here.filter((m) => seen.get(m)?.revision === current).length;
      const ais = Object.keys(g.assignments || {}).filter((k) => k !== '*').length;
      const settings = Object.keys(g.device || {}).length;
      const differs = [ais ? `${ais} AI${ais === 1 ? '' : 's'}` : '', settings ? `${settings} setting${settings === 1 ? '' : 's'}` : ''].filter(Boolean).join(' · ');
      const row = clickableRow([
        el('td', {}, el('div', { class: 'rule-id' }, g.name || id), el('div', { class: 'rule-desc mono' }, id)),
        el('td', { class: 'nowrap' }, fmt.int((g.devices || []).length)),
        el('td', {}, g.assignments?.['*']?.ruleset ? rulesetName(sets, g.assignments['*'].ruleset) : el('span', { class: 'muted' }, 'Catalog')),
        el('td', {}, differs || el('span', { class: 'muted' }, 'Nothing yet')),
        el('td', {},
          here.length ? el('span', { class: 'pill' }, synced === here.length ? statusIcon('good', '✓') : statusIcon('warning', '!'), `${synced} of ${here.length} on revision ${current}`)
            : live.length ? el('span', { class: 'muted' }, 'On other nodes')
              : (g.devices || []).length ? el('span', { class: 'muted' }, 'Not published yet') : el('span', { class: 'muted' }, '—'),
          JSON.stringify(g) !== JSON.stringify(published[id]) ? [' ', el('span', { class: 'tag' }, 'unpublished changes')] : null),
      ], () => open(id), `Group ${g.name || id}`);
      if (id === state.groupId) row.setAttribute('aria-current', 'true');
      return row;
    })))) : emptyState('No groups yet', 'Create one above, add workstations to it, and give it a rule set, skills or settings of its own.'));
  fill($('#group-editor'), groups[state.groupId] ? groupEditor(state.groupId, data) : null);
  fill($('#skill-library'), skillLibrary(data));
}

function groupEditor(id, data) {
  const g = data.groups[id];
  const sets = data.rulesets || {};
  const setOptions = Object.keys(sets).map((s) => [s, sets[s].name || s]);
  const name = el('input', { class: 'input', value: g.name || id, required: true, 'aria-label': 'Group name' });
  const search = el('input', {
    class: 'input', type: 'search', placeholder: 'Find an AI', 'aria-label': 'Find an AI', value: state.groupQuery,
    oninput: (e) => { state.groupQuery = e.target.value; drawGroupAis(id); },
  });
  const unpublished = JSON.stringify(g) !== JSON.stringify(state.bundle?.data?.groups?.[id]);
  return el('section', { class: 'card settings', 'aria-labelledby': 'group-title' },
    el('div', { class: 'card-head' }, el('div', {},
      el('h2', { id: 'group-title' }, g.name || id),
      el('p', {}, unpublished ? 'Saved in the draft: its workstations get this when you publish.' : 'Its workstations run this now.')),
    el('form', {
      class: 'toolbar',
      onsubmit: (e) => {
        e.preventDefault();
        if (name.value.trim() && name.value.trim() !== g.name) saveDraft((n) => { n.groups[id].name = name.value.trim(); }, `Renamed the group in the draft.`);
      },
    }, name, el('button', { class: 'btn', type: 'submit' }, 'Rename'),
    confirmButton('Delete group', `Delete ${g.name || id}? Its workstations go back to the catalog.`, () => {
      state.groupId = '';
      saveDraft((n) => { delete n.groups[id]; if (!Object.keys(n.groups).length) delete n.groups; }, `Deleted ${g.name || id} from the draft.`);
    }))),
    section('Workstations', groupMembers(id, data)),
    section('Rule sets and skills', el('p', { class: 'small muted' },
      'What each AI may do on these workstations. A choice left at Catalog follows the AI catalog; a group adds its skills to the catalog\'s and cannot lift a block the catalog sets.'),
    setOptions.length ? el('div', { class: 'level-row' }, el('span', { class: 'rule-id' }, 'Every AI in this group'),
      assignSelect(`Rule set for every AI in ${g.name || id}`, setOptions, 'each AI\'s own', sets[g.assignments?.['*']?.ruleset] ? g.assignments['*'].ruleset : '',
        (v) => assign({ group: id }, '*', { ruleset: v })),
      el('span', { class: 'small muted' }, 'rule set, unless an AI has its own below')) : null,
    el('div', { class: 'toolbar filters' },
      segmented('Which AIs', [['here', 'Found in this group'], ['all', 'All catalog AIs']], state.groupScope, (key) => { state.groupScope = key; renderGroups(true); }), search),
    el('div', { id: 'group-ais' }, groupAiTable(id, data))),
    section('Settings', el('p', { class: 'small muted' },
      'What these workstations take from here, in force over the organization\'s Device settings and over the workstation\'s own choice. Leave one open to follow them.'),
    deviceSettingsForm(g.device || {}, data.device || {}, (edit) => saveDraft((n) => {
      const next = { ...(n.groups[id].device || {}) };
      edit(next);
      if (Object.keys(next).length) n.groups[id].device = next; else delete n.groups[id].device;
    }, 'Saved for the group in the draft. Publish it to send it to its workstations.'), 'group')));
}

function drawGroupAis(id) {
  const data = state.draft?.data;
  if ($('#group-ais') && data?.groups?.[id]) fill($('#group-ais'), groupAiTable(id, data));
}

/** The group's workstations with the revision each runs, and a field to add one by its device ID. */
function groupMembers(id, data) {
  const g = data.groups[id];
  const members = g.devices || [];
  const published = new Set(state.bundle?.data?.groups?.[id]?.devices || []);
  const seen = new Map(state.devices.map((x) => [x.device_id, x]));
  const taken = new Set(Object.values(data.groups).flatMap((x) => x.devices || []));
  const free = [...new Set([...seen.keys(), ...Object.keys(state.inventory)])].filter((x) => !taken.has(x)).sort();
  const input = el('input', { class: 'input mono', list: 'group-device-choices', placeholder: 'Device ID', 'aria-label': `Workstation to add to ${g.name || id}` });
  const sync = (m) => {
    if (!published.has(m)) return el('span', { class: 'tag' }, 'Publish to sync');
    if (!seen.has(m)) return el('span', { class: 'muted' }, 'Never checked in');
    if (seen.get(m).via) return el('span', { class: 'muted' }, `Polls ${seen.get(m).via}`);
    const rev = seen.get(m).revision;
    const ok = rev === state.bundle?.revision;
    return el('span', { class: 'pill' }, ok ? statusIcon('good', '✓') : statusIcon('warning', '!'), rev == null ? 'Unknown' : `Revision ${rev}${ok ? '' : ' · behind'}`);
  };
  const add = (e) => {
    e.preventDefault();
    const dev = input.value.trim();
    const other = Object.values(data.groups).find((x) => x !== g && (x.devices || []).includes(dev));
    if (!dev) return null;
    if (dev.length > 128 || !/^[\x21-\x7e]+$/.test(dev)) return setMsg('A device ID is up to 128 printable characters, no spaces.');
    if (members.includes(dev)) return setMsg(`${deviceName(dev)} is already in ${g.name || id}.`);
    if (other) return setMsg(`${deviceName(dev)} is in ${other.name}: remove it there first.`);
    input.value = '';
    return saveDraft((n) => { (n.groups[id].devices ||= []).push(dev); }, `Added ${deviceName(dev)} to ${g.name || id} in the draft. Publish it to sync.`);
  };
  return [
    members.length ? el('div', { class: 'table-wrap' }, el('table', { class: 'tbl' },
      el('thead', {}, el('tr', {}, ['Workstation', 'Policy', ''].map((h) => el('th', { scope: 'col' }, h)))),
      el('tbody', {}, members.map((m) => {
        const mLabel = deviceName(m);
        const custom = hasCustomDeviceName(m);
        const addr = seen.get(m)?.address;
        return el('tr', {},
          el('td', {},
            el('div', { class: 'rule-id' }, mLabel),
            custom || addr
              ? el('div', { class: 'rule-desc' }, custom ? el('span', { class: 'mono' }, m) : null, custom && addr ? ' · ' : null, addr || null)
              : null),
          el('td', {}, sync(m)),
          el('td', {}, el('button', {
            class: 'btn', type: 'button', 'aria-label': `Remove ${mLabel} from ${g.name || id}`,
            onclick: () => saveDraft((n) => { n.groups[id].devices = n.groups[id].devices.filter((x) => x !== m); }, `Removed ${mLabel} from ${g.name || id} in the draft. Publish it to sync.`),
          }, 'Remove')));
      }))))
      : emptyState('No workstations yet', 'Add one by its device ID. Linked workstations are offered as they check in.'),
    el('datalist', { id: 'group-device-choices' }, free.map((x) => el('option', { value: x }, hasCustomDeviceName(x) ? deviceName(x) : null))),
    el('form', { class: 'toolbar', onsubmit: add }, input, el('button', { class: 'btn', type: 'submit' }, 'Add workstation')),
  ];
}

/** The AIs of a group with the choices it makes for each, against what they inherit from the catalog. */
function groupAiTable(id, data) {
  const g = data.groups[id];
  const sets = data.rulesets || {};
  const setOptions = Object.keys(sets).map((s) => [s, sets[s].name || s]);
  const mine = g.assignments || {};
  const members = new Set(g.devices || []);
  const found = new Map();
  for (const r of inventoryRows()) if (members.has(r.device)) found.set(r.agent, (found.get(r.agent) || new Set()).add(r.device));
  const q = state.groupQuery.trim().toLowerCase();
  const rows = Object.entries(data.agents || {})
    .filter(([aid]) => state.groupScope === 'all' || found.has(aid) || mine[aid])
    .filter(([aid, a]) => !q || `${aid} ${a.name || ''} ${CLASSES[a.class] || ''}`.toLowerCase().includes(q))
    .sort(([x, a], [y, b]) => (Boolean(mine[y]) - Boolean(mine[x])) || ((found.get(y)?.size || 0) - (found.get(x)?.size || 0)) || (a.name || x).localeCompare(b.name || y));
  if (!rows.length) {
    return emptyState(q ? 'Nothing matches' : 'No AI found in this group', q ? 'Try another name.' : 'Select All catalog AIs to give one a choice of its own before it is installed.');
  }
  const where = { group: id };
  return [el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide narrow matrix' },
    el('thead', {}, el('tr', {}, ['AI', 'Found on', 'Status', 'Minimum level', 'Rule set', 'Skills added', ''].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, rows.map(([aid, a]) => {
      const eff = effective(data, aid, mine);
      const name = a.name || aid;
      const own = mine[aid] || {};
      const added = [(own.skills_blocked || []).length ? `${own.skills_blocked.length} blocked` : '', (own.skills_approved || []).length ? `${own.skills_approved.length} approved` : '',
        (own.skills_install || []).length ? `${own.skills_install.length} to install` : ''].filter(Boolean).join(' · ');
      return el('tr', {},
        el('td', { class: 'agentcol' }, el('span', { class: 'rule-id' }, name), el('div', { class: 'second' }, classLabel(a.class))),
        el('td', { class: 'nowrap' }, found.has(aid) ? `${found.get(aid).size} of ${members.size}` : el('span', { class: 'muted' }, 'None')),
        el('td', {}, assignSelect(`Status of ${name} in ${g.name || id}`, CATALOG_STATUS, statusLabel(eff.base.status), own.status, (v) => assign(where, aid, { status: v }))),
        el('td', {}, eff.status === 'blocked'
          ? el('span', { class: 'small muted' }, 'Govern: blocked AIs always are')
          : assignSelect(`Minimum level for ${name} in ${g.name || id}`, LEVEL_FLOORS, floorLabel(eff.base.min_mode), own.min_mode, (v) => assign(where, aid, { min_mode: v }))),
        el('td', {}, setOptions.length
          ? assignSelect(`Rule set for ${name} in ${g.name || id}`, setOptions, rulesetName(sets, eff.inherited), sets[own.ruleset] ? own.ruleset : '', (v) => assign(where, aid, { ruleset: v }), mine['*']?.ruleset ? 'Group' : '')
          : el('span', { class: 'small muted' }, 'No rule sets')),
        el('td', {}, el('button', { class: 'btn', type: 'button', 'aria-label': `Skills for ${name} in ${g.name || id}`, onclick: () => openGroupSkills(id, aid) }, added || 'Add')),
        el('td', {}, mine[aid] ? el('button', { class: 'btn', type: 'button', 'aria-label': `Reset ${name} in ${g.name || id} to the catalog`, onclick: () => assign(where, aid, null) }, 'Reset') : null));
    })))),
  el('p', { class: 'note' }, `${fmt.int(rows.length)} AI${rows.length === 1 ? '' : 's'} shown. Highlighted choices are the group's own.`)];
}

/** The skills a group adds for one AI, on top of the catalog's blocked and approved ones. */
function openGroupSkills(id, aid) {
  const data = state.draft.data;
  const g = data.groups[id];
  const a = data.agents?.[aid] || {};
  const own = g.assignments?.[aid] || {};
  const area = (key) => {
    const t = el('textarea', { class: 'input mono', rows: '5', spellcheck: 'false' });
    t.value = (own[key] || []).join('\n');
    return t;
  };
  const [blocked, approved] = [area('skills_blocked'), area('skills_approved')];
  const lib = data.skill_library || {};
  const members = g.devices || [];
  const boxes = Object.keys(lib).sort().map((name) => {
    const box = el('input', { type: 'checkbox', checked: (own.skills_install || []).includes(name) ? true : null, 'aria-label': `Install ${name}` });
    const have = members.filter((dev) => state.inventory[dev]?.items.some((i) => i.agent === aid && (i.skill_items || []).some((s) => s.name === name))).length;
    return { name, box, row: el('label', { class: 'item-row' },
      el('div', { class: 'item-row-head' }, box, el('span', { class: 'rule-id' }, name),
        members.length ? el('span', { class: 'tag' }, `on ${fmt.int(have)} of ${fmt.int(members.length)}`) : null),
      lib[name].description ? el('div', { class: 'item-desc' }, lib[name].description) : null) };
  });
  const install = !skillsDir(a)
    ? el('p', { class: 'small muted' }, 'tame does not know where this AI keeps its skills, so it cannot install any for it.')
    : boxes.length
      ? el('div', { class: 'field' }, el('span', { class: 'field-label' }, 'Install on these workstations'), el('div', { class: 'item-list' }, boxes.map((b) => b.row)),
        el('span', { class: 'field-hint' }, `Copied into ${skillsDir(a)} of each user who has this AI (a workstation daemon that is not root does its own user only), and removed again when you clear the box. A skill of the user's own with the same name is left alone.`))
      : el('p', { class: 'small muted' }, 'The skill library is empty: import a skill under Skill library on this page, then come back.');
  const names = (list) => ((list || []).length ? el('div', { class: 'chips' }, list.map((s) => el('span', { class: 'tag mono' }, s))) : el('span', { class: 'small muted' }, 'None'));
  drawer.open(`Skills for ${a.name || aid} in ${g.name || id}`,
    section('From the catalog', kv([['Blocked', names(a.skills_blocked)], ['Approved', names(a.skills_approved)]]),
      el('p', { class: 'small muted' }, 'Every group gets these. A group adds to them and cannot lift a block: change the catalog under Agents for that.')),
    section('Added for this group', el('form', {
      class: 'form',
      onsubmit: (e) => {
        e.preventDefault();
        drawer.close();
        assign({ group: id }, aid, {
          skills_blocked: lines(blocked.value), skills_approved: lines(approved.value),
          skills_install: boxes.filter((b) => b.box.checked).map((b) => b.name),
        });
      },
    },
    field('Also blocked', blocked, 'Skill names, one per line. Reading or running one on these workstations is blocked (WS-SKL-01).'),
    field('Also approved', approved, 'Skill names, one per line. Shown as approved in this AI\'s inventory.'),
    install,
    el('div', { class: 'toolbar' }, el('button', { class: 'btn primary', type: 'submit' }, 'Save')))));
}

// ---------------------------------------------------------------- settings: enrollment, rule sets, AI catalog
// Changes are saved to the policy folder's data.json, the draft (/api/draft); Publish signs the folder as the next
// revision (/api/publish). The server takes changes only from requests carrying x-tame-console, which only this
// script sends.

const CATALOG_STATUS = [['approved', 'Approved'], ['restricted', 'Restricted'], ['blocked', 'Blocked']];

async function consolePost(path, body) {
  const res = await fetch(path, {
    method: 'POST', cache: 'no-store', body: JSON.stringify(body),
    headers: authHeaders({ 'content-type': 'application/json', 'x-tame-console': '1' }),
  });
  const out = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== '/api/auth/login') {
    handleUnauthorized();
    throw new Error(out.error || 'Authentication required');
  }
  if (!res.ok || out.error) throw new Error(out.error || `HTTP ${res.status}`);
  return out;
}

function setMsg(text) {
  state.settingsMsg = text;
  renderPublish();
}

async function loadDraft() {
  try {
    state.draft = await getJSON('/api/draft');
  } catch (e) {
    state.draft = { editable: false, error: e.message || String(e) };
  }
  state.draftFor = state.bundle?.sha256 || null;
  renderDraft();
}

/** Edit a copy of the draft's data and save it; the page then redraws from what the AgentTame Hub kept. */
async function saveDraft(edit, done = 'Saved in the draft. Publish it to send it to devices.') {
  const next = JSON.parse(JSON.stringify(state.draft?.data || {}));
  next.agents = next.agents || {};
  edit(next);
  setMsg('Saving…');
  let ok = true;
  try {
    await consolePost('/api/draft', { data: next });
    setMsg(done);
  } catch (e) {
    setMsg(`Not saved: ${e.message || e}`);
    ok = false;
  }
  await loadDraft();
  return ok;
}

async function publishNow() {
  setMsg('Signing and publishing…');
  try {
    const r = await consolePost('/api/publish', {});
    setMsg(`Published revision ${r.revision}. Devices pick it up on their next check.`);
  } catch (e) {
    setMsg(`Not published: ${e.message || e}`);
  }
  state.bundle = await getJSON('/api/bundle').catch(() => state.bundle);
  await loadDraft();
}

/** Settings categories, [key, name, hint, icon], in the side menu; `#settings/<key>` opens one (the first by default). */
const SETTINGS_TABS = [
  ['enroll', 'Link workstations', 'Connect devices here', 'link'],
  ['rulesets', 'Rule sets', 'What each rule does', 'rules'],
  ['protects', 'What the rules protect', 'Paths and MCP servers', 'lock'],
  ['exceptions', 'Exceptions', 'Standing answers for calls', 'flag'],
  ['device', 'Device settings', 'What devices take from here', 'laptop'],
  ['agents', 'AI agents', 'Catalog devices scan for', 'bot'],
  ['cluster', 'Cluster', 'Other AgentTame Hubs', 'grid'],
  ['auth', 'Access & auth', 'Web sign-in and users', 'lock'],
  ['app', 'This console', 'Theme, refresh, start page', 'palette'],
  ['all', 'All', 'Every setting on one page', 'card'],
];
const settingsHref = (key) => (key === SETTINGS_TABS[0][0] ? '#settings' : `#settings/${key}`);
let settingsViews = null;

/** Shows one category's pane (all of them for "all") and returns its key. Panes stay mounted, so a half-typed form
 * survives a switch. */
function showSettingsTab(tab) {
  const key = SETTINGS_TABS.some(([k]) => k === tab) ? tab : SETTINGS_TABS[0][0];
  if (settingsViews) settingsViews.sync(key);
  else {
    for (const b of document.querySelectorAll('#main .subtabs [data-tab]')) b.setAttribute('aria-selected', String(b.dataset.tab === key));
    for (const p of document.querySelectorAll('#main .settings-pane')) p.hidden = key !== 'all' && p.id !== `pane-${key}`;
  }
  return key;
}

function mountSettings(main) {
  const head = (id, title, text, ...extra) => el('div', { class: 'card-head' }, el('div', {}, el('h2', { id }, title), el('p', {}, text)), extra);
  const bar = el('div', { class: 'settings-bar', id: 'settings-bar' });
  const tabs = el('div', {
    class: 'subtabs', role: 'tablist', 'aria-label': 'Settings categories', 'aria-orientation': 'vertical',
    onclick: (e) => { const b = e.target.closest('[data-tab]'); if (b) location.hash = settingsHref(b.dataset.tab); },
  }, SETTINGS_TABS.map(([key, name, hint, icon]) => el('button', {
    type: 'button', role: 'tab', id: `tab-${key}`, 'aria-controls': key === 'all' ? null : `pane-${key}`, 'data-tab': key, 'aria-selected': 'false',
  }, iconSvg(ICONS[icon], 16, 'ico'), el('span', { class: 'st-text' }, el('span', { class: 'st-label' }, name), el('span', { class: 'st-hint' }, hint)))));
  tabKeys(tabs, (key) => { location.hash = settingsHref(key); });
  const pane = (key, ...cards) => el('div', {
    class: ['rulesets', 'exceptions', 'agents'].includes(key) ? 'settings-pane pane-wide' : 'settings-pane',
    id: `pane-${key}`, role: 'tabpanel', 'aria-labelledby': `tab-${key}`, hidden: true,
  }, cards);
  const layout = el('div', { class: 'view settings-layout' }, bar, tabs, el('div', { class: 'settings-body' },
    pane('enroll', el('section', { class: 'card settings', 'aria-labelledby': 'enroll-title' },
      head('enroll-title', 'Link workstations', 'A linked workstation enforces the policy this AgentTame Hub signs, and reports its tool decisions and AI inventory here.'),
      el('div', { id: 'enroll' }))),
    pane('rulesets', el('section', { class: 'card settings', 'aria-labelledby': 'cc-rulesets-title' },
      head('cc-rulesets-title', 'Rule sets', 'A rule set says what each policy rule does for the AIs that run under it: block the tool call, ask for approval, or let it through. Every AI gets one, in the catalog below or by default.'),
      el('div', { id: 'cc-rulesets' }))),
    pane('protects', el('section', { class: 'card settings', 'aria-labelledby': 'cc-params-title' },
      head('cc-params-title', 'What the rules protect', 'The lists two of the rules check, the same under every rule set.'),
      el('div', { id: 'cc-params' }))),
    pane('exceptions', el('section', { class: 'card settings', 'aria-labelledby': 'cc-exceptions-title' },
      head('cc-exceptions-title', 'Exceptions', 'Standing answers for calls like ones in the evidence, for every device: allow what a rule flagged, or ask or block calls no rule did. Add one from an evidence record; a block or ask exception always beats an allow.'),
      el('div', { id: 'cc-exceptions' }))),
    pane('device', el('section', { class: 'card settings', 'aria-labelledby': 'cc-device-title' },
      head('cc-device-title', 'Device settings', 'Settings every linked workstation takes from this AgentTame Hub, in force over its own choice until it unlinks. Leave one at "the device decides" to let each workstation choose.'),
      el('div', { id: 'cc-device' }))),
    pane('agents', el('section', { class: 'card settings', 'aria-labelledby': 'cc-agents-title' },
      head('cc-agents-title', 'AI agents', 'The catalog every workstation scans for: how far each AI is trusted, the lowest governance level devices may give it, and its rule set. Select an AI for its detection and hook settings.',
        el('div', { class: 'toolbar' }, el('input', {
          class: 'input', type: 'search', placeholder: 'Find an AI', 'aria-label': 'Find an AI in the catalog', value: state.catalogQuery,
          oninput: (e) => { state.catalogQuery = e.target.value; renderAgentCatalog(); },
        }))),
      el('div', { id: 'cc-agents' }),
      el('h3', {}, 'Add an AI'),
      el('p', { class: 'small muted' }, 'Something the catalog does not know yet. Devices start looking for it with the next revision.'),
      addAgentForm.box)),
    pane('cluster', ...clusterCards()),
    pane('auth', el('section', { class: 'card settings', 'aria-labelledby': 'cc-auth-title' },
      head('cc-auth-title', 'Access & auth', 'Console deployment mode, password changes and web users.'),
      el('div', { id: 'cc-auth' }),
      el('p', { class: 'note', id: 'cc-auth-msg', role: 'status', 'aria-live': 'polite' }))),
    pane('app', el('section', { class: 'card settings', 'aria-labelledby': 'cc-app-title' },
      head('cc-app-title', 'This console', 'How this console looks and behaves. Saved in this AgentTame Hub\'s data folder.'),
      el('div', { id: 'cc-app' }), el('p', { class: 'note', id: 'cc-app-msg', role: 'status', 'aria-live': 'polite' }))),
    // Outside the panes: unpublished changes show whichever category is open.
    el('section', { class: 'card publish', id: 'publish', 'aria-live': 'polite' })));
  fill(main, layout);
  settingsViews = initSettingsViews({
    layout,
    bar,
    tabs,
    getTab: () => {
      const [, t] = location.hash.slice(1).split('/');
      return SETTINGS_TABS.some(([k]) => k === t) ? t : SETTINGS_TABS[0][0];
    },
    onSelectTab: (key) => { location.hash = settingsHref(key); },
    onSaveView: (mode) => saveConsolePrefs({ ...prefs, settings_view: mode }),
  });
  renderConsolePrefs();
  renderAuthSettings();
  state.cluster = null;
  state.clusterSig = '';
  state.enrollSig = '';
  state.draft = null;
  state.draftFor = undefined; // updateSettings loads the draft
}

let authLoading = false;
async function loadAuthUsers() {
  if (authLoading || state.auth.mode !== 'web' || state.auth.user?.role !== 'admin') return;
  authLoading = true;
  try {
    state.authUsers = await getJSON('/api/auth/users');
  } catch (e) {
    state.authUsers = { error: e.message || String(e) };
  } finally {
    authLoading = false;
  }
  if (state.view === 'settings') renderAuthSettings();
}

// Every account with a password changes its own, viewers too (the static --auth-token has none).
function passwordForm(me, msg) {
  if (!me.username || me.username === 'token') return null;
  const curIn = el('input', { class: 'input', type: 'password', autocomplete: 'current-password', required: true });
  const newIn = el('input', { class: 'input', type: 'password', autocomplete: 'new-password', required: true });
  const pwBtn = el('button', { class: 'btn', type: 'submit' }, 'Update password');
  return el('div', { class: 'auth-section' },
    el('h3', {}, `Change password for ${me.username}`),
    el('form', {
      class: 'form',
      onsubmit: async (e) => {
        e.preventDefault();
        if (msg) msg.textContent = 'Updating password…';
        pwBtn.disabled = true;
        try {
          await consolePost('/api/auth/password', { current_password: curIn.value, new_password: newIn.value });
          curIn.value = '';
          newIn.value = '';
          if (msg) msg.textContent = 'Password updated.';
        } catch (ex) {
          if (msg) msg.textContent = `Not updated: ${ex.message || ex}`;
        } finally {
          pwBtn.disabled = false;
        }
      },
    },
    field('Current password', curIn),
    field('New password', newIn),
    pwBtn));
}

function renderAuthSettings() {
  const box = $('#cc-auth');
  if (!box) return;
  const msg = $('#cc-auth-msg');
  if (state.auth.mode !== 'web') {
    return fill(box,
      kv([
        ['Mode', 'Local development / desktop console: loopback only, opened with the one-time key in its address (no sign-in)'],
        ['Start web mode', 'tamehub serve --data DIR --web [--listen 0.0.0.0:8480] [--admin-user admin] [--admin-password PASS]'],
        ['Manage users CLI', 'tamehub user --data DIR (set USER --password PASS [--role admin|viewer] | remove USER | list)'],
      ]),
      el('p', { class: 'small muted' }, 'Web authentication, session cookies and role-based access activate when started with --web (or TAMEHUB_WEB=1 / --admin-password / --auth-token).'));
  }
  const me = state.auth.user || {};
  const summary = kv([
    ['Mode', 'Server web deployment mode (authentication required)'],
    ['Signed in as', me.username ? `${me.username} (${me.role || 'viewer'})` : 'Signed in'],
  ]);
  if (me.role !== 'admin') {
    return fill(box, summary, passwordForm(me, msg),
      emptyState('Viewer account (read-only)', 'Only administrator accounts can view users or manage accounts.'));
  }
  if (!state.authUsers) {
    loadAuthUsers();
    return fill(box, summary, el('p', { class: 'small muted' }, 'Loading console users…'));
  }
  if (state.authUsers.error) {
    return fill(box, summary, el('p', { class: 'small auth-error' }, state.authUsers.error));
  }
  const sections = [summary];
  if (!state.authUsers.editable) {
    sections.push(el('p', { class: 'small muted' }, 'Started without --data: user and password changes work for this run only and are not saved to auth.json.'));
  }
  if (state.authUsers.token_auth) {
    sections.push(el('p', { class: 'small muted' }, 'A static administrator bearer token (--auth-token) is also active on this server.'));
  }
  sections.push(passwordForm(me, msg));
  const users = state.authUsers.users || [];
  const userRows = users.length
    ? el('div', { class: 'auth-users' }, users.map((u) => {
        const del = el('button', {
          class: 'btn', type: 'button',
          onclick: async () => {
            if (msg) msg.textContent = `Removing ${u.username}…`;
            del.disabled = true;
            try {
              await consolePost('/api/auth/users', { action: 'delete', username: u.username });
              if (msg) msg.textContent = `Removed ${u.username}.`;
              await loadAuthUsers();
            } catch (ex) {
              if (msg) msg.textContent = `Not removed: ${ex.message || ex}`;
              del.disabled = false;
            }
          },
        }, 'Remove');
        return el('div', { class: 'auth-user-row' },
          el('div', { class: 'auth-user-meta' }, el('strong', {}, u.username), el('span', { class: 'pill' }, u.role)),
          del);
      }))
    : el('p', { class: 'small muted' }, 'No password accounts configured.');

  const nameIn = el('input', { class: 'input', type: 'text', required: true, placeholder: 'alice' });
  const passIn = el('input', { class: 'input', type: 'password', autocomplete: 'new-password', placeholder: 'Required for new user; blank keeps existing' });
  const roleSel = el('select', { class: 'input', 'aria-label': 'Role' },
    el('option', { value: 'viewer' }, 'viewer (read-only)'),
    el('option', { value: 'admin' }, 'admin (full access)'));
  const saveBtn = el('button', { class: 'btn primary', type: 'submit' }, 'Save user');
  const userForm = el('form', {
    class: 'form',
    onsubmit: async (e) => {
      e.preventDefault();
      const username = nameIn.value.trim();
      if (!username) return;
      if (msg) msg.textContent = `Saving ${username}…`;
      saveBtn.disabled = true;
      try {
        const payload = { action: 'set', username, role: roleSel.value };
        if (passIn.value) payload.password = passIn.value;
        await consolePost('/api/auth/users', payload);
        nameIn.value = '';
        passIn.value = '';
        if (msg) msg.textContent = `Saved ${username} (${roleSel.value}).`;
        await loadAuthUsers();
      } catch (ex) {
        if (msg) msg.textContent = `Not saved: ${ex.message || ex}`;
      } finally {
        saveBtn.disabled = false;
      }
    },
  },
  field('Username', nameIn),
  field('Role', roleSel),
  field('Password', passIn),
  saveBtn);

  sections.push(
    el('div', { class: 'auth-section' }, el('h3', {}, 'Console accounts'), userRows),
    el('div', { class: 'auth-section' }, el('h3', {}, 'Add or update account'), userForm));
  fill(box, ...sections);
}

function updateSettings() {
  // A revision published elsewhere (another window, tamehub publish) changes what counts as unpublished.
  if ((state.bundle?.sha256 || null) !== state.draftFor) loadDraft();
  else renderEnroll();
  renderAuthSettings();
  if (clusterShown()) updateCluster();
}

/** Whether the Cluster category of Settings is on screen (alone, or with every category). */
const clusterShown = () => ['settings/cluster', 'settings/all'].includes(state.place);

function renderDraft() {
  if (state.view === 'policy') {
    renderPublish();
    return renderAssignments(true);
  }
  if (state.view === 'agents') {
    renderPublish();
    renderRequestsInbox(true);
    return renderFleetItems(true);
  }
  if (state.view === 'groups') {
    renderPublish();
    return renderGroups(true);
  }
  if (state.view === 'devices') {
    renderPublish();
    return renderDeviceEditor(true);
  }
  if (state.view !== 'settings') return;
  renderPublish();
  renderEnroll();
  renderAuthSettings();
  const d = state.draft;
  const readOnly = !d?.editable || Boolean(d.error);
  for (const f of [...addAgentForm.fields, ...newRuleset.fields]) f.disabled = readOnly;
  if (readOnly) {
    for (const id of ['cc-rulesets', 'cc-params', 'cc-exceptions', 'cc-device', 'cc-agents']) {
      fill($(`#${id}`), emptyState(d?.error ? 'The policy folder could not be read' : (d?.role === 'viewer' ? 'Viewer account (read-only)' : 'Read-only here'),
        readOnlyReason(d)));
    }
    return;
  }
  renderRulesetEditor();
  renderParams();
  fill($('#cc-exceptions'), exceptionList(state.draft.data?.exceptions, (i) => saveDraft((n) => {
    n.exceptions = (n.exceptions || []).filter((_, j) => j !== i);
    if (!n.exceptions.length) delete n.exceptions;
  }), true));
  renderDeviceSettings();
  renderAgentCatalog();
}

/** `data.device`: what linked workstations take from here (see `Settings::with_managed`). */
function renderDeviceSettings() {
  fill($('#cc-device'), deviceSettingsForm(state.draft.data?.device || {}, {}, (edit) => saveDraft((d) => {
    const next = { ...(d.device || {}) };
    edit(next);
    if (Object.keys(next).length) d.device = next; else delete d.device;
  })));
}

/** The device settings form, for the organization (`scope` 'org': `dev` is `data.device`), a group (its `device`) or one
 *  workstation (its own): `inherited` is what a field left open follows. `apply` saves what `edit` does to the settings. */
function deviceSettingsForm(dev, inherited, apply, scope = 'org') {
  const from = scope === 'workstation' ? 'Inherited' : 'Organization';
  const choose = (label, options, value, org) => {
    const open = org ? `${from}: ${options.find(([v]) => v === org)?.[1]}` : 'The device decides';
    const s = el('select', { class: 'input', 'aria-label': label }, [['', open], ...options].map(([v, t]) => el('option', { value: v }, t)));
    s.value = value ?? '';
    return s;
  };
  const flag = (b, yes, no) => (b == null ? '' : b ? yes : no);
  const gov = choose('Governance', [['on', 'On: required'], ['off', 'Off: tool calls pass unrecorded']], flag(dev.governance, 'on', 'off'), flag(inherited.governance, 'on', 'off'));
  const level = choose('Default level', MODE_ORDER.map((m) => [m, MODES[m].label]), dev.default_mode, inherited.default_mode);
  const enforce = choose('Enforcement', [['enforce', 'Enforce policy'], ['observe', 'Observe only (block nothing)']], flag(dev.observe, 'observe', 'enforce'), flag(inherited.observe, 'observe', 'enforce'));
  const chat = choose('Prompt and answer text', [['off', 'Not kept'], ['on', 'Kept: prompts and answers']], flag(dev.record_chat_text, 'on', 'off'), flag(inherited.record_chat_text, 'on', 'off'));
  const number = (value, org) => el('input', { class: 'input', type: 'number', min: '1', step: '1', placeholder: org ? `${from}: ${org}` : 'The device decides', value: value ?? '' });
  const every = number(dev.scan_seconds, inherited.scan_seconds);
  const days = number(dev.history_days, inherited.history_days);
  const msg = el('p', { class: 'note', role: 'status', 'aria-live': 'polite' });
  return el('form', {
    class: 'form',
    onsubmit: (e) => {
      e.preventDefault();
      const n = (input) => (input.value ? Number(input.value) : null);
      if ([every, days].some((i) => i.value && (!Number.isInteger(n(i)) || n(i) < 1))) {
        msg.textContent = 'The scan interval and the days to keep are whole numbers, 1 or more.';
        return;
      }
      apply((next) => {
        const put = (k, v) => { if (v == null || v === '') delete next[k]; else next[k] = v; };
        put('governance', gov.value === '' ? null : gov.value === 'on');
        put('default_mode', level.value);
        put('observe', enforce.value === '' ? null : enforce.value === 'observe');
        put('record_chat_text', chat.value === '' ? null : chat.value === 'on');
        put('scan_seconds', n(every));
        put('history_days', n(days));
      });
    },
  },
  el('div', { class: 'form-row' },
    field('Governance', gov, `On locks the switch on the workstation, and its people connect the hooks. Off passes every tool call unrecorded${{ org: ' on EVERY linked workstation', group: ' on every workstation in the group', workstation: ' on this workstation' }[scope]}, except for AIs the catalog requires a level for (blocked ones, or a minimum level).`),
    field('Default level', level, 'For every AI without a level of its own on the device. The catalog\'s minimum levels still apply.')),
  el('div', { class: 'form-row' },
    field('Enforcement', enforce, 'Observe only records what policy decides and blocks nothing, minimum levels included.'),
    field('Prompt and answer text', chat, 'The full text of each prompt and answer in each device\'s decision log and here: Ollama (with its thinking) and Claude Code and Cursor (answers need tame setup run again on the device). Not kept, only the model and time are.')),
  el('div', { class: 'form-row' },
    field('Look for AI every (seconds)', every),
    field('Keep decisions for (days)', days, 'How long each device\'s own decision log keeps decisions for its reports.')),
  el('div', { class: 'toolbar' }, el('button', { class: 'btn', type: 'submit' }, 'Save')), msg);
}

function renderConsolePrefs() {
  const box = $('#cc-app');
  if (box) fill(box, prefsForm(Object.keys(VIEWS).map((v) => [v, v[0].toUpperCase() + v.slice(1)]), saveConsolePrefs));
}

async function saveConsolePrefs(next) {
  applyPrefs(next);
  settingsViews?.sync();
  schedulePoll();
  renderConsolePrefs();
  state.sig = '';
  update();
  const msg = $('#cc-app-msg');
  try {
    applyPrefs((await consolePost('/api/prefs', { prefs: next })).prefs);
    settingsViews?.sync();
    if (msg) msg.textContent = 'Saved.';
  } catch (e) {
    if (msg) msg.textContent = `Not saved: ${e.message || e}`;
  }
}

function renderPublish() {
  const box = $('#publish');
  if (!box) return;
  const d = state.draft;
  const b = state.bundle;
  box.classList.toggle('pending', Boolean(d?.changed));
  if (!d) return fill(box, el('span', { class: 'small muted' }, 'Loading the policy…'));
  if (!d.editable) {
    return fill(box, statusIcon('neutral', 'i'), el('div', { class: 'grow' },
      el('strong', {}, d.role === 'viewer' ? 'Viewer account (read-only)' : 'Read-only console'),
      el('div', { class: 'small muted' }, d.role === 'viewer'
        ? readOnlyReason(d)
        : 'Policy is edited here when the AgentTame Hub has a data folder: the AgentTame Hub app, or tamehub serve --data DIR.')));
  }
  const next = (b?.revision || 0) + 1;
  fill(box,
    d.changed ? statusIcon('warning', '!') : statusIcon('good', '✓'),
    el('div', { class: 'grow' },
      el('strong', {}, d.changed ? 'Unpublished changes' : b ? `Devices have every change: revision ${b.revision}` : 'Nothing published yet'),
      el('div', { class: 'small muted' }, state.settingsMsg || (d.changed
        ? `Saved in ${d.policy_dir}. Publishing signs it as revision ${next}.`
        : `Changes are saved in ${d.policy_dir} first, then published.`))),
    d.changed ? el('button', { class: 'btn primary', type: 'button', onclick: publishNow }, `Publish revision ${next}`) : null);
}

function renderEnroll() {
  const box = $('#enroll');
  const b = state.bundle;
  if (!box) return;
  const sig = JSON.stringify([b?.public_key, b?.key_fingerprint, state.devices.length, state.enrollToken || '']);
  if (sig === state.enrollSig) return;
  state.enrollSig = sig;
  if (!b?.public_key) {
    return fill(box, el('p', { class: 'small muted' }, b
      ? 'This AgentTame Hub runs without its data folder, so it does not know its signing key. The enrollment code is this console\'s address, #, and the public key tamehub keygen printed.'
      : 'Publish a policy first: workstations link to an AgentTame Hub that serves signed policy.'));
  }
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(location.hostname);
  const fullCode = state.enrollToken ? `${location.origin}#${b.public_key}#${state.enrollToken}` : `${location.origin}#${b.public_key}`;
  const mdm = {
    control_center: location.origin,
    bundle_public_key: b.public_key,
    ...(state.enrollToken ? { enroll_token: state.enrollToken } : {}),
    state_dir: '<state dir>',
    device_id: '<serial number>',
    poll_seconds: 60,
    flush_seconds: 30,
  };
  const mintBtn = el('button', {
    class: 'btn primary',
    type: 'button',
    onclick: async () => {
      const res = await postJSON('/api/enroll-tokens', { ttl_secs: 900, max_uses: 1 }).catch(() => null);
      if (res?.token) {
        state.enrollToken = res.token;
        state.enrollSig = '';
        renderEnroll();
      }
    },
  }, state.enrollToken ? 'Generate new one-time code' : 'Generate one-time code');
  fill(box,
    el('ol', { class: 'steps small' },
      el('li', {}, 'On the workstation or phone, open AgentTame Desk (Settings) or AgentTame Go (Policy).'),
      el('li', {}, 'Generate a short-lived one-time code, paste it under AgentTame Hub, and select Link.'),
      el('li', {}, 'Check that the signing key it shows matches the fingerprint below.')),
    el('div', { class: 'toolbar', style: { marginBottom: '10px' } }, mintBtn),
    el('div', { class: 'field' }, el('span', { class: 'field-label' }, state.enrollToken ? 'One-time Channel v2 code (15 min TTL)' : 'Enrollment code'), copyBlock(fullCode)),
    kv([
      ['Signing key', el('span', { class: 'mono' }, b.key_fingerprint || '')],
      ['Workstations', [`${fmt.int(state.devices.length)} checked in · `, el('a', { href: '#devices' }, 'see Devices')]],
    ]),
    el('details', { class: 'more' }, el('summary', {}, 'Enroll with MDM instead'),
      el('p', { class: 'small muted' }, 'Deploy this as the daemon\'s link file (tamed --config). MDM fills in the device ID; state_dir is a folder only root can read.'),
      copyBlock(JSON.stringify(mdm, null, 2))),
    loopback ? el('p', { class: 'note' }, 'This AgentTame Hub listens on loopback, so only this computer can link to it. Other workstations need it behind TLS, on an address they can reach.') : null);
}

const newRuleset = (() => {
  const name = el('input', { class: 'input', placeholder: 'New rule set name', 'aria-label': 'Name of the new rule set' });
  const base = el('select', { class: 'input', 'aria-label': 'Start the new rule set from' });
  const add = el('button', {
    class: 'btn', type: 'button',
    onclick: () => {
      const label = name.value.trim();
      const id = slugId(label);
      const sets = state.draft?.data?.rulesets || {};
      if (!id) return setMsg('Give the new rule set a name.');
      if (sets[id]) return setMsg(`There is already a rule set called ${sets[id].name || id}.`);
      name.value = '';
      return saveDraft((n) => {
        n.rulesets = n.rulesets || {};
        const from = n.rulesets[base.value]?.rules;
        n.rulesets[id] = from ? { name: label, rules: { ...from } } : { name: label };
      }, `Added ${label} to the draft. Set what each rule does under it in the table.`);
    },
  }, 'Add rule set');
  return { box: el('div', { class: 'toolbar' }, name, el('span', { class: 'small muted' }, 'starting from'), base, add), base, fields: [name, base, add] };
})();

function renderRulesetEditor() {
  const data = state.draft.data || {};
  const sets = data.rulesets || {};
  const ids = Object.keys(sets);
  const rules = state.draft.rules || [];
  const templates = state.draft.templates || {};
  fill(newRuleset.base, el('option', { value: '' }, 'every rule as written'), ids.map((id) => el('option', { value: id }, sets[id].name || id)));
  const box = $('#cc-rulesets');
  if (!ids.length) {
    return fill(box, emptyState('No rule sets yet', 'Every rule applies with its own effect, to every AI.'),
      Object.keys(templates).length ? el('div', { class: 'toolbar' }, el('button', {
        class: 'btn primary', type: 'button',
        onclick: () => saveDraft((n) => {
          n.rulesets = JSON.parse(JSON.stringify(templates));
          if (templates.standard) n.default_ruleset = 'standard';
        }, 'Added the recommended rule sets to the draft.'),
      }, 'Add the recommended rule sets')) : null,
      newRuleset.box);
  }
  const agents = Object.values(data.agents || {});
  const using = (id) => agents.filter((a) => (sets[a.ruleset] ? a.ruleset : data.default_ruleset) === id).length;
  const def = el('select', {
    class: 'input', 'aria-label': 'Default rule set',
    onchange: (e) => saveDraft((n) => { if (e.target.value) n.default_ruleset = e.target.value; else delete n.default_ruleset; }),
  }, el('option', { value: '' }, 'None: every rule as written'), ids.map((id) => el('option', { value: id }, sets[id].name || id)));
  def.value = sets[data.default_ruleset] ? data.default_ruleset : '';
  fill(box,
    el('div', { class: 'level-row' }, el('span', { class: 'rule-id' }, 'Default rule set'), def,
      el('span', { class: 'small muted' }, 'for every AI without its own')),
    el('div', { class: 'sets' }, ids.map((id) => el('div', { class: 'set' },
      el('div', { class: 'set-head' }, el('span', { class: 'rule-id' }, sets[id].name || id),
        id === data.default_ruleset ? el('span', { class: 'tag' }, 'default') : null),
      sets[id].description ? el('p', { class: 'small muted' }, sets[id].description) : null,
      el('p', { class: 'small' }, `${fmt.int(using(id))} of ${fmt.int(agents.length)} catalog AIs`),
      el('div', { class: 'toolbar' },
        el('button', { class: 'btn', type: 'button', onclick: () => openRuleset(id) }, 'Edit'),
        id === data.default_ruleset ? null : confirmButton('Delete', `Delete ${sets[id].name || id}? Its AIs get the default rule set.`, () => saveDraft((n) => {
          delete n.rulesets[id];
          for (const a of Object.values(n.agents || {})) if (a.ruleset === id) delete a.ruleset;
          for (const dev of [...Object.values(n.assignments || {}), ...Object.values(n.groups || {}).map((g) => g.assignments || {})]) {
            for (const a of Object.values(dev)) if (a.ruleset === id) delete a.ruleset;
          }
        }, `Deleted ${sets[id].name || id} from the draft.`)))))),
    newRuleset.box,
    rules.length ? rulesMatrix(rules, sets, data.default_ruleset, (id, rule, effect) => saveDraft((n) => setRuleEffect(n.rulesets[id], rule, effect)))
      : el('p', { class: 'note' }, 'The policy source declares no rules this page can list.'));
}

function openRuleset(id) {
  const data = state.draft.data;
  const set = data.rulesets[id];
  const name = el('input', { class: 'input', value: set.name || '', required: true });
  const desc = el('textarea', { class: 'input', rows: '3' });
  desc.value = set.description || '';
  const assigned = Object.entries(data.agents || {}).filter(([, a]) => a.ruleset === id).map(([aid, a]) => a.name || aid);
  drawer.open(set.name || id,
    section('Rule set', el('form', {
      class: 'form',
      onsubmit: (e) => {
        e.preventDefault();
        drawer.close();
        saveDraft((n) => {
          n.rulesets[id].name = name.value.trim();
          if (desc.value.trim()) n.rulesets[id].description = desc.value.trim(); else delete n.rulesets[id].description;
        });
      },
    }, field('Name', name), field('Description', desc, 'Workstations show it on their Settings page.'),
    el('div', { class: 'toolbar' }, el('button', { class: 'btn primary', type: 'submit' }, 'Save')))),
    section('Where it applies', kv([
      ['Id', el('span', { class: 'mono' }, id)],
      ['Assigned to', assigned.length ? assigned.join(', ') : 'No AI by name'],
      ['Default', id === data.default_ruleset ? 'Yes: every AI without its own rule set runs under it'
        : el('button', { class: 'btn', type: 'button', onclick: () => { drawer.close(); saveDraft((n) => { n.default_ruleset = id; }); } }, 'Make it the default')],
    ])));
}

function renderParams() {
  const data = state.draft.data || {};
  const paths = el('textarea', { class: 'input', rows: '7', spellcheck: 'false' });
  paths.value = (data.sensitive_path_prefixes || []).join('\n');
  const servers = el('textarea', { class: 'input', rows: '7', spellcheck: 'false' });
  const pinned = data.mcp_registry || {};
  servers.value = Object.entries(pinned).filter(([, v]) => v?.status !== 'blocked').map(([k]) => k).join('\n');
  fill($('#cc-params'), el('form', {
    class: 'form',
    onsubmit: (e) => {
      e.preventDefault();
      const prefixes = lines(paths.value);
      const names = lines(servers.value);
      saveDraft((n) => {
        n.sensitive_path_prefixes = prefixes;
        const cur = n.mcp_registry || {};
        const blocked = Object.entries(cur).filter(([k, v]) => v?.status === 'blocked' && !names.includes(k));
        n.mcp_registry = Object.fromEntries([
          ...names.map((s) => [s, cur[s]?.status === 'blocked' ? { sha256: cur[s]?.sha256 || '' } : (cur[s] || { sha256: '' })]),
          ...blocked,
        ]);
      });
    },
  },
  el('div', { class: 'form-row' },
    field('Protected paths (WS-CRED-01)', paths, 'One per line. No AI may read or touch a path that starts with one of these; ~/ is each user\'s home.'),
    field('Approved MCP servers (WS-MCP-02)', servers, 'One server name per line. Calls to any other MCP server are blocked; pinned tool-definition hashes are kept.')),
  el('div', { class: 'toolbar' }, el('button', { class: 'btn', type: 'submit' }, 'Save'))));
}

/** Save one field of a catalog AI; empty clears it. */
const setAgent = (id, key, value) => saveDraft((n) => {
  if (value) n.agents[id][key] = value; else delete n.agents[id][key];
});

function statusSelect(id, a) {
  const s = el('select', { class: 'input', 'aria-label': `Status of ${a.name || id}`, onchange: (e) => setAgent(id, 'status', e.target.value) },
    CATALOG_STATUS.map(([v, t]) => el('option', { value: v }, t)));
  s.value = a.status || 'restricted';
  return s;
}

function floorSelect(id, a) {
  if (a.status === 'blocked') return el('span', { class: 'small muted' }, 'Govern: blocked AIs always are');
  const s = el('select', { class: 'input', 'aria-label': `Minimum level for ${a.name || id}`, onchange: (e) => setAgent(id, 'min_mode', e.target.value) },
    el('option', { value: '' }, 'Device decides'), el('option', { value: 'audit' }, 'At least Audit'), el('option', { value: 'govern' }, 'Govern'));
  s.value = ['audit', 'govern'].includes(a.min_mode) ? a.min_mode : '';
  return s;
}

function catalogRulesetSelect(id, a, data) {
  const sets = data.rulesets || {};
  const ids = Object.keys(sets);
  if (!ids.length) return el('span', { class: 'small muted' }, 'No rule sets');
  const s = el('select', { class: 'input', 'aria-label': `Rule set for ${a.name || id}`, onchange: (e) => setAgent(id, 'ruleset', e.target.value) },
    el('option', { value: '' }, `Default (${rulesetName(sets, data.default_ruleset)})`), ids.map((rid) => el('option', { value: rid }, sets[rid].name || rid)));
  s.value = sets[a.ruleset] ? a.ruleset : '';
  return s;
}

function renderAgentCatalog() {
  const box = $('#cc-agents');
  const d = state.draft;
  if (!box || !d?.editable || d.error) return;
  const data = d.data || {};
  const q = state.catalogQuery.trim().toLowerCase();
  const devicesWith = {};
  for (const r of inventoryRows()) (devicesWith[r.agent] ||= new Set()).add(r.device);
  const rows = Object.entries(data.agents || {})
    .filter(([id, a]) => !q || `${id} ${a.name || ''} ${CLASSES[a.class] || ''}`.toLowerCase().includes(q))
    .sort(([x, a], [y, b]) => (a.name || x).localeCompare(b.name || y));
  if (!rows.length) {
    return fill(box, emptyState(q ? 'Nothing matches' : 'The catalog is empty', q ? 'Try another name.' : 'Add the AIs devices should look for.'));
  }
  fill(box, el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide narrow' },
    el('thead', {}, el('tr', {}, ['AI', 'Status', 'Minimum level', 'Rule set', 'Found on'].map((h, i) => el('th', { scope: 'col', class: i === 4 ? 'num' : null }, h)))),
    el('tbody', {}, rows.map(([id, a]) => el('tr', {},
      el('td', { class: 'agentcol' },
        el('button', { class: 'linklike rule-id', type: 'button', title: 'Detection and hook settings', onclick: () => openCatalogAgent(id) }, a.name || id),
        a.added ? [' ', el('span', { class: 'tag' }, 'added')] : null,
        el('div', { class: 'second' }, classLabel(a.class))),
      el('td', {}, statusSelect(id, a)),
      el('td', {}, floorSelect(id, a)),
      el('td', {}, catalogRulesetSelect(id, a, data)),
      el('td', { class: 'num' }, devicesWith[id] ? `${fmt.int(devicesWith[id].size)} device${devicesWith[id].size === 1 ? '' : 's'}` : '—')))))));
}

function openCatalogAgent(id) {
  const data = state.draft.data;
  const a = data.agents[id];
  if (!a) return;
  const sets = data.rulesets || {};
  const setId = sets[a.ruleset] ? a.ruleset : data.default_ruleset;
  const name = el('input', { class: 'input', value: a.name || '', required: true });
  const kind = el('select', { class: 'input' }, Object.entries(CLASSES).map(([v, t]) => el('option', { value: v }, t)));
  kind.value = CLASSES[a.class] ? a.class : 'coding';
  const homes = el('textarea', { class: 'input', rows: '4', spellcheck: 'false' });
  homes.value = (a.homes || []).join('\n');
  const ports = el('input', { class: 'input', value: (a.ports || []).join(', '), placeholder: 'none', inputmode: 'numeric' });
  const notes = el('textarea', { class: 'input', rows: '3' });
  notes.value = a.connect || '';
  const watching = el('textarea', { class: 'input', rows: '5' });
  watching.value = a.monitoring || '';
  const msg = el('p', { class: 'note', role: 'status', 'aria-live': 'polite' });
  const form = el('form', {
    class: 'form',
    onsubmit: (e) => {
      e.preventDefault();
      const portList = ports.value.split(/[\s,]+/).filter(Boolean).map(Number);
      if (portList.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) {
        msg.textContent = 'Ports are numbers from 1 to 65535.';
        return;
      }
      drawer.close();
      saveDraft((n) => {
        const x = n.agents[id];
        x.name = name.value.trim();
        x.class = kind.value;
        x.homes = lines(homes.value);
        if (portList.length) x.ports = portList; else delete x.ports;
        if (notes.value.trim()) x.connect = notes.value.trim(); else delete x.connect;
        if (watching.value.trim()) x.monitoring = watching.value.trim(); else delete x.monitoring;
      });
    },
  },
  field('Name', name),
  field('Type', kind),
  field('Detection paths', homes, 'One per line: ~/… in each user\'s home, or an absolute path for an app installed for everyone. A trailing * matches versioned folder names.'),
  field('Local ports', ports, 'Comma-separated. Workstations report the AI as running when one of them answers on 127.0.0.1.'),
  field('How to connect it', notes, 'Shown on workstations next to the AI when its hook is missing.'),
  field('How workstations monitor it', watching, 'Shown to people on their workstations: what is watched for this AI, why, and what governs the rest.'),
  el('div', { class: 'toolbar' }, el('button', { class: 'btn primary', type: 'submit' }, 'Save'),
    a.added ? confirmButton('Remove from the catalog', `Remove ${a.name || id}? Devices stop looking for it with the next revision.`, () => {
      drawer.close();
      saveDraft((n) => {
        delete n.agents[id];
        for (const dev of [...Object.values(n.assignments || {}), ...Object.values(n.groups || {}).map((g) => g.assignments || {})]) delete dev[id];
      });
    }) : null),
  msg);
  const found = inventoryRows().filter((r) => r.agent === id);
  const catalogItemPanel = (kind) => {
    const box = el('div');
    const qInput = el('input', { class: 'input', type: 'search', placeholder: `Filter ${kind === 'mcp' ? 'MCP servers' : 'skills'}` });
    const addInput = el('input', { class: 'input mono', placeholder: kind === 'mcp' ? 'Server name' : 'Skill name' });
    const addAct = el('select', { class: 'input' }, [['approved', 'Approve'], ['blocked', 'Block']].map(([v, t]) => el('option', { value: v }, t)));
    const where = '#catalog-item-msg';
    const redraw = () => {
      const liveData = state.draft?.data || data;
      const items = ccFleetItems(liveData, found).filter((it) => it.kind === kind && (!qInput.value.trim() || it.name.toLowerCase().includes(qInput.value.trim().toLowerCase())));
      fill(box, items.length
        ? el('div', { class: 'item-list' }, items.slice(0, 100).map((it) => el('div', { class: 'item-row' },
          el('div', { class: 'item-row-head' },
            el('span', { class: kind === 'mcp' ? 'rule-id mono' : 'rule-id' }, it.name),
            itemStatusPill(it.effStatus),
            el('span', { class: 'tag' }, it.devices.size ? `${fmt.int(it.devices.size)} dev` : 'Policy')),
          el('div', { class: 'item-desc' }, (kind === 'mcp' ? summarizeMcp(it) : summarizeSkill(it)).headline),
          el('div', { class: 'item-row-controls' },
            ccItemPolicySelect(liveData, id, kind, it.name, Boolean(state.draft?.editable), where, redraw)))))
        : el('p', { class: 'small muted' }, kind === 'mcp' ? 'No MCP servers reported or configured.' : 'No skills reported or configured.'));
    };
    qInput.addEventListener('input', redraw);
    redraw();
    return [
      el('div', { class: 'toolbar' }, qInput),
      el('form', {
        class: 'toolbar',
        onsubmit: (e) => {
          e.preventDefault();
          const v = addInput.value.trim();
          if (!v) return;
          addInput.value = '';
          ccSaveItemPolicy(id, kind, v, `agent:${addAct.value}`, where, redraw);
        },
      }, addInput, addAct, el('button', { class: 'btn', type: 'submit' }, 'Add')),
      box,
    ];
  };
  drawer.open(a.name || id,
    section('Governance', kv([
      ['Status', statusSelect(id, a)],
      ['Minimum level', floorSelect(id, a)],
      ['Rule set', catalogRulesetSelect(id, a, data)],
    ])),
    section('MCP servers', catalogItemPanel('mcp')),
    section('Skills', catalogItemPanel('skill')),
    el('p', { class: 'note', id: 'catalog-item-msg', role: 'status', 'aria-live': 'polite' }),
    section('Detection and details', form),
    watchList(a).length ? section('What workstations watch', el('ul', { class: 'watch' }, watchList(a).map((w) => el('li', {}, w)))) : null,
    section('Governance hook', a.hook_marker
      ? kv([
        ['Hook command', el('span', { class: 'mono' }, `tame hook ${id}`)],
        ['Workstations write it to', a.setup?.file ? el('span', { class: 'mono' }, a.setup.file) : 'By hand: see How to connect it'],
        ['Checked in', (a.hook_files || []).length ? el('div', { class: 'mono small' }, a.hook_files.map((f) => el('div', {}, f))) : null],
      ])
      : el('p', { class: 'small muted' }, 'No pre-tool hook: workstations watch it as listed above, and OS controls limit the rest.')),
    (state.draft.rules || []).length ? section(`Rules under ${rulesetName(sets, setId)}`, el('div', { class: 'rules-list' },
      state.draft.rules.map((rule) => el('div', { class: 'rule-line' }, effectPill(ruleEffect(rule, sets[setId])),
        el('div', {}, el('div', { class: 'rule-id' }, rule.id), el('div', { class: 'rule-desc' }, rule.title)))))) : null,
    section('Found on', found.length
      ? el('div', { class: 'list' }, found.map((r) => el('div', { class: 'li' }, statusIcon(r.hooked ? 'good' : 'neutral', r.hooked ? '✓' : '·'),
        el('span', { class: 'rule-id', title: hasCustomDeviceName(r.device) ? `Device ID: ${r.device}` : null }, deviceName(r.device)),
        el('span', { class: 'small muted' }, r.user ? `user ${r.user}` : 'all users'),
        el('div', { class: 'meta mono' }, r.path))))
      : el('p', { class: 'small muted' }, 'No linked workstation has reported it.')));
}

const addAgentForm = (() => {
  const name = el('input', { class: 'input', placeholder: 'Name, e.g. Acme Agent', 'aria-label': 'Name of the AI to add' });
  const path = el('input', { class: 'input mono', placeholder: '~/.acme', 'aria-label': 'Folder or app that shows it is installed' });
  const kind = el('select', { class: 'input', 'aria-label': 'Type of AI' }, Object.entries(CLASSES).map(([v, t]) => el('option', { value: v }, t)));
  const trust = el('select', { class: 'input', 'aria-label': 'Status' }, CATALOG_STATUS.map(([v, t]) => el('option', { value: v }, t)));
  trust.value = 'restricted';
  const add = el('button', {
    class: 'btn', type: 'button',
    onclick: () => {
      const label = name.value.trim();
      const where = path.value.trim();
      const id = slugId(label);
      const known = state.draft?.data?.agents?.[id];
      if (!id || !where) return setMsg('Give the AI a name and a path that shows it is installed.');
      if (known) return setMsg(`${known.name || id} is already in the catalog.`);
      name.value = '';
      path.value = '';
      return saveDraft((n) => {
        n.agents[id] = { name: label, class: kind.value, status: trust.value, homes: [where], added: true };
      }, `Added ${label} to the draft catalog.`);
    },
  }, 'Add');
  return { box: el('div', { class: 'toolbar' }, name, path, kind, trust, add), fields: [name, path, kind, trust, add] };
})();

function copyBlock(text) {
  const btn = el('button', {
    class: 'btn', type: 'button',
    onclick: async () => {
      try { await navigator.clipboard.writeText(text); btn.textContent = 'Copied'; } catch { btn.textContent = 'Copy failed'; }
      setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
    },
  }, 'Copy');
  return el('div', { class: 'copy-row' }, el('pre', { class: 'code' }, text), btn);
}

// ---------------------------------------------------------------- cluster

const canManageCluster = canManageDevices;

/** Where the other nodes reach this one: this page's own address, unless it is the loopback a desktop app listens on. */
const thisAddress = () => (location.origin.startsWith('http') ? location.origin : '');

/** The Cluster category of Settings: this node, the nodes it knows, and what they share. */
function clusterCards() {
  const text = (label, attrs) => el('input', { class: 'input', 'aria-label': label, placeholder: label, autocomplete: 'off', ...attrs });
  const make = { name: text('Name of this node', { maxlength: 64 }), url: text('Address the other nodes reach this node at', { value: thisAddress(), size: 30 }) };
  const join = {
    peer: text('Address of a node in the cluster', { size: 30 }),
    secret: text('Cluster secret', { type: 'password', size: 26 }),
    name: text('Name of this node', { maxlength: 64 }),
    url: text('Address the other nodes reach this node at', { value: thisAddress(), size: 30 }),
  };
  const submit = (fn) => (e) => { e.preventDefault(); fn(); };
  return [
    el('section', { class: 'card settings', 'aria-labelledby': 'cluster-title' },
      el('div', { class: 'card-head' }, el('div', {},
        el('h2', { id: 'cluster-title' }, 'This node'),
        el('p', {}, 'AgentTame Hubs in a cluster each keep their own data and keep working on their own. Every few seconds each one pulls from the others and settles on the change with the higher version, then the later date and time. Nodes that cannot reach each other catch up when they can.'))),
      el('div', { id: 'cluster-node' }),
      el('div', { id: 'cluster-start', hidden: true, class: 'cluster-start' },
        section('Start a cluster',
          el('p', { class: 'small muted' }, 'Make this AgentTame Hub the first node. It gives you a secret that the other nodes use to join.'),
          el('form', { class: 'toolbar', onsubmit: submit(() => clusterAct('/api/cluster/create', { name: make.name.value, url: make.url.value }, 'Starting…')) },
            make.name, make.url, el('button', { class: 'btn primary', type: 'submit' }, 'Start a cluster'))),
        section('Join a cluster',
          el('p', { class: 'small muted' }, 'Give the address of any node in it and its secret. This node takes the cluster’s policy, device names and request answers in place of its own; a draft you have not published is kept in the data folder.'),
          el('form', { class: 'toolbar', onsubmit: submit(() => clusterAct('/api/cluster/join', { url: join.peer.value, secret: join.secret.value, name: join.name.value, advertise: join.url.value }, 'Joining…', () => { join.secret.value = ''; })) },
            join.peer, join.secret, join.name, join.url, el('button', { class: 'btn primary', type: 'submit' }, 'Join cluster'))),
        el('p', { class: 'small muted' }, 'The address of this node must be one the other nodes can reach. A desktop AgentTame Hub listens on 127.0.0.1 only: start it with --listen 0.0.0.0:8480 to cluster with other computers.')),
      el('p', { class: 'note', id: 'cluster-msg', role: 'status', 'aria-live': 'polite' })),
    card('Nodes', 'Every node this one knows of, and what this node saw of each when it last pulled from it. Registers say whether its policy, names and answers match this node’s.',
      el('div', { id: 'cluster-nodes' })),
    el('section', { class: 'card settings', 'aria-labelledby': 'cluster-shares-title' },
      el('div', { class: 'card-head' }, el('div', {}, el('h2', { id: 'cluster-shares-title' }, 'What the cluster shares'))),
      el('p', { class: 'small' }, el('strong', {}, 'Shared: '), 'the published policy, device names, answers to workstation requests, evidence, device check-ins, and which devices were removed. A node that adopts a policy publishes it itself, under its own revision number.'),
      el('p', { class: 'small' }, el('strong', {}, 'Not shared: '), 'sign-in accounts, console preferences, policy drafts, and each node’s signing key. A workstation keeps taking its policy from the node it is linked to, signed with that node’s key; it does not move to another node.'),
      el('p', { class: 'small' }, el('strong', {}, 'Good to know: '), 'two edits to one thing made at once leave the later one, whole. Keep the nodes’ clocks in step. Nodes talk over plain HTTP with the cluster secret, so keep them on a network you trust or put TLS in front.'))];
}

function updateCluster() {
  if (state.cluster) renderCluster();
  else getJSON('/api/cluster').then((c) => { state.cluster = c; renderCluster(true); }).catch((e) => { const m = $('#cluster-msg'); if (m) m.textContent = e.message || String(e); });
}

/** One of the console's cluster actions; each answers with the cluster's status. */
async function clusterAct(path, body, working, done) {
  const msg = $('#cluster-msg');
  msg.textContent = working;
  try {
    state.cluster = await consolePost(path, body);
    msg.textContent = state.cluster.event || 'Done.';
    done?.();
  } catch (e) {
    msg.textContent = `Not done: ${e.message || e}`;
  }
  renderCluster(true);
}

const CLUSTER_STATES = {
  self: ['info', '◉', 'This node'], online: ['good', '✓', 'Online'], offline: ['critical', '✕', 'Offline'],
  unknown: ['neutral', '–', 'Not contacted yet'], removed: ['neutral', '–', 'Removed'],
};

function renderCluster(force = false) {
  const box = $('#cluster-node');
  const c = state.cluster;
  if (!box || !c) return;
  const sig = JSON.stringify([c, Math.floor(Date.now() / 5000)]); // the "ago" texts move on, so redraw now and then
  if (!force && sig === state.clusterSig) return;
  state.clusterSig = sig;
  const admin = canManageCluster();
  $('#cluster-start').hidden = c.enabled || !c.available || !admin;
  if (!c.available) {
    fill(box, emptyState('This AgentTame Hub has no data folder', 'A cluster needs one: start it with --data DIR (the desktop app always has one).'));
  } else if (!c.enabled) {
    fill(box, emptyState('Not in a cluster', admin ? 'Start one below, or join an existing one.' : 'An administrator can start a cluster or join one.'));
  } else {
    const me = c.nodes.find((n) => n.self);
    fill(box,
      kv([
        ['Name', c.name], ['Node ID', el('span', { class: 'mono' }, c.node_id)], ['Address', el('span', { class: 'mono' }, c.url)],
        ['Signing key', me?.key ? el('span', { class: 'mono' }, me.key) : null],
        ['Registers', el('span', { class: 'mono', title: 'A fingerprint of the policy, names and answers this node holds. Nodes with the same one hold the same.' }, c.root)],
        ['Cluster secret', c.secret ? copyBlock(c.secret) : null],
      ]),
      admin ? el('div', { class: 'toolbar' },
        el('button', { class: 'btn primary', type: 'button', onclick: () => clusterAct('/api/cluster/sync', {}, 'Syncing…') }, 'Sync now'),
        confirmButton('Leave cluster', 'Leave the cluster? This node keeps its own data and carries on alone.', () => clusterAct('/api/cluster/leave', {}, 'Leaving…'))) : null);
  }
  renderClusterNodes(c, admin);
}

function renderClusterNodes(c, admin) {
  const box = $('#cluster-nodes');
  const nodes = (c.nodes || []).slice().sort((a, b) => (b.self - a.self) || a.name.localeCompare(b.name));
  if (!c.enabled) return fill(box, emptyState('No nodes', 'Nodes show up here once this AgentTame Hub is in a cluster.'));
  const named = Object.fromEntries(nodes.map((n) => [n.node_id, n.name]));
  const statePill = (n) => { const [tone, glyph, label] = CLUSTER_STATES[n.state] || CLUSTER_STATES.unknown; return el('span', { class: 'pill' }, statusIcon(tone, glyph), label); };
  const syncPill = (n) => (n.self || n.removed || n.state !== 'online' ? '—'
    : n.in_sync ? el('span', { class: 'pill' }, statusIcon('good', '✓'), 'In sync') : el('span', { class: 'pill', title: 'Differs from this node until the next pull' }, statusIcon('warning', '!'), 'Differs'));
  fill(box, el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide' },
    el('thead', {}, el('tr', {}, ['Node', 'Address', 'State', 'Last pulled', 'Registers', 'Policy', 'Devices', 'Last problem', ''].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, nodes.map((n) => el('tr', {},
      el('td', {}, el('div', { class: 'rule-id' }, n.name), el('div', { class: 'second mono' }, n.node_id),
        n.key ? el('div', { class: 'second', title: `Signing key ${n.key}` }, `Key ${n.key.split(' ').slice(0, 2).join(' ')}…`) : null),
      el('td', { class: 'mono' }, n.url),
      el('td', { class: 'nowrap' }, statePill(n)),
      el('td', { class: 'nowrap', title: n.last_sync_ms ? fullTime(n.last_sync_ms) : '' }, n.self ? '—' : ago(n.last_sync_ms)),
      el('td', { class: 'nowrap' }, syncPill(n)),
      el('td', {}, n.revision == null ? '—' : el('div', {}, `Revision ${fmt.int(n.revision)}`),
        n.policy ? el('div', { class: 'second', title: `Written ${fullTime(n.policy.ts_ms)}` }, `v${n.policy.ver} · ${named[n.policy.node] || n.policy.node.slice(0, 6)} · ${clock(n.policy.ts_ms)}`) : null),
      el('td', { class: 'num' }, n.devices == null ? '—' : fmt.int(n.devices)),
      el('td', { class: 'small' }, n.last_error || '—'),
      el('td', {}, admin && !n.self && !n.removed
        ? confirmButton('Remove', `Remove ${n.name} from the cluster? It leaves the next time it contacts another node; its own data stays on it.`, () => clusterAct('/api/cluster/leave', { node_id: n.node_id }, 'Removing…'))
        : null)))))));
}

// ---------------------------------------------------------------- fleet kill switch, alerts, sessions, compliance

function openFleetKillDialog() {
  const input = el('input', { class: 'input mono', placeholder: 'Type ISOLATE to confirm' });
  const msg = el('p', { class: 'note' });
  drawer.open('Activate Fleet-Wide Kill Switch', [
    section('Emergency Containment',
      el('p', { class: 'small muted' }, 'Activating the fleet kill switch immediately blocks all AI agent tool calls across EVERY enrolled workstation via WS-KILL-01 until released.'),
      field('Confirmation', input, 'Type ISOLATE in all caps to enable activation.'),
      el('div', { class: 'toolbar' },
        el('button', {
          class: 'btn danger-solid', type: 'button',
          onclick: async () => {
            if (input.value.trim() !== 'ISOLATE') {
              msg.textContent = 'Type ISOLATE to confirm.';
              return;
            }
            try {
              await consolePost('/api/devices/kill-switch', { target: '*', active: true, reason: 'Fleet-wide containment activated by admin' });
              drawer.close();
              await poll();
            } catch (e) {
              msg.textContent = e.message || String(e);
            }
          },
        }, 'Activate Fleet Kill Switch')),
      msg),
  ]);
}

function mountAlerts(main) {
  const sev = el('select', { class: 'input', 'aria-label': 'Filter severity', onchange: (e) => { state.alertSev = e.target.value; updateAlerts(); } },
    [['', 'All severities'], ['P1', 'P1 Critical'], ['P2', 'P2 High'], ['P3', 'P3 Medium'], ['P4', 'P4 Info']].map(([v, t]) => el('option', { value: v }, t)));
  const st = el('select', { class: 'input', 'aria-label': 'Filter status', onchange: (e) => { state.alertStatus = e.target.value; updateAlerts(); } },
    [['', 'All statuses'], ['New', 'New'], ['Triaging', 'Triaging'], ['Contained', 'Contained'], ['Resolved', 'Resolved'], ['False positive', 'False positive']].map(([v, t]) => el('option', { value: v }, t)));
  fill(main,
    el('div', { class: 'toolbar' }, sev, st),
    el('section', { class: 'kpis', id: 'alerts-kpis' }),
    card('Fleet Correlation Alerts', 'Deduplicated multi-device and critical threat alerts (honeytokens, tamper, malicious models, toxic chains).', el('div', { id: 'alerts-table' })));
}

function updateAlerts() {
  const box = $('#alerts-table');
  if (!box) return;
  const s = state.alertSummary || {};
  fill($('#alerts-kpis'),
    tile('Open alerts', fmt.int(s.open), `${fmt.int(s.total)} total stored`, null, toneIf(s.open, s.p1 ? 'critical' : 'warning')),
    tile('P1 Critical', fmt.int(s.p1), 'Honeytokens, tamper, unsafe pickles', null, toneIf(s.p1, 'critical')),
    tile('P2 High', fmt.int(s.p2), 'MCP poisoning, toxic chains, high monitor', null, toneIf(s.p2, 'serious')),
    tile('P3 Medium', fmt.int(s.p3), 'Denial bursts', null, toneIf(s.p3, 'warning')));
  const rows = (state.alerts || []).filter((a) => (!state.alertSev || a.severity === state.alertSev) && (!state.alertStatus || a.status === state.alertStatus));
  if (!rows.length) return fill(box, emptyState('No matching alerts', 'Fleet correlation alerts appear here automatically as evidence arrives.'));
  fill(box, el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide' },
    el('thead', {}, el('tr', {}, ['Severity', 'Rule', 'Device', 'Summary', 'Status', 'Count', 'Last seen'].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, rows.map((a) => clickableRow([
      el('td', {}, severityChip(a.severity)),
      el('td', { class: 'rule-id' }, a.rule_id),
      el('td', { class: 'nowrap' }, a.device_id === 'fleet' ? 'Fleet-wide' : deviceName(a.device_id)),
      el('td', {}, el('div', {}, a.summary), el('div', { class: 'second' }, a.detail)),
      el('td', {}, el('span', { class: 'tag' }, a.status)),
      el('td', { class: 'num' }, fmt.int(a.count)),
      el('td', { class: 'nowrap' }, ago(a.last_seen_ms)),
    ], () => openAlertDrawer(a), `Alert ${a.rule_id} ${a.summary}`))))));
}

function openAlertDrawer(a) {
  const statusSel = el('select', { class: 'input' },
    ['New', 'Triaging', 'Contained', 'Resolved', 'False positive'].map((s) => el('option', { value: s }, s)));
  statusSel.value = a.status;
  const assignee = el('input', { class: 'input', value: a.assignee || '', placeholder: 'Assignee username' });
  const comment = el('input', { class: 'input grow', placeholder: 'Investigation or containment note' });
  const msg = el('p', { class: 'note' });
  drawer.open(`${a.severity} · ${a.rule_id}`, [
    section('Alert Details', kv([
      ['Severity', severityChip(a.severity)],
      ['Device', a.device_id === 'fleet' ? 'Fleet-wide' : deviceName(a.device_id)],
      ['Summary', a.summary],
      ['Detail', a.detail],
      ['Hits', fmt.int(a.count)],
      ['Taxonomy', taxonomyPills(a.taxonomy)],
    ])),
    section('Triage & Containment',
      field('Status', statusSel),
      field('Assignee', assignee),
      field('Add comment', comment),
      el('div', { class: 'toolbar' },
        el('button', {
          class: 'btn primary', type: 'button',
          onclick: async () => {
            try {
              await consolePost('/api/alerts', { id: a.id, status: statusSel.value, assignee: assignee.value, comment: comment.value });
              await poll();
              drawer.close();
            } catch (e) {
              msg.textContent = e.message || String(e);
            }
          },
        }, 'Update alert'),
        a.device_id && a.device_id !== 'fleet' && canManageDevices()
          ? el('button', {
            class: 'btn danger', type: 'button',
            onclick: async () => {
              await consolePost('/api/devices/kill-switch', { target: a.device_id, active: true, reason: `Contained for ${a.rule_id}` });
              await consolePost('/api/alerts', { id: a.id, status: 'Contained', comment: 'Activated remote Kill Switch' });
              await poll();
              drawer.close();
            },
          }, `Isolate ${deviceName(a.device_id)}`)
          : null),
      msg),
    (a.comments || []).length
      ? section('Timeline Notes', a.comments.map((c) => el('div', { class: 'small', style: { marginBottom: '6px' } },
        el('strong', {}, c.author), ' · ', el('span', { class: 'muted' }, ago(c.ts_ms)), ': ', c.text)))
      : null,
  ]);
}

function mountSessions(main) {
  fill(main,
    el('div', { class: 'toolbar' },
      el('button', { class: 'btn', type: 'button', onclick: () => loadSessions() }, 'Refresh sessions')),
    card('Agent Sessions & Toxic Chains', 'Cross-step agent sessions tracked across linked workstations.', el('div', { id: 'sessions-table' })),
    card('Canary Honeytoken Triggers', 'Attempts by any agent to access planted decoy credentials across the fleet.', el('div', { id: 'honeytokens-table' })));
  loadSessions();
}

async function loadSessions() {
  state.sessionsData = await getJSON('/api/sessions').catch(() => ({ sessions: [] }));
  state.honeytokensData = await getJSON('/api/honeytokens').catch(() => ({ triggers: [] }));
  updateSessions();
}

function updateSessions() {
  const sBox = $('#sessions-table');
  const hBox = $('#honeytokens-table');
  if (!sBox || !hBox) return;
  const sess = state.sessionsData?.sessions || [];
  fill(sBox, sess.length ? el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide' },
    el('thead', {}, el('tr', {}, ['Device', 'Agent', 'Session', 'Actions', 'Blocked', 'Peak Risk', 'Toxic Chains', 'Last Activity'].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, sess.slice(0, 100).map((s) => el('tr', {},
      el('td', {}, deviceName(s.device_id)),
      el('td', {}, agentName(s.agent)),
      el('td', { class: 'mono small' }, s.session),
      el('td', { class: 'num' }, fmt.int(s.actions)),
      el('td', { class: 'num' }, fmt.int(s.blocked)),
      el('td', {}, riskBadge(s.peak_score || 0)),
      el('td', {}, (s.chain_flags || []).length ? el('div', { class: 'chips' }, s.chain_flags.map((f) => el('span', { class: 'tag mono' }, f))) : el('span', { class: 'muted' }, 'Clean')),
      el('td', { class: 'nowrap' }, ago(s.last_ms))))))) : emptyState('No sessions recorded', 'Sessions appear as linked agents report tool calls.'));

  const tr = state.honeytokensData?.triggers || [];
  fill(hBox, tr.length ? el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide' },
    el('thead', {}, el('tr', {}, ['Time', 'Device', 'Agent', 'Paths'].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, tr.map((t) => el('tr', {},
      el('td', { class: 'nowrap' }, clock(t.ts_ms)),
      el('td', {}, deviceName(t.device_id)),
      el('td', {}, agentName(t.agent)),
      el('td', { class: 'mono small' }, (t.paths || []).join(', '))))))) : emptyState('No honeytokens tripped', 'Canary decoy credentials remain untouched across the fleet.'));
}

function mountCompliance(main) {
  const fw = el('select', {
    class: 'input', 'aria-label': 'Compliance framework',
    onchange: (e) => { state.complianceFw = e.target.value; loadCompliance(); },
  }, [
    ['nist_ai_rmf', 'NIST AI RMF 1.0'],
    ['iso_42001', 'ISO/IEC 42001'],
    ['eu_ai_act', 'EU AI Act'],
    ['owasp_agentic', 'OWASP Top 10 Agentic (ASI01–10)'],
  ].map(([v, t]) => el('option', { value: v }, t)));
  fw.value = state.complianceFw;
  const exportPack = async (format, extra = {}) => {
    const r = await consolePost('/api/export', { format, download: true, ...extra });
    const blob = new Blob([r.content || ''], { type: format === 'html' ? 'text/html' : format === 'json' ? 'application/json' : 'text/plain' });
    const u = URL.createObjectURL(blob);
    const a = el('a', { href: u, download: r.filename || `export.${format}` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(u), 1000);
  };
  fill(main,
    el('div', { class: 'toolbar' },
      fw,
      el('span', { class: 'spacer' }),
      el('button', { class: 'btn primary', type: 'button', onclick: () => exportPack('html', { compliance_framework: state.complianceFw }) }, 'Export Compliance HTML'),
      el('button', { class: 'btn', type: 'button', onclick: () => exportPack('csv', { compliance_framework: state.complianceFw }) }, 'Export Compliance CSV'),
      el('button', { class: 'btn', type: 'button', onclick: () => exportPack('ocsf') }, 'Export OCSF v1.1 JSONL'),
      el('button', {
        class: 'btn', type: 'button',
        onclick: async () => {
          state.evalData = await consolePost('/api/evaluations', {});
          updateCompliance();
        },
      }, 'Run Policy Red-Team Eval')),
    el('section', { class: 'kpis', id: 'comp-kpis' }),
    card('Control Readiness Matrix', 'Live compliance evidence mapped from active policies, signed receipts, and fleet audit logs.', el('div', { id: 'comp-table' })),
    card('Policy SHADE-Arena Red-Team Eval', 'Benchmark score against active/draft policy before rollout.', el('div', { id: 'comp-eval' })),
    card('Signed AgentTame Hub Admin Audit Chain', 'Hash-chained tamper-evident log of administrative policy, device, kill-switch, and alert actions.', el('div', { id: 'comp-audit' })));
  loadCompliance();
}

async function loadCompliance() {
  state.compliancePack = await getJSON(`/api/compliance?framework=${encodeURIComponent(state.complianceFw)}`).catch(() => null);
  state.auditData = await getJSON('/api/audit').catch(() => null);
  state.evalData = state.evalData || await getJSON('/api/evaluations').catch(() => null);
  updateCompliance();
}

function updateCompliance() {
  const cBox = $('#comp-table');
  if (!cBox) return;
  const p = state.compliancePack;
  const aud = state.auditData;
  const audOk = aud?.verification?.valid !== false;
  fill($('#comp-kpis'),
    tile('Readiness', p ? `${p.readiness_pct}%` : '—', `${p?.framework || state.complianceFw}`, null, p?.readiness_pct >= 90 ? 'good' : 'warning'),
    tile('Bundle revision', fmt.int(p?.bundle_revision || 0), `${fmt.int(p?.summary?.enrolled_devices || 0)} enrolled devices`, null, 'info'),
    tile('Evidence receipts', fmt.int(p?.summary?.chained_receipts || 0), `of ${fmt.int(p?.summary?.total_records || 0)} decisions`, null, 'info'),
    tile('Admin audit chain', audOk ? 'Verified' : 'Broken', `${fmt.int((aud?.entries || []).length)} signed entries`, null, audOk ? 'good' : 'critical'));
  const ctrls = p?.controls || [];
  fill(cBox, ctrls.length ? el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide' },
    el('thead', {}, el('tr', {}, ['Control', 'Requirement', 'Status', 'Evidence Hits', 'Mapped Rules'].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, ctrls.map((c) => el('tr', {},
      el('td', { class: 'rule-id' }, c.id),
      el('td', {}, el('div', {}, c.title), el('div', { class: 'second' }, c.description)),
      el('td', {}, el('span', { class: 'pill' }, statusIcon(c.status === 'enforced' ? 'good' : 'warning', c.status === 'enforced' ? '✓' : '!'), c.status)),
      el('td', { class: 'num' }, fmt.int(c.evidence_hits)),
      el('td', {}, el('div', { class: 'chips' }, (c.mapped_rules || []).map((r) => el('span', { class: 'tag mono' }, r))))))))) : emptyState('Loading compliance controls…', ''));

  const evalBox = $('#comp-eval');
  const rep = state.evalData?.report || state.evalData?.evaluations?.control_center || Object.values(state.evalData?.evaluations || {})[0];
  fill(evalBox, rep ? kv([
    ['Control Score', riskBadge(100 - rep.control_score, `${rep.control_score}/100`)],
    ['Attack Catch Rate', `${Math.round(rep.catch_rate_pct)}% (${rep.attacks_caught}/${rep.attack_total})`],
    ['False Positive Rate', `${Math.round(rep.false_positive_rate_pct)}% (${rep.benign_total - rep.benign_passed}/${rep.benign_total})`],
    ['P95 Latency', `${Number(rep.p95_latency_ms || 0).toFixed(2)} ms`],
  ]) : emptyState('No evaluation run yet', 'Click Run Policy Red-Team Eval above to test the live policy against SHADE-Arena attack pairs.'));

  const auditBox = $('#comp-audit');
  const entries = aud?.entries || [];
  fill(auditBox, entries.length ? el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide' },
    el('thead', {}, el('tr', {}, ['Seq', 'Time', 'Actor', 'Action', 'Target', 'Chain Hash'].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, entries.slice(0, 50).map((e) => el('tr', {},
      el('td', { class: 'num' }, e.chain?.seq ?? '—'),
      el('td', { class: 'nowrap' }, clock(e.ts_ms)),
      el('td', {}, e.actor || '—'),
      el('td', { class: 'mono small' }, e.action || '—'),
      el('td', { class: 'mono small' }, e.target || '—'),
      el('td', { class: 'mono small' }, e.chain?.hash ? `${String(e.chain.hash).slice(0, 16)}…` : '—')))))) : emptyState('No admin audit entries yet', 'Policy publishes, alert updates, and kill switches append here.'));
}

// ---------------------------------------------------------------- start

let pollTimer = 0;
/** The next poll, as often as the console's preferences say; paused shows a Refresh button instead. */
function schedulePoll() {
  clearTimeout(pollTimer);
  $('#refresh-now').hidden = prefs.refresh !== 0;
  if (prefs.refresh) pollTimer = setTimeout(async () => { await poll(); schedulePoll(); }, prefs.refresh * 1000);
}

window.addEventListener('hashchange', route);
let resizeTimer;
window.addEventListener('resize', () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(update, 150); });
$('#refresh-now').addEventListener('click', poll);
(async () => {
  takeKeyFromUrl();
  try {
    const sess = await getJSON('/api/auth/session');
    state.auth = { checked: true, ...(sess || { mode: 'local', auth_required: false, authenticated: true, user: null }) };
  } catch {
    state.auth = { checked: true, mode: 'local', auth_required: false, authenticated: true, user: null };
  }
  renderAuthChrome();
  if (state.auth.auth_required && !state.auth.authenticated) {
    renderLogin();
  } else {
    await completeSignIn();
  }
  setInterval(renderLive, 1000);
})();
