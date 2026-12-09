'use strict';
// Workstation UI: talks only to `tame ui` on loopback, which relays the daemon's status for this user account.

// The address fragment carries the access token (t) and the view. Both are read on every use, so opening a fresh
// `tame ui` address in the same tab takes effect immediately, and switching views keeps the token.
const hashParams = () => new URLSearchParams(location.hash.slice(1));
const token = () => hashParams().get('t') || '';
const VIEWS = ['overview', 'manage', 'logs', 'reports', 'settings'];
const currentView = () => (VIEWS.includes(hashParams().get('view')) ? hashParams().get('view') : 'overview');
const MANAGE_TABS = ['models', 'mcp', 'skills'];
const currentManageTab = () => {
  const t = hashParams().get('tab');
  return MANAGE_TABS.includes(t) ? t : 'models';
};
const SETTINGS_TABS = ['enforce', 'link', 'agents', 'skills-mcp', 'rulesets', 'service', 'advanced', 'app', 'about', 'all'];
const currentSettingsTab = () => {
  const t = hashParams().get('tab');
  return SETTINGS_TABS.includes(t) ? t : 'enforce';
};
function viewHref(view, tab) {
  const p = hashParams();
  if (view === 'overview') {
    p.delete('view');
    p.delete('tab');
  } else {
    p.set('view', view);
    if (view === 'settings') {
      if (tab !== undefined) {
        if (tab === 'enforce') p.delete('tab');
        else p.set('tab', tab);
      }
    } else if (view === 'manage') {
      if (tab !== undefined) {
        if (tab === 'models') p.delete('tab');
        else p.set('tab', tab);
      } else if (!MANAGE_TABS.includes(p.get('tab'))) {
        p.delete('tab');
      }
    } else {
      p.delete('tab');
    }
  }
  return `#${p}`;
}

let status = null; // last good answer; kept on screen (dimmed) when a refresh fails
let lastOk = 0;
let failure = '';
let filter = 'all';
let query = '';
const sigs = {};
let service = null; // this user's own governance service (`/api/service`), checked with every refresh
let timer = 0;
// Time ranges of the Logs and Reports, in days (0: all the log keeps); the shortest are hours as fractions of a day.
const RANGES = [[1 / 24, '1 hour'], [3 / 24, '3 hours'], [6 / 24, '6 hours'], [1, '24 hours'], [7, '7 days'], [30, '30 days'], [0, 'All kept']];
// Reports: the decision log over `reportDays` days (0: all it keeps), loaded when the Reports view opens.
let reportDays = 7;
let report = null;
let reportAt = 0;
let reportError = '';
let reportTable = false;
// Logs: the decision log over `logDays` days, newest first, loaded when the Logs view opens and every 10 s while open.
let logDays = 7;
let logs = null;
let logsAt = 0;
let logsError = '';
let aboutInfo = null;
let aboutLoading = false;
let updateState = null;
let updateChecking = false;
let updateError = '';
let updateInstalling = false;
let updateInstallResult = null;
// Local models storage inventory (`/api/models`), loaded when Manage AI opens or on rescan.
let modelsInv = null;
let modelsAt = 0;
let modelsLoading = false;
let modelsError = '';
let modelsChartTable = false;
const modelsFilter = { runtime: '', format: '', q: '', sortBy: 'size_bytes', sortDir: 'desc' };
const modelsSelected = new Set();
// Complete uninstaller preview/state (`/api/uninstall/preview` & `/api/uninstall`), loaded under Settings -> Service.
let uninstallPreview = null;
let uninstallLoading = false;
let uninstallError = '';
let uninstallResult = null;
let uninstalledDone = false;
const uninstallOpts = { disconnect_hooks: true, restore_disabled: true, remove_data: true, remove_app: true };

/** Whether the organization manages a setting on this linked device (`key` as in Settings::with_managed). */
const managed = (key) => (status?.managed || []).includes(key);
const byOrg = () => el('div', { class: 'second' }, 'Set by your organization');

/** Whether a section's inputs changed since it last rendered. Sections redraw only then, so the 2-second refresh
 * never replaces a control in use, and hover and keyboard focus survive. */
function changed(key, ...inputs) {
  const sig = JSON.stringify(inputs);
  if (sigs[key] === sig) return false;
  sigs[key] = sig;
  return true;
}

const searchBox = el('input', {
  class: 'input', type: 'search', placeholder: 'Search commands, paths, rules', 'aria-label': 'Search decisions',
  oninput: (e) => { query = e.target.value; renderTable(); },
});
const segButtons = {};
const segGroup = el('div', { class: 'seg', role: 'group', 'aria-label': 'Filter by decision' },
  [['all', 'All'], ['deny', 'Blocked'], ['ask', 'Needs approval'], ['allow', 'Allowed']].map(([value, label]) => {
    const count = el('span', { class: 'count' }, '0');
    const btn = el('button', {
      type: 'button', 'aria-pressed': String(value === filter), 'data-effect': value,
      onclick: () => {
        filter = value;
        for (const [k, b] of Object.entries(segButtons)) b.btn.setAttribute('aria-pressed', String(k === filter));
        renderTable();
      },
    }, label, count);
    segButtons[value] = { btn, count };
    return btn;
  }));

/** GET from `tame ui` with this page's token. */
async function get(path) {
  const res = await fetch(path, { headers: { 'x-tame-token': token() }, cache: 'no-store' });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
  return body;
}

let statusSeq = 0;
async function refresh() {
  if (uninstalledDone) return;
  const seq = ++statusSeq;
  const svc = get('/api/service').catch(() => null);
  try {
    const next = await get('/api/status');
    if (seq !== statusSeq) return;
    status = next;
    lastOk = Date.now();
    failure = '';
  } catch (e) {
    if (seq !== statusSeq) return;
    failure = e.message || String(e);
  }
  service = await svc;
  if (seq !== statusSeq) return;
  if (currentView() === 'reports' && !failure && Date.now() - reportAt > 30e3) loadReport();
  if (currentView() === 'logs' && !failure && Date.now() - logsAt > 10e3) loadLogs();
  if (currentView() === 'manage' && !modelsLoading && Date.now() - modelsAt > 60e3) loadModels();
  render();
}

/** The next refresh, as often as the preferences say; paused shows a Refresh button instead. */
function schedule() {
  clearTimeout(timer);
  $('#refresh-now').hidden = prefs.refresh !== 0;
  if (prefs.refresh && !uninstalledDone) timer = setTimeout(async () => { await refresh(); schedule(); }, prefs.refresh * 1000);
}

function render() {
  renderHeader();
  renderBanner();
  renderKillSwitch();
  renderApprovals();
  renderKpis();
  renderPosture();
  renderGovernance();
  renderAgents();
  renderLink();
  renderSettings();
  renderManageKpis();
  renderModels();
  renderManageMcp();
  renderManageSkills();
  renderRulesets();
  renderProtects();
  renderExceptions();
  renderAdvanced();
  renderEnforcement();
  renderPromptCheck();
  renderService();
  renderAppPrefs();
  renderAbout();
  renderDecisions();
  renderReports();
  maybeOpenFirstRun();
  if (refreshOpenAgent) refreshOpenAgent();
  $('#main').classList.toggle('stale', Boolean(failure && status));
}

let settingsViews = null;

function routeSettings() {
  const activeTab = currentSettingsTab();
  if ((activeTab === 'service' || activeTab === 'all') && !uninstallLoading && !uninstallPreview && !uninstalledDone) {
    loadUninstallPreview();
  }
  if (settingsViews) {
    settingsViews.sync(activeTab);
    return;
  }
  for (const btn of document.querySelectorAll('#settings-subtabs button')) {
    const isSelected = btn.dataset.tab === activeTab;
    btn.setAttribute('aria-selected', String(isSelected));
    btn.classList.toggle('active', isSelected);
    if (isSelected) btn.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }
  for (const pane of document.querySelectorAll('.settings-pane')) {
    pane.hidden = activeTab !== 'all' && pane.id !== `pane-${activeTab}`;
  }
}

function routeManage() {
  const activeTab = currentManageTab();
  for (const btn of document.querySelectorAll('#manage-subtabs button[data-tab]')) {
    const isSelected = btn.dataset.tab === activeTab;
    btn.setAttribute('aria-selected', String(isSelected));
    btn.classList.toggle('active', isSelected);
  }
  for (const panel of document.querySelectorAll('.manage-panel')) {
    panel.hidden = panel.id !== `manage-panel-${activeTab}`;
  }
  if (activeTab === 'models' && !modelsLoading && (!modelsInv || Date.now() - modelsAt > 60e3)) {
    loadModels();
  }
  if (activeTab === 'skills') {
    renderTrustedSkills();
  }
}

function route() {
  const view = currentView();
  for (const a of document.querySelectorAll('.tabs a')) {
    a.setAttribute('href', viewHref(a.dataset.view));
    if (a.dataset.view === view) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  for (const a of document.querySelectorAll('a[data-jump-view]')) {
    a.setAttribute('href', viewHref(a.dataset.jumpView, a.dataset.jumpTab));
  }
  for (const v of VIEWS) $(`#view-${v}`).hidden = v !== view;
  if (view === 'manage') routeManage();
  if (view === 'settings') routeSettings();
  if (view === 'reports' && status && Date.now() - reportAt > 30e3) loadReport();
  if (view === 'logs' && status && Date.now() - logsAt > 10e3) loadLogs();
  renderReports();
}

function renderHeader() {
  const s = status;
  $('#device').textContent = !s
    ? 'Connecting to the governance daemon…'
    : s.link ? `AgentTame Hub mode · device ${s.device_id}` : 'Standalone mode: governed on this device, no AgentTame Hub';
  let chip;
  if (failure) chip = el('span', { class: 'pill' }, statusIcon('critical', '✕'), 'Not reachable');
  else if (!s) chip = el('span', { class: 'pill' }, statusIcon('neutral', '…'), 'Connecting');
  else if (hookState(s).off) {
    chip = el('span', { class: 'pill', title: 'No AI agent\'s hook is connected: tool calls are not recorded or blocked' }, statusIcon('warning', '!'), 'Governance off');
  } else if (s.mode === 'observe') chip = el('span', { class: 'pill' }, statusIcon('warning', '!'), 'Observe only');
  else chip = el('span', { class: 'pill' }, statusIcon('good', '✓'), 'Enforcing');
  fill($('#status'), chip);
  $('#updated').textContent = lastOk ? `${prefs.refresh ? 'Updated' : 'Paused · updated'} ${ago(lastOk)}` : '';
}

let sessionGrouped = false;
let lastVerifyResult = null;
let lastEvalResult = null;

function renderKillSwitch() {
  const s = status;
  const ks = s?.kill_switch || { active: false, reason: '', source: '' };
  const banner = $('#kill-banner');
  const bar = $('#kill-switch-bar');
  if (banner) {
    banner.hidden = !ks.active;
    if (ks.active) {
      fill(banner,
        el('div', {},
          statusIcon('critical', '⊘'), ' ',
          el('strong', {}, `EMERGENCY KILL SWITCH ACTIVE (${ks.source || 'local'})`),
          ks.reason ? el('span', { class: 'small muted' }, ` — ${ks.reason}. All agent tool calls are blocked (WS-KILL-01).`) : null),
        s?.may_control && ks.source !== 'console'
          ? el('button', {
            class: 'btn', type: 'button',
            onclick: () => act(async () => { await post('/api/kill-switch', { action: 'off', reason: 'Cleared from UI' }); return 'Kill switch cleared.'; }, '#gov-msg'),
          }, 'Release Kill Switch')
          : null);
    }
  }
  if (bar && s?.may_control && changed('kill-bar', ks.active, s.may_control)) {
    fill(bar, ks.active
      ? el('span', { class: 'pill' }, statusIcon('critical', '⊘'), 'Isolated (Kill Switch)')
      : confirmButton('Emergency Kill Switch', 'Immediately block ALL AI tool calls on this workstation (WS-KILL-01)?',
        () => act(async () => {
          await post('/api/kill-switch', { action: 'on', reason: 'Operator activated Kill Switch in UI' });
          return 'Emergency kill switch activated.';
        }, '#gov-msg')));
  }
}

function renderApprovals() {
  const cardEl = $('#approvals-card');
  const listEl = $('#approvals-list');
  if (!cardEl || !listEl) return;
  const pending = (status?.approvals || []).filter((a) => a.status === 'pending');
  cardEl.hidden = !pending.length;
  if (!pending.length) return;
  if (!changed('approvals', pending)) return;
  const decide = (id, decision, label) => act(async () => {
    await post('/api/approvals', { id, decision });
    setTimeout(refresh, 150);
    return `Decision recorded: ${label}. Re-run or continue in your agent.`;
  }, '#approvals-msg');
  fill(listEl, el('div', { class: 'approval-list' }, pending.map((p) => el('div', { class: 'approval-row' },
    el('div', {},
      el('div', {}, el('strong', {}, agentName(p.agent)), ' · ', el('span', { class: 'mono' }, p.tool || p.kind), ' ', riskBadge(p.score || 0)),
      el('div', { class: 'small mono muted' }, p.detail),
      p.rules?.length ? el('div', { class: 'small muted' }, `Rules: ${p.rules.join(', ')}`) : null),
    el('div', { class: 'toolbar' },
      el('button', { class: 'btn primary', type: 'button', onclick: () => decide(p.id, 'allow_once', 'Allow once') }, 'Allow once'),
      el('button', { class: 'btn', type: 'button', onclick: () => decide(p.id, 'allow_session', 'Allow session') }, 'Allow for session'),
      el('button', { class: 'btn danger', type: 'button', onclick: () => decide(p.id, 'deny', 'Deny') }, 'Deny'))))));
}

function renderPosture() {
  const box = $('#posture-body');
  const tools = $('#posture-tools');
  const s = status;
  if (!box || !s) return;
  const evalRep = lastEvalResult || s.last_eval;
  const preset = s.settings?.default_ruleset || s.default_ruleset || 'standard';
  if (!changed('posture', preset, s.settings_editable, Boolean(s.link), s.chain, s.honeytokens, s.credential_exposures, s.memory_findings, evalRep, lastVerifyResult)) return;

  const editable = Boolean(s.settings_editable) && !s.link;
  const presets = [['gentle', 'Gentle'], ['balanced', 'Balanced'], ['standard', 'Standard'], ['paranoid', 'Paranoid']]
    .filter(([id]) => !s.rulesets || s.rulesets[id] || id === 'standard');
  const presetBar = el('div', { class: 'preset-bar' },
    el('span', { class: 'small' }, 'Protection preset:'),
    el('div', { class: 'seg', role: 'group', 'aria-label': 'Protection preset' },
      presets.map(([id, label]) => el('button', {
        type: 'button',
        'aria-pressed': String(preset === id),
        disabled: !editable,
        title: s.link ? 'Managed by AgentTame Hub' : label,
        onclick: () => saveSettings((next) => { next.default_ruleset = id; }, '#posture-msg'),
      }, label))));

  const hnyCount = (s.honeytokens || []).length;
  const credCount = (s.credential_exposures || []).length;
  const memCount = (s.memory_findings || []).length;
  const verValid = lastVerifyResult ? lastVerifyResult.valid : true;

  fill(tools,
    el('button', {
      class: 'btn', type: 'button',
      onclick: () => act(async () => {
        const r = await get('/api/verify');
        lastVerifyResult = r.report || r;
        renderPosture();
        return lastVerifyResult.valid
          ? `Verified ${fmt.int(lastVerifyResult.verified_signatures)} ECDSA receipts (seq 1..${lastVerifyResult.last_seq}).`
          : `Chain verification failed: ${lastVerifyResult.first_error}`;
      }, '#posture-msg'),
    }, 'Verify Chain'),
    el('button', {
      class: 'btn', type: 'button',
      onclick: () => act(async () => {
        const r = await post('/api/eval', {});
        lastEvalResult = r.report;
        renderPosture();
        return `SHADE-Arena Control Score: ${r.report.control_score}/100 (catch ${Math.round(r.report.catch_rate_pct)}%, FP ${Math.round(r.report.false_positive_rate_pct)}%).`;
      }, '#posture-msg'),
    }, 'Run Control Eval'),
    el('button', {
      class: 'btn', type: 'button',
      onclick: () => act(async () => {
        const r = await post('/api/mcp-wrap', { wrap: true });
        return `Wrapped ${(r.results || []).length} MCP server configuration(s) with L2 stdio gateway.`;
      }, '#posture-msg'),
    }, 'Wrap MCP Servers'));

  fill(box,
    presetBar,
    el('div', { class: 'posture-grid', style: { marginTop: '12px' } },
      el('div', { class: 'posture-item' },
        el('div', { class: 'small muted' }, 'Receipt hash chain'),
        el('div', {}, statusIcon(verValid ? 'good' : 'critical', verValid ? '✓' : '✕'), ' ',
          el('strong', {}, s.chain ? `Seq #${fmt.int(s.chain.seq)}` : 'Uninitialized')),
        el('div', { class: 'small mono muted' }, s.chain?.key_id ? `ES256 · ${s.chain.key_id}` : 'No key yet')),
      el('div', { class: 'posture-item' },
        el('div', { class: 'small muted' }, 'Canary honeytokens'),
        el('div', {}, statusIcon(hnyCount ? 'good' : 'warning', hnyCount ? '✓' : '!'), ' ',
          el('strong', {}, `${fmt.int(hnyCount)} decoy credentials planted`)),
        el('div', { class: 'small muted' }, hnyCount ? 'Trips WS-HNY-01 immediately' : 'Disabled in settings')),
      el('div', { class: 'posture-item' },
        el('div', { class: 'small muted' }, 'Credential & memory hygiene'),
        el('div', {}, statusIcon(credCount + memCount ? 'warning' : 'good', credCount + memCount ? '!' : '✓'), ' ',
          el('strong', {}, `${fmt.int(credCount)} key exposures · ${fmt.int(memCount)} memory flags`)),
        el('div', { class: 'small muted' }, 'Fingerprint-only, zero secrets stored')),
      el('div', { class: 'posture-item' },
        el('div', { class: 'small muted' }, 'SHADE-Arena Red-Team Benchmark'),
        el('div', {}, evalRep ? riskBadge(100 - evalRep.control_score, `Score ${evalRep.control_score}/100`) : el('strong', {}, 'Not run yet')),
        el('div', { class: 'small muted' }, evalRep
          ? `Catch ${Math.round(evalRep.catch_rate_pct)}% (${evalRep.attacks_caught}/${evalRep.attack_total}) · P95 ${evalRep.p95_latency_ms.toFixed(1)} ms`
          : 'Click Run Control Eval to benchmark active policy'))));
}

let firstRunHandled = false;

/** Prompts once on fresh standalone installations to confirm Enforcement, Default level, and mini-Jev prompt check. */
function maybeOpenFirstRun() {
  const dialog = $('#first-run-dialog');
  if (!dialog || firstRunHandled) return;
  const s = status;
  if (!s || !s.settings_editable || s.link || s.settings_initialized !== false || prefs.initialized === 'on' || dialog.open) return;
  firstRunHandled = true;

  let chosenEnforce = 'observe';
  let chosenLevel = 'audit';
  let chosenPromptCheck = false;
  let busy = false;

  const setPressed = (group, selected) => {
    for (const btn of group.querySelectorAll('button')) {
      btn.setAttribute('aria-pressed', String(btn.dataset.value === selected));
    }
  };
  const makeSeg = (label, options, initial, onPick) => {
    const group = el('div', { class: 'seg', role: 'group', 'aria-label': label },
      options.map(([value, text, disabled]) => el('button', {
        type: 'button',
        'data-value': value,
        'aria-pressed': String(value === initial),
        disabled: Boolean(disabled),
        onclick: () => {
          onPick(value);
          setPressed(group, value);
        },
      }, text)));
    return group;
  };

  const enforceControl = makeSeg('Initial enforcement', [
    ['observe', 'Observe only', false],
    ['enforce', 'Enforce policy', Boolean(s.observe_forced)],
  ], chosenEnforce, (v) => { chosenEnforce = v; });

  const levelControl = makeSeg('Initial default level', [
    ['monitor', 'Monitor', false],
    ['audit', 'Audit', false],
    ['govern', 'Govern', false],
  ], chosenLevel, (v) => { chosenLevel = v; });

  const promptLabel = el('span', { class: 'small' }, 'Off');
  const promptToggle = el('input', {
    id: 'init-prompt-check',
    type: 'checkbox',
    role: 'switch',
    checked: false,
    'aria-label': 'Enable mini-Jev for prompt check',
    onchange: (e) => {
      chosenPromptCheck = e.target.checked;
      promptLabel.textContent = chosenPromptCheck ? 'On' : 'Off';
    },
  });

  const msgEl = el('p', { class: 'note', role: 'status', 'aria-live': 'polite' });
  const skipBtn = el('button', { class: 'btn', type: 'button' }, 'Skip');
  const saveBtn = el('button', { class: 'btn primary', type: 'button', autofocus: true }, 'Save & Start');

  const markInitialized = async () => {
    const res = await post('/api/prefs', { prefs: { ...prefs, initialized: 'on' } });
    applyPrefs(res.prefs);
  };

  const setBusy = (next) => {
    busy = next;
    skipBtn.disabled = next;
    saveBtn.disabled = next;
  };

  skipBtn.addEventListener('click', async () => {
    if (busy) return;
    setBusy(true);
    try {
      await markInitialized();
      dialog.close('skip');
    } catch (e) {
      msgEl.textContent = `Could not save preference: ${e.message || e}`;
      setBusy(false);
    }
  });

  saveBtn.addEventListener('click', async () => {
    if (busy) return;
    setBusy(true);
    msgEl.textContent = 'Saving initial settings…';
    try {
      const next = JSON.parse(JSON.stringify(s.settings || {}));
      next.agents = next.agents || {};
      if (chosenEnforce === 'observe') next.observe = true;
      else delete next.observe;
      next.default_mode = chosenLevel;
      if (chosenPromptCheck) next.prompt_check = true;
      else delete next.prompt_check;

      await post('/api/settings', { settings: next });
      await markInitialized();
      await syncHooks();
      dialog.close('save');
      refresh();
    } catch (e) {
      msgEl.textContent = `Not saved: ${e.message || e}`;
      setBusy(false);
    }
  });

  if (!dialog.dataset.boundClose) {
    dialog.dataset.boundClose = '1';
    dialog.addEventListener('close', () => {
      dialog.returnValue = '';
    });
  }

  const modelDir = s.prompt_check?.dir || 'the prompt-check folder';
  fill(dialog,
    el('h1', { id: 'first-run-title' }, 'Initial setup for AgentTame Desk'),
    el('p', { class: 'init-lead' },
      'Choose how AgentTame Desk starts governing AI tools on this device. Defaults start safely in Observe only and Audit so existing workflows are never blocked unexpectedly; you can change any of these later in Settings.'),
    el('div', { class: 'init-field' },
      el('div', { class: 'init-field-head' },
        el('strong', {}, 'Enforcement'),
        enforceControl),
      el('p', { class: 'init-explain' },
        el('strong', {}, 'Observe only (default): '),
        'Records every AI tool call and what policy would decide without blocking or prompting. ',
        el('strong', {}, 'Enforce policy: '),
        'Blocks disallowed calls and asks approval as each AI\'s level requires.')),
    el('div', { class: 'init-field' },
      el('div', { class: 'init-field-head' },
        el('strong', {}, 'Default level'),
        levelControl),
      el('p', { class: 'init-explain' },
        el('strong', {}, 'Monitor: '), 'Checks installs and settings only, never blocks. ',
        el('strong', {}, 'Audit (default): '), 'Logs every tool call with policy verdicts, never blocks. ',
        el('strong', {}, 'Govern: '), 'Logs tool calls and enforces blocks and approvals.')),
    el('div', { class: 'init-field' },
      el('div', { class: 'init-field-head' },
        el('strong', {}, 'Enable mini-Jev for prompt check'),
        el('label', { class: 'switch' }, promptToggle, promptLabel)),
      el('p', { class: 'init-explain' },
        'Off by default. Runs the local ONNX prompt classifier (mini-Jev, ~0.9 GB RAM) on prompts before they reach an AI to catch secrets exfiltration, malware, or security-bypass requests (WS-PRM-01). Requires ',
        el('span', { class: 'mono' }, 'mini-jev.onnx'), ' and ', el('span', { class: 'mono' }, 'tokenizer.json'),
        ` in `, el('span', { class: 'mono' }, modelDir), '.')),
    msgEl,
    el('div', { class: 'init-actions' }, skipBtn, saveBtn));

  dialog.showModal();
}

function renderBanner() {
  const banner = $('#down');
  banner.hidden = !failure;
  if (!failure) return;
  const tokenProblem = /token/i.test(failure);
  const title = !tokenProblem ? 'The governance daemon is not answering'
    : token() ? 'This page\'s access token is no longer valid' : 'This page has no access token';
  const canStart = !tokenProblem && service?.supported && !service.running;
  fill(banner, statusIcon('critical', '✕'), el('div', {},
    el('strong', {}, title),
    el('span', { class: 'small muted' }, tokenProblem
      ? 'tame ui issues a new token each time it starts. Open the address it printed in your terminal.'
      : `${failure}. While it is down, shell, MCP and file-write tool calls are blocked; reads and prompts continue.`)),
    canStart ? el('button', { class: 'btn primary', type: 'button', onclick: startService }, 'Start the governance service') : null);
}

/** [tone, glyph, label] for the AgentTame Hub link, from its last poll. Offline is a warning, not a failure: the
 * device keeps enforcing the AgentTame Hub's last policy, and its evidence waits here. */
function linkState(l) {
  const st = l.status || {};
  if (!st.last_poll_ms) return ['neutral', '…', 'Connecting'];
  const failing = (st.last_poll || '').startsWith('error');
  const fresh = Date.now() - st.last_poll_ms < 3 * l.poll_seconds * 1000 + 5000;
  return failing || !fresh ? ['warning', '!', 'Offline'] : ['good', '✓', 'Connected'];
}

/** What a linked device enforces while its AgentTame Hub is offline. */
const offlineNote = (p) => (p.revision
  ? `Enforcing the AgentTame Hub's last policy, revision ${p.revision}, until it is back`
  : 'Enforcing the local policy until the AgentTame Hub publishes one');

function renderKpis() {
  const s = status;
  if (!s) return fill($('#kpis'));
  const p = s.policy || {};
  const expired = p.expires_ms && p.expires_ms < Date.now();
  const policy = p.revision
    ? tile('Policy', `Revision ${p.revision}`, `Signed bundle · ${until(p.expires_ms)}${expired ? ' · still enforced until a newer one arrives' : ''}`, null, expired ? 'warning' : 'good')
    : tile('Policy', 'Local policy', s.link ? 'Until the AgentTame Hub publishes one' : 'This device\'s own: set in Settings');
  let link;
  let queue;
  if (!s.link) {
    const hint = s.settings_editable ? el('a', { href: viewHref('settings', 'link') }, 'Change the mode') : 'No AgentTame Hub needed';
    link = tile('Mode', 'Standalone', hint, null, 'good');
    queue = tile('Evidence', 'On this device', 'Kept in its decision log for the reports');
  } else {
    const l = s.link;
    const st = l.status || {};
    const [tone, , state] = linkState(l);
    const detail = state === 'Offline' ? offlineNote(p) : st.last_poll_ms ? `Checked ${ago(st.last_poll_ms)} · ${st.last_poll}` : `Checks every ${l.poll_seconds} s`;
    link = tile('AgentTame Hub mode', state, detail, null, tone === 'neutral' ? 'info' : tone);
    const uploaded = st.last_upload_ms ? `last upload ${ago(st.last_upload_ms)}` : `uploads every ${l.flush_seconds} s`;
    queue = tile('Evidence waiting to upload', fmt.int(l.pending), uploaded);
  }
  const d = s.decisions || [];
  const blocked = d.filter((r) => r.decision?.effect === 'deny').length;
  const asked = d.filter((r) => r.decision?.effect === 'ask').length;
  const activity = tile('Your recent tool calls', fmt.int(d.length), `${fmt.int(blocked)} blocked · ${fmt.int(asked)} needed approval`, null,
    blocked ? 'critical' : asked ? 'warning' : 'info');
  const found = s.agents || [];
  const notGoverned = found.filter(ungoverned).length;
  const critical = found.reduce((n, a) => n + countFindings(a, 'critical'), 0);
  const agentsTile = tile('AI agents', fmt.int(found.length), `${fmt.int(notGoverned)} not governed · ${fmt.int(critical)} critical`, null,
    critical ? 'critical' : notGoverned ? 'serious' : found.length ? 'good' : null);
  fill($('#kpis'), policy, link, queue, agentsTile, activity);
}

let agentsViewMode = 'card';
let agentsSort = { by: 'last_used', dir: 'desc' };
// Which AI the Overview lists: only the running ones until the person asks for more.
let agentsShow = 'running';
const AGENT_SHOWS = [
  ['running', 'Running only', (a) => a.running],
  ['all', 'All', () => true],
  ['ungoverned', 'Not governed', ungoverned],
  ['findings', 'With findings', (a) => (a.findings || []).length > 0],
];

/** The AI the list shows, in the order the person chose. */
const shownAgents = () => sortAgents((status?.agents || []).filter(AGENT_SHOWS.find(([id]) => id === agentsShow)[2]), agentsSort.by, agentsSort.dir);

/** Select the current filter and say how many AI each choice would list. */
function syncAgentsShow() {
  const select = $('#agents-show');
  if (!select) return;
  select.value = agentsShow;
  for (const o of select.options) {
    const [, label, keep] = AGENT_SHOWS.find(([id]) => id === o.value);
    const text = `${label} (${(status?.agents || []).filter(keep).length})`;
    if (o.textContent !== text) o.textContent = text;
  }
}

function syncAgentsSortControls() {
  const select = $('#agents-sort');
  if (select) select.value = agentsSort.by;
  const dirBtn = $('#agents-sort-dir');
  if (dirBtn) {
    const asc = agentsSort.dir === 'asc';
    dirBtn.dataset.dir = agentsSort.dir;
    dirBtn.setAttribute('aria-label', `Sort direction: ${asc ? 'ascending' : 'descending'}`);
    dirBtn.title = asc ? 'Ascending (click for descending)' : 'Descending (click for ascending)';
  }
}

function setAgentsSort(by, dir) {
  const opt = AGENT_SORTS.find((s) => s.id === by) || AGENT_SORTS[0];
  const nextDir = dir === 'asc' || dir === 'desc' ? dir : opt.defaultDir;
  agentsSort = { by: opt.id, dir: nextDir };
  syncAgentsSortControls();
  const box = $('#agents');
  const count = sortAgentCollectionInPlace(box, agentsSort.by, agentsSort.dir);
  if (status) changed('agents', Boolean(status), shownAgents(), status?.rulesets, agentsViewMode, agentsSort.by, agentsSort.dir, agentsShow);
  const statusEl = $('#agents-sort-status');
  if (statusEl && count) {
    const dirWord = agentsSort.dir === 'asc' ? 'ascending' : 'descending';
    statusEl.textContent = `Sorted by ${opt.label}, ${dirWord}, ${fmt.int(count)} ${count === 1 ? 'agent' : 'agents'}`;
  }
}

function handleAgentsTableSort(colKey) {
  const opt = AGENT_SORTS.find((s) => s.id === colKey) || AGENT_SORTS[0];
  const nextDir = agentsSort.by === opt.id
    ? (agentsSort.dir === 'asc' ? 'desc' : 'asc')
    : opt.defaultDir;
  setAgentsSort(opt.id, nextDir);
}

function renderAgents(force = false) {
  const box = $('#agents');
  const tb = $('#agents-toolbar');
  if (tb && !tb.firstChild) {
    const sortSelect = el('select', {
      id: 'agents-sort',
      class: 'input',
      onchange: (e) => {
        const opt = AGENT_SORTS.find((s) => s.id === e.target.value) || AGENT_SORTS[0];
        setAgentsSort(opt.id, opt.defaultDir);
      },
    }, AGENT_SORTS.map((s) => el('option', { value: s.id }, s.label)));
    const sortDirBtn = el('button', {
      id: 'agents-sort-dir',
      type: 'button',
      class: 'btn sort-dir',
      onclick: () => setAgentsSort(agentsSort.by, agentsSort.dir === 'asc' ? 'desc' : 'asc'),
    }, iconSvg(ICONS.arrowDown, 14, 'sort-dir-icon'));
    const sortGroup = el('div', { class: 'sort-control' },
      el('label', { for: 'agents-sort', class: 'sort-label' }, 'Sort'),
      sortSelect,
      sortDirBtn);
    const showGroup = el('div', { class: 'sort-control' },
      el('label', { for: 'agents-show', class: 'sort-label' }, 'Show'),
      el('select', {
        id: 'agents-show', class: 'input',
        onchange: (e) => { agentsShow = e.target.value; renderAgents(true); },
      }, AGENT_SHOWS.map(([id, label]) => el('option', { value: id }, label))));
    fill(tb, showGroup, sortGroup, viewModeSwitch(agentsViewMode, (m) => { agentsViewMode = m; renderAgents(true); }, 'AI agents view'));
    syncAgentsSortControls();
  }
  syncAgentsShow();
  const found = shownAgents();
  if (!force && !changed('agents', Boolean(status), found, status?.rulesets, agentsViewMode, agentsSort.by, agentsSort.dir, agentsShow)) return;
  if (!status) return fill(box);
  if (!found.length) {
    const total = (status.agents || []).length;
    return fill(box, total
      ? emptyState('No AI agents match', `${fmt.int(total)} found on this device ${total === 1 ? 'is' : 'are'} hidden by the filter. Choose All under Show to see ${total === 1 ? 'it' : 'them'}.`)
      : emptyState('No AI agents found', 'Nothing from your organization\'s agent catalog is installed for your account.'));
  }
  fill(box, renderAgentCollection(found, agentsViewMode, false, status.rulesets, (ag) => openAgent(ag.agent), {
    by: agentsSort.by,
    dir: agentsSort.dir,
    onSort: handleAgentsTableSort,
  }));
}

// ---------------------------------------------------------------- settings: shared

/** POST to `tame ui`, which relays settings and the link to tamed and writes hooks into this user's own agent configuration. */
async function post(path, body) {
  const res = await fetch(path, {
    method: 'POST', cache: 'no-store', body: JSON.stringify(body),
    headers: { 'x-tame-token': token(), 'content-type': 'application/json' },
  });
  const out = await res.json().catch(() => ({}));
  if (!res.ok || out.error) throw new Error(out.error || `HTTP ${res.status}`);
  return out;
}

/** Run one change, say how it went in the `where` message line, and refresh. Resolves to whether it worked. */
async function act(change, where = '#settings-msg') {
  statusSeq += 1;
  const msg = $(where);
  if (msg) msg.textContent = 'Working…';
  let ok = true;
  let text;
  try {
    text = await change();
  } catch (e) {
    text = `Not saved: ${e.message || e}`;
    ok = false;
  }
  if (msg) msg.textContent = text;
  refresh();
  return ok;
}

/** Edit a copy of the daemon's settings and send the whole document back. */
function saveSettings(edit, where) {
  return act(async () => {
    const next = JSON.parse(JSON.stringify(status.settings || {}));
    next.agents = next.agents || {};
    edit(next);
    await post('/api/settings', { settings: next });
    return 'Saved. It applies to the next tool call.';
  }, where);
}

/** Set one field of an agent's own settings, or clear it when empty; an entry left empty goes. */
function setAgentField(next, id, key, value) {
  const entry = { ...(next.agents[id] || {}) };
  if (value == null || value === '' || (Array.isArray(value) && !value.length)) delete entry[key];
  else entry[key] = value;
  if (Object.keys(entry).length) next.agents[id] = entry; else delete next.agents[id];
}

async function syncHooks() {
  if (prefs.governance !== 'off') await post('/api/setup', { all: true, connect: true }).catch(() => { });
}

/** One level for every AI: the default becomes it and own levels go; with an org-set default, each AI gets it as its own level. */
async function setEveryLevel(mode) {
  const ok = await saveSettings((next) => {
    const orgDefault = managed('default_mode');
    if (!orgDefault) next.default_mode = mode;
    for (const id of Object.keys(status.catalog || {})) setAgentField(next, id, 'mode', orgDefault ? mode : '');
  });
  if (ok) {
    await syncHooks();
    refresh();
  }
  return ok;
}

async function markGovernanceOn() {
  if (prefs.governance === 'off') {
    applyPrefs((await post('/api/prefs', { prefs: { ...prefs, governance: 'on' } })).prefs);
  }
}

function connectHook(id, name, connect, where) {
  return act(async () => {
    const r = (await post('/api/setup', { agent: id, connect })).results?.[0] || {};
    if (!r.ok) throw new Error(r.error || 'failed');
    if (connect) await markGovernanceOn().catch(() => { });
    if (r.note) return `${name}: ${r.note}.`;
    const what = connect ? (r.changed ? 'connected' : 'already connected') : (r.changed ? 'disconnected' : 'was not connected');
    return `${name}: ${what}${r.changed ? ` in ${r.file}` : ''}. Restart the agent if it is running.`;
  }, where);
}

/** The risky settings Connect can put back to safe values for this install: catalog checks with a fix that match now. */
const fixable = (spec, found) => (spec.checks || []).filter((c) => c.fix !== undefined && (found?.findings || []).some((f) => f.id === c.id));

/**
 * Connect for an AI whose setup is more than a hook entry, asking first and saying what will change: Ollama moves
 * behind tame proxy ollama (and restarts), other AIs get their risky settings put back to safe values.
 */
function setupButton(id, spec, found, connect, where) {
  const name = spec.name || id;
  const fixes = fixable(spec, found);
  const question = spec.setup?.service === 'ollama'
    ? (connect ? `Restart Ollama on ${spec.setup.upstream} with tame proxy ollama on its usual port, starting at every login?` : 'Restart Ollama on its usual port, without the proxy?')
    : `Fix ${fixes.map((c) => c.title.toLowerCase()).join('; ')}? tamed edits ${name}'s settings file and keeps the original as .tame-backup.`;
  return confirmButton(connect ? 'Connect' : 'Disconnect', question, () => connectHook(id, name, connect, where));
}

// ---------------------------------------------------------------- settings: AgentTame Hub link

const linkForm = (() => {
  const code = el('input', { class: 'input mono', placeholder: 'http://127.0.0.1:8480#04a1b2…', spellcheck: 'false', autocomplete: 'off', required: true });
  const device = el('input', { class: 'input', spellcheck: 'false', autocomplete: 'off', maxlength: '128' });
  const poll = el('input', { class: 'input', type: 'number', min: '1', step: '1', value: '60' });
  const flush = el('input', { class: 'input', type: 'number', min: '1', step: '1', value: '30' });
  const submit = el('button', { class: 'btn primary', type: 'submit' }, 'Link');
  const form = el('form', {
    class: 'form',
    onsubmit: async (e) => {
      e.preventDefault();
      const linked = await act(async () => {
        const r = await post('/api/link', {
          code: code.value.trim(), device_id: device.value.trim(),
          poll_seconds: Number(poll.value) || undefined, flush_seconds: Number(flush.value) || undefined,
        });
        return r.revision
          ? `Linked. The AgentTame Hub's policy, revision ${r.revision}, applies from the next tool call.`
          : 'Linked. The AgentTame Hub has not published a policy yet, so the local policy applies until it does.';
      }, '#link-msg');
      if (linked) {
        code.value = '';
        modeChoice = '';
      }
    },
  },
    field('Enrollment code', code, 'In the AgentTame Hub, open Settings and copy the code under "Link workstations".'),
    field('Device name', device, 'How this device appears in the AgentTame Hub. Empty: this computer\'s name.'),
    el('details', { class: 'more' }, el('summary', {}, 'Advanced'),
      el('div', { class: 'form-row' },
        field('Check for new policy every (seconds)', poll),
        field('Upload evidence every (seconds)', flush))),
    el('div', { class: 'toolbar' }, submit));
  return { form, device, fields: [code, device, poll, flush, submit] };
})();

function unlinkNow() {
  modeChoice = '';
  return act(async () => {
    await post('/api/unlink', {});
    return 'Standalone now. This device\'s own policy applies from the next tool call.';
  }, '#link-msg');
}

// The mode picked on the Mode page before it takes effect: AgentTame Hub shows the link form (the device switches
// once the link succeeds), Standalone on a linked device asks before it unlinks.
let modeChoice = '';
const MODE_TEXT = {
  standalone: 'Governed on this device: its own policy and settings, evidence kept here',
  cc: 'Linked to an AgentTame Hub: its signed policy, enforced offline too',
};

/** What this device decides for itself while standalone, beyond levels: [what, count or label]. */
function ownChoices(s) {
  const own = s.settings?.policy || {};
  const statuses = Object.values(s.settings?.agents || {}).filter((a) => a.status).length;
  return [own.rulesets && 'its own rule sets', own.sensitive_path_prefixes && 'protected paths', own.mcp_registry && 'approved MCP servers',
  statuses && `the status of ${fmt.int(statuses)} AI`, (s.settings?.exceptions || []).length && `${fmt.int(s.settings.exceptions.length)} exceptions`].filter(Boolean);
}

function renderLink() {
  const s = status;
  if (!s) return;
  const l = s.link;
  const editable = Boolean(s.settings_editable);
  const mode = l ? 'cc' : 'standalone';
  const shown = editable && modeChoice ? modeChoice : mode;
  // The form and the switch change only with the link itself, so typing and a pending question survive refreshes.
  if (changed('link-form', Boolean(l), l?.control_center, editable, shown)) {
    linkForm.device.placeholder = s.device_name || 'this computer\'s name';
    for (const f of linkForm.fields) f.disabled = !editable;
    const seg = segmented('Mode', [['standalone', 'Standalone'], ['cc', 'AgentTame Hub']], shown, (m) => {
      modeChoice = m === mode ? '' : m;
      renderLink();
    });
    for (const b of seg.querySelectorAll('button')) b.disabled = !editable;
    let form = null;
    if (!editable) {
      form = el('p', { class: 'note' }, 'Only an administrator, or the account tamed runs as, can change the mode.');
    } else if (shown === 'cc' && !l) {
      form = [el('p', { class: 'small' }, 'Paste the enrollment code to link. This device switches to AgentTame Hub mode once the AgentTame Hub answers with policy signed by the code\'s key, and stays standalone until then.'),
      linkForm.form];
    } else if (shown === 'standalone' && l) {
      form = el('div', { class: 'toolbar' },
        el('span', { class: 'small' }, `Unlink from ${l.control_center}? This device goes back to its own policy and settings, and stops reporting there.`),
        el('button', { class: 'btn danger', type: 'button', onclick: unlinkNow }, 'Switch to Standalone'),
        el('button', { class: 'btn', type: 'button', onclick: () => { modeChoice = ''; renderLink(); } }, 'Cancel'));
    } else if (l) {
      form = el('details', { class: 'more' }, el('summary', {}, 'Link to a different AgentTame Hub'), linkForm.form);
    }
    fill($('#mode-switch'), el('div', { class: 'level-row' }, seg, el('span', { class: 'small muted' }, MODE_TEXT[shown])));
    fill($('#link-form'), form);
  }
  const p = s.policy || {};
  if (!changed('link-state', l, p, l ? null : ownChoices(s), s.decision_log)) return;
  const box = $('#link-state');
  if (!l) {
    const own = ownChoices(s);
    return fill(box, el('div', { class: 'state-line' }, statusIcon('good', '✓'),
      el('div', {}, el('strong', {}, 'Standalone'),
        el('div', { class: 'small muted' }, 'No AgentTame Hub needed: everything is set on this device, and its evidence stays here.'))),
      kv([
        ['Policy', own.length ? `Local policy, with ${own.join(', ')} set on this device` : 'Local policy, as built in: change it under Rule Sets and AI Agents'],
        ['Settings file', el('span', { class: 'mono' }, s.settings_path)],
        ['Evidence', s.decision_log ? ['Decision log ', el('span', { class: 'mono' }, s.decision_log)] : 'The governance daemon\'s log'],
      ]));
  }
  const st = l.status || {};
  const [tone, glyph, state] = linkState(l);
  fill(box,
    el('div', { class: 'state-line' }, statusIcon(tone, glyph),
      el('div', {}, el('strong', {}, `${state}: `, el('span', { class: 'mono' }, l.control_center)),
        el('div', { class: 'small muted' }, state === 'Offline' ? `${offlineNote(p)}. Last check ${ago(st.last_poll_ms)}: ${st.last_poll}`
          : st.last_poll_ms ? `Checked ${ago(st.last_poll_ms)}: ${st.last_poll}` : `Checks every ${l.poll_seconds} s`))),
    kv([
      ['This device', el('span', { class: 'mono' }, l.device_id)],
      ['Signing key', [el('span', { class: 'mono' }, l.key_fingerprint),
      el('div', { class: 'second' }, 'Compare it with the fingerprint on the AgentTame Hub\'s Settings page.')]],
      ['Policy', p.revision ? `Revision ${p.revision}, signed · ${until(p.expires_ms)}` : 'Local policy until the first signed bundle arrives'],
      ['Evidence', `${fmt.int(l.pending)} waiting to upload · ${st.last_upload_ms ? `${st.last_upload}, ${ago(st.last_upload_ms)}` : `uploads every ${l.flush_seconds} s`}`],
    ]));
}

// ---------------------------------------------------------------- settings: AI agents

const floorOf = (spec) => (spec.status === 'blocked' ? 'govern' : MODES[spec.min_mode] ? spec.min_mode : 'monitor');

function levelControl(id, spec, settings, editable, where) {
  const locked = managed(`agents.${id}.mode`);
  const own = locked ? status.settings_in_force.agents[id].mode : settings.agents?.[id]?.mode || '';
  const def = (managed('default_mode') ? status.settings_in_force : settings).default_mode || 'govern';
  editable = editable && !locked;
  const floor = MODE_ORDER.indexOf(floorOf(spec));
  const select = el('select', {
    class: 'input', 'aria-label': `Governance level for ${spec.name || id}`, disabled: !editable,
    title: editable ? null : 'Managed by your administrator',
    onchange: async (e) => {
      if (await saveSettings((next) => setAgentField(next, id, 'mode', e.target.value), where)) {
        await syncHooks();
        refresh();
      }
    },
  }, el('option', { value: '' }, `Default (${MODES[def].label})`),
    MODE_ORDER.map((m, i) => el('option', { value: m, disabled: i < floor }, MODES[m].label)));
  select.value = own;
  const raised = spec.mode && spec.mode !== (own || def);
  return [select, locked ? byOrg() : raised ? el('div', { class: 'second' }, `${MODES[spec.mode].label}: required by your organization`) : null];
}

/** The agent's rule set: chosen here while the device is standalone, set by the organization once it is linked. */
function rulesetControl(id, spec, settings, editable, where) {
  const sets = status.rulesets || {};
  if (status.link) return [el('span', {}, rulesetName(sets, spec.ruleset)), el('div', { class: 'second' }, 'Set by your organization')];
  if (!Object.keys(sets).length) return el('span', { class: 'muted' }, 'None in the policy');
  const own = settings.agents?.[id]?.ruleset || '';
  const select = el('select', {
    class: 'input', 'aria-label': `Rule set for ${spec.name || id}`, disabled: !editable,
    title: editable ? null : 'Managed by your administrator',
    onchange: (e) => saveSettings((next) => setAgentField(next, id, 'ruleset', e.target.value), where),
  }, el('option', { value: '' }, `Default (${rulesetName(sets, spec.ruleset_default)})`),
    Object.entries(sets).map(([rid, set]) => el('option', { value: rid }, set.name || rid)));
  select.value = sets[own] ? own : '';
  return select;
}

/** How far this device trusts a catalog AI: its own choice while standalone (`agents.<id>.status`), else the policy's. */
function statusControl(id, spec, settings, editable, where) {
  if (!editable || spec.custom) return agentStatusPill(spec.status);
  const select = el('select', {
    class: 'input', 'aria-label': `Policy status of ${spec.name || id}`,
    onchange: (e) => saveSettings((next) => setAgentField(next, id, 'status', e.target.value), where),
  }, el('option', { value: '' }, 'As the local policy says'),
    [['approved', 'Approved'], ['restricted', 'Restricted: asks before shell, writes and secrets'], ['blocked', 'Blocked: every tool call']].map(([v, t]) => el('option', { value: v }, t)));
  select.value = settings.agents?.[id]?.status || '';
  return [select, el('div', { class: 'second' }, 'Now ', agentStatusPill(spec.status))];
}

function hookCell(id, spec, found, seen) {
  const name = spec.name || id;
  const service = Boolean(spec.setup?.service);
  if (!spec.hook_marker) {
    const watched = watchSummary(spec);
    return [el('span', { class: 'small', title: spec.monitoring || spec.connect || null }, 'No hook: watched by tamed'),
    el('div', { class: 'second' }, watched.length ? watched.join(' · ') : 'where it is installed'),
    fixable(spec, found).length ? setupButton(id, spec, found, true) : null];
  }
  if (!found) {
    return el('span', { class: 'small muted' }, spec.setup ? 'tame connects it once it is installed' : 'Connected by hand');
  }
  const calls = el('div', { class: 'second' }, seen.has(id) ? 'Recent tool calls recorded' : 'No recent tool calls');
  if (found.hooked) {
    return [el('div', { class: 'chips' }, governancePill(found),
      service ? setupButton(id, spec, found, false)
        : spec.setup ? el('button', { class: 'btn', type: 'button', onclick: () => connectHook(id, name, false) }, 'Disconnect') : null), calls];
  }
  if (spec.setup) {
    return [service ? setupButton(id, spec, found, true) : el('button', { class: 'btn', type: 'button', onclick: () => connectHook(id, name, true) }, 'Connect'),
    spec.mode === 'monitor' ? el('div', { class: 'second' }, 'Not needed for Monitor') : null];
  }
  return el('div', { class: 'connect' }, 'By hand: ', el('span', { class: 'mono' }, spec.connect || ''));
}

/** What governance does for this AI right now: [tone, glyph, label, detail]. */
function agentState(spec, found) {
  const level = MODES[spec.mode] || MODES.govern;
  if (spec.enabled === false) return ['neutral', '○', 'Off', 'Not monitored, recorded or enforced here'];
  if (!found) return ['neutral', '–', 'Not installed', `${level.label} once it is found`];
  const running = found.running ? ' · running' : '';
  if (spec.mode === 'monitor') return ['good', '◉', 'Monitoring', `Settings and activity checked${running}`];
  if (!spec.hook_marker) return ['warning', '◉', 'Monitoring', `${level.label} needs a hook it does not have${running}`];
  if (!found.hooked) return ['critical', '✕', 'Not connected', `Set to ${level.label}: connect the hook`];
  if (spec.mode === 'audit') return ['warning', '!', 'Auditing', `Tool calls recorded, not blocked${running}`];
  if (status.mode === 'observe') return ['warning', '!', 'Observe only', `Set to ${level.label}, but Observe only blocks nothing${running}`];
  return ['good', '✓', 'Governing', `Tool calls recorded and enforced${running}`];
}

/** The agent's state and the switch that turns governance for it off on this device (never what the org requires). */
function stateControl(id, spec, found, editable) {
  const [tone, glyph, label, detail] = agentState(spec, found);
  const required = spec.status === 'blocked' || ['audit', 'govern'].includes(spec.min_mode) || managed(`agents.${id}.mode`);
  const on = spec.enabled !== false;
  const toggle = el('input', {
    type: 'checkbox', role: 'switch', checked: on, disabled: !editable || required,
    'aria-label': `Governance for ${spec.name || id}`,
    title: required ? 'Required by your organization' : editable ? null : 'Managed by your administrator',
    onchange: async (e) => {
      if (await saveSettings((next) => setAgentField(next, id, 'disabled', e.target.checked ? '' : true))) {
        await syncHooks();
        refresh();
      }
    },
  });
  return [el('div', { class: 'state-cell' }, el('label', { class: 'switch' }, toggle, el('span', { class: 'small' }, on ? 'On' : 'Off')),
    el('span', { class: 'pill' }, statusIcon(tone, glyph), label)),
  el('div', { class: 'second' }, required && editable ? `${detail} · required by your organization` : detail)];
}

function catalogTable(rows, settings, editable, seen) {
  return el('div', { class: 'table-wrap' }, el('table', { class: 'tbl wide narrow' },
    el('thead', {}, el('tr', {}, ['AI', 'On this device', 'Status', 'Level', 'Rule set', 'Hook'].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, rows.map(({ id, spec, found }) => el('tr', {},
      el('td', { class: 'agentcol' },
        el('button', { class: 'linklike rule-id', type: 'button', title: 'All settings for this AI', onclick: () => openAgent(id) }, spec.name || id),
        spec.custom ? [' ', el('span', { class: 'tag' }, 'yours')] : null,
        el('div', { class: 'second' }, classLabel(spec.class))),
      el('td', {}, found
        ? [el('div', { class: 'mono' }, found.path), el('div', { class: 'second' }, found.user ? `user ${found.user}` : 'all users')]
        : el('span', { class: 'muted' }, 'Not found')),
      el('td', { class: 'statecol' }, stateControl(id, spec, found, editable)),
      el('td', {}, levelControl(id, spec, settings, editable)),
      el('td', {}, rulesetControl(id, spec, settings, editable)),
      el('td', {}, hookCell(id, spec, found, seen)))))));
}

const customForm = (() => {
  const name = el('input', { class: 'input', placeholder: 'Name, e.g. Acme Agent', 'aria-label': 'Name of the AI to detect' });
  const path = el('input', { class: 'input mono', placeholder: '~/.acme', 'aria-label': 'Folder or app that shows it is installed' });
  const kind = el('select', { class: 'input', 'aria-label': 'Type of AI' }, Object.entries(CLASSES).map(([v, t]) => el('option', { value: v }, t)));
  const add = el('button', {
    class: 'btn', type: 'button',
    onclick: async () => {
      const label = name.value.trim();
      const where = path.value.trim();
      const id = slugId(label);
      const known = status?.catalog?.[id];
      if (!id || !where) $('#settings-msg').textContent = 'Give the AI a name and a path to look for.';
      else if (known && !known.custom) $('#settings-msg').textContent = `${known.name} is already in the catalog: add paths for it in its settings.`;
      else if (await saveSettings((next) => { next.agents[id] = { ...(next.agents[id] || {}), name: label, class: kind.value, homes: [where] }; })) {
        name.value = '';
        path.value = '';
      }
    },
  }, 'Add');
  return { box: el('div', { class: 'toolbar' }, name, path, kind, add), fields: [name, path, kind, add] };
})();

const levelOf = (s) => (managed('default_mode') ? s.settings_in_force : s.settings || {}).default_mode || 'govern';

/** Monitor / Audit / Govern for every AI without its own level; `after` runs once a new level is saved. */
function defaultLevel(s, where, after) {
  const locked = managed('default_mode');
  const seg = segmented('Default governance level', MODE_ORDER.map((m) => [m, MODES[m].label]), levelOf(s),
    async (m) => {
      if (await saveSettings((next) => { next.default_mode = m; }, where)) {
        if (after) await after(m);
        else {
          await syncHooks();
          refresh();
        }
      }
    });
  for (const b of seg.querySelectorAll('button')) b.disabled = !s.settings_editable || locked;
  return seg;
}

function renderSettings() {
  const s = status;
  if (!s?.catalog) return;
  const editable = Boolean(s.settings_editable);
  const settings = s.settings || {};
  const found = new Map();
  for (const a of s.agents || []) if (!found.has(a.agent)) found.set(a.agent, a);
  const seen = new Set((s.decisions || []).map((r) => r.call?.agent));
  if (!changed('settings', s.catalog, settings, editable, s.rulesets, Boolean(s.link), s.managed, s.settings_in_force,
    s.mode, s.observe_forced, [...found.values()].map((a) => [a.agent, a.path, a.hooked, a.running]), [...seen])) return;

  fill($('#levels'), el('div', { class: 'levels' },
    s.mode === 'observe' ? el('div', { class: 'level-row' }, el('span', { class: 'rule-id' }, 'Enforcement'),
      enforcementControl(s, '#settings-msg'),
      el('span', { class: 'small muted' }, enforcementNote(s))) : null,
    el('div', { class: 'level-row' }, el('span', { class: 'rule-id' }, 'Default level'),
      defaultLevel(s),
      el('span', { class: 'small muted' }, managed('default_mode') ? 'for every AI without its own level below: set by your organization'
        : 'for every AI without its own level below')),
    editable ? el('div', { class: 'level-row' }, el('span', { class: 'rule-id' }, 'Every AI'),
      MODE_ORDER.map((m) => confirmButton(MODES[m].label, `Set every AI to ${MODES[m].label}, replacing their own levels?`, () => setEveryLevel(m))),
      el('span', { class: 'small muted' }, 'your organization\'s minimum still applies')) : null,
    el('dl', { class: 'kv small' }, MODE_ORDER.map((m) => [el('dt', {}, MODES[m].label), el('dd', {}, MODES[m].what)]))));

  const rows = Object.entries(s.catalog).map(([id, spec]) => ({ id, spec, found: found.get(id) }))
    .sort((x, y) => (x.spec.name || x.id).localeCompare(y.spec.name || y.id));
  const here = rows.filter((r) => r.found);
  const elsewhere = rows.filter((r) => !r.found);
  fill($('#catalog'),
    here.length ? catalogTable(here, settings, editable, seen) : emptyState('No AI found for your account', 'Nothing the scanner looks for is installed yet.'),
    elsewhere.length ? el('details', { class: 'more' }, el('summary', {}, `${fmt.int(elsewhere.length)} more the scanner looks for`),
      catalogTable(elsewhere, settings, editable, seen)) : null);

  const custom = Object.entries(settings.agents || {}).filter(([id, a]) => (a.homes || []).length && (!s.catalog[id] || s.catalog[id].custom));
  fill($('#custom-list'), custom.length ? el('div', { class: 'list' }, custom.map(([id, a]) => el('div', { class: 'li' },
    statusIcon('neutral', '+'), el('span', { class: 'rule-id' }, a.name || id),
    editable ? el('button', { class: 'btn', type: 'button', onclick: () => saveSettings((next) => { delete next.agents[id]; }) }, 'Remove') : el('span'),
    el('div', { class: 'meta mono' }, a.homes.join(', '))))) : null);
  if (!$('#custom-form').firstChild) fill($('#custom-form'), customForm.box);
  for (const f of customForm.fields) f.disabled = !editable;

  $('#settings-note').textContent = editable
    ? `Saved in ${s.settings_path}. Changing them needs an administrator or the account the governance daemon runs as: yours.`
    : `Managed by your administrator in ${s.settings_path}. You can still connect the hook in your own agents.`;
}

let refreshOpenAgent = null;

/** Current policy selector value for an MCP server or skill (`agent:approved`, `agent:monitored`, `agent:blocked`,
 * `global:…` the same for all AIs, or `''`), resolved as policy does: blocked, then monitored, then approved. */
function itemPolicyChoice(agentId, kind, name) {
  const spec = status?.catalog?.[agentId] || {};
  const reg = (kind === 'mcp' ? status?.mcp_registry : status?.skills_registry) || {};
  const appKey = kind === 'mcp' ? 'mcp_approved' : 'skills_approved';
  const blkKey = kind === 'mcp' ? 'mcp_blocked' : 'skills_blocked';
  const inArr = (arr) => Array.isArray(arr) && arr.includes(name);
  const entry = reg[name];
  const applies = entry && (!Array.isArray(entry.agents) || !entry.agents.length || entry.agents.includes(agentId));
  if (inArr(spec[blkKey])) return 'agent:blocked';
  if (applies && entry.status === 'blocked') return 'global:blocked';
  if (kind === 'mcp' && inArr(spec.mcp_ask)) return 'agent:ask';
  if (kind === 'skill' && inArr(spec.skills_monitored)) return 'agent:monitored';
  if (inArr(spec[appKey])) return 'agent:approved';
  if (kind === 'mcp' && applies && entry.status === 'ask') return 'global:ask';
  if (kind === 'skill' && applies && entry.status === 'monitored') return 'global:monitored';
  if (applies && entry.status !== 'blocked') return 'global:approved';
  return '';
}

function saveItemPolicy(agentId, kind, name, choice, where) {
  return saveSettings((next) => {
    const appKey = kind === 'mcp' ? 'mcp_approved' : 'skills_approved';
    const blkKey = kind === 'mcp' ? 'mcp_blocked' : 'skills_blocked';
    const regKey = kind === 'mcp' ? 'mcp_registry' : 'skills_registry';
    const ownKeys = {
      approved: appKey,
      blocked: blkKey,
      ...(kind === 'mcp' ? { ask: 'mcp_ask' } : { monitored: 'skills_monitored' }),
    };
    const [scope, what] = choice.split(':');
    const dropFromAgent = (id) => {
      for (const k of Object.values(ownKeys)) {
        const list = (next.agents[id]?.[k] || []).filter((x) => x !== name);
        setAgentField(next, id, k, list);
      }
    };
    const ensureReg = () => {
      next.policy = { ...(next.policy || {}) };
      if (!next.policy[regKey]) next.policy[regKey] = JSON.parse(JSON.stringify(status?.[regKey] || {}));
      return next.policy[regKey];
    };
    if (scope === 'agent' && ownKeys[what]) {
      dropFromAgent(agentId);
      const k = ownKeys[what];
      const list = [...new Set([...(next.agents[agentId]?.[k] || []), name])];
      setAgentField(next, agentId, k, list);
      // A block for all AIs would still win over this AI's own choice.
      if (what !== 'blocked' && status?.[regKey]?.[name]?.status === 'blocked') {
        delete ensureReg()[name];
      }
    } else if (scope === 'global' && ownKeys[what]) {
      for (const id of Object.keys(next.agents || {})) dropFromAgent(id);
      const reg = ensureReg();
      const prev = reg[name] || {};
      if (what === 'approved') {
        reg[name] = kind === 'mcp'
          ? { sha256: prev.sha256 || '' }
          : { status: 'approved' };
      } else {
        reg[name] = { ...(prev.sha256 ? { sha256: prev.sha256 } : {}), status: what };
      }
    } else {
      dropFromAgent(agentId);
      if ((next.policy?.[regKey] || status?.[regKey])?.[name]) {
        delete ensureReg()[name];
      }
    }
  }, where).then((ok) => {
    if (ok) setTimeout(refresh, 400);
    return ok;
  });
}

function itemPolicySelect(agentId, kind, name, editable, where) {
  const locked = Boolean(status?.link) || !editable;
  const choice = itemPolicyChoice(agentId, kind, name);
  const s = el('select', {
    class: `input${choice ? ' changed' : ''}`,
    'aria-label': `Governance policy for ${name} on ${agentName(agentId)}`,
    disabled: locked,
    title: status?.link ? 'Managed by your organization\'s AgentTame Hub' : editable ? null : 'Only an administrator can change policy',
    onchange: (e) => {
      s.disabled = true;
      saveItemPolicy(agentId, kind, name, e.target.value, where).finally(() => {
        if (document.body.contains(s)) s.disabled = Boolean(status?.link) || !Boolean(status?.settings_editable);
      });
    },
  }, [
    ['', kind === 'mcp' ? 'Unapproved' : 'Unreviewed'],
    ['agent:approved', 'Approved (this AI)'],
    ...(kind === 'mcp' ? [['agent:ask', 'Ask every time (this AI)']] : [['agent:monitored', 'Monitored (this AI)']]),
    ['agent:blocked', 'Blocked (this AI)'],
    ['global:approved', 'Approved (all AIs)'],
    ...(kind === 'mcp' ? [['global:ask', 'Ask every time (all AIs)']] : [['global:monitored', 'Monitored (all AIs)']]),
    ['global:blocked', 'Blocked (all AIs)'],
  ].map(([v, t]) => el('option', { value: v }, t)));
  s.value = choice;
  return s;
}

function toggleLocalItem(agentId, kind, item, enabled, where) {
  return act(async () => {
    const r = await post('/api/item', { agent: agentId, kind, name: item.name, source: item.source, enabled });
    setTimeout(refresh, 350);
    return `${item.name}: ${r.changed ? (enabled ? 'enabled' : 'disabled') : 'already ' + (enabled ? 'enabled' : 'disabled')} in ${item.source}.`;
  }, where);
}

function itemSwitch(agentId, kind, item, where) {
  if (!item.toggleable) {
    const why = item.scope === 'builtin' ? 'Built-in' : item.scope?.startsWith('plugin:') && !item.enabled ? 'Plugin disabled' : 'Read-only config';
    return el('span', { class: 'small muted', title: 'Cannot be toggled automatically in this file' }, why);
  }
  const input = el('input', {
    type: 'checkbox', role: 'switch', switch: true, checked: item.enabled,
    'aria-label': `Enable ${item.name} for ${agentName(agentId)}`,
    onchange: (e) => {
      e.target.disabled = true;
      toggleLocalItem(agentId, kind, item, e.target.checked, where);
    },
  });
  return el('label', { class: 'switch' }, input, el('span', { class: 'small' }, item.enabled ? 'On' : 'Off'));
}

/** Collects all discovered items of `kind` plus any policy rules for items not currently on disk. */
function collectManagedItems(kind, filterAgent) {
  const s = status || {};
  const listKey = kind === 'mcp' ? 'mcp_items' : 'skill_items';
  const appKey = kind === 'mcp' ? 'mcp_approved' : 'skills_approved';
  const blkKey = kind === 'mcp' ? 'mcp_blocked' : 'skills_blocked';
  const reg = (kind === 'mcp' ? s.mcp_registry : s.skills_registry) || {};
  const items = [];
  const seen = new Set();

  for (const a of s.agents || []) {
    if (filterAgent && a.agent !== filterAgent) continue;
    for (const item of a[listKey] || []) {
      seen.add(`${a.agent}:${item.name}`);
      items.push({ agent: a.agent, agentLabel: a.name || agentName(a.agent), user: a.user, ...item });
    }
  }
  const agents = filterAgent ? [filterAgent] : Object.keys(s.catalog || {});
  for (const id of agents) {
    const spec = s.catalog?.[id];
    if (!spec) continue;
    const keys = [
      [blkKey, 'blocked'],
      ...(kind === 'mcp' ? [['mcp_ask', 'ask']] : [['skills_monitored', 'monitored']]),
      [appKey, 'approved'],
    ];
    for (const [arrKey, st] of keys) {
      for (const name of spec[arrKey] || []) {
        if (seen.has(`${id}:${name}`)) continue;
        seen.add(`${id}:${name}`);
        items.push({ agent: id, agentLabel: spec.name || agentName(id), name, enabled: false, status: st, source: 'Policy rule only', scope: 'policy', transport: 'policy', toggleable: false, description: '' });
      }
    }
  }
  if (!filterAgent) {
    for (const [name, entry] of Object.entries(reg)) {
      if ([...seen].some((k) => k.endsWith(`:${name}`))) continue;
      items.push({ agent: '', agentLabel: 'All AIs (global)', name, enabled: false, status: ['blocked', 'ask', 'monitored'].includes(entry?.status) ? entry.status : 'approved', source: 'Global policy registry', scope: 'policy', transport: 'policy', toggleable: false, description: '' });
    }
  }
  return items.sort((x, y) =>
    Number(x.scope === 'builtin') - Number(y.scope === 'builtin')
    || Number(y.enabled) - Number(x.enabled)
    || Number(y.status === 'blocked') - Number(x.status === 'blocked')
    || x.name.localeCompare(y.name)
    || x.agentLabel.localeCompare(y.agentLabel));
}

const mcpFilter = { agent: '', status: '', transport: '', q: '', view: 'card' };
const skillsFilter = { agent: '', status: '', scope: 'all', q: '', view: 'card' };

function buildItemAddToolbar(kind, where, fixedAgent) {
  const input = el('input', {
    class: 'input mono',
    placeholder: kind === 'mcp' ? 'Server name, e.g. github' : 'Skill name, e.g. weather',
    'aria-label': kind === 'mcp' ? 'MCP server name' : 'Skill name',
  });
  const target = fixedAgent ? null : el('select', { class: 'input', 'aria-label': 'Target AI' });
  const decisions = kind === 'mcp'
    ? [['approved', 'Approve'], ['ask', 'Ask every time'], ['blocked', 'Block']]
    : [['approved', 'Approve'], ['monitored', 'Monitor'], ['blocked', 'Block']];
  const action = el('select', { class: 'input', 'aria-label': 'Policy decision' },
    decisions.map(([v, t]) => el('option', { value: v }, t)));
  const submit = el('button', { class: 'btn', type: 'submit' }, 'Add rule');
  const form = el('form', {
    class: 'toolbar',
    onsubmit: (e) => {
      e.preventDefault();
      const name = input.value.trim();
      if (!name) {
        $(where).textContent = `Enter a ${kind === 'mcp' ? 'MCP server' : 'skill'} name.`;
        return;
      }
      const ag = fixedAgent || target.value;
      const choice = ag ? `agent:${action.value}` : `global:${action.value}`;
      input.value = '';
      saveItemPolicy(ag, kind, name, choice, where);
    },
  }, input, target, action, submit);
  return { form, target, fields: [input, target, action, submit].filter(Boolean) };
}

const mcpAddForm = buildItemAddToolbar('mcp', '#mcp-msg', null);
const skillAddForm = buildItemAddToolbar('skill', '#skills-msg', null);

/** Native accessible modal confirmation for destructive or external-navigation actions. */
function confirmActionModal({ title, body, detail = '', warning = '', warningTone = 'warning', confirmLabel = 'Delete', confirmClass = 'btn danger-solid', cancelLabel = 'Cancel', requireText = '' }) {
  const dlg = $('#manage-confirm-dialog');
  if (!dlg) return Promise.resolve(false);
  return new Promise((resolve) => {
    const onClose = () => {
      const ok = dlg.returnValue === 'confirm';
      dlg.returnValue = '';
      resolve(ok);
    };
    dlg.addEventListener('close', onClose, { once: true });
    const confirmBtn = el('button', {
      class: confirmClass, value: 'confirm', type: 'submit', disabled: Boolean(requireText),
    }, confirmLabel);
    let confirmField = null;
    if (requireText) {
      const inputId = 'confirm-required-input';
      const input = el('input', {
        id: inputId,
        class: 'input uninstall-confirm-input',
        type: 'text',
        autocomplete: 'off',
        spellcheck: 'false',
        placeholder: requireText,
        oninput: (e) => { confirmBtn.disabled = e.target.value.trim() !== requireText; },
      });
      confirmField = el('div', { class: 'uninstall-confirm-field' },
        el('label', { for: inputId }, 'Type ', el('span', { class: 'mono' }, requireText), ' to confirm'),
        input);
    }
    fill(dlg,
      el('h1', { id: 'manage-confirm-title' }, title),
      warning ? el('div', { class: `dialog-warning${warningTone === 'critical' ? ' critical' : ''}` },
        statusIcon(warningTone, '!'),
        el('span', {}, warning)) : null,
      el('p', {}, body),
      detail ? el('p', { class: 'mono small muted' }, detail) : null,
      confirmField,
      el('form', { method: 'dialog', class: 'dialog-actions' },
        el('button', { class: 'btn', value: 'cancel', type: 'submit', autofocus: true }, cancelLabel),
        confirmBtn));
    dlg.showModal();
  });
}

function extractHttpsUrl(text) {
  const s = String(text || '');
  const idx = s.indexOf('https://');
  if (idx < 0) return '';
  const token = s.slice(idx).split(/[\s,)>'"`]/)[0].replace(/[.;:]+$/, '');
  const rest = token.slice('https://'.length);
  if (!rest || /[\s"'`$<>\x00-\x1f]/.test(token)) return '';
  const host = rest.split('/')[0];
  if (!host || host.includes('@') || !host.includes('.')) return '';
  return token;
}

function primarySkillRepoUrl(item) {
  for (const r of item.about || []) {
    if (['Repository', 'Git'].includes(r.label)) {
      const url = extractHttpsUrl(r.value);
      if (url) return { url, from: r.from || r.label };
    }
  }
  const link = sourceLink(item.origin);
  return link ? { url: link, from: 'trusted catalog' } : null;
}

async function confirmOpenExternalRepo(item, url, fromLabel, where) {
  const flagged = (item.poisoning || []).length > 0 || item.status === 'blocked';
  const ok = await confirmActionModal({
    title: 'Open external repository?',
    warningTone: flagged ? 'critical' : 'warning',
    warning: flagged
      ? `Warning: this skill is ${item.status === 'blocked' ? 'blocked by policy' : 'flagged by the skill scanner'}. The link below was written by the skill author (${fromLabel || 'metadata'}) and has not been verified by AgentTame.`
      : `External link warning: this repository URL comes from the skill's own metadata (${fromLabel || 'metadata'}) and is not verified by AgentTame. Verify the domain before opening or downloading code.`,
    body: `Open this URL in your default browser for skill “${item.name}”?`,
    detail: url,
    confirmLabel: 'Open in Browser',
    confirmClass: flagged ? 'btn danger-solid' : 'btn primary',
  });
  if (!ok) return;
  await act(async () => {
    const res = await post('/api/skills/open-repo', { path: item.path, url });
    return `Opened ${res.url} in your browser.`;
  }, where);
}

function renderItemRows(items, kind, editable, where, showAgent, viewMode = 'list') {
  const empty = kind === 'mcp'
    ? emptyState('No MCP servers match', 'Add a rule above, configure an MCP server in one of your AIs, or clear the filters.')
    : emptyState('No skills match', 'Add a rule above, install skills in an AI\'s skills directory, or clear the filters.');
  if (!items.length) return empty;
  const mode = viewMode === true ? 'list' : viewMode === false ? 'table' : (viewMode || 'list');

  const itemActions = (item) => {
    if (item.scope === 'policy') return null;
    const btns = [];
    if (kind === 'mcp') {
      if (item.source && item.agent) {
        btns.push(el('button', {
          class: 'btn sm', type: 'button',
          onclick: () => act(async () => {
            await post('/api/mcp/open', { agent: item.agent, source: item.source });
            return `Opened ${item.source} in your file manager.`;
          }, where),
        }, iconSvg(ICONS.folder, 13), revealLabel));
      }
      if (item.toggleable && item.agent) {
        btns.push(el('button', {
          class: 'btn sm danger', type: 'button',
          onclick: async () => {
            const ok = await confirmActionModal({
              title: `Remove MCP server “${item.name}”?`,
              body: `This removes ${item.name} from ${item.agentLabel || agentName(item.agent)}'s local configuration. A .tame-backup copy is kept beside the config file.`,
              detail: item.source || '',
              confirmLabel: 'Remove MCP server',
            });
            if (!ok) return;
            await act(async () => {
              await post('/api/mcp/remove', { agent: item.agent, name: item.name, source: item.source });
              setTimeout(refresh, 350);
              return `Removed ${item.name} from ${item.source}.`;
            }, where);
          },
        }, iconSvg(ICONS.trash, 13), 'Remove'));
      }
    } else if (kind === 'skill') {
      if (item.path) {
        btns.push(el('button', {
          class: 'btn sm', type: 'button',
          onclick: () => act(async () => {
            await post('/api/skills/open', { path: item.path });
            return `Shown ${item.name} in your file manager.`;
          }, where),
        }, iconSvg(ICONS.folder, 13), revealLabel));
        btns.push(el('button', {
          class: 'btn sm', type: 'button',
          onclick: () => act(async () => {
            const r = await post('/api/skills/zip', { path: item.path });
            return `Saved ${fmt.int(r.files)} files to ${r.path}.`;
          }, where),
        }, 'Download .zip'));
        const repoInfo = primarySkillRepoUrl(item);
        if (repoInfo) {
          btns.push(el('button', {
            class: 'btn sm', type: 'button',
            title: `External URL from ${repoInfo.from}: asks for confirmation first`,
            onclick: () => confirmOpenExternalRepo(item, repoInfo.url, repoInfo.from, where),
          }, iconSvg(ICONS.external, 13), 'Open Repository'));
        }
      }
      if (item.scope === 'user' && item.path) {
        btns.push(el('button', {
          class: 'btn sm danger', type: 'button',
          onclick: async () => {
            const ok = await confirmActionModal({
              title: `Delete skill “${item.name}”?`,
              body: `Permanently deletes this user-installed skill folder from ${item.agentLabel || agentName(item.agent)}.`,
              detail: item.path,
              confirmLabel: 'Delete skill',
            });
            if (!ok) return;
            await act(async () => {
              await post('/api/skills/delete', { path: item.path });
              setTimeout(refresh, 350);
              return `Deleted skill ${item.name}.`;
            }, where);
          },
        }, iconSvg(ICONS.trash, 13), 'Delete'));
      }
    }
    return btns.length ? el('div', { class: 'toolbar' }, btns) : null;
  };

  const itemDetailBox = (item, hidden = true) => {
    const sum = kind === 'mcp' ? summarizeMcp(item) : summarizeSkill(item);
    return el('div', { class: 'item-details', hidden },
      el('div', { class: 'item-desc' }, sum.headline, sum.detail ? ` ${sum.detail}` : ''),
      el('div', { class: 'item-detail-grid' },
        item.agentLabel ? el('div', { class: 'small' }, el('strong', {}, 'AI: '), item.agentLabel, item.user ? ` (user ${item.user})` : '') : null,
        item.target ? el('div', { class: 'item-source mono' }, 'Target: ', item.target) : null,
        item.path ? el('div', { class: 'item-source mono' }, 'Path: ', item.path) : null,
        el('div', { class: 'item-source mono' }, 'Source: ', item.source || '—'),
        kind === 'mcp' && item.transport && item.transport !== 'policy' ? el('div', { class: 'small' }, el('strong', {}, 'Transport: '), item.transport) : null,
        kind === 'skill' && item.scope ? el('div', { class: 'small' }, el('strong', {}, 'Scope: '), item.scope) : null,
        item.has_scripts ? el('div', { class: 'small' }, el('strong', {}, 'Includes: '), el('span', { class: 'mono' }, 'scripts/')) : null,
        (item.auto_approve || []).length ? el('div', { class: 'small' }, el('strong', {}, 'Auto-approve: '), item.auto_approve.join(', ')) : null,
        ...(item.about || []).map((r) => {
          const url = item.path && ['Repository', 'Git', 'Website'].includes(r.label) ? extractHttpsUrl(r.value) : '';
          return el('div', { class: url ? 'small about-row-inline' : 'small' },
            el('span', { class: 'about-val' }, el('strong', {}, `${r.label}: `), r.value, el('span', { class: 'muted' }, ` (${r.from})`)),
            url ? el('button', {
              class: 'btn sm', type: 'button',
              title: `External link from ${r.from}: asks before opening`,
              onclick: () => confirmOpenExternalRepo(item, url, r.from, where),
            }, iconSvg(ICONS.external, 12), 'Open') : null);
        })),
      (item.poisoning || []).length ? signalList(item.poisoning) : null,
      item.trust ? trustEvaluation(item.trust) : null,
      itemActions(item));
  };

  const wireToggle = (container, trigger, details, cls) => {
    trigger.addEventListener('click', (e) => {
      if (isInteractiveClick(e)) return;
      const open = details.hidden;
      details.hidden = !open;
      container.classList.toggle(cls, open);
      trigger.setAttribute('aria-expanded', String(open));
    });
    trigger.addEventListener('keydown', (e) => {
      if (e.target !== trigger) return;
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); trigger.click(); }
    });
  };

  if (mode === 'card') {
    return el('div', { class: 'item-cards-grid' }, items.map((item) => {
      const agentId = item.agent || Object.keys(status?.catalog || {})[0] || '';
      const details = itemDetailBox(item, true);
      const cardEl = el('div', {
        class: `item-card${item.enabled || item.scope === 'policy' ? '' : ' item-off'}`,
        tabindex: '0',
        'aria-expanded': 'false',
      },
        el('div', { class: 'item-row-head' },
          el('span', { class: kind === 'mcp' ? 'rule-id mono' : 'rule-id' }, item.name),
          itemStatusPill(item.status),
          itemTrustPill(item.trust),
          el('span', { class: 'spacer' }),
          el('span', { class: 'expand-chevron' }, iconSvg(ICONS.chevron, 13))),
        el('div', { class: 'small muted' }, (kind === 'mcp' ? summarizeMcp(item) : summarizeSkill(item)).headline),
        el('div', { class: 'item-meta' },
          showAgent && item.agentLabel ? el('span', { class: 'tag tag-class' }, item.agentLabel) : null,
          item.transport && item.transport !== 'policy' && kind === 'mcp' ? el('span', { class: 'tag' }, item.transport) : null,
          item.scope && kind === 'skill' ? el('span', { class: 'tag' }, item.scope) : null,
          item.has_scripts ? el('span', { class: 'tag' }, 'scripts/') : null,
          (item.poisoning || []).length ? el('span', { class: 'pill' }, statusIcon('critical', '!'), `${item.poisoning.length} signal${item.poisoning.length === 1 ? '' : 's'}`) : null),
        el('div', { class: 'item-row-controls' },
          item.scope === 'policy' ? el('span', { class: 'small muted' }, 'Not on disk') : itemSwitch(item.agent, kind, item, where),
          itemPolicySelect(item.agent || agentId, kind, item.name, editable, where)),
        details);
      wireToggle(cardEl, cardEl, details, 'is-expanded');
      return cardEl;
    }));
  }

  if (mode === 'list') {
    return el('div', { class: 'item-list' }, items.map((item) => {
      const agentId = item.agent || Object.keys(status?.catalog || {})[0] || '';
      const details = itemDetailBox(item, true);
      const summary = el('div', { class: 'item-list-summary', tabindex: '0', 'aria-expanded': 'false' },
        el('span', { class: 'expand-chevron' }, iconSvg(ICONS.chevron, 13)),
        el('span', { class: kind === 'mcp' ? 'rule-id mono' : 'rule-id' }, item.name),
        itemStatusPill(item.status),
        itemTrustPill(item.trust),
        showAgent && item.agentLabel ? el('span', { class: 'tag tag-class' }, item.agentLabel) : null,
        item.transport && item.transport !== 'policy' && kind === 'mcp' ? el('span', { class: 'tag' }, item.transport) : null,
        item.scope && kind === 'skill' ? el('span', { class: 'tag' }, item.scope) : null,
        (item.poisoning || []).length ? el('span', { class: 'pill' }, statusIcon('critical', '!'), 'Flagged') : null,
        el('span', { class: 'spacer' }),
        el('div', { class: 'item-row-controls' },
          item.scope === 'policy' ? el('span', { class: 'small muted' }, 'Not on disk') : itemSwitch(item.agent, kind, item, where),
          itemPolicySelect(item.agent || agentId, kind, item.name, editable, where)));
      const rowEl = el('div', { class: `item-row item-list-mode${item.enabled || item.scope === 'policy' ? '' : ' item-off'}` },
        summary,
        details);
      wireToggle(rowEl, summary, details, 'is-open');
      return rowEl;
    }));
  }

  const headers = [
    kind === 'mcp' ? 'MCP server' : 'Skill',
    ...(showAgent ? ['AI'] : []),
    'Type',
    'Trust',
    'Local',
    'Policy',
    'Status',
  ];
  const rows = [];
  for (const item of items) {
    const agentId = item.agent || Object.keys(status?.catalog || {})[0] || '';
    const detailRow = el('tr', { class: 'detail-row', hidden: true },
      el('td', { colspan: headers.length }, itemDetailBox(item, false)));
    const mainRow = el('tr', {
      class: `clickable item-table-row${item.enabled || item.scope === 'policy' ? '' : ' item-off'}`,
      tabindex: '0',
      'aria-expanded': 'false',
    },
      el('td', {},
        el('div', { class: 'item-row-head' },
          el('span', { class: 'expand-chevron' }, iconSvg(ICONS.chevron, 13)),
          el('span', { class: kind === 'mcp' ? 'rule-id mono' : 'rule-id' }, item.name))),
      showAgent ? el('td', { class: 'nowrap' }, item.agentLabel, item.user ? el('div', { class: 'second' }, `user ${item.user}`) : null) : null,
      el('td', {},
        item.transport && item.transport !== 'policy' && kind === 'mcp' ? el('span', { class: 'tag' }, item.transport)
          : item.scope && kind === 'skill' ? el('span', { class: 'tag' }, item.scope)
            : el('span', { class: 'muted' }, '—')),
      el('td', { class: 'nowrap' }, itemTrustPill(item.trust) || el('span', { class: 'muted' }, '—')),
      el('td', { class: 'keep-bright' }, item.scope === 'policy' ? el('span', { class: 'small muted' }, 'Not on disk') : itemSwitch(item.agent, kind, item, where)),
      el('td', { class: 'keep-bright' }, itemPolicySelect(item.agent || agentId, kind, item.name, editable, where)),
      el('td', {}, itemStatusPill(item.status)));
    wireToggle(mainRow, mainRow, detailRow, 'is-open');
    rows.push(mainRow, detailRow);
  }
  return el('div', { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': kind === 'mcp' ? 'MCP servers table' : 'Skills table' },
    el('table', { class: 'tbl wide narrow' },
      el('thead', {}, el('tr', {}, headers.map((h) => el('th', { scope: 'col' }, h)))),
      el('tbody', {}, rows)));
}

// ---------------------------------------------------------------- Manage AI: Local models storage, MCP, Skills

const RUNTIME_COLORS = ['var(--cat-1)', 'var(--cat-2)', 'var(--cat-3)', 'var(--cat-4)', 'var(--cat-5)', 'var(--indigo)'];
const modelCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
const MODEL_COLS = [
  { id: 'name', label: 'Model', type: 'string', defaultDir: 'asc' },
  { id: 'runtime_name', label: 'Tool / Runtime', type: 'string', defaultDir: 'asc' },
  { id: 'format', label: 'Format', type: 'string', defaultDir: 'asc' },
  { id: 'size_bytes', label: 'Storage', type: 'number', defaultDir: 'desc' },
  { id: 'modified_ms', label: 'Updated', type: 'number', defaultDir: 'desc' },
];

async function loadModels() {
  if (modelsLoading) return;
  modelsLoading = true;
  if (!modelsInv) renderModels(true);
  try {
    modelsInv = await get('/api/models');
    modelsAt = Date.now();
    modelsError = '';
  } catch (e) {
    modelsError = e.message || String(e);
  } finally {
    modelsLoading = false;
  }
  renderManageKpis();
  renderModels(true);
}

function renderManageKpis() {
  const kpis = $('#manage-kpis');
  if (!kpis) return;
  const inv = modelsInv;
  const mcps = collectManagedItems('mcp', '');
  const skills = collectManagedItems('skill', '').filter((it) => it.scope !== 'builtin');
  const flaggedSkills = skills.filter((it) => (it.poisoning || []).length > 0).length;
  const unapprovedMcp = mcps.filter((it) => it.status === 'unapproved' || it.status === 'blocked').length;

  const cModels = $('#manage-count-models');
  const cMcp = $('#manage-count-mcp');
  const cSkills = $('#manage-count-skills');
  if (cModels) cModels.textContent = inv ? fmt.int(inv.total_models) : '…';
  if (cMcp) cMcp.textContent = fmt.int(mcps.length);
  if (cSkills) cSkills.textContent = fmt.int(skills.length);

  const orphanBytes = (inv?.runtimes || []).reduce((n, r) => n + (r.orphan_blob_bytes || 0), 0);
  const runningModels = inv ? inv.running_count : 0;
  fill(kpis,
    tile('Local models storage', inv ? fmt.size(inv.total_bytes) : 'Scanning…',
      inv ? `${fmt.int(inv.total_models)} models across ${fmt.int(inv.runtimes.length)} runtimes${orphanBytes ? ` · ${fmt.size(orphanBytes)} orphan blobs` : ''}` : 'Reading local model caches',
      null, inv && orphanBytes ? 'warning' : 'info'),
    tile('Models loaded now', inv ? fmt.int(runningModels) : '—',
      runningModels ? 'Active in RAM/VRAM' : 'No models loaded in memory', null, runningModels ? 'good' : null),
    tile('MCP servers', fmt.int(mcps.length),
      unapprovedMcp ? `${fmt.int(unapprovedMcp)} unapproved or blocked` : 'All configured servers reviewed',
      null, unapprovedMcp ? 'warning' : mcps.length ? 'good' : null),
    tile('Add-on skills', fmt.int(skills.length),
      flaggedSkills ? `${fmt.int(flaggedSkills)} flagged by skill scanner` : 'User & plugin skills across AIs',
      null, flaggedSkills ? 'critical' : skills.length ? 'good' : null));
}

function sortedFilteredModels() {
  const all = modelsInv?.models || [];
  const q = modelsFilter.q.trim().toLowerCase();
  const filtered = all.filter((m) => {
    if (modelsFilter.runtime && m.runtime !== modelsFilter.runtime) return false;
    if (modelsFilter.format === 'running' && !m.running) return false;
    if (modelsFilter.format === 'warning' && m.security === 'safe') return false;
    if (modelsFilter.format && !['running', 'warning'].includes(modelsFilter.format) && m.format !== modelsFilter.format) return false;
    if (q && !`${m.name} ${m.runtime_name} ${m.display_path} ${m.format} ${m.quantization}`.toLowerCase().includes(q)) return false;
    return true;
  });
  const col = MODEL_COLS.find((c) => c.id === modelsFilter.sortBy) || MODEL_COLS[3];
  const factor = modelsFilter.sortDir === 'asc' ? 1 : -1;
  return filtered.sort((a, b) => {
    const cmp = col.type === 'number'
      ? (a[col.id] || 0) - (b[col.id] || 0)
      : modelCollator.compare(a[col.id] || '', b[col.id] || '');
    return cmp !== 0 ? factor * cmp : (b.size_bytes - a.size_bytes) || modelCollator.compare(a.name, b.name);
  });
}

async function copyTextFeedback(text, btn, msgSel) {
  try {
    if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
    await navigator.clipboard.writeText(text);
    const orig = btn.textContent;
    btn.textContent = 'Copied ✓';
    setTimeout(() => { if (btn.isConnected) btn.textContent = orig; }, 1500);
  } catch (e) {
    if ($(msgSel)) $(msgSel).textContent = `Could not copy: ${e.message || e}`;
  }
}

async function deleteSingleModel(m) {
  const reclaim = m.unique_bytes < m.size_bytes
    ? `${fmt.size(m.unique_bytes)} unique space will be freed (${fmt.size(m.size_bytes - m.unique_bytes)} shared with other Ollama models stays).`
    : `${fmt.size(m.size_bytes)} will be freed on disk.`;
  const ok = await confirmActionModal({
    title: `Delete model “${m.name}”?`,
    body: `Removes this ${m.runtime_name} model from disk. ${reclaim}`,
    detail: m.display_path || m.path,
    confirmLabel: 'Delete model',
  });
  if (!ok) return;
  await act(async () => {
    const res = await post('/api/models/delete', { id: m.id });
    modelsSelected.delete(m.id);
    await loadModels();
    return `Deleted ${res.deleted} (${fmt.size(res.freed_bytes || m.unique_bytes)} freed).`;
  }, '#models-msg');
}

function openModelDrawer(m) {
  const where = '#model-drawer-msg';
  const copyBtn = el('button', {
    class: 'btn sm', type: 'button',
    onclick: (e) => copyTextFeedback(m.path, e.currentTarget, where),
  }, iconSvg(ICONS.copy, 13), 'Copy Path');
  const openBtn = el('button', {
    class: 'btn sm', type: 'button',
    onclick: () => act(async () => {
      await post('/api/models/open', { id: m.id });
      return `Opened ${m.display_path} in your file manager.`;
    }, where),
  }, iconSvg(ICONS.folder, 13), revealLabel);
  const unloadBtn = m.unloadable
    ? el('button', {
      class: 'btn sm', type: 'button',
      onclick: () => act(async () => {
        await post('/api/models/unload', { id: m.id });
        await loadModels();
        drawer.close();
        return `Unloaded ${m.name} from memory.`;
      }, where),
    }, 'Unload from RAM/VRAM')
    : null;
  const delBtn = m.deletable
    ? el('button', {
      class: 'btn sm danger', type: 'button',
      onclick: async () => {
        drawer.close();
        await deleteSingleModel(m);
      },
    }, iconSvg(ICONS.trash, 13), 'Delete Model')
    : null;

  const tone = m.security === 'critical' ? 'critical' : m.security === 'warning' ? 'warning' : m.running ? 'good' : 'info';
  const headline = `${m.runtime_name} · ${m.format}${m.parameter_size ? ` · ${m.parameter_size}` : ''}${m.quantization ? ` · ${m.quantization}` : ''}`;
  const detail = m.running
    ? `Loaded in memory${m.vram_bytes ? ` (${fmt.size(m.vram_bytes)} VRAM)` : ''}.`
    : m.deletable ? `Occupies ${fmt.size(m.size_bytes)} (${fmt.size(m.unique_bytes)} unique).` : 'Built-in AgentTame governance model (read-only).';

  drawer.open(m.name,
    summaryBox({ headline, detail, tone }),
    el('p', { class: 'note', id: 'model-drawer-msg', role: 'status', 'aria-live': 'polite' }),
    section('Storage & Location', kv([
      ['Runtime / Tool', m.runtime_name],
      ['Model path', el('span', { class: 'mono model-path' }, m.path)],
      ['Storage folder', el('span', { class: 'mono model-path' }, m.store_path)],
      ['Logical size', fmt.size(m.size_bytes)],
      ['Reclaimable on delete', m.unique_bytes < m.size_bytes ? `${fmt.size(m.unique_bytes)} (shares blobs with other models)` : fmt.size(m.unique_bytes)],
      ['Files / Layers', fmt.int(m.files)],
      ['Modified', m.modified_ms ? fullTime(m.modified_ms) : '—'],
    ])),
    section('Metadata & Security', kv([
      ['Format', m.format],
      ['Parameters', m.parameter_size || null],
      ['Quantization', m.quantization || null],
      ['Family', m.family || null],
      ['Loaded in memory', m.running ? (m.vram_bytes ? `Yes (${fmt.size(m.vram_bytes)} VRAM)` : 'Yes') : 'No'],
      ['Format safety', m.security === 'warning'
        ? el('span', { class: 'pill' }, statusIcon('warning', '!'), m.security_detail || 'Pickle weights present')
        : el('span', { class: 'pill' }, statusIcon('good', '✓'), 'Safe weight format')],
    ])),
    section('Actions', el('div', { class: 'toolbar' }, copyBtn, openBtn, unloadBtn, delBtn)));
}

function renderModels(force = false) {
  const inv = modelsInv;
  if (!force && !changed('models', Boolean(inv), modelsLoading, modelsError, inv?.scanned_ms, modelsChartTable, modelsFilter, [...modelsSelected])) return;

  const pruneBtn = $('#models-prune-blobs');
  const totalOrphans = (inv?.runtimes || []).reduce((n, r) => n + (r.orphan_blob_count || 0), 0);
  const totalOrphanBytes = (inv?.runtimes || []).reduce((n, r) => n + (r.orphan_blob_bytes || 0), 0);
  if (pruneBtn) {
    pruneBtn.hidden = totalOrphanBytes === 0;
    if (totalOrphanBytes > 0) pruneBtn.textContent = `Clean ${fmt.int(totalOrphans)} orphan blob${totalOrphans === 1 ? '' : 's'} (${fmt.size(totalOrphanBytes)})`;
  }
  const toggleBtn = $('#models-chart-toggle');
  if (toggleBtn) toggleBtn.textContent = modelsChartTable ? 'Show charts' : 'Show table';

  const barEl = $('#models-storage-bar');
  const chartsEl = $('#models-charts');
  const locsEl = $('#models-locations');
  const tbEl = $('#models-toolbar');
  const bulkEl = $('#models-bulk-bar');
  const listEl = $('#models-list');

  if (!inv) {
    if (barEl) fill(barEl);
    if (chartsEl) fill(chartsEl, modelsError
      ? emptyState('Could not scan local models', modelsError)
      : emptyState('Scanning local model storage…', 'Inspecting Ollama, Hugging Face Hub, LM Studio, GPT4All, Jan, and AgentTame model caches.'));
    if (locsEl) fill(locsEl);
    if (listEl) fill(listEl);
    return;
  }

  // Prune stale selections
  const validIds = new Set(inv.models.filter((m) => m.deletable).map((m) => m.id));
  for (const id of [...modelsSelected]) if (!validIds.has(id)) modelsSelected.delete(id);

  // Storage bar & charts (or table)
  const runtimes = inv.runtimes || [];
  const totalBytes = inv.total_bytes || 0;
  if (barEl) {
    if (!runtimes.length || !totalBytes) {
      fill(barEl);
    } else {
      fill(barEl, el('div', { class: 'storage-bar', role: 'img', 'aria-label': `Total local models storage ${fmt.size(totalBytes)}` },
        runtimes.filter((r) => r.total_bytes > 0).map((r, i) => {
          const pct = Math.max(2, (100 * r.total_bytes) / totalBytes);
          return el('div', {
            class: 'storage-seg',
            'data-rt': r.id,
            title: `${r.name}: ${fmt.size(r.total_bytes)} (${fmt.pct(r.total_bytes, totalBytes)})`,
            style: { width: `${pct}%`, background: RUNTIME_COLORS[i % RUNTIME_COLORS.length] },
            onclick: () => { modelsFilter.runtime = modelsFilter.runtime === r.id ? '' : r.id; renderModels(true); },
          });
        })));
    }
  }

  if (chartsEl) {
    if (!runtimes.length) {
      fill(chartsEl, emptyState('No local model caches found', 'Checked Ollama (~/.ollama/models), Hugging Face Hub (~/.cache/huggingface/hub), LM Studio, GPT4All, Jan, and AgentTame Guardrails.'));
    } else if (modelsChartTable) {
      fill(chartsEl, smallTable(
        ['Runtime / Tool', 'Models#', 'Running#', 'Storage#', 'Share#', 'Locations'],
        runtimes.map((r) => [
          r.name,
          fmt.int(r.model_count),
          fmt.int(r.running_count),
          fmt.size(r.total_bytes),
          fmt.pct(r.total_bytes, totalBytes),
          el('span', { class: 'mono small' }, r.paths.join(', ') || '—'),
        ]),
        emptyState('No runtimes found', ''), 'Local model storage by runtime'));
    } else {
      // Donut SVG chart + Top 10 largest models horizontal bar chart
      const radius = 56;
      const circ = 2 * Math.PI * radius;
      let offset = 0;
      const nonZeroRts = runtimes.filter((r) => r.total_bytes > 0);
      const svgNode = svg('svg', { viewBox: '0 0 148 148', role: 'img', 'aria-label': `Storage distribution across ${nonZeroRts.length} runtimes` },
        svg('circle', { cx: 74, cy: 74, r: radius, fill: 'none', stroke: 'var(--grid)', 'stroke-width': 20 }));
      const centerTop = el('strong', {}, fmt.size(totalBytes));
      const centerSub = el('span', {}, `${fmt.int(inv.total_models)} models`);
      const legendRows = [];

      const highlightRt = (rtId) => {
        for (const arc of svgNode.querySelectorAll('.donut-arc')) arc.classList.toggle('is-dim', Boolean(rtId) && arc.dataset.rt !== rtId);
        for (const row of legendRows) row.classList.toggle('is-active', row.dataset.rt === rtId);
        if (!rtId) {
          centerTop.textContent = fmt.size(totalBytes);
          centerSub.textContent = `${fmt.int(inv.total_models)} models`;
        } else {
          const r = runtimes.find((x) => x.id === rtId);
          if (r) {
            centerTop.textContent = fmt.size(r.total_bytes);
            centerSub.textContent = `${r.name} (${fmt.pct(r.total_bytes, totalBytes)})`;
          }
        }
      };

      nonZeroRts.forEach((r, i) => {
        const frac = totalBytes ? r.total_bytes / totalBytes : 0;
        const dash = Math.max(2, frac * circ);
        const color = RUNTIME_COLORS[i % RUNTIME_COLORS.length];
        const arc = svg('circle', {
          class: 'donut-arc',
          'data-rt': r.id,
          cx: 74, cy: 74, r: radius,
          fill: 'none',
          stroke: color,
          'stroke-width': 20,
          'stroke-dasharray': `${dash} ${circ}`,
          'stroke-dashoffset': String(-offset),
          transform: 'rotate(-90 74 74)',
          tabindex: '0',
          'aria-label': `${r.name}: ${fmt.size(r.total_bytes)} (${fmt.pct(r.total_bytes, totalBytes)})`,
        });
        offset += dash;
        arc.addEventListener('pointerenter', () => highlightRt(r.id));
        arc.addEventListener('focus', () => highlightRt(r.id));
        arc.addEventListener('pointerleave', () => highlightRt(''));
        arc.addEventListener('blur', () => highlightRt(''));
        arc.addEventListener('click', () => { modelsFilter.runtime = modelsFilter.runtime === r.id ? '' : r.id; renderModels(true); });
        svgNode.append(arc);

        const row = el('div', {
          class: 'donut-legend-row',
          'data-rt': r.id,
          onclick: () => { modelsFilter.runtime = modelsFilter.runtime === r.id ? '' : r.id; renderModels(true); },
          onpointerenter: () => highlightRt(r.id),
          onpointerleave: () => highlightRt(''),
        },
          el('span', { class: 'donut-dot', style: { background: color } }),
          el('span', { class: 'name' }, r.name, el('span', { class: 'muted' }, ` (${fmt.int(r.model_count)})`)),
          el('span', { class: 'size' }, fmt.size(r.total_bytes)));
        legendRows.push(row);
      });

      const topModels = [...inv.models].sort((a, b) => b.size_bytes - a.size_bytes).slice(0, 8);
      const maxModelBytes = Math.max(1, ...topModels.map((m) => m.size_bytes));
      const topChart = topModels.length
        ? el('div', { class: 'ranked' }, topModels.map((m) => {
          const rtIdx = Math.max(0, runtimes.findIndex((r) => r.id === m.runtime));
          const color = RUNTIME_COLORS[rtIdx % RUNTIME_COLORS.length];
          return el('button', {
            type: 'button',
            class: 'model-bar-btn',
            title: `${m.name} (${m.runtime_name}) — ${fmt.size(m.size_bytes)}. Click to inspect.`,
            onclick: () => openModelDrawer(m),
          },
            el('div', { class: 'model-bar-head' },
              el('span', { class: 'model-bar-name' }, m.name),
              el('span', { class: 'small muted nowrap' }, m.runtime_name)),
            el('div', { class: 'track' },
              el('div', { class: 'bar', style: { width: `${Math.max(2, (84 * m.size_bytes) / maxModelBytes)}%`, background: color } }),
              el('span', { class: 'val' }, fmt.size(m.size_bytes))));
        }))
        : emptyState('No models on disk', 'No individual model files found.');

      fill(chartsEl, el('div', { class: 'storage-charts-grid' },
        el('div', { class: 'storage-chart-box' },
          el('h3', {}, 'Storage by tool / runtime'),
          el('div', { class: 'donut-layout' },
            el('div', { class: 'donut-wrap' }, svgNode, el('div', { class: 'donut-center' }, centerTop, centerSub)),
            el('div', { class: 'donut-legend' }, legendRows))),
        el('div', { class: 'storage-chart-box' },
          el('h3', {}, 'Largest models on disk'),
          topChart)));
    }
  }

  // Storage locations cards
  if (locsEl) {
    fill(locsEl, runtimes.length
      ? el('div', { class: 'runtime-cards' }, runtimes.map((r) => el('div', { class: 'runtime-card' },
        el('div', { class: 'runtime-card-head' },
          el('strong', {}, r.name),
          el('div', { class: 'chips' },
            r.running ? el('span', { class: 'pill' }, statusIcon('good', '▸'), 'API running') : null,
            el('span', { class: 'tag' }, fmt.size(r.total_bytes)))),
        el('div', { class: 'runtime-card-paths' },
          (r.paths.length ? r.paths : ['Not on disk']).map((p) => el('div', { class: 'runtime-path-line' }, p))),
        el('div', { class: 'runtime-card-meta' },
          el('span', { class: 'small muted' }, `${fmt.int(r.model_count)} model${r.model_count === 1 ? '' : 's'}${r.running_count ? ` · ${fmt.int(r.running_count)} loaded` : ''}`),
          r.orphan_blob_bytes ? el('span', { class: 'tag' }, `${fmt.size(r.orphan_blob_bytes)} orphan blobs`) : null),
        el('div', { class: 'toolbar' },
          r.abs_paths.length ? el('button', {
            class: 'btn sm', type: 'button',
            onclick: (e) => copyTextFeedback(r.abs_paths[0], e.currentTarget, '#models-msg'),
          }, iconSvg(ICONS.copy, 13), 'Copy path') : null,
          r.abs_paths.length ? el('button', {
            class: 'btn sm', type: 'button',
            onclick: () => act(async () => {
              await post('/api/models/open', { runtime: r.id });
              return `Opened ${r.paths[0]} in your file manager.`;
            }, '#models-msg'),
          }, iconSvg(ICONS.folder, 13), revealLabel) : null,
          el('button', {
            class: 'btn sm', type: 'button',
            onclick: () => {
              modelsFilter.runtime = modelsFilter.runtime === r.id ? '' : r.id;
              renderModels(true);
            },
          }, modelsFilter.runtime === r.id ? 'Show all runtimes' : 'Filter models')))))
      : emptyState('No model storage directories detected', 'Install Ollama, LM Studio, GPT4All, Jan, or download Hugging Face models to see them here.'));
  }

  // Models filter toolbar
  if (tbEl) {
    if (!tbEl.firstChild) {
      const rtPick = el('select', {
        id: 'models-rt-filter', class: 'input', 'aria-label': 'Filter by runtime',
        onchange: (e) => { modelsFilter.runtime = e.target.value; renderModels(true); },
      });
      const fmtPick = el('select', {
        id: 'models-fmt-filter', class: 'input', 'aria-label': 'Filter by format or state',
        onchange: (e) => { modelsFilter.format = e.target.value; renderModels(true); },
      }, [
        ['', 'All formats & states'],
        ['running', 'Loaded in memory now'],
        ['warning', 'Security warnings (Pickle)'],
        ['GGUF', 'GGUF'],
        ['MLX', 'MLX'],
        ['Safetensors', 'Safetensors'],
        ['ONNX', 'ONNX'],
        ['Pickle', 'Pickle'],
      ].map(([v, t]) => el('option', { value: v }, t)));
      const searchInput = el('input', {
        id: 'models-search-filter', class: 'input', type: 'search',
        placeholder: 'Search model name, path, quant', 'aria-label': 'Search local models',
        oninput: (e) => { modelsFilter.q = e.target.value; renderModels(true); },
      });
      fill(tbEl, rtPick, fmtPick, searchInput);
    }
    const rtPick = $('#models-rt-filter');
    if (rtPick) {
      fill(rtPick, el('option', { value: '' }, `All tools (${fmt.int(inv.models.length)})`),
        runtimes.map((r) => el('option', { value: r.id }, `${r.name} (${fmt.int(r.model_count)})`)));
      rtPick.value = modelsFilter.runtime;
    }
    if ($('#models-fmt-filter')) $('#models-fmt-filter').value = modelsFilter.format;
    if ($('#models-search-filter')) $('#models-search-filter').value = modelsFilter.q;
  }

  const shown = sortedFilteredModels();
  // Bulk selection bar
  if (bulkEl) {
    const pickedModels = inv.models.filter((m) => modelsSelected.has(m.id));
    bulkEl.hidden = pickedModels.length === 0;
    if (pickedModels.length > 0) {
      const estReclaim = pickedModels.reduce((n, m) => n + (m.unique_bytes || 0), 0);
      fill(bulkEl,
        el('strong', {}, `${fmt.int(pickedModels.length)} selected`),
        el('span', { class: 'small muted' }, `~${fmt.size(estReclaim)} reclaimable`),
        el('span', { class: 'spacer' }),
        el('button', {
          class: 'btn sm', type: 'button',
          onclick: () => { modelsSelected.clear(); renderModels(true); },
        }, 'Clear selection'),
        el('button', {
          class: 'btn sm danger-solid', type: 'button',
          onclick: async () => {
            const ok = await confirmActionModal({
              title: `Delete ${fmt.int(pickedModels.length)} selected model${pickedModels.length === 1 ? '' : 's'}?`,
              body: `Permanently removes ${fmt.int(pickedModels.length)} model${pickedModels.length === 1 ? '' : 's'} from disk (~${fmt.size(estReclaim)} reclaimable).`,
              detail: pickedModels.slice(0, 5).map((m) => m.name).join(', ') + (pickedModels.length > 5 ? ` +${pickedModels.length - 5} more` : ''),
              confirmLabel: `Delete ${fmt.int(pickedModels.length)} model${pickedModels.length === 1 ? '' : 's'}`,
            });
            if (!ok) return;
            await act(async () => {
              let freed = 0;
              let done = 0;
              for (const m of pickedModels) {
                const res = await post('/api/models/delete', { id: m.id });
                freed += res.freed_bytes || m.unique_bytes || 0;
                done += 1;
                modelsSelected.delete(m.id);
              }
              await loadModels();
              return `Deleted ${fmt.int(done)} model${done === 1 ? '' : 's'} (~${fmt.size(freed)} freed).`;
            }, '#models-msg');
          },
        }, iconSvg(ICONS.trash, 13), 'Delete selected'));
    }
  }

  // Sortable models table
  if (listEl) {
    if (!shown.length) {
      fill(listEl, emptyState('No models match', inv.models.length ? 'Clear the runtime, format, or search filter to see installed models.' : 'No local models were found in known storage folders.'));
      return;
    }
    const deletableShown = shown.filter((m) => m.deletable);
    const allChecked = deletableShown.length > 0 && deletableShown.every((m) => modelsSelected.has(m.id));
    const selectAll = el('input', {
      type: 'checkbox',
      'aria-label': 'Select all visible deletable models',
      checked: allChecked,
      disabled: deletableShown.length === 0,
      onchange: (e) => {
        for (const m of deletableShown) {
          if (e.target.checked) modelsSelected.add(m.id);
          else modelsSelected.delete(m.id);
        }
        renderModels(true);
      },
    });

    const sortBtn = (c) => {
      const btn = el('button', {
        type: 'button',
        class: 'th-sort',
        'aria-description': 'Sortable',
        onclick: () => {
          if (modelsFilter.sortBy === c.id) {
            modelsFilter.sortDir = modelsFilter.sortDir === 'asc' ? 'desc' : 'asc';
          } else {
            modelsFilter.sortBy = c.id;
            modelsFilter.sortDir = c.defaultDir;
          }
          const st = $('#models-sort-status');
          if (st) st.textContent = `Sorted by ${c.label}, ${modelsFilter.sortDir}, ${fmt.int(shown.length)} models`;
          renderModels(true);
        },
      }, c.label, iconSvg(ICONS.arrowDown, 12, 'sort-icon'));
      const th = el('th', {
        scope: 'col',
        'aria-sort': modelsFilter.sortBy === c.id ? (modelsFilter.sortDir === 'asc' ? 'ascending' : 'descending') : null,
      }, btn);
      return th;
    };

    const tbody = el('tbody', {}, shown.map((m) => {
      const cb = el('input', {
        type: 'checkbox',
        'aria-label': `Select ${m.name}`,
        checked: modelsSelected.has(m.id),
        disabled: !m.deletable,
        title: m.deletable ? null : 'Built-in governance model cannot be deleted',
        onchange: (e) => {
          if (e.target.checked) modelsSelected.add(m.id);
          else modelsSelected.delete(m.id);
          renderModels(true);
        },
      });
      const row = el('tr', {
        class: 'clickable',
        tabindex: '0',
        onclick: (e) => { if (!isInteractiveClick(e)) openModelDrawer(m); },
        onkeydown: (e) => {
          if (e.target === row && (e.key === 'Enter' || e.key === ' ')) {
            e.preventDefault();
            openModelDrawer(m);
          }
        },
      },
        el('td', {}, cb),
        el('td', {},
          el('div', { class: 'item-row-head' },
            el('button', { class: 'linklike rule-id', type: 'button', onclick: () => openModelDrawer(m) }, m.name),
            m.running ? el('span', { class: 'pill' }, statusIcon('good', '▸'), m.vram_bytes ? `Running · ${fmt.size(m.vram_bytes)}` : 'Running') : null,
            m.security === 'warning' ? el('span', { class: 'pill', title: m.security_detail }, statusIcon('warning', '!'), 'Pickle') : null),
          el('div', { class: 'model-path' }, m.display_path)),
        el('td', { class: 'nowrap' }, m.runtime_name),
        el('td', {},
          el('span', { class: 'tag' }, m.format),
          m.parameter_size ? [' ', el('span', { class: 'tag' }, m.parameter_size)] : null,
          m.quantization ? [' ', el('span', { class: 'tag' }, m.quantization)] : null),
        el('td', { class: 'num' },
          el('strong', {}, fmt.size(m.size_bytes)),
          m.unique_bytes < m.size_bytes ? el('div', { class: 'second' }, `${fmt.size(m.unique_bytes)} unique`) : null),
        el('td', { class: 'time', title: m.modified_ms ? fullTime(m.modified_ms) : '' }, m.modified_ms ? when(m.modified_ms) : '—'),
        el('td', { class: 'nowrap' }, el('div', { class: 'row-actions' },
          m.unloadable ? el('button', {
            class: 'btn sm', type: 'button', title: 'Unload from RAM/VRAM',
            onclick: () => act(async () => {
              await post('/api/models/unload', { id: m.id });
              await loadModels();
              return `Unloaded ${m.name} from memory.`;
            }, '#models-msg'),
          }, 'Unload') : null,
          el('button', {
            class: 'btn sm', type: 'button', title: revealLabel,
            onclick: () => act(async () => {
              await post('/api/models/open', { id: m.id });
              return `Opened ${m.display_path} in your file manager.`;
            }, '#models-msg'),
          }, iconSvg(ICONS.folder, 13)),
          m.deletable ? el('button', {
            class: 'btn sm danger', type: 'button', title: `Delete ${m.name}`,
            onclick: () => deleteSingleModel(m),
          }, iconSvg(ICONS.trash, 13), 'Delete') : el('span', { class: 'small muted' }, 'Built-in'))));
      return row;
    }));

    fill(listEl, el('div', { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': 'Installed local models table' },
      el('table', { class: 'tbl wide' },
        el('thead', {}, el('tr', {},
          el('th', { scope: 'col' }, selectAll),
          sortBtn(MODEL_COLS[0]),
          sortBtn(MODEL_COLS[1]),
          sortBtn(MODEL_COLS[2]),
          sortBtn(MODEL_COLS[3]),
          sortBtn(MODEL_COLS[4]),
          el('th', { scope: 'col' }, 'Actions'))),
        tbody)));
  }
}

function renderRequestsCard(cardSel, listSel, kind, s) {
  const cardEl = $(cardSel);
  const listEl = $(listSel);
  if (!cardEl || !listEl) return;
  const rows = (s.requests || []).filter((q) => q.request?.kind === kind);
  cardEl.hidden = !s.link && !rows.length;
  if (!rows.length) {
    fill(listEl, emptyState(`No ${kind === 'mcp' ? 'MCP' : 'skill'} requests yet`, 'Requests to your organization for new items appear here.'));
    return;
  }
  fill(listEl, smallTable(['Name', 'AI', 'Reason', 'Requested', 'Policy now'],
    rows.slice().reverse().map((q) => {
      const req = q.request || {};
      const st = itemPolicyChoice(req.agent, kind, req.name).split(':')[1] || (kind === 'mcp' ? 'unapproved' : 'unreviewed');
      return [
        el('span', { class: kind === 'mcp' ? 'mono' : '' }, req.name || '—'),
        agentName(req.agent),
        req.reason || '—',
        q.ts_ms ? when(q.ts_ms) : '—',
        itemStatusPill(st),
      ];
    }),
    emptyState('No requests', ''), `${kind} requests table`));
}

function openRequestDialog(kind, where) {
  const s = status || {};
  const agents = Object.entries(s.catalog || {})
    .sort(([, a], [, b]) => (a.name || '').localeCompare(b.name || ''))
    .map(([id, spec]) => [id, spec.name || id]);
  const agentSel = el('select', { class: 'input' }, agents.map(([id, label]) => el('option', { value: id }, label)));
  const nameIn = el('input', { class: 'input mono', required: true, placeholder: kind === 'mcp' ? 'server-name' : 'skill-name' });
  const reasonIn = el('textarea', { class: 'input', rows: '3', placeholder: 'Why this tool is needed for your work' });
  const msgEl = el('p', { class: 'note', role: 'status', 'aria-live': 'polite' });
  const form = el('form', {
    class: 'form',
    onsubmit: async (e) => {
      e.preventDefault();
      const name = nameIn.value.trim();
      if (!name) { msgEl.textContent = 'Enter a name.'; return; }
      const ok = await act(async () => {
        await post('/api/request', { kind, agent: agentSel.value, name, reason: reasonIn.value.trim() });
        return `Asked your organization for ${name}.`;
      }, where);
      if (ok) drawer.close();
    },
  },
    field('AI agent', agentSel),
    field(kind === 'mcp' ? 'MCP server name' : 'Skill name', nameIn),
    field('Reason', reasonIn),
    msgEl,
    el('div', { class: 'toolbar' }, el('button', { class: 'btn primary', type: 'submit' }, 'Send request')));
  drawer.open(`Request ${kind === 'mcp' ? 'an MCP server' : 'a skill'}`, section('Organization request', form));
}

function renderManageMcp(force = false) {
  const s = status;
  if (!s) return;
  const editable = Boolean(s.settings_editable) && !s.link;
  const catalogIds = Object.entries(s.catalog || {})
    .sort(([, a], [, b]) => (a.name || '').localeCompare(b.name || ''))
    .map(([id, spec]) => [id, spec.name || id]);
  const installedIds = [...new Set((s.agents || []).map((a) => a.agent))];

  const filtersBox = $('#mcp-filters');
  if (filtersBox && !filtersBox.firstChild) {
    const agentPick = el('select', {
      class: 'input', id: 'mcp-agent-filter', 'aria-label': 'Filter MCP servers by AI agent',
      onchange: (e) => { mcpFilter.agent = e.target.value; renderManageMcp(true); },
    });
    const statusPick = el('select', {
      class: 'input', 'aria-label': 'Filter MCP servers by status',
      onchange: (e) => { mcpFilter.status = e.target.value; renderManageMcp(true); },
    }, [
      ['', 'All statuses'],
      ['approved', 'Approved'],
      ['ask', 'Ask every time'],
      ['blocked', 'Blocked'],
      ['unapproved', 'Not approved'],
      ['disabled', 'Disabled locally'],
    ].map(([v, t]) => el('option', { value: v }, t)));
    const transportPick = el('select', {
      class: 'input', 'aria-label': 'Filter MCP servers by transport',
      onchange: (e) => { mcpFilter.transport = e.target.value; renderManageMcp(true); },
    }, [
      ['', 'All transports'],
      ['stdio', 'Local stdio'],
      ['http', 'Remote HTTP'],
      ['plugin', 'Plugin'],
      ['extension', 'Desktop extension'],
      ['policy', 'Policy rule only'],
    ].map(([v, t]) => el('option', { value: v }, t)));
    const search = el('input', {
      class: 'input', type: 'search', placeholder: 'Search MCP servers, targets, paths', 'aria-label': 'Search MCP servers',
      value: mcpFilter.q,
      oninput: (e) => { mcpFilter.q = e.target.value; renderManageMcp(true); },
    });
    const viewPick = viewModeSwitch(mcpFilter.view, (v) => { mcpFilter.view = v; renderManageMcp(true); }, 'MCP servers view');
    fill(filtersBox, agentPick, statusPick, transportPick, search, viewPick);
    fill($('#mcp-add-form'), mcpAddForm.form);
    $('#mcp-request-open')?.addEventListener('click', () => openRequestDialog('mcp', '#mcp-msg'));
  }

  if (!force && !changed('manage-mcp', s.agents, s.mcp_registry, s.catalog, editable, Boolean(s.link), s.requests)) return;

  if ($('#mcp-request-open')) $('#mcp-request-open').hidden = !s.link;
  const agentPick = $('#mcp-agent-filter');
  if (agentPick) {
    const prev = mcpFilter.agent;
    const opts = [['', 'All AIs'], ...catalogIds.map(([id, n]) => [id, installedIds.includes(id) ? n : `${n} (not found)`])];
    fill(agentPick, opts.map(([v, t]) => el('option', { value: v }, t)));
    agentPick.value = prev;
  }
  const prevTarget = mcpAddForm.target.value;
  fill(mcpAddForm.target, el('option', { value: '' }, 'All AIs (global)'), catalogIds.map(([id, n]) => el('option', { value: id }, n)));
  mcpAddForm.target.value = prevTarget;
  for (const f of mcpAddForm.fields) f.disabled = !editable;

  const q = mcpFilter.q.trim().toLowerCase();
  const mcpItems = collectManagedItems('mcp', mcpFilter.agent).filter((it) => {
    if (mcpFilter.status === 'disabled' && (it.enabled || it.scope === 'policy')) return false;
    if (mcpFilter.status && mcpFilter.status !== 'disabled' && it.status !== mcpFilter.status) return false;
    if (mcpFilter.transport && (it.transport || '') !== mcpFilter.transport) return false;
    if (q && !`${it.name} ${it.agentLabel} ${it.source} ${it.target || ''} ${it.description || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });

  fill($('#mcp-manage'), renderItemRows(mcpItems, 'mcp', editable, '#mcp-msg', true, mcpFilter.view));

  const unapproved = mcpItems.filter((it) => it.status === 'unapproved' && it.agent);
  fill($('#mcp-bulk-actions'),
    el('button', {
      class: 'btn sm', type: 'button',
      onclick: () => act(async () => {
        const r = await post('/api/mcp-wrap', { agent: mcpFilter.agent || '', wrap: true });
        return `Wrapped ${(r.results || []).length} MCP server configuration(s) with L2 stdio gateway.`;
      }, '#mcp-msg'),
    }, 'Wrap stdio via gateway'),
    el('button', {
      class: 'btn sm', type: 'button',
      onclick: () => act(async () => {
        const r = await post('/api/mcp-wrap', { agent: mcpFilter.agent || '', wrap: false });
        return `Unwrapped ${(r.results || []).length} MCP server configuration(s).`;
      }, '#mcp-msg'),
    }, 'Unwrap stdio'),
    editable && unapproved.length
      ? confirmButton(`Approve ${fmt.int(unapproved.length)} unapproved`, `Approve ${fmt.int(unapproved.length)} visible unapproved MCP servers for their respective AIs?`, () => {
        saveSettings((next) => {
          for (const it of unapproved) {
            if (!it.agent) continue;
            const list = [...new Set([...(next.agents[it.agent]?.mcp_approved || []), it.name])];
            setAgentField(next, it.agent, 'mcp_approved', list);
          }
        }, '#mcp-msg');
      })
      : null);

  renderRequestsCard('#mcp-requests-card', '#mcp-requests-list', 'mcp', s);
  $('#mcp-note').textContent = s.link
    ? 'Linked to an AgentTame Hub: governance approvals and blocks come from your organization, while local On/Off switches and Remove still control your own agent files.'
    : editable
      ? `Governance approvals and blocks are saved in ${s.settings_path}. Local On/Off switches and Remove edit your own agent config files (with .tame-backup).`
      : `Governance policy is managed by your administrator in ${s.settings_path}. You can still toggle local On/Off switches in your own files.`;
  renderManageKpis();
}

function renderManageSkills(force = false) {
  const s = status;
  if (!s) return;
  const editable = Boolean(s.settings_editable) && !s.link;
  const catalogIds = Object.entries(s.catalog || {})
    .sort(([, a], [, b]) => (a.name || '').localeCompare(b.name || ''))
    .map(([id, spec]) => [id, spec.name || id]);
  const installedIds = [...new Set((s.agents || []).map((a) => a.agent))];

  const filtersBox = $('#skills-filters');
  if (filtersBox && !filtersBox.firstChild) {
    const agentPick = el('select', {
      class: 'input', id: 'skills-agent-filter', 'aria-label': 'Filter skills by AI agent',
      onchange: (e) => { skillsFilter.agent = e.target.value; renderManageSkills(true); },
    });
    const statusPick = el('select', {
      class: 'input', 'aria-label': 'Filter skills by status',
      onchange: (e) => { skillsFilter.status = e.target.value; renderManageSkills(true); },
    }, [
      ['', 'All statuses'],
      ['approved', 'Approved'],
      ['monitored', 'Monitored'],
      ['blocked', 'Blocked'],
      ['unreviewed', 'Unreviewed'],
      ['flagged', 'Flagged by scanner'],
      ['disabled', 'Disabled locally'],
    ].map(([v, t]) => el('option', { value: v }, t)));
    const scopePick = el('select', {
      class: 'input', 'aria-label': 'Filter by skill scope',
      onchange: (e) => { skillsFilter.scope = e.target.value; renderManageSkills(true); },
    }, [['all', 'All scopes'], ['addon', 'User & plugins only'], ['builtin', 'Built-in only']]
      .map(([v, t]) => el('option', { value: v }, t)));
    const search = el('input', {
      class: 'input', type: 'search', placeholder: 'Search skills, descriptions, paths', 'aria-label': 'Search skills',
      value: skillsFilter.q,
      oninput: (e) => { skillsFilter.q = e.target.value; renderManageSkills(true); },
    });
    const viewPick = viewModeSwitch(skillsFilter.view, (v) => { skillsFilter.view = v; renderManageSkills(true); }, 'Skills view');
    fill(filtersBox, agentPick, statusPick, scopePick, search, viewPick);
    fill($('#skill-add-form'), skillAddForm.form);
    $('#skills-request-open')?.addEventListener('click', () => openRequestDialog('skill', '#skills-msg'));
  }

  if (!force && !changed('manage-skills', s.agents, s.skills_registry, s.catalog, editable, Boolean(s.link), s.requests)) return;

  if ($('#skills-request-open')) $('#skills-request-open').hidden = !s.link;
  const agentPick = $('#skills-agent-filter');
  if (agentPick) {
    const prev = skillsFilter.agent;
    const opts = [['', 'All AIs'], ...catalogIds.map(([id, n]) => [id, installedIds.includes(id) ? n : `${n} (not found)`])];
    fill(agentPick, opts.map(([v, t]) => el('option', { value: v }, t)));
    agentPick.value = prev;
  }
  const prevTarget = skillAddForm.target.value;
  fill(skillAddForm.target, el('option', { value: '' }, 'All AIs (global)'), catalogIds.map(([id, n]) => el('option', { value: id }, n)));
  skillAddForm.target.value = prevTarget;
  for (const f of skillAddForm.fields) f.disabled = !editable;

  const q = skillsFilter.q.trim().toLowerCase();
  const skillItems = collectManagedItems('skill', skillsFilter.agent).filter((it) => {
    if (skillsFilter.status === 'disabled' && (it.enabled || it.scope === 'policy')) return false;
    if (skillsFilter.status === 'flagged' && !(it.poisoning || []).length) return false;
    if (skillsFilter.status && !['disabled', 'flagged'].includes(skillsFilter.status) && it.status !== skillsFilter.status) return false;
    if (skillsFilter.scope === 'addon' && it.scope === 'builtin') return false;
    if (skillsFilter.scope === 'builtin' && it.scope !== 'builtin') return false;
    if (q && !`${it.name} ${it.agentLabel} ${it.source} ${it.description || ''} ${it.scope || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });

  fill($('#skills-manage'), renderItemRows(skillItems, 'skill', editable, '#skills-msg', true, skillsFilter.view));

  const unreviewedUserSkills = skillItems.filter((it) => it.status === 'unreviewed' && it.scope !== 'builtin' && it.agent);
  fill($('#skills-bulk-actions'), editable && unreviewedUserSkills.length
    ? confirmButton(`Approve ${fmt.int(unreviewedUserSkills.length)} unreviewed`, `Approve ${fmt.int(unreviewedUserSkills.length)} visible non-builtin skills for their respective AIs?`, () => {
      saveSettings((next) => {
        for (const it of unreviewedUserSkills) {
          if (!it.agent) continue;
          const list = [...new Set([...(next.agents[it.agent]?.skills_approved || []), it.name])];
          setAgentField(next, it.agent, 'skills_approved', list);
        }
      }, '#skills-msg');
    })
    : null);

  renderRequestsCard('#skills-requests-card', '#skills-requests-list', 'skill', s);
  $('#skills-note').textContent = s.link
    ? 'Linked to an AgentTame Hub: governance approvals and blocks come from your organization, while local On/Off switches still control your own agent files.'
    : editable
      ? `Governance approvals and blocks are saved in ${s.settings_path}. Local On/Off switches and Delete edit your own skill folders directly.`
      : `Governance policy is managed by your administrator in ${s.settings_path}. You can still toggle local On/Off switches in your own files.`;

  renderTrustedSkills();
  renderManageKpis();
}

// ---------------------------------------------------------------- skills from trusted sources

/** The trusted sources' skills (`/api/skills/trusted`, loaded once this card shows) and the search over them, run here. */
const trusted = { index: null, loading: false, q: '', agent: '', source: '' };

async function loadTrusted(refresh = false) {
  if (trusted.loading) return;
  trusted.loading = true;
  $('#skill-search-msg').textContent = refresh ? 'Checking the trusted sources for new skills…' : 'Loading skills from trusted sources…';
  try {
    trusted.index = await post('/api/skills/trusted', { refresh });
    $('#skill-search-msg').textContent = trusted.index.sources.filter((src) => src.error).map((src) => `${src.name} not reached: ${src.error}`).join(' · ');
  } catch (e) {
    $('#skill-search-msg').textContent = `Trusted sources not reached: ${e.message || e}`;
  }
  trusted.loading = false;
  renderTrustedSkills();
}

/** An AI's name as the catalog has it. */
const aiLabel = (id) => status?.catalog?.[id]?.name || agentName(id);

/** Install, update or remove one trusted skill for the chosen AI, or on a linked device ask the organization for it. */
function trustedActions(k, agent, mine, linked, editable) {
  const where = '#skill-search-msg';
  const policy = itemPolicyChoice(agent, 'skill', k.name).split(':')[1];
  const flagged = (k.flags || []).length > 0;
  const install = (label) => el('button', {
    class: 'btn primary', type: 'button', disabled: k.too_big || flagged || policy === 'blocked',
    title: k.too_big ? 'More files or bytes than a skill may have (200 files, 8 MB)' : flagged ? `The skill scanner flagged it: ${k.flags.map((f) => f.detail).join('; ')}`
      : policy === 'blocked' ? 'Blocked by policy for this AI' : null,
    onclick: (e) => {
      e.target.disabled = true;
      act(async () => {
        const r = await post('/api/skills/install', { agent, source: k.source, commit: k.commit, path: k.path });
        setTimeout(refresh, 350);
        return `Installed ${r.name} for ${aiLabel(agent)}: ${fmt.int(r.files)} files in ${r.path}.`;
      }, where);
    },
  }, label);
  const remove = () => confirmButton('Remove', `Remove ${k.name} from ${aiLabel(agent)}? Its folder is deleted.`, () => act(async () => {
    const r = await post('/api/skills/remove', { agent, name: k.name });
    setTimeout(refresh, 350);
    return r.removed ? `Removed ${k.name} from ${aiLabel(agent)}.` : `${k.name} was not installed for ${aiLabel(agent)}.`;
  }, where));
  const ours = mine?.origin?.source === k.source;
  // A linked device installs only what its organization approves or monitors; it asks for the rest.
  const allowed = !linked || policy === 'approved' || policy === 'monitored';
  const out = [];
  if (ours) out.push(mine.origin.commit === k.commit || !allowed ? null : install('Update'), remove());
  else if (mine) {
    const from = mine.origin && (trusted.index?.sources || []).find((src) => src.id === mine.origin.source)?.name;
    out.push(el('span', { class: 'small muted', title: mine.source }, mine.origin ? `Installed from ${from || mine.origin.repo}` : 'Your own skill has this name'));
  }
  else if (allowed) out.push(install('Install'));
  else {
    const asked = (status.requests || []).some((q) => q.request?.kind === 'skill' && q.request.agent === agent && q.request.name === k.name && Date.now() - q.ts_ms < 864e5);
    out.push(el('button', {
      class: 'btn', type: 'button', disabled: asked, title: 'Ask your organization to approve it; an approved skill can be installed for you by its AgentTame Hub',
      onclick: (e) => {
        e.target.disabled = true;
        act(async () => {
          await post('/api/request', { kind: 'skill', agent, name: k.name, reason: `From ${k.sourceName}'s trusted catalog (${k.repo} at ${k.commit.slice(0, 7)})` });
          return `Asked your organization for ${k.name}. The answer reaches this device as your policy.`;
        }, where);
      },
    }, asked ? 'Requested' : 'Request'));
  }
  out.push(itemPolicySelect(agent, 'skill', k.name, editable, where));
  return el('div', { class: 'item-row-controls' }, out);
}

function renderTrustedSkills() {
  const s = status;
  const box = $('#skill-search-results');
  if (!s || !box) return;
  const linked = Boolean(s.link);
  const editable = Boolean(s.settings_editable) && !linked;
  // The AIs found here that keep skills in a folder tame knows.
  const ais = [...new Set((s.agents || []).map((a) => a.agent))].filter((id) => skillsDir(s.catalog?.[id]))
    .map((id) => [id, aiLabel(id)]).sort((a, b) => a[1].localeCompare(b[1]));
  if (!ais.some(([id]) => id === trusted.agent)) trusted.agent = (ais.find(([id]) => id === 'claude-code') || ais[0])?.[0] || '';

  const bar = $('#skill-search-bar');
  if (!bar.firstChild) {
    const search = el('input', {
      class: 'input', type: 'search', placeholder: 'Search trusted skills, e.g. pdf', 'aria-label': 'Search skills in trusted sources',
      oninput: (e) => { trusted.q = e.target.value; renderTrustedSkills(); },
    });
    const aiPick = el('select', { class: 'input', id: 'skill-search-ai', 'aria-label': 'AI to install for and set policy for', onchange: (e) => { trusted.agent = e.target.value; renderTrustedSkills(); } });
    const sourcePick = el('select', { class: 'input', id: 'skill-search-source', 'aria-label': 'Trusted source', onchange: (e) => { trusted.source = e.target.value; renderTrustedSkills(); } });
    fill(bar, search, el('span', { class: 'small muted' }, 'For'), aiPick, sourcePick);
    $('#skill-search-refresh').addEventListener('click', () => loadTrusted(true));
  }
  fill($('#skill-search-ai'), ais.length ? ais.map(([id, n]) => el('option', { value: id }, n)) : el('option', { value: '' }, 'No AI with a skills folder found'));
  $('#skill-search-ai').value = trusted.agent;
  const sources = trusted.index?.sources || [];
  fill($('#skill-search-source'), el('option', { value: '' }, 'All trusted sources'), sources.map((src) => el('option', { value: src.id }, `${src.name} · ${src.topic}${src.official ? '' : ' (community)'}`)));
  $('#skill-search-source').value = trusted.source;
  const vendors = sources.filter((src) => src.official).length;
  if (sources.length) $('#skill-sources').textContent = `${fmt.int(sources.length)} catalogs: ${fmt.int(vendors)} from the companies behind what they cover, ${fmt.int(sources.length - vendors)} widely used community projects (marked Community)`;

  if (!trusted.index) {
    if (!trusted.loading) loadTrusted();
    return fill(box, emptyState('Loading skills', 'Reading each trusted source at its newest commit: a few MB each.'));
  }
  const words = trusted.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const rows = sources.filter((src) => !trusted.source || src.id === trusted.source)
    .flatMap((src) => (src.skills || []).map((k) => ({ ...k, source: src.id, sourceName: src.name, repo: src.repo, commit: src.commit, topic: src.topic, official: src.official })))
    .filter((k) => words.every((w) => `${k.name} ${k.description} ${k.sourceName} ${k.topic}`.toLowerCase().includes(w)))
    .sort((a, b) => a.name.localeCompare(b.name) || a.sourceName.localeCompare(b.sourceName));
  if (!rows.length) return fill(box, emptyState('No skills match', 'Try another word, or another source.'));
  if (!trusted.agent) return fill(box, emptyState('No AI to install for', 'None of the AIs found on this device keeps skills in a folder tame knows.'));

  const mine = new Map();
  for (const a of s.agents || []) if (a.agent === trusted.agent) for (const it of a.skill_items || []) if (!mine.has(it.name)) mine.set(it.name, it);
  const shown = rows.slice(0, 100);
  fill(box, el('div', { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': 'Skills in trusted sources' },
    el('table', { class: 'tbl wide narrow' },
      el('thead', {}, el('tr', {}, ['Skill', 'Source', `For ${aiLabel(trusted.agent)}`, ''].map((h) => el('th', { scope: 'col' }, h)))),
      el('tbody', {}, shown.map((k) => {
        const m = mine.get(k.name);
        const ours = m?.origin?.source === k.source;
        return el('tr', {},
          el('td', {},
            el('span', { class: 'rule-id' }, k.name),
            el('div', { class: 'small muted clamp', title: k.description }, k.description || 'No description'),
            el('div', { class: 'item-meta' }, el('span', { class: 'tag' }, `${fmt.int(k.files)} files · ${fmt.size(k.size)}`), k.scripts ? el('span', { class: 'tag' }, 'scripts/') : null),
            (k.flags || []).length ? el('div', { class: 'small', title: k.flags.map((f) => f.detail).join('\n') }, el('span', { class: 'pill' }, statusIcon('warning', '!'), 'Flagged'), ` by the skill scanner: ${k.flags[0].detail}`) : null),
          el('td', {},
            el('div', {}, k.sourceName, ' ', el('span', { class: 'mono small muted', title: `${k.repo} at ${k.commit}, ${k.path}` }, k.commit.slice(0, 7)), k.official ? null : el('span', { class: 'tag' }, 'Community')),
            el('div', { class: 'small muted' }, k.topic),
            el('div', { class: 'small muted' }, k.license || 'No license file')),
          el('td', { class: 'nowrap' },
            itemStatusPill(itemPolicyChoice(trusted.agent, 'skill', k.name).split(':')[1] || 'unreviewed'),
            m ? el('div', { class: 'small muted' }, ours ? (m.enabled ? 'Installed from here' : 'Installed from here, switched off') : 'Installed') : null),
          el('td', { class: 'keep-bright' }, trustedActions(k, trusted.agent, m, linked, editable)));
      }))),
    rows.length > shown.length ? el('p', { class: 'note' }, `${fmt.int(rows.length - shown.length)} more: narrow the search.`) : null));
}

/** Everything about one AI on this device: its level and rule set, installs, hook, detection, rules and findings. */
function openAgent(id) {
  const s = status;
  const spec = s?.catalog?.[id];
  if (!spec) return;
  const name = spec.name || id;
  const settings = s.settings || {};
  const editable = Boolean(s.settings_editable);
  const policyEditable = editable && !s.link;
  const sets = s.rulesets || {};
  const installs = (s.agents || []).filter((a) => a.agent === id);
  const mine = settings.agents?.[id]?.homes || [];
  const theirs = (spec.homes || []).filter((h) => !mine.includes(h));
  const where = '#agent-msg';
  // Keyed by more than id: every flagged skill shares the id SKL-POISONING.
  const findings = new Map();
  for (const a of installs) for (const f of a.findings || []) findings.set(`${f.id}\n${f.title}\n${f.detail}`, f);
  const skills = installs.flatMap((a) => a.skill_items || []);
  const homes = el('textarea', { class: 'input', rows: '3', spellcheck: 'false', disabled: !editable });
  homes.value = mine.join('\n');
  const saveHomes = () => {
    const list = lines(homes.value);
    if (spec.custom && !list.length) {
      $(where).textContent = 'An AI you added needs at least one place to look. Remove it instead.';
      return;
    }
    saveSettings((next) => setAgentField(next, id, 'homes', list), where);
  };
  const hooked = installs.some((a) => a.hooked);
  const fixes = installs.flatMap((a) => fixable(spec, a));
  const hook = !spec.hook_marker
    ? [el('p', { class: 'small' }, 'No pre-tool hook exists for this AI, so nothing stops its actions before they happen: tamed watches it as described above, and OS controls limit the rest.'),
    fixes.length ? el('div', { class: 'chips' }, setupButton(id, spec, installs.find((a) => fixable(spec, a).length), true, where),
      el('span', { class: 'small muted' }, 'Puts its risky settings back to safe values')) : null,
    spec.connect ? el('p', { class: 'small muted' }, spec.connect) : null]
    : [el('div', { class: 'chips' },
      installs.length ? governancePill({ ...installs[0], hooked }) : el('span', { class: 'small muted' }, 'Not installed for your account'),
      spec.setup?.service && installs.length ? setupButton(id, spec, installs[0], !hooked, where)
        : spec.setup && installs.length ? el('button', { class: 'btn', type: 'button', onclick: () => connectHook(id, name, !hooked, where) }, hooked ? 'Disconnect' : 'Connect') : null),
    kv([
      ['Written to', spec.setup?.file ? el('span', { class: 'mono' }, spec.setup.file)
        : spec.setup?.service ? `A login item that runs tame proxy ollama; Ollama moves to ${spec.setup.upstream}` : 'Connected by hand'],
      ['Checked in', (spec.hook_files || []).length ? el('div', { class: 'mono small' }, spec.hook_files.map((f) => el('div', {}, f))) : null],
      ['By hand', spec.connect ? el('span', { class: 'small' }, spec.connect) : null],
    ])];

  const drawerState = { mcpQ: '', skillQ: '', skillScope: 'all', view: 'list' };
  const mcpBox = el('div', { id: 'agent-mcp-box' });
  const skillsBox = el('div', { id: 'agent-skills-box' });
  const mcpAdd = buildItemAddToolbar('mcp', where, id);
  const skillAdd = buildItemAddToolbar('skill', where, id);
  for (const f of [...mcpAdd.fields, ...skillAdd.fields]) f.disabled = !policyEditable;

  const drawAgentItems = () => {
    const liveEditable = Boolean(status?.settings_editable) && !status?.link;
    const mcpAll = collectManagedItems('mcp', id);
    const mcpShown = mcpAll.filter((it) => !drawerState.mcpQ || `${it.name} ${it.source}`.toLowerCase().includes(drawerState.mcpQ.toLowerCase()));
    fill(mcpBox, renderItemRows(mcpShown, 'mcp', liveEditable, where, false, drawerState.view));

    const skillsAll = collectManagedItems('skill', id);
    const skShown = skillsAll.filter((it) => {
      if (drawerState.skillScope === 'addon' && it.scope === 'builtin') return false;
      if (drawerState.skillScope === 'builtin' && it.scope !== 'builtin') return false;
      if (drawerState.skillQ && !`${it.name} ${it.source} ${it.description || ''}`.toLowerCase().includes(drawerState.skillQ.toLowerCase())) return false;
      return true;
    });
    fill(skillsBox, renderItemRows(skShown, 'skill', liveEditable, where, false, drawerState.view));
  };
  drawAgentItems();
  refreshOpenAgent = () => {
    if ($('.drawer')?.hidden || !document.body.contains(mcpBox)) {
      refreshOpenAgent = null;
      return;
    }
    drawAgentItems();
  };

  drawer.open(name,
    summaryBox(summarizeAgent(id, installs[0] || {}, spec)),
    el('p', { class: 'note', id: 'agent-msg', role: 'status', 'aria-live': 'polite' }),
    section('Governance', kv([
      ['Type', CLASSES[spec.class] || 'AI'],
      ['Policy status', statusControl(id, spec, settings, editable && !s.link, where)],
      ['Level', levelControl(id, spec, settings, editable, where)],
      ['Rule set', rulesetControl(id, spec, settings, editable, where)],
    ])),
    section(findings.size ? `Findings (${fmt.int(findings.size)})` : 'Findings',
      el('div', { class: 'toolbar' },
        el('button', { class: 'btn sm', type: 'button', onclick: () => showLogsFor(id) }, `All decisions by ${name}`),
        el('a', { class: 'btn sm', href: viewHref('settings', 'service'), onclick: () => drawer.close() }, 'Service log')),
      findings.size ? el('div', { class: 'findings' }, [...findings.values()]
        .sort((x, y) => SEVERITY_RANK[x.severity] - SEVERITY_RANK[y.severity])
        .map((f) => findingDetails(f, id, skills)))
        : el('p', { class: 'small muted' }, 'The last scan found nothing to flag.')),
    section('MCP servers',
      el('div', { class: 'toolbar' },
        el('input', {
          class: 'input', type: 'search', placeholder: 'Filter MCP servers', 'aria-label': `Filter MCP servers for ${name}`,
          oninput: (e) => { drawerState.mcpQ = e.target.value; drawAgentItems(); },
        }),
        viewModeSwitch(drawerState.view, (v) => { drawerState.view = v; drawAgentItems(); }, 'Drawer items view')),
      policyEditable ? mcpAdd.form : null,
      mcpBox),
    section('Skills',
      el('div', { class: 'toolbar' },
        el('input', {
          class: 'input', type: 'search', placeholder: 'Filter skills', 'aria-label': `Filter skills for ${name}`,
          oninput: (e) => { drawerState.skillQ = e.target.value; drawAgentItems(); },
        }),
        el('select', {
          class: 'input', 'aria-label': 'Skill scope',
          onchange: (e) => { drawerState.skillScope = e.target.value; drawAgentItems(); },
        }, [['all', 'All scopes'], ['addon', 'User & plugins'], ['builtin', 'Built-in']].map(([v, t]) => el('option', { value: v }, t)))),
      policyEditable ? skillAdd.form : null,
      skillsBox),
    section('On this device', installs.length
      ? el('div', { class: 'list' }, installs.map((a) => el('div', { class: 'li' },
        statusIcon(a.running ? 'good' : 'neutral', a.running ? '▸' : '·'),
        el('span', { class: 'mono' }, a.path),
        el('span', { class: 'small muted' }, [a.user ? `user ${a.user}` : 'all users', a.running ? 'running' : ''].filter(Boolean).join(' · ')),
        (a.channels || []).length ? el('div', { class: 'meta' }, `Takes commands from ${a.channels.map((c) => CHANNELS[c] || c).join(', ')}`) : null,
        (a.models || []).length ? el('div', { class: 'meta' }, `Models: ${modelLabels(a).join(', ')}`) : null,
        (a.mcp_servers || []).length ? el('div', { class: 'meta' }, `MCP servers: ${a.mcp_servers.join(', ')}`) : null,
        a.last_active_ms ? el('div', { class: 'meta' }, `Last used ${ago(a.last_active_ms)}`) : null)))
      : el('p', { class: 'small muted' }, 'Not found for your account.')),
    watchList(spec).length || spec.monitoring ? section('How tamed monitors it',
      spec.monitoring ? el('p', { class: 'small' }, spec.monitoring) : null,
      el('ul', { class: 'watch' }, watchList(spec).map((w) => el('li', {}, w)))) : null,
    section('Governance hook', hook),
    section('Detection',
      theirs.length ? kv([[spec.custom ? 'Looks in' : 'Catalog looks in', el('div', { class: 'mono small' }, theirs.map((h) => el('div', {}, h)))]]) : null,
      field(spec.custom ? 'Where to look' : 'Also look in, on this device', homes,
        'One per line: ~/… in each user\'s home, or an absolute path for an app installed for everyone. A trailing * matches versioned names.'),
      el('div', { class: 'toolbar' },
        el('button', { class: 'btn', type: 'button', disabled: !editable, onclick: saveHomes }, 'Save paths'),
        spec.custom && editable ? confirmButton('Remove', `Stop looking for ${name}?`, () => {
          drawer.close();
          saveSettings((next) => { delete next.agents[id]; });
        }) : null)),
    section(`Rules under ${rulesetName(sets, spec.ruleset)}`, (s.rules || []).length
      ? el('div', { class: 'rules-list' }, s.rules.map((rule) => el('div', { class: 'rule-line' },
        effectPill(ruleEffect(rule, sets[spec.ruleset])),
        el('div', {}, el('div', { class: 'rule-id' }, rule.id), el('div', { class: 'rule-desc' }, rule.title)))))
      : el('p', { class: 'small muted' }, 'The policy lists no rules.')));
}

/** One finding in the agent drawer, expandable: each signal, the skill it came from, and its decisions in the log. */
function findingDetails(f, agentId, skills) {
  const [tone, glyph] = SEVERITY[f.severity] || SEVERITY.info;
  const skill = findingSkill(f, skills);
  const signals = skill?.poisoning?.length ? skill.poisoning : (f.detail ? f.detail.split('; ').map((detail) => ({ detail })) : []);
  return el('details', { class: 'finding-more' },
    el('summary', { class: 'finding' }, statusIcon(tone, glyph), el('span', {}, f.title),
      el('span', { class: 'detail' }, `${f.severity} · ${f.id}${signals.length > 1 ? ` · ${signals.length} signals` : ''}`)),
    signals.length ? signalList(signals) : null,
    skill ? kv([
      ['Skill', skill.name],
      ['Files', skill.path ? el('span', { class: 'mono small' }, skill.path) : null],
      ['Source', [skill.source, skill.scope].filter(Boolean).join(' · ') || null],
      ['From', skill.origin?.repo ? el('span', { class: 'mono small' }, `${skill.origin.repo}${skill.origin.commit ? `@${String(skill.origin.commit).slice(0, 12)}` : ''}`) : null],
      // Who made it, as its files say (text, never a link): each row names the file that says it.
      ...(skill.about || []).map((r) => [r.label, el('span', {}, r.value, el('span', { class: 'muted small' }, ` (${r.from})`))]),
      ['Status', skill.status],
      ['About', skill.description || null],
    ]) : null,
    skill ? skillActions(skill) : null,
    el('div', { class: 'toolbar' },
      skill ? el('button', { class: 'btn sm', type: 'button', onclick: () => showLogsFor(agentId, skill.name) }, `Decisions mentioning ${skill.name}`) : null,
      el('button', { class: 'btn sm', type: 'button', onclick: () => showLogsFor(agentId) }, 'Decisions by this AI')));
}

/** A web link to a skill from a trusted source: its folder, at the commit it was installed from (as in the console). */
function sourceLink(origin) {
  const repo = origin?.repo || '';
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) return '';
  const at = /^[0-9a-f]{40}$/.test(origin.commit || '') && /^[\w./-]+$/.test(origin.path || '') && !origin.path.includes('..') ? `/tree/${origin.commit}/${origin.path}` : '';
  return `https://github.com/${repo}${at}`;
}

/** Save a flagged skill as a .zip, show its folder, or open an online checker in the browser (`tame ui` does each: the window opens no other site). */
function skillActions(skill) {
  const note = el('div', { class: 'small muted', role: 'status' });
  const run = (path, done) => async () => {
    note.textContent = 'Working…';
    try {
      note.textContent = await done(await post(path, { path: skill.path }));
    } catch (e) {
      note.textContent = `Not done: ${e.message || e}`;
    }
  };
  const check = async () => {
    const link = sourceLink(skill.origin);
    if (!link) return 'Opened the checker in your browser. It takes the skill as a .zip: use Download .zip, then upload that file there.';
    const copied = await navigator.clipboard?.writeText(link).then(() => true, () => false);
    return `Opened the checker in your browser. ${copied ? 'Copied' : 'Paste'} ${link}${copied ? ': paste it there.' : ' there.'}`;
  };
  const btn = (label, onclick) => el('button', { class: 'btn sm', type: 'button', onclick }, label);
  return el('div', {},
    el('div', { class: 'toolbar' },
      skill.path ? btn('Download .zip', run('/api/skills/zip', (r) => `Saved ${fmt.int(r.files)} files to ${r.path}.`)) : null,
      skill.path ? btn('Open folder', run('/api/skills/open', () => 'Shown in your file manager.')) : null,
      btn('Check online', run('/api/skills/check', check))),
    note);
}

/** Open the decision log filtered to one AI and, optionally, a search term. */
function showLogsFor(agentId, q = '') {
  filter = 'all';
  for (const [k, b] of Object.entries(segButtons)) b.btn.setAttribute('aria-pressed', String(k === filter));
  for (const k of Object.keys(pick)) pick[k] = '';
  pick.agent = agentId;
  query = q;
  searchBox.value = q;
  delete sigs['log-options'];
  delete sigs.table;
  drawer.close();
  location.hash = viewHref('logs');
  renderDecisions();
}

// ---------------------------------------------------------------- settings: rule sets

/** Standalone: edit this device's own rule sets (`settings.policy.rulesets`), starting from the ones in force. */
const saveRulesets = (edit) => saveSettings((next) => {
  next.policy = { ...(next.policy || {}) };
  next.policy.rulesets = JSON.parse(JSON.stringify(next.policy.rulesets || status.rulesets || {}));
  edit(next.policy.rulesets, next);
}, '#rulesets-msg');

/** Drop some of this device's own policy keys, so the policy's apply again. */
const usePolicys = (keys, where) => saveSettings((next) => {
  const own = { ...(next.policy || {}) };
  for (const k of keys) delete own[k];
  if (Object.keys(own).length) next.policy = own; else delete next.policy;
}, where);

const newRuleset = (() => {
  const name = el('input', { class: 'input', placeholder: 'New rule set name', 'aria-label': 'Name of the new rule set' });
  const base = el('select', { class: 'input', 'aria-label': 'Start the new rule set from' });
  const add = el('button', {
    class: 'btn', type: 'button',
    onclick: () => {
      const label = name.value.trim();
      const id = slugId(label);
      const sets = status?.rulesets || {};
      if (!id) $('#rulesets-msg').textContent = 'Give the new rule set a name.';
      else if (sets[id]) $('#rulesets-msg').textContent = `There is already a rule set called ${sets[id].name || id}.`;
      else {
        name.value = '';
        saveRulesets((r) => { r[id] = r[base.value]?.rules ? { name: label, rules: { ...r[base.value].rules } } : { name: label }; });
      }
    },
  }, 'Add rule set');
  return { box: el('div', { class: 'toolbar' }, name, el('span', { class: 'small muted' }, 'starting from'), base, add), base };
})();

function openRuleset(id) {
  const set = status.rulesets[id];
  const name = el('input', { class: 'input', value: set.name || '', required: true });
  const desc = el('textarea', { class: 'input', rows: '3' });
  desc.value = set.description || '';
  drawer.open(set.name || id, section('Rule set', el('form', {
    class: 'form',
    onsubmit: (e) => {
      e.preventDefault();
      drawer.close();
      saveRulesets((r) => {
        r[id].name = name.value.trim();
        if (desc.value.trim()) r[id].description = desc.value.trim(); else delete r[id].description;
      });
    },
  }, field('Name', name), field('Description', desc), kv([['Id', el('span', { class: 'mono' }, id)]]),
    el('div', { class: 'toolbar' }, el('button', { class: 'btn primary', type: 'submit' }, 'Save')))));
}

function renderRulesets() {
  const s = status;
  if (!s) return;
  const sets = s.rulesets || {};
  const settings = s.settings || {};
  const linked = Boolean(s.link);
  const editable = Boolean(s.settings_editable);
  const own = !linked && editable; // standalone, the device writes its own rule sets
  const here = new Set((s.agents || []).map((a) => a.agent));
  const used = {};
  for (const [id, spec] of Object.entries(s.catalog || {})) if (here.has(id)) (used[spec.ruleset] ||= []).push(spec.name || id);
  const mine = Boolean(settings.policy?.rulesets);
  if (!changed('rulesets', sets, s.rules, s.default_ruleset, settings.default_ruleset, linked, editable, used, mine)) return;
  const ids = Object.keys(sets);
  const def = !linked && sets[settings.default_ruleset] ? settings.default_ruleset : s.default_ruleset;
  fill(newRuleset.base, el('option', { value: '' }, 'every rule as written'), ids.map((id) => el('option', { value: id }, sets[id].name || id)));
  const note = linked ? 'Rule sets, and which AI gets which, come from your organization\'s AgentTame Hub.'
    : mine ? [`This device's own rule sets, saved in ${s.settings_path}. `, own ? confirmButton('Use the policy\'s rule sets',
      'Replace this device\'s own rule sets with the local policy\'s?', () => usePolicys(['rulesets'], '#rulesets-msg')) : null]
      : own ? 'These are the local policy\'s rule sets. Change one, or add one, and this device keeps its own copy.'
        : 'These rule sets come from the local policy. Only an administrator, or the account tamed runs as, can change them.';
  if (!ids.length) return fill($('#rulesets'), emptyState('No rule sets', 'Every rule applies with its own effect, to every AI.'), own ? newRuleset.box : null, el('p', { class: 'note' }, note));
  let deviceDefault = null;
  if (!linked) {
    const select = el('select', {
      class: 'input', 'aria-label': 'Default rule set on this device', disabled: !editable,
      onchange: (e) => saveSettings((next) => { if (e.target.value) next.default_ruleset = e.target.value; else delete next.default_ruleset; }, '#rulesets-msg'),
    }, el('option', { value: '' }, `Policy default (${rulesetName(sets, s.default_ruleset)})`),
      ids.map((id) => el('option', { value: id }, sets[id].name || id)));
    select.value = sets[settings.default_ruleset] ? settings.default_ruleset : '';
    deviceDefault = el('div', { class: 'level-row' }, el('span', { class: 'rule-id' }, 'Default rule set'), select,
      el('span', { class: 'small muted' }, 'for every AI on this device without its own'));
  }
  fill($('#rulesets'),
    deviceDefault,
    el('div', { class: 'sets' }, ids.map((id) => el('div', { class: 'set' },
      el('div', { class: 'set-head' }, el('span', { class: 'rule-id' }, sets[id].name || id),
        id === def ? el('span', { class: 'tag' }, 'default') : null),
      sets[id].description ? el('p', { class: 'small muted' }, sets[id].description) : null,
      el('p', { class: 'small' }, used[id]?.length ? `Used here by ${used[id].join(', ')}` : 'No AI here uses it'),
      own ? el('div', { class: 'toolbar' }, el('button', { class: 'btn', type: 'button', onclick: () => openRuleset(id) }, 'Edit'),
        confirmButton('Delete', `Delete ${sets[id].name || id}? AIs that use it get the default rule set.`, () => saveRulesets((r, next) => {
          delete r[id];
          if (next.default_ruleset === id) delete next.default_ruleset;
          for (const aid of Object.keys(next.agents)) if (next.agents[aid].ruleset === id) setAgentField(next, aid, 'ruleset', '');
        }))) : null))),
    own ? newRuleset.box : null,
    (s.rules || []).length ? rulesMatrix(s.rules, sets, def, own ? (id, rule, effect) => saveRulesets((r) => setRuleEffect(r[id], rule, effect)) : null) : null,
    el('p', { class: 'note' }, note));
}

/** Protected paths and approved MCP servers: this device's own while standalone, its organization's once linked. */
function renderProtects() {
  const s = status;
  if (!s) return;
  const linked = Boolean(s.link);
  const editable = Boolean(s.settings_editable) && !linked;
  const paths = s.sensitive_path_prefixes || [];
  const registry = s.mcp_registry || {};
  const own = s.settings?.policy || {};
  const mine = Boolean(own.sensitive_path_prefixes || own.mcp_registry);
  if (!changed('protects', paths, Object.keys(registry), editable, linked, mine)) return;
  const list = (items) => (items.length ? el('div', { class: 'mono small' }, items.map((i) => el('div', {}, i))) : 'None');
  if (!editable) {
    return fill($('#protects'), kv([['Protected paths', list(paths)], ['Approved MCP servers', list(Object.keys(registry))]]),
      el('p', { class: 'note' }, linked ? 'These come from your organization\'s AgentTame Hub.' : 'Only an administrator, or the account tamed runs as, can change them.'));
  }
  const pathsBox = el('textarea', { class: 'input', rows: '7', spellcheck: 'false' });
  pathsBox.value = paths.join('\n');
  const approvedNames = Object.entries(registry).filter(([, v]) => v?.status !== 'blocked').map(([k]) => k);
  const serversBox = el('textarea', { class: 'input', rows: '7', spellcheck: 'false' });
  serversBox.value = approvedNames.join('\n');
  fill($('#protects'), el('form', {
    class: 'form',
    onsubmit: (e) => {
      e.preventDefault();
      const prefixes = lines(pathsBox.value);
      const names = lines(serversBox.value);
      saveSettings((next) => {
        next.policy = { ...(next.policy || {}), sensitive_path_prefixes: prefixes };
        const blocked = Object.entries(registry).filter(([k, v]) => v?.status === 'blocked' && !names.includes(k));
        next.policy.mcp_registry = Object.fromEntries([
          ...names.map((n) => [n, registry[n]?.status === 'blocked' ? { sha256: registry[n]?.sha256 || '' } : (registry[n] || { sha256: '' })]),
          ...blocked,
        ]);
      }, '#protects-msg');
    },
  },
    el('div', { class: 'form-row' },
      field('Protected paths (WS-CRED-01)', pathsBox, 'One per line. No AI may read or touch a path that starts with one of these; ~/ is each user\'s home.'),
      field('Approved MCP servers (WS-MCP-02)', serversBox, 'One server name per line. Calls to any other MCP server are blocked.')),
    el('div', { class: 'toolbar' }, el('button', { class: 'btn', type: 'submit' }, 'Save'),
      mine ? confirmButton('Use the policy\'s lists', 'Replace this device\'s own protected paths and MCP servers with the local policy\'s?',
        () => usePolicys(['sensitive_path_prefixes', 'mcp_registry'], '#protects-msg')) : null)),
    el('p', { class: 'note' }, mine ? `This device's own lists, saved in ${s.settings_path}.` : 'The local policy\'s lists. Saving keeps this device\'s own copy.'));
}

function renderExceptions() {
  const s = status;
  if (!s) return;
  const list = s.settings?.exceptions || [];
  const linked = Boolean(s.link);
  const own = !linked || Boolean(s.self_managed); // linked, its own count while its AgentTame Hub lets it decide
  const editable = Boolean(s.settings_editable) && own;
  if (!changed('exceptions', list, linked, own, editable)) return;
  fill($('#exceptions'),
    exceptionList(list, (i) => saveSettings((next) => {
      next.exceptions = (next.exceptions || []).filter((_, j) => j !== i);
      if (!next.exceptions.length) delete next.exceptions;
    }, '#exceptions-msg'), editable),
    !linked ? null : el('p', { class: 'note' }, own
      ? 'Your organization lets this device decide for itself: these apply along with its organization\'s exceptions.'
      : 'While linked, this device runs only its organization\'s exceptions; these wait until it unlinks or its AgentTame Hub lets it decide.'));
}

// ---------------------------------------------------------------- settings: advanced

const advancedForm = (() => {
  const every = el('input', { class: 'input', type: 'number', min: '1', step: '1', placeholder: '300' });
  const days = el('input', { class: 'input', type: 'number', min: '1', step: '1', placeholder: '30' });
  const homes = el('textarea', { class: 'input', rows: '3', spellcheck: 'false', placeholder: 'Every home folder on this device' });
  const chat = el('select', { class: 'input' }, el('option', { value: '' }, 'Not kept: model and time only'), el('option', { value: 'on' }, 'Kept: prompts and answers'));
  const privacy = el('select', { class: 'input' },
    el('option', { value: 'L0' }, 'L0 — Metadata only (no arguments or paths)'),
    el('option', { value: 'L1' }, 'L1 — Redact secrets & PII (recommended)'),
    el('option', { value: 'L2' }, 'L2 — Full audited text'));
  const paused = el('select', { class: 'input' },
    el('option', { value: '' }, 'Uploading to AgentTame Hub when linked'),
    el('option', { value: 'on' }, 'Paused (local decision log only)'));
  const save = el('button', { class: 'btn', type: 'submit' }, 'Save');
  const form = el('form', {
    class: 'form',
    onsubmit: (e) => {
      e.preventDefault();
      const secs = Number(every.value);
      const keep = Number(days.value);
      if ((every.value && (!Number.isInteger(secs) || secs < 1)) || (days.value && (!Number.isInteger(keep) || keep < 1))) {
        $('#advanced-msg').textContent = 'The scan interval and the days to keep are whole numbers, 1 or more.';
        return;
      }
      const list = lines(homes.value);
      saveSettings((next) => {
        if (!managed('scan_seconds')) { if (secs) next.scan_seconds = secs; else delete next.scan_seconds; }
        if (!managed('history_days')) { if (keep) next.history_days = keep; else delete next.history_days; }
        if (list.length) next.scan_homes = list; else delete next.scan_homes;
        if (!managed('record_chat_text')) { if (chat.value) next.record_chat_text = true; else delete next.record_chat_text; }
        if (privacy.value) next.privacy_level = privacy.value; else delete next.privacy_level;
        if (paused.value === 'on') next.telemetry_paused = true; else delete next.telemetry_paused;
      }, '#advanced-msg');
    },
  },
    field('Look for AI every (seconds)', every, 'Empty: every 300 seconds. Saving settings and Rescan now look at once.'),
    field('Keep decisions for (days)', days, 'How long the decision log on this device keeps decisions for reports. Empty: 30 days.'),
    field('Home folders to scan', homes, 'One per line. Empty: every home folder on this device.'),
    field('Prompt and answer text', chat, 'The full text of each prompt and answer in the decision log, and in the AgentTame Hub while linked: Ollama (with its thinking) and Claude Code and Cursor (answers need tame setup run again). Not kept, only the model and time are.'),
    field('Evidence privacy level', privacy, 'L0: metadata only. L1 (default): redact secrets & PII before recording/uploading. L2: full text for authorized audits.'),
    field('AgentTame Hub telemetry uplink', paused, 'Pause uploading new telemetry records while continuing full local enforcement.'),
    el('div', { class: 'toolbar' },
      save,
      el('button', {
        class: 'btn', type: 'button',
        onclick: async () => {
          try {
            const pv = await get('/api/telemetry-preview');
            drawer.open('Outgoing Telemetry Preview', [
              section('Telemetry Settings', kv([
                ['Uplink paused', pv.paused ? 'Yes (local logging only)' : 'No (active)'],
                ['Privacy redaction level', pv.privacy_level || 'L1'],
                ['Queued records in outbox', fmt.int(pv.pending_count)],
                ['Skill files', 'Sent as they are, unredacted, only when an AgentTame Hub administrator asks for a flagged skill folder this device reported'],
              ])),
              section('Sample sanitized records', el('pre', { class: 'code' }, JSON.stringify(pv.sample || [], null, 2))),
            ]);
          } catch (ex) {
            $('#advanced-msg').textContent = `Could not preview telemetry: ${ex.message || ex}`;
          }
        },
      }, 'Preview telemetry'),
      el('button', {
        class: 'btn', type: 'button',
        onclick: async (e) => {
          const btn = e.currentTarget;
          const orig = btn.textContent;
          const msg = $('#advanced-msg');
          btn.disabled = true;
          btn.textContent = 'Collecting…';
          if (msg) msg.textContent = 'Collecting DLP-redacted diagnostics…';
          try {
            const r = await post('/api/diagnostics', {});
            if (msg) {
              fill(msg,
                `Saved DLP-redacted diagnostics (${fmt.int(r.decisions)} decisions, ${fmt.int(r.agents)} agents, ${fmt.size(r.bytes)}) to `,
                el('span', { class: 'mono' }, r.path),
                ' ',
                el('button', {
                  class: 'btn sm', type: 'button',
                  onclick: () => post('/api/export/open', { path: r.path }).catch((ex) => { msg.textContent = `Could not open file: ${ex.message || ex}`; }),
                }, 'Open File'),
                ' ',
                el('button', {
                  class: 'btn sm', type: 'button',
                  onclick: () => post('/api/export/reveal', { path: r.path }).catch((ex) => { msg.textContent = `Could not reveal file: ${ex.message || ex}`; }),
                }, revealLabel));
            }
          } catch (ex) {
            if (msg) msg.textContent = `Diagnostics failed: ${ex.message || ex}`;
          } finally {
            btn.textContent = orig;
            btn.disabled = false;
          }
        },
      }, 'Download Redacted Diagnostics')));
  return { form, every, days, homes, chat, privacy, paused, fields: [every, days, homes, chat, privacy, paused, save] };
})();

function renderAdvanced() {
  const s = status;
  if (!s) return;
  const settings = s.settings || {};
  const editable = Boolean(s.settings_editable);
  const force = s.settings_in_force || settings;
  if (changed('advanced-form', settings.scan_seconds, settings.history_days, settings.scan_homes, settings.record_chat_text, settings.privacy_level, settings.telemetry_paused, editable, s.managed, force.scan_seconds, force.history_days, force.record_chat_text)) {
    advancedForm.chat.value = (managed('record_chat_text') ? force : settings).record_chat_text ? 'on' : '';
    advancedForm.every.value = (managed('scan_seconds') ? force : settings).scan_seconds || '';
    advancedForm.days.value = (managed('history_days') ? force : settings).history_days || '';
    advancedForm.homes.value = (settings.scan_homes || []).join('\n');
    advancedForm.privacy.value = settings.privacy_level || 'L1';
    advancedForm.paused.value = settings.telemetry_paused ? 'on' : '';
    for (const f of advancedForm.fields) f.disabled = !editable;
    advancedForm.every.disabled ||= managed('scan_seconds');
    advancedForm.days.disabled ||= managed('history_days');
    advancedForm.chat.disabled ||= managed('record_chat_text');
    if (!$('#advanced-form').firstChild) fill($('#advanced-form'), advancedForm.form);
  }
  if (!changed('advanced-info', s.version, s.mode, s.settings_path, s.link_path, s.decision_log, s.policy?.revision, s.managed, s.link?.control_center)) return;
  fill($('#advanced-info'), kv([
    ['Governance daemon', `tamed ${s.version}, ${s.mode === 'observe' ? 'observe only: it blocks nothing' : 'enforcing'}`],
    ['Mode', s.link ? `AgentTame Hub: ${s.link.control_center}` : 'Standalone: no AgentTame Hub'],
    ['Policy', s.policy?.revision ? `Signed bundle, revision ${s.policy.revision}` : s.link ? 'Local policy until the AgentTame Hub publishes one' : 'Local policy, with this device\'s own choices'],
    ['Settings file', el('span', { class: 'mono' }, s.settings_path)],
    ['Link file', el('span', { class: 'mono' }, s.link_path)],
    ['Decision log', s.decision_log ? el('span', { class: 'mono' }, s.decision_log) : null],
    ['Set by your organization', (s.managed || []).length ? s.managed.join(', ') : null],
  ]));
}

// ---------------------------------------------------------------- decisions

/** Log filters beyond decision and search: [value of a record (one or several), option label, "any" label]. */
const LOG_FIELDS = {
  agent: [(r) => r.call?.agent || '', (v) => agentName(v), 'All agents'],
  kind: [(r) => r.call?.tool?.kind || 'other', (v) => KINDS[v] || v, 'All actions'],
  mode: [(r) => (r.mode === 'observe' ? 'observe' : 'enforce'), (v) => (v === 'observe' ? 'Observe only' : 'Enforced'), 'Any mode'],
  rule: [(r) => ((r.decision?.rules || []).length ? r.decision.rules.map((x) => splitRule(x)[0]) : ['-']),
  (v) => (v === '-' ? 'No rule matched' : v), 'All rules'],
};
const pick = { agent: '', kind: '', mode: '', rule: '' };
const pickers = Object.fromEntries(Object.entries(LOG_FIELDS).map(([k, [, , any]]) => [k,
  el('select', { class: 'input', 'aria-label': any, onchange: (e) => { pick[k] = e.target.value; renderTable(); } })]));
const logRange = el('div', { class: 'seg', role: 'group', 'aria-label': 'Time range' }, RANGES
  .map(([days, label]) => el('button', {
    type: 'button', 'aria-pressed': String(days === logDays), 'data-days': String(days),
    onclick: () => {
      logDays = days;
      for (const b of logRange.children) b.setAttribute('aria-pressed', String(Number(b.dataset.days) === days));
      loadLogs();
    },
  }, label)));
const clearFilters = el('button', {
  class: 'btn', type: 'button',
  onclick: () => {
    filter = 'all'; query = ''; searchBox.value = '';
    for (const k of Object.keys(pick)) { pick[k] = ''; pickers[k].value = ''; }
    for (const [k, b] of Object.entries(segButtons)) b.btn.setAttribute('aria-pressed', String(k === filter));
    renderTable();
  },
}, 'Clear filters');

async function loadLogs() {
  logsAt = Date.now();
  try {
    const r = await post('/api/history', { days: logDays });
    logs = r.records || [];
    logsError = '';
  } catch (e) {
    logsError = e.message || String(e);
  }
  renderDecisions();
}

const matches = (r, k) => !pick[k] || [].concat(LOG_FIELDS[k][0](r)).includes(pick[k]);

function renderDecisions() {
  const s = status;
  const filters = $('#filters');
  if (!s || !s.decisions_visible || !logs) {
    fill(filters);
    delete sigs.table;
    fill($('#decisions'), !s
      ? emptyState('Waiting for the governance daemon', 'Decisions appear once tamed answers.')
      : !s.decisions_visible ? emptyState('Decision history is hidden on this system',
        'This operating system does not yet attribute callers to a user account, so per-user history cannot be shown safely.')
        : emptyState(logsError ? 'Could not load the decision log' : 'Loading the decision log…', logsError));
    return;
  }
  const timelineToggle = el('button', {
    class: 'btn', type: 'button',
    onclick: () => {
      sessionGrouped = !sessionGrouped;
      timelineToggle.textContent = sessionGrouped ? 'Flat timeline' : 'Group by session';
      delete sigs.table;
      renderTable();
    },
  }, 'Group by session');
  if (!filters.firstChild) fill(filters, logRange, segGroup, ...Object.values(pickers), searchBox, timelineToggle, clearFilters);
  if (changed('log-options', logs.length, logs[0]?.ts_ms)) {
    for (const [k, [get, label, any]] of Object.entries(LOG_FIELDS)) {
      const values = [...new Set(logs.flatMap((r) => [].concat(get(r))))].sort();
      if (pick[k] && !values.includes(pick[k])) values.push(pick[k]);
      fill(pickers[k], el('option', { value: '' }, any), values.map((v) => el('option', { value: v }, label(v))));
      pickers[k].value = pick[k];
    }
  }
  const counts = { all: 0, deny: 0, ask: 0, allow: 0 };
  for (const r of logs) {
    counts.all += 1;
    counts[r.decision?.effect] = (counts[r.decision?.effect] || 0) + 1;
  }
  for (const [k, b] of Object.entries(segButtons)) b.count.textContent = fmt.int(counts[k] || 0);
  renderTable();
}

function renderTable() {
  const s = status;
  if (!s || !s.decisions_visible || !logs) return;
  const all = logs;
  if (!changed('table', all.length, all[0]?.ts_ms, filter, query, pick, prefs.rows)) return;
  const q = query.trim().toLowerCase();
  const rows = all.filter((r) => (filter === 'all' || r.decision?.effect === filter)
    && Object.keys(pick).every((k) => matches(r, k))
    && (!q || JSON.stringify([r.call, r.decision]).toLowerCase().includes(q)));
  const shown = Math.min(rows.length, prefs.rows);
  $('#logs-note').textContent = logsError ? `Could not refresh the decision log: ${logsError}`
    : `Showing ${fmt.int(shown)} of ${fmt.int(rows.length)} matching (${fmt.int(all.length)} in range).`
    + (rows.length > shown ? ' Narrow the filters, or raise Rows in tables in Settings, to see more.' : '');
  const box = $('#decisions');
  if (!all.length) return fill(box, emptyState('No AI tool calls in this range', 'When a coding agent on this account runs a tool, its decision appears here.'));
  if (!rows.length) return fill(box, emptyState('Nothing matches', 'Try other filters or another search term.'));
  const ordered = sessionGrouped
    ? [...rows].sort((a, b) => (a.call?.session || '').localeCompare(b.call?.session || '') || (b.ts_ms - a.ts_ms))
    : rows;
  const table = el('table', { class: 'tbl wide narrow' },
    el('thead', {}, el('tr', {}, ['Time', 'Agent', 'Detail', 'Risk', 'Decision', 'Rule'].map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, ordered.slice(0, prefs.rows).map((r) => {
      const a = actionOf(r.call);
      const effect = r.decision?.effect;
      const mon = r.call?.monitor;
      const sessTag = sessionGrouped && r.call?.session ? el('div', { class: 'second mono' }, `session ${String(r.call.session).slice(0, 14)}`) : null;
      return clickableRow([
        el('td', { class: 'time' }, clock(r.ts_ms), sessTag),
        el('td', { class: 'agentcol' }, el('div', { class: 'nowrap' }, agentName(r.call?.agent)), el('div', { class: 'second' }, [a.kind, a.origin].filter(Boolean).join(' · '))),
        el('td', { class: 'detail mono', title: a.detail }, r.call?.canonical && r.call.canonical !== a.detail ? r.call.canonical : (a.detail || '—')),
        el('td', { class: 'nowrap' }, mon ? riskBadge(mon.score) : el('span', { class: 'muted' }, '—')),
        el('td', {}, decisionCell(effect, r.mode, r.call)),
        el('td', { class: 'rule' }, ruleCell(r.decision?.rules)),
      ], () => openDetail(r), `${actionLabel(effect, r.mode, r.call)} (suggestion: ${SUGGESTIONS[effect]?.label || 'Decision'}): ${a.kind} ${a.detail}`);
    })));
  fill(box, el('div', { class: 'table-wrap' }, table));
}

/** "Make request": ask the organization to approve MCP server `server` for AI `agent` (tamed checks it and sends it to the AgentTame Hub). */
function requestSection(agent, server) {
  const asked = (status.requests || []).find((q) => q.request?.kind === 'mcp' && q.request.agent === agent && q.request.name === server && Date.now() - q.ts_ms < 864e5);
  const reason = el('input', { class: 'input', placeholder: 'Why do you need it? (optional)', maxlength: 500, size: 36, 'aria-label': 'Why you need this MCP server', disabled: Boolean(asked) });
  const msg = el('p', { class: 'note', role: 'status', 'aria-live': 'polite' }, asked ? `You asked for this ${ago(asked.ts_ms)}. It is waiting for your administrator.` : '');
  const button = el('button', { class: 'btn primary', type: 'button', disabled: Boolean(asked) }, 'Make request');
  button.addEventListener('click', async () => {
    button.disabled = reason.disabled = true;
    msg.textContent = 'Sending…';
    try {
      await post('/api/request', { kind: 'mcp', agent, name: server, reason: reason.value });
      msg.textContent = 'Requested. Your administrator sees it in their AgentTame Hub; the answer reaches this device as your policy.';
      refresh();
    } catch (e) {
      msg.textContent = `Not requested: ${e.message || e}`;
      button.disabled = reason.disabled = false;
    }
  });
  return section('Ask your organization',
    el('p', { class: 'small muted' }, `${agentName(agent)} called MCP server ${server}, which is not approved. Ask your administrator to approve it.`),
    el('div', { class: 'toolbar' }, reason, button), msg);
}

function openDetail(r) {
  const call = r.call || {};
  const a = actionOf(call);
  const effect = r.decision?.effect;
  const rules = r.decision?.rules || [];
  const pool = (status?.agents || []).filter((x) => !call.agent || x.agent === call.agent);
  const skillName = detectSkillInCall(r);
  const skillDescription = skillName
    ? pool.flatMap((x) => x.skill_items || []).find((s) => s.name === skillName && s.description)?.description || ''
    : '';
  const mcpItem = call.tool?.kind === 'mcp' && call.tool?.server
    ? pool.flatMap((x) => x.mcp_items || []).find((m) => m.name === call.tool.server && (m.target || m.description))
    : null;
  const sections = [
    summaryBox(summarizeRecord(r, {
      agentLabel: agentName(call.agent),
      skillDescription,
      mcpSummary: mcpItem ? summarizeMcp(mcpItem).headline : '',
    })),
    section('Decision',
      kv([
        ['Policy decided', suggestionPill(effect)],
        ['What happened', actionPill(effect, r.mode, call)],
      ]),
      isAppHistory(call) ? el('p', { class: 'small muted' },
        'This chat came from Ollama\'s local history while the desktop app was not routed through tame proxy ollama, so tamed read it after it finished and could not block it in real time. '
        + 'Connect (or reconnect) Ollama in Settings so desktop app chats and Ollama CLI/API prompts go through tame proxy ollama and are blocked when enforced.') : null,
      rules.length
        ? rules.map((rule) => {
          const [id, desc] = splitRule(rule);
          return el('div', {}, el('div', { class: 'rule-id' }, id), el('div', { class: 'rule-desc' }, desc));
        })
        : el('p', { class: 'small muted' }, 'No rule matched. The agent\'s own permission prompt still applies.'),
      r.decision?.ruleset ? el('p', { class: 'small muted' }, `Rule set: ${rulesetName(status?.rulesets, r.decision.ruleset)}`) : null,
      waivedNote(r.decision)),
  ];
  const score = scoreBreakdown(call);
  if (score) sections.push(section('Why this score', score));
  // Standalone devices keep their own exceptions; a linked one runs its organization's, and its own too once its
  // AgentTame Hub lets it decide for itself (self_managed, see tame::Exception).
  const unavailable = status?.link && !status.self_managed ? 'This device follows your organization\'s policy, so exceptions are added in its AgentTame Hub.'
    : !status?.settings_editable ? 'Only an administrator can add exceptions on this device.' : null;
  if (status?.decisions_visible) {
    sections.push(exceptionSection(call, r.decision, async (ex) => {
      const next = JSON.parse(JSON.stringify(status.settings || {}));
      next.exceptions = withException(next.exceptions, ex);
      await post('/api/settings', { settings: next });
      refresh();
      return 'Saved. It applies from the next tool call; see or remove it under Settings › Rule Sets.';
    }, unavailable));
  }
  // A linked device cannot add its own exceptions, but the person can ask their organization to approve the MCP server.
  const server = status?.link && call.tool?.kind === 'mcp' && rules.some((rule) => splitRule(rule)[0] === 'WS-MCP-02') ? call.tool.server : '';
  if (server) sections.push(requestSection(call.agent, server));
  if (status?.decisions_visible && (effect === 'deny' || effect === 'ask') && !rules.some((rule) => FIXED_RULES.includes(splitRule(rule)[0]))) {
    const undoMsg = el('p', { class: 'note', role: 'status', 'aria-live': 'polite' });
    sections.push(section('One-Approval Undo',
      el('p', { class: 'small muted' }, 'False positive? Grant a single 5-minute allow-once override so the agent can retry this exact tool call.'),
      el('div', { class: 'toolbar' },
        el('button', {
          class: 'btn primary', type: 'button',
          onclick: async () => {
            try {
              const res = await post('/api/undo', { ts_ms: r.ts_ms, call });
              undoMsg.textContent = `Allowed once (grant ${res.call_hash}). Re-run the action in your agent.`;
            } catch (ex) {
              undoMsg.textContent = `Could not grant undo: ${ex.message || ex}`;
            }
          },
        }, 'Undo (Allow once)')),
      undoMsg));
  }
  sections.push(
    section('What the agent tried', kv(callFacts(call, 'On this computer', r))),
    section('Recorded', kv([
      ['Time', fullTime(r.ts_ms)],
      ['Policy revision', r.revision ? `Revision ${r.revision}` : 'Local bootstrap policy'],
      ['Mode', isAppHistory(call) ? 'After the fact (read from Ollama app history; cannot be blocked in real time)'
        : r.mode === 'observe' ? 'Observe only (logged, not enforced)' : 'Enforced'],
    ])));
  if (unavailable && (effect === 'deny' || effect === 'ask')) {
    const id = splitRule(rules[0] || '')[0];
    sections.push(section('If you need this', el('p', { class: 'small' },
      r.mode === 'observe'
        ? `These rules come from your organization's AI policy. No action was taken in Observe only mode, `
        + `but when enforced this ${effect === 'deny' ? 'block' : 'prompt'} will apply. If you need an exception, ask your administrator and quote rule ${id}.`
        : `These rules come from your organization's AI policy. If this ${effect === 'deny' ? 'block' : 'prompt'} got in the way `
        + `of legitimate work, ask your administrator for an exception and quote rule ${id}.`)));
  }
  sections.push(section('Raw record', el('pre', { class: 'code' }, JSON.stringify(r, null, 2))));
  drawer.open(`${actionLabel(effect, r.mode, call)} · ${a.kind}`, sections);
}

// ---------------------------------------------------------------- settings: enforcement, service, this app

function enforcementNote(s) {
  return s.observe_forced ? 'tamed was started with --observe, so it blocks nothing whatever this says.'
    : managed('observe') ? 'Set by your organization.'
      : !s.settings_editable ? 'Only an administrator, or the account tamed runs as, can change this.'
        : s.mode === 'observe' ? 'Every decision is recorded with what policy would do; nothing is blocked or asked.'
          : 'Policy blocks and asks for approval as each AI\'s level says.';
}

function enforcementControl(s, where) {
  const editable = Boolean(s.settings_editable) && !managed('observe') && !s.observe_forced;
  const seg = segmented('Enforcement', [['enforce', 'Enforce policy'], ['observe', 'Observe only']], s.mode,
    (m) => saveSettings((next) => { if (m === 'observe') next.observe = true; else delete next.observe; }, where));
  for (const b of seg.querySelectorAll('button')) b.disabled = !editable;
  return seg;
}

function renderEnforcement() {
  const s = status;
  if (!s || !changed('enforce', s.mode, s.observe_forced, s.settings?.observe, s.managed, s.settings_editable)) return;
  fill($('#enforce'), el('div', { class: 'level-row' }, enforcementControl(s, '#enforce-msg'),
    el('span', { class: 'small muted' }, enforcementNote(s))));
}

/** mini-Jev's switch, what it needs, how it is doing, and the categories it checks prompts against. */
function renderPromptCheck() {
  const s = status;
  if (!s) return;
  const on = Boolean(s.settings?.prompt_check);
  const pc = s.prompt_check || { state: 'off' };
  const categories = s.prompt_policy?.categories || [];
  if (!changed('prompt-check', on, pc, categories, s.settings_editable)) return;
  const toggle = el('input', {
    type: 'checkbox', role: 'switch', checked: on, disabled: !s.settings_editable, 'aria-label': 'Prompt check',
    title: s.settings_editable ? null : 'Only an administrator, or the account tamed runs as, can change this',
    onchange: (e) => saveSettings((next) => { if (e.target.checked) next.prompt_check = true; else delete next.prompt_check; }, '#prompt-check-msg'),
  });
  const state = {
    off: 'Off: prompts are not checked.',
    loading: 'Loading the model. Prompts pass unchecked until it is ready.',
    ready: 'Ready: each prompt is checked before the AI gets it.',
    failed: `Not running: ${pc.error || 'unknown error'}. Prompts pass unchecked. Switch it off and on to try again.`,
  }[pc.state] || pc.state;
  fill($('#prompt-check'),
    el('div', { class: 'level-row' }, el('label', { class: 'switch' }, toggle, el('span', { class: 'small' }, on ? 'On' : 'Off')),
      el('span', { class: 'small muted' }, state)),
    kv([
      ['Model', 'mini-Jev step 10,626 (huggingface.co/samatv256/mini-Jev), run by tamed with ONNX Runtime on the CPU'],
      ['Memory needed', 'About 0.9 GB while on; switching it off releases the model'],
      ['Time per prompt', 'About half a second; long prompts take longer (only the first 4,000 characters are checked)'],
      ['Model files', el('span', {}, 'mini-jev.onnx (about 530 MB) and tokenizer.json in ', el('span', { class: 'mono' }, pc.dir || 'the prompt-check folder'),
        '. Make them once with scripts/export_minijev_onnx.py.')],
      ['Accuracy', 'Catches clear requests for secrets, malware and disabling security; misses about half of the subtler ones. A small model: treat it as a tripwire, not a guarantee.'],
      ['Checks prompts for', categories.length ? categories.map((c) => `${c.label.replaceAll('_', ' ')}${c.allowed ? '' : ' (blocked)'}`).join(', ') : null],
    ]));
  const aiBox = $('#ai-control-opts');
  if (aiBox) {
    const mlOn = Boolean(s.settings_in_force?.ml_monitor);
    const t3On = Boolean(s.settings_in_force?.tier3_monitor);
    const hnyOn = s.settings_in_force?.honeytokens_enabled !== false;
    const mkSw = (label, checked, disabled, onChange) => el('label', { class: 'switch', style: { marginRight: '14px' } },
      el('input', { type: 'checkbox', role: 'switch', checked, disabled, onchange: onChange }),
      el('span', { class: 'small' }, label));
    fill(aiBox, el('div', { class: 'level-row', style: { marginTop: '10px', flexWrap: 'wrap', gap: '12px' } },
      mkSw('Tier-2 ML Monitor Bridge', mlOn, !s.settings_editable || managed('ml_monitor'),
        (e) => saveSettings((next) => { if (e.target.checked) next.ml_monitor = true; else delete next.ml_monitor; }, '#prompt-check-msg')),
      mkSw('Tier-3 Guardian LLM', t3On, !s.settings_editable || managed('tier3_monitor'),
        (e) => saveSettings((next) => { if (e.target.checked) next.tier3_monitor = true; else delete next.tier3_monitor; }, '#prompt-check-msg')),
      mkSw('Canary Honeytokens', hnyOn, !s.settings_editable || managed('honeytokens_enabled'),
        (e) => saveSettings((next) => { next.honeytokens_enabled = e.target.checked; }, '#prompt-check-msg'))));
  }
}

function startService() {
  return act(async () => (await post('/api/service', { action: 'start' })).note, '#service-msg');
}

/** Restart or stop the daemon in use: through its login item when it is this user's own service, else by asking tamed. */
function controlDaemon(action) {
  return act(async () => {
    const own = service?.in_use && service?.installed;
    const r = own ? await post('/api/service', { action }) : await post('/api/daemon', { action });
    return r.note;
  }, '#service-msg');
}

async function showServiceLog() {
  const box = $('#service-log');
  if (box.firstChild) return fill(box); // a second click hides it
  try {
    const r = await post('/api/service', { action: 'log' });
    fill(box, el('div', { class: 'toolbar' }, el('span', { class: 'small muted mono' }, r.path), el('span', { class: 'spacer' }),
      el('button', { class: 'btn', type: 'button', onclick: () => { fill(box); showServiceLog(); } }, 'Reload')),
      el('pre', { class: 'code' }, r.log || '(empty)'));
  } catch (e) {
    $('#service-msg').textContent = `Could not read the log: ${e.message || e}`;
  }
}

function renderService() {
  const s = status;
  if (!changed('service', service, Boolean(failure), s?.process, s?.started_ms, s?.may_control, s?.mode, s?.version)) return;
  const box = $('#service');
  if (!service) return fill(box, el('p', { class: 'small muted' }, 'Checking…'));
  const up = Boolean(s) && !failure;
  const own = service.running && service.in_use;
  const [tone, glyph, title, text] = own
    ? ['good', '✓', 'Running for you', 'Your own governance service answers your AI agents now, and starts at every login.']
    : up ? ['good', '✓', 'Running', s.may_control ? 'A governance daemon you may restart or stop answers your AI agents.'
      : 'A governance daemon installed for everyone on this device answers your AI agents; only an administrator can restart or stop it.']
      : service.installed ? ['critical', '✕', 'Installed but not answering', 'Start it again, or read its log below.']
        : ['critical', '✕', 'Not running', 'No governance daemon answers on this device: AI agents with a connected hook have shell commands, MCP tools and file changes blocked.'];
  const p = s?.process || {};
  const canControl = up && (own ? service.installed : s.may_control);
  const restart = el('button', { class: 'btn', type: 'button', onclick: () => controlDaemon('restart') }, 'Restart');
  const stop = confirmButton(own ? 'Stop and remove' : 'Stop', own
    ? 'Stop your governance service and remove it from login? Until it runs again, AI agents with a connected hook have shell commands, MCP tools and file changes blocked.'
    : 'Stop the governance daemon? This app cannot start it again: whoever started it must. Until then, AI agents with a connected hook have shell commands, MCP tools and file changes blocked.',
    () => controlDaemon('stop'));
  const start = el('button', { class: 'btn primary', type: 'button', onclick: startService }, service.installed ? 'Start again' : 'Start your own governance service');
  const showStart = service.supported && !own && !(up && !service.installed);
  fill(box,
    el('div', { class: 'state-line' }, statusIcon(tone, glyph), el('div', {}, el('strong', {}, title), el('div', { class: 'small muted' }, text))),
    up ? kv([
      ['Mode', s.mode === 'observe' ? 'Observe only: nothing is blocked' : 'Enforcing policy'],
      ['Version', `tamed ${s.version}`],
      ['Process', p.pid ? `pid ${p.pid}${s.started_ms ? ` · started ${ago(s.started_ms)}` : ''}` : null],
      ['Program', p.exe ? el('span', { class: 'mono' }, p.exe) : null],
      ['Arguments', (p.args || []).length ? el('span', { class: 'mono' }, p.args.join(' ')) : null],
      ['Folder', p.cwd ? el('span', { class: 'mono' }, p.cwd) : null],
      ['Socket', el('span', { class: 'mono' }, p.socket || service.socket)],
      ['Settings', s.settings_path ? el('span', { class: 'mono' }, s.settings_path) : null],
      ['Decision log', s.decision_log ? el('span', { class: 'mono' }, s.decision_log) : null],
    ]) : null,
    el('div', { class: 'toolbar' },
      canControl ? [restart, stop] : null,
      showStart ? start : null,
      service.installed ? el('button', { class: 'btn', type: 'button', onclick: showServiceLog }, 'Service log') : null),
    canControl && !own ? el('p', { class: 'note' }, 'Restart runs the same program with the same arguments, so a rebuilt tamed takes over.') : null,
    service.installed && !own ? el('p', { class: 'note' }, `Your own service is installed too (${service.login_item}), but ${up ? 'the daemon above answers instead' : 'it is not answering'}.`) : null,
    !service.supported ? el('p', { class: 'note' }, 'This app cannot run its own service on this system: run tamed as a service yourself.') : null);
  renderUninstallPanel();
}

async function loadUninstallPreview(force = false) {
  if (uninstallLoading || uninstalledDone) return;
  if (uninstallPreview && !force) {
    renderUninstallPanel();
    return;
  }
  uninstallLoading = true;
  uninstallError = '';
  renderUninstallPanel();
  try {
    uninstallPreview = await get('/api/uninstall/preview');
  } catch (e) {
    uninstallError = e.message || String(e);
  } finally {
    uninstallLoading = false;
    renderUninstallPanel();
  }
}

async function runUninstallFlow() {
  const isDesktop = Boolean(service?.desktop_app);
  const ok = await confirmActionModal({
    title: 'Completely uninstall AgentTame Desk?',
    warningTone: 'critical',
    warning: uninstallOpts.remove_data
      ? 'This removes ~/.agenttame including local settings, policies, canary honeytokens, and decision logs.'
      : 'AgentTame Desk services and selected integrations will be removed.',
    body: 'This action cannot be undone from inside the app.',
    detail: [
      uninstallOpts.disconnect_hooks ? 'Disconnect AI hooks & unwrap MCP servers' : null,
      uninstallOpts.restore_disabled ? 'Restore disabled skills & MCP servers' : null,
      uninstallOpts.remove_data ? `Delete ${uninstallPreview?.data_dir?.path || '~/.agenttame'}` : null,
      uninstallOpts.remove_app ? `Remove installed app & CLI binaries${isDesktop ? ' and close AgentTame Desk' : ''}` : null,
    ].filter(Boolean).join(' · '),
    confirmLabel: 'Uninstall AgentTame Desk',
    confirmClass: 'btn danger-solid',
    requireText: 'UNINSTALL',
  });
  if (!ok) return;

  const msg = $('#uninstall-msg');
  if (msg) msg.textContent = 'Uninstalling AgentTame Desk…';
  clearTimeout(timer);
  uninstalledDone = true;
  try {
    uninstallResult = await post('/api/uninstall', {
      confirm: 'UNINSTALL',
      keep_hooks: !uninstallOpts.disconnect_hooks,
      restore_disabled: uninstallOpts.restore_disabled,
      remove_data: uninstallOpts.remove_data,
      remove_app: uninstallOpts.remove_app,
      exit_app: uninstallOpts.remove_app && isDesktop,
    });
    if (msg) {
      msg.textContent = uninstallResult.exit_scheduled
        ? 'Uninstall completed. Closing AgentTame Desk…'
        : 'AgentTame Desk uninstall finished.';
    }
    renderUninstallPanel();
  } catch (e) {
    uninstalledDone = false;
    schedule();
    if (msg) msg.textContent = `Uninstall failed: ${e.message || e}`;
  }
}

function renderUninstallPanel() {
  const box = $('#uninstall-panel');
  if (!box) return;
  if (uninstallResult) {
    const steps = (uninstallResult.steps || []).map((st) => {
      const [tone, glyph] = st.status === 'error' ? ['critical', '✕']
        : st.status === 'warning' ? ['warning', '!']
          : st.status === 'skipped' ? ['neutral', '–']
            : ['good', '✓'];
      return el('div', { class: 'uninstall-item' },
        el('span', {}, statusIcon(tone, glyph), ' ', el('strong', {}, st.label || st.id)),
        el('span', { class: 'small muted' }, st.detail || st.status));
    });
    const sudoBox = uninstallResult.sudo_command
      ? el('div', { class: 'uninstall-sudo' },
        el('strong', { class: 'small' }, 'Run in Terminal to finish system-wide cleanup:'),
        el('code', {}, uninstallResult.sudo_command),
        el('button', {
          class: 'btn sm', type: 'button',
          onclick: (e) => copyTextFeedback(uninstallResult.sudo_command, e.currentTarget, '#uninstall-msg'),
        }, 'Copy'))
      : null;
    const devNote = uninstallResult.running_from_dev_build
      ? el('p', { class: 'note' }, 'Running from a repository dev build: source build files inside target/ were left untouched.')
      : null;
    fill(box, el('div', { class: 'uninstall-result' }, el('div', { class: 'uninstall-checklist' }, steps), sudoBox, devNote));
    return;
  }
  if (uninstallLoading && !uninstallPreview) {
    fill(box, el('p', { class: 'small muted' }, 'Scanning installed components…'));
    return;
  }
  if (uninstallError) {
    fill(box, el('p', { class: 'note' }, `Could not scan components: ${uninstallError}`));
    return;
  }
  const pre = uninstallPreview;
  if (!pre) {
    fill(box, el('p', { class: 'small muted' }, 'Click Refresh scan to inspect AgentTame Desk components on this device.'));
    return;
  }

  const hooksCount = (pre.connected_hooks || []).length;
  const mcpCount = (pre.wrapped_mcp || []).length;
  const disCount = (pre.disabled_items || []).length;
  const dataExists = Boolean(pre.data_dir?.exists);
  const dataLabel = dataExists
    ? `${fmt.size(pre.data_dir.size_bytes || 0)} (${fmt.int(pre.data_dir.file_count || 0)} files)`
    : 'Not present';
  const appPaths = [
    ...(pre.app_bundles || []).map((a) => a.path),
    ...(pre.cli_binaries || []).map((b) => b.path),
    ...(pre.desktop_entries || []).map((d) => d.path),
  ];

  const checklist = el('div', { class: 'uninstall-checklist' },
    el('div', { class: 'uninstall-item' },
      el('span', {}, el('strong', {}, 'AI hooks & wrapped MCP servers')),
      el('span', { class: 'mono small muted' }, `${fmt.int(hooksCount)} hook file(s), ${fmt.int(mcpCount)} wrapped MCP config(s)`)),
    el('div', { class: 'uninstall-item' },
      el('span', {}, el('strong', {}, 'Disabled skills & MCP servers')),
      el('span', { class: 'mono small muted' }, disCount ? `${fmt.int(disCount)} item(s) paused by AgentTame` : 'None')),
    el('div', { class: 'uninstall-item' },
      el('span', {}, el('strong', {}, 'Background services')),
      el('span', { class: 'mono small muted' },
        [
          pre.login_service?.installed ? 'Login service' : null,
          pre.ollama_proxy?.installed ? 'Ollama proxy' : null,
          pre.running_daemon?.user_socket_running || pre.running_daemon?.dev_socket_running ? 'Active daemon' : null,
        ].filter(Boolean).join(' · ') || 'None installed')),
    el('div', { class: 'uninstall-item' },
      el('span', {}, el('strong', {}, 'Local data folder')),
      el('span', { class: 'mono small muted' }, `${pre.data_dir?.path || '~/.agenttame'} — ${dataLabel}`)),
    el('div', { class: 'uninstall-item' },
      el('span', {}, el('strong', {}, 'Installed app & CLI binaries')),
      el('span', { class: 'mono small muted' }, appPaths.length ? `${fmt.int(appPaths.length)} installed target(s)` : 'None detected in /Applications, ~/Applications, ~/.local/bin, or /usr/local/bin')));

  const optRow = (key, label) => el('label', { class: 'uninstall-option' },
    el('input', {
      type: 'checkbox',
      checked: uninstallOpts[key],
      onchange: (e) => { uninstallOpts[key] = e.target.checked; },
    }),
    el('span', {}, label));

  const options = el('div', { class: 'uninstall-options' },
    optRow('disconnect_hooks', 'Disconnect all AI agent hooks, unwrap stdio MCP servers, and restore Ollama port 11434'),
    optRow('restore_disabled', 'Restore skills & MCP servers that AgentTame disabled'),
    optRow('remove_data', 'Delete local settings, honeytokens, and decision logs in ~/.agenttame'),
    optRow('remove_app', `Remove installed AgentTame Desk app bundle and CLI binaries${service?.desktop_app ? ' (closes this app)' : ''}`));

  const sudoNote = pre.sudo_command
    ? el('p', { class: 'note' }, 'Some system-wide files or package receipts require administrator privileges; the exact sudo command will be provided after uninstall.')
    : null;
  const devNote = pre.running_from_dev_build
    ? el('p', { class: 'note' }, 'Running from a repository dev build: only installed copies in standard folders will be removed, not workspace build files.')
    : null;

  fill(box,
    checklist,
    options,
    el('div', { class: 'toolbar' },
      el('button', { class: 'btn danger-solid', type: 'button', onclick: runUninstallFlow }, 'Uninstall AgentTame Desk')),
    sudoNote,
    devNote);
}

function renderAppPrefs() {
  if (!changed('app-prefs', prefs)) return;
  const form = prefsForm([['overview', 'Overview'], ['manage', 'Manage AI'], ['logs', 'Logs'], ['reports', 'Reports'], ['settings', 'Settings']], savePrefs);
  const currentDaemonMode = prefs.daemon_mode || 'off';
  form.appendChild(
    field('When this app closes',
      el('div', { class: 'seg', role: 'group', 'aria-label': 'When this app closes' }, [
        ['off', 'Stop governing'],
        ['on', 'Keep governing'],
      ].map(([val, label]) => el('button', {
        type: 'button',
        'aria-pressed': String(currentDaemonMode === val),
        onclick: () => savePrefs({ ...prefs, daemon_mode: val }),
      }, label))),
      'Applies when the app started the governance daemon itself. Stop governing: closing the app stops that daemon and '
        + 'disconnects the hooks the app connected, so AI tools are not blocked while it is closed. Keep governing: the daemon '
        + 'keeps going until you log out. To govern from every login, start your own governance service under Service.'),
  );
  fill($('#app-prefs'), form);
}

async function openAboutLink(target, msgSel = '#about-msg') {
  try {
    const res = await post('/api/about/open', { target });
    if ($(msgSel) && res.url) {
      $(msgSel).textContent = `Opened ${res.url}.`;
    }
  } catch (e) {
    if ($(msgSel)) $(msgSel).textContent = `Could not open link: ${e.message || e}`;
  }
}

async function checkForUpdates() {
  if (updateChecking) return;
  updateChecking = true;
  updateError = '';
  renderAbout();
  try {
    updateState = await post('/api/update/check', {});
  } catch (e) {
    updateError = e.message || String(e);
  } finally {
    updateChecking = false;
    delete sigs['about-updates'];
    renderAbout();
  }
}

window.openDeskSettings = () => {
  location.hash = viewHref('settings');
};
window.openDeskAbout = (autoCheck = false) => {
  location.hash = viewHref('settings', 'about');
  if (autoCheck) checkForUpdates();
};

function openUpdateDialog() {
  const dlg = $('#update-dialog');
  if (!dlg || !updateState) return;
  const assets = updateState.platform_assets || [];
  let selectedAsset = updateState.recommended_asset || assets[0]?.name || '';
  const statusNote = el('p', { class: 'note', role: 'status', 'aria-live': 'polite' },
    updateState.has_checksums
      ? 'Downloads only from GitHub Releases and verifies SHA-256 against SHA256SUMS.txt before opening or running the installer.'
      : 'Warning: SHA256SUMS.txt is missing in this release, so automatic install is disabled. Use View on GitHub instead.');
  const revealBtn = el('button', {
    class: 'btn', type: 'button', hidden: true,
    onclick: () => openAboutLink('reveal_update', '#about-update-msg'),
  }, revealLabel);
  const githubBtn = el('button', {
    class: 'btn', type: 'button',
    onclick: () => openAboutLink('release', '#about-update-msg'),
  }, 'View on GitHub');
  const closeBtn = el('button', {
    class: 'btn', type: 'button', value: 'close', autofocus: true,
    onclick: () => dlg.close('close'),
  }, 'Close');
  const installBtn = el('button', {
    class: 'btn primary', type: 'button',
    disabled: !assets.length || !updateState.has_checksums || updateInstalling,
    onclick: async () => {
      if (updateInstalling) return;
      updateInstalling = true;
      installBtn.disabled = true;
      closeBtn.disabled = true;
      installBtn.textContent = 'Downloading & verifying…';
      statusNote.textContent = `Downloading ${selectedAsset || 'package'} and verifying SHA-256…`;
      try {
        const res = await post('/api/update/install', { asset_name: selectedAsset });
        updateInstallResult = res;
        statusNote.textContent = res.note || `Verified and prepared ${res.asset_name}.`;
        if (res.path) revealBtn.hidden = false;
        if (res.installed) {
          installBtn.textContent = 'Installed ✓';
        } else {
          installBtn.textContent = 'Installer Opened ✓';
        }
        if ($('#about-update-msg')) $('#about-update-msg').textContent = statusNote.textContent;
      } catch (e) {
        statusNote.textContent = `Update failed: ${e.message || e}`;
        installBtn.disabled = false;
        installBtn.textContent = 'Download & Install';
      } finally {
        updateInstalling = false;
        closeBtn.disabled = false;
        delete sigs['about-updates'];
        renderAbout();
      }
    },
  }, updateState.update_available ? 'Download & Install' : 'Download & Reinstall');

  const pkgControl = assets.length
    ? (() => {
        const sel = el('select', {
          class: 'input', 'aria-label': 'Installer package',
          onchange: (e) => { selectedAsset = e.target.value; },
        }, assets.map((a) => el('option', {
          value: a.name, selected: a.name === selectedAsset,
        }, `${a.name} (${fmt.size(a.size)}) — ${a.label}`)));
        return sel;
      })()
    : el('span', { class: 'small muted' }, 'No matching installer asset found for this OS/architecture in the release.');

  dlg.onclose = () => { dlg.returnValue = ''; };
  fill(dlg,
    el('h1', { id: 'update-dialog-title' },
      updateState.update_available
        ? `Update Available: ${updateState.tag}`
        : `Review GitHub Release: ${updateState.tag}`),
    el('p', { class: 'init-lead' },
      `Current version v${updateState.current_version} → GitHub release ${updateState.tag}`
      + `${updateState.published_at ? ` · Published ${new Date(updateState.published_at).toLocaleDateString()}` : ''}`),
    el('div', { class: 'init-field' },
      el('div', { class: 'init-field-head' }, el('strong', {}, 'Package to download')),
      pkgControl),
    el('div', { class: 'init-field' },
      el('div', { class: 'init-field-head' }, el('strong', {}, updateState.title || updateState.tag)),
      el('pre', { class: 'update-notes' }, updateState.notes || 'No release notes provided.')),
    statusNote,
    el('div', { class: 'init-actions' }, githubBtn, revealBtn, closeBtn, installBtn));
  if (!dlg.open) dlg.showModal();
}

function renderAbout() {
  if (!aboutInfo && !aboutLoading) {
    aboutLoading = true;
    get('/api/about').then((info) => {
      aboutInfo = info;
      delete sigs['about-info'];
      delete sigs['about-disclaimers'];
      renderAbout();
    }).catch(() => {}).finally(() => { aboutLoading = false; });
  }
  const info = aboutInfo;
  if (info && changed('about-info', info.version, info.developer, info.email, info.license, info.repo, info.os, info.arch)) {
    const emailBtn = el('button', {
      class: 'btn sm', type: 'button',
      onclick: () => openAboutLink('email'),
    }, info.email);
    fill($('#about-info'), kv([
      ['Product', info.product || 'AgentTame Desk'],
      ['Version', `v${info.version} (${info.os} / ${info.arch})`],
      ['Developer', info.developer],
      ['Email', emailBtn],
      ['License', `${info.license_name} (${info.license})`],
      ['GitHub Repository', el('span', { class: 'mono' }, info.repo)],
    ]));
    fill($('#about-actions'),
      el('button', { class: 'btn primary', type: 'button', onclick: () => openAboutLink('github') }, 'View on GitHub'),
      el('button', { class: 'btn', type: 'button', onclick: () => openAboutLink('releases') }, 'View Releases'),
      el('button', { class: 'btn', type: 'button', onclick: () => openAboutLink('license') }, 'View License'));
  }

  if (info && changed('about-disclaimers', info.disclaimers)) {
    fill($('#about-disclaimers'), el('div', { class: 'about-disclaimers' },
      (info.disclaimers || []).map((d) => el('div', { class: 'disclaimer-item' },
        el('h3', {}, d.title),
        el('p', {}, d.body)))));
  }

  const currentVersion = info?.version || '0.1.1';
  if (changed('about-updates', currentVersion, updateChecking, updateError, updateState?.tag, updateState?.checked_ms, updateInstalling, updateInstallResult?.asset_name)) {
    let pillNode = el('span', { class: 'pill' }, statusIcon('neutral', '–'), 'Not checked yet');
    if (updateChecking) {
      pillNode = el('span', { class: 'pill' }, statusIcon('info', '…'), 'Checking GitHub Releases…');
    } else if (updateError) {
      pillNode = el('span', { class: 'pill' }, statusIcon('critical', '✕'), 'Check failed');
    } else if (updateState) {
      pillNode = updateState.update_available
        ? el('span', { class: 'pill' }, statusIcon('warning', '!'), `Update available: ${updateState.tag}`)
        : el('span', { class: 'pill' }, statusIcon('good', '✓'), `Up to date (${updateState.tag})`);
    }
    const rows = [
      ['Installed version', `v${currentVersion}`],
      ['Update status', pillNode],
    ];
    if (updateState) {
      rows.push(['Latest GitHub release', `${updateState.tag}${updateState.published_at ? ` (${new Date(updateState.published_at).toLocaleDateString()})` : ''}`]);
      rows.push(['Last checked', ago(updateState.checked_ms)]);
      if (updateState.recommended_asset) {
        rows.push(['Recommended package', el('span', { class: 'mono' }, updateState.recommended_asset)]);
      }
    }
    fill($('#about-update-status'), kv(rows));

    const checkBtn = el('button', {
      class: updateState?.update_available ? 'btn' : 'btn primary', type: 'button', disabled: updateChecking,
      onclick: checkForUpdates,
    }, updateChecking ? 'Checking…' : 'Check for updates');
    const reviewBtn = updateState ? el('button', {
      class: updateState.update_available ? 'btn primary' : 'btn', type: 'button',
      onclick: openUpdateDialog,
    }, updateState.update_available ? 'Review & Install Update…' : 'Review Latest Release…') : null;
    const ghReleaseBtn = el('button', {
      class: 'btn', type: 'button',
      onclick: () => openAboutLink(updateState ? 'release' : 'releases', '#about-update-msg'),
    }, 'View on GitHub');
    fill($('#about-update-actions'), checkBtn, reviewBtn, ghReleaseBtn);

    if ($('#about-update-msg')) {
      if (updateError) $('#about-update-msg').textContent = `Could not check GitHub Releases: ${updateError}`;
      else if (updateInstallResult?.note) $('#about-update-msg').textContent = updateInstallResult.note;
    }
  }
}

async function savePrefs(next) {
  applyPrefs(next);
  settingsViews?.sync();
  schedule();
  for (const k of Object.keys(sigs)) delete sigs[k]; // times and rows show differently now
  render();
  try {
    applyPrefs((await post('/api/prefs', { prefs: next })).prefs);
    settingsViews?.sync();
    $('#app-msg').textContent = 'Saved for your account.';
  } catch (e) {
    $('#app-msg').textContent = `Not saved: ${e.message || e}`;
  }
}

const connectAll = confirmButton('Connect all', 'Connect the governance hook in every installed AI that tame connects by itself (those not set to Monitor)?',
  () => act(async () => {
    const results = (await post('/api/setup', { all: true, connect: true })).results || [];
    await markGovernanceOn().catch(() => { });
    if (!results.length) return 'Nothing to connect: every AI tame connects by itself is connected, set to Monitor, or not installed.';
    return results.map((r) => `${r.name || r.agent}: ${r.ok ? r.note || (r.changed ? 'connected' : 'already connected') : r.error}`).join(' · ');
  }));

/** Connect (on) or remove (off) the hook in every AI tame connects by itself; the saved preference keeps the app from re-connecting at launch. */
function setGovernance(on) {
  return act(async () => {
    const results = (await post('/api/setup', { all: true, connect: on })).results || [];
    applyPrefs((await post('/api/prefs', { prefs: { ...prefs, governance: on ? 'on' : 'off' } })).prefs);
    const failed = results.filter((r) => !r.ok).map((r) => `${r.name || r.agent}: ${r.error}`);
    if (failed.length) return `Not everything changed: ${failed.join(' · ')}`;
    return on ? 'Governance is on. Restart any AI that is running.' : 'Governance is off: hooks removed. Restart any AI that is running.';
  }, '#gov-msg');
}

/** The AIs whose hook tame writes by itself in this user's own files (not Ollama's proxy, nor AIs to connect by hand), how
 * many are connected, and whether governance is off: some of them need their hook and none has it. The Overview's
 * switch and the header's state both read this, so they never disagree. */
function hookState(s) {
  const own = (s?.agents || []).filter((a) => s.catalog?.[a.agent]?.setup?.file);
  const hooked = own.filter((a) => a.hooked).length;
  const needed = own.filter((a) => a.mode !== 'monitor' && a.enabled !== false).length;
  return { own, hooked, off: needed > 0 && hooked === 0 };
}

/** What closing the desktop app does to governance (see agenttame-desk's exit), or null outside the desktop app. */
function closeBehavior(s) {
  if (!service?.desktop_app) return null;
  if (!service.in_use) return ['good', '✓', 'Keeps running: the daemon in use runs on its own, not with this app.'];
  if (service.installed) return ['good', '✓', 'Keeps running: your governance service starts at every login.'];
  if (prefs.daemon_mode === 'on') return ['good', '✓', 'Keeps running in the background until you log out.'];
  return ['warning', '!', `Stops: the app disconnects the hooks it connected and stops its daemon${s.link ? ', and evidence waits until it opens again' : ''}.`];
}

/** Overview: the on/off switch (are hooks connected now), and where enforcement and the level stand. Both are changed in
 * Settings, their one home, so a click here cannot change how every AI is governed by accident. */
function renderGovernance() {
  const s = status;
  if (!s?.catalog) return;
  const { own, hooked, off } = hookState(s);
  const on = hooked > 0;
  const close = closeBehavior(s);
  if (!changed('gov', own.map((a) => [a.agent, a.hooked, a.mode]), s.mode, s.observe_forced, s.settings, s.settings_in_force, s.settings_editable, s.managed,
    s.link?.control_center, close)) return;
  const toggle = el('input', {
    type: 'checkbox', role: 'switch', checked: on, disabled: !own.length, 'aria-label': 'Governance',
    onchange: (e) => setGovernance(e.target.checked),
  });
  const detail = on ? `${fmt.int(hooked)} of ${fmt.int(own.length)} AI${own.length === 1 ? '' : 's'} connected`
    : !own.length ? 'No installed AI has a hook tame can connect'
      : off ? 'Hooks removed: tool calls are not recorded or blocked' : 'Monitor level: no hooks needed';
  const level = levelOf(s);
  const levelNote = s.mode === 'observe' && level === 'govern'
    ? 'Observe only is on: every tool call is recorded, nothing is blocked or asked.'
    : MODES[level].what;
  const change = (tab, what) => el('a', { class: 'small', href: viewHref('settings', tab), 'aria-label': `Change ${what} in Settings` }, 'Change');
  const row = (label, ...kids) => el('div', { class: 'level-row' }, el('span', { class: 'rule-id' }, label), ...kids);
  fill($('#gov'), el('div', { class: 'levels' },
    row('Governance',
      el('label', { class: 'switch' }, toggle, el('span', { class: 'small' }, on ? 'On' : 'Off')),
      el('span', { class: 'small muted' }, detail)),
    row('Enforcement',
      el('strong', { class: 'small' }, s.mode === 'observe' ? 'Observe only' : 'Enforce policy'),
      el('span', { class: 'small muted' }, enforcementNote(s)), change('enforce', 'enforcement')),
    row('Level',
      el('strong', { class: 'small' }, `${MODES[level].label} by default`),
      el('span', { class: 'small muted' }, `${levelNote}${managed('default_mode') ? ' Set by your organization.' : ''}`), change('agents', 'the level')),
    close ? row('When this app closes', statusIcon(close[0], close[1]), el('span', { class: 'small muted' }, close[2]),
      close[0] === 'warning' ? change('app', 'what happens when this app closes') : null) : null));
}

// ---------------------------------------------------------------- reports

const isMac = /mac/i.test(navigator.platform || navigator.userAgent || '');
const revealLabel = isMac ? 'Show in Finder' : 'Show in Folder';

function renderExportBanner(box, state) {
  if (!box) return;
  if (!state) {
    box.hidden = true;
    box.className = 'export-banner';
    fill(box);
    return;
  }
  box.hidden = false;
  if (state.kind === 'working') {
    box.className = 'export-banner is-working';
    fill(box,
      el('div', { class: 'export-banner-body' },
        el('div', { class: 'export-banner-title' }, statusIcon('info', '…'), state.title)));
    return;
  }
  if (state.kind === 'err') {
    box.className = 'export-banner is-err';
    fill(box,
      el('div', { class: 'export-banner-body' },
        el('div', { class: 'export-banner-title' }, statusIcon('critical', '✕'), state.title),
        state.detail ? el('div', { class: 'export-banner-path' }, state.detail) : null),
      el('div', { class: 'export-banner-actions' },
        el('button', { class: 'btn sm', type: 'button', 'aria-label': 'Dismiss', onclick: () => renderExportBanner(box, null) }, '×')));
    return;
  }
  box.className = 'export-banner is-ok';
  const actionNote = el('div', { class: 'small muted', hidden: true });
  const copyBtn = el('button', {
    class: 'btn sm', type: 'button',
    onclick: async () => {
      try {
        if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
        await navigator.clipboard.writeText(state.path);
        copyBtn.textContent = 'Copied ✓';
        setTimeout(() => { if (copyBtn.isConnected) copyBtn.textContent = 'Copy Path'; }, 1500);
      } catch (e) {
        actionNote.textContent = `Could not copy path: ${e.message || e}`;
        actionNote.hidden = false;
      }
    },
  }, 'Copy Path');
  const openBtn = el('button', {
    class: 'btn sm primary', type: 'button',
    onclick: async () => {
      actionNote.hidden = true;
      try {
        await post('/api/export/open', { path: state.path });
      } catch (e) {
        actionNote.textContent = `Could not open file: ${e.message || e}`;
        actionNote.hidden = false;
      }
    },
  }, state.openLabel || 'Open File');
  const revealBtn = el('button', {
    class: 'btn sm', type: 'button',
    onclick: async () => {
      actionNote.hidden = true;
      try {
        await post('/api/export/reveal', { path: state.path });
      } catch (e) {
        actionNote.textContent = `Could not open folder: ${e.message || e}`;
        actionNote.hidden = false;
      }
    },
  }, revealLabel);
  fill(box,
    el('div', { class: 'export-banner-body' },
      el('div', { class: 'export-banner-title' }, statusIcon('good', '✓'), state.title),
      el('div', { class: 'export-banner-path' }, state.path),
      actionNote),
    el('div', { class: 'export-banner-actions' },
      openBtn,
      revealBtn,
      copyBtn,
      el('button', { class: 'btn sm', type: 'button', 'aria-label': 'Dismiss', onclick: () => renderExportBanner(box, null) }, '×')));
}

const reportTools = (() => {
  const range = el('div', { class: 'seg', role: 'group', 'aria-label': 'Time range' }, RANGES.map(([days, label]) => el('button', {
    type: 'button', 'aria-pressed': String(days === reportDays), 'data-days': String(days),
    onclick: () => {
      reportDays = days;
      for (const b of range.children) b.setAttribute('aria-pressed', String(Number(b.dataset.days) === days));
      loadReport();
    },
  }, label)));
  let exportBusy = false;
  const btnHtml = el('button', { class: 'btn primary', type: 'button' }, 'Export HTML Report');
  const btnCsv = el('button', { class: 'btn', type: 'button' }, 'Export CSV');
  const btnJson = el('button', { class: 'btn', type: 'button' }, 'Export JSON');
  const btnDiag = el('button', { class: 'btn', type: 'button' }, 'Download Diagnostics');
  const allBtns = [btnHtml, btnCsv, btnJson, btnDiag];

  const runExport = async (btn, busyLabel, workLabel, action) => {
    if (exportBusy) return;
    exportBusy = true;
    const orig = btn.textContent;
    for (const b of allBtns) b.disabled = true;
    btn.textContent = busyLabel;
    const banner = $('#report-export-status');
    const note = $('#report-note');
    renderExportBanner(banner, { kind: 'working', title: workLabel });
    if (note) note.textContent = `Working: ${workLabel}`;
    try {
      const res = await action();
      renderExportBanner(banner, { kind: 'ok', title: res.title, path: res.path, openLabel: res.openLabel });
      if (note) note.textContent = `Saved ${res.note}`;
    } catch (e) {
      const detail = e.message || String(e);
      renderExportBanner(banner, { kind: 'err', title: 'Export failed', detail });
      if (note) note.textContent = `Not saved: ${detail}`;
    } finally {
      btn.textContent = orig;
      for (const b of allBtns) b.disabled = false;
      exportBusy = false;
    }
  };

  btnHtml.addEventListener('click', () => runExport(btnHtml, 'Exporting HTML…', 'Generating HTML evidence report…', async () => {
    const r = await post('/api/export', { days: reportDays, format: 'html' });
    return {
      title: `HTML report saved · ${fmt.int(r.count)} decisions (${fmt.size(r.bytes)})`,
      path: r.path,
      openLabel: 'Open Report',
      note: `${fmt.int(r.count)} decisions to ${r.path}.`,
    };
  }));
  btnCsv.addEventListener('click', () => runExport(btnCsv, 'Exporting CSV…', 'Exporting CSV decision log…', async () => {
    const r = await post('/api/export', { days: reportDays, format: 'csv' });
    return {
      title: `CSV exported · ${fmt.int(r.count)} decisions (${fmt.size(r.bytes)})`,
      path: r.path,
      openLabel: 'Open File',
      note: `${fmt.int(r.count)} decisions to ${r.path}.`,
    };
  }));
  btnJson.addEventListener('click', () => runExport(btnJson, 'Exporting JSON…', 'Exporting JSON decision log…', async () => {
    const r = await post('/api/export', { days: reportDays, format: 'json' });
    return {
      title: `JSON exported · ${fmt.int(r.count)} decisions (${fmt.size(r.bytes)})`,
      path: r.path,
      openLabel: 'Open File',
      note: `${fmt.int(r.count)} decisions to ${r.path}.`,
    };
  }));
  btnDiag.addEventListener('click', () => runExport(btnDiag, 'Collecting…', 'Collecting DLP-redacted diagnostics…', async () => {
    const r = await post('/api/diagnostics', {});
    return {
      title: `DLP-redacted diagnostics saved · ${fmt.int(r.decisions)} decisions, ${fmt.int(r.agents)} agents (${fmt.size(r.bytes)})`,
      path: r.path,
      openLabel: 'Open File',
      note: `DLP-redacted diagnostics to ${r.path}.`,
    };
  }));

  return el('div', { class: 'toolbar' }, range, el('span', { class: 'spacer' }), btnHtml, btnCsv, btnJson, btnDiag);
})();

async function loadReport() {
  reportAt = Date.now();
  try {
    const r = await post('/api/history', { days: reportDays });
    report = r.records || [];
    report.days = r.days;
    reportError = '';
  } catch (e) {
    reportError = e.message || String(e);
  }
  renderReports();
}

function saveReportItemStatus(kind, name, nextStatus, where) {
  return saveSettings((next) => {
    const regKey = kind === 'mcp' ? 'mcp_registry' : 'skills_registry';
    const ownKeys = kind === 'mcp'
      ? ['mcp_approved', 'mcp_ask', 'mcp_blocked']
      : ['skills_approved', 'skills_monitored', 'skills_blocked'];
    for (const id of Object.keys(next.agents || {})) {
      for (const k of ownKeys) {
        const list = (next.agents[id]?.[k] || []).filter((x) => x !== name);
        setAgentField(next, id, k, list);
      }
    }
    next.policy = { ...(next.policy || {}) };
    if (!next.policy[regKey]) next.policy[regKey] = JSON.parse(JSON.stringify(status?.[regKey] || {}));
    const reg = next.policy[regKey];
    const prev = reg[name] || {};
    if (nextStatus === 'unapproved' || nextStatus === 'unreviewed') {
      delete reg[name];
    } else if (nextStatus === 'approved') {
      reg[name] = kind === 'mcp'
        ? { sha256: prev.sha256 || '' }
        : { status: 'approved' };
    } else {
      reg[name] = { ...(prev.sha256 ? { sha256: prev.sha256 } : {}), status: nextStatus };
    }
  }, where).then((ok) => {
    if (ok) {
      delete sigs.report;
      setTimeout(refresh, 350);
    }
    return ok;
  });
}

function reportItemStatusControl(kind, name, currentStatus, editable) {
  if (!editable) return itemStatusPill(currentStatus);
  const [tone, glyph] = itemStatusInfo(currentStatus);
  const icon = statusIcon(tone, glyph);
  const options = kind === 'mcp'
    ? [['unapproved', 'Not approved'], ['approved', 'Approved'], ['ask', 'Ask every time'], ['blocked', 'Blocked']]
    : [['unreviewed', 'Unreviewed'], ['approved', 'Approved'], ['monitored', 'Monitored'], ['blocked', 'Blocked']];
  const sel = el('select', {
    class: `input${currentStatus !== 'unapproved' && currentStatus !== 'unreviewed' ? ' changed' : ''}`,
    'aria-label': `Set policy status for ${kind === 'mcp' ? 'MCP server' : 'skill'} ${name}`,
    onchange: (e) => {
      const val = e.target.value;
      const [nextTone, nextGlyph] = itemStatusInfo(val);
      icon.className = `status-icon ${nextTone}`;
      icon.textContent = nextGlyph;
      sel.disabled = true;
      saveReportItemStatus(kind, name, val, '#report-note').finally(() => {
        if (document.body.contains(sel)) sel.disabled = Boolean(status?.link) || !Boolean(status?.settings_editable);
      });
    },
  }, options.map(([v, t]) => el('option', { value: v }, t)));
  sel.value = options.some(([v]) => v === currentStatus) ? currentStatus : options[0][0];
  return el('div', { class: 'report-status-ctrl' }, icon, sel);
}

function renderReports() {
  if (currentView() !== 'reports') return;
  if (!$('#report-tools').firstChild) fill($('#report-tools'), reportTools);
  const editable = Boolean(status?.settings_editable) && !status?.link;
  if (!changed('report', reportAt, reportDays, reportTable, report?.length, reportError, prefs, status?.agents, status?.mcp_registry, status?.skills_registry, editable)) return;
  const items = report || [];
  const count = (e) => items.filter((r) => r.decision?.effect === e).length;
  const observed = items.filter((r) => r.mode === 'observe' && r.decision?.effect !== 'allow').length;
  const active = new Set(items.map((r) => r.call?.agent)).size;
  fill($('#report-kpis'),
    tile('Decisions', fmt.big(items.length), RANGES.find(([d]) => d === reportDays)[1], null, 'info'),
    tile('Blocked', fmt.big(count('deny')), `${fmt.pct(count('deny'), items.length)} of decisions`, null, toneIf(count('deny'), 'critical')),
    tile('Needed approval', fmt.big(count('ask')), `${fmt.pct(count('ask'), items.length)} of decisions`, null, toneIf(count('ask'), 'warning')),
    tile('Recorded only', fmt.big(observed), 'would have blocked or asked, under audit or observe', null, toneIf(observed, 'serious')),
    tile('AI agents active', fmt.int(active), `${fmt.int((status?.agents || []).length)} installed`, null, 'info'));
  $('#report-chart-toggle').textContent = reportTable ? 'Show chart' : 'Show table';
  $('#report-timeline-sub').textContent = drawTimeline($('#report-timeline'), items,
    { at: (r) => r.ts_ms, effect: (r) => r.decision?.effect, span: reportDays ? reportDays * 86400e3 : Infinity, asTable: reportTable });
  fill($('#report-decisions'), decisionReports(items, false));
  fill($('#report-monitoring'), monitoringReports(status?.agents || [], false, (d) => d, {
    renderMcpStatus: (name, st) => reportItemStatusControl('mcp', name, st, editable),
    renderSkillStatus: (name, st) => reportItemStatusControl('skill', name, st, editable),
  }));
  if (!/^(Saved|Working|Not saved|Export failed)/.test($('#report-note').textContent)) {
    $('#report-note').textContent = reportError ? `Could not load the decision log: ${reportError}`
      : `From the decision log on this device${status?.decision_log ? ` (${status.decision_log})` : ''}, which keeps ${report?.days || 30} days. `
      + 'Only your own decisions are shown. Monitoring is the AI agents found in the last scan.';
  }
}

$('#rescan').addEventListener('click', () => act(async () => {
  await post('/api/rescan', {});
  return 'Scanning for AI now.';
}));
$('#models-rescan')?.addEventListener('click', () => act(async () => {
  await loadModels();
  return modelsInv ? `Scanned ${fmt.int(modelsInv.total_models)} local models (${fmt.size(modelsInv.total_bytes)}).` : 'Scan finished.';
}, '#models-msg'));
$('#models-chart-toggle')?.addEventListener('click', () => {
  modelsChartTable = !modelsChartTable;
  renderModels(true);
});
$('#models-prune-blobs')?.addEventListener('click', async () => {
  const totalOrphans = (modelsInv?.runtimes || []).reduce((n, r) => n + (r.orphan_blob_count || 0), 0);
  const totalOrphanBytes = (modelsInv?.runtimes || []).reduce((n, r) => n + (r.orphan_blob_bytes || 0), 0);
  if (!totalOrphanBytes) return;
  const ok = await confirmActionModal({
    title: `Clean ${fmt.int(totalOrphans)} orphan Ollama blob${totalOrphans === 1 ? '' : 's'}?`,
    body: `Removes unreferenced Ollama blob files not used by any installed model manifest, reclaiming ${fmt.size(totalOrphanBytes)}.`,
    confirmLabel: 'Clean orphan blobs',
  });
  if (!ok) return;
  await act(async () => {
    const res = await post('/api/models/prune-blobs', {});
    await loadModels();
    return `Removed ${fmt.int(res.removed_count)} orphan blob(s) (${fmt.size(res.freed_bytes)} freed).`;
  }, '#models-msg');
});
$('#mcp-rescan')?.addEventListener('click', () => act(async () => {
  await post('/api/rescan', {});
  setTimeout(refresh, 350);
  return 'Scanning for AI and MCP servers now.';
}, '#mcp-msg'));
$('#skills-rescan')?.addEventListener('click', () => act(async () => {
  await post('/api/rescan', {});
  setTimeout(refresh, 350);
  return 'Scanning for AI and skills now.';
}, '#skills-msg'));
$('#uninstall-refresh')?.addEventListener('click', () => loadUninstallPreview(true));
$('#manage-subtabs')?.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-tab]');
  if (!btn) return;
  location.hash = viewHref('manage', btn.dataset.tab);
});
if ($('#manage-subtabs')) tabKeys($('#manage-subtabs'), (key) => { location.hash = viewHref('manage', key); });
$('#rescan').before(connectAll, ' ');
$('#refresh-now').addEventListener('click', refresh);
$('#report-chart-toggle').addEventListener('click', () => { reportTable = !reportTable; renderReports(); });
settingsViews = initSettingsViews({
  layout: $('#view-settings'),
  bar: $('#settings-bar'),
  tabs: $('#settings-subtabs'),
  getTab: currentSettingsTab,
  onSelectTab: (key) => { location.hash = viewHref('settings', key); },
  onSaveView: (mode) => savePrefs({ ...prefs, settings_view: mode }),
});
$('#settings-subtabs')?.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-tab]');
  if (!btn) return;
  location.hash = viewHref('settings', btn.dataset.tab);
});
if ($('#settings-subtabs')) tabKeys($('#settings-subtabs'), (key) => { location.hash = viewHref('settings', key); });
window.addEventListener('hashchange', route);
(async () => {
  applyPrefs(await get('/api/prefs').catch(() => ({})));
  get('/api/about').then((info) => { aboutInfo = info; renderAbout(); }).catch(() => {});
  settingsViews?.sync();
  if (!hashParams().get('view') && VIEWS.includes(prefs.start) && prefs.start !== 'overview') location.hash = viewHref(prefs.start);
  route();
  await refresh();
  schedule();
})();
