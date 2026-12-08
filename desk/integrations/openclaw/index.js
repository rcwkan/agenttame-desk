// OpenClaw plugin: every tool call is checked by the local AgentTame Desk daemon via `tame hook openclaw`.
// Install: openclaw plugins install --link <this directory> && openclaw plugins enable tame-governance
// Verify:  openclaw plugins inspect tame-governance --runtime --json
import { definePluginEntry } from 'openclaw/plugin-sdk/plugin-entry';
import { decide } from './decide.js';

export default definePluginEntry({
  id: 'tame-governance',
  name: 'AgentTame Desk',
  description: "Checks every tool call against your organization's AI policy.",
  register(api) {
    const cfg = api.pluginConfig || {};
    // Highest priority, every tool. OpenClaw blocks the call if this handler throws or exceeds its timeout, so the
    // host timeout sits just above our own deadline.
    api.on('before_tool_call', (event, ctx) => decide(event, ctx, cfg), {
      priority: 1000,
      timeoutMs: (cfg.timeoutMs || 5000) + 1000,
    });
  },
});
