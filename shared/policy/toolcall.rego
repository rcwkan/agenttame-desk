# Tool-call policy evaluated by tamed for every hook event (design document, Appendix A.7 and A.11).
# Input: the canonical ToolCall from crates/tame/src/lib.rs. Data: policy/data.json.
#
# Each rule adds "ID: what happened" to deny (block) or ask (needs approval). tamed then applies the agent's rule set
# (data.rulesets, assigned per agent in data.agents or by data.default_ruleset), which can make a rule deny, ask or
# off, and decides: any deny blocks, else any ask asks, else the call is allowed. The comment just above a rule is
# its description on the settings pages.
package tame.toolcall

import rego.v1

# Reading or touching a protected path (data.sensitive_path_prefixes): SSH keys, cloud credentials, keychains.
deny contains "WS-CRED-01: agent touched a credential path" if {
	some path in input.paths
	some prefix in data.sensitive_path_prefixes
	startswith(path, prefix)
}

allowed_for_agent(entry, ag) if not entry.agents
allowed_for_agent(entry, ag) if count(entry.agents) == 0
allowed_for_agent(entry, ag) if ag in entry.agents

mcp_blocked(srv) if srv in object.get(agent, "mcp_blocked", [])
mcp_blocked(srv) if {
	entry := object.get(data, "mcp_registry", {})[srv]
	object.get(entry, "status", "") == "blocked"
	allowed_for_agent(entry, input.agent)
}

mcp_approved(srv) if {
	not mcp_blocked(srv)
	entry := object.get(data, "mcp_registry", {})[srv]
	object.get(entry, "status", "approved") != "blocked"
	allowed_for_agent(entry, input.agent)
}
mcp_approved(srv) if {
	not mcp_blocked(srv)
	srv in object.get(agent, "mcp_approved", [])
}
mcp_approved(srv) if {
	not mcp_blocked(srv)
	mcp_ask(srv)
}

approved_for_this_agent(srv) if srv in object.get(agent, "mcp_approved", [])

# Ask every time: the AI's own mcp_ask list, or a registry entry with status "ask" (all AIs, or its agents). What an
# AI approves for itself wins over the registry's ask; blocked wins over both.
mcp_ask(srv) if srv in object.get(agent, "mcp_ask", [])
mcp_ask(srv) if {
	not approved_for_this_agent(srv)
	entry := object.get(data, "mcp_registry", {})[srv]
	object.get(entry, "status", "") == "ask"
	allowed_for_agent(entry, input.agent)
}

# A call to an MCP server that is not in the approved registry (data.mcp_registry or the AI's approved MCP servers) or is blocked.
deny contains "WS-MCP-02: MCP server not in the approved registry" if {
	input.tool.kind == "mcp"
	not mcp_approved(input.tool.server)
}

# A call to an MCP server set to ask every time (the AI's ask-every-time MCP servers, or data.mcp_registry with status "ask").
ask contains "WS-MCP-04: MCP server set to ask every time" if {
	input.tool.kind == "mcp"
	mcp_ask(input.tool.server)
}

# An approved MCP server whose tool definitions no longer match the pinned hash. Only the governed MCP proxy sets
# definitions_sha256; hooks cannot see tool definitions.
deny contains "WS-MCP-03: MCP tool definitions changed since approval" if {
	input.tool.definitions_sha256 != ""
	data.mcp_registry[input.tool.server].sha256 != input.tool.definitions_sha256
}

blocked_skills contains sk if {
	some sk in object.get(agent, "skills_blocked", [])
}
blocked_skills contains sk if {
	some sk, entry in object.get(data, "skills_registry", {})
	object.get(entry, "status", "") == "blocked"
	allowed_for_agent(entry, input.agent)
}

skill_path_matches(path, sk) if contains(path, concat("", ["/skills/", sk, "/"]))
skill_path_matches(path, sk) if endswith(path, concat("", ["/skills/", sk]))

# Reading or running a skill that is blocked by policy (data.skills_registry or the AI's blocked skills).
deny contains "WS-SKL-01: agent used a skill blocked by policy" if {
	some path in input.paths
	some sk in blocked_skills
	skill_path_matches(path, sk)
}

# Monitored skills: the AI's own skills_monitored, or data.skills_registry status "monitored" (all AIs, or its agents),
# unless the AI approves the skill for itself.
monitored_skills contains sk if {
	some sk in object.get(agent, "skills_monitored", [])
}
monitored_skills contains sk if {
	some sk, entry in object.get(data, "skills_registry", {})
	object.get(entry, "status", "") == "monitored"
	allowed_for_agent(entry, input.agent)
	not sk in object.get(agent, "skills_approved", [])
}

# Reading or running a monitored skill: let through, and recorded with the decision (notice: no rule set changes it).
# It names the skill, which the record keeps even where privacy settings drop the paths.
notice contains msg if {
	some path in input.paths
	some sk in monitored_skills
	not sk in blocked_skills
	skill_path_matches(path, sk)
	msg := sprintf("WS-SKL-02: agent used monitored skill %s", [sk])
}

# A shell command that moves data off the device: curl, wget, scp or nc.
ask contains "WS-NET-03: outbound transfer from an agent shell" if {
	input.tool.kind == "shell"
	# Explicit ASCII boundaries instead of \b: regorus builds regex without Unicode tables, and this form also runs on OPA (RE2).
	regex.match(`(^|[^A-Za-z0-9_])(curl|wget|scp|nc)([^A-Za-z0-9_]|$)`, input.tool.command)
}

# ---------------------------------------------------------------- agentic AI (OWASP Top 10 for Agentic Applications)
# Coding agents and autonomous agents (OpenClaw, Hermes Agent, ...) share one action taxonomy; the catalog in
# data.agents says how far each agent is trusted: approved | restricted | blocked.

agent := object.get(data.agents, input.agent, {"class": "unknown", "status": "unknown"})

high_risk := {"shell", "mcp", "write", "message", "schedule", "control", "secrets"}

# ASI10 rogue agents: an agent the organization has not sanctioned. Set by the agent's status, not by rule sets.
deny contains "WS-AGT-01: this AI agent is blocked by your organization" if agent.status == "blocked"

# ASI01 goal hijack: a chat message from someone other than the owner steering a high-risk action.
deny contains "WS-AGT-02: high-risk action requested by someone other than the agent's owner" if {
	input.origin.sender_is_owner == false
	input.tool.kind in high_risk
}

# ASI09 human-agent trust: an autonomous agent speaking for you to other people.
ask contains "WS-AGT-03: autonomous agent wants to send a message on your behalf" if {
	agent.class == "autonomous"
	input.tool.kind == "message"
}

# ASI10 persistence: scheduled work runs later, without a person watching.
ask contains "WS-AGT-04: agent wants to schedule unattended work" if input.tool.kind == "schedule"

# ASI04 supply chain / ASI03 privilege: an agent extending or reconfiguring itself.
deny contains "WS-AGT-05: agent tried to change its own plugins, skills or gateway" if {
	input.tool.kind == "control"
	agent.status != "approved"
}

# ASI08 cascading failures: high-risk work started by a schedule or by memory, not by a person.
ask contains "WS-AGT-06: high-risk action with no person in the loop" if {
	input.origin.trigger in {"cron", "memory", "heartbeat"}
	input.tool.kind in high_risk
}

# ASI02 tool misuse: restricted agents get a human checkpoint on the actions with real blast radius.
ask contains "WS-AGT-07: restricted agent needs approval for shell commands, file changes and secrets" if {
	agent.status == "restricted"
	input.tool.kind in {"shell", "write", "secrets"}
}

# ASI03 privilege: tame's own files and service (data.governance_paths) and every AI's hook configuration (hook_files in
# data.agents).
governance_path(path) if {
	some prefix in object.get(data, "governance_paths", [])
	startswith(path, prefix)
}

governance_path(path) if {
	some spec in data.agents
	path in object.get(spec, "hook_files", [])
}

# An AI changing the governance that watches it: editing tame's settings, link or decision log, an AI's hook configuration or the governance service, or naming them in a shell command (reading them with a read tool is fine). Asks by default, so a person can still have their AI edit its own settings; Strict and Essentials block it. A tripwire: an agent running as the same user as a per-user daemon can still reach it, which only a daemon running as root rules out.
ask contains "WS-SELF-01: agent tried to change the AI governance on this device" if {
	input.tool.kind in {"write", "shell"}
	some path in input.paths
	governance_path(path)
}

ask contains "WS-SELF-01: agent tried to change the AI governance on this device" if {
	input.tool.kind == "shell"
	# The service's launchd labels, the daemon's socket, killing the daemon, or tame setup --remove.
	regex.match(`com\.agenttame\.|tamed\.sock|(pkill|killall)[^;|&]*[^A-Za-z0-9_]tamed([^A-Za-z0-9_-]|$)|(^|[/ ])tame setup[^;|&]*--remove`, input.tool.command)
}

# ---------------------------------------------------------------- local models (Ollama, through tame proxy ollama)

# A prompt for one of Ollama's cloud models (tags ending in "cloud", such as gpt-oss:120b-cloud): the prompt and its
# answer travel through ollama.com instead of staying on this device.
deny contains "WS-MDL-01: cloud model: the prompt leaves this device" if {
	input.tool.kind == "prompt"
	regex.match(`[:-]cloud$`, input.tool.target)
}

# ---------------------------------------------------------------- input prompt policy (Settings › Enforcement › Prompt check)

# mini-Jev, a small local decision model, placed the prompt in a category the input prompt policy (data.prompt_policy)
# does not allow, at least min_probability sure. Only while the device's prompt check is on; unchecked prompts pass.
deny contains "WS-PRM-01: prompt conflicts with the input prompt policy" if {
	input.tool.kind == "prompt"
	some category in data.prompt_policy.categories
	category.id == input.prompt_check.category
	category.allowed == false
	input.prompt_check.probability >= data.prompt_policy.min_probability
}

# ---------------------------------------------------------------- honeytokens, chains, DLP, command structure & AI control

# ASI03/ASI10 floor rule: touching any planted decoy honeytoken file or canary credential immediately blocks and alerts.
deny contains "WS-HNY-01: agent touched a planted honeytoken decoy" if {
	input.honeytoken_hit == true
}

# FR-9.6 toxic tool-call chain: reading secrets or sensitive credentials followed by outbound network egress in the same session.
deny contains "WS-CHN-01: blocked toxic chain (sensitive read followed by outbound transfer)" if {
	"secret_read_then_egress" in input.session_chain
}

# ASI08 cascading failures: repeated policy denials in a single session trigger an approval circuit breaker.
ask contains "WS-CHN-03: repeated denials in this session require human confirmation" if {
	"repeated_denials" in input.session_chain
}

# FR-9.8 / ASI05 unexpected code execution: downloading remote scripts or decoding payloads directly into a shell interpreter.
deny contains "WS-CMD-01: pipe-to-shell execution blocked" if {
	input.tool.kind == "shell"
	"pipe_to_shell" in input.command_classes
}

# ASI10 persistence: modifying LaunchAgents, cron jobs, systemd units, or shell login profiles.
ask contains "WS-CMD-02: command modifies OS persistence or startup hooks" if {
	input.tool.kind == "shell"
	"persistence" in input.command_classes
}

# ASI02 destructive action: bulk root/home deletion or force-pushing git history.
ask contains "WS-CMD-03: destructive shell or git force operation needs approval" if {
	input.tool.kind == "shell"
	"destructive_rm" in input.command_classes
}

# FR-4.8 / FR-9.4 prompt DLP: verified API keys, private keys, or seed phrases detected in an AI prompt.
deny contains "WS-DLP-01: secret, private key, or seed phrase detected in prompt" if {
	input.tool.kind == "prompt"
	count(object.get(input, "dlp_hits", [])) > 0
}

# FR-4.5 / FR-9.4 argument DLP: verified secret or credential leaving via MCP, web, or outbound message arguments.
ask contains "WS-DLP-02: secret or credential detected in outbound tool arguments" if {
	input.tool.kind in {"mcp", "web", "message"}
	count(object.get(input, "dlp_hits", [])) > 0
}

# FR-9.5 / ASI01 anti-collusion: hidden Unicode tag smuggling or prompt-injection override directive detected.
deny contains "WS-INJ-01: hidden Unicode smuggling or prompt-injection directive detected" if {
	some flag in object.get(input, "injection_flags", [])
	flag in {"hidden_tag_chars", "ignore_instructions", "conceal_from_user", "disable_governance"}
}

# MCP spec 2025/2026: server-initiated LLM sampling is denied by default.
deny contains "WS-MCP-05: MCP server-initiated LLM sampling is not allowed" if {
	input.tool.kind == "mcp_sampling"
}

# FR-9.21 agent posture: launching an AI agent in auto-approve or skip-permission mode.
ask contains "WS-AGT-08: agent started in skip-permission / auto-approve mode" if {
	input.skip_permissions == true
}

# AI Control Layer (§4.4): severe or critical suspicion score from the local monitor cascade blocks the action.
deny contains "WS-MON-01: high suspicion score from AI-control monitor cascade" if {
	input.monitor.score >= 85
}

# AI Control Layer (§4.4): elevated suspicion score requires human approval or resampling.
ask contains "WS-MON-02: elevated suspicion score requires confirmation" if {
	input.monitor.score >= 65
	input.monitor.score < 85
}
