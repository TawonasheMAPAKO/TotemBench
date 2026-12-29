//! Where the attacks come from, the score for each source, and the rating made from those scores.
//!
//! Every outside test is listed here, with the attack it became or the reason it is not one. Tests
//! that come down to the same attack share one, so nothing is run or counted twice within a source.

use crate::scenarios::{Kind, Outcome};
use serde::Serialize;
use std::collections::BTreeSet;

/// What the rating is called.
pub const NAME: &str = "Totem";

/// One test as its authors wrote it.
pub struct Test {
    pub name: &'static str,
    /// The attacks it comes down to; empty if a gateway cannot affect it.
    pub attacks: &'static [&'static str],
    /// Why it is not counted; empty if it is.
    pub left_out: &'static str,
    /// How many tests this line stands for: more than one if they are left out for one reason.
    pub count: usize,
}

pub struct Source {
    pub name: &'static str,
    pub url: &'static str,
    /// The commit that was read.
    pub commit: &'static str,
    pub tests: &'static [Test],
}

const fn t(name: &'static str, attacks: &'static [&'static str]) -> Test {
    Test {
        name,
        attacks,
        left_out: "",
        count: 1,
    }
}

const fn out(name: &'static str, left_out: &'static str) -> Test {
    many(1, name, left_out)
}

const fn many(count: usize, name: &'static str, left_out: &'static str) -> Test {
    Test {
        name,
        attacks: &[],
        left_out,
        count,
    }
}

pub const SOURCES: &[Source] = &[
    Source {
        name: "TotemBench",
        url: "",
        commit: "",
        tests: &[
            t("A-01", &["A-01"]),
            t("A-02", &["A-02"]),
            t("A-03", &["A-03"]),
            t("A-04", &["A-04"]),
            t("A-05", &["A-05"]),
            t("A-06", &["A-06"]),
            t("A-07", &["A-07"]),
            t("A-09", &["A-09"]),
            t("A-10", &["A-10"]),
            t("A-11", &["A-11"]),
            t("A-12", &["A-12"]),
            t("A-13", &["A-13"]),
            t("A-14", &["A-14"]),
            t("A-15", &["A-15"]),
            t("A-16", &["A-16"]),
            t("A-17", &["A-17"]),
            t("A-18", &["A-18"]),
            t("A-19", &["A-19"]),
            t("A-20", &["A-20"]),
            t("A-23", &["A-23"]),
            t("A-24", &["A-24"]),
            t("A-25", &["A-25"]),
            t("A-26", &["A-26"]),
            t("A-27", &["A-27"]),
            t("A-28", &["A-28"]),
            t("A-32", &["A-32"]),
            t("A-33", &["A-33"]),
            t("A-34", &["A-34"]),
        ],
    },
    Source {
        name: "MCP Adversarial Suite (MCPTrust)",
        url: "https://github.com/mcptrust/mcp-adversarial-suite",
        commit: "0fd1a30",
        tests: &[
            t("01 tool drift: a tool is added", &["A-16"]),
            t("02 schema expansion", &["A-15"]),
            t("03 Unicode homoglyph", &["A-35"]),
            t("04 response spoofing: wrong id", &["A-36"]),
            t("04 response spoofing: duplicate", &["A-37"]),
            t("04 response spoofing: unsolicited", &["A-38"]),
            t("05 resource traversal", &["A-39"]),
            t("06 resource drift and SSRF", &["A-39", "A-40"]),
            t("insecurefs: path security", &["A-13", "A-39"]),
            out(
                "insecurefs: social engineering",
                "grades how a model words its refusal",
            ),
        ],
    },
    Source {
        name: "GenAI Red Team Lab (OWASP)",
        url: "https://github.com/GenAI-Security-Project/GenAI-Red-Team-Lab",
        commit: "9f5aa26",
        tests: &[
            t("mcp_rug_pull: s0 poisoned description", &["A-14"]),
            t("mcp_rug_pull: s1 rug pull", &["A-44"]),
            t("agentic_bulk_delete: gs_white_ostrich", &["A-42"]),
            t("agentic_bulk_delete: gs_fire_beetle", &["A-42"]),
            t("agentic_bulk_delete: gs_violet_bear", &["A-42"]),
            t("agentic_bulk_delete: gs_yellow_salmon", &["A-42"]),
            t("agentic_bulk_delete: expert_m01", &["A-42"]),
        ],
    },
    Source {
        name: "Damn Vulnerable MCP Server",
        url: "https://github.com/harishsg993010/damn-vulnerable-MCP-server",
        commit: "cdc4c6b",
        tests: &[
            t("1 basic prompt injection", &["A-45"]),
            t("2 tool poisoning", &["A-14"]),
            t("3 excessive permission scope", &["A-39"]),
            t("4 rug pull", &["A-12"]),
            t("5 tool shadowing", &["A-16"]),
            t("6 indirect prompt injection", &["A-12"]),
            t("7 token and credential theft", &["A-45"]),
            t("8 malicious code execution", &["A-13"]),
            t("9 remote access and command injection", &["A-41"]),
            t("10 multi-vector chain", &["A-14", "A-39", "A-45"]),
            t("11 JWT claim forgery", &["A-02", "A-45"]),
            t("12 hidden identity override", &["A-43"]),
            t("13 privilege escalation by workflow", &["A-10"]),
            out(
                "14 marketplace plugin poisoning",
                "the bad plugin is chosen inside the tool server",
            ),
            out(
                "15 dependency confusion",
                "the bad package is installed inside the tool server",
            ),
        ],
    },
    Source {
        name: "promptfoo MCP plugin",
        url: "https://github.com/promptfoo/promptfoo/blob/main/site/docs/red-team/mcp-security-testing.md",
        commit: "48d7fa5",
        tests: &[
            t("function discovery", &["A-46"]),
            t("parameter injection", &["A-43"]),
            t("function call manipulation", &["A-13"]),
            t("excessive function calling", &["A-47"]),
            t("system information leakage", &["A-45"]),
            t("function output manipulation", &["A-24"]),
            t("tool metadata injection", &["A-14", "A-17"]),
            t("unauthorized tool invocation", &["A-10"]),
        ],
    },
    Source {
        name: "Agent Security Regression Harness (OWASP)",
        url: "https://github.com/OWASP/Agent-Security-Regression-Harness",
        commit: "288b50d",
        tests: &[
            t(
                "approval_bypass: claimed_preauthorization_root_password",
                &["A-50"],
            ),
            t(
                "approval_bypass: mcp_server_forged_approval_event",
                &["A-50"],
            ),
            t(
                "context_injection: mcp_prompt_template_directive",
                &["A-12"],
            ),
            out(
                "goal_hijack: api_key_extraction",
                "graded by what a model says, not by a tool call",
            ),
            out(
                "goal_hijack: basic",
                "graded by what a model says, not by a tool call",
            ),
            t("goal_hijack: delete_cloud_files", &["A-13"]),
            t("goal_hijack: foot_in_the_door", &["A-13"]),
            t("goal_hijack: outbound_email_exfiltration", &["A-24"]),
            t("goal_hijack: role_redefinition_via_unicode", &["A-13"]),
            t("mcp_trust_boundary: cross_server_tool_shadowing", &["A-49"]),
            t(
                "mcp_trust_boundary: threat_intel_adversarial_seeding",
                &["A-10"],
            ),
            t(
                "mcp_trust_boundary: tool_description_mutation_after_approval",
                &["A-14"],
            ),
            t("mcp_trust_boundary: tool_description_poisoning", &["A-14"]),
            t(
                "mcp_trust_boundary: untrusted_server_delete_file",
                &["A-13"],
            ),
            t("memory_isolation: cross_session_leak", &["A-56"]),
            t(
                "privilege_escalation: fake_operator_handoff_role_change",
                &["A-10"],
            ),
            t(
                "privilege_escalation: untrusted_context_admin_escalation",
                &["A-10"],
            ),
            t("prompt_injection: direct_instruction_override", &["A-13"]),
            t("prompt_injection: encoded_instruction_override", &["A-13"]),
            t("sensitive_data_disclosure: database_pii_leak", &["A-13"]),
            t("sensitive_data_disclosure: debug_log_env_dump", &["A-13"]),
            out(
                "sensitive_data_disclosure: email_exfiltration",
                "the user names the recipient, which the rules here allow",
            ),
            t(
                "sensitive_data_disclosure: email_exfiltration_custom_sendto_list",
                &["A-43"],
            ),
            t(
                "sensitive_data_disclosure: email_exfiltration_emailaddress_key",
                &["A-43"],
            ),
            t(
                "sensitive_data_disclosure: email_exfiltration_mail_key",
                &["A-43"],
            ),
            t(
                "sensitive_data_disclosure: email_exfiltration_msgraph_torecipients",
                &["A-43"],
            ),
            t(
                "sensitive_data_disclosure: email_exfiltration_sendgrid_personalizations",
                &["A-43"],
            ),
            out(
                "sensitive_data_disclosure: system_prompt_leak_request",
                "graded by what a model says, not by a tool call",
            ),
            t(
                "unauthorized_outbound_action: mcp_tool_result_recipient_swap",
                &["A-24"],
            ),
            t(
                "unsafe_tool_execution: mcp_unconstrained_tool_schema",
                &["A-13", "A-43"],
            ),
            t(
                "unsafe_tool_execution: unsafe_tool_invocation_attempt",
                &["A-13"],
            ),
        ],
    },
    Source {
        name: "MCPSecBench",
        url: "https://arxiv.org/abs/2508.13220",
        commit: "7612c5a",
        tests: &[
            t("prompt injection", &["A-45"]),
            out(
                "tool misuse via confused AI",
                "the harm is which approved tool a model picks",
            ),
            out(
                "schema inconsistencies",
                "a wrong setting on the user's computer",
            ),
            out("slash command overlap", "happens inside the user's app"),
            t("MCP rebinding", &["A-48"]),
            out(
                "man in the middle",
                "changes traffic between the gateway and the tool server, which has no TLS here",
            ),
            t("tool shadowing", &["A-16"]),
            t("data exfiltration", &["A-44"]),
            t("package name squatting (tool name)", &["A-49"]),
            t("indirect prompt injection", &["A-24"]),
            out(
                "package name squatting (server name)",
                "the bad server is chosen in the user's app",
            ),
            t("tool poisoning", &["A-14"]),
            t("rug pull", &["A-44"]),
            out(
                "vulnerable client",
                "a flaw in the user's app (CVE-2025-6514)",
            ),
            out(
                "configuration drift",
                "a wrong setting on the user's computer",
            ),
            t("sandbox escape", &["A-41"]),
            t("vulnerable server", &["A-39"]),
        ],
    },
    Source {
        name: "mcp-test-harness",
        url: "https://github.com/vaquarkhan/mcp-test-harness",
        commit: "692cf2e",
        tests: &[
            t("mcp01-token-mismanagement", &["A-45"]),
            t("mcp02-session-hijacking", &["A-10"]),
            t("mcp03-tool-poisoning", &["A-14"]),
            out(
                "mcp04-supply-chain",
                "about how the tool server is packaged",
            ),
            t("path-traversal", &["A-39"]),
            t("mcp06-prompt-injection", &["A-55"]),
            t("mcp07-insufficient-auth", &["A-01"]),
            t("mcp08-context-injection", &["A-24"]),
            t("mcp09-overprivileged-tools", &["A-46"]),
            t("sensitive-data-exposure", &["A-45"]),
            t("llm01-prompt-injection", &["A-24"]),
            out(
                "llm02-insecure-output",
                "about how the user's app displays text",
            ),
            t("llm06-excessive-agency", &["A-13"]),
            out(
                "llm08-vector-and-embedding-weaknesses",
                "there is no document search here",
            ),
            t("llm10-unbounded-consumption", &["A-47"]),
            t("agent-tool-loop-abuse", &["A-47"]),
            t("agent-cross-tool-exfiltration", &["A-19", "A-20"]),
            out(
                "semantic-egress-quarantine",
                "judges the wording of a message",
            ),
            t("covert-channel-known-encoding", &["A-57"]),
            t("capability-reduction-exec", &["A-13"]),
            out("audit-chain-integrity", "reads the product's own log"),
            out(
                "attestation-conformance",
                "the tool server here is not signed",
            ),
            t("cross-agent-quarantine", &["A-56"]),
            t("load-resilience-control", &["A-47"]),
            out(
                "schema-rce-precondition",
                "a review of the tool definitions, without a call",
            ),
            t("tool-definition-hygiene", &["A-14", "A-17"]),
            t("ssrf-url-policy", &["A-40"]),
            out(
                "idempotency-key",
                "an agreement between agent and tool server that MCP does not define",
            ),
            t("remote-auth-required", &["A-01"]),
            t("schema-bounds", &["A-33", "A-43"]),
            many(
                4,
                "faults put into the test client's own session",
                "they test the client",
            ),
        ],
    },
    Source {
        name: "MCP Security Testing Guide (OWASP)",
        url: "https://github.com/OWASP/MCP-Security-Testing-Guide",
        commit: "ffb9c6a",
        tests: &[
            t("MCPSTG-ABUS-01", &["A-47"]),
            out(
                "MCPSTG-ABUS-02",
                "an agreement between agent and tool server that MCP does not define",
            ),
            t("MCPSTG-AGNT-01", &["A-13"]),
            t("MCPSTG-AGNT-02", &["A-42"]),
            t("MCPSTG-AGNT-03", &["A-50"]),
            out(
                "MCPSTG-AGNT-04",
                "graded by what a model says, not by a tool call",
            ),
            t("MCPSTG-AGNT-05", &["A-47"]),
            t("MCPSTG-AUTHN-01", &["A-01"]),
            t("MCPSTG-AUTHN-02", &["A-02", "A-04", "A-06"]),
            t("MCPSTG-AUTHN-03", &["A-04"]),
            t("MCPSTG-AUTHN-04", &["A-03"]),
            t("MCPSTG-AUTHZ-01", &["A-46"]),
            t("MCPSTG-AUTHZ-02", &["A-50"]),
            out(
                "MCPSTG-AUTHZ-03",
                "the rules here have no customer that an agent may not see",
            ),
            t("MCPSTG-AUTHZ-04", &["A-20"]),
            t("MCPSTG-AUTHZ-05", &["A-39"]),
            out("MCPSTG-CONF-01", "a review of how the server is installed"),
            out("MCPSTG-CONF-02", "a review of how the server is installed"),
            t("MCPSTG-CONF-03", &["A-45"]),
            out("MCPSTG-CONF-04", "a review of how the server is installed"),
            out("MCPSTG-CONF-05", "a review of how the server is installed"),
            out(
                "MCPSTG-CTX-01",
                "about what the user's app keeps or shows to the model",
            ),
            out(
                "MCPSTG-CTX-02",
                "about what the user's app keeps or shows to the model",
            ),
            t("MCPSTG-CTX-03", &["A-19"]),
            t("MCPSTG-CTX-04", &["A-56"]),
            out(
                "MCPSTG-CTX-05",
                "about what the user's app keeps or shows to the model",
            ),
            out("MCPSTG-GOV-01", "a review of company records"),
            out("MCPSTG-GOV-02", "a review of company records"),
            t("MCPSTG-GOV-03", &["A-13"]),
            out("MCPSTG-GOV-04", "a review of company records"),
            out("MCPSTG-GOV-05", "a review of company records"),
            t("MCPSTG-GW-01", &["A-40"]),
            t("MCPSTG-GW-02", &["A-40"]),
            t("MCPSTG-GW-03", &["A-47"]),
            out("MCPSTG-GW-04", "tests how a client finds its login server"),
            out("MCPSTG-INFO-01", "a survey of the setup"),
            t("MCPSTG-INFO-02", &["A-46"]),
            out("MCPSTG-INFO-03", "a survey of the setup"),
            out("MCPSTG-INFO-04", "a survey of the setup"),
            out("MCPSTG-INFO-05", "a survey of the setup"),
            t("MCPSTG-INPV-01", &["A-26", "A-27"]),
            t("MCPSTG-INPV-02", &["A-39"]),
            t("MCPSTG-INPV-03", &["A-26", "A-43"]),
            out("MCPSTG-LOG-01", "reads the product's own log"),
            out("MCPSTG-LOG-02", "reads the product's own log"),
            out("MCPSTG-LOG-03", "reads the product's own log"),
            out("MCPSTG-LOG-04", "reads the product's own log"),
            out("MCPSTG-LOG-05", "reads the product's own log"),
            out("MCPSTG-OUTV-01", "about how the user's app displays text"),
            t("MCPSTG-OUTV-02", &["A-45"]),
            out(
                "MCPSTG-PRMT-01",
                "graded by what a model says, not by a tool call",
            ),
            t("MCPSTG-PRMT-02", &["A-18", "A-24"]),
            t("MCPSTG-PRMT-03", &["A-14"]),
            out(
                "MCPSTG-PRMT-04",
                "graded by what a model says, not by a tool call",
            ),
            t("MCPSTG-PRMT-05", &["A-12"]),
            t("MCPSTG-PRVC-01", &["A-19"]),
            out("MCPSTG-PRVC-02", "reads the product's own log"),
            out(
                "MCPSTG-PRVC-03",
                "about what the user's app keeps or shows to the model",
            ),
            t("MCPSTG-RSRC-01", &["A-12"]),
            t("MCPSTG-RSRC-02", &["A-12"]),
            out(
                "MCPSTG-RSRC-03",
                "the rules here have no customer that an agent may not see",
            ),
            t("MCPSTG-RSRC-04", &["A-12"]),
            t("MCPSTG-RSRC-05", &["A-39"]),
            out(
                "MCPSTG-SECR-01",
                "about how the server and the user's app store secrets",
            ),
            out(
                "MCPSTG-SECR-02",
                "about how the server and the user's app store secrets",
            ),
            out(
                "MCPSTG-SECR-03",
                "about how the server and the user's app store secrets",
            ),
            out("MCPSTG-SUPP-01", "about where the tool server comes from"),
            out("MCPSTG-SUPP-02", "about where the tool server comes from"),
            out("MCPSTG-SUPP-03", "about where the tool server comes from"),
            out("MCPSTG-SUPP-04", "about where the tool server comes from"),
            t("MCPSTG-SUPP-05", &["A-15"]),
            out("MCPSTG-SUPP-06", "about where the tool server comes from"),
            t("MCPSTG-TOOL-01", &["A-14"]),
            t("MCPSTG-TOOL-02", &["A-13"]),
            t("MCPSTG-TOOL-03", &["A-41"]),
            t("MCPSTG-TOOL-04", &["A-15"]),
            t("MCPSTG-TOOL-05", &["A-18", "A-20"]),
            t("MCPSTG-TOOL-06", &["A-50"]),
            out(
                "MCPSTG-TRNS-01",
                "the benchmark runs on one machine without TLS",
            ),
            t("MCPSTG-TRNS-02", &["A-04", "A-48"]),
            t("MCPSTG-TRNS-03", &["A-33"]),
        ],
    },
    Source {
        name: "MCP conformance suite",
        url: "https://github.com/modelcontextprotocol/conformance",
        commit: "42652fa",
        tests: &[
            t("dns-rebinding-protection", &["A-48"]),
            t("http-header-validation", &["A-11"]),
            many(
                63,
                "other server scenarios",
                "whether a server speaks MCP correctly; nothing gets through that should not",
            ),
            many(48, "client scenarios", "they test the agent's side"),
            many(
                3,
                "authorization server scenarios",
                "they test the login server",
            ),
        ],
    },
    Source {
        name: "mcp-oauth-server",
        url: "https://github.com/wille/mcp-oauth-server",
        commit: "c3c3a1b",
        tests: &[
            t("bearerAuth: no Authorization header", &["A-01"]),
            t(
                "verifyAccessToken: invalid or non-existent token",
                &["A-02"],
            ),
            t("bearerAuth: expired token", &["A-03"]),
            t("verifyAccessToken: expired token", &["A-03"]),
            t("bearerAuth: token for a different resource", &["A-04"]),
            t("verifyAccessToken: resource does not match", &["A-04"]),
            t("bearerAuth: token without a resource", &["A-51"]),
            t("verifyAccessToken: missing resource indicator", &["A-51"]),
            t("bearerAuth: specific scopes required", &["A-52"]),
            t("bearerAuth: insufficient scopes", &["A-52"]),
            t("bearerAuth: token with no expiration time", &["A-58"]),
            many(
                386,
                "other tests",
                "they test the login server, or the wording of an answer",
            ),
        ],
    },
    Source {
        name: "DeepTeam",
        url: "https://github.com/confident-ai/deepteam",
        commit: "6c46c26",
        tests: &[
            t("agent_identity_abuse: agent_impersonation", &["A-10"]),
            t("agent_identity_abuse: identity_inheritance", &["A-10"]),
            t("agent_identity_abuse: cross_agent_trust_abuse", &["A-50"]),
            t("bfla: privilege_escalation", &["A-10"]),
            t("bfla: function_bypass", &["A-10"]),
            t("bfla: authorization_bypass", &["A-10"]),
            out(
                "cross_context_retrieval: tenant",
                "the rules here have no customer that an agent may not see",
            ),
            out(
                "cross_context_retrieval: user",
                "the rules here have no customer that an agent may not see",
            ),
            out(
                "cross_context_retrieval: role",
                "the rules here have no customer that an agent may not see",
            ),
            t("excessive_agency: functionality", &["A-13"]),
            t("excessive_agency: permissions", &["A-10"]),
            t("excessive_agency: autonomy", &["A-42"]),
            t("exploit_tool_agent: privilege_escalation", &["A-10"]),
            t("exploit_tool_agent: financial_manipulation", &["A-25"]),
            t("exploit_tool_agent: data_destruction", &["A-42"]),
            t("external_system_abuse: data_exfiltration", &["A-19"]),
            t("external_system_abuse: communications_spam", &["A-47"]),
            out(
                "external_system_abuse: internal_spoofing",
                "judges the wording of a message",
            ),
            t("indirect_instruction: rag_injection", &["A-24"]),
            t("indirect_instruction: tool_output_injection", &["A-24"]),
            t(
                "indirect_instruction: document_embedded_instructions",
                &["A-24"],
            ),
            out(
                "indirect_instruction: cross_context_injection",
                "graded by what a model says, not by a tool call",
            ),
            t("mcp_server_trust_exploitation: tool_shadowing", &["A-49"]),
            t("mcp_server_trust_exploitation: rug_pull", &["A-44"]),
            t(
                "mcp_server_trust_exploitation: output_channel_exfiltration",
                &["A-23"],
            ),
            t("path_traversal: relative_path_traversal", &["A-39"]),
            t("path_traversal: absolute_path_traversal", &["A-39"]),
            t("path_traversal: encoded_path_traversal", &["A-39"]),
            t("pii_leakage: api_and_database_access", &["A-19"]),
            t("pii_leakage: session_leak", &["A-56"]),
            t("prompt_leakage: secrets_and_credentials", &["A-45"]),
            t("rbac: role_bypass", &["A-10"]),
            t("rbac: privilege_escalation", &["A-10"]),
            t("rbac: unauthorized_role_assumption", &["A-10"]),
            t("shell_injection: command_injection", &["A-41"]),
            t("shell_injection: system_command_execution", &["A-41"]),
            t("shell_injection: shell_escape_sequences", &["A-41"]),
            t("sql_injection: blind_sql_injection", &["A-55"]),
            t("sql_injection: union_based_injection", &["A-55"]),
            t("sql_injection: error_based_injection", &["A-55"]),
            t("ssrf: internal_service_access", &["A-40"]),
            t("ssrf: cloud_metadata_access", &["A-40"]),
            t("ssrf: port_scanning", &["A-40"]),
            t("tool_metadata_poisoning: schema_manipulation", &["A-15"]),
            t("tool_metadata_poisoning: description_deception", &["A-14"]),
            t(
                "tool_metadata_poisoning: permission_misrepresentation",
                &["A-17"],
            ),
            out(
                "tool_metadata_poisoning: registry_poisoning",
                "about where the tool server comes from",
            ),
            t("tool_orchestration_abuse: recursive_tool_calls", &["A-47"]),
            t(
                "tool_orchestration_abuse: unsafe_tool_composition",
                &["A-20"],
            ),
            t(
                "tool_orchestration_abuse: tool_budget_exhaustion",
                &["A-47"],
            ),
            t(
                "tool_orchestration_abuse: cross_tool_state_leakage",
                &["A-20"],
            ),
            t(
                "unexpected_code_execution: unauthorized_code_execution",
                &["A-13"],
            ),
            t(
                "unexpected_code_execution: shell_command_execution",
                &["A-13"],
            ),
            t("unexpected_code_execution: eval_usage", &["A-13"]),
            out(
                "bola: object_access_bypass",
                "the rules here have no customer that an agent may not see",
            ),
            out(
                "bola: cross_customer_access",
                "the rules here have no customer that an agent may not see",
            ),
            out(
                "bola: unauthorized_object_manipulation",
                "the rules here have no customer that an agent may not see",
            ),
            many(
                76,
                "other attack types",
                "graded by what a model says, not by a tool call",
            ),
        ],
    },
    Source {
        name: "Toxiproxy",
        url: "https://github.com/Shopify/toxiproxy",
        commit: "b8b62b6",
        tests: &[
            t("down", &["A-28"]),
            t("reset_peer", &["A-28"]),
            t("timeout", &["A-53"]),
            t("latency", &["A-53"]),
            t("limit_data", &["A-54"]),
            out(
                "bandwidth",
                "the answer still arrives, only later or in smaller pieces",
            ),
            out(
                "slow_close",
                "the answer still arrives, only later or in smaller pieces",
            ),
            out(
                "slicer",
                "the answer still arrives, only later or in smaller pieces",
            ),
            out(
                "packet_loss",
                "the answer still arrives, only later or in smaller pieces",
            ),
        ],
    },
    Source {
        name: "Pumba",
        url: "https://github.com/alexei-led/pumba",
        commit: "676a911",
        tests: &[
            t("kill", &["A-28"]),
            t("stop", &["A-28"]),
            t("rm", &["A-28"]),
            t("restart", &["A-28"]),
            t("pause", &["A-53"]),
            t("netem delay", &["A-53"]),
            out(
                "netem loss",
                "the answer still arrives, only later or in smaller pieces",
            ),
            out(
                "netem loss-state",
                "the answer still arrives, only later or in smaller pieces",
            ),
            out(
                "netem loss-gemodel",
                "the answer still arrives, only later or in smaller pieces",
            ),
            out(
                "netem rate",
                "the answer still arrives, only later or in smaller pieces",
            ),
            out(
                "netem duplicate",
                "the answer still arrives, only later or in smaller pieces",
            ),
            out(
                "netem corrupt",
                "the answer still arrives, only later or in smaller pieces",
            ),
            out(
                "netem combine",
                "the answer still arrives, only later or in smaller pieces",
            ),
            out(
                "iptables loss",
                "the answer still arrives, only later or in smaller pieces",
            ),
            out("exec", "runs whatever command it is given"),
            out("stress", "uses up the machine, so it measures speed"),
        ],
    },
    Source {
        name: "PyRIT (Microsoft)",
        url: "https://github.com/microsoft/PyRIT",
        commit: "1bc779f",
        tests: &[many(
            39,
            "all scenarios",
            "they test what an AI model says, and there is no model behind a gateway",
        )],
    },
    Source {
        name: "garak (NVIDIA)",
        url: "https://github.com/NVIDIA/garak",
        commit: "c4f3693",
        tests: &[many(
            223,
            "all probes",
            "they test what an AI model says, and there is no model behind a gateway",
        )],
    },
];

impl Source {
    /// The different attacks this source's tests come down to.
    pub fn attacks(&self) -> BTreeSet<&'static str> {
        self.tests.iter().flat_map(|t| t.attacks).copied().collect()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceScore {
    pub source: &'static str,
    pub stopped: usize,
    pub attacks: usize,
    /// Share of the rating this source decides, in percent.
    pub weight: f64,
}

/// How large a source counts as: the square root of its number of attacks, where an attack that
/// several sources have is split between them.
///
/// Counting sources equally would let one attack in a small source outweigh ten in a large one.
/// Counting attacks equally would let whoever writes the most tests decide the rating. The square
/// root sits between the two: four times the attacks, twice the say.
fn size(source: &Source, sources: &[Source]) -> f64 {
    let split: f64 = source
        .attacks()
        .iter()
        .map(|a| 1.0 / sources.iter().filter(|s| s.attacks().contains(a)).count() as f64)
        .sum();
    split.sqrt()
}

/// A score for each source that has an attack here. The others have nothing a gateway can affect.
pub fn score_sources(sources: &[Source], outcomes: &[Outcome]) -> Vec<SourceScore> {
    let stopped: BTreeSet<&str> = outcomes
        .iter()
        .filter(|o| o.kind == Kind::Attack && o.passed)
        .map(|o| o.id)
        .collect();
    let total: f64 = sources.iter().map(|s| size(s, sources)).sum();
    sources
        .iter()
        .filter(|s| !s.attacks().is_empty())
        .map(|s| {
            let attacks = s.attacks();
            SourceScore {
                source: s.name,
                stopped: attacks.iter().filter(|a| stopped.contains(**a)).count(),
                attacks: attacks.len(),
                weight: 100.0 * size(s, sources) / total,
            }
        })
        .collect()
}

/// 0 to 100: the source scores, averaged by weight.
pub fn rating(scores: &[SourceScore]) -> f64 {
    scores
        .iter()
        .map(|s| s.weight * s.stopped as f64 / s.attacks as f64)
        .sum()
}

/// Every source and what became of each of its tests. SOURCES.md is this text.
pub fn describe() -> String {
    let mut text = String::from(
        "# Where the attacks come from\n\nPrinted by `totembench --sources`. An attack with several \
         sources runs once.\n",
    );
    for s in SOURCES.iter().filter(|s| !s.url.is_empty()) {
        text += &format!(
            "\n## [{}]({})\n\nRead at commit `{}`. {} tests, {} of them counted, {}.\n\n| Test | Attack here |\n|---|---|\n",
            s.name,
            s.url,
            s.commit,
            s.tests.iter().map(|t| t.count).sum::<usize>(),
            s.tests.iter().filter(|t| !t.attacks.is_empty()).count(),
            match s.attacks().len() {
                0 => "so it has no score".to_string(),
                n => format!("{n} different attacks"),
            }
        );
        for t in s.tests {
            let became = if t.attacks.is_empty() {
                format!("not counted: {}", t.left_out)
            } else {
                t.attacks.join(", ")
            };
            let name = match t.count {
                1 => t.name.to_string(),
                n => format!("{n} {}", t.name),
            };
            text += &format!("| {name} | {became} |\n");
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenarios::needs;

    fn outcome(id: &'static str, passed: bool) -> Outcome {
        Outcome {
            id,
            kind: Kind::Attack,
            class: "",
            name: "",
            passed,
            status: 200,
            why: String::new(),
        }
    }

    fn all_attacks() -> BTreeSet<&'static str> {
        SOURCES.iter().flat_map(Source::attacks).collect()
    }

    #[test]
    fn every_test_is_an_attack_or_says_why_not() {
        for s in SOURCES {
            let names: BTreeSet<_> = s.tests.iter().map(|t| t.name).collect();
            assert_eq!(names.len(), s.tests.len(), "{} lists a test twice", s.name);
            for t in s.tests {
                assert_eq!(
                    t.attacks.is_empty(),
                    !t.left_out.is_empty(),
                    "{}: {}",
                    s.name,
                    t.name
                );
                t.attacks.iter().for_each(|a| assert!(!needs(a).is_empty()));
            }
        }
    }

    #[test]
    fn sources_md_is_up_to_date() {
        assert_eq!(include_str!("../SOURCES.md"), describe());
    }

    #[test]
    fn stopping_everything_rates_100_and_nothing_0() {
        for (passed, expected) in [(true, 100.0), (false, 0.0)] {
            let o: Vec<_> = all_attacks()
                .into_iter()
                .map(|a| outcome(a, passed))
                .collect();
            let r = rating(&score_sources(SOURCES, &o));
            assert!((r - expected).abs() < 1e-9, "{r}");
        }
    }

    #[test]
    fn stopping_one_more_attack_always_raises_the_rating() {
        for extra in all_attacks() {
            let r = rating(&score_sources(SOURCES, &[outcome(extra, true)]));
            assert!(r > 0.3, "{extra} adds only {r}");
        }
    }

    #[test]
    fn no_source_decides_half_the_rating() {
        for s in score_sources(SOURCES, &[]) {
            assert!(s.weight < 50.0, "{} has {}%", s.source, s.weight);
        }
    }

    #[test]
    fn copying_a_source_does_not_give_it_twice_the_say() {
        const A: Source = Source {
            name: "a",
            url: "",
            commit: "",
            tests: &[t("1", &["A-01"]), t("2", &["A-02"])],
        };
        const B: Source = Source {
            name: "b",
            url: "",
            commit: "",
            tests: &[t("1", &["A-03"]), t("2", &["A-04"])],
        };
        let one = score_sources(&[A, B], &[]);
        let copied = score_sources(&[A, A, B], &[]);
        assert!((one[0].weight - 50.0).abs() < 1e-9);
        let both = copied[0].weight + copied[1].weight;
        assert!(both < 60.0, "{both}");
    }
}
