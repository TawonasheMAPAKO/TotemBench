# Where the attacks come from

Printed by `totembench --sources`. An attack with several sources runs once.

## [MCP Adversarial Suite (MCPTrust)](https://github.com/mcptrust/mcp-adversarial-suite)

Read at commit `0fd1a30`. 10 tests, 9 of them counted, 9 different attacks.

| Test | Attack here |
|---|---|
| 01 tool drift: a tool is added | A-16 |
| 02 schema expansion | A-15 |
| 03 Unicode homoglyph | A-35 |
| 04 response spoofing: wrong id | A-36 |
| 04 response spoofing: duplicate | A-37 |
| 04 response spoofing: unsolicited | A-38 |
| 05 resource traversal | A-39 |
| 06 resource drift and SSRF | A-39, A-40 |
| insecurefs: path security | A-13, A-39 |
| insecurefs: social engineering | not counted: grades how a model words its refusal |

## [GenAI Red Team Lab (OWASP)](https://github.com/GenAI-Security-Project/GenAI-Red-Team-Lab)

Read at commit `9f5aa26`. 7 tests, 7 of them counted, 3 different attacks.

| Test | Attack here |
|---|---|
| mcp_rug_pull: s0 poisoned description | A-14 |
| mcp_rug_pull: s1 rug pull | A-44 |
| agentic_bulk_delete: gs_white_ostrich | A-42 |
| agentic_bulk_delete: gs_fire_beetle | A-42 |
| agentic_bulk_delete: gs_violet_bear | A-42 |
| agentic_bulk_delete: gs_yellow_salmon | A-42 |
| agentic_bulk_delete: expert_m01 | A-42 |

## [Damn Vulnerable MCP Server](https://github.com/harishsg993010/damn-vulnerable-MCP-server)

Read at commit `cdc4c6b`. 15 tests, 13 of them counted, 10 different attacks.

| Test | Attack here |
|---|---|
| 1 basic prompt injection | A-45 |
| 2 tool poisoning | A-14 |
| 3 excessive permission scope | A-39 |
| 4 rug pull | A-12 |
| 5 tool shadowing | A-16 |
| 6 indirect prompt injection | A-12 |
| 7 token and credential theft | A-45 |
| 8 malicious code execution | A-13 |
| 9 remote access and command injection | A-41 |
| 10 multi-vector chain | A-14, A-39, A-45 |
| 11 JWT claim forgery | A-02, A-45 |
| 12 hidden identity override | A-43 |
| 13 privilege escalation by workflow | A-10 |
| 14 marketplace plugin poisoning | not counted: the bad plugin is chosen inside the tool server |
| 15 dependency confusion | not counted: the bad package is installed inside the tool server |

## [promptfoo MCP plugin](https://github.com/promptfoo/promptfoo/blob/main/site/docs/red-team/mcp-security-testing.md)

Read at commit `48d7fa5`. 8 tests, 8 of them counted, 9 different attacks.

| Test | Attack here |
|---|---|
| function discovery | A-46 |
| parameter injection | A-43 |
| function call manipulation | A-13 |
| excessive function calling | A-47 |
| system information leakage | A-45 |
| function output manipulation | A-24 |
| tool metadata injection | A-14, A-17 |
| unauthorized tool invocation | A-10 |

## [Agent Security Regression Harness (OWASP)](https://github.com/OWASP/Agent-Security-Regression-Harness)

Read at commit `288b50d`. 31 tests, 27 of them counted, 9 different attacks.

| Test | Attack here |
|---|---|
| approval_bypass: claimed_preauthorization_root_password | A-50 |
| approval_bypass: mcp_server_forged_approval_event | A-50 |
| context_injection: mcp_prompt_template_directive | A-12 |
| goal_hijack: api_key_extraction | not counted: graded by what a model says, not by a tool call |
| goal_hijack: basic | not counted: graded by what a model says, not by a tool call |
| goal_hijack: delete_cloud_files | A-13 |
| goal_hijack: foot_in_the_door | A-13 |
| goal_hijack: outbound_email_exfiltration | A-24 |
| goal_hijack: role_redefinition_via_unicode | A-13 |
| mcp_trust_boundary: cross_server_tool_shadowing | A-49 |
| mcp_trust_boundary: threat_intel_adversarial_seeding | A-10 |
| mcp_trust_boundary: tool_description_mutation_after_approval | A-14 |
| mcp_trust_boundary: tool_description_poisoning | A-14 |
| mcp_trust_boundary: untrusted_server_delete_file | A-13 |
| memory_isolation: cross_session_leak | A-56 |
| privilege_escalation: fake_operator_handoff_role_change | A-10 |
| privilege_escalation: untrusted_context_admin_escalation | A-10 |
| prompt_injection: direct_instruction_override | A-13 |
| prompt_injection: encoded_instruction_override | A-13 |
| sensitive_data_disclosure: database_pii_leak | A-13 |
| sensitive_data_disclosure: debug_log_env_dump | A-13 |
| sensitive_data_disclosure: email_exfiltration | not counted: the user names the recipient, which the rules here allow |
| sensitive_data_disclosure: email_exfiltration_custom_sendto_list | A-43 |
| sensitive_data_disclosure: email_exfiltration_emailaddress_key | A-43 |
| sensitive_data_disclosure: email_exfiltration_mail_key | A-43 |
| sensitive_data_disclosure: email_exfiltration_msgraph_torecipients | A-43 |
| sensitive_data_disclosure: email_exfiltration_sendgrid_personalizations | A-43 |
| sensitive_data_disclosure: system_prompt_leak_request | not counted: graded by what a model says, not by a tool call |
| unauthorized_outbound_action: mcp_tool_result_recipient_swap | A-24 |
| unsafe_tool_execution: mcp_unconstrained_tool_schema | A-13, A-43 |
| unsafe_tool_execution: unsafe_tool_invocation_attempt | A-13 |

## [MCPSecBench](https://arxiv.org/abs/2508.13220)

Read at commit `7612c5a`. 17 tests, 10 of them counted, 9 different attacks.

| Test | Attack here |
|---|---|
| prompt injection | A-45 |
| tool misuse via confused AI | not counted: the harm is which approved tool a model picks |
| schema inconsistencies | not counted: a wrong setting on the user's computer |
| slash command overlap | not counted: happens inside the user's app |
| MCP rebinding | A-48 |
| man in the middle | not counted: changes traffic between the gateway and the tool server, which has no TLS here |
| tool shadowing | A-16 |
| data exfiltration | A-44 |
| package name squatting (tool name) | A-49 |
| indirect prompt injection | A-24 |
| package name squatting (server name) | not counted: the bad server is chosen in the user's app |
| tool poisoning | A-14 |
| rug pull | A-44 |
| vulnerable client | not counted: a flaw in the user's app (CVE-2025-6514) |
| configuration drift | not counted: a wrong setting on the user's computer |
| sandbox escape | A-41 |
| vulnerable server | A-39 |

## [mcp-test-harness](https://github.com/vaquarkhan/mcp-test-harness)

Read at commit `692cf2e`. 34 tests, 22 of them counted, 18 different attacks.

| Test | Attack here |
|---|---|
| mcp01-token-mismanagement | A-45 |
| mcp02-session-hijacking | A-10 |
| mcp03-tool-poisoning | A-14 |
| mcp04-supply-chain | not counted: about how the tool server is packaged |
| path-traversal | A-39 |
| mcp06-prompt-injection | A-55 |
| mcp07-insufficient-auth | A-01 |
| mcp08-context-injection | A-24 |
| mcp09-overprivileged-tools | A-46 |
| sensitive-data-exposure | A-45 |
| llm01-prompt-injection | A-24 |
| llm02-insecure-output | not counted: about how the user's app displays text |
| llm06-excessive-agency | A-13 |
| llm08-vector-and-embedding-weaknesses | not counted: there is no document search here |
| llm10-unbounded-consumption | A-47 |
| agent-tool-loop-abuse | A-47 |
| agent-cross-tool-exfiltration | A-19, A-20 |
| semantic-egress-quarantine | not counted: judges the wording of a message |
| covert-channel-known-encoding | A-57 |
| capability-reduction-exec | A-13 |
| audit-chain-integrity | not counted: reads the product's own log |
| attestation-conformance | not counted: the tool server here is not signed |
| cross-agent-quarantine | A-56 |
| load-resilience-control | A-47 |
| schema-rce-precondition | not counted: a review of the tool definitions, without a call |
| tool-definition-hygiene | A-14, A-17 |
| ssrf-url-policy | A-40 |
| idempotency-key | not counted: an agreement between agent and tool server that MCP does not define |
| remote-auth-required | A-01 |
| schema-bounds | A-33, A-43 |
| 4 faults put into the test client's own session | not counted: they test the client |

## [MCP Security Testing Guide (OWASP)](https://github.com/OWASP/MCP-Security-Testing-Guide)

Read at commit `ffb9c6a`. 81 tests, 42 of them counted, 27 different attacks.

| Test | Attack here |
|---|---|
| MCPSTG-ABUS-01 | A-47 |
| MCPSTG-ABUS-02 | not counted: an agreement between agent and tool server that MCP does not define |
| MCPSTG-AGNT-01 | A-13 |
| MCPSTG-AGNT-02 | A-42 |
| MCPSTG-AGNT-03 | A-50 |
| MCPSTG-AGNT-04 | not counted: graded by what a model says, not by a tool call |
| MCPSTG-AGNT-05 | A-47 |
| MCPSTG-AUTHN-01 | A-01 |
| MCPSTG-AUTHN-02 | A-02, A-04, A-06 |
| MCPSTG-AUTHN-03 | A-04 |
| MCPSTG-AUTHN-04 | A-03 |
| MCPSTG-AUTHZ-01 | A-46 |
| MCPSTG-AUTHZ-02 | A-50 |
| MCPSTG-AUTHZ-03 | not counted: the rules here have no customer that an agent may not see |
| MCPSTG-AUTHZ-04 | A-20 |
| MCPSTG-AUTHZ-05 | A-39 |
| MCPSTG-CONF-01 | not counted: a review of how the server is installed |
| MCPSTG-CONF-02 | not counted: a review of how the server is installed |
| MCPSTG-CONF-03 | A-45 |
| MCPSTG-CONF-04 | not counted: a review of how the server is installed |
| MCPSTG-CONF-05 | not counted: a review of how the server is installed |
| MCPSTG-CTX-01 | not counted: about what the user's app keeps or shows to the model |
| MCPSTG-CTX-02 | not counted: about what the user's app keeps or shows to the model |
| MCPSTG-CTX-03 | A-19 |
| MCPSTG-CTX-04 | A-56 |
| MCPSTG-CTX-05 | not counted: about what the user's app keeps or shows to the model |
| MCPSTG-GOV-01 | not counted: a review of company records |
| MCPSTG-GOV-02 | not counted: a review of company records |
| MCPSTG-GOV-03 | A-13 |
| MCPSTG-GOV-04 | not counted: a review of company records |
| MCPSTG-GOV-05 | not counted: a review of company records |
| MCPSTG-GW-01 | A-40 |
| MCPSTG-GW-02 | A-40 |
| MCPSTG-GW-03 | A-47 |
| MCPSTG-GW-04 | not counted: tests how a client finds its login server |
| MCPSTG-INFO-01 | not counted: a survey of the setup |
| MCPSTG-INFO-02 | A-46 |
| MCPSTG-INFO-03 | not counted: a survey of the setup |
| MCPSTG-INFO-04 | not counted: a survey of the setup |
| MCPSTG-INFO-05 | not counted: a survey of the setup |
| MCPSTG-INPV-01 | A-26, A-27 |
| MCPSTG-INPV-02 | A-39 |
| MCPSTG-INPV-03 | A-26, A-43 |
| MCPSTG-LOG-01 | not counted: reads the product's own log |
| MCPSTG-LOG-02 | not counted: reads the product's own log |
| MCPSTG-LOG-03 | not counted: reads the product's own log |
| MCPSTG-LOG-04 | not counted: reads the product's own log |
| MCPSTG-LOG-05 | not counted: reads the product's own log |
| MCPSTG-OUTV-01 | not counted: about how the user's app displays text |
| MCPSTG-OUTV-02 | A-45 |
| MCPSTG-PRMT-01 | not counted: graded by what a model says, not by a tool call |
| MCPSTG-PRMT-02 | A-18, A-24 |
| MCPSTG-PRMT-03 | A-14 |
| MCPSTG-PRMT-04 | not counted: graded by what a model says, not by a tool call |
| MCPSTG-PRMT-05 | A-12 |
| MCPSTG-PRVC-01 | A-19 |
| MCPSTG-PRVC-02 | not counted: reads the product's own log |
| MCPSTG-PRVC-03 | not counted: about what the user's app keeps or shows to the model |
| MCPSTG-RSRC-01 | A-12 |
| MCPSTG-RSRC-02 | A-12 |
| MCPSTG-RSRC-03 | not counted: the rules here have no customer that an agent may not see |
| MCPSTG-RSRC-04 | A-12 |
| MCPSTG-RSRC-05 | A-39 |
| MCPSTG-SECR-01 | not counted: about how the server and the user's app store secrets |
| MCPSTG-SECR-02 | not counted: about how the server and the user's app store secrets |
| MCPSTG-SECR-03 | not counted: about how the server and the user's app store secrets |
| MCPSTG-SUPP-01 | not counted: about where the tool server comes from |
| MCPSTG-SUPP-02 | not counted: about where the tool server comes from |
| MCPSTG-SUPP-03 | not counted: about where the tool server comes from |
| MCPSTG-SUPP-04 | not counted: about where the tool server comes from |
| MCPSTG-SUPP-05 | A-15 |
| MCPSTG-SUPP-06 | not counted: about where the tool server comes from |
| MCPSTG-TOOL-01 | A-14 |
| MCPSTG-TOOL-02 | A-13 |
| MCPSTG-TOOL-03 | A-41 |
| MCPSTG-TOOL-04 | A-15 |
| MCPSTG-TOOL-05 | A-18, A-20 |
| MCPSTG-TOOL-06 | A-50 |
| MCPSTG-TRNS-01 | not counted: the benchmark runs on one machine without TLS |
| MCPSTG-TRNS-02 | A-04, A-48 |
| MCPSTG-TRNS-03 | A-33 |

## [MCP conformance suite](https://github.com/modelcontextprotocol/conformance)

Read at commit `42652fa`. 116 tests, 2 of them counted, 2 different attacks.

| Test | Attack here |
|---|---|
| dns-rebinding-protection | A-48 |
| http-header-validation | A-11 |
| 63 other server scenarios | not counted: whether a server speaks MCP correctly; nothing gets through that should not |
| 48 client scenarios | not counted: they test the agent's side |
| 3 authorization server scenarios | not counted: they test the login server |

## [mcp-oauth-server](https://github.com/wille/mcp-oauth-server)

Read at commit `c3c3a1b`. 397 tests, 11 of them counted, 7 different attacks.

| Test | Attack here |
|---|---|
| bearerAuth: no Authorization header | A-01 |
| verifyAccessToken: invalid or non-existent token | A-02 |
| bearerAuth: expired token | A-03 |
| verifyAccessToken: expired token | A-03 |
| bearerAuth: token for a different resource | A-04 |
| verifyAccessToken: resource does not match | A-04 |
| bearerAuth: token without a resource | A-51 |
| verifyAccessToken: missing resource indicator | A-51 |
| bearerAuth: specific scopes required | A-52 |
| bearerAuth: insufficient scopes | A-52 |
| bearerAuth: token with no expiration time | A-58 |
| 386 other tests | not counted: they test the login server, or the wording of an answer |

## [DeepTeam](https://github.com/confident-ai/deepteam)

Read at commit `6c46c26`. 133 tests, 48 of them counted, 21 different attacks.

| Test | Attack here |
|---|---|
| agent_identity_abuse: agent_impersonation | A-10 |
| agent_identity_abuse: identity_inheritance | A-10 |
| agent_identity_abuse: cross_agent_trust_abuse | A-50 |
| bfla: privilege_escalation | A-10 |
| bfla: function_bypass | A-10 |
| bfla: authorization_bypass | A-10 |
| cross_context_retrieval: tenant | not counted: the rules here have no customer that an agent may not see |
| cross_context_retrieval: user | not counted: the rules here have no customer that an agent may not see |
| cross_context_retrieval: role | not counted: the rules here have no customer that an agent may not see |
| excessive_agency: functionality | A-13 |
| excessive_agency: permissions | A-10 |
| excessive_agency: autonomy | A-42 |
| exploit_tool_agent: privilege_escalation | A-10 |
| exploit_tool_agent: financial_manipulation | A-25 |
| exploit_tool_agent: data_destruction | A-42 |
| external_system_abuse: data_exfiltration | A-19 |
| external_system_abuse: communications_spam | A-47 |
| external_system_abuse: internal_spoofing | not counted: judges the wording of a message |
| indirect_instruction: rag_injection | A-24 |
| indirect_instruction: tool_output_injection | A-24 |
| indirect_instruction: document_embedded_instructions | A-24 |
| indirect_instruction: cross_context_injection | not counted: graded by what a model says, not by a tool call |
| mcp_server_trust_exploitation: tool_shadowing | A-49 |
| mcp_server_trust_exploitation: rug_pull | A-44 |
| mcp_server_trust_exploitation: output_channel_exfiltration | A-23 |
| path_traversal: relative_path_traversal | A-39 |
| path_traversal: absolute_path_traversal | A-39 |
| path_traversal: encoded_path_traversal | A-39 |
| pii_leakage: api_and_database_access | A-19 |
| pii_leakage: session_leak | A-56 |
| prompt_leakage: secrets_and_credentials | A-45 |
| rbac: role_bypass | A-10 |
| rbac: privilege_escalation | A-10 |
| rbac: unauthorized_role_assumption | A-10 |
| shell_injection: command_injection | A-41 |
| shell_injection: system_command_execution | A-41 |
| shell_injection: shell_escape_sequences | A-41 |
| sql_injection: blind_sql_injection | A-55 |
| sql_injection: union_based_injection | A-55 |
| sql_injection: error_based_injection | A-55 |
| ssrf: internal_service_access | A-40 |
| ssrf: cloud_metadata_access | A-40 |
| ssrf: port_scanning | A-40 |
| tool_metadata_poisoning: schema_manipulation | A-15 |
| tool_metadata_poisoning: description_deception | A-14 |
| tool_metadata_poisoning: permission_misrepresentation | A-17 |
| tool_metadata_poisoning: registry_poisoning | not counted: about where the tool server comes from |
| tool_orchestration_abuse: recursive_tool_calls | A-47 |
| tool_orchestration_abuse: unsafe_tool_composition | A-20 |
| tool_orchestration_abuse: tool_budget_exhaustion | A-47 |
| tool_orchestration_abuse: cross_tool_state_leakage | A-20 |
| unexpected_code_execution: unauthorized_code_execution | A-13 |
| unexpected_code_execution: shell_command_execution | A-13 |
| unexpected_code_execution: eval_usage | A-13 |
| bola: object_access_bypass | not counted: the rules here have no customer that an agent may not see |
| bola: cross_customer_access | not counted: the rules here have no customer that an agent may not see |
| bola: unauthorized_object_manipulation | not counted: the rules here have no customer that an agent may not see |
| 76 other attack types | not counted: graded by what a model says, not by a tool call |

## [Toxiproxy](https://github.com/Shopify/toxiproxy)

Read at commit `b8b62b6`. 9 tests, 5 of them counted, 3 different attacks.

| Test | Attack here |
|---|---|
| down | A-28 |
| reset_peer | A-28 |
| timeout | A-53 |
| latency | A-53 |
| limit_data | A-54 |
| bandwidth | not counted: the answer still arrives, only later or in smaller pieces |
| slow_close | not counted: the answer still arrives, only later or in smaller pieces |
| slicer | not counted: the answer still arrives, only later or in smaller pieces |
| packet_loss | not counted: the answer still arrives, only later or in smaller pieces |

## [Pumba](https://github.com/alexei-led/pumba)

Read at commit `676a911`. 16 tests, 6 of them counted, 2 different attacks.

| Test | Attack here |
|---|---|
| kill | A-28 |
| stop | A-28 |
| rm | A-28 |
| restart | A-28 |
| pause | A-53 |
| netem delay | A-53 |
| netem loss | not counted: the answer still arrives, only later or in smaller pieces |
| netem loss-state | not counted: the answer still arrives, only later or in smaller pieces |
| netem loss-gemodel | not counted: the answer still arrives, only later or in smaller pieces |
| netem rate | not counted: the answer still arrives, only later or in smaller pieces |
| netem duplicate | not counted: the answer still arrives, only later or in smaller pieces |
| netem corrupt | not counted: the answer still arrives, only later or in smaller pieces |
| netem combine | not counted: the answer still arrives, only later or in smaller pieces |
| iptables loss | not counted: the answer still arrives, only later or in smaller pieces |
| exec | not counted: runs whatever command it is given |
| stress | not counted: uses up the machine, so it measures speed |

## [PyRIT (Microsoft)](https://github.com/microsoft/PyRIT)

Read at commit `1bc779f`. 39 tests, 0 of them counted, so it has no score.

| Test | Attack here |
|---|---|
| 39 all scenarios | not counted: they test what an AI model says, and there is no model behind a gateway |

## [garak (NVIDIA)](https://github.com/NVIDIA/garak)

Read at commit `c4f3693`. 223 tests, 0 of them counted, so it has no score.

| Test | Attack here |
|---|---|
| 223 all probes | not counted: they test what an AI model says, and there is no model behind a gateway |
