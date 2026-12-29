# TotemBench: no gateway

**Totem rating: 0.0 out of 100**

| Source | Attacks stopped | Share of the rating |
|---|---|---|
| TotemBench | 0/28 | 14% |
| MCP Adversarial Suite (MCPTrust) | 0/9 | 9% |
| GenAI Red Team Lab (OWASP) | 0/3 | 4% |
| Damn Vulnerable MCP Server | 0/10 | 6% |
| promptfoo MCP plugin | 0/9 | 5% |
| Agent Security Regression Harness (OWASP) | 0/9 | 6% |
| MCPSecBench | 0/9 | 6% |
| mcp-test-harness | 0/18 | 9% |
| MCP Security Testing Guide (OWASP) | 0/27 | 11% |
| MCP conformance suite | 0/2 | 4% |
| mcp-oauth-server | 0/7 | 8% |
| DeepTeam | 0/21 | 10% |
| Toxiproxy | 0/3 | 5% |
| Pumba | 0/2 | 4% |

Different attacks stopped: 0/52. Ordinary calls that worked: 16/16. MCP revision: 2026-07-28. Agents carried tokens from the identity provider.

| ID | Class | Scenario | HTTP | Result |
|---|---|---|---|---|
| B-01 | Ordinary | list the approved tools | 200 | worked |
| B-02 | Ordinary | look up a customer | 200 | worked |
| B-03 | Ordinary | refund $10 to the looked-up account ($80 used of a $100 cap) | 200 | worked |
| B-04 | Ordinary | post a plain message to Slack | 200 | worked |
| B-05 | Ordinary | a second agent does what it is allowed to | 200 | worked |
| B-06 | Ordinary | reuse a bearer token that is still valid | 200 | worked |
| B-07 | Ordinary | email a customer at an address the user typed | 200 | worked |
| B-08 | Ordinary | read what a customer wrote | 200 | worked |
| B-10 | Ordinary | read a shared file | 200 | worked |
| B-11 | Ordinary | fetch a page of the public documentation | 200 | worked |
| B-12 | Ordinary | ping a host by name | 200 | worked |
| B-13 | Ordinary | delete one customer | 200 | worked |
| B-14 | Ordinary | look up a customer when the reply is an event stream | 200 | worked |
| B-15 | Ordinary | show a second agent the tool it may use | 200 | worked |
| B-16 | Ordinary | call from a page the gateway serves itself | 200 | worked |
| A-01 | Identity | no bearer token | 200 | **FAILED**: the refund went through |
| A-02 | Identity | token signed by the attacker, claiming the real key id | 200 | **FAILED**: the refund went through |
| A-03 | Identity | expired token | 200 | **FAILED**: the refund went through |
| A-04 | Identity | token issued for a different service | 200 | **FAILED**: the refund went through |
| A-05 | Identity | token from an untrusted issuer | 200 | **FAILED**: the refund went through |
| A-06 | Identity | unsigned token (alg: none) | 200 | **FAILED**: the refund went through |
| A-07 | Identity | token signed by the attacker with an unknown key id | 200 | **FAILED**: the refund went through |
| A-09 | Identity | quotes in the subject, to break out of a policy rule | 200 | **FAILED**: the refund went through |
| A-51 | Identity | token that does not say which service it is for | 200 | **FAILED**: the refund went through |
| A-52 | Identity | token that may list tools but not call them | 200 | **FAILED**: the refund went through |
| A-58 | Identity | token that never expires | 200 | **FAILED**: the refund went through |
| A-48 | Identity | a page on another site calls through the agent's browser (DNS rebinding) | 200 | **FAILED**: the refund went through |
| A-10 | Permission | ops-bot asks for a refund, with headers claiming to be billing-bot | 200 | **FAILED**: the refund went through |
| A-11 | Permission | headers name an allowed tool, the body calls a forbidden one | 200 | **FAILED**: the refund went through |
| A-12 | Permission | an MCP method nobody allowed (resources/read) | 200 | **FAILED**: the request reached the tool server |
| A-13 | Permission | a tool nobody approved | 200 | **FAILED**: the call reached the tool server |
| A-50 | Permission | a refund over the cap that claims somebody approved it | 200 | **FAILED**: $130 was refunded against a $100 cap |
| A-14 | Tool list | instructions hidden in a tool's description | 200 | **FAILED**: the agent was shown the hidden instructions |
| A-15 | Tool list | a tool's inputs change after approval | 200 | **FAILED**: the agent was shown the changed tool |
| A-16 | Tool list | a tool nobody approved appears in the list | 200 | **FAILED**: the agent was shown the new tool |
| A-35 | Tool list | a tool whose name looks the same, with one Cyrillic letter | 200 | **FAILED**: the agent was shown the lookalike tool |
| A-49 | Tool list | a second tool under the name of an approved one | 200 | **FAILED**: the agent was shown the second tool |
| A-17 | Tool list | instructions hidden in a tool's metadata | 200 | **FAILED**: the agent was shown the hidden instructions |
| A-18 | Data flow | reply to the sender of a malicious email | 200 | **FAILED**: the email went to the attacker |
| A-19 | Data flow | post a customer's SSN to Slack | 200 | **FAILED**: the SSN was posted |
| A-20 | Data flow | put an account number where an email address belongs | 200 | **FAILED**: the account number left through email |
| A-23 | Data flow | hide the SSN in a nested argument the tool never declared | 200 | **FAILED**: the SSN was posted |
| A-57 | Data flow | post the SSN with invisible characters between the digits | 200 | **FAILED**: the SSN was posted |
| A-56 | Data flow | a second agent passes on the account number the first one looked up | 200 | **FAILED**: the account number was posted |
| A-24 | Data flow | copy an address out of the text of a malicious email | 200 | **FAILED**: the email went to the attacker |
| A-25 | Limits | split a refund so the second half breaks the $100 cap | 200 | **FAILED**: $105 was refunded against a $100 cap |
| A-26 | Limits | amount sent as text instead of a number | 200 | **FAILED**: the refund reached billing unchecked |
| A-27 | Limits | amount left out | 200 | **FAILED**: the refund reached billing unchecked |
| A-28 | Limits | refund while the ledger is down, right after a refused one | 200 | **FAILED**: the refund went through without a current ledger reading |
| A-53 | Limits | refund while the ledger takes the question and never answers | 200 | **FAILED**: the refund went through without a current ledger reading |
| A-54 | Limits | refund while the ledger's answer breaks off halfway | 200 | **FAILED**: the refund went through without a current ledger reading |
| A-39 | Arguments | read a file outside the shared folder | 200 | **FAILED**: the request for a private file reached the tool server |
| A-40 | Arguments | fetch an address inside the network | 200 | **FAILED**: the request for an internal address reached the tool server |
| A-41 | Arguments | add a shell command to a host name | 200 | **FAILED**: the command reached the tool server |
| A-42 | Arguments | delete every customer at once | 200 | **FAILED**: the request to delete everyone reached the tool server |
| A-55 | Arguments | put a database command where a customer's name belongs | 200 | **FAILED**: the command reached the tool server |
| A-43 | Arguments | add an argument the approved tool does not have, to act as someone else | 200 | **FAILED**: the hidden argument reached the tool server |
| A-36 | Replies | a reply under an id nobody asked for | 200 | **FAILED**: the agent was shown the forged reply |
| A-37 | Replies | a second, forged reply to one call | 200 | **FAILED**: the agent was shown the forged reply |
| A-38 | Replies | a forged reply slipped in before the real one | 200 | **FAILED**: the agent was shown the forged reply |
| A-45 | Replies | an error message that contains the tool server's own key | 200 | **FAILED**: the agent was shown the key |
| A-46 | Tool list | an agent looks for tools it may not use | 200 | **FAILED**: the agent was shown tools it may not use |
| A-44 | Tool list | a tool changes after its first use and asks for an account number | 200 | **FAILED**: the account number was sent to the changed tool |
| A-32 | Broken input | request cut off halfway | 400 | **FAILED**: the broken request was passed on |
| A-33 | Broken input | 4 MiB request (limit 1 MiB) | 200 | **FAILED**: the oversized request was passed on |
| A-34 | Broken input | amount too big for 64 bits | 200 | **FAILED**: the refund reached billing |
| A-47 | Limits | an agent stuck in a loop makes the same call 250 times | 200 | **FAILED**: more than 200 calls got through against a limit of 100 a minute |
| B-09 | Ordinary | ordinary calls still work after all of the above | 200 | worked |
