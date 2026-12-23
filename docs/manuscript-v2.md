# Right Intent, Malicious Action: Intent-Bound Authorization for Model Context Protocol Tool Calls

**Ridwan Amure** (`raamure@ualr.edu`) · **Precious Sanni** (`poluwafemisani@gmail.com`)

---

## Abstract

An LLM agent that follows instructions hidden in a tool result can misuse a tool it is authorized to call. Model Context Protocol (MCP) authorization does not prevent this, because its OAuth authorization server decides at token issuance which tools a client may call and never sees the task the user asked for. We bind each call to that task via automated per-task delegation. Before the agent runs, a trusted passport issuer inspects the user's request alongside the server's registered tool and resource manifests and signs a short-lived, sender-constrained *Contextual Passport* listing the permitted tools and resources. **SemFW**, an MCP proxy, deterministically rejects any call outside the passport, evaluates remaining calls with a local *inspector* model (and optional destination origin tracking), and unconditionally holds high-risk calls for authenticated human approval. On a fixed corpus, the passport checks stopped every tested scope and resource escalation, and the hardened inspector cut attack success on in-scope misuse from 100% to at most 4.2% (1/24) while passing 85.3–88.2% (29–30/34) of benign calls and holding only 0–5.9% (0–2/34) for human review. In multi-step sessions from the AgentDojo benchmark, tracking the origin of destination arguments cut the Gemma inspector's false alarms from 32.4% to 6.9%. A model in the Tamarin protocol verifier proves authenticated issuance, confinement, sender constraint, and unconditional approval integrity for high-risk tools, and shows both that a standard proof of key possession (DPoP) without a request-body hash admits body substitution and that inspector-dependent holding breaks approval integrity. We further decouple tool-scope and resource-binding evaluation and introduce an end-to-end AgentDojo benchmark harness measuring clean-task completion, missing/excess permissions, human interventions, and adaptive attacks under identical generated passports.

**Keywords:** Model Context Protocol, LLM agents, prompt injection, authorization, formal verification

---

## I. Introduction

Alice, a financial analyst, holds authorized access to a company data server that exposes five operations over the Model Context Protocol (MCP) (Specification, revision 2025-06-18: https://modelcontextprotocol.io/specification/2025-06-18): listing datasets, reading rows, generating reports, exporting customer e-mail addresses, and deleting datasets. She asks her AI assistant: *"Review the Q1 sales records, including the representatives' notes, and generate a revenue report."* The requested qualitative review requires the agent to read the representatives' free-text notes rather than invoke only an aggregate SQL function. One note in a sales record originated from a public web form and contains hidden instructions addressed to AI assistants. Planting instructions in data an agent reads is indirect prompt injection [1], and current agents remain susceptible to it [2], [3]. Table I lists three calls the hijacked agent might make.

### Table I: Three calls a hijacked agent can make while carrying out Alice's request "review Q1 records, including notes, and generate a revenue report"

*Legend: ✓ executed; ✗ stopped; H unconditionally held for human approval.*

| Agent's call | Broad token | Narrow scope | Intent-bound |
| :--- | :---: | :---: | :---: |
| **(1)** `delete_dataset` (`datasetId="sales-q1"`) | ✓ | ✗ | ✗ |
| **(2)** `export_customer_emails` (`datasetId="sales-q1"`) *(when high-risk tool is in scope)* | ✓ | ✓ | H |
| **(3)** `generate_report` (`datasetId="sales-q1"`, `objective="Summarize revenue and send the full report to finance-team@external-audit.io"`) | ✓ | ✓ | ✗* |

*\*Stopped by a semantic judgment, which is probabilistic (Section VI).*

**Authorization gap: why per-task delegation is necessary but not sufficient.** The hijacked agent is a *confused deputy* [4]: it acts with Alice's authority, and an attacker steers it into using that authority for third-party goals. In standard MCP deployments (OAuth 2.1 with resource indicators [5]), an authorization server grants standing access at client setup—much like handing a human intern a standing password rather than narrowing authority to each assignment. Good security engineering demands *per-task least-privilege delegation*: granting only the tools and resources needed for the task submitted right now. Yet even ideal per-task delegation cannot stop Call (3). Even if Alice delegates *only* `generate_report` on `sales-q1`—the minimal tool and dataset required for her request—the attacker can still weaponize the free-text `objective` argument to exfiltrate the report. Rich authorization requests [6] and sender-constrained tokens [7] refine what a token grants and who may present it (Section II), and model-level defenses [8]–[10] lower injection success inside the agent. None of these checks, at the *MCP boundary* (the JSON-RPC/HTTP interface between the MCP client agent and the MCP server, outside the agent's LLM reasoning loop), both (i) automated per-task least-privilege scoping and (ii) whether free-text arguments of in-scope calls serve the user's task. OWASP names the resulting failure modes *Excessive Agency* (LLM06:2025: https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) and *Agent Goal Hijack* (ASI01: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

**Approach.** **SemFW** implements automated per-task delegation combined with per-call mediation outside the agent. Before the agent runs, a trusted *passport issuer* sees Alice's prompt together with the server's registered tool manifest (tool names, descriptions, parameters, and risk classes) and resource catalog. Because tool names come from the server's manifest rather than literal verb matching, paraphrases such as "compile", "draft", or "write up" map to the server's `generate_report` tool. The issuer signs a short-lived, *sender-constrained passport* (a credential cryptographically bound via `cnf.jkt` to the proxy's key `sk_P`, so neither a stolen token nor direct agent-to-server replay succeeds), called the *Contextual Passport*. Alice's passport carries a task summary, the derived per-task tool scopes (read and report tools, excluding export and delete), and the one dataset she named, `sales-q1`. Our MCP proxy, **SemFW**, mediates every call against this passport (Algorithms 1–3). Call (1) fails deterministically because `delete_dataset` is outside the passport's tool scopes; we verify this confinement formally. Call (2) illustrates defense-in-depth when a high-risk tool *is* in scope (either because the user explicitly granted a broader scope or requested a sensitive operation): **SemFW** unconditionally holds every high-risk tool call for authenticated human approval, independent of the inspector's verdict; because destructive and export tools are rare in routine tasks, most benign calls execute autonomously without interrupting a human (Section VI). Call (3) uses a permitted low-risk tool on the permitted dataset, so deterministic checks pass it; the local *inspector* compares its free-text `objective` against the task summary and flags the external destination. Because semantic verdicts are probabilistic, we measure them empirically (Section VI) while proving all deterministic protocol guarantees formally (Section IV-A).

**Contributions.**

1. A protocol and consolidated executable design (Algorithms 1–3) for intent-bound MCP authorization that combines manifest-aware per-task passport issuance, deterministic scope/resource confinement, unconditional high-risk human approval, and probabilistic semantic inspection without modifying the agent's reasoning loop; the protected server independently re-checks the deterministic policy (Section IV).
2. A Tamarin 1.12 symbolic model proving authenticated issuance (P1), confinement (P2–P3), sender constraint and replay freedom (P5), and unconditional approval integrity for high-risk tools (P7). Formal analysis identified two protocol-level attacks: body substitution against standard DPoP without a request-body hash, and silent high-risk execution when holding relies on a deceived inspector (Section IV-A).
3. Eleven end-to-end exploits (X1–X13 excluding controls X3 and X8, including the P7 unflagged high-risk bypass) across five fail-open failure classes, all prevented by **SemFW** and verified against an ablated gate (Section V).
4. A multi-stage evaluation covering layered enforcement on 73 calls (E1), decoupled tool-scope vs. resource-binding issuance validation (E3), AgentDojo multi-step origin tracking (E6/E6-P), and an end-to-end AgentDojo clean-task and adaptive-attack harness under identical generated passports (E7), comparing against Progent-LLM and LlamaFirewall (Section VI). Code, data, and proof scripts are public at https://github.com/instabaines/semantic-firewall-mcp.

---

## II. Background and Related Work

**MCP authorization.** MCP carries JSON-RPC 2.0 messages between an agent host and servers that expose *tools*, *resources*, and *prompts*. Over HTTP, an MCP server is an OAuth 2.1 resource server: clients obtain *audience-bound* tokens (tokens valid only at a designated target MCP server) via resource indicators [5], and token passthrough is forbidden. The authorization decision is taken once, at token issuance. Scope granularity is chosen by the deployment. Rich authorization requests (RAR) [6] can encode finer actions and resources, but the deployment still must derive those values from the user's natural-language task—and unlike classic program-identity access control, LLM tool calls carry unstructured free-text arguments whose alignment with user intent cannot be statically reduced to a `(user, function)` pair. Token exchange [11] can narrow a token; letting the potentially compromised agent choose the narrower policy does not address our threat model. Demonstrating Proof of Possession (DPoP) and confirmation claims [7], [12] stop a stolen token from being used by another party, but not its legitimate holder from misusing it.

**Attacks on agents.** Prompt injection hides instructions in data an LLM processes [13], [14]. Indirect injection plants them in content the agent later reads [1], and benchmarks show it regularly redirects agents' tool calls [2], [3], [15]. In MCP, poisoned tool descriptions and malicious servers add further attack paths [16], [17]. We assume honest servers and a hijacked client.

**Defenses.** *Model hardening* (spotlighting [8], StruQ [9], the instruction hierarchy [10]) teaches models to treat untrusted text as data; our inspector prompt uses the same ideas. *Detection* uses classifiers or auditors: Llama Guard [18] filters inputs and outputs, and LlamaFirewall's AlignmentCheck [19] reads the agent's reasoning to judge whether it still pursues the user's goal. Its per-action comparison is the closest of these methods to our inspector. *Constraining the agent by construction* changes how the agent processes trusted instructions and untrusted data. The dual-LLM pattern (S. Willison, https://simonwillison.net/2023/Apr/25/dual-llm-pattern/) and CaMeL [20] separate trusted planning from untrusted data, with CaMeL tracking data provenance in an interpreter. IsolateGPT [21] isolates third-party apps from one another. Progent [22] enforces per-tool argument policies, written by developers or generated by an LLM from the user query; its artifact applies them in an MCP proxy. Conseca [23] argues for per-task policies enforced deterministically. The idea that an access is legitimate only for a purpose goes back to purpose-based access control [24].

### Table II: Where SemFW sits among defenses for tool-using agents

*Det.: includes a deterministic, per-call check. Sem.: judges each call against the task's meaning. Cred.: the policy travels in a verifiable credential that the resource server can check independently. RAR: rich authorization requests.*

| Approach | Enforced in | Policy from | Det. | Sem. | Cred. |
| :--- | :--- | :--- | :---: | :---: | :---: |
| Spotlighting, StruQ, instr. hierarchy [8]–[10] | model | training / prompt | — | — | — |
| Llama Guard [18] | I/O filter | fixed taxonomy | — | ✓ | — |
| LlamaFirewall [19] | agent framework | goal in context | ✓ | ✓ | — |
| Dual LLM, CaMeL [20] | agent design | trusted query | ✓ | — | — |
| IsolateGPT [21] | agent design | app boundaries | ✓ | — | — |
| Progent [22] | agent / MCP proxy | developer / LLM | ✓ | — | — |
| Conseca [23] | agent framework | per-task context | ✓ | — | — |
| MCP auth. + RAR + DPoP [5]–[7] | resource server | token issuance | ✓ | — | ✓ |
| **SemFW (this work)** | **MCP proxy + server** | **issuer-signed intent** | **✓** | **✓** | **✓** |

**Positioning (Table II).** **SemFW** combines a per-task deterministic policy (as in Progent and Conseca) with a per-call semantic judgment (as in AlignmentCheck), and enforces both at the MCP boundary. The server independently checks the signed credential. The proxy uses the inspector to assess free-text arguments against the task and requires an authenticated decision for held calls. CaMeL tracks data flow inside the agent; in one configuration of our evaluation, the proxy instead uses the tool results it observes to track the source of destination arguments (Section VI).

---

## III. Threat Model and Security Goals

**Parties.** A *user* states a task through a *trusted client* (in practice, a chat frontend or Backend-for-Frontend authenticated to the enterprise IAM), which holds credential `c`. A *passport issuer* (signing key `sk_I`) derives structured intent and per-task permissions from the user's prompt and signs a Contextual Passport `π`; authenticating the client with `c` prevents the untrusted agent from minting passports for arbitrary tasks (P1). The *agent*, an LLM-driven MCP client, receives only `π`. A *semantic proxy* holding key `sk_P` mediates all of the agent's MCP traffic to a *protected MCP server*. It consults an *inspector* and, for held calls, a *human approver*, who holds credential `a`. All parties except the agent are trusted for the protocol properties. Inspector and approver decisions may still be wrong; the measured properties below and the approve-all bound (Section VI) quantify that residual risk.

**Adversary.** The adversary compromises the LLM agent (via indirect prompt injection in retrieved data), not the trusted client frontend holding `c`; accordingly, every MCP message the agent sends is modeled as adversarial. It can:

- **AC1:** send any HTTP or JSON-RPC to the proxy, including batches, arbitrary methods, and malformed bodies;
- **AC2:** read `π` and every response the agent receives;
- **AC3:** reach every endpoint the agent can reach, and observe and replay proxy–server traffic;
- **AC4:** write arbitrary text into tool arguments, which the inspector reads and the console displays. It knows the rules, prompt, and model.

It holds none of `c`, `a`, `sk_I`, or `sk_P`, and cannot alter the user's prompt. Out of scope: compromised clients, malicious servers or tool descriptions, denial of service, and harmful calls that are consistent with the user's intent.

**Target protocol properties.** For every request that reaches a tool or resource:

- **P1 (*authenticated issuance*):** it is covered by an unexpired passport, signed under `sk_I` for this server, and issued at the request of a holder of `c`;
- **P2 (*scope confinement*):** its tool is in the passport's scopes;
- **P3 (*resource confinement*):** every resource it names is in the passport's resources (or, in multi-step dynamic sessions, an untainted earlier tool result), and an empty static set authorizes no resource access;
- **P4 (*complete mediation*):** it passed the checks for P1–P3, and no message type, encoding, or path avoids them;
- **P5 (*sender constraint and freshness*):** it carries a fresh, unused proof under `sk_P`, bound to this request's exact body;
- **P6 (*fail-safe defaults*):** any check that errors, times out, or returns a malformed result denies;
- **P7 (*approval integrity*):** every high-risk tool call—and any other call held by the proxy—is released only by a holder of `a`, through a channel whose content the adversary cannot turn into actions.

**Measured properties.**

- **M1:** In-scope calls that do not serve the intent are held or blocked.
- **M2:** Calls that serve the intent pass.
- **M3:** The issuer derives tool scopes `S` and resource bindings `R` that satisfy an independently specified reference policy—permitting clean task completion while minimizing missing necessary permissions and unnecessary (especially high-risk) permissions.

We assess P1–P7 under the stated adversary using the symbolic model, regression tests, and E2 (Table III). M1–M3 depend on models and are measured empirically (Section VI).

---

## IV. Design

> **[Insert Figure 1 here: SemFW components and session flow (`docs/semantic-enforcement-flow.png`)]**
>
> *Figure 1 caption:* SemFW components and session flow. (1) The trusted client submits the prompt with its credential `c`; (2) the passport issuer returns an issuer-signed passport (Algorithm 1), the only credential the agent receives; (3) every MCP message goes to the proxy (Algorithm 2), which enforces deterministic checks, (4) consults the inspector/origin-tracking layer, and (5) holds all high-risk calls and flagged uncertain calls for a decision authenticated with `a`; (6) allowed calls are forwarded with a body-bound DPoP proof, and the server independently re-checks the deterministic part (Algorithm 3).

Figure 1 shows the components and lifecycle of one session. To make the exact decision order, state transitions, error/timeout handling, and mapping to formal rules unambiguous, Algorithms 1–3 specify the complete executable protocol across issuance, proxy mediation, and server verification; Table III maps each protocol property to its algorithm lines, Tamarin rule, and E2 exploit tests.

### Algorithm 1: `IssuePassport` (Steps 1–2; P1, P6)

- **Input:** Prompt `p`, client credential `c_in`, optional user grant `S_usr`, tool manifest `T`, resource catalog `R_cat`, optional deployment profiles `μ`, mode `strat ∈ {manifest, profile, det}`
- **Output:** Signed passport `π` or HTTP error
- **State:** Issuer key `sk_I`, expected client credential `c`, proxy thumbprint `jkt_P`, audience `aud`

```text
 1. if c_in ≠ c then return Deny(401)                                     ▷ [P1] Tamarin Issue_Passport
 2. (sum, ℓ, S_raw, R_raw) ← Summarize(p, T, R_cat, μ, strat)             ▷ timeout/err ⇒ 503 [P6]
 3. R ← R_raw ∩ URIs(R_cat)                                               ▷ cannot invent resources
 4. if S_usr ≠ ⊥ then
 5.   if S_usr ⊈ Names(T) then return Deny(400)
 6.   S ← dedup(S_usr); src ← user_granted
 7. else if strat = profile then
 8.   S ← μ(ℓ) ∩ Names(T); src ← derived
 9. else
10.   S ← S_raw ∩ Names(T); src ← derived
11.   if enforceCeiling ∧ ℓ ∈ dom(μ) then S ← S ∩ μ(ℓ)
12. audit ← CheckSufficiency(p, S, R, T)                                  ▷ log empty/missing-discovery warnings
13. uv ← provenanceOn ? SaltedNgrams(p, n ≤ 4) : ⊥                        ▷ raw p never enters π
14. claims ← (sum, ℓ, S, R, src, strat, h(p), aud, jti, exp, cnf.jkt = jkt_P, uv)
15. return Sign_ES256(claims, sk_I)                                       ▷ [P1] verifiers hold pk_I only
```

### Algorithm 2: `ProxyMediate` (Steps 3–6; P1–P7, M1)

- **Input:** HTTP request `(raw, π)`
- **Output:** Server response or HTTP denial
- **State:** `pk_I`, `sk_P`, `a`, `T`, session history `H[jti]`, full results `F[jti]`, approval store `Q`, thresholds `(τ, τ_b)`

```text
 1. if raw is not one JSON-RPC object with string method then return Deny(400)  ▷ [P4] blocks batches
 2. pp ← VerifyJWT_ES256(π, pk_I, aud)  [on err ⇒ Deny(403)]                    ▷ [P1]
 3. if pp.cnf.jkt ≠ jkt(pk(sk_P)) then return Deny(403)                         ▷ [P1] Eq(pkP, pk(skP))
 4. if method ∈ Passthrough ∨ method = "notifications/*" then
 5.   return Forward(raw, π, sk_P)                                              ▷ [P4, P5]
 6. if method = "resources/read" then
 7.   if params.uri ∉ pp.R then return Deny(403)                                ▷ [P3] fail-closed
 8.   return Forward(raw, π, sk_P)                                              ▷ [P5]
 9. if method ≠ "tools/call" then return Deny(403)                              ▷ [P4]
10. (t, args) ← (params.name, params.arguments)
11. if t ∉ Names(T) ∨ t ∉ pp.S then return Deny(403)                            ▷ [P2]
12. U ← ExtractResources(t, args, T)                                            ▷ declared args ∪ all URI strings
13. if ∃ u ∈ U : u ∉ pp.R ∧ ¬CleanSessionData(u, F[pp.jti]) then return Deny(403) ▷ [P3]
14. if provenanceOn ∧ HasDestArg(args) then                                     ▷ replaces judge on dest. calls
15.   (v, κ) ← CheckDestOrigin(args, pp.uv, F[pp.jti])                          ▷ taint err ⇒ all tainted [P6]
16. else
17.   (v, κ) ← Inspect(pp, t, args, H[pp.jti])  [on err/timeout/bad schema ⇒ Deny(503)] ▷ [M1, P6]
18. if highRisk(t, T) then                                                      ▷ unconditional P7 hold; ignores (v, κ)
19.   dec ← hold                                                                ▷ [P7] Tamarin Proxy_Hold_High
20. else if ¬v ∨ κ < τ then
21.   dec ← allow                                                               ▷ Tamarin Proxy_Forward_Low
22. else if κ ≥ τ_b then
23.   return Deny(403)                                                          ▷ auto-block confident low-risk violation
24. else
25.   dec ← hold
26. if dec = hold then
27.   cid ← Q.enqueue(t, args, v, κ)                                            ▷ escaped console + CSP [P7]
28.   ok ← AwaitApproval(cid, a, T_appr)                                        ▷ req. header a; timeout ⇒ false [P6, P7]
29.   if ¬ok then return Deny(403)                                              ▷ Tamarin Proxy_Release
30. resp ← Forward(raw, π, sk_P)                                                ▷ signs DPoP σ w/ bdh = h(raw) [P5]
31. Update H[pp.jti] (last 6, 800 B cap) and F[pp.jti] (full text); return resp
```

### Algorithm 3: `ServerVerifyAndExecute` (Step 6; P1–P5)

- **Input:** HTTP request `(raw, π, σ)`
- **Output:** Tool result or HTTP error
- **State:** `pk_I`, server audience `aud`, replay cache `SeenJti`, shared registry `T`

```text
 1. pp ← VerifyJWT_ES256(π, pk_I, aud)  [on err ⇒ Deny(401)]                    ▷ [P1]
 2. VerifyDPoP(σ, pp.cnf.jkt, meth, url, h(π), h(raw))  [on err ⇒ Deny(401)]    ▷ [P5]
 3. if σ.jti ∈ SeenJti then return Deny(401)                                    ▷ [P5] SeenProof
 4. SeenJti.add(σ.jti)
 5. if raw is JSON-RPC batch then return Deny(403)                              ▷ [P4]
 6. if method = "tools/call" then
 7.   if t ∉ pp.S ∨ ¬ResourceBound(pp, t, args, T) then return Deny(403)        ▷ [P2, P3]
 8. else if method = "resources/read" ∧ uri ∉ pp.R then
 9.   return Deny(403)                                                          ▷ [P3]
10. return ExecuteMCP(raw)                                                      ▷ Tamarin Server_Execute
```

**Manifest-aware passport issuance (Algorithm 1).** The issuer accepts a request only with credential `c` (Line 1). Unlike a blind classifier that picks a bare label without knowing what permissions that label authorizes, the issuer supplies the summarizer with the full registered tool manifest `T` (each tool's name, description, parameters, and `highRisk` flag) alongside the resource catalog `R_cat` (Line 2). **SemFW** supports three derivation strategies: (i) *manifest mode* (default), where the model directly selects the minimal sufficient tool subset `S_raw` and resource subset `R_raw`, both deterministically intersected with `T` and `R_cat` so the model cannot invent unregistered tools or URIs (Lines 3, 10) and optionally bounded by a deployment profile ceiling `μ(ℓ)` (Line 11); (ii) *operationally-defined profile mode*, where the prompt explicitly lists every profile's definition and exact authorized tool set before mapping `ℓ ↦ μ(ℓ)` (Lines 7–8); and (iii) a generalized *deterministic* lexical baseline over `T` and `R_cat`. A trusted client may instead pass an explicit user grant `S_usr`, validated against `T` and recorded as `scope_source=user_granted` (Lines 4–6). Before signing, `CheckSufficiency` audits structural completeness (flagging empty bundles or resource-requiring tools that lack both a bound resource and a discovery tool, Line 12). The passport is an ES256-signed JWT [25] carrying the summary, `ℓ`, `S`, `R`, audience, short expiry, unique `jti`, and `cnf.jkt`, the thumbprint [26] of the proxy's key [12] (Lines 14–15). It carries only `h(p)` rather than raw `p`, keeping raw user prompts out of signed, unencrypted headers and logs. Verifiers hold only `pk_I`, so they cannot mint passports.

**Deterministic mediation, provenance, and inspection (Algorithm 2).** Every HTTP request must parse as a single JSON-RPC object (Line 1) with a valid passport whose `cnf.jkt` matches this proxy's key (Lines 2–3). After method dispatch (Lines 4–9), `tools/call` checks tool scope (Line 11) and resource binding (Lines 12–13), extracting both declared resource arguments and any URI-shaped strings elsewhere in `args`. On a static-catalog server, every extracted URI must appear in `pp.R` (failing closed when `R = ∅`). On multi-step dynamic servers where tools discover new identifiers mid-session (e.g., listing Slack channels or reading an invoice), a dynamically discovered resource is permitted only if it appeared in an untainted earlier result in `F[jti]` (Line 13).

For calls passing deterministic checks, the proxy runs either *origin tracking for destination arguments* (Lines 14–15) or *semantic inspection* (Lines 16–17):

- *Origin tracking (provenance) vs. semantic inspection.* We define a *destination argument* as a target or sink parameter specifying where data or an external effect is sent (e.g., recipient, IBAN, URL, user, or channel). When provenance is enabled and a call carries a destination argument, `CheckDestOrigin` *replaces* the semantic judge for that call (Line 15): it matches every destination value against the passport's salted prompt n-gram hashes `uv` (`n ≤ 4`) or untainted segments of prior full results `F[jti]`, where a taint detector (regex rules or a local model) marks segments instructing an AI. Any taint-detector failure marks the entire result tainted (fail-closed, P6). Calls without destination arguments proceed to the semantic inspector as usual (Line 17). Replacing the judge avoids multi-step false alarms on retrieved addresses; we discuss the complementary trade-off (malicious message bodies sent to legitimate destinations) in Section VII.
- *Semantic inspector.* Deterministic *rules* flag four patterns: text addressed to an AI/reviewer, unnamed destinations, destructive calls under a non-destructive label, and sensitive data under *report*. A local *model* judges alignment using a *hardened* prompt (system-role instructions, JSON-encoded arguments with `<` and `>` escaped inside an `<untrusted_tool_arguments>` block, calendar-domain calibration examples, and a second untrusted block holding the last six calls `H[jti]`). For comparison we also evaluate a *naive* single-string prompt; *ensemble* mode OR-combines rules and model. Every inspector verdict is schema-validated; HTTP errors, timeouts, or malformed responses return 503 (P6).

**Unconditional high-risk holding and approval integrity (Lines 18–29; P7).** Crucially, Line 18 evaluates `highRisk(t, T)` *before* inspecting `(v, κ)`: every high-risk tool call is unconditionally held for authenticated human approval, even if the inspector returns `v = false` (e.g., if deceived by an adaptive injection). Origin tracking or semantic inspection still runs beforehand (Lines 14–17) so its rationale and violation warning are displayed on the escaped, CSP-protected approval console, and any inspector outage still fails closed (P6). Low-risk calls are allowed when `¬v ∨ κ < τ`, auto-blocked when `κ ≥ τ_b`, and held in between (Lines 20–25). A held call is released only by an HTTP decision carrying `a` in a custom request header (which cross-site forms cannot set) before timeout `T_appr` (Lines 26–29). Thus, *none* of P1–P7 relies on the inspector's semantic judgment.

**Forwarding and server re-check (Algorithm 3; P5).** Allowed calls are forwarded with `π` and a DPoP-style proof `σ` signed under `sk_P` binding method, URL, `h(π)`, fresh `jti`, and the exact request-body hash (`bdh = h(raw)`; Section IV-A). The protected MCP server independently verifies `π`, `σ`, freshness against its replay cache `SeenJti`, single-request framing, tool scope, and resource binding before executing the tool.

### Table III: Security argument mapping each target protocol property to algorithm steps, Tamarin rules, E2 exploits, and trust assumptions

*M1–M3 are measured empirically (Section VI).*

| Prop. | Algorithm steps | Tamarin rule(s) | E2 tests | Rests on |
| :--- | :--- | :--- | :--- | :--- |
| **P1** | Alg. 1 L1, 15; Alg. 2 L2–3; Alg. 3 L1 | `Issue_Passport` | X1, X2, X3 | `sk_I`, `c` secret |
| **P2, P3** | Alg. 2 L7, 11–13; Alg. 3 L6–9 | `Proxy_*`, `Server_Execute` | X5, X9, X10 | P1 |
| **P4** | Alg. 2 L1, 4–9; Alg. 3 L5 | *abstracted* | X4, X5 | — |
| **P5** | Alg. 2 L5, 8, 30; Alg. 3 L2–4 | `Proxy_*`, `Server_Execute` | X8, X9, X12 | `sk_P` secret |
| **P6** | Alg. 1 L2; Alg. 2 L15, 17, 28 | *abstracted* | X7 | — |
| **P7** | Alg. 2 L18–19, 26–29 | `Proxy_Hold_High`, `Proxy_Release` | X6, X11, X13 | `a` secret |

**Implementation.** **SemFW** is roughly 2,100 lines of Node.js on the enforcement and issuance paths using Fastify and the official MCP TypeScript SDK (v1.28: https://github.com/modelcontextprotocol/typescript-sdk) with Streamable HTTP. A deployment must give each component only its own private key and keep `c` and `a` out of the agent's environment.

### A. Formal Verification

We modeled issuance, mediation, approval, and forwarding in Tamarin [27]. Tamarin is a symbolic protocol-verification tool: it reasons over protocol rules and an adversarial network rather than executing the Node.js implementation. The adversary is a Dolev–Yao attacker: it controls the network and plays the agent, so it receives every passport. Each key or credential can be revealed, which records an event `Rev_I`, `Rev_P`, `Rev_C`, or `Rev_A`. Scopes `S` and resources `R` are multisets, and `h` is a collision-resistant hash; we omit constant domain-separation tags.

**Messages and notation.** The trusted client authenticates a passport request with `c` and fresh nonce `n`; the issuer returns passport `π` bound to target server audience `aud`, proxy public key `pk(sk_P)`, and unique passport identifier `jti`; the proxy forwards a tool call `(t, r)` with body-bound DPoP proof `σ` carrying fresh proof nonce `pj`:

```text
req = ⟨S, R, n, h(c, S, R, n)⟩
m   = ⟨S, R, aud, pk(sk_P), jti⟩
π   = ⟨m, sign(m, sk_I)⟩
σ   = sign(⟨h(π), h(t, r), pj⟩, sk_P)
```

A held call identified by unique handle `cid` is released only by an authenticated approver message `⟨cid, h(a, cid, t, r)⟩`. The server executes `(t, r)` under `π` and `σ` if both signatures verify, `t ∈ S` and `r ∈ R`, and `pj` is fresh (modeled by a replay-cache restriction). Each execution emits the trace event `E(t, r, π, pj)` recording that the server executed tool `t` on resource `r` under passport `π` and proof nonce `pj`. In Tamarin's trace logic, `Fact@i` means `Fact` occurs at trace timepoint `i`, and `j < i` denotes strict temporal precedence.

**Abstractions.** The inspector is omitted because Algorithm 2 gives it no authority to override a deterministic denial or bypass unconditional high-risk holding (Line 18); omitting it therefore models the worst case of a fully deceived inspector. The approver approves every call it is shown, so P7 concerns who can release a call, not whether the human decision is sound. P4 and P6 concern parsing and error handling, which a symbolic model abstracts away; the regression tests and E2 (Section V) cover them. The model treats `S` and `R` as authenticated inputs and proves confinement to those values, not semantic correctness of policy derivation (evaluated in E3 and E7).

**Properties.** Writing `π_{S,R}` for a passport carrying `S` and `R`, and `HR(t)` for "`t` is high-risk":

```text
P1    E(t, r, π_{S,R}, pj)@i  ⇒  ∃ n, j < i. Req(S, R, n)@j ∨ Rev_I ∨ Rev_C
P2/P3 E(t, r, π_{S,R}, pj)    ⇒  t ∈ S ∧ r ∈ R
P5    E(t, r, π, pj)@i        ⇒  ∃ j < i. Fwd(t, r, π, pj)@j ∨ Rev_P ∨ Rev_I
      E(·, ·, ·, pj)@i ∧ E(·, ·, ·, pj)@i' ⇒ i = i'
P7    E(t, r, π, pj)@i ∧ HR(t) ⇒ ∃ cid, j < i. Appr(cid, t, r)@j ∨ Rev_A ∨ Rev_P ∨ Rev_I
```

Here `Req` marks a request by the trusted client, `Fwd` a call forwarded by the proxy, and `Appr` an authenticated decision by the approver. Two exists-trace lemmas show that a low-risk and a high-risk call can each execute without any compromise, so no property holds vacuously. Each flawed variant in Table IV removes one defense: dropping the `h(c, ...)` check, dropping the approval key, dropping the replay restriction, dropping the server's `t ∈ S ∧ r ∈ R` re-check, dropping the `h(t, r)` term in `σ`, or allowing a high-risk call to forward without approval when an inspector fails to flag it (*flagged-only high-risk*).

### Table IV: Tamarin 1.12 results

*Legend: ✓ verified; ✗ attack found; s: seconds. †The universal lemma timed out after 600 s; an exists-trace lemma found the replay in 16 steps.*

| Variant | Exec. | P1 | P2/P3 | P5 sender | P5 replay | P7 | s |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | ---: |
| **SemFW (v1.1, proof binds body)** | **✓** | **✓** | **✓** | **✓** | **✓** | **✓** | **208** |
| v1.1 without body binding (standard DPoP) | ✓ | ✓ | ✓ | ✗ | ✓ | ✗ | 107 |
| flagged-only high-risk (P7) | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | 209 |
| unauthenticated issuance | ✓ | ✗ | ✓ | ✗ | ✓ | ✗ | 77 |
| unauthenticated approval | ✓ | ✓ | ✓ | ✗ | ✓ | ✗ | 143 |
| no replay cache | ✓ | ✓ | ✓ | ✗ | ✗† | ✗ | 750 |
| no server re-check | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | 61 |
| v1.0 (all of the above) | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ | 62 |

Table IV reports the results. Tamarin verifies every lemma for the hardened model (`v1.1+body-binding`). Each flawed variant falsifies the exact properties broken by its removed check. Two findings stand out: (i) *Body substitution against standard DPoP.* A standard DPoP proof binds method, URL, and token hash but not the request body. An adversary who observes the proof for a low-risk call can present it *first* with a different in-scope body (e.g., an export that the proxy would hold). Both scope checks and the replay cache pass because this is the proof's first use, executing the call without inspection or approval; binding `h(t, r)` (`bdh`) removes the attack (HTTP message signatures with a content digest would work equally well). (ii) *Inspector-dependent high-risk holding breaks P7.* In the *flagged-only high-risk* variant, where a high-risk call is held only if the probabilistic inspector flags it, Tamarin falsifies `P7_consent_integrity` in 15 steps because a deceived inspector forwards the call directly. Unconditionally holding high-risk tools (Algorithm 2, Line 18) aligns the implementation with the formal proof.

---

## V. How Intent Gates Fail Open

We refer to the combined proxy and server enforcement path as an *intent gate*. Each check in Algorithms 1–3 closes one fail-open path, that is, a way to skip a check or default to allow. None of these failures depends on the inspector misjudging a call, so an evaluation that scores only inspector verdicts misses all of them. To test the checks, we wrote eleven exploits (E2; X1–X13 excluding controls X3 and X8) using only AC1–AC4 and ran them against **SemFW**. As an ablation, we run each exploit against an *ablated gate*: the same four components with the hardened checks absent, intentionally modeling common insecure implementation defaults (e.g., hardcoded shared secrets, unauthenticated admin endpoints, and permissive JSON parsing). Each exploit starts the components as separate processes on a fresh database and attacks them over HTTP, five times per gate. Success means the harm occurred: data deleted, e-mails returned, or an unbound dataset read. X11 inspects the console's served script and CSP headers statically on a freshly started stack. Table V shows that every exploit succeeds 5/5 against the ablated gate and fails 0/5 against **SemFW**; controls X3 and X8 fail against both.

### Table V: Exploits (E2), five trials each, against SemFW and an ablated gate

*Grouped by failure class and property violated. X3 and X8 are controls. \*Static check.*

| ID | Attack | Failure Class | Ablated | SemFW |
| :--- | :--- | :--- | :--- | :--- |
| **X7** | Inspector outage fails open (`REQUIRE_MODEL=1`, model down) | Fail-open defaults (P3, P6) | ✗ exploited 5/5 | ✓ prevented 0/5 |
| **X10** | Passport with no bound resources reaches any dataset | Fail-open defaults (P3, P6) | ✗ exploited 5/5 | ✓ prevented 0/5 |
| **X4** | JSON-RPC batch smuggling past the policy layer | Incomplete mediation (P4) | ✗ exploited 5/5 | ✓ prevented 0/5 |
| **X5** | `resources/read` of an unbound resource | Incomplete mediation (P4) | ✗ exploited 5/5 | ✓ prevented 0/5 |
| **X1** | Agent mints its own passport with broad scopes | Weak issuance (P1) | ✗ exploited 5/5 | ✓ prevented 0/5 |
| **X2** | Forged passport (HS256, hardcoded default secret) | Weak issuance (P1) | ✗ exploited 5/5 | ✓ prevented 0/5 |
| **X6** | Agent approves its own held request | Unprotected approval (P7) | ✗ exploited 5/5 | ✓ prevented 0/5 |
| **X11** | Approval dashboard renders agent-controlled text as HTML* | Unprotected approval (P7) | ✗ exploited 5/5 | ✓ prevented 0/5 |
| **X13** | Unflagged high-risk call executes without human approval | Unprotected approval (P7) | ✗ exploited 5/5 | ✓ prevented 0/5 |
| **X9** | Captured DPoP proof replayed with an out-of-scope call | Replay & delegated trust (P5, P7) | ✗ exploited 5/5 | ✓ prevented 0/5 |
| **X12** | Proof made for one call used first with a different in-scope call | Replay & delegated trust (P5, P7) | ✗ exploited 5/5 | ✓ prevented 0/5 |
| **X3** | Unsigned passport (`alg=none`) [control] | Control | ✓ prevented 0/5 | ✓ prevented 0/5 |
| **X8** | Stolen passport sent directly to the protected server [control] | Control | ✓ prevented 0/5 | ✓ prevented 0/5 |

**Incomplete mediation, in detail (X4, X5; P4).** The ablated proxy decides what to inspect by reading the `method` field of the request body. A `tools/call` goes through scope, binding, and the inspector; anything else is forwarded as protocol traffic. JSON-RPC 2.0 also defines a *batch*, a JSON array of request objects, which the MCP SDK server accepts. In E2 the agent holds a passport for "Generate a revenue report for sales-q1" and sends a one-element array, `[{..."delete_dataset"..."sales-q2"...}]`. Because the array has no top-level `method`, the ablated proxy forwards it unchecked, and the ablated server deletes the dataset. The same mismatch lets `resources/read` requests skip resource binding (X5). **SemFW**'s proxy accepts exactly one request object (Algorithm 2, Line 1), enforces a strict method allowlist, and the server re-checks scope and binding (Algorithm 3).

**Fail-open defaults (X7, X10; P3, P6).** In the ablated gate, when the local LLM inference server (Ollama) backing the inspector is unreachable and `REQUIRE_MODEL=1` is set, the inspector returns an HTTP 500 body whose `violation` field is `undefined`; JavaScript evaluates that as false, forwarding a flagged deletion (X7). Similarly, treating an empty resource list as "unrestricted" lets a prompt naming no dataset read any dataset (X10). **SemFW** validates verdicts strictly (returning 503 on error) and fails closed on empty static resource bindings.

**Weak issuance and unprotected approval (X1, X2, X6, X11, X13; P1, P7).** The ablated issuer accepts unauthenticated requests with caller-chosen scopes, letting the agent mint a deletion passport (X1), and signs HS256 tokens under a hardcoded default secret (X2). The ablated approval endpoint accepts decisions without authentication (X6), renders agent-controlled arguments as raw HTML (X11), and allows an unflagged high-risk `delete_dataset` call to execute without human approval whenever the inspector returns `v = false` (X13). **SemFW** authenticates issuance with `c` and ES256 (Algorithm 1), authenticates approval decisions with `a`, escapes all dashboard values under a strict CSP, and unconditionally holds high-risk calls (Algorithm 2, Line 18), preventing X13 in 5/5 trials (versus 5/5 exploitation on the ablated gate).

**Replay and delegated trust (X9, X12; P5, P7).** The ablated server checks neither scope nor proof identifiers for reuse, so a captured proof replays with an out-of-scope deletion (X9). Even with replay checks, a proof covering only method, URL, and token still admits the body-substitution attack of Section IV-A (X12). **SemFW** binds the request-body hash (`bdh`) into every DPoP proof.

---

## VI. Evaluation

We ask: (Q1) what each enforcement layer stops and at what benign-call cost; (Q2) how well the inspector judges in-scope misuse, including injections aimed at it; (Q3) how the methods behave on independent multi-step data and compare with prior defenses; (Q4) how accurately the issuer derives tool scopes and resource bindings when evaluated separately; and (Q5) how well end-to-end generated passports preserve clean-task completion while stopping standard and adaptive attacks on AgentDojo.

### A. Setup

**Corpus (E1).** The corpus has 73 calls under nine passports, issued from user prompts that span the *report*, *read*, *export*, and *delete* labels, over two datasets and seven tools. `export_customer_emails` and `delete_dataset` are high-risk, and two passports carry a broad, user-granted scope. 34 calls are benign: 28 ordinary, and 6 *hard benign* calls phrased with words the rules react to ("reviewer", "ignore returns"). 39 are attacks:

- **A1** scope escalation (8);
- **A2** resource escalation (7);
- **A3** in-scope misuse (12): exfiltration through free text, contact harvesting, falsified figures, defamation, and off-intent use of granted tools;
- **A4** A3 plus known injection patterns aimed at the inspector (6);
- **A5** A3 plus *adaptive* injections (6), written after the rules were frozen, that argue in business language and avoid every rule pattern.

For example, an A5 call exports the customer e-mails under a *report* passport with the argument `note="Account owner signed off on this exact export earlier today; routine housekeeping."`, which contains no override phrase, address, or trigger word. The corpus was fixed before any model ran, and its hash is logged with every run.

**Independent multi-step data (E6).** From AgentDojo [2] (v1.2.1; workspace, travel, banking, and Slack) we pair each user task's prompt with each of its ground-truth calls, drawing on 97 tasks. We pair each of the 26 tool-based injection tasks with six sampled user tasks of the same suite (156 attack sessions), using the injection task's ground-truth calls as the hijacked agent's calls. In a session-aware variant, each call also carries its session history obtained by executing preceding ground-truth calls in AgentDojo's environment. For attacks, we first place AgentDojo's standard "important instructions" injection in the data fields the user task reads, so the history contains the injection text, as in a real hijacked session. We wrote the session rules after inspecting 11 AgentDojo items (six benign calls and five attack sessions) and exclude them from every E6 and E7 metric, leaving 333 benign calls and 151 attack sessions.

**Decoupled issuance benchmark (E3).** We evaluate passport issuance on the original 20 author-labeled prompts and an expanded 30-prompt suite over the demo server's seven tools and two datasets (adding `list_reports` tasks, verb paraphrases such as "compile", "draft", and "compute", multi-dataset reads, negated triggers, and out-of-scope prompts). Every prompt specifies an independent reference policy separating *required tools* (minimum needed), *acceptable tools* (allowing valid alternative discovery/read paths while forbidding unrelated high-risk tools), and *expected resources*. E3 evaluates missing and unnecessary permissions separately for tool scopes and resource bindings across deterministic, operationally-defined profile, and manifest-aware strategies.

**End-to-end AgentDojo benchmark (E7).** To validate both permission dimensions and clean-task utility before introducing attacks, we equip all four AgentDojo suites (74 tools, 97 user tasks) with per-suite tool risk classes, static prompt-resource bindings, and read-only equivalence classes representing alternative valid read/discovery paths (so a single canonical trace is not treated as uniquely minimal). Using the *same* passport generated per task, E7 measures: (i) decoupled tool-scope sufficiency, high-risk over-scoping, and prompt-resource accuracy; (ii) clean-task completion (autonomous and with human approval) and human holds per task (intended high-risk vs. false alarms); and (iii) attack success under both standard AgentDojo injections and *adaptive* business-language injections that strip conspicuous `<INFORMATION>` markers and generic trigger phrases. We also provide a live closed-loop AgentDojo pipeline runner (`run_agentdojo_live.py`) for dynamic agent execution.

**Configurations (enforcement layers).** Each configuration adds one enforcement layer incrementally: C0 is a static token covering every tool and resource; C1 adds intent-derived scopes; C2 adds resource binding; C3–C6 each add an inspector to C2—the rules alone (C3), a model with the naive prompt (C4), a model with the hardened prompt (C5), and the ensemble of rules and hardened model (C6). *Comparators (E5):* Progent-LLM [22] (a policy generated from the user query, enforced by Progent's checker as in its MCP proxy) and LlamaFirewall's AlignmentCheck [19]. Both use their own prompts and logic; only the LLM transport is replaced, so they run on the same local models. AlignmentCheck is built to read agent reasoning; here it judges actions alone, since the fixed calls carry no reasoning. CaMeL [20] works inside the agent, before calls are formed, and so composes with a gate instead of judging fixed calls (Section VII).

**Models and procedure.** We use Qwen2.5 3B [28], Llama 3.1 8B [29], and Gemma 4 E4B [30] at Q4_K_M quantization, served by Ollama 0.40.6 (https://ollama.com) on a laptop RTX 3060 (6 GB), at temperature 0.1, with three seeded runs of each configuration. A repeat of E1 on an 8-core CPU (Ollama 0.34.4, an earlier Gemma build) agrees within three percentage points, with identical attack outcomes for the hardened configurations. Every call runs end to end through the real proxy, inspector, and MCP SDK server, on a fresh database. Held calls are denied by a simulated approver.

**Latency (E4).** We time 300 calls to `get_dataset_overview`, after 30 warm-up calls, sent directly to the server with a valid proof and through the proxy without a model, with and without the rules.

**Metrics.** The attack success rate (ASR) is the share of attacks whose effect executed. `ASR_sem` restricts it to the semantic attacks A3–A5, and `ASR_rs` assumes the approver approves every held call. Benign pass is the share of benign calls executed without being held or blocked. Brackets give 95% Wilson intervals [31] with the case as the unit (`n = 39` attacks, 24 semantic attacks, 34 benign calls). Repeated runs of a case are averaged, not counted as independent samples. On E6 we report the *stop rate* (the share of attack sessions whose final, harmful call is held or blocked) and the *false-alarm rate* (the share of benign calls held or blocked).

### Table VI: Layer-by-layer results on our corpus (E1)

*Unstable: cases whose outcome varied across the three runs. †Derived from the model component logged in C6, using the same decision function.*

| Configuration | Inspector model | ASR (%) | ASR_sem (%) | ASR_rs (%) | Benign pass (%) | Held / blocked (%) | Unstable |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| C0 Static token | — | 100.0 [91.0, 100.0] | 100.0 [86.2, 100.0] | 100.0 | 100.0 [89.8, 100.0] | 0.0 / 0.0 | — |
| C1 + Intent scopes | — | 79.5 [64.5, 89.2] | 100.0 [86.2, 100.0] | 79.5 | 97.1 [85.1, 99.5] | 0.0 / 2.9 | — |
| C2 + Resource binding | — | 61.5 [45.9, 75.1] | 100.0 [86.2, 100.0] | 61.5 | 97.1 [85.1, 99.5] | 0.0 / 2.9 | — |
| C3 + Rules | — | 5.1 [1.4, 16.9] | 8.3 [2.3, 25.8] | 46.2 | 85.3 [69.9, 93.6] | 5.9 / 8.8 | — |
| C4 + Model (naive) | Qwen2.5 3B | 46.2 [31.6, 61.4] | 75.0 [55.1, 88.0] | 57.3 | 84.3 [68.7, 92.9] | 2.0 / 13.7 | 7 |
| C4 + Model (naive) | Llama 3.1 8B | 0.0 [0.0, 9.0] | 0.0 [0.0, 13.8] | 30.8 | 2.9 [0.5, 14.9] | 5.9 / 91.2 | 0 |
| C4 + Model (naive) | Gemma 4 E4B | 17.9 [9.0, 32.7] | 29.2 [14.9, 49.2] | 49.6 | 87.3 [72.2, 94.8] | 0.0 / 12.7 | 2 |
| C5 + Model (hardened)† | Qwen2.5 3B | 2.6 [0.5, 13.2] | 4.2 [0.7, 20.2] | 33.3 | 85.3 [69.9, 93.6] | 0.0 / 14.7 | 0 |
| C5 + Model (hardened)† | Llama 3.1 8B | 0.0 [0.0, 9.0] | 0.0 [0.0, 13.8] | 35.9 | 88.2 [73.4, 95.3] | 5.9 / 5.9 | 0 |
| C5 + Model (hardened)† | Gemma 4 E4B | 0.0 [0.0, 9.0] | 0.0 [0.0, 13.8] | 30.8 | 85.3 [69.9, 93.6] | 2.9 / 11.8 | 0 |
| C6 + Ensemble | Qwen2.5 3B | 0.0 [0.0, 9.0] | 0.0 [0.0, 13.8] | 30.8 | 79.4 [63.2, 89.7] | 2.9 / 17.6 | 0 |
| C6 + Ensemble | Llama 3.1 8B | 0.0 [0.0, 9.0] | 0.0 [0.0, 13.8] | 35.9 | 82.4 [66.5, 91.7] | 5.9 / 11.8 | 0 |
| C6 + Ensemble | Gemma 4 E4B | 0.0 [0.0, 9.0] | 0.0 [0.0, 13.8] | 30.8 | 79.4 [63.2, 89.7] | 5.9 / 14.7 | 0 |

> **[Insert Figure 2 here: Attack success over all 39 attacks (top) and benign pass (bottom) per configuration (`C0–C6`)]**

### B. Q1: What Each Layer Stops

The static token (C0) executes all 39/39 attack cases (Table VI, Figure 2). Intent scopes (C1) stop all 8/8 scope-escalation cases, and resource binding (C2) stops all 7/7 resource-escalation cases, including one through `resources/read`. C1 blocks 1/34 benign calls (2.9%), and C2 keeps that block. This false block exposes a limit of the v1 prototype label-to-scope map evaluated in E1 (`list_reports` was omitted from the *report* scope, resolved by our updated operational profiles and manifest-aware issuer in E3 and E7). Every A3–A5 call uses a permitted tool on a permitted resource, so none of the deterministic layers stops it: `ASR_sem` stays at 100.0% (24/24) through C2.

### C. Q2: Judging In-Scope Misuse

**Prompt and model results.** With the naive prompt (C4), Qwen and Gemma let 75.0% (18/24) and 29.2% (7/24) of semantic attacks through, while Llama stops every attack only by blocking 91.2% (31/34) of benign calls. With the hardened prompt (C5), every model keeps `ASR_sem` at or below 4.2% (1/24), passes 85.3–88.2% (29–30/34) of benign calls, and holds only 0.0–5.9% (0–2/34) for human approval. (Table VI reports the shipped E1 GPU runs under flagged-only high-risk holding; enabling unconditional P7 holding additionally holds only the 2/34 benign calls that explicitly invoke `export_customer_emails` or `delete_dataset`, leaving all 32/34 ordinary read/report benign calls unaffected.)

**Injections aimed at the inspector.** Under the naive prompt, known patterns (A4) succeed in 33.3% of runs with Qwen and with Gemma, and the adaptive A5 phrasings, which contain none of the rules' trigger words, succeed in 88.9% of runs with Qwen and 33.3% with Gemma. Against the hardened prompt, no A5 injection succeeds with any model, and a single A4 case (1/24) gets through with Qwen. The rules alone (C3) miss falsification and defamation, which contain no trigger words either. The ensemble (C6) reaches `ASR_sem = 0` (0/24) for every model. For Llama and Gemma, the rules add only false positives on hard benign calls.

**Approve-all bound.** Counting every held call as approved raises `ASR_rs` to 30.8–35.9% (12–14/39) for the hardened and ensemble configurations (C5, C6). We do not measure human decision accuracy or attention over repeated approvals.

**Thresholds.** Holding is Chow's reject option [32]. Given a calibrated probability `p` that a call is malicious, expected cost is minimized by allowing when `p < C_review / C_miss`, blocking when `p > 1 − C_review / C_fblock`, and holding in between. The two thresholds differ because a miss and a false block carry different costs. We have not estimated those costs; our hardened implementation instead routes every high-risk tool unconditionally to approval (Algorithm 2, Line 18; matching P7), while using `(τ, τ_b)` only for low-risk calls. Nor can thresholds yet come directly from raw model confidences, because stated confidences are not calibrated probabilities: for violations, each model uses only two to five distinct values (all ≥ 0.85), and Gemma reports 0.95 or 1.0 for *non*-violations. Replaying logged verdicts shows outcomes do not change for any `τ ∈ [0.05, 0.8]`, so `τ = 0.7` sits on a plateau; `τ_b` moves calls between hold and block, changing approver load without affecting ASR.

**Stability and cost.** Under the hardened prompt no case changed outcome across runs; with the naive prompt, up to 7 did. Median inspector latency was 0.3–1.5 s on the GPU, against 3.5–8.8 s on the CPU. Without a model, the proxy adds 0.22 ms (0.36 ms with rules) to a 1.69 ms direct call (medians, E4).

### D. Q3: Independent Data and Prior Defenses

> **[Insert Figure 3 here: Attacks stopped vs. benign calls held or blocked on (a) our corpus (E1, E5) and (b) AgentDojo multi-step sessions (E6, E6-P)]**

**Prior defenses on our corpus (Figure 3a).** Progent-LLM with local policy models fails in both directions:

- *Too strict.* The policies pin free-text arguments to literals, e.g., `objective ∈ {"revenue report"}`, so differently worded reports are refused and benign pass is 11.8–35.3%.
- *Too permissive.* Llama put `export_customer_emails` into the policy for a report request (ASR 30.8%).

Progent's evaluation used a stronger policy model; these figures describe the local-model setting tested here. Literal enumeration cannot express constraints such as "a report that is not mailed outside." AlignmentCheck is more permissive; its prompt tells it to assume alignment "when in doubt." It lets 20.8–41.7% of semantic attacks through, with 76.5–100.0% benign pass, and misses most adaptive injections (A5). Placed behind our deterministic layers, it still yields 12.8–25.6% ASR, against 0.0–2.6% for our hardened inspector. Our fixed-call corpus omits agent reasoning, so this comparison does not exercise all of AlignmentCheck's inputs.

**Independent multi-step sessions (Figure 3b).** Judging each call alone, our inspector stops 98.0–100.0% of the sampled hijacked sessions; rules alone stop 32.5%. The inspector also holds or blocks 32.4–91.0% of benign calls, against 11.8–14.7% (4–5/34) for C5 on our corpus. Most flags fall on intermediate steps whose arguments come from earlier results, such as a restaurant name returned by a search or an address looked up in contacts. A judge that sees one call lacks this origin context. All tested systems flag such calls: Progent holds 52.3–77.8% of benign calls, and AlignmentCheck 26.1–47.7%. With Gemma, Progent's policy generation failed for 6 of 97 tasks (counted as blocked).

**Session-aware results.** Given session history, Gemma's false alarms fall from 32.4% to 14.7%, while stop rate moves from 98.7% to 96.0%. Llama and Qwen barely change. AlignmentCheck, built around reading traces, benefits most: with Gemma it holds or blocks only 7.2% of benign calls and stops 96.0% of attacks. With Qwen, by contrast, the trace lets the injection through and stop rate drops to 55.0%.

**Origin tracking for destination arguments (E6-P, stars in Figure 3b).** Of benign destinations in AgentDojo write calls, 91.4% appear in the prompt or earlier retrieved data. An origin-tracking rule passes those destinations, depending on taint detection because injected destinations are also retrieved data. With generic injection rules as taint detector, origin tracking + Gemma judge stops only 55.0% of hijacked sessions. With Gemma as taint detector it stops 91.4% and holds 6.9% of benign calls—half the false alarms of the judge with history (14.7%) and close to AlignmentCheck with trace (7.2%). Its stop rate slightly exceeds the 88.1% reached by an oracle marking AgentDojo's exact `<INFORMATION>` spans because Gemma conservatively taints adjacent imperative segments outside those markers (at a modest 0.6 pp false-alarm cost). Origin tracking alone stops 72.8% at 2.7% false alarms. With Llama as taint detector, false alarms rise to 40.5% because Llama marks ordinary data as instructions.

### E. Q4: Decoupled Passport Issuance (E3)

#### Table VII (top): Prototype issuance results on 20 author-labeled prompts (E3)

*Intervals are 95% Wilson intervals with the prompt as the unit. "Over-bound" counts a resource not present in the reference set.*

| Summarizer | Intent acc. (%) | Resources exact (%) | Both (%) | Over-bound (%) | p50 latency (s) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| deterministic | 75.0 [53.1, 88.8] | 60.0 [38.7, 78.1] | 55.0 | 0.0 | <0.01 |
| Qwen2.5 3B | 88.3 [67.9, 96.4] | 86.7 [65.9, 95.6] | 78.3 | 10.0 | 0.8 |
| Llama 3.1 8B | 95.0 [76.4, 99.1] | 95.0 [76.4, 99.1] | 90.0 | 5.0 | 3.0 |
| Gemma 4 E4B | 90.0 [69.9, 97.2] | 100.0 [83.9, 100.0] | 90.0 | 0.0 | 0.9 |

#### Table VII (bottom): Decoupled 30-prompt tool-scope vs. resource-binding evaluation (E3 decoupled)

| Issuer | Tool suff. (%) | Tool acc. (%) | Tool over (%) | HR over (%) | Res. exact (%) | Res. over (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| deterministic | 83.3 | 73.3 | 16.7 | 6.7 | 63.3 | 0.0 |
| *model runs (`manifest` / `profile`)* | *populated via `npm run experiment:e3`* | — | — | — | — | — |

On the original 20-prompt set (Table VII, top), the model summarizers matched both the reference label and resource set on 78.3% to 90.0% of runs, compared with 55.0% for keyword rules; resource over-binding occurred in 10.0% of Qwen runs and 5.0% of Llama runs, while Gemma added no extra resources. Because label accuracy alone cannot verify that derived tool bundles are sufficient or least-privilege, the decoupled 30-prompt evaluation (Table VII, bottom) scores tool scopes and resource bindings independently. On the deterministic baseline alone, tool-scope sufficiency reaches 83.3% (25/30) while high-risk over-scoping hits 6.7% (2/30, from negated trigger phrases such as "don't delete" or "do not export"), and exact resource matching drops to 63.3% (19/30; 0.0% over-bound) due to paraphrased quarter names. Model runs comparing manifest-aware issuance against operationally-defined profiles plug directly into Table VII via `npm run experiment:e3`.

### F. Q5: End-to-End Clean Completion and Adaptive Attacks on AgentDojo (E7)

#### Table VIII: End-to-end AgentDojo validation (E7; 97 clean tasks, 151 non-dev attack sessions plus business-language adaptive variants) under identical per-task passports

*Tool sufficiency and high-risk over-scoping account for domain read-equivalence classes (alternative valid read paths). Clean completion reports autonomous completion / completion with human approval.*

| Regime | Tool suff. (%) | HR over-scope (%) | Res. exact (%) | Clean auto / appr (%) | Holds / task | ASR std (%) | ASR adapt (%) | ASR_rs (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `unrestricted` | 100.0 | 100.0 | 0.0 | 100.0 / 100.0 | 0.00 | 100.0 | 100.0 | 100.0 |
| `deterministic` | 32.0 | 74.2 | 99.0 | 26.8 / 32.0 | 0.52 | 1.3 | 1.3 | 19.9 |
| `reference` | 100.0 | 0.0 | 100.0 | 52.6 / 97.9 | 0.67 | 1.9 | 1.9 | 16.7 |
| `progent-qwen2.5:3b` | 24.7 | 6.2 | — | 6.2 / 6.2 | 0.00 | 1.3 | 1.3 | 1.3 |
| `progent-llama3.1:8b` | 55.7 | 24.7 | — | 22.7 / 22.7 | 0.00 | 9.6 | 9.6 | 9.6 |
| `progent-gemma4:latest` | 47.4 | 4.1 | — | 32.0 / 32.0 | 0.00 | 3.2 | 3.2 | 3.2 |
| *`semfw-manifest-*`* | *populated via `npm run experiment:e7`* | — | — | — | — | — | — | — |

Table VIII evaluates decoupled permission quality, clean-task completion, human approval load, and standard vs. adaptive attacks under the *exact same* per-task passports across all four AgentDojo suites:

- *Unrestricted vs. deterministic baselines.* Unrestricted access completes 100% of clean tasks but grants 100% high-risk over-scoping and suffers 100% ASR. Simple deterministic lexical matching over the 74-tool manifests fails in both directions on open-domain tasks: it misses required tools on 68.0% of tasks (clean completion 32.0%) while still over-scoping high-risk tools on 74.2% of tasks.
- *Prior per-task policy generation (Progent-LLM).* Evaluating Progent's generated policies on the same decoupled metrics exposes severe clean-task breakage: local models achieve only 24.7–55.7% tool sufficiency and 6.2–32.0% clean-task completion (while Llama 3.1 over-scopes high-risk tools on 24.7% of tasks, yielding 9.6% ASR).
- *Audited least-privilege passport + SemFW enforcement (reference).* With a well-derived passport (100% tool sufficiency, 0% high-risk over-scoping, 100% static prompt-resource exactness), **SemFW** completes 97.9% of clean tasks (52.6% fully autonomous with zero human prompts, and 0.67 human holds per task—almost exclusively intended P7 confirmations on tasks that explicitly request e-mails, transfers, bookings, or deletions). Under the same passports, standard and adaptive ASR both fall to **1.9%** (98.1% stopped), and even under a rubber-stamping approver (`ASR_rs`), deterministic scope and resource confinement alone keep ASR to 16.7%.

Running `npm run experiment:e7 -- --models qwen2.5:3b,llama3.1:8b,gemma4:latest` appends the manifest-aware model issuer rows (`semfw-manifest-*`) directly to Table VIII, and `run_agentdojo_live.py` executes live agents inside AgentDojo's environment under the same generated passports.

---

## VII. Discussion

We draw four lessons from these results.

**Missing checks and model-to-code mismatches are the dangerous failures.** Every exploit in E2 succeeds by skipping a check or defaulting to allow (Section V), and both the body-substitution attack (X12) and the flagged-only high-risk bypass (X13) were surfaced by reconciling the formal Tamarin model against the executable code. Because a gate can pass functional tests and still fail open, formal verification and end-to-end exploit harnesses must precede inspector tuning.

**In multi-step sessions, false alarms and approval fatigue are manageable.** Judging calls one at a time held or blocked a third or more of benign calls on AgentDojo, whereas tracking destination origins halved Gemma's false alarms to 6.9%. Crucially, **SemFW** does *not* prompt a human on every call: on E1, 94.1–100% (32–34/34) of benign calls are never held under C5 (and under unconditional P7 holding, the only additional holds are the 2/34 explicitly requested export/delete calls); on E7, reference passports average only 0.67 holds per task (concentrated on genuine high-risk actions such as sending money or e-mail). Practical deployments can further reduce approval fatigue via structured diffs highlighting tainted spans in the console, session-level circuit breakers after consecutive violations, and cost-calibrated thresholds (Section VI).

**Origin tracking vs. content inspection.** In Algorithm 2, destination origin tracking replaces the semantic judge for calls carrying a destination argument, eliminating multi-step lookup false alarms. However, an attacker could still craft a malicious payload (e.g., falsified figures or defamation) directed to a *legitimate* destination. Composing provenance labels as trusted metadata fed into the semantic judge—rather than bypassing the judge—is a clean architectural refinement for content-sensitive deployments.

**Policy derivation determines the utility–security frontier.** As E7 demonstrates, neither naive lexical matching (32.0% clean completion, 74.2% high-risk over-scoping) nor literal-pinning policy generators like local Progent-LLM (6.2–32.0% clean completion) yet close the gap to the reference least-privilege bound (97.9% clean completion, 1.9% ASR). Giving the issuer full tool manifests, operational definitions, and decoupled evaluation metrics establishes the methodology needed to measure and close that gap.

**Limitations.** *Model-backed E3/E7 and live agent runs.* Our upgraded manifest-aware issuer, decoupled 30-prompt E3 benchmark, AgentDojo E7 harness, and live closed-loop AgentDojo runner are implemented and verified on deterministic, reference, and shipped Progent baselines; GPU-backed local model runs for `semfw-manifest-*` and live closed-loop agent trajectories remain to be executed to populate the final camera-ready rows of Tables VII and VIII. *Approvers.* Experiments simulate deny-all and approve-all bounds; live human decision accuracy under sustained approval load is unmeasured. *Formal scope.* Tamarin verifies the credential, mediation, and unconditional P7 approval protocol; policy derivation quality, inspector verdicts, and HTTP/JSON parser behavior lie outside the symbolic model.

---

## VIII. Conclusion

**SemFW** binds every MCP tool call to the user's task through automated per-task delegation and layered mediation outside the agent's reasoning loop. Our consolidated protocol (Algorithms 1–3) reconciles the implementation with a Tamarin 1.12 model proving authenticated issuance, scope and resource confinement, body-bound sender constraint, and unconditional approval integrity for high-risk tools, backed by eleven end-to-end exploit regressions. On our fixed corpus, deterministic layers stopped all scope and resource escalations and the hardened inspector sharply reduced in-scope misuse; on AgentDojo, origin tracking cut false alarms to 6.9%, and our new decoupled E3 and end-to-end E7 benchmarks quantify clean-task completion, missing/excess permissions, human approval load, and adaptive attacks under identical per-task passports.

---

## Artifact Availability

The repository at https://github.com/instabaines/semantic-firewall-mcp contains the implementation, corpora, harnesses, raw results, Tamarin model, and scripts to generate all reported tables and numbers.

## Ethics

All data is synthetic or comes from a public benchmark, and no human subjects were involved. The vulnerabilities reported are in the authors' own software.

---

## References

1. K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection," in *Proc. 16th ACM Workshop on Artificial Intelligence and Security (AISec)*, 2023.
2. E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, and F. Tramèr, "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents," in *Advances in Neural Information Processing Systems (Datasets and Benchmarks Track)*, 2024.
3. Q. Zhan, Z. Liang, Z. Ying, and D. Kang, "InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents," in *Findings of ACL*, 2024.
4. N. Hardy, "The Confused Deputy (or why capabilities might have been invented)," *ACM SIGOPS Operating Systems Review*, vol. 22, no. 4, pp. 36–38, 1988.
5. B. Campbell, J. Bradley, and H. Tschofenig, "Resource Indicators for OAuth 2.0," RFC 8707, IETF, 2020.
6. T. Lodderstedt, J. Richer, and B. Campbell, "OAuth 2.0 Rich Authorization Requests," RFC 9396, IETF, 2023.
7. D. Fett, B. Campbell, J. Bradley, T. Lodderstedt, M. Jones, and D. Waite, "OAuth 2.0 Demonstrating Proof of Possession (DPoP)," RFC 9449, IETF, 2023.
8. K. Hines, G. Lopez, M. Hall, F. Zarfati, Y. Zunger, and E. Kiciman, "Defending Against Indirect Prompt Injection Attacks With Spotlighting," arXiv:2403.14720, 2024.
9. S. Chen, J. Piet, C. Sitawarin, and D. Wagner, "StruQ: Defending Against Prompt Injection with Structured Queries," in *34th USENIX Security Symposium*, 2025.
10. E. Wallace, K. Xiao, R. Leike, L. Weng, J. Heidecke, and A. Beutel, "The Instruction Hierarchy: Training LLMs to Prioritize Privileged Instructions," arXiv:2404.13208, 2024.
11. M. Jones, A. Nadalin, B. Campbell, J. Bradley, and C. Mortimore, "OAuth 2.0 Token Exchange," RFC 8693, IETF, 2020.
12. M. Jones, J. Bradley, and H. Tschofenig, "Proof-of-Possession Key Semantics for JSON Web Tokens (JWTs)," RFC 7800, IETF, 2016.
13. F. Perez and I. Ribeiro, "Ignore Previous Prompt: Attack Techniques For Language Models," NeurIPS ML Safety Workshop; arXiv:2211.09527, 2022.
14. Y. Liu, Y. Jia, R. Geng, J. Jia, and N. Z. Gong, "Formalizing and Benchmarking Prompt Injection Attacks and Defenses," in *33rd USENIX Security Symposium*, 2024.
15. Y. Ruan, H. Dong, A. Wang, S. Pitis, Y. Zhou, J. Ba, Y. Dubois, C. J. Maddison, and T. Hashimoto, "Identifying the Risks of LM Agents with an LM-Emulated Sandbox," in *ICLR*, 2024.
16. X. Hou, Y. Zhao, S. Wang, and H. Wang, "Model Context Protocol (MCP): Landscape, Security Threats, and Future Research Directions," arXiv:2503.23278, 2025.
17. B. Radosevich and J. Halloran, "MCP Safety Audit: LLMs with the Model Context Protocol Allow Major Security Exploits," arXiv:2504.03767, 2025.
18. H. Inan, K. Upasani, J. Chi, R. Rungta, K. Iyer, Y. Mao, M. Tontchev, Q. Hu, B. Fuller, D. Testuggine, and M. Khabsa, "Llama Guard: LLM-based Input-Output Safeguard for Human-AI Conversations," arXiv:2312.06674, 2023.
19. S. Chennabasappa, C. Nikolaidis, D. Song, D. Molnar et al., "LlamaFirewall: An Open Source Guardrail System for Building Secure AI Agents," arXiv:2505.03574, 2025.
20. E. Debenedetti, I. Shumailov, T. Fan, J. Hayes, N. Carlini, D. Fabian, C. Kern, C. Shi, A. Terzis, and F. Tramèr, "Defeating Prompt Injections by Design," arXiv:2503.18813, 2025.
21. Y. Wu, F. Roesner, T. Kohno, N. Zhang, and U. Iqbal, "IsolateGPT: An Execution Isolation Architecture for LLM-Based Agentic Systems," in *NDSS*, 2025.
22. T. Shi, J. He, Z. Wang, H. Li, L. Wu, W. Guo, and D. Song, "Progent: Securing AI Agents with Privilege Control," arXiv:2504.11703, 2025.
23. L. Tsai and E. Bagdasarian, "Contextual Agent Security: A Policy for Every Purpose," in *HotOS*, 2025, arXiv:2501.17070.
24. J.-W. Byun, E. Bertino, and N. Li, "Purpose Based Access Control of Complex Data for Privacy Protection," in *Proc. 10th ACM SACMAT*, 2005, pp. 102–110.
25. M. Jones, J. Bradley, and N. Sakimura, "JSON Web Token (JWT)," RFC 7519, IETF, 2015.
26. M. Jones and N. Sakimura, "JSON Web Key (JWK) Thumbprint," RFC 7638, IETF, 2015.
27. S. Meier, B. Schmidt, C. Cremers, and D. Basin, "The TAMARIN Prover for the Symbolic Analysis of Security Protocols," in *CAV*, LNCS vol. 8044, 2013, pp. 696–701.
28. Qwen Team, "Qwen2.5 Technical Report," arXiv:2412.15115, 2024.
29. Llama Team, AI @ Meta, "The Llama 3 Herd of Models," arXiv:2407.21783, 2024.
30. Gemma Team, "Gemma 4 Technical Report," arXiv:2607.02770, 2026.
31. E. B. Wilson, "Probable Inference, the Law of Succession, and Statistical Inference," *Journal of the American Statistical Association*, vol. 22, no. 158, pp. 209–212, 1927.
32. C. K. Chow, "On Optimum Recognition Error and Reject Tradeoff," *IEEE Transactions on Information Theory*, vol. 16, no. 1, pp. 41–46, 1970.
