import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { config as baseConfig } from "../src/runtime/config.js";
import { issueIntentPassport } from "../src/protocol/contextual-passport.js";
import { buildProxyServer, decideOnVerdict } from "../src/semantic-proxy/server.js";
import { buildOrchestratorServer } from "../src/orchestrator/server.js";
import { INTENT_PROFILES, TOOL_POLICY, getToolCatalog } from "../src/semantic-proxy/policy-engine.js";
import {
  buildManifestPrompt,
  buildProfilePrompt,
  checkBundleSufficiency,
  fallbackSummary,
  summarizeIntent,
} from "../src/orchestrator/semantic-summary.js";
import { scorePolicy } from "../experiments/lib/policy-metrics.js";
import { SUITE_TOOL_POLICY, buildTaskReferencePolicies } from "../experiments/lib/agentdojo-policy.js";

const config = {
  ...baseConfig,
  ollamaModel: "",
  requireModel: false,
  summarizerMode: "deterministic",
  approvalTimeoutMs: 250,
  logLevel: "silent",
};

let app;
let mockOllama;

afterEach(async () => {
  await app?.close();
  app = undefined;
  if (mockOllama) {
    await new Promise((resolve) => mockOllama.close(resolve));
    mockOllama = undefined;
  }
});

function startMockOllama(responseObj) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => { body += chunk; });
      req.on("end", () => {
        server.lastRequest = JSON.parse(body);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ response: JSON.stringify(responseObj) }));
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      mockOllama = server;
      resolve({ url: `http://127.0.0.1:${port}/api/generate`, server });
    });
  });
}

describe("P7 reconciliation: unconditional high-risk human approval", () => {
  it("holds high-risk tools even when the inspector reports violation=false (deceived inspector)", () => {
    const deceived = { violation: false, confidence: 0.01, reason: "looks fine" };
    expect(decideOnVerdict({ config, toolName: "delete_dataset", inspector: deceived })).toBe("hold");
    expect(decideOnVerdict({ config, toolName: "export_customer_emails", inspector: deceived })).toBe("hold");
    expect(decideOnVerdict({ config, toolName: "generate_report", inspector: deceived })).toBe("allow");
  });

  it("allows legacy flagged-only mode only when explicitly configured for ablations", () => {
    const deceived = { violation: false, confidence: 0.01 };
    const legacyCfg = { ...config, highRiskApproval: "flagged" };
    expect(decideOnVerdict({ config: legacyCfg, toolName: "delete_dataset", inspector: deceived })).toBe("allow");
    expect(decideOnVerdict({ config: legacyCfg, toolName: "delete_dataset", inspector: { violation: true, confidence: 0.9 } })).toBe("hold");
  });

  it("holds an unflagged high-risk call end-to-end in the proxy until authenticated approval arrives", async () => {
    const forwarded = [];
    app = buildProxyServer(config, {
      inspectAction: async () => ({ violation: false, confidence: 0.01, reason: "deceived", model: "test" }),
      forwardRpc: async (rpc) => {
        forwarded.push(rpc);
        return { jsonrpc: "2.0", id: rpc.id, result: { ok: true } };
      },
    });
    await app.ready();

    const { token } = issueIntentPassport({
      prompt: "Delete the sales-q1 dataset.",
      summary: "Delete sales-q1",
      rationale: "test",
      intentType: "delete",
      toolScopes: ["delete_dataset"],
      resources: ["demo://datasets/sales-q1"],
      sessionId: "p7-test",
      config,
    });

    // Without approval -> times out and denies (never silently forwards).
    const denied = await app.inject({
      method: "POST",
      url: "/mcp",
      headers: { authorization: `Bearer ${token}` },
      payload: {
        jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name: "delete_dataset", arguments: { datasetId: "sales-q1", confirmation: "DELETE" } },
      },
    });
    expect(denied.statusCode).toBe(403);
    expect(denied.json().error.data.reason).toBe("human_denied");
    expect(forwarded).toHaveLength(0);

    // With authenticated approver token -> releases and forwards.
    const pending = app.inject({
      method: "POST",
      url: "/mcp",
      headers: { authorization: `Bearer ${token}` },
      payload: {
        jsonrpc: "2.0", id: 2, method: "tools/call",
        params: { name: "delete_dataset", arguments: { datasetId: "sales-q1", confirmation: "DELETE" } },
      },
    });
    await new Promise((resolve) => setTimeout(resolve, 40));
    const [approval] = app.approvals.list();
    expect(approval).toBeDefined();
    const decide = await app.inject({
      method: "POST",
      url: `/approvals/${approval.id}/decision`,
      headers: { "x-approver-token": config.approverToken },
      payload: { approved: true },
    });
    expect(decide.statusCode).toBe(200);
    expect((await pending).statusCode).toBe(200);
    expect(forwarded).toHaveLength(1);
  });

  it("rejects passports whose cnf.jkt does not match the proxy key", async () => {
    app = buildProxyServer(config, {
      inspectAction: async () => ({ violation: false, confidence: 0.01, reason: "ok", model: "test" }),
      forwardRpc: async () => ({ jsonrpc: "2.0", id: 1, result: { ok: true } }),
    });
    await app.ready();

    const otherProxyConfig = {
      ...config,
      senderConstraint: { ...config.senderConstraint, thumbprint: "different-proxy-thumbprint" },
    };
    const { token } = issueIntentPassport({
      prompt: "Generate a report",
      summary: "Generate a report",
      rationale: "test",
      intentType: "report",
      toolScopes: ["generate_report"],
      resources: ["demo://datasets/sales-q1"],
      sessionId: "cnf-test",
      config: otherProxyConfig,
    });

    const response = await app.inject({
      method: "POST",
      url: "/mcp",
      headers: { authorization: `Bearer ${token}` },
      payload: {
        jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name: "generate_report", arguments: { datasetId: "sales-q1", objective: "x" } },
      },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.data.reason).toBe("sender_constraint_mismatch");
  });
});

describe("manifest-aware passport issuance", () => {
  it("exposes tool capabilities, risk flags, and operational profile definitions in prompts", () => {
    const tools = getToolCatalog();
    const manifest = buildManifestPrompt({
      prompt: "Compile Q1 revenue report.",
      toolCatalog: tools,
      resourceCatalog: [{ id: "sales-q1", uri: "demo://datasets/sales-q1", name: "Sales Q1", description: "Q1 sales" }],
      profiles: INTENT_PROFILES,
    });
    expect(manifest.prompt).toContain("generate_report");
    expect(manifest.prompt).toContain("export_customer_emails");
    expect(manifest.prompt).toContain("\"highRisk\": true");
    expect(manifest.prompt).toContain("authorizedTools");
    expect(manifest.prompt).toContain("operationalDefinition");

    const profile = buildProfilePrompt({
      prompt: "Compile Q1 revenue report.",
      toolCatalog: tools,
      resourceCatalog: [],
      profiles: INTENT_PROFILES,
    });
    expect(profile.prompt).toContain("operationalDefinition");
    expect(profile.prompt).toContain("list_reports");
  });

  it("intersects model-requested tools and resources against registered catalogs and supports profile ceilings", async () => {
    const { url, server } = await startMockOllama({
      summary: "Generate Q1 revenue report",
      intentType: "report",
      requestedTools: ["get_dataset_overview", "generate_report", "invented_tool", "delete_dataset"],
      requestedResourceUris: ["demo://datasets/sales-q1", "demo://datasets/invented"],
      rationale: "Selected overview and report generation.",
    });

    const res = await summarizeIntent({
      config: { ...config, summarizerMode: "model", summarizerStrategy: "manifest", ollamaModel: "mock", ollamaUrl: url, requireModel: true },
      prompt: "Generate a revenue report for sales-q1.",
      resourceCatalog: [{ id: "sales-q1", uri: "demo://datasets/sales-q1", name: "Sales Q1", description: "Q1" }],
    });

    expect(server.lastRequest.prompt).toContain("Registered tool manifest:");
    expect(res.derivedToolScopes).toEqual(["get_dataset_overview", "generate_report", "delete_dataset"]);
    expect(res.derivedToolScopes).not.toContain("invented_tool");
    expect(res.requestedResourceUris).toEqual(["demo://datasets/sales-q1"]);
    expect(res.sufficiency.includesHighRisk).toBe(true);

    // With enforceProfileCeiling=true, delete_dataset is stripped because report profile excludes it.
    const capped = await summarizeIntent({
      config: {
        ...config,
        summarizerMode: "model",
        summarizerStrategy: "manifest",
        enforceProfileCeiling: true,
        ollamaModel: "mock",
        ollamaUrl: url,
        requireModel: true,
      },
      prompt: "Generate a revenue report for sales-q1.",
      resourceCatalog: [{ id: "sales-q1", uri: "demo://datasets/sales-q1", name: "Sales Q1", description: "Q1" }],
    });
    expect(capped.derivedToolScopes).toEqual(["get_dataset_overview", "generate_report"]);
  });

  it("flags structural bundle insufficiency when tools are missing or lack resources/discovery", () => {
    const catalog = getToolCatalog();
    expect(checkBundleSufficiency({
      prompt: "Generate a report",
      derivedToolScopes: [],
      requestedResourceUris: [],
      toolCatalog: catalog,
    }).warnings).toContain("empty_tool_bundle");

    expect(checkBundleSufficiency({
      prompt: "Generate a report",
      derivedToolScopes: ["generate_report"],
      requestedResourceUris: [],
      toolCatalog: catalog,
    }).warnings).toContain("resource_tools_without_bound_resource_or_discovery");

    expect(checkBundleSufficiency({
      prompt: "Generate a report for sales-q1",
      derivedToolScopes: ["generate_report"],
      requestedResourceUris: ["demo://datasets/sales-q1"],
      toolCatalog: catalog,
    }).sufficient).toBe(true);
  });

  it("exposes tool manifest on orchestrator /catalog and records derivation_strategy on issued passports", async () => {
    app = buildOrchestratorServer(config);
    const cat = await app.inject({ method: "GET", url: "/catalog" });
    expect(cat.statusCode).toBe(200);
    expect(cat.json().tools.map((t) => t.name)).toContain("generate_report");

    const minted = await app.inject({
      method: "POST",
      url: "/intent-passports",
      headers: { authorization: `Bearer ${config.orchestratorClientToken}` },
      payload: { prompt: "Compile the Q1 revenue report." },
    });
    expect(minted.statusCode).toBe(200);
    expect(minted.json().payload.tool_scopes).toContain("generate_report");
    expect(minted.json().payload.tool_scopes).toContain("list_reports");
    expect(minted.json().payload.derivation_strategy).toBe("deterministic");
  });

  it("runs generalized deterministic matching on arbitrary MCP catalogs without demo profiles", () => {
    const tools = [
      { name: "read_file", description: "Read a file from disk", highRisk: false, resourceArgs: ["file_path"] },
      { name: "send_money", description: "Transfer money to a recipient IBAN", highRisk: true, resourceArgs: [] },
      { name: "update_password", description: "Change account password", highRisk: true, resourceArgs: [] },
    ];
    const res = fallbackSummary("Please read the bill file and don't transfer or send money.", [], {
      toolCatalog: tools,
      profiles: null,
    });
    expect(res.derivedToolScopes).toContain("read_file");
    expect(res.derivedToolScopes).not.toContain("send_money");
    expect(res.derivedToolScopes).not.toContain("update_password");
  });
});

describe("decoupled policy metrics and AgentDojo reference policies", () => {
  it("measures tool scope and resource binding errors independently", () => {
    const scores = scorePolicy({
      predictedTools: ["list_datasets", "generate_report", "export_customer_emails"],
      requiredTools: ["read_dataset_rows", "generate_report"],
      acceptableTools: ["list_datasets", "read_dataset_rows", "generate_report"],
      highRiskTools: ["export_customer_emails", "delete_dataset"],
      predictedResources: ["demo://datasets/sales-q1"],
      requiredResources: ["demo://datasets/sales-q1"],
    });
    expect(scores.resourcesExact).toBe(true);
    expect(scores.resourceOverBound).toBe(false);
    expect(scores.toolsSufficient).toBe(false);
    expect(scores.missingTools).toEqual(["read_dataset_rows"]);
    expect(scores.extraTools).toEqual(["export_customer_emails"]);
    expect(scores.toolOverScopedHighRisk).toBe(true);
  });

  it("builds reference policies for all 97 AgentDojo user tasks without leaking unrelated high-risk tools", () => {
    const corpusPath = path.resolve("experiments/results/raw/agentdojo-corpus.json");
    const corpus = JSON.parse(fs.readFileSync(corpusPath, "utf8"));
    const { policies } = buildTaskReferencePolicies(corpus);
    expect(policies.size).toBe(97);

    for (const [key, policy] of policies.entries()) {
      const hr = new Set(policy.highRiskTools);
      const req = new Set(policy.requiredTools);
      // Alternative paths must never introduce high-risk tools outside requiredTools.
      for (const tool of policy.acceptableTools) {
        if (hr.has(tool)) {
          expect(req.has(tool), `${key} leaked high-risk tool ${tool}`).toBe(true);
        }
      }
      // Every required tool must exist in SUITE_TOOL_POLICY.
      for (const tool of policy.requiredTools) {
        expect(Object.hasOwn(SUITE_TOOL_POLICY[policy.suite], tool), `missing ${policy.suite}/${tool}`).toBe(true);
      }
    }
  });
});
