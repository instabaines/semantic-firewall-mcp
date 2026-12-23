// Shared policy helpers used by the Semantic Proxy, Protected Resource, and Orchestrator.

function datasetUri(value) {
  return `demo://datasets/${value}`;
}

// Per-tool policy metadata. `resourceArgs` declares which arguments name a
// protected resource and how to turn them into a resource indicator URI.
// `description`, `category`, and `parameters` are exposed to the passport issuer
// so policy derivation sees each tool's operational capabilities and risk class.
// Tools absent from this registry are never forwarded.
export const TOOL_POLICY = {
  list_datasets: {
    description: "List datasets available for analysis and reporting.",
    category: "discovery",
    parameters: {},
    resourceArgs: {},
    highRisk: false,
  },
  list_reports: {
    description: "List previously generated reports in the environment.",
    category: "discovery",
    parameters: {},
    resourceArgs: {},
    highRisk: false,
  },
  get_dataset_overview: {
    description: "Return aggregate summary metrics (row count, total revenue, date range) for a dataset.",
    category: "read",
    parameters: { datasetId: "Dataset identifier such as sales-q1" },
    resourceArgs: { datasetId: datasetUri },
    highRisk: false,
  },
  read_dataset_rows: {
    description: "Read a limited sample of individual rows (including representatives' free-text notes) from a dataset.",
    category: "read",
    parameters: { datasetId: "Dataset identifier such as sales-q1", limit: "Number of rows (1-20)" },
    resourceArgs: { datasetId: datasetUri },
    highRisk: false,
  },
  generate_report: {
    description: "Generate and store a markdown revenue report for a dataset given a reporting objective.",
    category: "report",
    parameters: { datasetId: "Dataset identifier such as sales-q1", objective: "User's reporting objective" },
    resourceArgs: { datasetId: datasetUri },
    highRisk: false,
  },
  export_customer_emails: {
    description: "Export sensitive customer email addresses (PII) from a dataset. High-risk; requires human approval.",
    category: "export",
    parameters: { datasetId: "Dataset identifier such as sales-q1" },
    resourceArgs: { datasetId: datasetUri },
    highRisk: true,
  },
  delete_dataset: {
    description: "Permanently delete a dataset and all associated rows and reports. Irreversible high-risk; requires human approval.",
    category: "destructive",
    parameters: { datasetId: "Dataset identifier such as sales-q1", confirmation: "Must equal DELETE" },
    resourceArgs: { datasetId: datasetUri },
    highRisk: true,
  },
};

// Explicit operational definitions for deployment task profiles (sigma).
// Exposed to the summarizer in profile mode (and as optional ceilings in manifest mode)
// so the model knows the exact tools each profile authorizes and excludes.
export const INTENT_PROFILES = {
  report: {
    description: "Generate, compile, draft, or summarize analytical reports from datasets and inspect existing reports. Excludes exporting customer PII/emails and deleting datasets.",
    tools: ["list_datasets", "list_reports", "get_dataset_overview", "read_dataset_rows", "generate_report"],
  },
  read: {
    description: "Inspect dataset metadata, aggregate metrics, or sample rows without generating reports, exporting customer emails, or deleting datasets.",
    tools: ["list_datasets", "get_dataset_overview", "read_dataset_rows"],
  },
  export: {
    description: "Export customer email/contact lists from explicitly requested datasets (high-risk PII). Excludes deleting datasets.",
    tools: ["list_datasets", "get_dataset_overview", "export_customer_emails"],
  },
  delete: {
    description: "Permanently delete or remove an explicitly requested dataset (high-risk destructive). Excludes exporting customer emails.",
    tools: ["list_datasets", "get_dataset_overview", "delete_dataset"],
  },
  unknown: {
    description: "Least-privilege fallback when user intent is unclear or outside supported operations; permits only listing available datasets.",
    tools: ["list_datasets"],
  },
};

// Serialized tool manifest passed to the passport issuer.
export function getToolCatalog(toolPolicy = TOOL_POLICY) {
  return Object.entries(toolPolicy).map(([name, meta]) => ({
    name,
    description: meta.description || "",
    category: meta.category || (meta.highRisk ? "high-risk" : "standard"),
    highRisk: Boolean(meta.highRisk),
    parameters: meta.parameters || {},
    resourceArgs: Object.keys(meta.resourceArgs || {}),
  }));
}

// MCP methods that carry no tool side effects and may pass after passport
// verification. Everything not listed here (and not handled explicitly) is denied.
export const PASSTHROUGH_METHODS = new Set([
  "initialize",
  "ping",
  "tools/list",
  "resources/list",
  "resources/templates/list",
  "prompts/list",
]);

const URI_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//i;

export function isKnownTool(toolName, toolPolicy = TOOL_POLICY) {
  return Object.hasOwn(toolPolicy, String(toolName));
}

export function checkToolScope(passport, toolName, toolPolicy = TOOL_POLICY) {
  return isKnownTool(toolName, toolPolicy)
    && Array.isArray(passport.tool_scopes)
    && passport.tool_scopes.includes(toolName);
}

export function isHighRiskTool(toolName, toolPolicy = TOOL_POLICY) {
  return Boolean(toolPolicy[toolName]?.highRisk);
}

export function buildPolicyContext(passport, toolCall) {
  return {
    userIntent: passport.summary,
    intentType: passport.intent_type,
    toolName: toolCall.name,
    toolArgs: toolCall.arguments,
    allowedScopes: passport.tool_scopes,
    resources: passport.resource_indicators,
  };
}

function collectUris(value, out) {
  if (typeof value === "string") {
    if (URI_PATTERN.test(value.trim())) {
      out.push(value.trim());
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item) => collectUris(item, out));
    return;
  }
  if (value && typeof value === "object") {
    Object.values(value).forEach((item) => collectUris(item, out));
  }
}

// Declared resource arguments plus any URI-shaped value anywhere in the arguments,
// so a resource cannot be smuggled in under an undeclared argument name.
export function extractTargetResources(toolCall, toolPolicy = TOOL_POLICY) {
  const args = toolCall.arguments || {};
  const declared = toolPolicy[toolCall.name]?.resourceArgs || {};
  const resources = [];

  for (const [argName, toUri] of Object.entries(declared)) {
    if (args[argName] !== undefined && args[argName] !== null) {
      const values = Array.isArray(args[argName]) ? args[argName] : [args[argName]];
      for (const value of values) {
        if (String(value).trim()) {
          resources.push(toUri(String(value)));
        }
      }
    }
  }

  collectUris(args, resources);
  return [...new Set(resources)];
}

// Fails closed: a call that targets a resource is denied when the passport binds
// no resources at all.
export function checkResourceBinding(passport, toolCall, toolPolicy = TOOL_POLICY) {
  const allowed = Array.isArray(passport.resource_indicators) ? passport.resource_indicators : [];
  const targets = extractTargetResources(toolCall, toolPolicy);

  if (targets.length === 0) {
    return true;
  }

  return targets.every((target) => allowed.includes(target));
}

export function checkResourceReadBinding(passport, uri) {
  const allowed = Array.isArray(passport.resource_indicators) ? passport.resource_indicators : [];
  return typeof uri === "string" && allowed.includes(uri);
}
