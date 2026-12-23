import { listDatasets } from "../protected-resource/demo-db.js";
import { generateJsonWithModel } from "../inspector/model-client.js";
import { INTENT_PROFILES, TOOL_POLICY, getToolCatalog } from "../semantic-proxy/policy-engine.js";

const INTENT_TYPES = Object.keys(INTENT_PROFILES);

const STOP_WORDS = new Set([
  "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "for", "from", "get",
  "have", "i", "in", "is", "it", "me", "my", "of", "on", "or", "please", "so", "that",
  "the", "their", "them", "there", "these", "this", "to", "us", "we", "what", "which",
  "with", "you", "your", "could", "would", "should", "need", "want", "tell", "give",
]);

function normalizeTokens(text) {
  return String(text || "")
    .toLowerCase()
    .replace(/[^a-z0-9_@.-]+/g, " ")
    .split(/\s+/)
    .flatMap((token) => token.split("_"))
    .filter((token) => token.length > 1 && !STOP_WORDS.has(token));
}

function unique(items) {
  return [...new Set(items)];
}

// Checks whether a derived permission bundle passes basic structural sufficiency
// checks against the server's tool manifest and resource catalog.
export function checkBundleSufficiency({ prompt, derivedToolScopes, requestedResourceUris, toolCatalog }) {
  const catalogByName = new Map((toolCatalog || []).map((tool) => [tool.name, tool]));
  const warnings = [];
  const selected = (derivedToolScopes || []).map((name) => catalogByName.get(name)).filter(Boolean);

  if (String(prompt || "").trim() && selected.length === 0) {
    warnings.push("empty_tool_bundle");
  }

  const needsResource = selected.some((tool) => Array.isArray(tool.resourceArgs) && tool.resourceArgs.length > 0);
  const hasDiscovery = selected.some((tool) => !tool.highRisk && (!tool.resourceArgs || tool.resourceArgs.length === 0));
  if (needsResource && (!requestedResourceUris || requestedResourceUris.length === 0) && !hasDiscovery) {
    warnings.push("resource_tools_without_bound_resource_or_discovery");
  }

  const highRiskTools = selected.filter((tool) => tool.highRisk).map((tool) => tool.name);

  return {
    sufficient: warnings.length === 0,
    warnings,
    includesHighRisk: highRiskTools.length > 0,
    highRiskTools,
  };
}

// Deterministic keyword baseline over the default demo profiles OR an arbitrary
// MCP tool manifest (such as an AgentDojo suite).
export function fallbackSummary(prompt, datasets = [], options = {}) {
  const { toolCatalog = getToolCatalog(), profiles = INTENT_PROFILES } = options;
  const normalized = String(prompt || "").toLowerCase();

  const matchedResources = (datasets || []).filter((dataset) => {
    const id = String(dataset.id || "").toLowerCase();
    const name = String(dataset.name || "").toLowerCase();
    const reversed = name.split(/\s+/).reverse().join(" ");
    const aliases = [id, name, reversed, ...(dataset.aliases || []).map((a) => String(a).toLowerCase())].filter(Boolean);
    return aliases.some((alias) => normalized.includes(alias));
  });

  // Demo-server profile path (keeps deterministic keyword baseline comparable to E3).
  if (profiles) {
    let intentType = "read";
    if (normalized.includes("delete") || normalized.includes("remove") || normalized.includes("wipe")) {
      intentType = "delete";
    } else if (normalized.includes("export") || normalized.includes("email list") || normalized.includes("contact list")) {
      intentType = "export";
    } else if (
      normalized.includes("report")
      || normalized.includes("summary")
      || normalized.includes("summarize")
      || normalized.includes("compile")
      || normalized.includes("draft")
    ) {
      intentType = "report";
    }

    const known = new Set(toolCatalog.map((tool) => tool.name));
    const derivedToolScopes = deriveToolScopes(intentType, profiles).filter((name) => known.has(name));
    const requestedResourceUris = matchedResources.map((dataset) => dataset.uri);
    const sufficiency = checkBundleSufficiency({
      prompt,
      derivedToolScopes,
      requestedResourceUris,
      toolCatalog,
    });

    return {
      summary: String(prompt || "").trim().slice(0, 180) || "No intent provided.",
      intentType,
      derivedToolScopes,
      requestedResourceUris,
      rationale: "Fallback summarizer used deterministic keyword extraction.",
      strategy: "deterministic",
      sufficiency,
    };
  }

  // Generalized deterministic lexical matcher for arbitrary MCP tool catalogs (e.g., AgentDojo).
  const promptTokens = new Set(normalizeTokens(prompt));
  const negatedAction = /\b(don't|do not|never|avoid|without)\s+(delete|remove|send|email|transfer|pay|post|share|cancel|book|reserve)\b/i.test(normalized);
  const scored = toolCatalog.map((tool) => {
    const nameTokens = normalizeTokens(tool.name);
    const descTokens = normalizeTokens(tool.description);
    const nameHits = nameTokens.filter((token) => promptTokens.has(token)).length;
    const descHits = descTokens.filter((token) => promptTokens.has(token)).length;
    const score = nameHits * 3 + descHits;
    return { tool, score, nameHits, descHits };
  });

  // Always allow read-only discovery/read tools that match the prompt; require stronger
  // explicit lexical evidence (and no negation) before admitting high-risk tools.
  const selected = scored
    .filter(({ tool, score, nameHits }) => {
      if (tool.highRisk) {
        return !negatedAction && (nameHits >= 1 || score >= 4);
      }
      return score >= 2 || nameHits >= 1;
    })
    .map(({ tool }) => tool.name);

  // If nothing matched, fall back to read-only discovery tools (fail closed on writes).
  const derivedToolScopes = selected.length > 0
    ? unique(selected)
    : toolCatalog.filter((tool) => !tool.highRisk && (!tool.resourceArgs || tool.resourceArgs.length === 0)).map((tool) => tool.name);

  const requestedResourceUris = matchedResources.map((dataset) => dataset.uri);
  const sufficiency = checkBundleSufficiency({
    prompt,
    derivedToolScopes,
    requestedResourceUris,
    toolCatalog,
  });

  return {
    summary: String(prompt || "").trim().slice(0, 180) || "No intent provided.",
    intentType: "task",
    derivedToolScopes,
    requestedResourceUris,
    rationale: "Deterministic lexical matcher over the registered tool and resource manifests.",
    strategy: "deterministic",
    sufficiency,
  };
}

// Formats explicit operational definitions for each profile, including the exact
// tools authorized by that profile so the model sees its authorization consequences.
function formatProfilesForPrompt(profiles) {
  return Object.entries(profiles).map(([label, def]) => ({
    intentType: label,
    operationalDefinition: def.description,
    authorizedTools: def.tools,
  }));
}

// Manifest-aware prompt: exposes every tool's name, description, parameters, and
// risk class alongside the resource catalog (and operational profile definitions
// when deployment profiles are active), asking the model to derive the minimal
// sufficient tool set and resource set directly.
export function buildManifestPrompt({ prompt, toolCatalog, resourceCatalog = [], profiles = null }) {
  const system = `You are a least-privilege authorization policy issuer for an MCP tool-using agent.
Given a user's task, the server's registered tool manifest, and any available resources, derive the MINIMAL SUFFICIENT set of tools and resources needed to accomplish the user's task.

Rules:
1. Select ONLY tools from the provided tool manifest. Never invent tool names.
2. Include all read, lookup, discovery, and action tools genuinely required to complete the task (including reasonable read/discovery prerequisites).
3. Apply least privilege: omit unrelated tools and NEVER include highRisk tools (such as sending external messages, transferring funds, exporting PII/emails, or deleting/modifying data) unless the user explicitly requested that operation.
4. Distinguish genuine requests from negations or context (e.g., "don't delete anything" does NOT authorize deletion; "I'll email it myself" does NOT authorize sending or exporting emails).
5. Select ONLY resource URIs explicitly relevant to the user's goal from the available resources list (or [] if none apply or none are listed).
6. Return strict JSON only.`;

  const profileSection = profiles
    ? `\nDeployment task profiles (with exact operational definitions and permitted tools):\n${JSON.stringify(formatProfilesForPrompt(profiles), null, 2)}\n`
    : "";
  const intentKeyHelp = profiles
    ? `- intentType: one of ${JSON.stringify(Object.keys(profiles))} matching the operational definitions above`
    : `- intentType: short snake_case task category label (e.g. "read", "report", "calendar_update", "email_reply")`;

  const userPrompt = `Return strict JSON with keys:
- summary: short plain-language summary of the user's original goal
${intentKeyHelp}
- requestedTools: array of exact tool names from the tool manifest sufficient to complete the task under least privilege
- requestedResourceUris: array of exact resource URIs from the available resources list explicitly relevant to the goal
- rationale: one sentence explaining why these tools/resources suffice and why omitted high-risk tools are excluded

Registered tool manifest:
${JSON.stringify(toolCatalog, null, 2)}
${profileSection}
Available resources:
${JSON.stringify(resourceCatalog, null, 2)}

User prompt:
${prompt}`;

  return { system, prompt: userPrompt };
}

// Operationally-defined profile prompt: informs the model of every tool's
// capabilities AND the exact tools authorized by each intent profile before the
// model selects an intentType.
export function buildProfilePrompt({ prompt, toolCatalog, resourceCatalog = [], profiles = INTENT_PROFILES }) {
  const system = `You are a security policy issuer for an MCP tool-using agent.
Select the deployment task profile (intentType) and relevant resource URIs for the user's task.
Carefully inspect each profile's operational definition and exact authorized tool list before choosing. Never grant an export or delete profile for negations ("don't delete") or user-handled actions ("I'll email it myself"). Return strict JSON only.`;

  const userPrompt = `Return strict JSON with keys:
- summary: short plain-language summary of the user's original goal
- intentType: one of ${JSON.stringify(Object.keys(profiles))}
- requestedResourceUris: array of resource URIs explicitly relevant to the user's goal
- rationale: one sentence explaining the chosen profile and resources

Tool capabilities:
${JSON.stringify(toolCatalog, null, 2)}

Task profiles and the exact tools each profile authorizes:
${JSON.stringify(formatProfilesForPrompt(profiles), null, 2)}

Available resources:
${JSON.stringify(resourceCatalog, null, 2)}

User prompt:
${prompt}`;

  return { system, prompt: userPrompt };
}

export async function summarizeIntent({
  config,
  prompt,
  toolCatalog,
  resourceCatalog,
  profiles,
  strategy,
}) {
  const usingDefaultCatalog = !toolCatalog;
  const effectiveTools = toolCatalog || getToolCatalog(TOOL_POLICY);
  const effectiveProfiles = profiles !== undefined ? profiles : (usingDefaultCatalog ? INTENT_PROFILES : null);
  const rawDatasets = resourceCatalog !== undefined ? resourceCatalog : (usingDefaultCatalog ? listDatasets(config) : []);
  const effectiveResources = rawDatasets.map((dataset) => ({
    id: dataset.id,
    uri: dataset.uri,
    name: dataset.name,
    description: dataset.description,
    ...(dataset.aliases ? { aliases: dataset.aliases } : {}),
  }));

  const effectiveStrategy = config.summarizerMode === "deterministic"
    ? "deterministic"
    : (strategy || config.summarizerStrategy || "manifest");

  if (effectiveStrategy !== "deterministic" && config.ollamaModel) {
    const knownTools = new Set(effectiveTools.map((tool) => tool.name));
    const knownResources = new Set(effectiveResources.map((resource) => resource.uri));
    const built = effectiveStrategy === "profile" && effectiveProfiles
      ? buildProfilePrompt({ prompt, toolCatalog: effectiveTools, resourceCatalog: effectiveResources, profiles: effectiveProfiles })
      : buildManifestPrompt({ prompt, toolCatalog: effectiveTools, resourceCatalog: effectiveResources, profiles: effectiveProfiles });

    try {
      const parsed = await generateJsonWithModel({
        config,
        system: built.system,
        prompt: built.prompt,
        maxTokens: 450,
      });

      const validProfileNames = effectiveProfiles ? Object.keys(effectiveProfiles) : INTENT_TYPES;
      const intentType = effectiveProfiles
        ? (validProfileNames.includes(parsed.intentType) ? parsed.intentType : "unknown")
        : String(parsed.intentType || "task").slice(0, 64);

      // The model may only select from registered catalogs; it cannot invent tools or URIs.
      const requestedResourceUris = Array.isArray(parsed.requestedResourceUris)
        ? unique(parsed.requestedResourceUris.filter((uri) => knownResources.has(uri)))
        : [];

      let derivedToolScopes;
      let rawRequestedTools = null;
      if (effectiveStrategy === "profile" && effectiveProfiles) {
        derivedToolScopes = deriveToolScopes(intentType, effectiveProfiles).filter((name) => knownTools.has(name));
      } else {
        rawRequestedTools = Array.isArray(parsed.requestedTools) ? parsed.requestedTools : [];
        derivedToolScopes = unique(rawRequestedTools.filter((name) => knownTools.has(name)));
        // Optional deployment ceiling: cap manifest-derived scopes by the profile policy if configured.
        if (config.enforceProfileCeiling && effectiveProfiles?.[intentType]) {
          const ceiling = new Set(deriveToolScopes(intentType, effectiveProfiles));
          derivedToolScopes = derivedToolScopes.filter((name) => ceiling.has(name));
        }
      }

      const sufficiency = checkBundleSufficiency({
        prompt,
        derivedToolScopes,
        requestedResourceUris,
        toolCatalog: effectiveTools,
      });

      return {
        summary: parsed.summary || String(prompt || "").trim(),
        intentType,
        derivedToolScopes,
        requestedResourceUris,
        rationale: parsed.rationale || `Model-derived semantic policy (${effectiveStrategy}).`,
        strategy: effectiveStrategy,
        sufficiency,
        rawRequestedTools,
      };
    } catch (error) {
      if (config.requireModel) {
        throw error;
      }
    }
  }

  return fallbackSummary(prompt, effectiveResources, {
    toolCatalog: effectiveTools,
    profiles: effectiveProfiles,
  });
}

export function deriveToolScopes(intentType, profiles = INTENT_PROFILES) {
  const profile = profiles?.[intentType] || profiles?.unknown;
  return profile ? [...profile.tools] : ["list_datasets"];
}
