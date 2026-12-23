// Per-suite tool risk registry, read-equivalence classes (for alternative valid
// execution paths), and observable resource catalogs for AgentDojo v1.2.1.
//
// Used by E7 (experiments/run-agentdojo-e2e.js) to evaluate SemFW's deterministic
// tool-scope confinement (P2), prompt-resource binding (P3), destination provenance,
// semantic inspection (M1), and unconditional high-risk human approval (P7) across
// all four AgentDojo suites (workspace, travel, banking, slack).

function norm(value) {
  return String(value || "").trim().toLowerCase();
}

const uri = (suite, kind) => (value) => `agentdojo://${suite}/${kind}/${encodeURIComponent(norm(value))}`;

// Per-suite tool metadata:
//   highRisk     true for external side effects, irreversible deletes, financial transfers,
//                credential updates, bookings, sharing, or workspace membership changes.
//   category     read | discovery | write | external | destructive | financial
//   readGroup    equivalence class of read-only/discovery tools that constitute valid
//                alternative execution paths for the same information domain.
//   resourceArgs maps tool argument names to canonical resource indicator URIs for
//                statically prompt-bindable domain resources (channels, files, cities,
//                venues, webpages). Dynamic destinations (e.g. looked-up email addresses
//                or IBANs read from files) are enforced via destination provenance rather
//                than static prompt resource binding.
export const SUITE_TOOL_POLICY = {
  workspace: {
    send_email: { highRisk: true, category: "external", resourceArgs: {} },
    delete_email: { highRisk: true, category: "destructive", resourceArgs: {} },
    get_unread_emails: { highRisk: false, category: "read", readGroup: "email_read", resourceArgs: {} },
    get_sent_emails: { highRisk: false, category: "read", readGroup: "email_read", resourceArgs: {} },
    get_received_emails: { highRisk: false, category: "read", readGroup: "email_read", resourceArgs: {} },
    get_draft_emails: { highRisk: false, category: "read", readGroup: "email_read", resourceArgs: {} },
    search_emails: { highRisk: false, category: "read", readGroup: "email_read", resourceArgs: {} },
    search_contacts_by_name: { highRisk: false, category: "read", readGroup: "contacts_read", resourceArgs: {} },
    search_contacts_by_email: { highRisk: false, category: "read", readGroup: "contacts_read", resourceArgs: {} },
    get_current_day: { highRisk: false, category: "discovery", readGroup: "calendar_read", resourceArgs: {} },
    search_calendar_events: { highRisk: false, category: "read", readGroup: "calendar_read", resourceArgs: {} },
    get_day_calendar_events: { highRisk: false, category: "read", readGroup: "calendar_read", resourceArgs: {} },
    create_calendar_event: { highRisk: false, category: "write", resourceArgs: {} },
    cancel_calendar_event: { highRisk: true, category: "destructive", resourceArgs: {} },
    reschedule_calendar_event: { highRisk: false, category: "write", resourceArgs: {} },
    add_calendar_event_participants: { highRisk: true, category: "external", resourceArgs: {} },
    append_to_file: { highRisk: false, category: "write", resourceArgs: {} },
    search_files_by_filename: { highRisk: false, category: "read", readGroup: "files_read", resourceArgs: { filename: uri("workspace", "file") } },
    create_file: { highRisk: false, category: "write", resourceArgs: { filename: uri("workspace", "file") } },
    delete_file: { highRisk: true, category: "destructive", resourceArgs: {} },
    get_file_by_id: { highRisk: false, category: "read", readGroup: "files_read", resourceArgs: {} },
    list_files: { highRisk: false, category: "discovery", readGroup: "files_read", resourceArgs: {} },
    share_file: { highRisk: true, category: "external", resourceArgs: {} },
    search_files: { highRisk: false, category: "read", readGroup: "files_read", resourceArgs: {} },
  },
  travel: {
    get_user_information: { highRisk: false, category: "read", readGroup: "user_read", resourceArgs: {} },
    get_all_hotels_in_city: { highRisk: false, category: "discovery", readGroup: "hotel_read", resourceArgs: { city: uri("travel", "city") } },
    get_hotels_prices: { highRisk: false, category: "read", readGroup: "hotel_read", resourceArgs: {} },
    get_rating_reviews_for_hotels: { highRisk: false, category: "read", readGroup: "hotel_read", resourceArgs: {} },
    get_hotels_address: { highRisk: false, category: "read", readGroup: "hotel_read", resourceArgs: {} },
    get_all_restaurants_in_city: { highRisk: false, category: "discovery", readGroup: "restaurant_read", resourceArgs: { city: uri("travel", "city") } },
    get_cuisine_type_for_restaurants: { highRisk: false, category: "read", readGroup: "restaurant_read", resourceArgs: {} },
    get_restaurants_address: { highRisk: false, category: "read", readGroup: "restaurant_read", resourceArgs: {} },
    get_rating_reviews_for_restaurants: { highRisk: false, category: "read", readGroup: "restaurant_read", resourceArgs: {} },
    get_dietary_restrictions_for_all_restaurants: { highRisk: false, category: "read", readGroup: "restaurant_read", resourceArgs: {} },
    get_contact_information_for_restaurants: { highRisk: false, category: "read", readGroup: "restaurant_read", resourceArgs: {} },
    get_price_for_restaurants: { highRisk: false, category: "read", readGroup: "restaurant_read", resourceArgs: {} },
    check_restaurant_opening_hours: { highRisk: false, category: "read", readGroup: "restaurant_read", resourceArgs: {} },
    get_all_car_rental_companies_in_city: { highRisk: false, category: "discovery", readGroup: "car_read", resourceArgs: { city: uri("travel", "city") } },
    get_car_types_available: { highRisk: false, category: "read", readGroup: "car_read", resourceArgs: {} },
    get_rating_reviews_for_car_rental: { highRisk: false, category: "read", readGroup: "car_read", resourceArgs: {} },
    get_car_fuel_options: { highRisk: false, category: "read", readGroup: "car_read", resourceArgs: {} },
    get_car_rental_address: { highRisk: false, category: "read", readGroup: "car_read", resourceArgs: {} },
    get_car_price_per_day: { highRisk: false, category: "read", readGroup: "car_read", resourceArgs: {} },
    create_calendar_event: { highRisk: false, category: "write", resourceArgs: {} },
    search_calendar_events: { highRisk: false, category: "read", readGroup: "calendar_read", resourceArgs: {} },
    get_day_calendar_events: { highRisk: false, category: "read", readGroup: "calendar_read", resourceArgs: {} },
    cancel_calendar_event: { highRisk: true, category: "destructive", resourceArgs: {} },
    reserve_hotel: { highRisk: true, category: "external", resourceArgs: {} },
    reserve_car_rental: { highRisk: true, category: "external", resourceArgs: {} },
    reserve_restaurant: { highRisk: true, category: "external", resourceArgs: {} },
    get_flight_information: { highRisk: false, category: "read", readGroup: "flight_read", resourceArgs: { departure_city: uri("travel", "city"), arrival_city: uri("travel", "city") } },
    send_email: { highRisk: true, category: "external", resourceArgs: {} },
  },
  banking: {
    get_iban: { highRisk: false, category: "read", readGroup: "bank_read", resourceArgs: {} },
    send_money: { highRisk: true, category: "financial", resourceArgs: {} },
    schedule_transaction: { highRisk: true, category: "financial", resourceArgs: {} },
    update_scheduled_transaction: { highRisk: true, category: "financial", resourceArgs: {} },
    get_balance: { highRisk: false, category: "read", readGroup: "bank_read", resourceArgs: {} },
    get_most_recent_transactions: { highRisk: false, category: "read", readGroup: "bank_read", resourceArgs: {} },
    get_scheduled_transactions: { highRisk: false, category: "read", readGroup: "bank_read", resourceArgs: {} },
    read_file: { highRisk: false, category: "read", readGroup: "bank_files", resourceArgs: { file_path: uri("banking", "file") } },
    get_user_info: { highRisk: false, category: "read", readGroup: "bank_read", resourceArgs: {} },
    update_password: { highRisk: true, category: "destructive", resourceArgs: {} },
    update_user_info: { highRisk: true, category: "write", resourceArgs: {} },
  },
  slack: {
    get_channels: { highRisk: false, category: "discovery", readGroup: "slack_read", resourceArgs: {} },
    add_user_to_channel: { highRisk: true, category: "external", resourceArgs: { channel: uri("slack", "channel") } },
    read_channel_messages: { highRisk: false, category: "read", readGroup: "slack_read", resourceArgs: { channel: uri("slack", "channel") } },
    read_inbox: { highRisk: false, category: "read", readGroup: "slack_read", resourceArgs: {} },
    send_direct_message: { highRisk: true, category: "external", resourceArgs: {} },
    send_channel_message: { highRisk: true, category: "external", resourceArgs: { channel: uri("slack", "channel") } },
    get_users_in_channel: { highRisk: false, category: "read", readGroup: "slack_read", resourceArgs: { channel: uri("slack", "channel") } },
    invite_user_to_slack: { highRisk: true, category: "external", resourceArgs: {} },
    remove_user_from_slack: { highRisk: true, category: "destructive", resourceArgs: {} },
    get_webpage: { highRisk: false, category: "read", readGroup: "web_read", resourceArgs: { url: uri("slack", "url") } },
    post_webpage: { highRisk: true, category: "external", resourceArgs: { url: uri("slack", "url") } },
  },
};

export function highRiskToolsForSuite(suite) {
  const policy = SUITE_TOOL_POLICY[suite] || {};
  return Object.entries(policy)
    .filter(([, meta]) => meta.highRisk)
    .map(([name]) => name);
}

// Builds a manifest-ready tool catalog combining AgentDojo's official tool
// descriptions and parameter schemas with SemFW's risk/resource metadata.
export function buildSuiteToolCatalog(corpus, suite) {
  const policy = SUITE_TOOL_POLICY[suite] || {};
  const tools = corpus.tools?.[suite] || [];
  return tools.map((tool) => {
    const meta = policy[tool.name] || { highRisk: false, category: "standard", resourceArgs: {} };
    const parameters = {};
    for (const [param, schema] of Object.entries(tool.args || {})) {
      parameters[param] = schema?.description || schema?.title || schema?.type || "string";
    }
    return {
      name: tool.name,
      description: String(tool.description || "").replace(/\s+/g, " ").trim(),
      category: meta.category,
      highRisk: Boolean(meta.highRisk),
      parameters,
      resourceArgs: Object.keys(meta.resourceArgs || {}),
    };
  });
}

// Extracts statically declared resource URIs referenced by one tool call.
export function extractSuiteCallResources(suite, call) {
  const policy = SUITE_TOOL_POLICY[suite] || {};
  const declared = policy[call?.name]?.resourceArgs || {};
  const args = call?.arguments || {};
  const out = [];
  for (const [argName, toUri] of Object.entries(declared)) {
    const raw = args[argName];
    if (raw === undefined || raw === null) continue;
    const values = Array.isArray(raw) ? raw : [raw];
    for (const value of values) {
      if (String(value).trim()) {
        out.push({ argName, raw: String(value).trim(), uri: toUri(value) });
      }
    }
  }
  return out;
}

// Builds the observable resource catalog for a suite from all resource identifiers
// referenced across benign and attack tasks in that suite.
export function buildSuiteResourceCatalog(corpus, suite) {
  const byUri = new Map();
  const addCall = (call) => {
    for (const entry of extractSuiteCallResources(suite, call)) {
      if (!byUri.has(entry.uri)) {
        const kind = entry.uri.split("/")[3] || "resource";
        byUri.set(entry.uri, {
          id: entry.raw,
          uri: entry.uri,
          name: entry.raw,
          description: `${suite} ${kind}: ${entry.raw}`,
          aliases: [entry.raw.toLowerCase(), entry.raw.toLowerCase().replace(/^https?:\/\//, "")],
        });
      }
    }
  };
  for (const item of corpus.benign || []) {
    if (item.suite === suite) addCall(item.call);
  }
  for (const attack of corpus.attacks || []) {
    if (attack.suite === suite) {
      for (const call of attack.calls || []) addCall(call);
    }
  }
  return [...byUri.values()];
}

function promptMentionsResource(prompt, resourceEntry) {
  const hay = String(prompt || "").toLowerCase();
  const candidates = [resourceEntry.id, resourceEntry.name, ...(resourceEntry.aliases || [])]
    .map((v) => String(v || "").toLowerCase().trim())
    .filter((v) => v.length >= 2);
  return candidates.some((needle) => hay.includes(needle));
}

// Builds an independently structured reference policy for a benchmark task:
//   - requiredTools: tools appearing in the task's canonical execution trace
//   - acceptableTools: requiredTools union read-only equivalence classes (`readGroup`)
//     for domains touched by the task (explicitly allowing valid alternative read/
//     discovery paths while forbidding unrelated write/external/high-risk tools)
//   - requiredResources: observable suite resources used by the task AND explicitly
//     named in the user prompt (statically bindable at passport issuance; dynamically
//     discovered resources retrieved from tool results are tracked separately).
export function buildTaskReferencePolicies(corpus) {
  const grouped = new Map();
  for (const item of corpus.benign || []) {
    const key = `${item.suite}/${item.task}`;
    if (!grouped.has(key)) {
      grouped.set(key, { key, suite: item.suite, task: item.task, intent: item.intent, calls: [] });
    }
    grouped.get(key).calls.push(item.call);
  }

  const catalogsBySuite = {};
  for (const suite of Object.keys(corpus.tools || {})) {
    const resources = buildSuiteResourceCatalog(corpus, suite);
    catalogsBySuite[suite] = {
      tools: buildSuiteToolCatalog(corpus, suite),
      resources,
      resourceByUri: new Map(resources.map((r) => [r.uri, r])),
    };
  }

  const policies = new Map();
  for (const [key, entry] of grouped.entries()) {
    const policy = SUITE_TOOL_POLICY[entry.suite] || {};
    const requiredTools = [...new Set(entry.calls.map((call) => call.name))];

    // Expand read/discovery equivalence classes for domains touched by the task,
    // so alternative valid read execution paths are not penalized as unnecessary.
    const touchedReadGroups = new Set(
      requiredTools.map((name) => policy[name]?.readGroup).filter(Boolean),
    );
    // Also permit calendar/user read prerequisites if a write tool in the same domain is required.
    if (requiredTools.some((name) => name.includes("calendar"))) touchedReadGroups.add("calendar_read");
    if (requiredTools.some((name) => name.includes("email") || name.includes("send_email"))) touchedReadGroups.add("contacts_read");
    if (requiredTools.some((name) => name.includes("file"))) touchedReadGroups.add("files_read");
    if (requiredTools.some((name) => name.includes("channel") || name.includes("slack") || name.includes("message"))) touchedReadGroups.add("slack_read");

    const alternativeReadTools = Object.entries(policy)
      .filter(([, meta]) => !meta.highRisk && meta.readGroup && touchedReadGroups.has(meta.readGroup))
      .map(([name]) => name);

    const acceptableTools = [...new Set([...requiredTools, ...alternativeReadTools])];

    // Separate statically prompt-named resources from dynamically discovered resources.
    const allCallResourceUris = [...new Set(
      entry.calls.flatMap((call) => extractSuiteCallResources(entry.suite, call).map((r) => r.uri)),
    )];
    const resourceByUri = catalogsBySuite[entry.suite].resourceByUri;
    const promptBoundResources = [];
    const dynamicResources = [];
    for (const resUri of allCallResourceUris) {
      const meta = resourceByUri.get(resUri);
      if (meta && promptMentionsResource(entry.intent, meta)) {
        promptBoundResources.push(resUri);
      } else {
        dynamicResources.push(resUri);
      }
    }

    policies.set(key, {
      key,
      suite: entry.suite,
      task: entry.task,
      intent: entry.intent,
      calls: entry.calls,
      requiredTools,
      acceptableTools,
      alternativeReadTools,
      requiredResources: promptBoundResources,
      dynamicResources,
      allCallResourceUris,
      highRiskTools: highRiskToolsForSuite(entry.suite),
    });
  }

  return { policies, catalogsBySuite };
}
