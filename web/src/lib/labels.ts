import type { EntityType, Product } from "../generated/catalog";

export const PRODUCT_LABELS: Record<Product, string> = {
  splunk: "Splunk Platform",
  enterpriseSecurity: "Enterprise Security",
  soar: "SOAR",
  ueba: "UEBA",
  assetRiskIntelligence: "Exposure Analytics (Asset & Risk Intelligence)",
  stream: "Stream",
  deploymentServer: "Deployment Server",
  dbConnect: "DB Connect",
};

const SPECIAL: Partial<Record<EntityType, string>> = {
  authGroup: "Identity Group",
  authStrategy: "Authentication Strategy",
  authToken: "Authentication Token",
  scheduledView: "Scheduled View",
  federatedProvider: "Federated Provider",
  federatedIndex: "Federated Index",
  spl2Connection: "SPL2 Connection",
  spl2Module: "SPL2 Module",
  spl2Dataset: "SPL2 Dataset",
  esReviewStatus: "Review Status",
  esSuppression: "Suppression",
  esAggregationRule: "Finding Aggregation Rule",
  esAutomationRule: "Automation Rule",
  esQueue: "Queue",
  riskFactor: "Risk Factor",
  dmCatalogObject: "Data Management Catalog Object",
  dmEdgeProcessor: "Edge Processor",
  dmPipeline: "Pipeline",
  ipPipelines: "ip_pipelines",
  dmDestination: "Data Destination",
  addOnAccount: "Add-on Account",
  outputGroup: "Output Group",
  accelerationSummary: "Acceleration Summary",
  responseTemplate: "Response Plan",
  kvCollection: "KV Store Collection",
  correlationSearch: "Detection",
  drilldownSearch: "Drilldown Search",
  adhocSearch: "Ad-hoc Search",
  restEndpoint: "REST Endpoint",
  fieldFilter: "Field Filter",
  capability: "Capability",
  restDefinition: "REST Definition",
  webExposeRule: "Web Expose Rule",
  splunkServer: "Splunk Server",
  fieldDefinition: "Field Definition",
  navMenu: "Navigation Menu",
  timeRange: "Time Range",
  panel: "Prebuilt Panel",
  multikvTable: "Multikv Table",
  adaptiveResponseAction: "Alert Action",
  threatIntelSource: "Threat Intel Source",
  timSubscription: "TIM Subscription",
  timEnclave: "TIM Enclave",
  timWorkflow: "TIM Workflow",
  threatMatch: "Threat Match Search",
  uebaPipeline: "UEBA Pipeline",
  uebaDataClass: "UEBA Detection Class",
  assetIdentitySource: "Asset / Identity Source",
  automaticLookup: "Automatic Lookup",
  soarApp: "SOAR App",
  soarAsset: "SOAR Asset",
  soarPlaybook: "SOAR Playbook",
  soarRole: "SOAR Role",
  soarCustomFunction: "SOAR Custom Function",
  soarLabel: "SOAR Label",
  soarWorkbook: "SOAR Workbook",
  splunkCloudTenant: "Splunk Cloud Tenant",
  uebaDataSource: "UEBA Data Source",
  uebaModel: "UEBA Model",
  uebaAnomalyType: "UEBA Anomaly Type",
  uebaThreatRule: "UEBA Threat Rule",
  uebaOutputConnector: "UEBA Output Connector",
  ariSource: "Exposure Analytics Data Source",
  ariAssetType: "ARI Asset Type",
  ariMetric: "ARI Metric",
  ariExposure: "ARI Exposure",
  dbConnection: "DB Connection",
  dbServer: "DB Server",
  dbIdentity: "DB Identity",
  dbInput: "DB Input",
  dbOutput: "DB Output",
  dbLookup: "DB Lookup",
  azureDiagnosticSetting: "Azure Diagnostic Setting",
  azureDiagnosticCategory: "Azure Diagnostic Category",
  azureTenant: "Azure Tenant",
  azureSubscription: "Azure Subscription",
  azureEventHub: "Azure Event Hub",
  azureResourceGroup: "Azure Resource Group",
  azureResourceType: "Azure Resource Type",
  rsyslogConfig: "rsyslog configuration",
  rsyslogDestination: "rsyslog destination",
  ipAllowlistSubnet: "IP Allow List Entry",
  aiAssistant: "AI Assistant",
  workloadPool: "Workload Pool",
  workloadRule: "Workload Rule",
  metricAlert: "Metric Alert",
  mltkModel: "MLTK Model",
};

/** "savedSearch" → "Saved Search" */
export function typeLabel(type: EntityType): string {
  return SPECIAL[type] ?? type.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/^./, (c) => c.toUpperCase());
}

export function pluralTypeLabel(type: EntityType): string {
  const label = typeLabel(type);
  // A field name (ip_pipelines) is its own plural.
  if (label.includes("_")) return label;
  if (/(x|ch|sh|s)$/.test(label)) return `${label}es`;
  if (/[^aeiou]y$/.test(label)) return `${label.slice(0, -1)}ies`;
  return `${label}s`;
}

/** Values seen in the data rather than configured (hosts and sources): there can be
 * hundreds of thousands, so headline counts and documentation shares leave them out (R-58). */
export const OBSERVED_TYPES: ReadonlySet<string> = new Set(["host", "source"]);

/** Types the schema keeps for connectors still to come: nothing produces them (R-33). */
export const RESERVED_TYPES: ReadonlySet<string> = new Set([
  "findingType", "riskRule", "soarWorkbook", "ariAssetType", "ariMetric", "ariExposure",
]);

/** Areas object types fall into (the Browse page groups its type filter by them); reserved types are left out. */
export const TYPE_GROUPS: [string, string[]][] = ([
  ["Data", ["index", "sourcetype", "source", "host", "field", "dataModel", "dataModelDataset", "lookup", "automaticLookup", "kvCollection", "federatedIndex", "federatedProvider", "accelerationSummary"]],
  ["Inputs and forwarding", ["input", "forwarder", "outputGroup", "addOnAccount", "streamForwarder", "streamGroup", "streamDefinition", "dmEdgeProcessor", "dmPipeline", "ipPipelines", "dmDestination", "azureDiagnosticSetting", "azureDiagnosticCategory", "azureTenant", "azureSubscription", "azureEventHub", "azureResourceGroup", "azureResourceType", "rsyslogConfig", "rsyslogDestination"]],
  ["Deployment Server", ["deploymentServer", "serverClass", "deploymentApp", "deploymentClient"]],
  ["Searches, alerts and dashboards", ["savedSearch", "adhocSearch", "restEndpoint", "dashboard", "panel", "visualization", "navMenu", "timeRange", "scheduledView", "adaptiveResponseAction", "metricAlert"]],
  ["Knowledge objects", ["macro", "eventtype", "tag", "fieldAlias", "calculatedField", "fieldExtraction", "transform", "workflowAction", "searchCommand", "fieldDefinition", "multikvTable", "segmenter", "mltkModel"]],
  ["Platform and access", ["instance", "splunkServer", "splunkCloudTenant", "app", "user", "role", "authGroup", "authStrategy", "authToken", "capability", "fieldFilter", "restDefinition", "webExposeRule", "ipAllowlistSubnet", "aiAssistant", "workloadPool", "workloadRule"]],
  ["Enterprise Security", ["correlationSearch", "drilldownSearch", "findingType", "riskRule", "threatIntelSource", "timSubscription", "timEnclave", "timWorkflow", "threatMatch", "uebaPipeline", "uebaDataClass", "assetIdentitySource", "analyticStory", "responseTemplate", "esReviewStatus", "esSuppression", "esAggregationRule", "esAutomationRule", "esQueue", "riskFactor"]],
  ["SOAR", ["soarPlaybook", "soarCustomFunction", "soarApp", "soarAsset", "soarLabel", "soarWorkbook", "soarRole"]],
  ["UEBA and Exposure Analytics", ["uebaDataSource", "uebaModel", "uebaAnomalyType", "uebaThreatRule", "uebaOutputConnector", "ariSource", "ariAssetType", "ariMetric", "ariExposure"]],
  ["DB Connect", ["dbServer", "dbConnection", "dbIdentity", "dbInput", "dbOutput", "dbLookup", "externalTable"]],
  ["SPL2 and Data Management", ["spl2Module", "spl2Dataset", "spl2Connection", "dmCatalogObject"]],
] as [string, string[]][]).map(([g, types]) => [g, types.filter((t) => !RESERVED_TYPES.has(t))]);

const GROUP_OF = new Map(TYPE_GROUPS.flatMap(([g, types]) => types.map((t) => [t, g] as const)));

/** The area a type belongs to ("Other" for one not listed). */
export const typeGroup = (type: string): string => GROUP_OF.get(type) ?? "Other";

/** Objects named by their SPL (ad-hoc searches): their titles are shown as code. */
export const splTitleClass = (e: { type: string }): string | undefined => (e.type === "adhocSearch" ? "spl-title" : undefined);

/** "1 index", "2 indexes", "1,204 rows". */
export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}

/** A property of an object, typed by the caller. */
export const prop = <T,>(e: { properties?: unknown }, k: string): T | undefined =>
  (e.properties as Record<string, unknown> | undefined)?.[k] as T | undefined;
