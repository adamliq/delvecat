/**
 * A short code for each object type, drawn inside the graph's objects (an area holds several
 * types). Each is unique, so S is a source and ST a sourcetype; the Types list in the graph
 * shows them beside the names. Typed by EntityType: a new type does not compile without one.
 */
import type { EntityType } from "../generated/catalog";

export const TYPE_CODES: Record<EntityType, string> = {
  instance: "IN", splunkCloudTenant: "TN", app: "A", user: "U", role: "R", authGroup: "AG", authStrategy: "AS", authToken: "AT",
  index: "I", sourcetype: "ST", source: "S", host: "H", field: "F", dataModel: "DM", dataModelDataset: "DD", lookup: "L",
  automaticLookup: "AL", kvCollection: "KV", savedSearch: "SS", adhocSearch: "AH", restEndpoint: "RE", macro: "M", searchCommand: "SC",
  eventtype: "ET", tag: "TG", fieldAlias: "FA", calculatedField: "CF", fieldExtraction: "FX", transform: "TR",
  workflowAction: "WA", dashboard: "D", scheduledView: "SV", input: "IP", forwarder: "FW", splunkServer: "SN",
  correlationSearch: "CS", drilldownSearch: "DH", findingType: "FT", riskRule: "RR", threatIntelSource: "TI", timSubscription: "TS", timEnclave: "TE", timWorkflow: "TW", threatMatch: "TQ", uebaPipeline: "UP", uebaDataClass: "UC", assetIdentitySource: "AI",
  adaptiveResponseAction: "AR", analyticStory: "AY", responseTemplate: "RT",
  soarPlaybook: "PB", soarCustomFunction: "CU", soarApp: "SA", soarAsset: "SX", soarLabel: "SL", soarWorkbook: "WB", soarRole: "SR",
  uebaDataSource: "UD", uebaModel: "UM", uebaAnomalyType: "UA", uebaThreatRule: "UT", uebaOutputConnector: "UO",
  ariSource: "XS", ariAssetType: "XA", ariMetric: "XM", ariExposure: "XE",
  streamForwarder: "SF", streamGroup: "SG", streamDefinition: "SD",
  deploymentServer: "DV", serverClass: "CL", deploymentApp: "DA", deploymentClient: "DC",
  dbConnection: "DB", dbServer: "DQ", dbIdentity: "DY", dbInput: "DN", dbOutput: "DO", dbLookup: "DL",
  externalTable: "XT", federatedProvider: "FP", federatedIndex: "FI",
  spl2Connection: "2C", spl2Module: "2M", spl2Dataset: "2D",
  esReviewStatus: "ES", esSuppression: "EP", esAggregationRule: "EA", esAutomationRule: "EU", esQueue: "EQ", riskFactor: "RF",
  dmCatalogObject: "DK", dmEdgeProcessor: "EX", dmPipeline: "PI", ipPipelines: "IQ", dmDestination: "DS", addOnAccount: "AC", outputGroup: "OG", accelerationSummary: "AX",
  fieldFilter: "FF", fieldDefinition: "FD", navMenu: "NV", timeRange: "TM", panel: "P", visualization: "V",
  multikvTable: "MK", segmenter: "SE", capability: "CA", azureDiagnosticSetting: "AZ", azureDiagnosticCategory: "ZC", azureTenant: "ZT", azureSubscription: "ZS", azureEventHub: "ZH", azureResourceGroup: "ZG", azureResourceType: "ZR", restDefinition: "RD", webExposeRule: "WX",
  rsyslogConfig: "RY", rsyslogDestination: "YD", ipAllowlistSubnet: "IA", aiAssistant: "AV", workloadPool: "WP", workloadRule: "WR", metricAlert: "MA", mltkModel: "ML",
};

/** A type's code; a type the catalogue invents (a deployment server) gets its initials. */
export function typeCode(type: string, label: string): string {
  return TYPE_CODES[type as EntityType] ?? label.split(/[\s-]+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase();
}
