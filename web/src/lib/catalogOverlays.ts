/**
 * What is laid over a catalog once it is read: imported Azure diagnostic settings, tenant
 * and subscription names, Ingest Processor pipelines and Splunk Cloud IP allow lists, with
 * the stores they are kept in (Splunk app) and the files beside a catalog that hold them.
 * CatalogContext loads this with import(), alongside the catalog's download, so the code
 * for them is not part of the first screen's.
 */
export { azureSignature, azureStore, fetchStaticAzure, withAzureSettings } from "./azureDiagnostics";
export { tenantSignature, tenantStore, withTenantNames } from "./azureTenants";
export { subscriptionSignature, subscriptionStore, withSubscriptionNames } from "./azureSubscriptions";
export { allowlistSignature, fetchStaticAllowlists, withAllowlists } from "./allowlistEntities";
export { allowlistStore, noteStore } from "./cloudAllowlist";
export { fetchStaticPipelines, pipelineSignature, pipelineStore, withIngestPipelines } from "./ingestPipelines";
