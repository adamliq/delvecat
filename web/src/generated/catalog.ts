/* Generated from schemas/catalog.schema.json by npm run gen:types. Do not edit. */

/**
 * Direction conventions: app contains object; sourcetype/host/source/input feeds index; role grantsAccess index; user memberOf role; role inherits importedRole; object uses dependency (transform, lookup file, KV collection, field alias...); search (or field alias, calculated field, automatic lookup) readsField field; field extraction, alias, calculated field or automatic lookup definesField field; Splunk server, forwarder, deployment client or Stream forwarder sameMachine host (or each other): one machine by name; search drillsInto what its ES drilldown searches read (index, sourcetype, data model, lookup, macro, saved search); Azure subscription memberOf Azure tenant.
 */
export type EdgeType =
  | "reads"
  | "writes"
  | "contains"
  | "uses"
  | "feeds"
  | "deploys"
  | "triggers"
  | "accelerates"
  | "mapsTo"
  | "grantsAccess"
  | "memberOf"
  | "owns"
  | "inherits"
  | "readsField"
  | "definesField"
  | "sameMachine"
  | "drillsInto";
/**
 * Kind of object. Reserved, produced by no connector yet: findingType, riskRule, soarWorkbook, ariAssetType, ariMetric, ariExposure. azureDiagnosticSetting: an Azure diagnostic setting imported on the Build page of the Splunk app, added to the catalog as it loads (not by a build); azureDiagnosticCategory: a log or metric category such a setting has switched on. azureTenant: a Microsoft Entra ID (Azure) tenant that Microsoft add-on inputs and accounts name by its tenant id. azureSubscription: an Azure subscription that Microsoft add-on inputs name by its subscription id (memberOf the tenant those inputs use). drilldownSearch: one Enterprise Security drilldown search of a detection (its name, SPL and time offsets), which the detection contains and which drillsInto what its SPL reads. azureEventHub, azureResourceGroup, azureResourceType: the event hub (namespace and name) an imported diagnostic setting sends to, and the resource group and resource type of its resource, added with the settings as the catalog loads. restDefinition: a restmap.conf stanza (script, admin group, admin_external handler or another type) with the routes it resolves to; webExposeRule: a web.conf [expose:*] rule (pattern and HTTP methods) through which Splunk Web proxies matching REST routes. rsyslogConfig: one rsyslog configuration file read by the optional rsyslog build part (listeners, global settings, templates and rules in evaluation order, never comments or credentials); rsyslogDestination: a file, dynamic file template or forward target its rules write to, which the configuration contains and which feeds the Splunk inputs that monitor its files. ipAllowlistSubnet: a subnet on one of a Splunk Cloud stack's IP allow lists (per ACS feature), read from ACS by the optional acsAllowlists build part or imported on the Build page, with the description imported for it; kept in the Splunk app's KV store and added to the catalog as it loads (never by a build). aiAssistant: the Splunk AI Assistant on a stack, read from its app's config endpoint (versions, whether customization, the external LLM, the orchestrator and the MCP tool are on, and its context sources and their schedules), which uses the saved searches and inputs it names as context sources. workloadPool: a workload management pool (Splunk Enterprise, REST workloads/pools): its category (search, ingest or misc), CPU and memory weights and whether it is a default pool; searches, roles and data model accelerations whose workload_pool names it use it. workloadRule: a workload management rule: its predicate, the pool it places or moves searches into, its action (move, abort, alert), schedule and order, using the roles, apps, indexes and pool it names. metricAlert: a streaming metric alert (metric_alerts.conf, REST alerts/metric_alerts): the metric indexes it reads, its dimension filter, group-by fields, condition (an eval expression) and trigger settings, and the alert actions it triggers by name only (never their settings). mltkModel: a Machine Learning Toolkit model (from its lookup file __mlspl_<model>.mlmodel, or MLTK's REST endpoint for models where it answers; names and metadata only, never the model's contents), trained (writes) by the searches that fit it into the model, applied (reads) by those that apply it and used by those that summary it; source trainingSearch when a search trains it and there is no model file yet.
 */
export type EntityType =
  | "instance"
  | "splunkCloudTenant"
  | "app"
  | "user"
  | "role"
  | "authGroup"
  | "authStrategy"
  | "authToken"
  | "index"
  | "sourcetype"
  | "source"
  | "host"
  | "field"
  | "dataModel"
  | "dataModelDataset"
  | "lookup"
  | "automaticLookup"
  | "kvCollection"
  | "savedSearch"
  | "adhocSearch"
  | "restEndpoint"
  | "macro"
  | "searchCommand"
  | "eventtype"
  | "tag"
  | "fieldAlias"
  | "calculatedField"
  | "fieldExtraction"
  | "transform"
  | "workflowAction"
  | "dashboard"
  | "scheduledView"
  | "input"
  | "forwarder"
  | "correlationSearch"
  | "findingType"
  | "riskRule"
  | "threatIntelSource"
  | "timSubscription"
  | "timEnclave"
  | "timWorkflow"
  | "threatMatch"
  | "uebaPipeline"
  | "uebaDataClass"
  | "assetIdentitySource"
  | "adaptiveResponseAction"
  | "analyticStory"
  | "responseTemplate"
  | "soarPlaybook"
  | "soarCustomFunction"
  | "soarApp"
  | "soarAsset"
  | "soarRole"
  | "soarLabel"
  | "soarWorkbook"
  | "uebaDataSource"
  | "uebaModel"
  | "uebaAnomalyType"
  | "uebaThreatRule"
  | "uebaOutputConnector"
  | "ariSource"
  | "ariAssetType"
  | "ariMetric"
  | "ariExposure"
  | "splunkServer"
  | "streamForwarder"
  | "streamGroup"
  | "streamDefinition"
  | "deploymentServer"
  | "serverClass"
  | "deploymentApp"
  | "deploymentClient"
  | "dbConnection"
  | "dbServer"
  | "dbIdentity"
  | "dbInput"
  | "dbOutput"
  | "dbLookup"
  | "externalTable"
  | "federatedProvider"
  | "federatedIndex"
  | "spl2Connection"
  | "spl2Module"
  | "spl2Dataset"
  | "esReviewStatus"
  | "esSuppression"
  | "esAggregationRule"
  | "esAutomationRule"
  | "esQueue"
  | "riskFactor"
  | "dmCatalogObject"
  | "dmEdgeProcessor"
  | "dmPipeline"
  | "ipPipelines"
  | "dmDestination"
  | "addOnAccount"
  | "outputGroup"
  | "accelerationSummary"
  | "fieldFilter"
  | "fieldDefinition"
  | "navMenu"
  | "timeRange"
  | "panel"
  | "visualization"
  | "multikvTable"
  | "segmenter"
  | "capability"
  | "azureDiagnosticSetting"
  | "azureDiagnosticCategory"
  | "azureTenant"
  | "azureSubscription"
  | "drilldownSearch"
  | "azureEventHub"
  | "azureResourceGroup"
  | "azureResourceType"
  | "restDefinition"
  | "webExposeRule"
  | "rsyslogConfig"
  | "rsyslogDestination"
  | "ipAllowlistSubnet"
  | "aiAssistant"
  | "workloadPool"
  | "workloadRule"
  | "metricAlert"
  | "mltkModel";
/**
 * The Splunk product an entity belongs to.
 */
export type Product =
  | "splunk"
  | "enterpriseSecurity"
  | "soar"
  | "ueba"
  | "assetRiskIntelligence"
  | "stream"
  | "deploymentServer"
  | "dbConnect";
export type Sharing = "user" | "app" | "global" | "system";

/**
 * A Licoryx Delvecat catalog bundle: a point-in-time, read-only snapshot of Splunk metadata.
 */
export interface CatalogBundle {
  /**
   * 0.1.x: relationships in edges. 0.2.x: the stored form, relationships in edgeTable (readers expand it back to edges).
   */
  schemaVersion: string;
  /**
   * In the stored (0.2) form: the schema version of the catalog once its edgeTable is expanded.
   */
  modelVersion?: string;
  /**
   * Relationships stored compactly: every object id once, then four integers per relationship (from, to, type, origin; origin -1 when none), indexing ids, types and origins.
   */
  edgeTable?: {
    ids: string[];
    types: EdgeType[];
    origins: string[];
    rows: number[];
  };
  /**
   * Objects at risk, worked out when the catalog was written (see ingestion risk.py; the web app works it out itself when version differs from its rules). ids once; rows: for each at-risk object [object, severity (1 critical, 0 warning), number of causes] then [root, depth, via (-1 when direct), partial (1/0)] per cause, all indexing ids.
   */
  riskTable?: {
    version: number;
    ids: string[];
    rows: number[];
  };
  generatedAt: string;
  generator: {
    name: string;
    version: string;
  };
  instances: Instance[];
  entities: Entity[];
  edges: Edge[];
  ingestionReport?: ConnectorReport[];
  /**
   * How long the build took, in seconds: for a merged catalog, the builds merged and the merge together (builds: how many builds that is).
   */
  build?: {
    durationSecs: number;
    builds?: number;
  };
  changes?: ChangeSummary;
  /**
   * Changes of earlier builds (up to 9), newest first; details trimmed to 300 objects each. Left out of redacted catalogs.
   */
  changeHistory?: ChangeSummary[];
  /**
   * Health counts of this and earlier builds (oldest first), for a trend. Derived.
   */
  healthHistory?: {
    at: string;
    /**
     * Objects whose worst finding is critical.
     */
    critical: number;
    /**
     * Objects whose worst finding is a warning.
     */
    warning: number;
    /**
     * Findings (checks that are not OK).
     */
    findings?: number;
    unused?: number;
    /**
     * Custom objects of documented types (as on the Insights page).
     */
    documented?: number;
    described?: number;
    owned?: number;
    inDomain?: number;
  }[];
  /**
   * Findings the previous build had and this one does not: fixed, or the object was removed or disabled. Derived.
   */
  resolvedFindings?: {
    id: string;
    type: string;
    name: string;
    app?: string;
    check: string;
    status: "warning" | "critical";
    message: string;
    since?: string;
    how?: "fixed" | "removed" | "disabled";
  }[];
  /**
   * When present, entities and edges live in these files (paths relative to this manifest) and the entities/edges arrays here are empty.
   */
  shards?: Shard[];
  glossary?: GlossaryTerm[];
  annotationSource?: AnnotationSource;
  /**
   * Classification taxonomy from annotations.
   */
  classifications?: Classification[];
  /**
   * Present when the bundle was redacted for publishing.
   */
  redaction?: {
    profile?: string;
    stablePseudonyms?: boolean;
    counts?: {
      [k: string]: number;
    };
    [k: string]: unknown;
  };
  references?: OpenReference[];
  /**
   * Indexes a search head only sees in data, folded by a merge into the configured index of the same name on another instance, as they were before, with that index's usage, health, annotations and observations from before: merging again, or taking an instance out, starts from what each instance had on its own. Bookkeeping for merges, like references; left out of redacted catalogs.
   */
  folded?: {
    /**
     * The id of the index they were folded into.
     */
    into: string;
    /**
     * What folding changed on that index, as it was before.
     */
    target?: {
      usage?: {};
      health?: {};
      annotations?: {};
      observed?: {};
    };
    stubs: Entity[];
  }[];
  /**
   * Bundles combined by `delvecat-ingest merge`.
   */
  mergedFrom?: {
    instances: string[];
    generatedAt: string;
    source?: string;
  }[];
  domains?: Domain[];
  dataProducts?: DataProduct[];
  structuredProperties?: StructuredProperty[];
}
export interface Instance {
  id: string;
  name: string;
  kind: "splunkEnterprise" | "splunkCloud" | "soar" | "uba" | "deploymentServer";
  version?: string;
  webUrl?: string;
  /**
   * Set when this instance came into the catalog by Import (from a file, another stack or an index): a build on this stack keeps it.
   */
  imported?: {
    from?: string;
    at?: string;
    by?: string;
    /**
     * Imported from this index (a catalog another stack sent): builds with importindex refresh it from there.
     */
    index?: string;
    /**
     * The host that sent it (index imports): refreshes take copies from this host only.
     */
    host?: string;
    /**
     * Which sent copy was imported (index imports).
     */
    generation?: string;
    /**
     * When that copy was sent (index imports).
     */
    sentAt?: string;
    /**
     * The sha256 of that copy's content without what changes on every build (index imports): the same content sent again is not read again.
     */
    contentSha?: string;
    /**
     * When the host last sent the same content again (index imports): its stack is alive, though nothing in it changed since sentAt.
     */
    confirmedAt?: string;
    /**
     * The Licoryx Delvecat that sent the copy (index imports).
     */
    generator?: {
      name?: string;
      version?: string;
    };
    /**
     * For a stack relayed by another (index imports): the stacks it came through and when its own stack sent it, from which its age is judged.
     */
    origin?: {
      via?: string;
      host?: string;
      sentAt?: string;
    };
    /**
     * What the imported catalog defined for the whole catalog, by name: taking this instance out takes out what no instance left brought and no object left uses.
     */
    defines?: {
      glossary?: string[];
      classifications?: string[];
      structuredProperties?: string[];
      domains?: string[];
      dataProducts?: string[];
    };
  };
  roles?: string[];
  /**
   * Instance-level facts (e.g. server roles, Cloud IP allow-list counts). Never contains credentials.
   */
  properties?: {
    [k: string]: unknown;
  };
  product?: string;
}
export interface Entity {
  /**
   * Fully qualified name, unique within the bundle.
   */
  id: string;
  type: EntityType;
  name: string;
  displayName?: string;
  product: Product;
  instance: string;
  app?: string;
  owner?: string;
  sharing?: Sharing;
  disabled?: boolean;
  description?: string;
  updatedAt?: string;
  sourceUrl?: string;
  /**
   * Type-specific attributes. Never contains credentials.
   */
  properties?: {
    [k: string]: unknown;
  };
  /**
   * Increments when the entity's content changes between ingestion runs.
   */
  version?: number;
  /**
   * When Licoryx Delvecat first saw this entity.
   */
  firstSeenAt?: string;
  /**
   * Hash of the entity's extracted content, used to detect changes.
   */
  contentHash?: string;
  /**
   * Hash of the object's full settings as Splunk reports them (the settings are not stored): the same on two stacks when their settings are the same. Leaves out bookkeeping, values that change by themselves, whether it is enabled, and what redaction never stores.
   */
  fingerprint?: {
    /**
     * The rules it was made by: fingerprints are compared only when made by the same rules.
     */
    v: number;
    all: string;
    /**
     * Saved searches: a hash per part of their settings (search, alert, actions, dispatch, summary, display), to say which part differs.
     */
    groups?: {
      [k: string]: string;
    };
  };
  annotations?: Annotations;
  /**
   * Diagnostics from SPL analysis. Derived, so it never changes the catalog version.
   */
  lineage?: {
    /**
     * A search with no index constraint: it runs against the user's default indexes.
     */
    implicitIndex?: boolean;
    /**
     * Uses $tokens$, so some references are only known at run time.
     */
    dynamic?: boolean;
    /**
     * References to objects not found (or not visible) in the catalog, as type:name.
     */
    unresolved?: string[];
    warnings?: string[];
    fields?: FieldLineage;
    /**
     * Data model datasets the search names, as Model.Dataset or Model.Root.Child (from tstats nodename=).
     */
    dataModelDatasets?: string[];
    /**
     * Data models the search reads with summariesonly=true (tstats, or | datamodel ... summariesonly): it finds only what the data model's acceleration summary holds.
     */
    summariesOnly?: string[];
    /**
     * What the search's ES drilldown searches name that is not here (type:name): the drilldown breaks, not the search. Not counted as broken references of the search.
     */
    drilldownUnresolved?: string[];
    /**
     * Indexes the search names that are not here, on an instance with a transparent federated provider: they may be on the remote deployment. Noted, not counted as broken references.
     */
    maybeFederated?: string[];
    /**
     * Sourcetypes the search names that have no data seen and no definition: noted, not counted as broken references.
     */
    noData?: string[];
    /**
     * Analysed from Splunk's own parse of the search (search/parser, macros expanded), because Licoryx Delvecat's analyser could not follow it.
     */
    parsedBySplunk?: boolean;
    /**
     * Search commands the search runs after a pipe (built-in and custom), by name.
     */
    commands?: string[];
    /**
     * Splunk REST endpoints the search calls with | rest, as /services/<collection> (owner, app and object names left out).
     */
    restEndpoints?: string[];
  };
  /**
   * Data quality check results (derived; never changes the catalog version).
   */
  quality?: {
    passed: number;
    failed: number;
    tests: {
      test: string;
      field?: string;
      expectation: string;
      result: string;
      status: "pass" | "fail" | "unknown";
      /**
       * default, or the annotation file:line that defined it
       */
      source: string;
      why?: string;
    }[];
  };
  /**
   * How people and the scheduler use the object, from _audit and _internal. Derived; never changes the catalog version.
   */
  usage?: {
    runs?: number;
    users?: number;
    views?: number;
    viewers?: number;
    searches?: number;
    adhocSearches?: number;
    panelSearchRuns?: number;
    /**
     * Times the alert or detection triggered in alertWindow (not runs).
     */
    alertFires?: number;
    /**
     * Triggers suppressed by throttling in alertWindow.
     */
    alertsSuppressed?: number;
    lastFired?: string;
    /**
     * Splunk relative time the alert counts cover, e.g. -30d.
     */
    alertWindow?: string;
    /**
     * Times the alert fired per day: counts from start, one per day.
     */
    alertDaily?: {
      start: string;
      counts: number[];
    };
    lastUsed?: string;
    /**
     * Search time of its runs in runtimeWindow (saved searches and ad-hoc search objects), in seconds.
     */
    runtimeSecs?: number | null;
    /**
     * Splunk relative time runtimeSecs, panelRuntimeSecs or adhocRuntimeSecs cover, e.g. -30d.
     */
    runtimeWindow?: string;
    /**
     * Dashboards: search time of their panel searches in runtimeWindow, in seconds.
     */
    panelRuntimeSecs?: number;
    /**
     * Apps: search time of the ad-hoc and dashboard searches run in the app in runtimeWindow, in seconds (by app, never by user).
     */
    adhocRuntimeSecs?: number;
    /**
     * Scheduler outcomes in the health window; daily has runs and skipped-or-failed runs per day from start.
     */
    scheduler?: {
      daily?: {
        start: string;
        runs: number[];
        problems: number[];
      };
      [k: string]: unknown;
    };
    unused?: boolean;
    reason?: string;
    builtin?: boolean;
    [k: string]: unknown;
  };
  /**
   * Health checks evaluated when the bundle was built. Derived.
   */
  health?: {
    status: "ok" | "warning" | "critical";
    checks: {
      check: string;
      status: "ok" | "warning" | "critical";
      message: string;
      /**
       * When this finding was first seen: the build time of the earliest catalog that had it.
       */
      since?: string;
    }[];
  };
  /**
   * Splunk object permissions: roles that may read / write it ('*' = every role).
   */
  permissions?: {
    read?: string[];
    write?: string[];
  };
  /**
   * Derived governance facts: effective classifications with provenance, and who can reach sensitive data.
   */
  governance?: {
    [k: string]: unknown;
  };
}
/**
 * Human-curated metadata merged from annotations/*.yaml. Never comes from Splunk.
 */
export interface Annotations {
  description?: string;
  owners?: string[];
  tags?: string[];
  /**
   * e.g. PII.Email, Confidential, MITRE.T1078
   */
  classifications?: string[];
  qualityChecks?: {
    test: string;
    field?: string;
    min?: number;
    max?: number;
    source?: string;
  }[];
  /**
   * Classifications this object does not pass on to data derived from it; "*" stops all.
   */
  stopsClassifications?: string[];
  glossaryTerms?: string[];
  links?: Link[];
  /**
   * Annotation files (and entry numbers) that contributed, e.g. annotations/web.yaml#2
   */
  sources?: string[];
  /**
   * The entry that targets this entity by id (the one to edit), if any.
   */
  primarySource?: string;
  domain?: string;
  dataProducts?: string[];
  /**
   * Structured property values by id.
   */
  properties?: {
    [k: string]: string | number | boolean | unknown[];
  };
  /**
   * Required structured properties this object has no value for.
   */
  missingProperties?: string[];
}
export interface Link {
  title?: string;
  url: string;
}
/**
 * Field-level lineage from SPL: the fields a search reads from its data and how, and the source fields behind each output column (when the result shape is known).
 */
export interface FieldLineage {
  /**
   * What the fields belong to: events (sourcetype fields), a data model, a lookup, another search's results, a database, metrics or other.
   */
  source: "events" | "datamodel" | "lookup" | "search" | "database" | "metrics" | "other";
  used: {
    name: string;
    how: (
      | "filter"
      | "groupBy"
      | "aggregate"
      | "eval"
      | "rename"
      | "lookup"
      | "extract"
      | "enrich"
      | "join"
      | "dedup"
      | "sort"
      | "select"
      | "output"
    )[];
  }[];
  /**
   * Result columns, in order, each with the source fields it is computed from (empty for counts and constants).
   */
  outputs?: {
    name: string;
    from: string[];
    /**
     * The column does not reveal the values it is computed from (a count, a distinct count or a hash), so classifications of its source fields do not carry over.
     */
    masked?: boolean;
  }[];
}
export interface Edge {
  from: string;
  to: string;
  type: EdgeType;
  /**
   * How the edge was derived. inferred: matched by name, not reported by Splunk (the roles of one machine, a machine to its host). observed: inferred from configuration and confirmed by the indexed data (an input to the source and host its events carry). inherited: a role's access to an index only through a role it imports.
   */
  origin?: "config" | "spl" | "connector" | "annotation" | "inferred" | "observed" | "inherited";
}
export interface ConnectorReport {
  connector: string;
  status: "ok" | "partial" | "skipped" | "failed";
  message?: string;
  counts?: {
    [k: string]: number;
  };
  /**
   * How long the part took, in seconds.
   */
  durationSecs?: number;
  /**
   * Health only: the thresholds the checks used (hours, days, seconds or ratios, as named).
   */
  thresholds?: {
    [k: string]: number;
  };
  /**
   * Health only: the Splunk support lifecycle table the versionEndOfSupport check used: end-of-support dates (YYYY-MM-DD) by major.minor release, how current it is, and whether a site file replaced the shipped one.
   */
  supportTable?: {
    asOf?: string;
    origin?: "shipped" | "override";
    enterprise?: {
      [k: string]: string;
    };
    universalForwarder?: {
      [k: string]: string;
    };
  };
  /**
   * Instance the report is about (set when bundles are merged).
   */
  instance?: string;
}
export interface ChangeSummary {
  previousGeneratedAt: string;
  /**
   * Relationships gained and lost since the previous build (not ad-hoc searches', nor field-level links): counted by type, up to 500 of each listed.
   */
  relationships?: {
    counts: {
      [k: string]: {
        added?: number;
        removed?: number;
      };
    };
    added: ChangedEdge[];
    removed: ChangedEdge[];
  };
  /**
   * In changeHistory: when the build these changes led to was made.
   */
  generatedAt?: string;
  /**
   * For modified objects (up to 2000): what changed, key by key (properties.<name> one level down), values cut to 300 characters.
   */
  details?: {
    [k: string]: {
      key: string;
      before?: unknown;
      after?: unknown;
      /**
       * For a list (a role's capabilities, imported roles, indexes): the items added (up to 100).
       */
      added?: unknown[];
      /**
       * For a list: the items removed (up to 100).
       */
      removed?: unknown[];
    }[];
  };
  added: string[];
  removed: RemovedEntity[];
  modified: string[];
}
export interface ChangedEdge {
  from: string;
  type: EdgeType;
  to: string;
}
export interface RemovedEntity {
  id: string;
  type: EntityType;
  name: string;
  /**
   * A removed Splunk server's server roles, as the previous build read them (Changes, Platform).
   */
  roles?: string[];
  /**
   * A removed deployment client's server classes, as the previous build read them (Changes, Platform).
   */
  serverClasses?: string[];
  /**
   * A removed deployment client's host name (its name is its GUID); a public catalog drops it (Changes, Platform).
   */
  displayName?: string;
  /**
   * A removed field: true when it came from a sample of events, false when from configuration (Changes, Schemas).
   */
  sampled?: boolean;
  /**
   * A removed field was classified as sensitive (Changes, Schemas). Absent when it was not.
   */
  sensitive?: boolean;
  /**
   * A removed index's or sourcetype's domain, as the previous build had it (Home, Followed).
   */
  domain?: string;
  /**
   * The data products a removed index or sourcetype was in, as the previous build had them (Home, Followed).
   */
  dataProducts?: string[];
}
export interface Shard {
  path: string;
  kind: "entities" | "edges";
  entityType?: EntityType;
  count: number;
  sha256: string;
}
export interface GlossaryTerm {
  term: string;
  description?: string;
  synonyms?: string[];
  related?: string[];
  /**
   * Field names that carry this term in any sourcetype.
   */
  fields?: string[];
  owner?: string;
  source?: string;
}
/**
 * Where annotations live, so the web app can link to 'suggest an edit'.
 */
export interface AnnotationSource {
  repoUrl: string;
  branch: string;
  path: string;
}
export interface Classification {
  name: string;
  description?: string;
  sensitive?: boolean;
  propagate?: boolean;
  source?: string;
}
/**
 * A reference another instance may satisfy; re-resolved by `delvecat-ingest merge`.
 */
export interface OpenReference {
  known: string;
  edgeType: EdgeType;
  target: {
    type: EntityType;
    name: string;
    app?: string;
    pattern?: boolean;
  };
  knownIsFrom?: boolean;
  origin?: "config" | "spl" | "connector" | "annotation" | "inherited";
}
export interface Domain {
  name: string;
  description?: string;
  owners?: string[];
  parent?: string;
  links?: Link[];
  source?: string;
}
export interface DataProduct {
  name: string;
  domain?: string;
  description?: string;
  owners?: string[];
  links?: Link[];
  /**
   * Entity ids.
   */
  assets: string[];
  source?: string;
}
export interface StructuredProperty {
  id: string;
  displayName?: string;
  description?: string;
  type?: "string" | "number" | "boolean" | "date" | "url";
  allowedValues?: unknown[];
  cardinality?: "single" | "multiple";
  /**
   * Object types; omit for all.
   */
  appliesTo?: string[];
  required?: boolean;
  showInFilters?: boolean;
  showInSummary?: boolean;
  source?: string;
  requiredWhere?: {};
}
