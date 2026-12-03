/**
 * What each health check looks at and when it fires, for the Health checks page. Written from
 * the ingestion code that emits them (delvecat_ingest/health.py and the connectors): keep it
 * in step when a check changes. Threshold names are the keys of the build's health report.
 */

export interface CheckRule {
  /** Entity types the finding is put on. */
  appliesTo: string[];
  /** When it is a warning (absent: never only a warning). */
  warning?: string;
  /** When it is critical (absent: never critical). */
  critical?: string;
  /** Threshold keys (health report) it uses. */
  thresholds: string[];
  /** The data it relies on. */
  needs: string;
}

const LABELS: Record<string, string> = {
  staleWarningHours: "Stale (warning) after",
  staleCriticalHours: "Stale (critical) after",
  volumeLowRatio: "Volume low below",
  volumeHighRatio: "Volume high above",
  delayWarningSecs: "Delay (warning) over",
  delayCriticalSecs: "Delay (critical) over",
  skipWarningRatio: "Skipped (warning) over",
  skipCriticalRatio: "Skipped (critical) over",
  runtimeWarningSecs: "Runtime over",
  lagWarningSecs: "Average lag over",
  lagMaxWarningSecs: "Longest lag over",
  deferredWarningRatio: "Deferred over",
  busyMinuteMin: "Searches in one minute",
  neverFindsMinRuns: "Runs before judging",
  forwarderSilentHours: "Silent after",
  tokenExpiryWarningDays: "Expiring within",
  tokenStaleDays: "Unused for",
  summaryUnusedDays: "Unused for",
  retentionSizeRatio: "Size limit used over",
  alertNoisyPerDay: "Alerts a day over",
  splunkbaseStaleDays: "Catalogue older than",
  inactiveUserDays: "Idle for",
  futureCriticalSecs: "Ahead (critical) over",
  summaryBehindHours: "Behind by over",
  summaryCompleteWarning: "Built below",
  lookupLargeMB: "File over",
  licenseWarningRatio: "Licence used over",
};

/** A threshold's name for people. */
export const thresholdLabel = (key: string): string => LABELS[key] ?? key;

/** A threshold's value with its unit, from the key's suffix. */
export function thresholdValue(key: string, v: number | undefined): string {
  if (v === undefined || Number.isNaN(v)) return "—";
  if (/Hours$/.test(key)) return v % 24 === 0 && v >= 48 ? `${v / 24} days` : `${v} hour${v === 1 ? "" : "s"}`;
  if (/Secs$/.test(key)) return v >= 3600 && v % 3600 === 0 ? `${v / 3600} hour${v === 3600 ? "" : "s"}` : v >= 60 && v % 60 === 0 ? `${v / 60} minutes` : `${v} seconds`;
  if (/Days$/.test(key)) return `${v} day${v === 1 ? "" : "s"}`;
  if (/Ratio$/.test(key)) return v > 1 ? `${v}× the usual` : `${Math.round(v * 100)}%`;
  if (/MB$/.test(key)) return `${v} MB`;
  if (/Warning$/.test(key)) return `${v}%`; // summaryCompleteWarning: percent built
  if (/PerDay$/.test(key)) return `${v} a day`;
  return String(v);
}

/** Every check id (CHECK_TITLES) and its rule. */
export const CHECK_RULES: Record<string, CheckRule> = {
  "alertNoisy": {"appliesTo": ["savedSearch", "correlationSearch"], "thresholds": ["alertNoisyPerDay"], "needs": "Fired alerts from the scheduler log and _audit action=alert_fired over the usage window, default -30d (usageAlerts) (only when usage data is collected)", "warning": "An enabled scheduled alert or detection fired on average more than 24 times a day over the alert window."},
  "allTime": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": [], "needs": "Saved search settings and SPL; scheduled searches only", "warning": "A scheduled search that reads indexed events has no earliest time set (empty or 0) and no earliest= in its SPL, so it searches all time on every run."},
  "appArchived": {"appliesTo": ["app"], "thresholds": [], "needs": "Splunkbase Version Catalog app's KV store collection (splunkbase_catalog)", "warning": "The app is archived on Splunkbase (no longer maintained)."},
  "appUpdate": {"appliesTo": ["app"], "thresholds": [], "needs": "Splunkbase Version Catalog app's KV store collection (splunkbase_catalog)", "warning": "Splunkbase has a newer version of the installed app."},
  "authGroupNotFound": {"appliesTo": ["authGroup"], "thresholds": [], "needs": "REST /services/admin/LDAP-groups", "warning": "The mapped group was not found in its LDAP strategy's directory (foundInDirectory is false)."},
  "authGroupRole": {"appliesTo": ["authGroup"], "thresholds": [], "needs": "REST /services/admin/LDAP-groups and SAML-groups plus /services/authorization/roles", "warning": "The group is mapped to one or more roles that do not exist on the instance (only when roles were collected)."},
  "blindSearch": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": [], "needs": "Lineage (unresolved references, sourcetypes with no data) and indexes' totalEventCount; scheduled searches only", "warning": "A scheduled saved search or scheduled view names objects that are not found, reads sourcetypes with no data, or reads empty indexes.", "critical": "Same condition for a detection (correlationSearch)."},
  "busyMinute": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": ["busyMinuteMin"], "needs": "Cron schedules of all enabled scheduled searches on the instance", "warning": "A scheduled search without a schedule window or allow-skew starts in a minute of the hour where at least 10 scheduled searches on the same instance start and that is at least 3x the instance's average minute."},
  "catalogDatasetUnhealthy": {"appliesTo": ["dmCatalogObject", "spl2Dataset"], "thresholds": [], "needs": "Data Management catalog REST (mdc catalog-objects)", "warning": "Discovery state is not HEALTHY/DONE/OK/ACTIVE/RUNNING/the limit, or schema inference is ERROR/FAILED, or the dataset state is 'error', or Data Management found no usable data (hasUsableData false)."},
  "coverageGap": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": [], "needs": "Saved search settings (cron, dispatch earliest/latest, SPL); scheduled searches only", "warning": "A scheduled search with a regular daily-repeating interval and relative earliest/latest times (no earliest= in its SPL) searches a time range shorter than 0.9 x its interval, leaving time never searched."},
  "dbFailed": {"appliesTo": ["dbInput", "dbOutput", "dbLookup"], "thresholds": [], "needs": "DB Connect job metrics, index=_internal sourcetype=dbx_job_metrics over the health window (default -7d)", "warning": "Some runs failed in the health window but not all, and the last run's status is COMPLETED or SUCCESS.", "critical": "Every run failed, or the last run's status is not COMPLETED/SUCCESS."},
  "dbMissing": {"appliesTo": ["dbConnection", "dbInput", "dbOutput", "dbLookup"], "thresholds": [], "needs": "DB Connect app conf files (identities, connections, inputs, outputs, lookups)", "critical": "A DB Connect connection's identity does not exist or is disabled, or an input/output/lookup's connection does not exist or is disabled."},
  "dbNotRunning": {"appliesTo": ["dbInput", "dbOutput"], "thresholds": [], "needs": "DB Connect job metrics from _internal (dbx_job_metrics)", "warning": "No runs were recorded for the DB Connect input/output in the health window (dbRuns = 0)."},
  "deferred": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": ["deferredWarningRatio"], "needs": "Scheduler logs from _internal (healthScheduler) (only when usage data is collected)", "warning": "Runs the scheduler put off ('continued' status) are more than 10% of all runs."},
  "deployment": {"appliesTo": ["deploymentClient"], "thresholds": [], "needs": "Deployment server REST /services/deployment/server/clients (per-app status and failure reasons)", "warning": "The deployment server reports at least one app on the client with a status other than 'Ok' (not installed)."},
  "deploymentAppUnused": {"appliesTo": ["deploymentApp"], "thresholds": [], "needs": "Deployment server REST /services/deployment/server/applications and serverclasses", "warning": "The deployment app is in no server class (serverClassCount 0) and on no client (clientCount 0)."},
  "eaSourceStale": {"appliesTo": ["ariSource"], "thresholds": [], "needs": "Exposure Analytics (Asset and Risk Intelligence) sources", "warning": "Exposure Analytics marks the source's health verdict as 'Fail' (no data within its compliance window)."},
  "failed": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": [], "needs": "Scheduler logs from _internal (healthScheduler) (only when usage data is collected)", "warning": "The scheduler log has at least one failed run (status containing 'fail' or 'abandoned') in the health window."},
  "federatedNoProvider": {"appliesTo": ["federatedIndex"], "thresholds": [], "needs": "Federated search providers and indexes REST", "warning": "An enabled federated index names a provider that does not exist or is disabled."},
  "federatedUnreachable": {"appliesTo": ["federatedProvider"], "thresholds": [], "needs": "Federated search provider REST (connectivityStatus)", "critical": "An enabled federated provider's connectivity status is something other than valid/ok/connected/unknown/untested/empty."},
  "fieldFilterOnBuilder": {"appliesTo": ["fieldFilter"], "thresholds": [], "needs": "REST /services/authorization/fieldfilters and /services/authentication/current-context", "warning": "The field filter applies to the account that built the catalog."},
  "freshness": {"appliesTo": ["index", "sourcetype"], "thresholds": ["staleWarningHours", "staleCriticalHours"], "needs": "Index REST /services/data/indexes (maxTime, totalEventCount) and tstats inventory of sourcetypes (lastSeen, eventCount); judged as of the capture time", "warning": "The object has events (index totalEventCount / sourcetype eventCount > 0) and its newest event (lastSeen or latestEvent) is more than 24 h old.", "critical": "Same, but the newest event is more than 168 h = 7 days old."},
  "futureEvents": {"appliesTo": ["sourcetype"], "thresholds": ["futureCriticalSecs"], "needs": "tstats of events with _time later than +5m (part of healthIngestDelay) (only when usage data is collected)", "warning": "Events are stamped in the future (more than 5 minutes ahead) but less than 86400 s = 1 day ahead.", "critical": "Events are stamped 1 day or more in the future."},
  "hecDisabledInUse": {"appliesTo": ["input"], "thresholds": [], "needs": "HEC usage logs (usageHec) (only when usage data is collected)", "warning": "Requests were sent to a disabled HEC token and refused (hecRequestsToDisabled > 0); the only check on disabled objects."},
  "hecErrors": {"appliesTo": ["input"], "thresholds": [], "needs": "_introspection http_event_collector_metrics (usageHec) (only when usage data is collected)", "warning": "HEC metrics show failed requests for the token (only when no rejections were found)."},
  "hecOff": {"appliesTo": ["input"], "thresholds": [], "needs": "REST /services/data/inputs/http (HEC tokens, kind=http inputs)", "critical": "The HEC token's instance has the HTTP Event Collector turned off (hecEnabled false)."},
  "hecRejected": {"appliesTo": ["input"], "thresholds": [], "needs": "_internal splunkd HttpInputDataHandler ERROR logs (usageHec) (only when usage data is collected)", "warning": "Requests to the HEC token were rejected (e.g. invalid index) in the health window."},
  "inactivePrivileged": {"appliesTo": ["user"], "thresholds": ["inactiveUserDays"], "needs": "Users and roles REST plus search activity from _audit (usageSavedSearches/usageAdhocSearches/usageUsers) (only when usage data is collected)", "warning": "An unlocked user has not searched in the usage window (or last searched more than 90 days ago) and holds a role granting high-risk capabilities beyond those of Splunk's 'user' role."},
  "indexUnwritten": {"appliesTo": ["index"], "thresholds": [], "needs": "REST /services/data/indexes plus lineage feeds/reads edges", "warning": "The index has zero events (totalEventCount 0) yet enabled inputs send to it or enabled scheduled searches read it."},
  "ingestDelay": {"appliesTo": ["sourcetype"], "thresholds": ["delayWarningSecs", "delayCriticalSecs"], "needs": "tstats max(_indextime) vs max(_time) over the last 24 h, worst index per sourcetype (healthIngestDelay) (only when usage data is collected); the check runs for indexes too but the value is only recorded on sourcetypes", "warning": "The newest event's index time is more than 600 s behind its timestamp (summary sourcetypes stash, stash_new, stash_hec are skipped).", "critical": "Same, delay more than 3600 s."},
  "kvStore": {"appliesTo": ["instance"], "thresholds": [], "needs": "REST /services/kvstore/status plus the instance's KV store collections", "warning": "The KV store is disabled while KV store collections are defined on the instance.", "critical": "The KV store status is something other than ready or disabled."},
  "lagged": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": ["lagWarningSecs", "lagMaxWarningSecs"], "needs": "Scheduler logs from _internal (dispatch_time - scheduled_time) (healthScheduler) (only when usage data is collected)", "warning": "Runs start on average more than 60 s after their scheduled time, or one run started more than 300 s late.", "critical": "For a search with a regular interval, one run started at least a whole interval late (after the next run was due)."},
  "lateData": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": [], "needs": "Saved search settings plus lineage reads edges and the sourcetypes' ingest delay (healthIngestDelay, usage only); scheduled searches only", "warning": "A scheduled search whose time range covers its interval reads a sourcetype whose ingest delay exceeds max(60 s the limit, latest offset + window - interval), so events arriving that late are never searched."},
  "ldapTls": {"appliesTo": ["authStrategy"], "thresholds": [], "needs": "REST conf-authentication / /services/authentication/providers/LDAP", "warning": "An active LDAP strategy does not use SSL, or uses SSL without verifying the server certificate."},
  "license": {"appliesTo": ["instance"], "thresholds": ["licenseWarningRatio"], "needs": "REST /services/licenser/messages, /services/licenser/pools and /services/licenser/groups", "warning": "There are licence WARN messages, or today's licence use is at least 0.9 of the daily quota.", "critical": "There is any licence ERROR message, or today's use exceeds the daily quota."},
  "lookupLarge": {"appliesTo": ["lookup"], "thresholds": ["lookupLargeMB"], "needs": "Lookup file sizes from REST /services/admin/file-explorer", "warning": "The lookup file is at least 25 MB."},
  "neverFinds": {"appliesTo": ["savedSearch", "correlationSearch"], "thresholds": ["neverFindsMinRuns"], "needs": "Scheduler logs from _internal (success runs with result_count > 0) (healthScheduler) (only when usage data is collected)", "warning": "An enabled scheduled alert or a detection ran successfully at least 7 times in the health window and returned results zero times."},
  "notRunning": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": [], "needs": "Scheduler logs from _internal and how far back they go (schedulerLogSince) (healthScheduler) (only when usage data is collected)", "warning": "The search is scheduled but the scheduler log has no record of it, although its cron says it should have run at least 2 times since the scheduler log starts (capped at 7 days, the limit)."},
  "orphaned": {"appliesTo": ["*"], "thresholds": [], "needs": "Object owners plus REST /services/authentication/users (only where users were collected); skips types authToken, user, role, app, index, instance, capability", "warning": "The object's owner (not nobody/admin/system/splunk-system-user) no longer exists on the instance and the object is not a scheduled search.", "critical": "The owner no longer exists and the object is a scheduled savedSearch, correlationSearch or scheduledView (Splunk does not run it)."},
  "parsing": {"appliesTo": ["sourcetype"], "thresholds": [], "needs": "_internal splunkd WARN logs (DateParserVerbose and similar components) over the health window, default -7d (healthParsing) (only when usage data is collected); the check runs for indexes too but the value is only recorded on sourcetypes", "warning": "splunkd logged any timestamp/line-breaking parsing warnings for the sourcetype (sum of parsingWarnings > 0)."},
  "phoneHome": {"appliesTo": ["deploymentClient"], "thresholds": [], "needs": "Deployment server REST /services/deployment/server/clients (lastPhoneHome); dropped from an older duplicate record of a client that moved to another deployment server (tiers.py:_moved)", "warning": "The client last phoned home more than max(3 x its phone-home interval (default 60 s), 15 minutes) ago and less than 24 h ago.", "critical": "The client last phoned home 24 h or more ago."},
  "pipelineNotApplied": {"appliesTo": ["dmPipeline"], "thresholds": [], "needs": "Data Management (dmx) REST API", "warning": "An enabled Edge/Ingest Processor pipeline has a status other than APPLIED, DEPLOYED or ACTIVE."},
  "pipelineNotRunning": {"appliesTo": ["dmPipeline"], "thresholds": [], "needs": "Data Management (dmx) REST API", "critical": "The pipeline is applied to processors on which it is not running (notRunningOn is non-empty)."},
  "python2": {"appliesTo": ["searchCommand", "input", "adaptiveResponseAction"], "thresholds": [], "needs": "commands.conf / inputs / alert_actions.conf settings", "warning": "The script asks for Python 2 (python.version or python.required is python2, 2, 2.7 or python2.x)."},
  "realtimeScheduled": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": [], "needs": "Saved search settings; scheduled searches only", "warning": "The scheduled search is a real-time search (it holds a search slot all the time)."},
  "relay": {"appliesTo": ["deploymentClient"], "thresholds": [], "needs": "Deployment server data from both tiers (clients, server classes and their app settings)", "warning": "The client is a second-tier deployment server that relays apps, and a server class it belongs to sends it an app with stateOnClient other than 'noop' (it cannot enable them, so they fail to install)."},
  "remoteDispatch": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": [], "needs": "Scheduler logs from _internal (healthScheduler) (only when usage data is collected)", "warning": "At least one run handed to another search head cluster member failed there (status delegated_remote_error)."},
  "retentionBySize": {"appliesTo": ["index"], "thresholds": ["retentionSizeRatio"], "needs": "REST /services/data/indexes (currentDBSizeMB, size limits, retention)", "warning": "The index's current size is at least 0.9 of its size limit (maxGlobalDataSizeMB or maxTotalDataSizeMB), so old data is frozen by size before its retention period."},
  "riskyCapability": {"appliesTo": ["role"], "thresholds": [], "needs": "REST /services/authorization/roles plus the capability risk list", "warning": "A custom role (not one Splunk ships) directly grants high-risk capabilities."},
  "riskyCommand": {"appliesTo": ["*"], "thresholds": [], "needs": "Lineage of SPL (commands used) plus custom search command settings", "warning": "The object's SPL (lineage commands) uses a risky command (delete, run, runshellscript, script, map, sendemail, sendalert, dump, crawl, input, outputcsv) or a custom command marked risky in commands.conf or that passes the user's session (passauth)."},
  "routeToMissingIndex": {"appliesTo": ["transform"], "thresholds": [], "needs": "transforms.conf index-time rules plus the instance's index list", "warning": "An index-time transform routes events (routeToIndex) to an index that does not exist on the instance (only where indexes were collected)."},
  "runtime": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": ["runtimeWarningSecs"], "needs": "Scheduler logs from _internal (run_time) plus the search's cron schedule (healthScheduler) (only when usage data is collected)", "warning": "For a search with a regular daily-repeating cron, its longest run is longer than the interval between runs; for a search without such an interval, its longest run exceeds 300 s.", "critical": "For a search with a regular interval, its average run time is longer than the interval between runs."},
  "silent": {"appliesTo": ["forwarder", "streamForwarder"], "thresholds": ["forwarderSilentHours"], "needs": "_internal tcpin_connections metrics (forwarders, last 24 h) or Stream data tstats (stream forwarders)", "warning": "The forwarder last sent data more than 1 h and less than 24 h ago.", "critical": "The forwarder last sent data 24 h or more ago."},
  "skipped": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": ["skipWarningRatio", "skipCriticalRatio"], "needs": "Scheduler logs, index=_internal sourcetype=scheduler, health window default -7d (healthScheduler) (only when usage data is collected)", "warning": "Skipped runs are more than 10% of all scheduler runs in the health window.", "critical": "Skipped runs are more than 50% of all runs."},
  "soarWebhookOpen": {"appliesTo": ["soarAsset"], "thresholds": [], "needs": "SOAR asset configuration (via the ES/Mission Control connector)", "warning": "The asset's webhook is enabled, requires no authentication and accepts calls from any address."},
  "splunkbaseStale": {"appliesTo": ["app"], "thresholds": ["splunkbaseStaleDays"], "needs": "Splunkbase Version Catalog app's KV store collection (refresh time, recorded on that app)", "warning": "The Splunkbase Version Catalog app's catalogue was last refreshed more than 3 days ago."},
  "splunkdHealth": {"appliesTo": ["instance"], "thresholds": [], "needs": "REST /services/server/health/splunkd/details", "warning": "splunkd's health report marks at least one feature yellow and none red.", "critical": "splunkd's health report marks at least one feature red."},
  "streamExpired": {"appliesTo": ["streamDefinition"], "thresholds": [], "needs": "Splunk Stream app KV store collections", "warning": "An ephemeral Stream capture has expired."},
  "streamMissing": {"appliesTo": ["streamGroup"], "thresholds": [], "needs": "Splunk Stream app KV store collections", "warning": "The Stream group deploys streams that do not exist (missingStreams)."},
  "streamNoData": {"appliesTo": ["streamDefinition"], "thresholds": [], "needs": "Splunk Stream app KV store plus tstats of sourcetype=stream:* data", "warning": "A (non-expired) stream's sourcetype was not sent by any forwarder in the last 7 days (observedSending is false)."},
  "streamsNotArriving": {"appliesTo": ["streamForwarder"], "thresholds": [], "needs": "Splunk Stream app KV store plus tstats of sourcetype=stream:* data", "warning": "The stream forwarder's groups deploy streams whose data it sent none of in the last 7 days (notSending)."},
  "summariesOnlyUnaccelerated": {"appliesTo": ["savedSearch", "correlationSearch", "scheduledView"], "thresholds": [], "needs": "Lineage of the search's SPL plus data model acceleration settings and acceleration summaries; scheduled searches only", "warning": "A scheduled saved search or scheduled view reads a data model with summariesonly=true that is not accelerated (and has no acceleration summary).", "critical": "Same condition for a detection (correlationSearch)."},
  "summaryBehind": {"appliesTo": ["accelerationSummary"], "thresholds": ["summaryBehindHours", "summaryCompleteWarning"], "needs": "REST /services/admin/summarization plus the newest events of what the data model reads (lineage)", "warning": "The summary is suspended; or its newest data is more than 6 h older than the newest events its data model reads; or it is less than 95% complete and not building now."},
  "summaryError": {"appliesTo": ["accelerationSummary"], "thresholds": [], "needs": "REST /services/admin/summarization", "warning": "The acceleration summary's last build failed (lastError is set)."},
  "summaryUnused": {"appliesTo": ["accelerationSummary"], "thresholds": ["summaryUnusedDays"], "needs": "REST /services/admin/summarization (lastAccess, lastBuilt)", "warning": "No search used the summary for more than 30 days, or it was never used and was last built more than 30 days ago."},
  "suppressesWholeDetection": {"appliesTo": ["esSuppression"], "thresholds": [], "needs": "Enterprise Security REST alerts/suppressions", "warning": "A suppression that has not ended suppresses every finding of a detection (nothing narrows it but the detection name)."},
  "suppressionExpired": {"appliesTo": ["esSuppression"], "thresholds": [], "needs": "Enterprise Security REST alerts/suppressions", "warning": "The ES suppression's end time has passed."},
  "tokenExpired": {"appliesTo": ["authToken"], "thresholds": [], "needs": "REST /services/authorization/tokens", "warning": "The token's expiry time has passed."},
  "tokenExpiring": {"appliesTo": ["authToken"], "thresholds": ["tokenExpiryWarningDays"], "needs": "REST /services/authorization/tokens", "warning": "The token expires within 14 days."},
  "tokenNoExpiry": {"appliesTo": ["authToken"], "thresholds": [], "needs": "REST /services/authorization/tokens", "warning": "The token has no expiry time and is marked as never expiring."},
  "tokenNoOwner": {"appliesTo": ["authToken"], "thresholds": [], "needs": "REST /services/authorization/tokens and /services/authentication/users", "critical": "The token has no user, or its user no longer exists on the instance (only when users were collected for that instance)."},
  "tokenStale": {"appliesTo": ["authToken"], "thresholds": ["tokenStaleDays"], "needs": "REST /services/authorization/tokens (lastUsed, issuedAt)", "warning": "A token that has not expired was last used more than 90 days ago, or was never used and was issued more than 90 days ago."},
  "volume": {"appliesTo": ["index", "sourcetype"], "thresholds": ["volumeLowRatio", "volumeHighRatio"], "needs": "Daily event counts per index and sourcetype from | tstats by _time span=1d (healthDailyVolume) (only when usage data is collected)", "warning": "With at least 5 earlier non-zero days of history, yesterday's event count is below 0.3 x the median day or above 3.0 x the median day."},
};
