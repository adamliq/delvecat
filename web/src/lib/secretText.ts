/**
 * Text that holds a credential is never kept: what the imports (Ingest Processor pipelines,
 * Azure diagnostic settings, Azure tenant and subscription names) test their text with. Kept apart from the
 * code that talks to Splunk, and built as a file of its own (see vite.config.ts).
 */

/** A key, secret, password or token in pipeline text (titles, descriptions, SPL2, values). */
const PIPELINE = /SharedAccessKey=|AccountKey=|client[_ ]?secret|password|passwd|api[_ -]?key|token=|-----BEGIN /i;
/** A key or connection string in an Azure diagnostic setting's JSON. */
const AZURE_SETTING = /SharedAccessKey\s*=|"(primaryKey|secondaryKey|primaryConnectionString|secondaryConnectionString|accountKey|clientSecret|password)"\s*:/i;
/** A key or secret in pasted Azure tenant or subscription names. */
const AZURE_TENANT = /SharedAccessKey=|AccountKey=|client[_ ]?secret|password|-----BEGIN /i;

export const pipelineSecret = (text: string): boolean => PIPELINE.test(text);
export const azureSettingSecret = (text: string): boolean => AZURE_SETTING.test(text);
export const azureTenantSecret = (text: string): boolean => AZURE_TENANT.test(text);

/** How the imports say why text was not kept. */
export const SECRET_KINDS = "a key, secret or password";
