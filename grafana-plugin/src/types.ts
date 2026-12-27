// The query and configuration models. Every query field is an ENUMERATED
// selector — there is no free-form URL, path, or query input anywhere in
// this datasource. The variant picks one of the three queues; severity
// and EPSS narrow the rows with fixed buckets.
import { DataQuery } from '@grafana/data';

export type MeerkatVariant = 'kev' | 'no-fix' | 'fixable';
export type MeerkatSeverityFilter = 'any' | 'critical' | 'high' | 'medium' | 'low' | 'unknown';
export type MeerkatEPSSFilter = 'any' | '0.1' | '0.25' | '0.5' | '0.75';

export interface MeerkatQuery extends DataQuery {
  variant: MeerkatVariant;
  severity: MeerkatSeverityFilter;
  epss: MeerkatEPSSFilter;
}

export interface MeerkatDataSourceOptions {
  // nothing beyond the configured URL — the datasource has one bounded
  // surface: the module's /v1 read-only API
}

// The secure credential reference. The bearer token lives ONLY in the
// datasource's secureJsonData (encrypted at rest by Grafana); it is
// never materialized in dashboard JSON, exported models, or panel
// queries.
export interface MeerkatSecureJsonData {
  bearerToken?: string;
}

export const defaultQuery: Partial<MeerkatQuery> = {
  variant: 'kev',
  severity: 'any',
  epss: 'any',
};

export const variantOptions = [
  { label: 'KEV — listed, act now', value: 'kev' },
  { label: 'No fix available — workaround', value: 'no-fix' },
  { label: 'Fixable — upgrade the artifact', value: 'fixable' },
];

export const severityOptions = [
  { label: 'Any severity', value: 'any' },
  { label: 'Critical', value: 'critical' },
  { label: 'High', value: 'high' },
  { label: 'Medium', value: 'medium' },
  { label: 'Low', value: 'low' },
  { label: 'Unknown', value: 'unknown' },
];

export const epssOptions = [
  { label: 'Any EPSS', value: 'any' },
  { label: 'EPSS ≥ 0.1', value: '0.1' },
  { label: 'EPSS ≥ 0.25', value: '0.25' },
  { label: 'EPSS ≥ 0.5', value: '0.5' },
  { label: 'EPSS ≥ 0.75', value: '0.75' },
];
