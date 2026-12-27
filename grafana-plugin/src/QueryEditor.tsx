import { InlineField, InlineFieldRow, Select } from '@grafana/ui';
import { QueryEditorProps } from '@grafana/data';
import React from 'react';

import { DataSource } from './DataSource';
import {
  defaultQuery,
  epssOptions,
  MeerkatDataSourceOptions,
  MeerkatQuery,
  severityOptions,
  variantOptions,
} from './types';

// The query editor: three enumerated selectors, nothing else. No
// free-form URL, path, or query input — the surface is the three queues
// and the fixed severity/EPSS buckets (the same bounded surface every
// zen-meerkat consumer keeps).
export function QueryEditor({
  query,
  onChange,
  onRunQuery,
}: QueryEditorProps<DataSource, MeerkatQuery, MeerkatDataSourceOptions>) {
  const q = { ...defaultQuery, ...query };
  return (
    <>
      <InlineFieldRow>
        <InlineField label="Queue" tooltip="The action queue: KEV-listed (act now), no fix available (workaround), or fixable (upgrade the artifact)" grow>
          <Select
            options={variantOptions}
            value={q.variant}
            onChange={(v) => {
              onChange({ ...q, variant: (v.value ?? 'kev') as MeerkatQuery['variant'] });
              onRunQuery();
            }}
          />
        </InlineField>
      </InlineFieldRow>
      <InlineFieldRow>
        <InlineField label="Severity" tooltip="Narrow the rows by severity; Unknown keeps rows the scanner did not classify">
          <Select
            width={14}
            options={severityOptions}
            value={q.severity}
            onChange={(v) => {
              onChange({ ...q, severity: (v.value ?? 'any') as MeerkatQuery['severity'] });
              onRunQuery();
            }}
          />
        </InlineField>
        <InlineField label="EPSS" tooltip="Keep rows with an observed EPSS at or above the bucket; rows with no EPSS observation are never counted as low (absence is not zero)">
          <Select
            width={14}
            options={epssOptions}
            value={q.epss}
            onChange={(v) => {
              onChange({ ...q, epss: (v.value ?? 'any') as MeerkatQuery['epss'] });
              onRunQuery();
            }}
          />
        </InlineField>
      </InlineFieldRow>
    </>
  );
}
