import { DataSourceHttpSettings, InlineField, InlineFieldRow, SecretInput } from '@grafana/ui';
import { DataSourcePluginOptionsEditorProps } from '@grafana/data';
import React, { ChangeEvent } from 'react';

import { MeerkatDataSourceOptions, MeerkatSecureJsonData } from './types';

// The configuration editor: the correlate module API's base URL and an
// optional bearer token. The token is stored in Grafana's encrypted
// secure JSON store — it never lands in dashboard JSON or exported
// models.
export function ConfigEditor({
  options,
  onOptionsChange,
}: DataSourcePluginOptionsEditorProps<MeerkatDataSourceOptions, MeerkatSecureJsonData>) {
  const onTokenChange = (event: ChangeEvent<HTMLInputElement>) => {
    onOptionsChange({
      ...options,
      secureJsonData: { bearerToken: event.target.value },
      // a freshly entered token invalidates the stored one
      secureJsonFields: { ...options.secureJsonFields, bearerToken: false },
    });
  };

  return (
    <>
      <DataSourceHttpSettings
        defaultUrl="http://zen-meerkat-correlate.zen-meerkat.svc.cluster.local:8090"
        dataSourceConfig={options}
        onChange={(cfg) => onOptionsChange({ ...options, ...cfg })}
      />
      <InlineFieldRow>
        <InlineField
          label="Bearer token"
          tooltip="Optional: sent as the Authorization header on every call to the module API. Stored encrypted in Grafana; never materialized in dashboards."
        >
          <SecretInput
            width={24}
            value={options.secureJsonData?.bearerToken ?? ''}
            isConfigured={!!options.secureJsonFields?.bearerToken}
            onChange={onTokenChange}
            onReset={() => {
              onOptionsChange({
                ...options,
                secureJsonData: { bearerToken: '' },
                secureJsonFields: { ...options.secureJsonFields, bearerToken: false },
              });
            }}
            placeholder="leave empty if the API is unauthenticated"
          />
        </InlineField>
      </InlineFieldRow>
    </>
  );
}
