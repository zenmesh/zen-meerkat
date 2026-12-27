import { DataSourceInstanceSettings } from '@grafana/data';
import { DataSourceWithBackend } from '@grafana/runtime';

import { MeerkatDataSourceOptions, MeerkatQuery } from './types';

// The datasource routes every query to the backend plugin, which speaks
// the correlate module's canonical queue schema (/v1/queues, /v1/state).
// It knows nothing about which scanner produced the rows — that arrives
// as data (the `scanner` field) and is displayed, never queried.
export class DataSource extends DataSourceWithBackend<MeerkatQuery, MeerkatDataSourceOptions> {
  constructor(instanceSettings: DataSourceInstanceSettings<MeerkatDataSourceOptions>) {
    super(instanceSettings);
  }
}
