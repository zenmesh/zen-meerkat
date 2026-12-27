import { DataSourcePlugin } from '@grafana/data';

import { DataSource } from './DataSource';
import { ConfigEditor } from './ConfigEditor';
import { QueryEditor } from './QueryEditor';
import { MeerkatDataSourceOptions, MeerkatQuery } from './types';

export const plugin = new DataSourcePlugin<DataSource, MeerkatQuery, MeerkatDataSourceOptions>(DataSource)
  .setConfigEditor(ConfigEditor)
  .setQueryEditor(QueryEditor);
