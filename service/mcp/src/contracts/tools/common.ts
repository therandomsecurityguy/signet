import { z } from 'zod';

export const DataSourceSchema = z.enum(['snowflake', 'athena', 'motherduck', 'pinot']);
export type DataSource = z.infer<typeof DataSourceSchema>;

