import type { Env } from '../../infrastructure/config/env.js';
import type { DataSource } from '../../contracts/tools/common.js';

export type DataSourceMode = 'mock' | 'real';

export type DataSourceReadiness = {
  data_source: DataSource;
  mode: DataSourceMode;
  /** True when data.* calls against this source can serve right now. */
  ready: boolean;
  /** Env vars that must be set before real mode can serve (never values). */
  missing_config?: string[];
  notes?: string;
};

// Read-only readiness surface for the approved data sources (roadmap
// worksession 39, "data-access golden path"): operators and harnesses can see
// which sources are live and in which mode before issuing data.* calls.
// Reports presence of configuration only — never values.
export class ListDataSourcesUseCase {
  constructor(private readonly env: Env) {}

  execute(): { data_sources: DataSourceReadiness[] } {
    return {
      data_sources: [
        this.snowflake(),
        this.athena(),
        this.motherduck(),
        this.pinot(),
        this.kafka(),
        this.kinesis(),
      ],
    };
  }

  private snowflake(): DataSourceReadiness {
    if (this.env.SNOWFLAKE_MODE === 'mock') {
      return { data_source: 'snowflake', mode: 'mock', ready: true };
    }
    const missing = [
      ...presentCheck('SNOWFLAKE_ACCOUNT', this.env.SNOWFLAKE_ACCOUNT),
      ...presentCheck('SNOWFLAKE_USERNAME', this.env.SNOWFLAKE_USERNAME),
      ...presentCheck('SNOWFLAKE_PASSWORD', this.env.SNOWFLAKE_PASSWORD),
    ];
    return {
      data_source: 'snowflake',
      mode: 'real',
      ready: missing.length === 0,
      ...(missing.length > 0 ? { missing_config: missing } : {}),
      notes: 'catalog queries default to SNOWFLAKE_DATABASE when no database is passed',
    };
  }

  private athena(): DataSourceReadiness {
    if (this.env.ATHENA_MODE === 'mock') {
      return { data_source: 'athena', mode: 'mock', ready: true };
    }
    const missing = [
      ...presentCheck('ATHENA_WORKGROUP', this.env.ATHENA_WORKGROUP),
      ...presentCheck('ATHENA_OUTPUT_S3', this.env.ATHENA_OUTPUT_S3),
    ];
    return {
      data_source: 'athena',
      mode: 'real',
      ready: missing.length === 0,
      ...(missing.length > 0 ? { missing_config: missing } : {}),
      notes:
        'AWS credentials and region come from the standard AWS environment chain; catalog queries run scoped to the given database',
    };
  }

  private motherduck(): DataSourceReadiness {
    if (this.env.MOTHERDUCK_MODE === 'mock') {
      return { data_source: 'motherduck', mode: 'mock', ready: true };
    }
    const missing = presentCheck('MOTHERDUCK_TOKEN', this.env.MOTHERDUCK_TOKEN);
    return {
      data_source: 'motherduck',
      mode: 'real',
      ready: missing.length === 0,
      ...(missing.length > 0 ? { missing_config: missing } : {}),
      notes: `database defaults to "my_db" (set MOTHERDUCK_DATABASE to override)`,
    };
  }

  private pinot(): DataSourceReadiness {
    if (this.env.PINOT_MODE === 'mock') {
      return { data_source: 'pinot', mode: 'mock', ready: true };
    }
    const missing = [
      ...presentCheck('PINOT_CONTROLLER_URL', this.env.PINOT_CONTROLLER_URL),
      ...presentCheck('PINOT_BROKER_URL', this.env.PINOT_BROKER_URL),
    ];
    return {
      data_source: 'pinot',
      mode: 'real',
      ready: missing.length === 0,
      ...(missing.length > 0 ? { missing_config: missing } : {}),
      notes: 'queries go to PINOT_BROKER_URL (/query/sql); table metadata comes from PINOT_CONTROLLER_URL',
    };
  }

  private kafka(): DataSourceReadiness {
    const peekEnabled = this.env.KAFKA_PEEK_ENABLED;
    const peekNote = peekEnabled ? '; data.peek is enabled (bounded, shape-only samples)' : '';
    if (this.env.KAFKA_MODE === 'mock') {
      return {
        data_source: 'kafka',
        mode: 'mock',
        ready: true,
        ...(peekEnabled ? { notes: 'data.peek is enabled (mock samples)' } : {}),
      };
    }
    const missing = presentCheck('KAFKA_BOOTSTRAP_SERVERS', this.env.KAFKA_BOOTSTRAP_SERVERS);
    return {
      data_source: 'kafka',
      mode: 'real',
      ready: missing.length === 0,
      ...(missing.length > 0 ? { missing_config: missing } : {}),
      notes: `metadata-only connector: data.query is refused by the contract; topic record schemas need KAFKA_SCHEMA_REGISTRY_URL${peekNote}`,
    };
  }

  private kinesis(): DataSourceReadiness {
    const peekEnabled = this.env.KINESIS_PEEK_ENABLED;
    const peekNote = peekEnabled ? '; data.peek is enabled (bounded, shape-only samples)' : '';
    if (this.env.KINESIS_MODE === 'mock') {
      return {
        data_source: 'kinesis',
        mode: 'mock',
        ready: true,
        ...(peekEnabled ? { notes: 'data.peek is enabled (mock samples)' } : {}),
      };
    }
    const missing = presentCheck('AWS_REGION', this.env.AWS_REGION);
    return {
      data_source: 'kinesis',
      mode: 'real',
      ready: missing.length === 0,
      ...(missing.length > 0 ? { missing_config: missing } : {}),
      notes: `metadata-only connector: data.query is refused by the contract; AWS credentials come from the standard chain; consumer lag is read best-effort from CloudWatch IteratorAge${peekNote}`,
    };
  }
}

function presentCheck(name: string, value: string | undefined): string[] {
  return value && value.trim().length > 0 ? [] : [name];
}
