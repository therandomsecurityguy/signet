import { describe, expect, it } from 'vitest';

import { DefaultPolicyService } from '../../src/infrastructure/policy/default-policy-service.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { ToolName } from '../../src/domain/tools/tool-names.js';
import type { ApiKeyPrincipal, OktaUserPrincipal } from '../../src/domain/principal/principal.js';

describe('policy authz (phase 9)', () => {
  it('denies access to a data source not allowed by entitlement rule', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataQuery],
              data_sources: {
                snowflake: { databases: ['*'], schemas: ['*'], tables: ['*'] },
              },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    const decision = await policy.evaluate({
      tool_name: ToolName.DataQuery,
      principal,
      parsed_input: { data_source: 'athena', sql: 'select 1' },
    });

    expect(decision.effect).toBe('deny');
    expect(decision.reason).toBe('source_not_allowed');
  });

  it('allows select 1 when data source is allowed', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataQuery],
              data_sources: {
                snowflake: { databases: ['*'], schemas: ['*'], tables: ['*'] },
              },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    const decision = await policy.evaluate({
      tool_name: ToolName.DataQuery,
      principal,
      parsed_input: { data_source: 'snowflake', sql: 'select 1' },
    });

    expect(decision.effect).toBe('allow');
  });

  it('allows a registry tool when explicitly granted by entitlement rule', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['catalog'] },
            allow: {
              tools: [ToolName.RegistryGetAgent],
              data_sources: {},
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['catalog'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    const decision = await policy.evaluate({
      tool_name: ToolName.RegistryGetAgent,
      principal,
      parsed_input: { agent_urn: 'urn:sg:agent:cursor:blackbox' },
    });

    expect(decision.effect).toBe('allow');
  });

  it('denies a registry tool when not explicitly granted by entitlement rule', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['catalog'] },
            allow: {
              tools: [ToolName.RegistryListAgents],
              data_sources: {},
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['catalog'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    const decision = await policy.evaluate({
      tool_name: ToolName.RegistryGetAgent,
      principal,
      parsed_input: { agent_urn: 'urn:sg:agent:cursor:blackbox' },
    });

    expect(decision.effect).toBe('deny');
    expect(decision.reason).toBe('tool_not_allowed');
  });

  it('applies entitlement rules to api-key principals (fail closed without a matching rule)', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataQuery],
              data_sources: {
                snowflake: { databases: ['*'], schemas: ['*'], tables: ['*'] },
              },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: ApiKeyPrincipal = {
      type: 'api_key',
      id: 'agk-1',
      scopes: ['read'],
      groups: [],
      claims: {},
      authMethod: 'api_key',
    };

    const decision = await policy.evaluate({
      tool_name: ToolName.DataQuery,
      principal,
      parsed_input: { data_source: 'snowflake', sql: 'select 1' },
    });

    expect(decision.effect).toBe('deny');
    expect(decision.reason).toBe('no_matching_entitlement');
  });

  it('fails closed when a FROM statement cannot be parsed into object refs', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataQuery],
              data_sources: {
                snowflake: { databases: ['*'], schemas: ['*'], tables: ['allowed'] },
              },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    const decision = await policy.evaluate({
      tool_name: ToolName.DataQuery,
      principal,
      parsed_input: { data_source: 'snowflake', sql: 'select * from (select 1) sub' },
    });

    expect(decision.effect).toBe('deny');
    expect(decision.reason).toBe('unparseable_object_refs');
  });

  it('checks backticked table references against the allowlist', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataQuery],
              data_sources: {
                snowflake: { databases: ['*'], schemas: ['*'], tables: ['users'] },
              },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    const allowed = await policy.evaluate({
      tool_name: ToolName.DataQuery,
      principal,
      parsed_input: { data_source: 'snowflake', sql: 'select * from `users`' },
    });
    expect(allowed.effect).toBe('allow');

    const denied = await policy.evaluate({
      tool_name: ToolName.DataQuery,
      principal,
      parsed_input: { data_source: 'snowflake', sql: 'select * from `secret_table`' },
    });
    expect(denied.effect).toBe('deny');
    expect(denied.reason).toBe('table_not_allowed');
  });

  it('allows entitlement-granted calls for every source, including pinot/kafka/kinesis', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataListTables, ToolName.DataDescribeTable, ToolName.DataQuery],
              data_sources: {
                kafka: { topics: ['orders-*'] },
                kinesis: { topics: ['analytics-*'] },
                pinot: { tables: ['orders-*'] },
              },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    // Kafka topics: the glob matches, a non-matching topic is denied.
    const kafkaAllowed = await policy.evaluate({
      tool_name: ToolName.DataDescribeTable,
      principal,
      parsed_input: { data_source: 'kafka', database: 'kafka', schema: 'default', table: 'orders-v1' },
    });
    expect(kafkaAllowed.effect).toBe('allow');

    const kafkaDenied = await policy.evaluate({
      tool_name: ToolName.DataDescribeTable,
      principal,
      parsed_input: { data_source: 'kafka', database: 'kafka', schema: 'default', table: 'users-v1' },
    });
    expect(kafkaDenied.effect).toBe('deny');
    expect(kafkaDenied.reason).toBe('topic_not_allowed');

    // Kinesis stream names use the same `topics` patterns.
    const kinesisAllowed = await policy.evaluate({
      tool_name: ToolName.DataDescribeTable,
      principal,
      parsed_input: { data_source: 'kinesis', database: 'kinesis', schema: 'default', table: 'analytics-orders' },
    });
    expect(kinesisAllowed.effect).toBe('allow');

    // Pinot query references check the table glob.
    const pinotAllowed = await policy.evaluate({
      tool_name: ToolName.DataQuery,
      principal,
      parsed_input: { data_source: 'pinot', sql: 'select * from `orders-v1`' },
    });
    expect(pinotAllowed.effect).toBe('allow');

    const pinotDenied = await policy.evaluate({
      tool_name: ToolName.DataQuery,
      principal,
      parsed_input: { data_source: 'pinot', sql: 'select * from `users-v1`' },
    });
    expect(pinotDenied.effect).toBe('deny');
    expect(pinotDenied.reason).toBe('table_not_allowed');
  });

  it('derives Kafka consumer-group constraints for describe_table and fails closed without a grant', async () => {
    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };
    const policyFor = (dataSources: Record<string, unknown>) =>
      new DefaultPolicyService(
        loadEnv({
          NODE_ENV: 'test',
          AUTHZ_RULES_JSON: JSON.stringify({
            rules: [
              {
                id: 'rule-1',
                when: { any_group: ['analytics'] },
                allow: {
                  tools: [ToolName.DataDescribeTable],
                  data_sources: dataSources,
                },
              },
            ],
          }),
        }),
      );
    const kafkaInput = {
      data_source: 'kafka',
      database: 'kafka',
      schema: 'default',
      table: 'orders-v1',
    };

    const granted = await policyFor({
      kafka: { topics: ['orders-*'], consumer_groups: ['analytics-*'] },
    }).evaluate({
      tool_name: ToolName.DataDescribeTable,
      principal,
      parsed_input: kafkaInput,
    });
    expect(granted).toMatchObject({
      effect: 'allow',
      constraints: { consumer_groups: ['analytics-*'] },
    });

    const noGroupGrant = await policyFor({
      kafka: { topics: ['orders-*'] },
    }).evaluate({
      tool_name: ToolName.DataDescribeTable,
      principal,
      parsed_input: kafkaInput,
    });
    expect(noGroupGrant).toMatchObject({
      effect: 'allow',
      constraints: { consumer_groups: [] },
    });

    const nonKafka = await policyFor({ snowflake: {} }).evaluate({
      tool_name: ToolName.DataDescribeTable,
      principal,
      parsed_input: {
        data_source: 'snowflake',
        database: 'DB',
        schema: 'PUBLIC',
        table: 'T',
      },
    });
    expect(nonKafka.effect).toBe('allow');
    expect(nonKafka.constraints).toBeUndefined();

    const noAuthz = await new DefaultPolicyService(
      loadEnv({ NODE_ENV: 'test', LOG_LEVEL: 'silent' }),
    ).evaluate({
      tool_name: ToolName.DataDescribeTable,
      principal,
      parsed_input: kafkaInput,
    });
    expect(noAuthz.effect).toBe('allow');
    expect(noAuthz.constraints).toBeUndefined();
  });

  it('derives table/topic constraints for list_tables from the effective object allowlist', async () => {
    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };
    const policyFor = (dataSources: Record<string, unknown>) =>
      new DefaultPolicyService(
        loadEnv({
          NODE_ENV: 'test',
          AUTHZ_RULES_JSON: JSON.stringify({
            rules: [
              {
                id: 'rule-1',
                when: { any_group: ['analytics'] },
                allow: {
                  tools: [ToolName.DataListTables],
                  data_sources: dataSources,
                },
              },
            ],
          }),
        }),
      );

    const kafka = await policyFor({ kafka: { topics: ['orders-*'] } }).evaluate({
      tool_name: ToolName.DataListTables,
      principal,
      parsed_input: { data_source: 'kafka' },
    });
    expect(kafka).toMatchObject({
      effect: 'allow',
      constraints: { table_patterns: ['orders-*'] },
    });

    const kinesis = await policyFor({ kinesis: { topics: ['analytics-*'] } }).evaluate({
      tool_name: ToolName.DataListTables,
      principal,
      parsed_input: { data_source: 'kinesis' },
    });
    expect(kinesis).toMatchObject({
      effect: 'allow',
      constraints: { table_patterns: ['analytics-*'] },
    });

    const snowflake = await policyFor({ snowflake: { tables: ['ORDERS_*'] } }).evaluate({
      tool_name: ToolName.DataListTables,
      principal,
      parsed_input: { data_source: 'snowflake' },
    });
    expect(snowflake).toMatchObject({
      effect: 'allow',
      constraints: { table_patterns: ['ORDERS_*'] },
    });

    const defaultAllow = await policyFor({ kafka: {} }).evaluate({
      tool_name: ToolName.DataListTables,
      principal,
      parsed_input: { data_source: 'kafka' },
    });
    expect(defaultAllow).toMatchObject({
      effect: 'allow',
      constraints: { table_patterns: ['*'] },
    });

    // `topics` takes precedence over `tables` when set, including an explicit
    // empty list (deny all listings).
    const topicsPrecedence = await policyFor({
      kafka: { topics: [], tables: ['orders-*'] },
    }).evaluate({
      tool_name: ToolName.DataListTables,
      principal,
      parsed_input: { data_source: 'kafka' },
    });
    expect(topicsPrecedence).toMatchObject({
      effect: 'allow',
      constraints: { table_patterns: [] },
    });

    const noAuthz = await new DefaultPolicyService(
      loadEnv({ NODE_ENV: 'test', LOG_LEVEL: 'silent' }),
    ).evaluate({
      tool_name: ToolName.DataListTables,
      principal,
      parsed_input: { data_source: 'kafka' },
    });
    expect(noAuthz.effect).toBe('allow');
    expect(noAuthz.constraints).toBeUndefined();
  });

  it('applies the effective topics-over-tables allowlist consistently to describe, list, and query', async () => {
    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };
    const policy = new DefaultPolicyService(
      loadEnv({
        NODE_ENV: 'test',
        AUTHZ_RULES_JSON: JSON.stringify({
          rules: [
            {
              id: 'rule-1',
              when: { any_group: ['analytics'] },
              allow: {
                tools: [
                  ToolName.DataDescribeTable,
                  ToolName.DataListTables,
                  ToolName.DataQuery,
                ],
                data_sources: {
                  // `topics` replaces the default `tables: ['*']` for every
                  // object-name check, including data.query.
                  pinot: { topics: ['orders-*'] },
                },
              },
            },
          ],
        }),
      }),
    );

    const describeAllowed = await policy.evaluate({
      tool_name: ToolName.DataDescribeTable,
      principal,
      parsed_input: {
        data_source: 'pinot',
        database: 'pinot',
        schema: 'default',
        table: 'orders-v1',
      },
    });
    expect(describeAllowed.effect).toBe('allow');

    const describeDenied = await policy.evaluate({
      tool_name: ToolName.DataDescribeTable,
      principal,
      parsed_input: {
        data_source: 'pinot',
        database: 'pinot',
        schema: 'default',
        table: 'users-v1',
      },
    });
    expect(describeDenied).toMatchObject({ effect: 'deny', reason: 'topic_not_allowed' });

    const list = await policy.evaluate({
      tool_name: ToolName.DataListTables,
      principal,
      parsed_input: { data_source: 'pinot' },
    });
    expect(list).toMatchObject({
      effect: 'allow',
      constraints: { table_patterns: ['orders-*'] },
    });

    const queryAllowed = await policy.evaluate({
      tool_name: ToolName.DataQuery,
      principal,
      parsed_input: { data_source: 'pinot', sql: 'select * from `orders-v1`' },
    });
    expect(queryAllowed.effect).toBe('allow');

    const queryDenied = await policy.evaluate({
      tool_name: ToolName.DataQuery,
      principal,
      parsed_input: { data_source: 'pinot', sql: 'select * from `users-v1`' },
    });
    expect(queryDenied).toMatchObject({ effect: 'deny', reason: 'topic_not_allowed' });

    // An explicit empty `topics` grant denies queries even though `tables`
    // defaults to wildcard.
    const emptyPolicy = new DefaultPolicyService(
      loadEnv({
        NODE_ENV: 'test',
        AUTHZ_RULES_JSON: JSON.stringify({
          rules: [
            {
              id: 'rule-empty',
              when: { any_group: ['analytics'] },
              allow: {
                tools: [ToolName.DataQuery, ToolName.DataDescribeTable],
                data_sources: { pinot: { topics: [] } },
              },
            },
          ],
        }),
      }),
    );
    const emptyQuery = await emptyPolicy.evaluate({
      tool_name: ToolName.DataQuery,
      principal,
      parsed_input: { data_source: 'pinot', sql: 'select * from `orders-v1`' },
    });
    expect(emptyQuery).toMatchObject({ effect: 'deny', reason: 'topic_not_allowed' });

    const emptyDescribe = await policyForEmptyTopicsEvaluate('data.describe_table');
    expect(emptyDescribe).toMatchObject({ effect: 'deny', reason: 'topic_not_allowed' });

    async function policyForEmptyTopicsEvaluate(tool: string) {
      return await emptyPolicy.evaluate({
        tool_name: tool,
        principal,
        parsed_input: {
          data_source: 'pinot',
          database: 'pinot',
          schema: 'default',
          table: 'orders-v1',
        },
      });
    }
  });

  it('fails closed when query references omit a restricted database or schema', async () => {
    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };
    const policyFor = (dataSources: Record<string, unknown>) =>
      new DefaultPolicyService(
        loadEnv({
          NODE_ENV: 'test',
          AUTHZ_RULES_JSON: JSON.stringify({
            rules: [
              {
                id: 'rule-1',
                when: { any_group: ['analytics'] },
                allow: {
                  tools: [ToolName.DataQuery],
                  data_sources: dataSources,
                },
              },
            ],
          }),
        }),
      );
    const evaluateSql = (
      policy: DefaultPolicyService,
      sql: string,
    ) =>
      policy.evaluate({
        tool_name: ToolName.DataQuery,
        principal,
        parsed_input: { data_source: 'snowflake', sql },
      });

    const restrictedDatabases = policyFor({
      snowflake: { databases: ['ANALYTICS'], schemas: ['*'], tables: ['*'] },
    });
    expect(
      (await evaluateSql(restrictedDatabases, 'select * from ANALYTICS.PUBLIC.orders')).effect,
    ).toBe('allow');
    expect(
      await evaluateSql(restrictedDatabases, 'select * from orders'),
    ).toMatchObject({ effect: 'deny', reason: 'database_not_allowed' });
    expect(
      await evaluateSql(restrictedDatabases, 'select * from OTHER.PUBLIC.orders'),
    ).toMatchObject({ effect: 'deny', reason: 'database_not_allowed' });

    const restrictedSchemas = policyFor({
      snowflake: { databases: ['*'], schemas: ['PUBLIC'], tables: ['*'] },
    });
    expect(
      (await evaluateSql(restrictedSchemas, 'select * from PUBLIC.orders')).effect,
    ).toBe('allow');
    expect(
      await evaluateSql(restrictedSchemas, 'select * from orders'),
    ).toMatchObject({ effect: 'deny', reason: 'schema_not_allowed' });
    expect(
      await evaluateSql(restrictedSchemas, 'select * from OTHER.orders'),
    ).toMatchObject({ effect: 'deny', reason: 'schema_not_allowed' });
  });

  it('denies an ungranted source as source_not_allowed and unknown values as missing_data_source', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataListTables],
              data_sources: { snowflake: { tables: ['*'] } },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    // A valid source missing from the rule is source_not_allowed.
    const ungranted = await policy.evaluate({
      tool_name: ToolName.DataListTables,
      principal,
      parsed_input: { data_source: 'kinesis' },
    });
    expect(ungranted.effect).toBe('deny');
    expect(ungranted.reason).toBe('source_not_allowed');

    // Unknown/unsupported values still fail closed as missing_data_source.
    const unknown = await policy.evaluate({
      tool_name: ToolName.DataListTables,
      principal,
      parsed_input: { data_source: 'bigquery' },
    });
    expect(unknown.effect).toBe('deny');
    expect(unknown.reason).toBe('missing_data_source');
  });

  it('keeps non-glob patterns exact and anchors globs to the full value', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataDescribeTable],
              data_sources: { snowflake: { tables: ['orders-*', 'exact_table'] } },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    const evaluateTable = (table: string) =>
      policy.evaluate({
        tool_name: ToolName.DataDescribeTable,
        principal,
        parsed_input: { data_source: 'snowflake', database: 'db', schema: 'public', table },
      });

    expect((await evaluateTable('exact_table')).effect).toBe('allow');
    expect((await evaluateTable('exact_tabl')).effect).toBe('deny');
    // Globs anchor to the whole value: a suffix is not a prefix match.
    expect((await evaluateTable('preorders-v1')).effect).toBe('deny');
    expect((await evaluateTable('orders-v1')).effect).toBe('allow');
  });

  it('checks comma-separated source lists against the allowlist', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataQuery],
              data_sources: { snowflake: { tables: ['allowed'] } },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    const evaluateSql = (sql: string) =>
      policy.evaluate({
        tool_name: ToolName.DataQuery,
        principal,
        parsed_input: { data_source: 'snowflake', sql },
      });

    expect((await evaluateSql('select * from allowed')).effect).toBe('allow');

    const commaList = await evaluateSql('select * from allowed, secret');
    expect(commaList.effect).toBe('deny');
    expect(commaList.reason).toBe('table_not_allowed');

    const aliasedList = await evaluateSql('select * from allowed as a, secret as s');
    expect(aliasedList.effect).toBe('deny');
    expect(aliasedList.reason).toBe('table_not_allowed');
  });

  it('resolves quoted identifiers with non-basic characters before matching', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataQuery],
              data_sources: { snowflake: { tables: ['orders-*'] } },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    const evaluateSql = (sql: string) =>
      policy.evaluate({
        tool_name: ToolName.DataQuery,
        principal,
        parsed_input: { data_source: 'snowflake', sql },
      });

    // The whole quoted name is matched against the glob — never a truncated
    // prefix of it.
    expect((await evaluateSql('select * from `orders-v1`')).effect).toBe('allow');
    expect((await evaluateSql('select * from "orders-v1"')).effect).toBe('allow');

    const denied = await evaluateSql('select * from `users-v1`');
    expect(denied.effect).toBe('deny');
    expect(denied.reason).toBe('table_not_allowed');
  });

  it('fails closed on sources the extractor cannot name, even under a wildcard allowlist', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataQuery],
              data_sources: { snowflake: { tables: ['*'] } },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    const evaluateSql = (sql: string) =>
      policy.evaluate({
        tool_name: ToolName.DataQuery,
        principal,
        parsed_input: { data_source: 'snowflake', sql },
      });

    const fn = await evaluateSql('select * from table(flatten(input => x))');
    expect(fn.effect).toBe('deny');
    expect(fn.reason).toBe('unparseable_object_refs');

    const stage = await evaluateSql('select * from @stage/file.csv');
    expect(stage.effect).toBe('deny');
    expect(stage.reason).toBe('unparseable_object_refs');
  });

  it('gates data.peek behind its own grant and patterns', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      AUTHZ_RULES_JSON: JSON.stringify({
        rules: [
          {
            id: 'rule-1',
            when: { any_group: ['analytics'] },
            allow: {
              tools: [ToolName.DataPeek],
              data_sources: {
                kafka: { topics: ['orders-*'] },
                kinesis: { topics: ['analytics-*'], peek: ['analytics-*'] },
              },
            },
          },
        ],
      }),
    });
    const policy = new DefaultPolicyService(env);

    const principal: OktaUserPrincipal = {
      type: 'okta_user',
      id: 'u1',
      scopes: [],
      groups: ['analytics'],
      claims: {},
      authMethod: 'okta_access_token',
    };

    const peek = (data_source: string, table: string) =>
      policy.evaluate({
        tool_name: ToolName.DataPeek,
        principal,
        parsed_input: { data_source, table },
      });

    // Kafka has a metadata grant but no peek grant: metadata access never
    // implies sampling.
    const kafkaNoGrant = await peek('kafka', 'orders-v1');
    expect(kafkaNoGrant.effect).toBe('deny');
    expect(kafkaNoGrant.reason).toBe('peek_not_allowed');

    // Kinesis grants peek for analytics-*: matches allow, others refuse.
    const kinesisAllowed = await peek('kinesis', 'analytics-orders');
    expect(kinesisAllowed.effect).toBe('allow');

    const kinesisDenied = await peek('kinesis', 'orders-v1');
    expect(kinesisDenied.effect).toBe('deny');
    expect(kinesisDenied.reason).toBe('peek_not_allowed');
  });

  it('gives data.peek its own timeout envelope (5s default, 15s hard cap)', async () => {
    const policy = new DefaultPolicyService(loadEnv({ NODE_ENV: 'test', LOG_LEVEL: 'silent' }));

    const principal: ApiKeyPrincipal = {
      type: 'api_key',
      id: 'agk-peek',
      scopes: ['read'],
      groups: [],
      claims: {},
      authMethod: 'api_key',
    };

    const byDefault = await policy.evaluate({
      tool_name: ToolName.DataPeek,
      principal,
      parsed_input: { data_source: 'kafka', table: 'orders-v1' },
    });
    expect(byDefault.effect).toBe('allow');
    expect(byDefault.limits_applied.timeout_ms).toBe(5_000);

    const requestedHigh = await policy.evaluate({
      tool_name: ToolName.DataPeek,
      principal,
      parsed_input: { data_source: 'kafka', table: 'orders-v1', timeout_ms: 60_000 },
    });
    expect(requestedHigh.limits_applied.timeout_ms).toBe(15_000);
  });
});

