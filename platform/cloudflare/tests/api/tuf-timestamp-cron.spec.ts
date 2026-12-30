import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';

import {
  parseTufTimestampSchedulerConfig,
  runScheduledTufTimestampRenewal,
} from '../../api/index.js';

describe('TUF timestamp scheduler configuration', () => {
  it('is disabled by default and performs no work', async () => {
    expect(parseTufTimestampSchedulerConfig({})).toEqual({ status: 'disabled' });
    expect(parseTufTimestampSchedulerConfig({ TUF_TIMESTAMP_ENABLED: 'false' })).toEqual({
      status: 'disabled',
    });
    await expect(runScheduledTufTimestampRenewal(env as never)).resolves.toEqual({
      status: 'disabled',
    });
  });

  it('parses bounded repositories and freshness thresholds', () => {
    expect(
      parseTufTimestampSchedulerConfig({
        TUF_TIMESTAMP_ENABLED: 'true',
        TUF_TIMESTAMP_REPOSITORIES: 'signet-demo, other-repo',
        TUF_TIMESTAMP_MAX_REPOSITORIES: '2',
        TUF_TIMESTAMP_MIN_REMAINING_SECONDS: '7200',
      }),
    ).toEqual({
      status: 'enabled',
      repositories: ['signet-demo', 'other-repo'],
      min_remaining_seconds: 7200,
      max_repositories: 2,
    });
  });

  it('fails closed on missing, duplicate, malformed, or over-limit configuration', async () => {
    for (const invalid of [
      { TUF_TIMESTAMP_ENABLED: 'yes' },
      { TUF_TIMESTAMP_ENABLED: 'true' },
      { TUF_TIMESTAMP_ENABLED: 'true', TUF_TIMESTAMP_REPOSITORIES: 'Bad' },
      {
        TUF_TIMESTAMP_ENABLED: 'true',
        TUF_TIMESTAMP_REPOSITORIES: 'signet-demo,signet-demo',
      },
      {
        TUF_TIMESTAMP_ENABLED: 'true',
        TUF_TIMESTAMP_REPOSITORIES: 'signet-demo',
        TUF_TIMESTAMP_MAX_REPOSITORIES: '0',
      },
      {
        TUF_TIMESTAMP_ENABLED: 'true',
        TUF_TIMESTAMP_REPOSITORIES: 'signet-demo,other-demo',
        TUF_TIMESTAMP_MAX_REPOSITORIES: '1',
      },
      {
        TUF_TIMESTAMP_ENABLED: 'true',
        TUF_TIMESTAMP_REPOSITORIES: 'signet-demo',
        TUF_TIMESTAMP_MIN_REMAINING_SECONDS: '-1',
      },
      {
        TUF_TIMESTAMP_ENABLED: 'true',
        TUF_TIMESTAMP_REPOSITORIES: 'signet-demo',
        TUF_TIMESTAMP_MIN_REMAINING_SECONDS: '999999999',
      },
    ]) {
      expect(() => parseTufTimestampSchedulerConfig(invalid)).toThrow();
    }
    await expect(
      runScheduledTufTimestampRenewal({
        ...env,
        TUF_TIMESTAMP_ENABLED: 'true',
        TUF_TIMESTAMP_REPOSITORIES: 'signet-demo',
        TUF_ENABLED: 'false',
      } as never),
    ).rejects.toThrow(/requires TUF_ENABLED=true/);
  });
});
