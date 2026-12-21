import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type ReviewsAction = 'pending';

export type ReviewsCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunReviewsOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const REVIEWS_USAGE = {
  pending: 'registry-operator reviews pending',
} as const;

export async function runReviewsCommand(
  env: Env,
  action: ReviewsAction,
  args: ReviewsCliArgs,
  options: RunReviewsOptions = {},
): Promise<Record<string, unknown>> {
  void action;
  void args;
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const result = await api.listPendingReviews();
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
