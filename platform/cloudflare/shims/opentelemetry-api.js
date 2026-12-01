// Workers shim for `@opentelemetry/api`.
//
// The package's ESM build uses bundler-style extensionless relative imports
// (`./baggage/utils`) that workerd's strict loader cannot resolve when the
// module is not bundled through a bundler. On this target no tracer provider
// is registered (the Node `instrumentation.ts` module is not part of the
// Worker entry), so the real API's span lookups return undefined here anyway
// — that is exactly the semantics implemented below.
//
// Consumers in the read-plane graph: the request logger
// (`trace.getActiveSpan()`) and prom-client's default metrics
// (`trace.getSpan(context.active())`, both skipped when the span is
// undefined). Workers-native OTLP export is a follow-up.
//
// Plain JS on purpose: see shims/readable-stream.js.
export const context = {
  active: () => ({}),
  with: (_ctx, fn) => fn(),
  bind: (_ctx, target) => target,
};

export const trace = {
  getActiveSpan: () => undefined,
  getSpan: () => undefined,
  getTracer: () => ({
    startSpan: () => ({
      end: () => {},
      setAttribute: () => {},
      setAttributes: () => {},
      setStatus: () => {},
      recordException: () => {},
      spanContext: () => ({ traceId: '', spanId: '', traceFlags: 0 }),
    }),
  }),
};

export default { context, trace };
