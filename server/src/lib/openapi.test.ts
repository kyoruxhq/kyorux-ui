import { describe, expect, it } from 'vitest';
import { compareMatchers, importedRoute, parseOpenApi, parseUpstream, upstreamPath } from './openapi.js';

describe('OpenAPI route conversion', () => {
  it('maps HTTP operations and preserves literal priority and the backend base path', () => {
    const plan = parseOpenApi({
      openapi: '3.1.0',
      info: { title: 'Order Service' },
      servers: [{ url: '/v1' }],
      paths: {
        '/orders/current.json': { get: {}, post: {} },
        '/orders/{id}': { get: {}, parameters: [] },
      },
    });
    expect(plan.suggestedName).toBe('order-service');
    expect(plan.serverUrl).toBe('/v1');
    expect(plan.operations.map(({ method, matcher, priority }) => [method, matcher, priority])).toEqual([
      ['GET', '~/orders/current\\.json$', 200],
      ['POST', '~/orders/current\\.json$', 200],
      ['GET', '~/orders/[^#?/]+$', 100],
    ]);
    const upstream = parseUpstream('https://orders.example.test:8443/backend/v1/');
    expect(upstream).toEqual({ protocol: 'https', host: 'orders.example.test', port: 8443, path: '/backend/v1/' });
    expect(upstreamPath(upstream.path, '/orders/{id}')).toBe('/backend/v1/orders/{id}');
    expect(upstreamPath(upstream.path, '/')).toBe('/backend/v1/');
    expect(importedRoute('orders', plan.operations[2]!)).toMatchObject({
      methods: ['GET'], paths: ['~/orders/[^#?/]+$'], strip_path: false, path_handling: 'v0',
    });
  });

  it('compares generated routes without executing gateway regular expressions', () => {
    expect(compareMatchers('~/items/current\\.json$', '~/items/[^#?/]+$')).toBe('narrower');
    expect(compareMatchers('~/items/[^#?/]+$', '~/other/current$')).toBe('disjoint');
    expect(compareMatchers('~/[^#?/]+/current$', '~/items/[^#?/]+$')).toBe('ambiguous');
    expect(compareMatchers('~/items/(.+)$', '~/items/[^#?/]+$')).toBe('unknown');
  });

  it('flags ambiguous operations and never dereferences Path Items', () => {
    const plan = parseOpenApi({
      openapi: '3.0.4',
      paths: {
        '/{entity}/me': { get: {}, post: {} },
        '/books/{id}': { get: {} },
        '/other': { $ref: 'https://remote.example.test/path.json' },
        '/trace': { trace: {} },
      },
    });
    expect(plan.operations.filter((op) => op.matcher === null).map((op) => op.method)).toEqual(['GET', 'GET', 'TRACE']);
    expect(plan.warnings).toHaveLength(1);
    expect(() => parseOpenApi({ swagger: '2.0', paths: {} })).toThrow(/OpenAPI 3/);
    expect(() => parseUpstream('https://user:secret@orders.example.test')).toThrow();
    expect(() => parseUpstream('http://orders.example.test:0')).toThrow();
    expect(() => parseUpstream('https://{region}.example.test')).toThrow();
  });
});
