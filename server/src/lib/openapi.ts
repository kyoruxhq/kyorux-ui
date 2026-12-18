import { createHash } from 'node:crypto';

const methods = ['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'];
const parameter = /^\{[a-zA-Z0-9_.-]+\}$/;
const literal = /^[a-zA-Z0-9._~!$&'()+,;=:@-]+$/;

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function slug(value: string) {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);
}

export interface OpenApiOperation {
  key: string;
  method: string;
  path: string;
  matcher: string | null;
  priority: number;
  message?: string;
}

const wildcard = '[^#?/]+';

function escapeLiteral(segment: string) {
  return segment.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function matcherSegments(matcher: string) {
  if (!matcher.startsWith('~/') || !matcher.endsWith('$')) return null;
  const segments = matcher.slice(2, -1).replaceAll(wildcard, '\0').split('/');
  return segments.every((segment, index) => {
    if (segment === '\0') return true;
    const value = segment.replace(/\\(.)/g, '$1');
    return (value === '' ? index === segments.length - 1 : literal.test(value))
      && segment === escapeLiteral(value);
  }) ? segments : null;
}

export function compareMatchers(left: string, right: string) {
  if (left === right) return 'same';
  const a = matcherSegments(left);
  const b = matcherSegments(right);
  if (!a || !b) return 'unknown';
  if (a.length !== b.length) return 'disjoint';
  let narrower = false;
  let broader = false;
  for (const [index, segment] of a.entries()) {
    const other = b[index]!;
    if (segment === other) continue;
    if (segment === '' || other === '') return 'disjoint';
    if (segment === '\0') broader = true;
    else if (other === '\0') narrower = true;
    else return 'disjoint';
  }
  if (narrower && broader) return 'ambiguous';
  if (narrower) return 'narrower';
  if (broader) return 'broader';
  return 'same';
}

export function parseOpenApi(document: unknown) {
  if (!record(document) || typeof document.openapi !== 'string'
    || !/^3\.\d+\.\d+(?:[-+][\w.+-]+)?$/.test(document.openapi) || !record(document.paths)) {
    throw new Error('Expected an OpenAPI 3 JSON document with paths.');
  }

  const paths = Object.entries(document.paths);
  if (paths.length > 1500) throw new Error('The document has more than 1,500 path entries.');
  const warnings: string[] = [];
  const operations: OpenApiOperation[] = [];
  const templates = new Map<string, { operation: OpenApiOperation; segments: string[] }[]>();

  for (const [path, item] of paths) {
    if (path.startsWith('x-')) continue;
    if (!record(item) || '$ref' in item) {
      warnings.push(`Skipped ${path.slice(0, 180)}. Path Item references and malformed Path Items are unsupported.`);
      continue;
    }

    const segments = path.slice(1).split('/');
    const hasParameters = segments.some((segment) => parameter.test(segment));
    const validPath = path.startsWith('/') && path.length <= 512
      && segments.every((segment, index) => (segment === '' && index === segments.length - 1)
        || parameter.test(segment) || (literal.test(segment) && segment !== '.' && segment !== '..'));
    const escaped = segments.map((segment) => parameter.test(segment) ? wildcard : escapeLiteral(segment));
    const matcher = `~/${escaped.join('/')}$`;

    for (const method of methods) {
      if (!(method in item)) continue;
      const definition = item[method];
      let message: string | undefined;
      if (method === 'trace') message = 'Kyorux does not proxy TRACE requests.';
      else if (!validPath) message = 'Unsupported path syntax. Use literal segments or whole-segment parameters.';
      else if (!record(definition)) message = 'Invalid operation.';

      const operation: OpenApiOperation = {
        key: `${method.toUpperCase()} ${path}`,
        method: method.toUpperCase(),
        path,
        matcher: message ? null : matcher,
        priority: hasParameters ? 100 : 200,
        ...(message ? { message } : {}),
      };
      operations.push(operation);
      if (message || !hasParameters) continue;

      const groupKey = `${method}:${segments.length}`;
      const peers = templates.get(groupKey) ?? [];
      for (const peer of peers) {
        if (segments.every((part, index) => {
          const other = peer.segments[index]!;
          return part === other || (part !== '' && other !== ''
            && (parameter.test(part) || parameter.test(other)));
        })) {
          operation.matcher = null;
          operation.message = 'Ambiguous path template for this method.';
          peer.operation.matcher = null;
          peer.operation.message = operation.message;
        }
      }
      peers.push({ operation, segments });
      templates.set(groupKey, peers);
    }
  }

  const title = record(document.info) && typeof document.info.title === 'string'
    ? document.info.title : '';
  const servers = Array.isArray(document.servers) ? document.servers : [];
  const first = servers[0];
  const serverUrl = record(first) && typeof first.url === 'string' ? first.url : null;
  if (servers.length > 1) warnings.push('The document lists multiple servers. Confirm one destination for this import.');
  const hasPathOrOperationField = (field: string) => paths.some(([, item]) => record(item)
    && (field in item || methods.some((method) => {
      const operation = item[method];
      return record(operation) && field in operation;
    })));
  if (hasPathOrOperationField('servers')) {
    warnings.push('Path and operation server overrides are not applied. All selected routes use the confirmed Service.');
  }
  if ('security' in document || hasPathOrOperationField('security')) {
    warnings.push('OpenAPI security policies are not imported. Configure authentication and authorization on the gateway.');
  }
  return { suggestedName: slug(title) || 'openapi-service', serverUrl, operations, warnings };
}

export function parseUpstream(value: string) {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error('Enter an absolute HTTP or HTTPS upstream URL.');
  }
  if ((url.protocol !== 'http:' && url.protocol !== 'https:') || url.username || url.password
    || /[?#]/.test(value) || !/^https?:\/\//i.test(value)) {
    throw new Error('Use an HTTP or HTTPS upstream URL without credentials, query, or fragment.');
  }
  if (url.port === '0' || /[{}]/.test(value)) {
    throw new Error('Use a concrete upstream URL with a valid port and no server variables.');
  }
  const protocol = url.protocol === 'https:' ? 'https' as const : 'http' as const;
  return {
    protocol,
    host: url.hostname.replace(/^\[|\]$/g, ''),
    port: url.port ? Number(url.port) : protocol === 'https' ? 443 : 80,
    path: url.pathname,
  };
}

export function importedRoute(serviceName: string, operation: OpenApiOperation) {
  if (operation.matcher === null) throw new Error('Cannot create an unsupported operation.');
  const hash = createHash('sha256')
    .update(JSON.stringify([serviceName, operation.method, operation.matcher])).digest('hex').slice(0, 24);
  return {
    name: `${slug(serviceName) || 'openapi'}-${operation.method.toLowerCase()}-${hash}`,
    methods: [operation.method],
    paths: [operation.matcher],
    regex_priority: operation.priority,
    strip_path: false,
    path_handling: 'v0',
  };
}

export function upstreamPath(base: string, path: string) {
  return path === '/' ? base : base.replace(/\/$/, '') + path;
}
