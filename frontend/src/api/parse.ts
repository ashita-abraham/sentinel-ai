/**
 * Runtime validation of API responses.
 *
 * A TypeScript type on a `fetch` result is an assumption, not a check (ADR
 * 0003). These small readers walk the JSON, throw `ApiError` on anything
 * unexpected, copy only known fields, and convert snake_case to camelCase.
 */
import {
  ApiError,
  type CodeLine,
  type Confidence,
  type Finding,
  type HealthStatus,
  type SampleApp,
  type ScanResult,
  type Severity,
  type Variant,
} from './types';

type Json = Record<string, unknown>;

class ShapeError extends Error {}

function obj(value: unknown, at: string): Json {
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) return value as Json;
  throw new ShapeError(`${at}: expected object`);
}

function str(o: Json, key: string, at: string): string {
  const v = o[key];
  if (typeof v === 'string') return v;
  throw new ShapeError(`${at}.${key}: expected string`);
}

function int(o: Json, key: string, at: string, min = 0): number {
  const v = o[key];
  if (typeof v === 'number' && Number.isInteger(v) && v >= min) return v;
  throw new ShapeError(`${at}.${key}: expected integer >= ${String(min)}`);
}

function nullable<T>(o: Json, key: string, read: (o: Json, k: string) => T): T | null {
  return o[key] === null || o[key] === undefined ? null : read(o, key);
}

function oneOf<T extends string>(o: Json, key: string, allowed: readonly T[], at: string): T {
  const v = o[key];
  if (typeof v === 'string' && (allowed as readonly string[]).includes(v)) return v as T;
  throw new ShapeError(`${at}.${key}: unexpected value`);
}

function arr<T>(o: Json, key: string, at: string, item: (v: unknown, at: string) => T): T[] {
  const v = o[key];
  if (!Array.isArray(v)) throw new ShapeError(`${at}.${key}: expected array`);
  return v.map((entry, i) => item(entry, `${at}.${key}[${String(i)}]`));
}

function strings(o: Json, key: string, at: string): string[] {
  return arr(o, key, at, (v, p) => {
    if (typeof v === 'string') return v;
    throw new ShapeError(`${p}: expected string`);
  });
}

/** Only http(s) links are rendered, so a bad payload cannot inject `javascript:` URLs. */
function url(o: Json, key: string, at: string): string {
  const v = str(o, key, at);
  if (/^https?:\/\//i.test(v)) return v;
  throw new ShapeError(`${at}.${key}: expected http(s) URL`);
}

const SEVERITIES = ['high', 'medium', 'low'] as const satisfies readonly Severity[];
const CONFIDENCES = ['high', 'medium', 'low'] as const satisfies readonly Confidence[];
const VARIANTS = ['vulnerable', 'secure'] as const satisfies readonly Variant[];

function guard<T>(what: string, read: () => T): T {
  try {
    return read();
  } catch (error) {
    if (error instanceof ShapeError) {
      throw new ApiError(`Unexpected response from ${what} (${error.message})`);
    }
    throw error;
  }
}

export function parseHealth(body: unknown): HealthStatus {
  const o = typeof body === 'object' && body !== null ? (body as Json) : null;
  if (
    o?.status === 'ok' &&
    o.service === 'sentinel-api' &&
    typeof o.version === 'string' &&
    typeof o.environment === 'string'
  ) {
    return {
      status: 'ok',
      service: 'sentinel-api',
      version: o.version,
      environment: o.environment,
    };
  }
  throw new ApiError('Unexpected response from /api/health');
}

function readSample(value: unknown, at: string): SampleApp {
  const o = obj(value, at);
  if (o.language !== 'python') throw new ShapeError(`${at}.language: unexpected value`);
  return {
    id: str(o, 'id', at),
    name: str(o, 'name', at),
    app: str(o, 'app', at),
    variant: oneOf(o, 'variant', VARIANTS, at),
    language: 'python',
    description: str(o, 'description', at),
  };
}

export function parseSamples(body: unknown): SampleApp[] {
  return guard('/api/samples', () => arr(obj(body, 'body'), 'samples', 'body', readSample));
}

function readCodeLine(value: unknown, at: string): CodeLine {
  const o = obj(value, at);
  if (typeof o.flagged !== 'boolean') throw new ShapeError(`${at}.flagged: expected boolean`);
  return { number: int(o, 'number', at, 1), text: str(o, 'text', at), flagged: o.flagged };
}

function readFinding(value: unknown, at: string): Finding {
  const o = obj(value, at);
  const category = obj(o.category, `${at}.category`);
  const rule = obj(o.rule, `${at}.rule`);
  const location = obj(o.location, `${at}.location`);
  const remediation = obj(o.remediation, `${at}.remediation`);
  if (o.exploitability !== 'not_assessed') {
    throw new ShapeError(`${at}.exploitability: unexpected value`);
  }
  return {
    id: str(o, 'id', at),
    category: {
      id: str(category, 'id', 'category'),
      name: str(category, 'name', 'category'),
      cweId: nullable(category, 'cwe_id', (c, k) => int(c, k, 'category', 1)),
      cweUrl: nullable(category, 'cwe_url', (c, k) => url(c, k, 'category')),
    },
    severity: oneOf(o, 'severity', SEVERITIES, at),
    confidence: nullable(o, 'confidence', (c, k) => oneOf(c, k, CONFIDENCES, at)),
    rule: {
      scanner: str(rule, 'scanner', 'rule'),
      ruleId: str(rule, 'rule_id', 'rule'),
      ruleName: str(rule, 'rule_name', 'rule'),
      docsUrl: nullable(rule, 'docs_url', (c, k) => url(c, k, 'rule')),
    },
    location: {
      file: str(location, 'file', 'location'),
      startLine: int(location, 'start_line', 'location', 1),
      endLine: int(location, 'end_line', 'location', 1),
      column: nullable(location, 'column', (c, k) => int(c, k, 'location', 1)),
    },
    scannerMessage: str(o, 'scanner_message', at),
    evidence: arr(o, 'evidence', at, readCodeLine),
    explanation: str(o, 'explanation', at),
    remediation: {
      summary: str(remediation, 'summary', 'remediation'),
      steps: strings(remediation, 'steps', 'remediation'),
      references: arr(remediation, 'references', 'remediation', (v, p) => {
        const r = obj(v, p);
        return { title: str(r, 'title', p), url: url(r, 'url', p) };
      }),
    },
    exploitability: 'not_assessed',
  };
}

export function parseScanResult(body: unknown): ScanResult {
  return guard('/api/scans', () => {
    const o = obj(body, 'body');
    if (o.status !== 'completed') throw new ShapeError('body.status: unexpected value');
    const scanner = obj(o.scanner, 'scanner');
    const counts = obj(o.severity_counts, 'severity_counts');
    const findings = arr(o, 'findings', 'body', readFinding);
    const totalFindings = int(o, 'total_findings', 'body');
    if (totalFindings !== findings.length) {
      throw new ShapeError('body.total_findings: does not match findings');
    }
    return {
      scanId: str(o, 'scan_id', 'body'),
      status: 'completed',
      sample: readSample(o.sample, 'sample'),
      scanner: {
        name: str(scanner, 'name', 'scanner'),
        version: str(scanner, 'version', 'scanner'),
        rules: strings(scanner, 'rules', 'scanner'),
      },
      startedAt: str(o, 'started_at', 'body'),
      completedAt: str(o, 'completed_at', 'body'),
      durationMs: int(o, 'duration_ms', 'body'),
      filesScanned: int(o, 'files_scanned', 'body'),
      totalFindings,
      severityCounts: {
        high: int(counts, 'high', 'severity_counts'),
        medium: int(counts, 'medium', 'severity_counts'),
        low: int(counts, 'low', 'severity_counts'),
      },
      findings,
      warnings: strings(o, 'warnings', 'body'),
    };
  });
}

/** Reads `{"error": {"code", "message"}}` bodies from failed scans, if present. */
export function parseErrorBody(body: unknown): { code: string; message: string } | null {
  if (typeof body !== 'object' || body === null) return null;
  const error = (body as Json).error;
  if (typeof error !== 'object' || error === null) return null;
  const { code, message } = error as Json;
  return typeof code === 'string' && typeof message === 'string' ? { code, message } : null;
}
