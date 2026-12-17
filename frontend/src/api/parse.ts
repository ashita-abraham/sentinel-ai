/**
 * Runtime validation of API responses.
 *
 * A TypeScript type on a `fetch` result is an assumption, not a check (ADR
 * 0003). These small readers walk the JSON, throw `ApiError` on anything
 * unexpected, copy only known fields, and convert snake_case to camelCase.
 */
import {
  ApiError,
  type CandidateDetail,
  type CandidatePatch,
  type CheckOutcome,
  type CheckResult,
  type CodeLine,
  type Confidence,
  type Finding,
  type HealthStatus,
  type SampleApp,
  type ScanResult,
  type SecurityCase,
  type SecurityCaseDetail,
  type Severity,
  type Stage,
  type StageStatus,
  type StaticAnalysis,
  type StaticFinding,
  type StaticStatus,
  type Variant,
  type Verdict,
  type VerificationReport,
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
    verificationCaseId: nullable(o, 'verification_case_id', (c, k) => str(c, k, at)),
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

// --- Security cases and verification reports ---------------------------------

function bool(o: Json, key: string, at: string): boolean {
  const v = o[key];
  if (typeof v === 'boolean') return v;
  throw new ShapeError(`${at}.${key}: expected boolean`);
}

function num(o: Json, key: string, at: string): number {
  const v = o[key];
  if (typeof v === 'number' && Number.isFinite(v) && v >= 0) return v;
  throw new ShapeError(`${at}.${key}: expected non-negative number`);
}

const VERDICTS = [
  'VERIFIED',
  'REJECTED',
  'REGRESSION',
  'INCONCLUSIVE',
  'ERROR',
] as const satisfies readonly Verdict[];
const OUTCOMES = [
  'held',
  'violated',
  'error',
  'timeout',
  'not_run',
] as const satisfies readonly CheckOutcome[];
const STAGE_STATUSES = [
  'passed',
  'failed',
  'incomplete',
  'not_run',
] as const satisfies readonly StageStatus[];
const STATIC_STATUSES = [
  'passed',
  'failed',
  'error',
  'not_run',
] as const satisfies readonly StaticStatus[];

function readCandidate(o: Json, at: string): CandidatePatch {
  if (o.origin !== 'bundled_reference') throw new ShapeError(`${at}.origin: unexpected value`);
  return {
    id: str(o, 'id', at),
    name: str(o, 'name', at),
    description: str(o, 'description', at),
    origin: 'bundled_reference',
  };
}

function readCase(o: Json, at: string): SecurityCase {
  return {
    id: str(o, 'id', at),
    app: str(o, 'app', at),
    title: str(o, 'title', at),
    summary: str(o, 'summary', at),
    cweId: int(o, 'cwe_id', at, 1),
    cweUrl: url(o, 'cwe_url', at),
    ruleId: str(o, 'rule_id', at),
    file: str(o, 'file', at),
    function: str(o, 'function', at),
  };
}

export function parseSecurityCases(body: unknown): SecurityCaseDetail[] {
  return guard('/api/security-cases', () =>
    arr(obj(body, 'body'), 'cases', 'body', (value, at): SecurityCaseDetail => {
      const o = obj(value, at);
      return {
        ...readCase(o, at),
        sampleId: str(o, 'sample_id', at),
        candidates: arr(o, 'candidates', at, (c, p): CandidateDetail => {
          const co = obj(c, p);
          return { ...readCandidate(co, p), diff: str(co, 'diff', p) };
        }),
      };
    }),
  );
}

function readCheck(value: unknown, at: string): CheckResult {
  const o = obj(value, at);
  const outcome = oneOf(o, 'outcome', OUTCOMES, at);
  const expected = oneOf(o, 'expected', ['held', 'violated'] as const, at);
  const asExpected = bool(o, 'as_expected', at);
  // The flag is derived data: refuse a report where it contradicts the outcome.
  if (asExpected !== (outcome === expected)) {
    throw new ShapeError(`${at}.as_expected: inconsistent with outcome`);
  }
  return {
    checkId: str(o, 'check_id', at),
    name: str(o, 'name', at),
    description: str(o, 'description', at),
    kind: oneOf(o, 'kind', ['exploit', 'functional'] as const, at),
    target: oneOf(o, 'target', ['original', 'candidate'] as const, at),
    payload: nullable(o, 'payload', (c, k) => str(c, k, at)),
    expected,
    outcome,
    asExpected,
    observation: str(o, 'observation', at),
    error: nullable(o, 'error', (c, k) => str(c, k, at)),
    durationMs: nullable(o, 'duration_ms', (c, k) => int(c, k, at)),
  };
}

function readStage(value: unknown, at: string): Stage {
  const o = obj(value, at);
  const checks = arr(o, 'checks', at, readCheck);
  const total = int(o, 'total', at);
  if (total !== checks.length) throw new ShapeError(`${at}.total: does not match checks`);
  return {
    status: oneOf(o, 'status', STAGE_STATUSES, at),
    summary: str(o, 'summary', at),
    total,
    asExpected: int(o, 'as_expected', at),
    unexpected: int(o, 'unexpected', at),
    incomplete: int(o, 'incomplete', at),
    checks,
  };
}

function readStaticFinding(value: unknown, at: string): StaticFinding {
  const o = obj(value, at);
  return {
    findingId: str(o, 'finding_id', at),
    ruleId: str(o, 'rule_id', at),
    file: str(o, 'file', at),
    startLine: int(o, 'start_line', at, 1),
    endLine: int(o, 'end_line', at, 1),
    function: nullable(o, 'function', (c, k) => str(c, k, at)),
    code: str(o, 'code', at),
  };
}

function readStatic(value: unknown, at: string): StaticAnalysis {
  const o = obj(value, at);
  const scanner =
    o.scanner === null
      ? null
      : (() => {
          const s = obj(o.scanner, `${at}.scanner`);
          return {
            name: str(s, 'name', at),
            version: str(s, 'version', at),
            rules: strings(s, 'rules', at),
          };
        })();
  return {
    status: oneOf(o, 'status', STATIC_STATUSES, at),
    summary: str(o, 'summary', at),
    scanner,
    originalFindings: arr(o, 'original_findings', at, readStaticFinding),
    remainingFindings: arr(o, 'remaining_findings', at, readStaticFinding),
    introducedFindings: arr(o, 'introduced_findings', at, readStaticFinding),
    unrelatedFindings: int(o, 'unrelated_findings', at),
  };
}

/** The verdict must be consistent with the evidence it claims to summarise. */
function checkConsistency(report: VerificationReport): void {
  if (report.verdict !== 'VERIFIED') return;
  const stagesPassed = [report.baseline, report.security, report.regression].every(
    (stage) => stage.status === 'passed' && stage.total > 0,
  );
  if (!stagesPassed || report.staticAnalysis.status !== 'passed') {
    throw new ShapeError('body.verdict: VERIFIED without passing evidence');
  }
}

export function parseVerificationReport(body: unknown): VerificationReport {
  return guard('/api/verifications', () => {
    const o = obj(body, 'body');
    if (o.status !== 'completed') throw new ShapeError('body.status: unexpected value');
    const env = obj(o.environment, 'environment');
    if (env.isolation !== 'child_process') {
      throw new ShapeError('environment.isolation: unexpected value');
    }
    const finding =
      o.finding === null
        ? null
        : (() => {
            const f = obj(o.finding, 'finding');
            return {
              findingId: str(f, 'finding_id', 'finding'),
              ruleId: str(f, 'rule_id', 'finding'),
              file: str(f, 'file', 'finding'),
              startLine: int(f, 'start_line', 'finding', 1),
              endLine: int(f, 'end_line', 'finding', 1),
              function: nullable(f, 'function', (c, k) => str(c, k, 'finding')),
            };
          })();
    const report: VerificationReport = {
      verificationId: str(o, 'verification_id', 'body'),
      sample: readSample(o.sample, 'sample'),
      case: readCase(obj(o.case, 'case'), 'case'),
      candidate: readCandidate(obj(o.candidate, 'candidate'), 'candidate'),
      finding,
      startedAt: str(o, 'started_at', 'body'),
      completedAt: str(o, 'completed_at', 'body'),
      durationMs: int(o, 'duration_ms', 'body'),
      verdict: oneOf(o, 'verdict', VERDICTS, 'body'),
      verdictSummary: str(o, 'verdict_summary', 'body'),
      reasons: strings(o, 'reasons', 'body'),
      baseline: readStage(o.baseline, 'baseline'),
      security: readStage(o.security, 'security'),
      regression: readStage(o.regression, 'regression'),
      staticAnalysis: readStatic(o.static_analysis, 'static_analysis'),
      errors: strings(o, 'errors', 'body'),
      limitations: strings(o, 'limitations', 'body'),
      environment: {
        isolation: 'child_process',
        pythonVersion: nullable(env, 'python_version', (c, k) => str(c, k, 'environment')),
        runTimeoutSeconds: num(env, 'run_timeout_seconds', 'environment'),
        checkTimeoutSeconds: num(env, 'check_timeout_seconds', 'environment'),
        resourceLimits: strings(env, 'resource_limits', 'environment'),
        unavailableLimits: strings(env, 'unavailable_limits', 'environment'),
        guards: strings(env, 'guards', 'environment'),
        workspaceRemoved: bool(env, 'workspace_removed', 'environment'),
      },
    };
    checkConsistency(report);
    return report;
  });
}
