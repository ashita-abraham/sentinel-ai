import { describe, expect, it } from 'vitest';

import {
  RAW_REPORTS,
  RAW_SAMPLES,
  RAW_SECURE_SCAN,
  RAW_SECURITY_CASES,
  RAW_VULNERABLE_SCAN,
} from '../test/fixtures';
import {
  parseErrorBody,
  parseSamples,
  parseScanResult,
  parseSecurityCases,
  parseVerificationReport,
} from './parse';
import { ApiError } from './types';

function clone<T>(value: T): T {
  return structuredClone(value);
}

type Mutable = Record<string, unknown> & {
  findings: Record<string, unknown>[];
};

function vulnerable(): Mutable {
  return clone(RAW_VULNERABLE_SCAN) as Mutable;
}

describe('parseSamples', () => {
  it('accepts the real /api/samples payload', () => {
    const samples = parseSamples(RAW_SAMPLES);
    expect(samples.map((s) => s.id)).toEqual(['notes-app-vulnerable', 'notes-app-secure']);
  });

  it.each([null, {}, { samples: [{ id: 'x' }] }, { samples: 'nope' }])(
    'rejects malformed payload %#',
    (body) => {
      expect(() => parseSamples(body)).toThrow(ApiError);
    },
  );
});

describe('parseScanResult', () => {
  it('accepts real scans and converts to camelCase', () => {
    const result = parseScanResult(RAW_VULNERABLE_SCAN);
    expect(result.totalFindings).toBe(2);
    expect(result.findings[0]?.location.startLine).toBeGreaterThan(0);
    expect(result.findings[0]?.category.cweId).toBe(89);
    expect(parseScanResult(RAW_SECURE_SCAN).findings).toEqual([]);
  });

  it('drops unknown fields', () => {
    const body = vulnerable();
    body.injected = '<script>';
    expect(parseScanResult(body)).not.toHaveProperty('injected');
  });

  it('rejects a total that disagrees with the findings list', () => {
    const body = vulnerable();
    body.total_findings = 5;
    expect(() => parseScanResult(body)).toThrow(/total_findings/);
  });

  it('rejects unknown severities', () => {
    const body = vulnerable();
    body.findings[0] = { ...body.findings[0], severity: 'critical' };
    expect(() => parseScanResult(body)).toThrow(ApiError);
  });

  it('refuses non-http links so payloads cannot inject javascript: URLs', () => {
    const body = vulnerable();
    const finding = body.findings[0] as { rule: Record<string, unknown> };
    finding.rule.docs_url = 'javascript:alert(1)';
    expect(() => parseScanResult(body)).toThrow(/http\(s\) URL/);
  });

  it('rejects a finding that claims verified exploitability', () => {
    const body = vulnerable();
    body.findings[0] = { ...body.findings[0], exploitability: 'confirmed' };
    expect(() => parseScanResult(body)).toThrow(ApiError);
  });

  it('rejects failed or missing status', () => {
    const body = vulnerable();
    body.status = 'failed';
    expect(() => parseScanResult(body)).toThrow(ApiError);
  });
});

describe('parseErrorBody', () => {
  it('reads API error objects', () => {
    expect(
      parseErrorBody({ error: { code: 'scanner_timeout', message: 'slow', scan_id: null } }),
    ).toEqual({ code: 'scanner_timeout', message: 'slow' });
  });

  it.each([null, {}, { detail: [] }, { error: { code: 1 } }])('ignores %#', (body) => {
    expect(parseErrorBody(body)).toBeNull();
  });
});

type RawReport = Record<string, unknown> & {
  baseline: { checks: Record<string, unknown>[]; total: number; status: string };
  security: { checks: Record<string, unknown>[]; total: number; status: string };
  case: Record<string, unknown>;
  environment: Record<string, unknown>;
};

function rawReport(candidateId = 'sqli-001-parameterized'): RawReport {
  return clone(RAW_REPORTS[candidateId]) as RawReport;
}

describe('parseScanResult verification links', () => {
  it('reads the security case each finding belongs to', () => {
    const result = parseScanResult(RAW_VULNERABLE_SCAN);
    expect(result.findings.map((f) => f.verificationCaseId)).toEqual(['sqli-001', 'sqli-002']);
  });

  it('rejects a non-string case id', () => {
    const body = vulnerable();
    body.findings[0] = { ...body.findings[0], verification_case_id: 42 };
    expect(() => parseScanResult(body)).toThrow(ApiError);
  });
});

describe('parseSecurityCases', () => {
  it('accepts the real /api/security-cases payload', () => {
    const cases = parseSecurityCases(RAW_SECURITY_CASES);
    expect(cases.map((c) => c.id)).toEqual(['sqli-001', 'sqli-002']);
    expect(cases[0]?.candidates).toHaveLength(3);
    expect(cases[0]?.candidates[0]?.diff).toContain('+++ b/notes_app/store.py');
  });

  it.each([null, {}, { cases: [{ id: 'x' }] }])('rejects malformed payload %#', (body) => {
    expect(() => parseSecurityCases(body)).toThrow(ApiError);
  });

  it('refuses non-http CWE links', () => {
    const body = clone(RAW_SECURITY_CASES) as { cases: Record<string, unknown>[] };
    body.cases[0] = { ...body.cases[0], cwe_url: 'javascript:alert(1)' };
    expect(() => parseSecurityCases(body)).toThrow(/http\(s\) URL/);
  });
});

describe('parseVerificationReport', () => {
  it.each(Object.keys(RAW_REPORTS))('accepts the real report for %s', (candidateId) => {
    const report = parseVerificationReport(RAW_REPORTS[candidateId]);
    expect(report.candidate.id).toBe(candidateId);
    expect(report.baseline.status).toBe('passed');
    expect(report.environment.isolation).toBe('child_process');
  });

  it('converts to camelCase and keeps evidence', () => {
    const report = parseVerificationReport(rawReport());
    expect(report.verdict).toBe('VERIFIED');
    expect(report.security.checks[0]?.payload).toBe("' OR 1=1 --");
    expect(report.staticAnalysis.originalFindings[0]?.ruleId).toBe('B608');
    expect(report.environment.workspaceRemoved).toBe(true);
  });

  it('rejects unknown verdicts', () => {
    const body = rawReport();
    body.verdict = 'PROBABLY_FINE';
    expect(() => parseVerificationReport(body)).toThrow(ApiError);
  });

  it('rejects a VERIFIED verdict whose evidence did not pass', () => {
    const body = rawReport();
    body.security.status = 'failed';
    expect(() => parseVerificationReport(body)).toThrow(/VERIFIED without passing evidence/);
  });

  it('rejects a check whose as_expected flag contradicts its outcome', () => {
    const body = rawReport();
    body.security.checks[0] = { ...body.security.checks[0], outcome: 'violated' };
    expect(() => parseVerificationReport(body)).toThrow(/as_expected/);
  });

  it('rejects a stage total that disagrees with its checks', () => {
    const body = rawReport();
    body.baseline.total = 99;
    expect(() => parseVerificationReport(body)).toThrow(/total/);
  });

  it('rejects a report that claims a different kind of isolation', () => {
    const body = rawReport();
    body.environment.isolation = 'sandbox';
    expect(() => parseVerificationReport(body)).toThrow(/isolation/);
  });

  it.each(['verdict', 'baseline', 'static_analysis', 'limitations', 'case'])(
    'rejects a report missing %s',
    (key) => {
      const body = rawReport();
      // eslint-disable-next-line @typescript-eslint/no-dynamic-delete
      delete body[key];
      expect(() => parseVerificationReport(body)).toThrow(ApiError);
    },
  );
});
