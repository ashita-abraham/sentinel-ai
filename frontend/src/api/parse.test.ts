import { describe, expect, it } from 'vitest';

import { RAW_SAMPLES, RAW_SECURE_SCAN, RAW_VULNERABLE_SCAN } from '../test/fixtures';
import { parseErrorBody, parseSamples, parseScanResult } from './parse';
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
