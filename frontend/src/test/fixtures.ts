/**
 * API payloads recorded from real local runs (`python -m sentinel_api.scanning`
 * and `python -m sentinel_api.verification`), so frontend tests exercise the
 * exact JSON the backend produces. Tests that need an outcome the bundled
 * candidates cannot produce (INCONCLUSIVE, ERROR) derive it from a recorded
 * report and say so.
 */
import {
  parseSamples,
  parseScanResult,
  parseSecurityCases,
  parseVerificationReport,
} from '../api/parse';
import type {
  ApiClient,
  SampleApp,
  ScanResult,
  SecurityCaseDetail,
  VerificationReport,
} from '../api/types';
import samplesJson from './fixtures/samples.json';
import secureJson from './fixtures/scan-notes-app-secure.json';
import vulnerableJson from './fixtures/scan-notes-app-vulnerable.json';
import casesJson from './fixtures/security-cases.json';
import exactMatchJson from './fixtures/verification-sqli-001-exact-match.json';
import parameterizedJson from './fixtures/verification-sqli-001-parameterized.json';
import templateReplaceJson from './fixtures/verification-sqli-001-template-replace.json';
import intParameterizedJson from './fixtures/verification-sqli-002-int-parameterized.json';
import quotedIdJson from './fixtures/verification-sqli-002-quoted-id.json';
import swappedParamsJson from './fixtures/verification-sqli-002-swapped-params.json';

export const RAW_SAMPLES: unknown = samplesJson;
export const RAW_VULNERABLE_SCAN: unknown = vulnerableJson;
export const RAW_SECURE_SCAN: unknown = secureJson;
export const RAW_SECURITY_CASES: unknown = casesJson;

export const RAW_REPORTS: Record<string, unknown> = {
  'sqli-001-parameterized': parameterizedJson,
  'sqli-001-template-replace': templateReplaceJson,
  'sqli-001-exact-match': exactMatchJson,
  'sqli-002-int-parameterized': intParameterizedJson,
  'sqli-002-quoted-id': quotedIdJson,
  'sqli-002-swapped-params': swappedParamsJson,
};

export const SAMPLES: SampleApp[] = parseSamples(samplesJson);
export const VULNERABLE_SCAN: ScanResult = parseScanResult(vulnerableJson);
export const SECURE_SCAN: ScanResult = parseScanResult(secureJson);
export const SECURITY_CASES: SecurityCaseDetail[] = parseSecurityCases(casesJson);
export const REPORTS: Record<string, VerificationReport> = Object.fromEntries(
  Object.entries(RAW_REPORTS).map(([id, raw]) => [id, parseVerificationReport(raw)]),
);

export function report(candidateId: string): VerificationReport {
  const found = REPORTS[candidateId];
  if (!found) throw new Error(`no recorded report for ${candidateId}`);
  return found;
}

export function fakeClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    getHealth: () =>
      Promise.resolve({
        status: 'ok',
        service: 'sentinel-api',
        version: '0.3.0',
        environment: 'test',
      }),
    listSamples: () => Promise.resolve(SAMPLES),
    runScan: (sampleId) =>
      Promise.resolve(sampleId === 'notes-app-secure' ? SECURE_SCAN : VULNERABLE_SCAN),
    listSecurityCases: () => Promise.resolve(SECURITY_CASES),
    runVerification: (request) => Promise.resolve(report(request.candidateId)),
    ...overrides,
  };
}
