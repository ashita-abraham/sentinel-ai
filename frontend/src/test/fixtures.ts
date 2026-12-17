/**
 * API payloads recorded from real local scans (`python -m sentinel_api.scanning`),
 * so frontend tests exercise the exact JSON the backend produces.
 */
import { parseSamples, parseScanResult } from '../api/parse';
import type { ApiClient, SampleApp, ScanResult } from '../api/types';
import samplesJson from './fixtures/samples.json';
import secureJson from './fixtures/scan-notes-app-secure.json';
import vulnerableJson from './fixtures/scan-notes-app-vulnerable.json';

export const RAW_SAMPLES: unknown = samplesJson;
export const RAW_VULNERABLE_SCAN: unknown = vulnerableJson;
export const RAW_SECURE_SCAN: unknown = secureJson;

export const SAMPLES: SampleApp[] = parseSamples(samplesJson);
export const VULNERABLE_SCAN: ScanResult = parseScanResult(vulnerableJson);
export const SECURE_SCAN: ScanResult = parseScanResult(secureJson);

export function fakeClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    getHealth: () =>
      Promise.resolve({
        status: 'ok',
        service: 'sentinel-api',
        version: '0.2.0',
        environment: 'test',
      }),
    listSamples: () => Promise.resolve(SAMPLES),
    runScan: (sampleId) =>
      Promise.resolve(sampleId === 'notes-app-secure' ? SECURE_SCAN : VULNERABLE_SCAN),
    ...overrides,
  };
}
