import { describe, expect, it, vi } from 'vitest';

import {
  RAW_REPORTS,
  RAW_SAMPLES,
  RAW_SECURITY_CASES,
  RAW_VULNERABLE_SCAN,
} from '../test/fixtures';
import { HttpApiClient, parseHealth } from './httpClient';
import { ApiError } from './types';

const HEALTHY = { status: 'ok', service: 'sentinel-api', version: '0.1.0', environment: 'test' };

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('parseHealth', () => {
  it('accepts a valid payload', () => {
    expect(parseHealth(HEALTHY)).toEqual(HEALTHY);
  });

  it('drops unexpected extra fields', () => {
    expect(parseHealth({ ...HEALTHY, injected: '<script>' })).toEqual(HEALTHY);
  });

  it.each([null, 'ok', {}, { ...HEALTHY, status: 'down' }, { ...HEALTHY, version: 1 }])(
    'rejects malformed payload %#',
    (body) => {
      expect(() => parseHealth(body)).toThrow(ApiError);
    },
  );
});

describe('HttpApiClient', () => {
  it('requests /api/health and returns the parsed body', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(HEALTHY));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    await expect(client.getHealth()).resolves.toEqual(HEALTHY);
    expect(fetchMock).toHaveBeenCalledWith('/api/health', expect.any(Object));
  });

  it('reports HTTP errors with their status', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse({}, 500));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    await expect(client.getHealth()).rejects.toMatchObject({ name: 'ApiError', status: 500 });
  });

  it('treats dev-proxy gateway errors as an unreachable backend', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(new Response('', { status: 502 }));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    await expect(client.getHealth()).rejects.toThrow(/Backend unreachable/);
  });

  it('reports network failures as an unreachable backend', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockRejectedValue(new TypeError('Failed to fetch'));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    await expect(client.getHealth()).rejects.toThrow(/Backend unreachable/);
  });

  it('reports non-JSON bodies', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValue(new Response('<html>', { status: 200 }));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    await expect(client.getHealth()).rejects.toThrow(/not JSON/);
  });
});

describe('HttpApiClient scans', () => {
  it('lists samples from /api/samples', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(RAW_SAMPLES));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    const samples = await client.listSamples();
    expect(samples).toHaveLength(2);
    expect(fetchMock).toHaveBeenCalledWith('/api/samples', expect.any(Object));
  });

  it('POSTs the sample id as JSON and parses the result', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(RAW_VULNERABLE_SCAN));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    const result = await client.runScan('notes-app-vulnerable');
    expect(result.totalFindings).toBe(2);
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(url).toBe('/api/scans');
    expect(init?.method).toBe('POST');
    expect(init?.body).toBe(JSON.stringify({ sample_id: 'notes-app-vulnerable' }));
    expect(new Headers(init?.headers).get('Content-Type')).toBe('application/json');
  });

  it.each([
    [404, 'unknown_sample'],
    [429, 'scanner_busy'],
    [502, 'scanner_output_invalid'],
    [504, 'scanner_timeout'],
  ])('surfaces API error %i with its code and message', async (status, code) => {
    const body = { error: { scan_id: null, status: 'failed', code, message: `msg ${code}` } };
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(body, status));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    await expect(client.runScan('notes-app-vulnerable')).rejects.toMatchObject({
      name: 'ApiError',
      status,
      code,
      message: `msg ${code}`,
    });
  });

  it('describes validation errors without dumping the raw body', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValue(jsonResponse({ detail: [{ msg: 'bad' }] }, 422));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    await expect(client.runScan('x')).rejects.toThrow(/rejected the request as invalid/);
  });

  it('reports a timed-out scan', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('aborted', 'TimeoutError'));
          });
        }),
    );
    const client = new HttpApiClient('/api', 1000, fetchMock, 10);

    await expect(client.runScan('notes-app-vulnerable')).rejects.toThrow(/timed out/);
  });

  it('rejects a malformed scan result', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValue(jsonResponse({ status: 'completed' }));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    await expect(client.runScan('notes-app-vulnerable')).rejects.toBeInstanceOf(ApiError);
  });
});

describe('HttpApiClient verification', () => {
  it('lists security cases for a sample', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(RAW_SECURITY_CASES));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    const cases = await client.listSecurityCases('notes-app-vulnerable');
    expect(cases).toHaveLength(2);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/security-cases?sample_id=notes-app-vulnerable',
      expect.any(Object),
    );
  });

  it('POSTs ids only, as snake_case JSON, and parses the report', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValue(jsonResponse(RAW_REPORTS['sqli-002-quoted-id']));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    const report = await client.runVerification({
      sampleId: 'notes-app-vulnerable',
      caseId: 'sqli-002',
      candidateId: 'sqli-002-quoted-id',
    });
    expect(report.verdict).toBe('REJECTED');
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(url).toBe('/api/verifications');
    expect(init?.method).toBe('POST');
    expect(init?.body).toBe(
      JSON.stringify({
        sample_id: 'notes-app-vulnerable',
        case_id: 'sqli-002',
        candidate_id: 'sqli-002-quoted-id',
      }),
    );
  });

  it.each([
    [404, 'unknown_candidate'],
    [429, 'verification_busy'],
  ])('surfaces API error %i with its code', async (status, code) => {
    const body = { error: { code, message: `msg ${code}` } };
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(body, status));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    await expect(
      client.runVerification({ sampleId: 'a', caseId: 'b', candidateId: 'c' }),
    ).rejects.toMatchObject({ status, code, message: `msg ${code}` });
  });

  it('rejects a malformed report', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValue(jsonResponse({ status: 'completed', verdict: 'VERIFIED' }));
    const client = new HttpApiClient('/api', 1000, fetchMock);

    await expect(
      client.runVerification({ sampleId: 'a', caseId: 'b', candidateId: 'c' }),
    ).rejects.toBeInstanceOf(ApiError);
  });
});
