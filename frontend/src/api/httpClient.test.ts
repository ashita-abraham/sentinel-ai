import { describe, expect, it, vi } from 'vitest';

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
