import { ApiError, type ApiClient, type HealthStatus } from './types';

const DEFAULT_TIMEOUT_MS = 5000;
const UNREACHABLE = 'Backend unreachable. Is the API running on 127.0.0.1:8000?';
// The Vite dev proxy answers with a gateway error when the backend is down.
const GATEWAY_ERRORS = new Set([502, 503, 504]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/** Responses are validated at runtime: a typed `fetch` is only a promise, not a check. */
export function parseHealth(body: unknown): HealthStatus {
  if (
    isRecord(body) &&
    body.status === 'ok' &&
    body.service === 'sentinel-api' &&
    typeof body.version === 'string' &&
    typeof body.environment === 'string'
  ) {
    return {
      status: 'ok',
      service: 'sentinel-api',
      version: body.version,
      environment: body.environment,
    };
  }
  throw new ApiError('Unexpected response from /api/health');
}

export class HttpApiClient implements ApiClient {
  constructor(
    private readonly baseUrl = '/api',
    private readonly timeoutMs = DEFAULT_TIMEOUT_MS,
    private readonly fetchImpl: typeof fetch = (...args) => fetch(...args),
  ) {}

  async getHealth(signal?: AbortSignal): Promise<HealthStatus> {
    return parseHealth(await this.getJson('/health', signal));
  }

  private async getJson(path: string, signal?: AbortSignal): Promise<unknown> {
    const timeout = AbortSignal.timeout(this.timeoutMs);
    const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        headers: { Accept: 'application/json' },
        signal: combined,
      });
    } catch (error) {
      if (signal?.aborted) throw error;
      throw new ApiError(UNREACHABLE);
    }
    if (GATEWAY_ERRORS.has(response.status)) {
      throw new ApiError(UNREACHABLE, response.status);
    }
    if (!response.ok) {
      throw new ApiError(`Request failed with HTTP ${String(response.status)}`, response.status);
    }
    try {
      return (await response.json()) as unknown;
    } catch {
      throw new ApiError('Backend returned a response that is not JSON');
    }
  }
}
