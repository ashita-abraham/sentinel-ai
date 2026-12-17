import {
  parseErrorBody,
  parseHealth,
  parseSamples,
  parseScanResult,
  parseSecurityCases,
  parseVerificationReport,
} from './parse';
import {
  ApiError,
  type ApiClient,
  type HealthStatus,
  type SampleApp,
  type ScanResult,
  type SecurityCaseDetail,
  type VerificationReport,
  type VerificationRequest,
} from './types';

export { parseHealth } from './parse';

const DEFAULT_TIMEOUT_MS = 5000;
// The backend stops Bandit after 60 s by default; leave headroom for the response.
const SCAN_TIMEOUT_MS = 90_000;
// A verification runs two scans and two check runs (30 s limit each by default).
const VERIFY_TIMEOUT_MS = 180_000;
const UNREACHABLE = 'Backend unreachable. Is the API running on 127.0.0.1:8000?';
// The Vite dev proxy answers with a gateway error when the backend is down.
// 502 and 504 are also real scan errors, so those are only "unreachable"
// when the body is not one of the API's own error objects.
const GATEWAY_ERRORS = new Set([502, 503, 504]);

export class HttpApiClient implements ApiClient {
  constructor(
    private readonly baseUrl = '/api',
    private readonly timeoutMs = DEFAULT_TIMEOUT_MS,
    private readonly fetchImpl: typeof fetch = (...args) => fetch(...args),
    private readonly scanTimeoutMs = SCAN_TIMEOUT_MS,
    private readonly verifyTimeoutMs = VERIFY_TIMEOUT_MS,
  ) {}

  async getHealth(signal?: AbortSignal): Promise<HealthStatus> {
    return parseHealth(await this.request('GET', '/health', undefined, this.timeoutMs, signal));
  }

  async listSamples(signal?: AbortSignal): Promise<SampleApp[]> {
    return parseSamples(await this.request('GET', '/samples', undefined, this.timeoutMs, signal));
  }

  async runScan(sampleId: string, signal?: AbortSignal): Promise<ScanResult> {
    const body = { sample_id: sampleId };
    return parseScanResult(await this.request('POST', '/scans', body, this.scanTimeoutMs, signal));
  }

  async listSecurityCases(sampleId: string, signal?: AbortSignal): Promise<SecurityCaseDetail[]> {
    const query = new URLSearchParams({ sample_id: sampleId }).toString();
    return parseSecurityCases(
      await this.request('GET', `/security-cases?${query}`, undefined, this.timeoutMs, signal),
    );
  }

  async runVerification(
    request: VerificationRequest,
    signal?: AbortSignal,
  ): Promise<VerificationReport> {
    const body = {
      sample_id: request.sampleId,
      case_id: request.caseId,
      candidate_id: request.candidateId,
    };
    return parseVerificationReport(
      await this.request('POST', '/verifications', body, this.verifyTimeoutMs, signal),
    );
  }

  private async request(
    method: 'GET' | 'POST',
    path: string,
    body: unknown,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<unknown> {
    const timeout = AbortSignal.timeout(timeoutMs);
    const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers: {
          Accept: 'application/json',
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: combined,
      });
    } catch (error) {
      if (signal?.aborted) throw error;
      if (timeout.aborted) throw new ApiError('The request timed out.');
      throw new ApiError(UNREACHABLE);
    }

    let json: unknown;
    let isJson = true;
    try {
      json = (await response.json()) as unknown;
    } catch {
      isJson = false;
    }

    if (!response.ok) {
      const apiError = isJson ? parseErrorBody(json) : null;
      if (apiError) throw new ApiError(apiError.message, response.status, apiError.code);
      if (GATEWAY_ERRORS.has(response.status)) throw new ApiError(UNREACHABLE, response.status);
      if (response.status === 422) {
        throw new ApiError('The backend rejected the request as invalid.', 422);
      }
      throw new ApiError(`Request failed with HTTP ${String(response.status)}`, response.status);
    }
    if (!isJson) throw new ApiError('Backend returned a response that is not JSON');
    return json;
  }
}
