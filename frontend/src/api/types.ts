/** Shapes returned by the Sentinel API. Mirrors backend Pydantic models. */
export interface HealthStatus {
  status: 'ok';
  service: 'sentinel-api';
  version: string;
  environment: string;
}

/**
 * The single seam between the UI and its data source.
 *
 * `HttpApiClient` talks to the local FastAPI backend. A later
 * `RecordedApiClient` will serve recorded JSON for the static GitHub Pages
 * demo, so screens never need to know where data comes from.
 */
export interface ApiClient {
  getHealth(signal?: AbortSignal): Promise<HealthStatus>;
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}
