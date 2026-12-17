/** Shapes returned by the Sentinel API. Mirrors backend Pydantic models. */
export interface HealthStatus {
  status: 'ok';
  service: 'sentinel-api';
  version: string;
  environment: string;
}

export type Variant = 'vulnerable' | 'secure';
export type Severity = 'high' | 'medium' | 'low';
export type Confidence = 'high' | 'medium' | 'low';

export interface SampleApp {
  id: string;
  name: string;
  app: string;
  variant: Variant;
  language: 'python';
  description: string;
}

export interface CodeLine {
  number: number;
  text: string;
  flagged: boolean;
}

export interface Reference {
  title: string;
  url: string;
}

export interface Finding {
  id: string;
  category: { id: string; name: string; cweId: number | null; cweUrl: string | null };
  severity: Severity;
  confidence: Confidence | null;
  rule: { scanner: string; ruleId: string; ruleName: string; docsUrl: string | null };
  location: { file: string; startLine: number; endLine: number; column: number | null };
  scannerMessage: string;
  evidence: CodeLine[];
  explanation: string;
  remediation: { summary: string; steps: string[]; references: Reference[] };
  exploitability: 'not_assessed';
}

export interface ScanResult {
  scanId: string;
  status: 'completed';
  sample: SampleApp;
  scanner: { name: string; version: string; rules: string[] };
  startedAt: string;
  completedAt: string;
  durationMs: number;
  filesScanned: number;
  totalFindings: number;
  severityCounts: Record<Severity, number>;
  findings: Finding[];
  warnings: string[];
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
  listSamples(signal?: AbortSignal): Promise<SampleApp[]>;
  runScan(sampleId: string, signal?: AbortSignal): Promise<ScanResult>;
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly code?: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}
