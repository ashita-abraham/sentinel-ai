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
  /** Security case that can verify a fix for this finding, if Sentinel has one. */
  verificationCaseId: string | null;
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

export type Verdict = 'VERIFIED' | 'REJECTED' | 'REGRESSION' | 'INCONCLUSIVE' | 'ERROR';
export type CheckKind = 'exploit' | 'functional';
export type CheckOutcome = 'held' | 'violated' | 'error' | 'timeout' | 'not_run';
export type StageStatus = 'passed' | 'failed' | 'incomplete' | 'not_run';
export type StaticStatus = 'passed' | 'failed' | 'error' | 'not_run';

export interface CandidatePatch {
  id: string;
  name: string;
  description: string;
  origin: 'bundled_reference';
}

export interface CandidateDetail extends CandidatePatch {
  diff: string;
}

export interface SecurityCase {
  id: string;
  app: string;
  title: string;
  summary: string;
  cweId: number;
  cweUrl: string;
  ruleId: string;
  file: string;
  function: string;
}

export interface SecurityCaseDetail extends SecurityCase {
  sampleId: string;
  candidates: CandidateDetail[];
}

export interface CheckResult {
  checkId: string;
  name: string;
  description: string;
  kind: CheckKind;
  target: 'original' | 'candidate';
  payload: string | null;
  expected: 'held' | 'violated';
  outcome: CheckOutcome;
  asExpected: boolean;
  observation: string;
  error: string | null;
  durationMs: number | null;
}

export interface Stage {
  status: StageStatus;
  summary: string;
  total: number;
  asExpected: number;
  unexpected: number;
  incomplete: number;
  checks: CheckResult[];
}

export interface StaticFinding {
  findingId: string;
  ruleId: string;
  file: string;
  startLine: number;
  endLine: number;
  function: string | null;
  code: string;
}

export interface StaticAnalysis {
  status: StaticStatus;
  summary: string;
  scanner: { name: string; version: string; rules: string[] } | null;
  originalFindings: StaticFinding[];
  remainingFindings: StaticFinding[];
  introducedFindings: StaticFinding[];
  unrelatedFindings: number;
}

export interface VerificationReport {
  verificationId: string;
  sample: SampleApp;
  case: SecurityCase;
  candidate: CandidatePatch;
  finding: {
    findingId: string;
    ruleId: string;
    file: string;
    startLine: number;
    endLine: number;
    function: string | null;
  } | null;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  verdict: Verdict;
  verdictSummary: string;
  reasons: string[];
  baseline: Stage;
  security: Stage;
  regression: Stage;
  staticAnalysis: StaticAnalysis;
  errors: string[];
  limitations: string[];
  environment: {
    isolation: 'child_process';
    pythonVersion: string | null;
    runTimeoutSeconds: number;
    checkTimeoutSeconds: number;
    resourceLimits: string[];
    unavailableLimits: string[];
    guards: string[];
    workspaceRemoved: boolean;
  };
}

export interface VerificationRequest {
  sampleId: string;
  caseId: string;
  candidateId: string;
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
  listSecurityCases(sampleId: string, signal?: AbortSignal): Promise<SecurityCaseDetail[]>;
  runVerification(request: VerificationRequest, signal?: AbortSignal): Promise<VerificationReport>;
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
