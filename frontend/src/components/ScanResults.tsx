import type { Finding, ScanResult, Severity } from '../api/types';
import { FindingCard } from './FindingCard';

const SEVERITY_ORDER: Severity[] = ['high', 'medium', 'low'];
const COUNT_STYLE: Record<Severity, string> = {
  high: 'text-danger',
  medium: 'text-sev-medium',
  low: 'text-accent',
};

interface Props {
  result: ScanResult;
  onVerify?: (finding: Finding) => void;
  selectedFindingId?: string | null;
}

export function ScanResults({ result, onVerify, selectedFindingId = null }: Props) {
  const completed = new Date(result.completedAt);
  return (
    <div className="space-y-4">
      <section
        aria-labelledby="summary-heading"
        className="rounded-lg border border-panel-border bg-panel p-5"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 id="summary-heading" className="text-lg font-semibold">
            Scan complete: {result.sample.name}{' '}
            <span className="font-mono text-sm font-normal text-ink-muted">
              ({result.sample.variant})
            </span>
          </h2>
          <span className="font-mono text-xs text-ink-muted">{result.scanId}</span>
        </div>

        <div className="mt-4 flex flex-wrap gap-6">
          <div>
            <p className="text-3xl font-semibold tabular-nums">{result.totalFindings}</p>
            <p className="text-xs text-ink-muted">
              {result.totalFindings === 1 ? 'finding' : 'findings'}
            </p>
          </div>
          {SEVERITY_ORDER.map((severity) => (
            <div key={severity}>
              <p className={`text-3xl font-semibold tabular-nums ${COUNT_STYLE[severity]}`}>
                {result.severityCounts[severity]}
              </p>
              <p className="text-xs text-ink-muted capitalize">{severity}</p>
            </div>
          ))}
        </div>

        <dl className="mt-4 grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1 text-sm sm:grid-cols-[max-content_1fr_max-content_1fr]">
          <dt className="text-ink-muted">Scanner</dt>
          <dd className="font-mono">
            {result.scanner.name} {result.scanner.version}
          </dd>
          <dt className="text-ink-muted">Rules</dt>
          <dd className="font-mono">{result.scanner.rules.join(', ')}</dd>
          <dt className="text-ink-muted">Completed</dt>
          <dd>
            <time dateTime={result.completedAt}>{completed.toLocaleString()}</time>
          </dd>
          <dt className="text-ink-muted">Duration</dt>
          <dd className="tabular-nums">
            {result.durationMs} ms · {result.filesScanned} files
          </dd>
        </dl>
      </section>

      <p
        role="note"
        className="rounded-md border border-warn/30 bg-warn/5 px-4 py-3 text-sm leading-relaxed"
      >
        <strong className="font-semibold text-warn">Detected, not verified.</strong> These are
        static-analysis matches from {result.scanner.name}. Sentinel read the source code but did
        not run it, so it has not confirmed that any finding is exploitable. A scan with no findings
        does not prove the code is secure; it only means the enabled rules did not match.
        {result.findings.some((f) => f.verificationCaseId) && (
          <>
            {' '}
            Choose <strong className="font-semibold">Verify a fix</strong> on a finding to test
            candidate patches against reproducible exploits.
          </>
        )}
      </p>

      {result.warnings.length > 0 && (
        <section
          aria-label="Scan warnings"
          className="rounded-md border border-danger/30 bg-danger/5 px-4 py-3 text-sm"
        >
          <p className="font-semibold text-danger">The scan was incomplete:</p>
          <ul className="mt-1 list-disc pl-5 font-mono text-xs">
            {result.warnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </section>
      )}

      {result.findings.length === 0 ? (
        <section className="rounded-lg border border-panel-border bg-panel p-6 text-center">
          <p className="text-lg font-medium text-ok">No findings</p>
          <p className="mt-1 text-sm text-ink-muted">
            None of the enabled rules ({result.scanner.rules.join(', ')}) matched this sample.
          </p>
        </section>
      ) : (
        <section aria-label="Findings" className="space-y-4">
          {result.findings.map((finding) => (
            <FindingCard
              key={finding.id}
              finding={finding}
              onVerify={onVerify}
              selected={finding.id === selectedFindingId}
            />
          ))}
        </section>
      )}
    </div>
  );
}
