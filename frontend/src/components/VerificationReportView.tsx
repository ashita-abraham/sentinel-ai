import type {
  CheckResult,
  Stage,
  StageStatus,
  StaticAnalysis,
  StaticFinding,
  Verdict,
  VerificationReport,
} from '../api/types';
import { SectionLabel } from './ui';

/** Only VERIFIED is green. Inconclusive or incomplete results never look like success. */
const VERDICT_STYLE: Record<Verdict, { box: string; badge: string }> = {
  VERIFIED: { box: 'border-ok/40 bg-ok/5', badge: 'border-ok/50 bg-ok/15 text-ok' },
  REJECTED: {
    box: 'border-danger/40 bg-danger/5',
    badge: 'border-danger/50 bg-danger/15 text-danger',
  },
  REGRESSION: {
    box: 'border-sev-medium/40 bg-sev-medium/5',
    badge: 'border-sev-medium/50 bg-sev-medium/15 text-sev-medium',
  },
  INCONCLUSIVE: { box: 'border-warn/40 bg-warn/5', badge: 'border-warn/50 bg-warn/15 text-warn' },
  ERROR: { box: 'border-danger/40 bg-panel', badge: 'border-danger/50 text-danger' },
};

const STAGE_STYLE: Record<StageStatus, string> = {
  passed: 'text-ok',
  failed: 'text-danger',
  incomplete: 'text-warn',
  not_run: 'text-ink-muted',
};

const STAGE_MARK: Record<StageStatus, string> = {
  passed: '✓',
  failed: '✗',
  incomplete: '!',
  not_run: '–',
};

function stageLabel(kind: 'baseline' | 'security' | 'regression', status: StageStatus): string {
  if (status === 'not_run') return 'Not run';
  if (status === 'incomplete') return 'Incomplete';
  if (kind === 'baseline') return status === 'passed' ? 'Reproduced' : 'Not established';
  if (kind === 'security') return status === 'passed' ? 'Blocked' : 'Still exploitable';
  return status === 'passed' ? 'Passed' : 'Failed';
}

function staticLabel(analysis: StaticAnalysis): { label: string; style: string; mark: string } {
  switch (analysis.status) {
    case 'passed':
      return { label: 'No finding', style: 'text-ok', mark: '✓' };
    case 'failed':
      return { label: 'Finding remains', style: 'text-danger', mark: '✗' };
    case 'error':
      return { label: 'Incomplete', style: 'text-warn', mark: '!' };
    case 'not_run':
      return { label: 'Not run', style: 'text-ink-muted', mark: '–' };
  }
}

function outcomeLabel(check: CheckResult): string {
  switch (check.outcome) {
    case 'error':
      return 'Error';
    case 'timeout':
      return 'Timed out';
    case 'not_run':
      return 'Not run';
    case 'held':
      if (check.kind === 'functional') return 'Passed';
      return check.target === 'original' ? 'Did not reproduce' : 'Blocked';
    case 'violated':
      if (check.kind === 'functional') return 'Failed';
      return check.target === 'original' ? 'Reproduced' : 'Still exploitable';
  }
}

function outcomeStyle(check: CheckResult): string {
  if (check.outcome === 'error' || check.outcome === 'timeout' || check.outcome === 'not_run') {
    return 'text-warn';
  }
  return check.asExpected ? 'text-ok' : 'text-danger';
}

function SummaryTile({
  title,
  detail,
  label,
  style,
  mark,
}: {
  title: string;
  detail: string;
  label: string;
  style: string;
  mark: string;
}) {
  return (
    <div className="rounded-md border border-panel-border bg-surface/60 p-4">
      <p className="text-xs font-semibold tracking-wide text-ink-muted">{title}</p>
      <p className={`mt-2 flex items-center gap-2 font-semibold ${style}`}>
        <span aria-hidden="true" className="font-mono">
          {mark}
        </span>
        {label}
      </p>
      <p className="mt-1 text-xs text-ink-muted">{detail}</p>
    </div>
  );
}

function stageTile(
  title: string,
  kind: 'baseline' | 'security' | 'regression',
  stage: Stage,
  noun: string,
) {
  return (
    <SummaryTile
      title={title}
      label={stageLabel(kind, stage.status)}
      style={STAGE_STYLE[stage.status]}
      mark={STAGE_MARK[stage.status]}
      detail={`${String(stage.asExpected)} of ${String(stage.total)} ${noun} as required`}
    />
  );
}

function CheckTable({ title, stage }: { title: string; stage: Stage }) {
  return (
    <section aria-label={title}>
      <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
        <SectionLabel>{title.toUpperCase()}</SectionLabel>
        <span className={`text-xs ${STAGE_STYLE[stage.status]}`}>{stage.summary}</span>
      </div>
      <ul className="divide-y divide-panel-border rounded-md border border-panel-border">
        {stage.checks.map((check) => (
          <li key={`${check.target}-${check.checkId}`} className="grid gap-1 p-3 text-sm">
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <span className={`w-36 shrink-0 font-semibold ${outcomeStyle(check)}`}>
                {outcomeLabel(check)}
              </span>
              <span className="min-w-0 flex-1 font-medium">{check.name}</span>
              <span className="font-mono text-xs text-ink-muted">{check.checkId}</span>
            </div>
            <div className="space-y-1 pl-0 sm:pl-39">
              {check.payload !== null && (
                <p className="text-xs">
                  <span className="text-ink-muted">Payload </span>
                  <code className="rounded bg-surface px-1.5 py-0.5 font-mono break-all">
                    {check.payload}
                  </code>
                </p>
              )}
              {check.observation && <p className="text-ink-muted">{check.observation}</p>}
              {check.error && <p className="font-mono text-xs text-warn">{check.error}</p>}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}

function FindingList({ title, findings }: { title: string; findings: StaticFinding[] }) {
  if (findings.length === 0) return null;
  return (
    <div>
      <p className="text-xs text-ink-muted">{title}</p>
      <ul className="mt-1 space-y-1">
        {findings.map((f) => (
          <li key={`${f.findingId}-${String(f.startLine)}`} className="font-mono text-xs">
            {f.ruleId} {f.file}:{f.startLine}
            {f.function ? ` in ${f.function}` : ''} <span className="text-ink-muted">{f.code}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function StaticDetails({ analysis }: { analysis: StaticAnalysis }) {
  const { style } = staticLabel(analysis);
  return (
    <section aria-label="Static analysis">
      <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
        <SectionLabel>STATIC ANALYSIS</SectionLabel>
        {analysis.scanner && (
          <span className="font-mono text-xs text-ink-muted">
            {analysis.scanner.name} {analysis.scanner.version} · {analysis.scanner.rules.join(', ')}
          </span>
        )}
      </div>
      <div className="space-y-3 rounded-md border border-panel-border p-3 text-sm">
        <p className={style}>{analysis.summary}</p>
        <FindingList title="In the original code" findings={analysis.originalFindings} />
        <FindingList title="Still present in the candidate" findings={analysis.remainingFindings} />
        <FindingList title="Introduced by the candidate" findings={analysis.introducedFindings} />
        {analysis.unrelatedFindings > 0 && (
          <p className="text-xs text-ink-muted">
            {analysis.unrelatedFindings} unrelated pre-existing{' '}
            {analysis.unrelatedFindings === 1 ? 'finding' : 'findings'} elsewhere in the sample,
            unchanged by this patch.
          </p>
        )}
      </div>
    </section>
  );
}

export function VerificationReportView({ report }: { report: VerificationReport }) {
  const verdict = VERDICT_STYLE[report.verdict];
  const staticTile = staticLabel(report.staticAnalysis);
  const completed = new Date(report.completedAt);

  return (
    <div className="space-y-6">
      <section
        aria-labelledby="verdict-heading"
        className={`rounded-lg border p-5 ${verdict.box}`}
        data-verdict={report.verdict}
      >
        <div className="flex flex-wrap items-center gap-3">
          <span
            className={`rounded border px-2.5 py-1 font-mono text-sm font-semibold tracking-wide ${verdict.badge}`}
          >
            {report.verdict}
          </span>
          <h3 id="verdict-heading" className="text-lg font-semibold">
            {report.verdictSummary}
          </h3>
        </div>
        <ul className="mt-3 list-disc space-y-1 pl-5 text-sm leading-relaxed">
          {report.reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      </section>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label="Verification summary">
        {stageTile('EXPLOIT ON ORIGINAL', 'baseline', report.baseline, 'checks')}
        {stageTile('SECURITY TESTS', 'security', report.security, 'exploits')}
        {stageTile('REGRESSION TESTS', 'regression', report.regression, 'checks')}
        <SummaryTile
          title="STATIC ANALYSIS"
          label={staticTile.label}
          style={staticTile.style}
          mark={staticTile.mark}
          detail={`${String(report.staticAnalysis.remainingFindings.length)} remaining, ${String(
            report.staticAnalysis.introducedFindings.length,
          )} introduced`}
        />
      </div>

      {report.errors.length > 0 && (
        <section
          aria-label="Verification errors"
          className="rounded-md border border-danger/30 bg-danger/5 px-4 py-3 text-sm"
        >
          <p className="font-semibold text-danger">Errors during verification</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5 font-mono text-xs">
            {report.errors.map((error) => (
              <li key={error}>{error}</li>
            ))}
          </ul>
        </section>
      )}

      <CheckTable title="Baseline: original code" stage={report.baseline} />
      <CheckTable title="Security tests: candidate" stage={report.security} />
      <CheckTable title="Regression tests: candidate" stage={report.regression} />
      <StaticDetails analysis={report.staticAnalysis} />

      <section aria-label="Limitations" className="rounded-md border border-warn/30 bg-warn/5 p-4">
        <SectionLabel>LIMITATIONS</SectionLabel>
        <ul className="list-disc space-y-1 pl-5 text-sm leading-relaxed">
          {report.limitations.map((limitation) => (
            <li key={limitation}>{limitation}</li>
          ))}
        </ul>
      </section>

      <details className="rounded-md border border-panel-border p-4 text-sm">
        <summary className="cursor-pointer font-medium">Run details</summary>
        <dl className="mt-3 grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1">
          <dt className="text-ink-muted">Verification id</dt>
          <dd className="font-mono break-all">{report.verificationId}</dd>
          <dt className="text-ink-muted">Completed</dt>
          <dd>
            <time dateTime={report.completedAt}>{completed.toLocaleString()}</time>
          </dd>
          <dt className="text-ink-muted">Duration</dt>
          <dd className="tabular-nums">{report.durationMs} ms</dd>
          <dt className="text-ink-muted">Candidate</dt>
          <dd className="font-mono">
            {report.candidate.id} ({report.candidate.origin.replace('_', ' ')})
          </dd>
          <dt className="text-ink-muted">Finding</dt>
          <dd className="font-mono">
            {report.finding
              ? `${report.finding.findingId} · ${report.finding.ruleId} · ${report.finding.file}:${String(report.finding.startLine)}`
              : 'not located'}
          </dd>
          <dt className="text-ink-muted">Execution</dt>
          <dd>
            Separate process, Python {report.environment.pythonVersion ?? 'unknown'}, run timeout{' '}
            {report.environment.runTimeoutSeconds} s, check timeout{' '}
            {report.environment.checkTimeoutSeconds} s
          </dd>
          <dt className="text-ink-muted">Resource limits</dt>
          <dd className="font-mono text-xs">
            {report.environment.resourceLimits.join(', ') || 'none applied'}
            {report.environment.unavailableLimits.length > 0 &&
              ` · unavailable: ${report.environment.unavailableLimits.join(', ')}`}
          </dd>
          <dt className="text-ink-muted">Workspace</dt>
          <dd>{report.environment.workspaceRemoved ? 'Removed after the run' : 'Not removed'}</dd>
        </dl>
        <ul className="mt-3 list-disc space-y-0.5 pl-5 text-xs text-ink-muted">
          {report.environment.guards.map((guard) => (
            <li key={guard}>{guard}</li>
          ))}
        </ul>
      </details>
    </div>
  );
}
