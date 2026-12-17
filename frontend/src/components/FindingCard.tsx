import type { Finding } from '../api/types';
import { SeverityBadge } from './SeverityBadge';

function ExternalLink({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer noopener"
      className="text-accent underline-offset-2 hover:underline"
    >
      {children}
    </a>
  );
}

export function FindingCard({ finding }: { finding: Finding }) {
  const { location, rule, category } = finding;
  const range =
    location.endLine > location.startLine
      ? ` (lines ${String(location.startLine)}–${String(location.endLine)})`
      : '';
  const headingId = `finding-${finding.id}`;

  return (
    <article aria-labelledby={headingId} className="rounded-lg border border-panel-border bg-panel">
      <header className="flex flex-wrap items-start gap-x-3 gap-y-2 border-b border-panel-border p-4">
        <SeverityBadge severity={finding.severity} />
        <div className="min-w-0 flex-1">
          <h3 id={headingId} className="font-semibold">
            {category.name}
            {category.cweId !== null && (
              <span className="ml-2 font-mono text-xs font-normal text-ink-muted">
                {category.cweUrl ? (
                  <ExternalLink href={category.cweUrl}>CWE-{category.cweId}</ExternalLink>
                ) : (
                  `CWE-${String(category.cweId)}`
                )}
              </span>
            )}
          </h3>
          <p className="mt-1 font-mono text-sm break-all text-ink">
            {location.file}
            <span className="text-ink-muted">
              :{location.startLine}
              {range}
            </span>
          </p>
        </div>
        <dl className="grid grid-cols-[max-content_max-content] gap-x-3 text-xs">
          <dt className="text-ink-muted">Confidence</dt>
          <dd className="capitalize">{finding.confidence ?? 'not rated'}</dd>
          <dt className="text-ink-muted">Rule</dt>
          <dd className="font-mono">
            {rule.docsUrl ? (
              <ExternalLink href={rule.docsUrl}>
                {rule.scanner} {rule.ruleId}
              </ExternalLink>
            ) : (
              `${rule.scanner} ${rule.ruleId}`
            )}
          </dd>
          <dt className="text-ink-muted">Exploitability</dt>
          <dd className="text-warn">Not verified</dd>
        </dl>
      </header>

      <div className="space-y-4 p-4">
        <section aria-label="Scanner message">
          <p className="text-sm">
            <span className="text-ink-muted">{rule.scanner} reports: </span>
            {finding.scannerMessage}
            <span className="ml-1 font-mono text-xs text-ink-muted">({rule.ruleName})</span>
          </p>
        </section>

        {finding.evidence.length > 0 && (
          <section aria-label="Evidence">
            <h4 className="mb-2 text-xs font-semibold tracking-wide text-ink-muted">EVIDENCE</h4>
            <pre className="overflow-x-auto rounded-md border border-panel-border bg-surface py-2 font-mono text-[13px] leading-6">
              <code>
                {finding.evidence.map((line) => (
                  <span
                    key={line.number}
                    data-flagged={line.flagged || undefined}
                    className={`flex ${line.flagged ? 'bg-danger/10' : ''}`}
                  >
                    <span
                      aria-hidden="true"
                      className={`w-1 shrink-0 ${line.flagged ? 'bg-danger' : ''}`}
                    />
                    <span className="w-12 shrink-0 pr-3 text-right text-ink-muted select-none">
                      {line.number}
                    </span>
                    <span className="pr-4 whitespace-pre">
                      {line.text}
                      {line.flagged && <span className="sr-only"> (flagged)</span>}
                    </span>
                  </span>
                ))}
              </code>
            </pre>
          </section>
        )}

        <div className="grid gap-4 md:grid-cols-2">
          <section>
            <h4 className="mb-1 text-xs font-semibold tracking-wide text-ink-muted">
              WHY THIS IS RISKY
            </h4>
            <p className="text-sm leading-relaxed">{finding.explanation}</p>
          </section>
          <section>
            <h4 className="mb-1 text-xs font-semibold tracking-wide text-ink-muted">HOW TO FIX</h4>
            <p className="text-sm font-medium">{finding.remediation.summary}</p>
            {finding.remediation.steps.length > 0 && (
              <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm leading-relaxed">
                {finding.remediation.steps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
            )}
            {finding.remediation.references.length > 0 && (
              <ul className="mt-2 space-y-0.5 text-sm">
                {finding.remediation.references.map((ref) => (
                  <li key={ref.url}>
                    <ExternalLink href={ref.url}>{ref.title}</ExternalLink>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      </div>
      <footer className="border-t border-panel-border px-4 py-2 font-mono text-xs text-ink-muted">
        {finding.id}
      </footer>
    </article>
  );
}
