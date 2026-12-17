import type { Severity } from '../api/types';

const STYLE: Record<Severity, string> = {
  high: 'border-danger/40 bg-danger/10 text-danger',
  medium: 'border-sev-medium/40 bg-sev-medium/10 text-sev-medium',
  low: 'border-accent/40 bg-accent/10 text-accent',
};

const LABEL: Record<Severity, string> = { high: 'High', medium: 'Medium', low: 'Low' };

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-semibold tracking-wide uppercase ${STYLE[severity]}`}
    >
      <span className="sr-only">Severity: </span>
      {LABEL[severity]}
    </span>
  );
}
