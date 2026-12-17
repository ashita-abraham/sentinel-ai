import type { CodeLine } from '../api/types';

/** Source lines with line numbers; flagged lines are highlighted and announced. */
export function CodeEvidence({ lines }: { lines: CodeLine[] }) {
  return (
    <pre className="overflow-x-auto rounded-md border border-panel-border bg-surface py-2 font-mono text-[13px] leading-6">
      <code>
        {lines.map((line) => (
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
  );
}
