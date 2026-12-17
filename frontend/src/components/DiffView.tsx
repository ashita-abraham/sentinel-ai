/** A unified diff rendered as text, with added and removed lines marked. */
export function DiffView({ diff, label }: { diff: string; label: string }) {
  const lines = diff.replace(/\n$/, '').split('\n');
  return (
    <pre
      aria-label={label}
      className="max-h-96 overflow-auto rounded-md border border-panel-border bg-surface py-2 font-mono text-[13px] leading-6"
    >
      <code>
        {lines.map((line, index) => {
          const kind =
            line.startsWith('+++') || line.startsWith('---')
              ? 'file'
              : line.startsWith('@@')
                ? 'hunk'
                : line.startsWith('+')
                  ? 'add'
                  : line.startsWith('-')
                    ? 'remove'
                    : 'context';
          return (
            <span
              key={index}
              data-diff={kind}
              className={`block px-3 whitespace-pre ${STYLE[kind]}`}
            >
              {kind === 'add' && <span className="sr-only">Added: </span>}
              {kind === 'remove' && <span className="sr-only">Removed: </span>}
              {line}
            </span>
          );
        })}
      </code>
    </pre>
  );
}

const STYLE = {
  file: 'text-ink-muted',
  hunk: 'text-accent',
  add: 'bg-ok/10 text-ok',
  remove: 'bg-danger/10 text-danger',
  context: 'text-ink',
} as const;
