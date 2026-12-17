/** Small shared UI pieces. */

export const BUTTON =
  'rounded-md px-4 py-2 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent disabled:cursor-not-allowed disabled:opacity-50';

export const PRIMARY_BUTTON = `${BUTTON} bg-accent text-surface hover:bg-accent/90`;
export const SECONDARY_BUTTON = `${BUTTON} border border-panel-border hover:border-accent`;

export function Spinner() {
  return (
    <span
      aria-hidden="true"
      className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-accent/30 border-t-accent motion-reduce:animate-none"
    />
  );
}

export function ExternalLink({ href, children }: { href: string; children: React.ReactNode }) {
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

export function SectionLabel({ children }: { children: React.ReactNode }) {
  return <h4 className="mb-2 text-xs font-semibold tracking-wide text-ink-muted">{children}</h4>;
}
