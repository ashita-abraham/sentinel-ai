import type { ApiClient } from './api/types';
import { ScanWorkspace } from './components/ScanWorkspace';
import { StatusPanel } from './components/StatusPanel';

const MILESTONES = [
  { name: 'Project foundation', state: 'Done' },
  { name: 'Static vulnerability detection', state: 'Done' },
  { name: 'Security fix verification (reference patches)', state: 'In progress' },
  { name: 'Local model fixes and review', state: 'Planned' },
  { name: 'Benchmark', state: 'Planned' },
] as const;

const STATE_STYLE = {
  Done: 'text-ok',
  'In progress': 'text-accent',
  Planned: 'text-ink-muted',
} as const;

export function App({ client }: { client: ApiClient }) {
  return (
    <div className="min-h-screen">
      <header className="border-b border-panel-border">
        <div className="mx-auto flex max-w-6xl items-center gap-3 px-6 py-4">
          <img src="/favicon.svg" alt="" className="h-7 w-7" />
          <span className="text-lg font-semibold">Sentinel AI</span>
          <span className="ml-auto rounded border border-panel-border px-2 py-0.5 font-mono text-xs text-ink-muted">
            v0.3 · local
          </span>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-6 py-10">
        <h1 className="text-2xl font-semibold">Security analysis</h1>
        <p className="mt-2 max-w-3xl text-ink-muted">
          Scan Sentinel&apos;s bundled sample apps with Bandit, then verify candidate fixes for a
          finding: Sentinel reproduces the exploit on the original code, re-runs it against the
          patch, checks that legitimate behaviour still works and rescans. Candidate patches are
          bundled reference fixtures; model-generated fixes are not built yet.
        </p>

        <div className="mt-8">
          <ScanWorkspace client={client} />
        </div>

        <div className="mt-10 grid gap-6 md:grid-cols-2">
          <StatusPanel client={client} />

          <section
            aria-labelledby="roadmap-heading"
            className="rounded-lg border border-panel-border bg-panel p-6"
          >
            <h2 id="roadmap-heading" className="text-sm font-semibold tracking-wide text-ink-muted">
              ROADMAP
            </h2>
            <ul className="mt-4 space-y-2">
              {MILESTONES.map((m) => (
                <li key={m.name} className="flex justify-between gap-4 text-sm">
                  <span>{m.name}</span>
                  <span className={STATE_STYLE[m.state]}>{m.state}</span>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </main>
    </div>
  );
}
