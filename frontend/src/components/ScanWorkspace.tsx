import { useState } from 'react';

import type { ApiClient } from '../api/types';
import { useSamples } from '../hooks/useSamples';
import { useScan } from '../hooks/useScan';
import { SampleSelector } from './SampleSelector';
import { ScanResults } from './ScanResults';
import { BUTTON, Spinner } from './ui';
import { VerificationWorkspace } from './VerificationWorkspace';

export function ScanWorkspace({ client }: { client: ApiClient }) {
  const { state: samplesState, reload } = useSamples(client);
  const { state: scan, run } = useScan(client);
  const [chosenId, setChosenId] = useState<string | null>(null);
  const [verifyFindingId, setVerifyFindingId] = useState<string | null>(null);

  const samples = samplesState.kind === 'ok' ? samplesState.samples : [];
  const selectedId = chosenId ?? samples[0]?.id ?? '';
  const running = scan.kind === 'running';
  const verifyFinding =
    scan.kind === 'done'
      ? scan.result.findings.find((f) => f.id === verifyFindingId && f.verificationCaseId)
      : undefined;
  const startScan = (sampleId: string) => {
    setVerifyFindingId(null);
    run(sampleId);
  };

  return (
    <div className="grid gap-6 lg:grid-cols-[22rem_1fr]">
      <section
        aria-labelledby="scan-heading"
        className="h-fit rounded-lg border border-panel-border bg-panel p-5"
      >
        <h2 id="scan-heading" className="text-sm font-semibold tracking-wide text-ink-muted">
          SCAN A SAMPLE APP
        </h2>

        <div className="mt-4">
          {samplesState.kind === 'loading' && (
            <p role="status" className="flex items-center gap-2 text-sm text-ink-muted">
              <Spinner /> Loading sample apps…
            </p>
          )}
          {samplesState.kind === 'error' && (
            <div role="alert" className="text-sm">
              <p className="text-danger">Could not load sample apps: {samplesState.message}</p>
              <button
                type="button"
                onClick={reload}
                className={`${BUTTON} mt-3 border border-panel-border hover:border-accent`}
              >
                Try again
              </button>
            </div>
          )}
          {samplesState.kind === 'ok' && (
            <SampleSelector
              samples={samples}
              selectedId={selectedId}
              onSelect={setChosenId}
              disabled={running}
            />
          )}
        </div>

        <button
          type="button"
          onClick={() => {
            startScan(selectedId);
          }}
          disabled={running || selectedId === ''}
          className={`${BUTTON} mt-4 flex w-full items-center justify-center gap-2 bg-accent text-surface hover:bg-accent/90`}
        >
          {running ? 'Scanning…' : 'Scan'}
        </button>
        <p className="mt-3 text-xs leading-relaxed text-ink-muted">
          Runs Bandit locally on the sample&apos;s source. The code is parsed, never executed. Only
          the bundled samples above can be scanned.
        </p>
      </section>

      <div aria-live="polite" className="min-w-0">
        {scan.kind === 'idle' && (
          <div className="flex h-full min-h-48 items-center justify-center rounded-lg border border-dashed border-panel-border p-8 text-center text-sm text-ink-muted">
            Choose a sample app and press Scan. Results come from a real Bandit run on your machine.
          </div>
        )}
        {scan.kind === 'running' && (
          <div
            role="status"
            className="flex min-h-48 items-center justify-center gap-3 rounded-lg border border-panel-border bg-panel p-8"
          >
            <Spinner />
            <span>
              Scanning <span className="font-mono">{scan.sampleId}</span> with Bandit…
            </span>
          </div>
        )}
        {scan.kind === 'error' && (
          <div role="alert" className="rounded-lg border border-danger/40 bg-danger/5 p-5">
            <p className="font-semibold text-danger">Scan failed</p>
            <p className="mt-1 text-sm">{scan.message}</p>
            {scan.code && <p className="mt-1 font-mono text-xs text-ink-muted">{scan.code}</p>}
            <button
              type="button"
              onClick={() => {
                startScan(scan.sampleId);
              }}
              className={`${BUTTON} mt-4 border border-panel-border hover:border-accent`}
            >
              Retry scan
            </button>
          </div>
        )}
        {scan.kind === 'done' && (
          <ScanResults
            result={scan.result}
            selectedFindingId={verifyFinding?.id ?? null}
            onVerify={(finding) => {
              setVerifyFindingId(finding.id);
            }}
          />
        )}
      </div>

      {scan.kind === 'done' && verifyFinding && (
        <div className="lg:col-span-2">
          <VerificationWorkspace
            key={verifyFinding.id}
            client={client}
            sampleId={scan.result.sample.id}
            finding={verifyFinding}
            onClose={() => {
              setVerifyFindingId(null);
            }}
          />
        </div>
      )}
    </div>
  );
}
