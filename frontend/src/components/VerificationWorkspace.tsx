import { useEffect, useRef, useState } from 'react';

import type { ApiClient, Finding } from '../api/types';
import { useSecurityCases } from '../hooks/useSecurityCases';
import { useVerification } from '../hooks/useVerification';
import { CodeEvidence } from './CodeEvidence';
import { DiffView } from './DiffView';
import { VerificationReportView } from './VerificationReportView';
import { ExternalLink, PRIMARY_BUTTON, SECONDARY_BUTTON, SectionLabel, Spinner } from './ui';

interface Props {
  client: ApiClient;
  sampleId: string;
  finding: Finding;
  onClose: () => void;
}

/**
 * Steps 2–6 of the workflow: review the selected finding, choose a bundled
 * candidate patch, run verification and read the evidence.
 */
export function VerificationWorkspace({ client, sampleId, finding, onClose }: Props) {
  const { state: casesState, reload } = useSecurityCases(client, sampleId);
  const { state: verification, run, reset } = useVerification(client);
  const [chosenId, setChosenId] = useState<string | null>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    const heading = headingRef.current;
    if (!heading) return;
    heading.focus({ preventScroll: true });
    if (typeof heading.scrollIntoView === 'function') {
      heading.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, []);

  const securityCase =
    casesState.kind === 'ok'
      ? casesState.cases.find((c) => c.id === finding.verificationCaseId)
      : undefined;
  const candidates = securityCase?.candidates ?? [];
  const selected = candidates.find((c) => c.id === chosenId) ?? candidates[0];
  const running = verification.kind === 'running';

  return (
    <section
      aria-labelledby="verify-heading"
      className="rounded-lg border border-accent/30 bg-panel p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-xs font-semibold tracking-wide text-ink-muted">VERIFY A FIX</p>
          <h2
            id="verify-heading"
            ref={headingRef}
            tabIndex={-1}
            className="mt-1 text-lg font-semibold focus:outline-none"
          >
            {securityCase ? securityCase.title : 'Security case'}{' '}
            <span className="font-mono text-sm font-normal text-ink-muted">
              {finding.verificationCaseId}
            </span>
          </h2>
        </div>
        <button type="button" onClick={onClose} className={SECONDARY_BUTTON}>
          Close
        </button>
      </div>

      {casesState.kind === 'loading' && (
        <p role="status" className="mt-4 flex items-center gap-2 text-sm text-ink-muted">
          <Spinner /> Loading candidate patches…
        </p>
      )}
      {casesState.kind === 'error' && (
        <div role="alert" className="mt-4 text-sm">
          <p className="text-danger">Could not load candidate patches: {casesState.message}</p>
          <button type="button" onClick={reload} className={`${SECONDARY_BUTTON} mt-3`}>
            Try again
          </button>
        </div>
      )}
      {casesState.kind === 'ok' && !securityCase && (
        <p role="alert" className="mt-4 text-sm text-warn">
          Sentinel has no verification checks for this finding.
        </p>
      )}

      {securityCase && selected && (
        <div className="mt-5 space-y-6">
          <div className="grid gap-5 lg:grid-cols-2">
            <section aria-label="Finding under verification">
              <SectionLabel>FINDING</SectionLabel>
              <p className="text-sm leading-relaxed">{securityCase.summary}</p>
              <p className="mt-2 font-mono text-xs text-ink-muted">
                {finding.rule.scanner} {finding.rule.ruleId} ·{' '}
                <ExternalLink href={securityCase.cweUrl}>CWE-{securityCase.cweId}</ExternalLink> ·{' '}
                {securityCase.file}:{finding.location.startLine} in {securityCase.function}
              </p>
              {finding.evidence.length > 0 && (
                <div className="mt-3">
                  <CodeEvidence lines={finding.evidence} />
                </div>
              )}
            </section>

            <section aria-label="Candidate patches">
              <SectionLabel>CANDIDATE PATCH</SectionLabel>
              <fieldset disabled={running} className="space-y-2">
                <legend className="sr-only">Candidate patch</legend>
                {candidates.map((candidate) => {
                  const checked = candidate.id === selected.id;
                  return (
                    <label
                      key={candidate.id}
                      className={`block cursor-pointer rounded-md border p-3 transition-colors has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-accent ${
                        checked
                          ? 'border-accent/60 bg-accent/5'
                          : 'border-panel-border hover:border-ink-muted/50'
                      }`}
                    >
                      <span className="flex items-center gap-3">
                        <input
                          type="radio"
                          name="candidate"
                          value={candidate.id}
                          checked={checked}
                          onChange={() => {
                            setChosenId(candidate.id);
                            reset();
                          }}
                          className="accent-accent"
                        />
                        <span className="font-medium">{candidate.name}</span>
                      </span>
                      <span className="mt-1 block pl-7 text-sm text-ink-muted">
                        {candidate.description}
                      </span>
                      <span className="mt-1 block pl-7 font-mono text-xs text-ink-muted">
                        {candidate.id}
                      </span>
                    </label>
                  );
                })}
              </fieldset>
              <p className="mt-3 text-xs leading-relaxed text-ink-muted">
                Candidates are hand-written patches bundled with Sentinel, some correct and some
                deliberately flawed. The verdict comes only from running the checks.
              </p>
            </section>
          </div>

          <section aria-label="Proposed change">
            <SectionLabel>PROPOSED CHANGE</SectionLabel>
            <DiffView diff={selected.diff} label={`Diff for ${selected.id}`} />
          </section>

          <div className="flex flex-wrap items-center gap-4">
            <button
              type="button"
              disabled={running}
              onClick={() => {
                run({ sampleId, caseId: securityCase.id, candidateId: selected.id });
              }}
              className={`${PRIMARY_BUTTON} flex items-center gap-2`}
            >
              {running ? 'Verifying…' : 'Run verification'}
            </button>
            <p className="max-w-xl text-xs leading-relaxed text-ink-muted">
              Runs static analysis on both versions, then the exploit and legitimate-use checks
              against the original code and the patch in a separate local process.
            </p>
          </div>

          <div aria-live="polite">
            {verification.kind === 'running' && (
              <div
                role="status"
                className="flex items-center gap-3 rounded-lg border border-panel-border bg-surface/60 p-5"
              >
                <Spinner />
                <span>
                  Verifying <span className="font-mono">{verification.request.candidateId}</span>:
                  scanning, reproducing the exploit on the original, then testing the patch…
                </span>
              </div>
            )}
            {verification.kind === 'error' && (
              <div role="alert" className="rounded-lg border border-danger/40 bg-danger/5 p-5">
                <p className="font-semibold text-danger">Verification could not run</p>
                <p className="mt-1 text-sm">{verification.message}</p>
                {verification.code && (
                  <p className="mt-1 font-mono text-xs text-ink-muted">{verification.code}</p>
                )}
                <button
                  type="button"
                  onClick={() => {
                    run(verification.request);
                  }}
                  className={`${SECONDARY_BUTTON} mt-4`}
                >
                  Retry verification
                </button>
              </div>
            )}
            {verification.kind === 'done' && (
              <VerificationReportView report={verification.report} />
            )}
          </div>
        </div>
      )}
    </section>
  );
}
