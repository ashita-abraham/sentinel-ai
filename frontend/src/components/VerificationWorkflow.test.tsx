import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { ApiError, type ApiClient, type VerificationReport } from '../api/types';
import { fakeClient, report, SECURITY_CASES } from '../test/fixtures';
import { ScanWorkspace } from './ScanWorkspace';
import { VerificationReportView } from './VerificationReportView';

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

/** Steps 1–2: scan the vulnerable sample and pick the finding for `caseId`. */
async function openVerification(client: ApiClient, caseId = 'sqli-001') {
  render(<ScanWorkspace client={client} />);
  await screen.findByRole('radio', { name: /vulnerable/ });
  await userEvent.click(screen.getByRole('button', { name: 'Scan' }));
  const cards = await screen.findAllByRole('article');
  const card = cards.find((c) => within(c).queryByText(caseId));
  if (!card) throw new Error(`no finding for ${caseId}`);
  await userEvent.click(within(card).getByRole('button', { name: 'Verify a fix' }));
  return screen.findByRole('region', { name: new RegExp(caseId) });
}

describe('verification workflow', () => {
  it('offers verification only on findings linked to a security case', async () => {
    render(<ScanWorkspace client={fakeClient()} />);
    await screen.findByRole('radio', { name: /vulnerable/ });
    await userEvent.click(screen.getByRole('button', { name: 'Scan' }));
    expect(await screen.findAllByRole('button', { name: 'Verify a fix' })).toHaveLength(2);
    expect(screen.getByRole('note')).toHaveTextContent(/Verify a fix/);
  });

  it('shows the finding evidence, candidate patches and the selected diff', async () => {
    const panel = await openVerification(fakeClient());
    const view = within(panel);

    expect(
      await view.findByRole('heading', { name: /SQL injection in note search/ }),
    ).toHaveFocus();
    const finding = view.getByRole('region', { name: 'Finding under verification' });
    expect(finding.querySelectorAll('[data-flagged]')).toHaveLength(1);
    expect(view.getByRole('link', { name: 'CWE-89' })).toBeInTheDocument();

    const radios = view.getAllByRole('radio');
    expect(radios).toHaveLength(3);
    expect(radios[0]).toBeChecked();
    const diff = view.getByLabelText('Diff for sqli-001-parameterized');
    expect(diff.querySelectorAll('[data-diff="add"]').length).toBeGreaterThan(0);
    expect(diff.querySelectorAll('[data-diff="remove"]').length).toBeGreaterThan(0);

    await userEvent.click(view.getByRole('radio', { name: /str.replace/ }));
    expect(view.getByLabelText('Diff for sqli-001-template-replace')).toHaveTextContent(
      'SEARCH_TEMPLATE',
    );
  });

  it('runs verification for the chosen candidate with a loading state', async () => {
    const pending = deferred<VerificationReport>();
    const runVerification = vi.fn<ApiClient['runVerification']>().mockReturnValue(pending.promise);
    const panel = await openVerification(fakeClient({ runVerification }));
    const view = within(panel);

    await userEvent.click(await view.findByRole('radio', { name: /equality match/ }));
    await userEvent.click(view.getByRole('button', { name: 'Run verification' }));

    expect(runVerification).toHaveBeenCalledWith(
      { sampleId: 'notes-app-vulnerable', caseId: 'sqli-001', candidateId: 'sqli-001-exact-match' },
      expect.any(AbortSignal),
    );
    expect(view.getByRole('button', { name: 'Verifying…' })).toBeDisabled();
    expect(view.getByRole('status')).toHaveTextContent(/reproducing the exploit/);
    for (const radio of view.getAllByRole('radio')) expect(radio).toBeDisabled();

    pending.resolve(report('sqli-001-exact-match'));
    expect(await view.findByText('REGRESSION')).toBeInTheDocument();
  });

  it('shows the verdict for the second case too', async () => {
    const panel = await openVerification(fakeClient(), 'sqli-002');
    const view = within(panel);
    await userEvent.click(await view.findByRole('radio', { name: /Quote the id/ }));
    await userEvent.click(view.getByRole('button', { name: 'Run verification' }));
    expect(await view.findByText('REJECTED')).toBeInTheDocument();
    expect(view.getByText('Still exploitable', { selector: 'p' })).toBeInTheDocument();
  });

  it('clears the old result when another candidate is chosen', async () => {
    const panel = await openVerification(fakeClient());
    const view = within(panel);
    await userEvent.click(await view.findByRole('button', { name: 'Run verification' }));
    expect(await view.findByText('VERIFIED')).toBeInTheDocument();

    await userEvent.click(view.getByRole('radio', { name: /str.replace/ }));
    expect(view.queryByText('VERIFIED')).not.toBeInTheDocument();
  });

  it('shows request errors with their code and retries', async () => {
    const runVerification = vi
      .fn<ApiClient['runVerification']>()
      .mockRejectedValueOnce(
        new ApiError('Another verification is already running.', 429, 'verification_busy'),
      )
      .mockResolvedValueOnce(report('sqli-001-parameterized'));
    const panel = await openVerification(fakeClient({ runVerification }));
    const view = within(panel);

    await userEvent.click(await view.findByRole('button', { name: 'Run verification' }));
    const alert = await view.findByRole('alert');
    expect(alert).toHaveTextContent('Verification could not run');
    expect(alert).toHaveTextContent('verification_busy');

    await userEvent.click(view.getByRole('button', { name: 'Retry verification' }));
    expect(await view.findByText('VERIFIED')).toBeInTheDocument();
    expect(runVerification).toHaveBeenCalledTimes(2);
  });

  it('shows an error with retry when candidate patches cannot load', async () => {
    const listSecurityCases = vi
      .fn<ApiClient['listSecurityCases']>()
      .mockRejectedValueOnce(new ApiError('Backend unreachable'))
      .mockResolvedValueOnce(SECURITY_CASES);
    const panel = await openVerification(fakeClient({ listSecurityCases }));
    const view = within(panel);

    expect(await view.findByRole('alert')).toHaveTextContent('Backend unreachable');
    await userEvent.click(view.getByRole('button', { name: 'Try again' }));
    expect(await view.findAllByRole('radio')).toHaveLength(3);
  });

  it('says so when the finding has no case in the catalog', async () => {
    const panel = await openVerification(
      fakeClient({ listSecurityCases: () => Promise.resolve([]) }),
    );
    expect(await within(panel).findByRole('alert')).toHaveTextContent(
      'no verification checks for this finding',
    );
  });

  it('closes the panel, and a new scan closes it too', async () => {
    const panel = await openVerification(fakeClient());
    await userEvent.click(within(panel).getByRole('button', { name: 'Close' }));
    expect(screen.queryByRole('region', { name: /SQL injection in note/ })).not.toBeInTheDocument();

    const [first] = screen.getAllByRole('button', { name: 'Verify a fix' });
    if (!first) throw new Error('missing button');
    await userEvent.click(first);
    expect(
      await screen.findByRole('region', { name: /SQL injection in note/ }),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Scan' }));
    expect(screen.queryByRole('region', { name: /SQL injection in note/ })).not.toBeInTheDocument();
  });
});

function withVerdict(
  base: VerificationReport,
  overrides: Partial<VerificationReport>,
): VerificationReport {
  return { ...base, ...overrides };
}

describe('VerificationReportView', () => {
  it('renders a VERIFIED report with every stage and its evidence', () => {
    render(<VerificationReportView report={report('sqli-001-parameterized')} />);

    const banner = screen.getByRole('region', { name: 'Security and regression tests passed.' });
    expect(banner).toHaveAttribute('data-verdict', 'VERIFIED');
    expect(banner).toHaveTextContent('VERIFIED');
    expect(banner.className).toContain('border-ok');

    const summary = screen.getByLabelText('Verification summary');
    expect(summary).toHaveTextContent('EXPLOIT ON ORIGINAL');
    expect(summary).toHaveTextContent('Reproduced');
    expect(summary).toHaveTextContent('Blocked');
    expect(summary).toHaveTextContent('2 of 2 exploits as required');
    expect(summary).toHaveTextContent('9 of 9 checks as required');
    expect(summary).toHaveTextContent('No finding');

    const baseline = screen.getByRole('region', { name: 'Baseline: original code' });
    expect(within(baseline).getAllByText('Reproduced')).toHaveLength(2);
    expect(within(baseline).getByText("' OR 1=1 --")).toBeInTheDocument();
    expect(within(baseline).getAllByText(/including notes owned by bob/)).toHaveLength(2);

    const security = screen.getByRole('region', { name: 'Security tests: candidate' });
    expect(within(security).getAllByText('Blocked')).toHaveLength(2);

    expect(screen.getByRole('region', { name: 'Static analysis' })).toHaveTextContent(
      /unrelated pre-existing finding/,
    );
    expect(screen.getByRole('region', { name: 'Limitations' })).toHaveTextContent(
      /not a security sandbox/,
    );
    expect(screen.queryByRole('region', { name: 'Verification errors' })).not.toBeInTheDocument();
  });

  it('renders REJECTED with the exploit that still works, even when the scan is clean', () => {
    render(<VerificationReportView report={report('sqli-001-template-replace')} />);
    const banner = screen.getByRole('region', {
      name: 'The vulnerability is still present in the candidate patch.',
    });
    expect(banner).toHaveTextContent('REJECTED');
    expect(banner).toHaveTextContent(/scanner alone would have accepted/);
    const summary = screen.getByLabelText('Verification summary');
    expect(summary).toHaveTextContent('Still exploitable');
    expect(summary).toHaveTextContent('No finding');
  });

  it('renders REGRESSION naming the failed legitimate-use checks', () => {
    render(<VerificationReportView report={report('sqli-002-swapped-params')} />);
    expect(screen.getByText('REGRESSION')).toBeInTheDocument();
    const regression = screen.getByRole('region', { name: 'Regression tests: candidate' });
    expect(within(regression).getAllByText('Failed').length).toBeGreaterThan(0);
    expect(within(regression).getAllByText(/remaining ids \[1, 2, 3\]/).length).toBeGreaterThan(0);
  });

  it('never uses success styling for an INCONCLUSIVE verdict', () => {
    // Derived from a recorded report: the bundled candidates cannot time out.
    const base = report('sqli-001-parameterized');
    const timedOut = {
      ...base.security,
      status: 'incomplete' as const,
      asExpected: 1,
      incomplete: 1,
      summary: '1 of 2 exploit checks did not complete',
      checks: base.security.checks.map((c, i) =>
        i === 0
          ? {
              ...c,
              outcome: 'timeout' as const,
              asExpected: false,
              error: 'Check exceeded its 5 s time limit.',
            }
          : c,
      ),
    };
    render(
      <VerificationReportView
        report={withVerdict(base, {
          verdict: 'INCONCLUSIVE',
          verdictSummary: 'Verification could not establish a reliable result.',
          reasons: ['Security stage is incomplete.'],
          security: timedOut,
          errors: ['sqli-001-exploit-tautology (candidate): Check exceeded its 5 s time limit.'],
        })}
      />,
    );
    const banner = screen.getByRole('region', {
      name: 'Verification could not establish a reliable result.',
    });
    expect(banner.className).not.toMatch(/\bok\b|border-ok|bg-ok/);
    expect(banner.className).toContain('border-warn');
    expect(screen.getByLabelText('Verification summary')).toHaveTextContent('Incomplete');
    expect(screen.getByText('Timed out')).toHaveClass('text-warn');
    expect(screen.getByRole('region', { name: 'Verification errors' })).toHaveTextContent(
      'time limit',
    );
  });

  it('renders ERROR with the infrastructure errors and stages that did not run', () => {
    const base = report('sqli-001-parameterized');
    const notRun = (stage: VerificationReport['baseline']) => ({
      ...stage,
      status: 'not_run' as const,
      asExpected: 0,
      incomplete: stage.total,
      summary: 'No checks were run',
      checks: stage.checks.map((c) => ({
        ...c,
        outcome: 'not_run' as const,
        asExpected: false,
        observation: '',
      })),
    });
    render(
      <VerificationReportView
        report={withVerdict(base, {
          verdict: 'ERROR',
          verdictSummary: 'A verification infrastructure failure occurred.',
          reasons: ['Infrastructure failure: The candidate run produced a malformed report'],
          baseline: notRun(base.baseline),
          security: notRun(base.security),
          regression: notRun(base.regression),
          errors: ['The candidate run produced a malformed report'],
        })}
      />,
    );
    const banner = screen.getByRole('region', {
      name: 'A verification infrastructure failure occurred.',
    });
    expect(banner).toHaveTextContent('ERROR');
    expect(banner.className).not.toContain('border-ok');
    expect(screen.getByLabelText('Verification summary')).toHaveTextContent('Not run');
    expect(screen.getByRole('region', { name: 'Verification errors' })).toHaveTextContent(
      'malformed report',
    );
  });
});
