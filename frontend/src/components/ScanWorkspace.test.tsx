import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { ApiError, type ApiClient, type ScanResult } from '../api/types';
import { fakeClient, SECURE_SCAN, VULNERABLE_SCAN } from '../test/fixtures';
import { ScanWorkspace } from './ScanWorkspace';

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function renderReady(client: ApiClient) {
  render(<ScanWorkspace client={client} />);
  await screen.findByRole('radio', { name: /vulnerable/ });
}

describe('ScanWorkspace', () => {
  it('lists the allowlisted samples and selects the first by default', async () => {
    await renderReady(fakeClient());

    const radios = screen.getAllByRole('radio');
    expect(radios).toHaveLength(2);
    expect(radios[0]).toBeChecked();
    expect(screen.getByText('notes-app-vulnerable')).toBeInTheDocument();
    expect(screen.getByText('notes-app-secure')).toBeInTheDocument();
  });

  it('shows an idle prompt before any scan runs', async () => {
    await renderReady(fakeClient());
    expect(screen.getByText(/Choose a sample app and press Scan/)).toBeInTheDocument();
  });

  it('shows a loading state while the scan runs, then the findings', async () => {
    const pending = deferred<ScanResult>();
    const runScan = vi.fn<ApiClient['runScan']>().mockReturnValue(pending.promise);
    await renderReady(fakeClient({ runScan }));

    await userEvent.click(screen.getByRole('button', { name: 'Scan' }));

    expect(runScan).toHaveBeenCalledWith('notes-app-vulnerable', expect.any(AbortSignal));
    expect(screen.getByRole('button', { name: 'Scanning…' })).toBeDisabled();
    expect(screen.getByText(/with Bandit…/)).toBeInTheDocument();
    for (const radio of screen.getAllByRole('radio')) expect(radio).toBeDisabled();

    pending.resolve(VULNERABLE_SCAN);

    expect(await screen.findByRole('heading', { name: /Scan complete/ })).toBeInTheDocument();
    const cards = screen.getAllByRole('article');
    expect(cards).toHaveLength(VULNERABLE_SCAN.findings.length);
  });

  it('renders each finding with location, evidence, rule and remediation', async () => {
    await renderReady(fakeClient());
    await userEvent.click(screen.getByRole('button', { name: 'Scan' }));

    const [first] = await screen.findAllByRole('article');
    const finding = VULNERABLE_SCAN.findings[0];
    if (!first || !finding) throw new Error('expected a finding');
    const card = within(first);

    expect(card.getByRole('heading', { name: /SQL injection/ })).toBeInTheDocument();
    expect(card.getByRole('link', { name: 'CWE-89' })).toHaveAttribute(
      'href',
      'https://cwe.mitre.org/data/definitions/89.html',
    );
    expect(card.getByText('notes_app/store.py')).toBeInTheDocument();
    expect(card.getByText(`:${String(finding.location.startLine)}`)).toBeInTheDocument();
    expect(card.getByText(/Severity:/)).toBeInTheDocument();
    expect(card.getByRole('link', { name: 'bandit B608' })).toBeInTheDocument();
    expect(card.getByText(finding.scannerMessage)).toBeInTheDocument();
    expect(card.getByText('Not verified')).toBeInTheDocument();
    expect(card.getByText(finding.remediation.summary)).toBeInTheDocument();

    const flagged = first.querySelectorAll('[data-flagged]');
    expect(flagged).toHaveLength(1);
    expect(flagged[0]?.textContent).toContain('SELECT');
  });

  it('shows the summary with real scanner metadata and severity counts', async () => {
    await renderReady(fakeClient());
    await userEvent.click(screen.getByRole('button', { name: 'Scan' }));

    const heading = await screen.findByRole('heading', { name: /Scan complete/ });
    const section = heading.closest('section');
    if (!section) throw new Error('summary section missing');
    const summary = within(section);
    expect(summary.getByText(`bandit ${VULNERABLE_SCAN.scanner.version}`)).toBeInTheDocument();
    expect(summary.getByText('B608')).toBeInTheDocument();
    expect(summary.getByText(VULNERABLE_SCAN.scanId)).toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent(/Detected, not verified/);
  });

  it('shows an honest empty state for the secure sample', async () => {
    await renderReady(fakeClient());
    await userEvent.click(screen.getByRole('radio', { name: /secure/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Scan' }));

    expect(await screen.findByText('No findings')).toBeInTheDocument();
    expect(screen.queryAllByRole('article')).toHaveLength(0);
    expect(screen.getByRole('note')).toHaveTextContent(/does not prove the code is secure/);
    expect(SECURE_SCAN.totalFindings).toBe(0);
  });

  it('shows scan errors with their code and retries the same sample', async () => {
    const runScan = vi
      .fn<ApiClient['runScan']>()
      .mockRejectedValueOnce(
        new ApiError('Bandit did not finish within 60 seconds', 504, 'scanner_timeout'),
      )
      .mockResolvedValueOnce(VULNERABLE_SCAN);
    await renderReady(fakeClient({ runScan }));

    await userEvent.click(screen.getByRole('button', { name: 'Scan' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Scan failed');
    expect(alert).toHaveTextContent('Bandit did not finish within 60 seconds');
    expect(alert).toHaveTextContent('scanner_timeout');

    await userEvent.click(screen.getByRole('button', { name: 'Retry scan' }));
    expect(await screen.findByRole('heading', { name: /Scan complete/ })).toBeInTheDocument();
    expect(runScan).toHaveBeenLastCalledWith('notes-app-vulnerable', expect.any(AbortSignal));
  });

  it('shows warnings when the scan was incomplete', async () => {
    const partial: ScanResult = { ...SECURE_SCAN, warnings: ['broken.py: syntax error'] };
    await renderReady(fakeClient({ runScan: () => Promise.resolve(partial) }));
    await userEvent.click(screen.getByRole('button', { name: 'Scan' }));

    expect(await screen.findByLabelText('Scan warnings')).toHaveTextContent('broken.py');
  });

  it('shows an error with a retry when samples cannot be loaded', async () => {
    const listSamples = vi
      .fn<ApiClient['listSamples']>()
      .mockRejectedValueOnce(new ApiError('Backend unreachable'))
      .mockResolvedValueOnce([]);
    render(<ScanWorkspace client={fakeClient({ listSamples })} />);

    expect(await screen.findByRole('alert')).toHaveTextContent('Backend unreachable');
    expect(screen.getByRole('button', { name: 'Scan' })).toBeDisabled();

    await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(listSamples).toHaveBeenCalledTimes(2);
  });
});
