import { useCallback, useEffect, useState } from 'react';

import type { ApiClient, SecurityCaseDetail } from '../api/types';

export type CasesState =
  | { kind: 'loading' }
  | { kind: 'ok'; cases: SecurityCaseDetail[] }
  | { kind: 'error'; message: string };

/** Loads the security cases (with candidate patches) for one sample app. */
export function useSecurityCases(
  client: ApiClient,
  sampleId: string,
): { state: CasesState; reload: () => void } {
  const [state, setState] = useState<CasesState>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    client
      .listSecurityCases(sampleId, controller.signal)
      .then((cases) => {
        setState({ kind: 'ok', cases });
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        setState({
          kind: 'error',
          message: error instanceof Error ? error.message : 'Unknown error',
        });
      });
    return () => {
      controller.abort();
    };
  }, [client, sampleId, attempt]);

  const reload = useCallback(() => {
    setState({ kind: 'loading' });
    setAttempt((n) => n + 1);
  }, []);

  return { state, reload };
}
