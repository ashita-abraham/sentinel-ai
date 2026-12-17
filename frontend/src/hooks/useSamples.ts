import { useCallback, useEffect, useState } from 'react';

import type { ApiClient, SampleApp } from '../api/types';

export type SamplesState =
  { kind: 'loading' } | { kind: 'ok'; samples: SampleApp[] } | { kind: 'error'; message: string };

export function useSamples(client: ApiClient): { state: SamplesState; reload: () => void } {
  const [state, setState] = useState<SamplesState>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    client
      .listSamples(controller.signal)
      .then((samples) => {
        setState({ kind: 'ok', samples });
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
  }, [client, attempt]);

  const reload = useCallback(() => {
    setState({ kind: 'loading' });
    setAttempt((n) => n + 1);
  }, []);

  return { state, reload };
}
