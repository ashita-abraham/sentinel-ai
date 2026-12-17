import { useCallback, useEffect, useState } from 'react';

import type { ApiClient, HealthStatus } from '../api/types';

export type HealthState =
  | { kind: 'loading' }
  | { kind: 'ok'; health: HealthStatus; checkedAt: Date }
  | { kind: 'error'; message: string };

export function useHealth(client: ApiClient): { state: HealthState; refresh: () => void } {
  const [state, setState] = useState<HealthState>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    client
      .getHealth(controller.signal)
      .then((health) => {
        setState({ kind: 'ok', health, checkedAt: new Date() });
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        const message = error instanceof Error ? error.message : 'Unknown error';
        setState({ kind: 'error', message });
      });
    return () => {
      controller.abort();
    };
  }, [client, attempt]);

  const refresh = useCallback(() => {
    setState({ kind: 'loading' });
    setAttempt((n) => n + 1);
  }, []);

  return { state, refresh };
}
