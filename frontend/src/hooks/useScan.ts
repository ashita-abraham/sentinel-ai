import { useCallback, useEffect, useRef, useState } from 'react';

import { ApiError, type ApiClient, type ScanResult } from '../api/types';

export type ScanState =
  | { kind: 'idle' }
  | { kind: 'running'; sampleId: string }
  | { kind: 'done'; result: ScanResult }
  | { kind: 'error'; sampleId: string; message: string; code: string | undefined };

/** Runs one scan at a time; a new scan or unmount aborts the previous request. */
export function useScan(client: ApiClient): { state: ScanState; run: (sampleId: string) => void } {
  const [state, setState] = useState<ScanState>({ kind: 'idle' });
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(
    () => () => {
      controllerRef.current?.abort();
    },
    [],
  );

  const run = useCallback(
    (sampleId: string) => {
      controllerRef.current?.abort();
      const controller = new AbortController();
      controllerRef.current = controller;
      setState({ kind: 'running', sampleId });
      client
        .runScan(sampleId, controller.signal)
        .then((result) => {
          if (!controller.signal.aborted) setState({ kind: 'done', result });
        })
        .catch((error: unknown) => {
          if (controller.signal.aborted) return;
          setState({
            kind: 'error',
            sampleId,
            message: error instanceof Error ? error.message : 'Unknown error',
            code: error instanceof ApiError ? error.code : undefined,
          });
        });
    },
    [client],
  );

  return { state, run };
}
