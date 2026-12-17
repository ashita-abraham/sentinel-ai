import { useCallback, useEffect, useRef, useState } from 'react';

import {
  ApiError,
  type ApiClient,
  type VerificationReport,
  type VerificationRequest,
} from '../api/types';

export type VerificationState =
  | { kind: 'idle' }
  | { kind: 'running'; request: VerificationRequest }
  | { kind: 'done'; report: VerificationReport }
  | { kind: 'error'; request: VerificationRequest; message: string; code: string | undefined };

/** Runs one verification at a time; a new run, reset or unmount aborts the previous request. */
export function useVerification(client: ApiClient): {
  state: VerificationState;
  run: (request: VerificationRequest) => void;
  reset: () => void;
} {
  const [state, setState] = useState<VerificationState>({ kind: 'idle' });
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(
    () => () => {
      controllerRef.current?.abort();
    },
    [],
  );

  const run = useCallback(
    (request: VerificationRequest) => {
      controllerRef.current?.abort();
      const controller = new AbortController();
      controllerRef.current = controller;
      setState({ kind: 'running', request });
      client
        .runVerification(request, controller.signal)
        .then((report) => {
          if (!controller.signal.aborted) setState({ kind: 'done', report });
        })
        .catch((error: unknown) => {
          if (controller.signal.aborted) return;
          setState({
            kind: 'error',
            request,
            message: error instanceof Error ? error.message : 'Unknown error',
            code: error instanceof ApiError ? error.code : undefined,
          });
        });
    },
    [client],
  );

  const reset = useCallback(() => {
    controllerRef.current?.abort();
    setState({ kind: 'idle' });
  }, []);

  return { state, run, reset };
}
