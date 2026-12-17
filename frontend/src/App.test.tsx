import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { ApiError, type ApiClient, type HealthStatus } from './api/types';
import { App } from './App';
import { fakeClient as baseClient } from './test/fixtures';

const HEALTHY: HealthStatus = {
  status: 'ok',
  service: 'sentinel-api',
  version: '0.1.0',
  environment: 'test',
};

function fakeClient(getHealth: ApiClient['getHealth']): ApiClient {
  return baseClient({ getHealth });
}

describe('App', () => {
  it('shows the backend as connected when health succeeds', async () => {
    render(<App client={fakeClient(() => Promise.resolve(HEALTHY))} />);

    expect(await screen.findByText('Backend connected')).toBeInTheDocument();
    expect(screen.getByText('0.1.0')).toBeInTheDocument();
  });

  it('shows an error state when the backend is down', async () => {
    render(<App client={fakeClient(() => Promise.reject(new ApiError('Backend unreachable')))} />);

    expect(await screen.findByText('Backend unavailable')).toBeInTheDocument();
    expect(screen.getByText('Backend unreachable')).toBeInTheDocument();
  });

  it('rechecks the backend when the user clicks Recheck', async () => {
    const getHealth = vi
      .fn<ApiClient['getHealth']>()
      .mockRejectedValueOnce(new ApiError('Backend unreachable'))
      .mockResolvedValueOnce(HEALTHY);
    render(<App client={fakeClient(getHealth)} />);

    await screen.findByText('Backend unavailable');
    await userEvent.click(screen.getByRole('button', { name: 'Recheck' }));

    expect(await screen.findByText('Backend connected')).toBeInTheDocument();
    expect(getHealth).toHaveBeenCalledTimes(2);
  });
});
