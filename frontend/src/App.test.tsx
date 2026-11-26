import { render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';

describe('SentinelX Dashboard Shell', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('Control plane offline in unit test')),
    );
  });

  it('renders platform branding, authorized scope notice, and module cards', async () => {
    render(<App />);
    expect(screen.getByRole('heading', { name: 'SENTINELX' })).toBeInTheDocument();
    expect(screen.getByText(/Strict Authorized Scope Enforcement Active/i)).toBeInTheDocument();
    expect(screen.getByText('Control Plane')).toBeInTheDocument();
    expect(screen.getByText('QA Automation Engine')).toBeInTheDocument();
    expect(await screen.findByText(/Control Plane: OFFLINE/i)).toBeInTheDocument();
  });
});

