import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ControlPlaneClient } from './api';
import { MfaSetup } from './MfaSetup';

afterEach(() => vi.unstubAllGlobals());

describe('Explicit authenticator enrollment', () => {
  it('does not request or render an enrollment secret until an explicit action', async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ secret: 'TESTONLYBASE32SETUP', expires_at: '2030-01-01T12:00:00Z', otpauth_uri: 'otpauth://totp/Linklet:test' }), { status: 200 }));
    vi.stubGlobal('fetch', fetch);
    render(<MfaSetup client={new ControlPlaneClient()} email="test@example.test" onClose={vi.fn()} onEnabled={vi.fn()} />);
    expect(fetch).not.toHaveBeenCalled(); expect(screen.queryByLabelText('Manual setup key (secret)')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Begin enrollment' }));
    expect(await screen.findByLabelText('Manual setup key (secret)')).toHaveValue('TESTONLYBASE32SETUP');
    expect(fetch.mock.calls[0][0]).toBe('/api/v1/auth/mfa/setup');
    expect(sessionStorage.getItem('TESTONLYBASE32SETUP')).toBeNull();
  });

  it('confirms a typed code and requires a new login rather than silently retaining the old session', async () => {
    const fetch = vi.fn().mockResolvedValueOnce(new Response(JSON.stringify({ secret: 'TESTONLYBASE32SETUP', expires_at: '2030-01-01T12:00:00Z' }), { status: 200 })).mockResolvedValueOnce(new Response(JSON.stringify({ status: 'mfa_enabled', new_login_required: true }), { status: 200 }));
    vi.stubGlobal('fetch', fetch); const enabled = vi.fn(); const user = userEvent.setup();
    render(<MfaSetup client={new ControlPlaneClient()} email="test@example.test" onClose={vi.fn()} onEnabled={enabled} />);
    await user.click(screen.getByRole('button', { name: 'Begin enrollment' }));
    await user.type(await screen.findByLabelText('Confirm authenticator code'), '123456');
    await user.click(screen.getByRole('button', { name: 'Enable and sign out' }));
    expect(enabled).toHaveBeenCalledOnce();
    expect(JSON.parse(fetch.mock.calls[1][1].body)).toEqual({ totp_code: '123456' });
  });
});
