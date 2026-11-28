import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, ControlPlaneClient } from './api';

const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });
const tokens = { access_token: 'test-access-one', refresh_token: 'test-refresh-one', expires_in: 300 };
afterEach(() => vi.unstubAllGlobals());

describe('Control plane sessions', () => {
  it('uses a configurable or same-origin API base and sends only explicit login credentials', async () => {
    const fetch = vi.fn().mockResolvedValue(json(tokens)); vi.stubGlobal('fetch', fetch);
    const client = new ControlPlaneClient('/');
    expect(fetch).not.toHaveBeenCalled();
    await client.login('test@example.com', 'Explicit-Test-Password');
    expect(fetch.mock.calls[0][0]).toBe('/api/v1/auth/login');
    expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual({ email: 'test@example.com', password: 'Explicit-Test-Password' });
    expect(fetch.mock.calls[0][1].redirect).toBe('error');
  });

  it('single-flights refresh rotation for concurrent 401 responses and retries with the new access token', async () => {
    const fetch = vi.fn(async (url: string, options: RequestInit) => {
      if (url.endsWith('/auth/login')) return json(tokens);
      if (url.endsWith('/auth/refresh')) { await Promise.resolve(); return json({ access_token: 'test-access-two', refresh_token: 'test-refresh-two', expires_in: 300 }); }
      return (options.headers as Record<string, string>).Authorization === 'Bearer test-access-two' ? json({ items: [] }) : json({ error: { code: 'unauthorized' } }, 401);
    });
    vi.stubGlobal('fetch', fetch);
    const client = new ControlPlaneClient('http://control.example.test'); await client.login('test@example.com', 'Explicit-Test-Password');
    const results = await Promise.all([client.request('/admin/users'), client.request('/admin/devices')]);
    expect(results).toEqual([{ items: [] }, { items: [] }]);
    expect(fetch.mock.calls.filter(([url]) => url.endsWith('/auth/refresh'))).toHaveLength(1);
    expect(sessionStorage.getItem('linklet.console.refresh.v1')).toBe('test-refresh-two');
  });

  it('clears expired sessions without an infinite refresh loop', async () => {
    const fetch = vi.fn(async (url: string) => url.endsWith('/auth/login') ? json(tokens) : json({ error: { code: 'unauthorized' } }, 401));
    vi.stubGlobal('fetch', fetch);
    const client = new ControlPlaneClient(); await client.login('test@example.com', 'Explicit-Test-Password');
    const expired = vi.fn(); client.onSessionExpired = expired;
    await expect(client.request('/me')).rejects.toBeInstanceOf(ApiError);
    expect(expired).toHaveBeenCalledOnce();
    expect(sessionStorage.getItem('linklet.console.refresh.v1')).toBeNull();
    expect(fetch.mock.calls.filter(([url]) => url.endsWith('/auth/refresh'))).toHaveLength(1);
  });

  it('does not resurrect a session when a refresh finishes after local logout', async () => {
    let resolveRefresh!: (response: Response) => void;
    const pending = new Promise<Response>(resolve => { resolveRefresh = resolve; });
    const fetch = vi.fn(async (url: string) => url.endsWith('/auth/login') ? json(tokens) : url.endsWith('/auth/refresh') ? pending : json({ error: { code: 'unauthorized' } }, 401));
    vi.stubGlobal('fetch', fetch);
    const client = new ControlPlaneClient(); await client.login('test@example.com', 'Explicit-Test-Password');
    const restore = client.restore(); client.clearSession();
    resolveRefresh(json({ access_token: 'stale-access', refresh_token: 'stale-refresh', expires_in: 300 }));
    await expect(restore).resolves.toBe(false);
    expect(sessionStorage.getItem('linklet.console.refresh.v1')).toBeNull();
  });

  it('does not treat an invalid one-time code as an expired bearer session or replay the operation', async () => {
    const fetch = vi.fn().mockResolvedValueOnce(json(tokens)).mockResolvedValueOnce(json({ error: { code: 'invalid_totp' } }, 401));
    vi.stubGlobal('fetch', fetch); const client = new ControlPlaneClient();
    await client.login('test@example.com', 'Explicit-Test-Password'); const expired = vi.fn(); client.onSessionExpired = expired;
    await expect(client.request('/auth/mfa/enable', 'POST', { totp_code: '123456' })).rejects.toThrow('incorrect, expired, or already used');
    expect(fetch.mock.calls.filter(([url]) => String(url).endsWith('/auth/refresh'))).toHaveLength(0);
    expect(expired).not.toHaveBeenCalled(); expect(sessionStorage.getItem('linklet.console.refresh.v1')).toBe('test-refresh-one');
  });

  it('clears local credentials even if server logout fails and never exposes raw error bodies', async () => {
    const fetch = vi.fn().mockResolvedValueOnce(json(tokens)).mockRejectedValueOnce(new Error('untrusted-stack-secret'));
    vi.stubGlobal('fetch', fetch);
    const client = new ControlPlaneClient(); await client.login('test@example.com', 'Explicit-Test-Password');
    await expect(client.logout()).rejects.toThrow('The control plane could not be reached');
    expect(sessionStorage.getItem('linklet.console.refresh.v1')).toBeNull();
    fetch.mockResolvedValueOnce(json({ error: { code: 'untrusted-secret', message: 'private-key-do-not-render' }, detail: 'password' }, 500));
    await expect(client.publicRequest('/auth/verify-email', { token: 'test' })).rejects.toThrow('The server could not complete this request');
  });
});
