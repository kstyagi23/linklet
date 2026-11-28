import type { ApiConflict, SessionTokens } from './types';

const REFRESH_KEY = 'linklet.console.refresh.v1';

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public conflicts: ApiConflict[] = []) {
    super(message);
    this.name = 'ApiError';
  }
}

export class ControlPlaneClient {
  private accessToken: string | null = null;
  private refreshToken: string | null = null;
  private refreshRequest: Promise<boolean> | null = null;
  private generation = 0;
  onSessionExpired: (() => void) | null = null;
  readonly baseUrl: string;

  constructor(baseUrl = import.meta.env.VITE_CONTROL_PLANE_URL ?? '') {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    try { this.refreshToken = sessionStorage.getItem(REFRESH_KEY); } catch { /* Storage may be disabled. */ }
  }

  private setSession(tokens: SessionTokens) {
    if (!tokens.access_token || !tokens.refresh_token) throw new ApiError(502, 'invalid_response', 'The server returned an incomplete session.');
    this.accessToken = tokens.access_token;
    this.refreshToken = tokens.refresh_token;
    try { sessionStorage.setItem(REFRESH_KEY, tokens.refresh_token); } catch { /* The in-memory session remains usable. */ }
  }

  clearSession() {
    this.generation += 1;
    this.accessToken = null;
    this.refreshToken = null;
    try { sessionStorage.removeItem(REFRESH_KEY); } catch { /* No persisted token to remove. */ }
  }

  async restore() { return this.refreshToken ? this.refresh() : false; }

  async login(email: string, password: string, totpCode?: string) {
    this.clearSession();
    const generation = this.generation;
    const tokens = await this.raw<SessionTokens>('/auth/login', 'POST', { email, password, ...(totpCode ? { totp_code: totpCode } : {}) });
    if (generation !== this.generation) throw new ApiError(401, 'session_changed', 'Your session changed while signing in. Try again.');
    this.setSession(tokens);
  }

  async logout() {
    const refreshToken = this.refreshToken;
    // Local logout happens even if revocation cannot reach the server.
    this.clearSession();
    if (refreshToken) await this.raw('/auth/logout', 'POST', { refresh_token: refreshToken });
  }

  async publicRequest<T>(path: '/auth/verify-email' | '/auth/register', body: unknown) {
    return this.raw<T>(path, 'POST', body);
  }

  private refresh(): Promise<boolean> {
    if (this.refreshRequest) return this.refreshRequest;
    const generation = this.generation;
    const token = this.refreshToken;
    if (!token) return Promise.resolve(false);
    this.refreshRequest = (async () => {
      try {
        const tokens = await this.raw<SessionTokens>('/auth/refresh', 'POST', { refresh_token: token });
        if (generation !== this.generation) return false;
        this.setSession(tokens);
        return true;
      } catch (error) {
        if (generation === this.generation && error instanceof ApiError && (error.status === 401 || error.status === 403)) {
          this.clearSession();
          this.onSessionExpired?.();
        }
        throw error;
      } finally { this.refreshRequest = null; }
    })();
    return this.refreshRequest;
  }

  async request<T>(path: string, method = 'GET', body?: unknown, signal?: AbortSignal): Promise<T> {
    const generation = this.generation;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const failedToken = this.accessToken;
      try {
        const result = await this.raw<T>(path, method, body, this.accessToken, signal);
        if (generation !== this.generation) throw new ApiError(401, 'session_changed', 'Your session changed. Refresh before continuing.');
        return result;
      } catch (error) {
        if (generation !== this.generation || !(error instanceof ApiError) || error.status !== 401) throw error;
        if (error.code === 'invalid_totp' || error.code === 'invalid_credentials') throw error;
        if (attempt === 1) { this.clearSession(); this.onSessionExpired?.(); throw error; }
        // Concurrent 401s share one rotation; never replay an old request under a different login.
        if (this.accessToken && this.accessToken !== failedToken) continue;
        if (!(await this.refresh())) { this.clearSession(); this.onSessionExpired?.(); throw error; }
      }
    }
    throw new ApiError(401, 'unauthorized', 'Sign in again before continuing.');
  }

  private async raw<T>(path: string, method: string, body?: unknown, token?: string | null, signal?: AbortSignal): Promise<T> {
    let response: Response;
    try {
      response = await fetch(`${this.baseUrl}/api/v1${path}`, {
        method, headers: { Accept: 'application/json', ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        signal: signal ?? AbortSignal.timeout(20_000), credentials: 'omit', cache: 'no-store', redirect: 'error',
      });
    } catch (error) {
      if (signal?.aborted) throw error;
      throw new ApiError(0, 'unreachable', 'The control plane could not be reached. Check the server address and connection.');
    }
    const json = response.status === 204 ? undefined : await response.json().catch(() => undefined);
    if (!response.ok) {
      const code = typeof json?.error?.code === 'string' ? json.error.code : `http_${response.status}`;
      // Never render unknown bodies, validation payloads, credentials, or server tracebacks.
      const message = knownErrors[code] ?? (response.status === 401 ? 'Your session has expired. Sign in again.' : response.status === 403 ? 'You do not have permission to perform this action.' : response.status === 422 ? 'The server rejected these values. Review the fields and try again.' : response.status === 409 ? 'This change conflicts with the current server state. Refresh and try again.' : 'The server could not complete this request. Try again.');
      throw new ApiError(response.status, code, message, Array.isArray(json?.error?.conflicts) ? json.error.conflicts.map((item: ApiConflict) => ({ code: item.code, destination: item.destination })) : []);
    }
    if (json === undefined && response.status !== 204) throw new ApiError(502, 'invalid_response', 'The server did not return a valid API response.');
    return json as T;
  }
}

const knownErrors: Record<string, string> = {
  invalid_credentials: 'The email, password, or authentication code is incorrect.',
  email_not_verified: 'Verify your email before signing in. Use the verification token from your email.',
  email_unverified: 'Verify your email before signing in. Use the verification token from your email.',
  email_verification_required: 'Verify your email before signing in. Use the verification token from your email.',
  mfa_required: 'Enter the six-digit code from your authenticator.',
  invalid_totp: 'This authentication code is incorrect, expired, or already used. Enter a new code.',
  mfa_setup_required: 'Set up two-factor authentication before accessing administrative records.',
  mfa_setup_expired: 'This setup has expired. Close the dialog and begin a new authenticator enrollment.',
  mfa_already_enabled: 'Two-factor authentication is already enabled. Sign in again with an authenticator code.',
  membership_pending: 'Your organization membership is waiting for approval.',
  pending_approval: 'Your organization membership is waiting for approval.',
  invalid_verification_token: 'This verification token is invalid or expired.',
  rate_limited: 'Too many attempts. Wait before trying again.',
  worker_unavailable: 'The selected worker is unavailable. No access has been activated.',
};
