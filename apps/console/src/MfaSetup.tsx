import { useState } from 'react';
import type { FormEvent } from 'react';
import { Button, Field, formatTime, Modal, Notice, safeMessage } from '@linklet/ui';
import type { ControlPlaneClient } from './api';

export function MfaSetup({ client, email, onClose, onEnabled }: { client: ControlPlaneClient; email: string; onClose: () => void; onEnabled: () => void }) {
  const [setup, setSetup] = useState<{ secret: string; expires_at: string } | null>(null);
  const [code, setCode] = useState(''); const [busy, setBusy] = useState(false); const [error, setError] = useState('');
  async function begin() {
    setBusy(true); setError('');
    try { setSetup(await client.request('/auth/mfa/setup', 'POST', {})); }
    catch (caught) { setError(safeMessage(caught)); } finally { setBusy(false); }
  }
  async function enable(event: FormEvent) {
    event.preventDefault(); setError('');
    if (!/^\d{6}$/.test(code)) { setError('Enter the six-digit code from your authenticator.'); return; }
    setBusy(true);
    try { await client.request('/auth/mfa/enable', 'POST', { totp_code: code }); setSetup(null); setCode(''); onEnabled(); }
    catch (caught) { setError(safeMessage(caught)); } finally { setBusy(false); }
  }
  return <Modal title="Set Up Two-Factor Authentication" onClose={() => { if (!busy) onClose(); }}><div className="form-stack">
    <Notice title="Authenticator Enrollment">Add a time-based (TOTP) account in your authenticator. This setup key is shown only after you explicitly begin enrollment and is never stored in this UI.</Notice>
    <Notice tone="warning">No self-service recovery or recovery codes are implemented in this MVP. Administrator-assisted recovery must be established before production use.</Notice>
    {error && <Notice tone="error">{error}</Notice>}
    {setup ? <form onSubmit={enable} noValidate className="form-stack"><p className="mfa-instructions">Account: <strong>{email}</strong><br />Issuer: Linklet. Time-based, 6 digits, 30-second interval.</p><Field name="mfa-setup-secret" label="Manual setup key (secret)"><input id="mfa-setup-secret" className="mono" value={setup.secret} readOnly autoComplete="off" spellCheck={false} /></Field><p className="muted mfa-expiry">Setup expires {formatTime(setup.expires_at)}. Setup alone does not enable two-factor authentication.</p><Field name="mfa-setup-code" label="Confirm authenticator code" required><input id="mfa-setup-code" value={code} onChange={event => setCode(event.target.value.replace(/\D/g, '').slice(0, 6))} autoComplete="one-time-code" inputMode="numeric" disabled={busy} /></Field><div className="form-actions"><Button type="button" variant="secondary" onClick={onClose} disabled={busy}>Cancel</Button><Button type="submit" busy={busy}>Enable and sign out</Button></div></form> : <div className="form-actions"><Button variant="secondary" onClick={onClose} disabled={busy}>Cancel</Button><Button onClick={begin} busy={busy}>Begin enrollment</Button></div>}
  </div></Modal>;
}
