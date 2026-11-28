import { useState } from 'react';
import type { FormEvent } from 'react';
import { Button, Field, formatTime, Modal, Notice, safeMessage } from '@linklet/ui';
import type { ControlPlaneClient } from './api';

export function ConfirmChange({ title, name, state, onClose, onConfirm }: { title: string; name: string; state: string; onClose: () => void; onConfirm: () => Promise<void> }) {
  const [busy, setBusy] = useState(false); const [error, setError] = useState('');
  const restrictive = ['revoked', 'suspended', 'denied', 'disabled'].includes(state);
  async function confirm() { setBusy(true); setError(''); try { await onConfirm(); } catch (caught) { setError(safeMessage(caught)); } finally { setBusy(false); } }
  return <Modal title={title} onClose={() => { if (!busy) onClose(); }}>
    <p className="confirmation-copy">Change <strong>{name}</strong> to <strong>{state}</strong>.</p>
    <Notice tone={restrictive ? 'warning' : 'info'}>{restrictive ? 'This updates authorization immediately, but remote enforcement can lag. Existing worker peers are removed after an acknowledged desired revision or bounded lease expiry. Revoked worker credentials cannot be reactivated.' : 'Approval is an explicit authorization decision. Grants, approved devices, and worker acknowledgements are still required before networking can activate.'}</Notice>
    {error && <div className="editor-error"><Notice tone="error">{error}</Notice></div>}
    <div className="form-actions"><Button variant="secondary" onClick={onClose} disabled={busy}>Cancel</Button><Button variant={restrictive ? 'danger' : 'primary'} busy={busy} onClick={confirm}>{title}</Button></div>
  </Modal>;
}

export function WorkerTokenDialog({ client, onClose }: { client: ControlPlaneClient; onClose: () => void }) {
  const [name, setName] = useState(''); const [ttl, setTtl] = useState('600'); const [busy, setBusy] = useState(false);
  const [issued, setIssued] = useState<{ token: string; expires_at: string; organization_id: string } | null>(null);
  const [error, setError] = useState(''); const [errors, setErrors] = useState<Record<string, string>>({}); const [copied, setCopied] = useState(false);
  async function submit(event: FormEvent) {
    event.preventDefault(); const invalid: Record<string, string> = {};
    if (!name.trim() || name.length > 80) invalid.name = 'Enter a worker enrollment name up to 80 characters.';
    if (!/^\d+$/.test(ttl) || Number(ttl) < 60 || Number(ttl) > 3600) invalid.ttl = 'Use a lifetime from 60 to 3600 seconds.';
    setErrors(invalid); setError(''); if (Object.keys(invalid).length) return;
    setBusy(true); try { setIssued(await client.request('/admin/worker-registration-tokens', 'POST', { name: name.trim(), ttl_seconds: Number(ttl) })); }
    catch (caught) { setError(safeMessage(caught)); } finally { setBusy(false); }
  }
  async function copy() { try { await navigator.clipboard.writeText(issued!.token); setCopied(true); } catch { setError('Clipboard access was denied. Select the token directly instead.'); } }
  return <Modal title="Issue Worker Registration Token" onClose={() => { if (!busy) onClose(); }}>
    {error && <div className="editor-error"><Notice tone="error">{error}</Notice></div>}
    {issued ? <div className="form-stack"><Notice tone="warning" title="Shown exactly once">This credential is not stored in Console. Closing this dialog removes it from this view. It permits one enrollment and must be handled as a secret.</Notice><Field label="One-time registration token" name="issued-token"><textarea id="issued-token" value={issued.token} readOnly spellCheck={false} className="mono one-time-token" autoComplete="off" /></Field><p className="muted">Expires {formatTime(issued.expires_at)}. The worker appears in inventory only after enrollment.</p><div className="inline-actions"><Button variant="secondary" onClick={copy}>{copied ? 'Copied' : 'Copy token'}</Button><Button onClick={onClose}>Close and clear</Button></div></div> : <form onSubmit={submit} noValidate className="form-stack"><Notice>Enrollment binds the Node to this organization. The worker generates its own private key; Console never receives it.</Notice><Field name="worker-token-name" label="Enrollment name" error={errors.name} required><input id="worker-token-name" value={name} onChange={e => setName(e.target.value)} autoComplete="off" maxLength={80} aria-invalid={!!errors.name} aria-describedby={errors.name ? 'worker-token-name-error' : undefined} /></Field><Field name="worker-token-ttl" label="Token lifetime (seconds)" error={errors.ttl} hint="Short-lived and single-use. Default: ten minutes; maximum: one hour."><input id="worker-token-ttl" type="number" value={ttl} onChange={e => setTtl(e.target.value)} min={60} max={3600} aria-invalid={!!errors.ttl} aria-describedby={errors.ttl ? 'worker-token-ttl-error' : 'worker-token-ttl-hint'} /></Field><div className="form-actions"><Button variant="secondary" type="button" onClick={onClose} disabled={busy}>Cancel</Button><Button type="submit" busy={busy}>Issue token</Button></div></form>}
  </Modal>;
}
