import { useState } from 'react';
import type { FormEvent } from 'react';
import { Button, Field, Icon, Notice, safeMessage } from '@linklet/ui';
import type { LoginInput } from './types';

export function LoginForm({ busy, onLogin }: { busy: boolean; onLogin: (input: LoginInput) => Promise<void> }) {
  const [email, setEmail] = useState(''); const [password, setPassword] = useState(''); const [totp, setTotp] = useState('');
  const [error, setError] = useState(''); const [errors, setErrors] = useState<Record<string, string>>({});
  async function submit(event: FormEvent) {
    event.preventDefault(); const invalid: Record<string, string> = {};
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) invalid.email = 'Enter a valid email address.';
    if (!password) invalid.password = 'Enter your password.';
    if (totp && !/^\d{6}$/.test(totp)) invalid.totp = 'Enter a six-digit authentication code.';
    setErrors(invalid); setError(''); if (Object.keys(invalid).length) return;
    try { await onLogin({ email: email.trim(), password, ...(totp ? { totp_code: totp } : {}) }); setPassword(''); setTotp(''); }
    catch (caught) { setError(safeMessage(caught)); }
  }
  return <form onSubmit={submit} noValidate className="form-stack connect-login">
    <div><span className="eyebrow">Organization Account</span><h2>Sign in to Connect</h2><p>Use your verified Linklet account. Approval is managed by your administrator.</p></div>
    {error && <Notice tone="error">{error}</Notice>}
    <Field label="Email address" name="connect-email" error={errors.email} required><input id="connect-email" type="email" value={email} onChange={event => setEmail(event.target.value)} autoComplete="username" placeholder="you@organization.com" maxLength={254} disabled={busy} aria-invalid={!!errors.email} aria-describedby={errors.email ? 'connect-email-error' : undefined} /></Field>
    <Field label="Password" name="connect-password" error={errors.password} required><input id="connect-password" type="password" value={password} onChange={event => setPassword(event.target.value)} autoComplete="current-password" maxLength={128} disabled={busy} aria-invalid={!!errors.password} aria-describedby={errors.password ? 'connect-password-error' : undefined} /></Field>
    <Field label="Authenticator code" name="connect-totp" error={errors.totp} hint="If two-factor authentication is enabled."><input id="connect-totp" inputMode="numeric" value={totp} onChange={event => setTotp(event.target.value.replace(/\D/g, '').slice(0, 6))} autoComplete="one-time-code" placeholder="6-digit code" disabled={busy} aria-invalid={!!errors.totp} aria-describedby={errors.totp ? 'connect-totp-error' : 'connect-totp-hint'} /></Field>
    <Button type="submit" busy={busy}>Sign in<Icon name="arrow" /></Button>
  </form>;
}

export function EnrollForm({ busy, onEnroll }: { busy: boolean; onEnroll: (name: string) => Promise<void> }) {
  const [name, setName] = useState(''); const [error, setError] = useState('');
  async function submit(event: FormEvent) {
    event.preventDefault(); setError('');
    if (!name.trim() || name.length > 80) { setError('Enter a device name up to 80 characters.'); return; }
    try { await onEnroll(name.trim()); } catch (caught) { setError(safeMessage(caught)); }
  }
  return <form onSubmit={submit} noValidate className="form-stack connect-enroll"><div><span className="eyebrow">This Desktop</span><h2>Register your device</h2><p>The background service creates and protects its keys locally. An administrator must approve this device before it can connect.</p></div><Field name="device-name" label="Device name" error={error} required><input id="device-name" value={name} onChange={event => setName(event.target.value)} placeholder="A name your administrator recognizes" maxLength={80} disabled={busy} autoComplete="off" aria-invalid={!!error} aria-describedby={error ? 'device-name-error' : undefined} /></Field><Button type="submit" busy={busy}>Register device<Icon name="arrow" /></Button></form>;
}
