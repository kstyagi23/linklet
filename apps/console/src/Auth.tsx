import { useState } from 'react';
import type { FormEvent } from 'react';
import { Brand, Button, Field, Icon, Notice, safeMessage } from '@linklet/ui';
import { ApiError, ControlPlaneClient } from './api';

export function Auth({ client, onLogin, sessionMessage }: { client: ControlPlaneClient; onLogin: () => Promise<void>; sessionMessage?: string }) {
  const [mode, setMode] = useState<'login' | 'verify' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [totp, setTotp] = useState('');
  const [verificationToken, setVerificationToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [success, setSuccess] = useState('');
  const [needsVerification, setNeedsVerification] = useState(false);

  function switchMode(next: typeof mode) {
    setMode(next); setError(''); setErrors({}); setSuccess(''); setPassword(''); setVerificationToken('');
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    const invalid: Record<string, string> = {};
    if (mode === 'verify') { if (!verificationToken.trim()) invalid.token = 'Enter the token from your verification email.'; }
    else {
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) invalid.email = 'Enter a valid email address.';
      if (!password) invalid.password = 'Enter your password.';
      if (mode === 'register' && (password.length < 12 || password.length > 128)) invalid.password = 'Use between 12 and 128 characters.';
      if (mode === 'register' && (!displayName.trim() || displayName.length > 80)) invalid.display_name = 'Enter your name, up to 80 characters.';
      if (totp && !/^\d{6}$/.test(totp)) invalid.totp = 'Enter a six-digit authentication code.';
    }
    setErrors(invalid); setError(''); setSuccess('');
    if (Object.keys(invalid).length) return;
    setBusy(true);
    try {
      if (mode === 'verify') {
        await client.publicRequest('/auth/verify-email', { token: verificationToken.trim() });
        setVerificationToken(''); setMode('login'); setSuccess('Email verified. Sign in to check your organization approval.');
      } else if (mode === 'register') {
        await client.publicRequest('/auth/register', { email: email.trim(), password, display_name: displayName.trim() });
        setPassword(''); setMode('verify'); setSuccess('Registration received. Check your email for a verification token. Organization approval is a separate step.');
      } else {
        await client.login(email.trim(), password, totp || undefined);
        setPassword(''); setTotp('');
        await onLogin();
      }
    } catch (caught) {
      setError(safeMessage(caught));
      if (caught instanceof ApiError && ['email_not_verified', 'email_unverified', 'email_verification_required'].includes(caught.code)) setNeedsVerification(true);
    } finally { setBusy(false); }
  }

  const description = mode === 'login' ? 'Manage access with intent.' : mode === 'verify' ? 'Confirm your email.' : 'Request organization access.';
  return <div className="auth-page">
    <section className="auth-story" aria-label="About Linklet Console">
      <Brand product="Console" />
      <div className="auth-story-copy"><span className="eyebrow">The Network, Deliberately</span><h1>Clear boundaries.<br />Live perspective.</h1><p>One place to manage people, infrastructure, and the resources they are permitted to reach.</p>
      </div>
      <div className="auth-flow-art"><svg viewBox="0 0 500 320" fill="none" aria-hidden="true">{Array.from({ length: 24 }, (_, index) => <path key={index} className={`flow-tone-${index % 4}`} strokeWidth={index % 5 === 0 ? 3 : 1} opacity=".4" d={`M${45 + index * 17} 34 C${45 + index * 17} 155 ${80 + (index * 71) % 340} 160 ${80 + (index * 71) % 340} 286`} />)}<path d="M35 34h430M60 286h380" stroke="#81959b" strokeWidth=".6" strokeDasharray="2 4" /></svg><span className="auth-flow-caption">EXPLICIT ACCESS / MEASURED SIGNALS</span></div>
      <div className="auth-principles"><span><Icon name="shield" />Explicit access</span><span><Icon name="workers" />Independent enforcement</span><span><Icon name="audit" />Accountable changes</span></div>
      <span className="auth-footnote">Linklet Console <span className="mono">/ 01</span></span>
    </section>
    <main className="auth-main"><div className="auth-box">
      <div className="mobile-brand"><Brand product="Console" /></div>
      <span className="eyebrow">Organization Console</span><h2>{description}</h2><p className="auth-description">{mode === 'login' ? 'Sign in with your organization account.' : mode === 'verify' ? 'Use the verification token delivered to your email. This does not approve organization membership.' : 'Verify your email, then wait for an administrator to approve your membership.'}</p>
      {sessionMessage && <Notice tone="warning">{sessionMessage}</Notice>}
      {error && <Notice tone="error">{error}</Notice>}
      {success && <Notice tone="success">{success}</Notice>}
      <form onSubmit={submit} noValidate className="form-stack">
        {mode === 'register' && <Field name="display_name" label="Your name" error={errors.display_name} required><input id="display_name" value={displayName} onChange={e => setDisplayName(e.target.value)} autoComplete="name" maxLength={80} aria-invalid={!!errors.display_name} aria-describedby={errors.display_name ? 'display_name-error' : undefined} /></Field>}
        {mode !== 'verify' ? <>
          <Field name="email" label="Email address" error={errors.email} required><input id="email" type="email" value={email} onChange={e => setEmail(e.target.value)} autoComplete="username" placeholder="you@organization.com" maxLength={254} aria-invalid={!!errors.email} aria-describedby={errors.email ? 'email-error' : undefined} /></Field>
          <Field name="password" label="Password" error={errors.password} hint={mode === 'register' ? '12-128 characters. No default credentials are provided.' : undefined} required><input id="password" type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete={mode === 'register' ? 'new-password' : 'current-password'} maxLength={128} aria-invalid={!!errors.password} aria-describedby={errors.password ? 'password-error' : mode === 'register' ? 'password-hint' : undefined} /></Field>
          {mode === 'login' && <Field name="totp" label="Authenticator code" error={errors.totp} hint="Required when two-factor authentication is enabled."><input id="totp" value={totp} onChange={e => setTotp(e.target.value.replace(/\D/g, '').slice(0, 6))} inputMode="numeric" autoComplete="one-time-code" placeholder="6-digit code" aria-invalid={!!errors.totp} aria-describedby={errors.totp ? 'totp-error' : 'totp-hint'} /></Field>}
        </> : <Field name="token" label="Verification token" error={errors.token} required><input id="token" value={verificationToken} onChange={e => setVerificationToken(e.target.value)} autoComplete="off" maxLength={2048} aria-invalid={!!errors.token} aria-describedby={errors.token ? 'token-error' : undefined} /></Field>}
        <Button type="submit" busy={busy} className="auth-submit">{mode === 'login' ? 'Sign in' : mode === 'verify' ? 'Verify email' : 'Request access'}<Icon name="arrow" /></Button>
      </form>
      <div className="auth-links">{mode === 'login' ? <><button onClick={() => switchMode('register')}>Request an account</button><button onClick={() => switchMode('verify')}>{needsVerification ? 'Verify your email to continue' : 'Verify email'}</button></> : <button onClick={() => switchMode('login')}>Back to sign in</button>}</div>
      <p className="auth-security"><Icon name="lock" />Email verification, organization approval, and device approval are separate checks.</p>
    </div></main>
  </div>;
}
