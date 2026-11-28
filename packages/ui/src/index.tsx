import { cloneElement, isValidElement, useEffect, useId, useRef } from 'react';
import type { ButtonHTMLAttributes, ReactNode, SVGProps } from 'react';

export function Brand({ product, compact = false }: { product?: string; compact?: boolean }) {
  return <div className={`brand ${compact ? 'brand-compact' : ''}`}>
    <svg viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path d="M18 9V7a5 5 0 0 0-5-5H8a5 5 0 0 0-5 5v9a5 5 0 0 0 5 5h7" stroke="currentColor" strokeWidth="3.5" />
      <path d="M14 23v2a5 5 0 0 0 5 5h5a5 5 0 0 0 5-5v-9a5 5 0 0 0-5-5h-7" stroke="currentColor" strokeWidth="3.5" />
    </svg>
    <span className="brand-name">linklet<span className="brand-dot">.</span></span>
    {product && <span className="brand-product">{product}</span>}
  </div>;
}

export function MeshIllustration({ className = '' }: { className?: string }) {
  const id = useId();
  return <svg className={`mesh-illustration ${className}`} viewBox="0 0 600 430" fill="none" aria-hidden="true">
    <defs>
      <linearGradient id={`${id}-glass`} x1="332" y1="100" x2="440" y2="300" gradientUnits="userSpaceOnUse"><stop stopColor="#cfdee5" stopOpacity=".85" /><stop offset="1" stopColor="#91afbd" stopOpacity=".7" /></linearGradient>
      <linearGradient id={`${id}-stone`} x1="249" y1="112" x2="336" y2="320" gradientUnits="userSpaceOnUse"><stop stopColor="#e4e1da" /><stop offset="1" stopColor="#b9b9b2" /></linearGradient>
      <radialGradient id={`${id}-shadow`}><stop stopColor="#657781" stopOpacity=".16" /><stop offset="1" stopColor="#657781" stopOpacity="0" /></radialGradient>
    </defs>
    <ellipse cx="315" cy="349" rx="215" ry="62" fill={`url(#${id}-shadow)`} />
    <g className="mesh-fine" opacity=".23">
      <path d="m48 282 260 132 251-127M69 252l260 132 229-116M91 223l261 132 204-106M114 199l258 131 180-90M138 177l255 129 151-75M161 157l253 127 119-58" />
      <path d="M46 286 298 161M75 304l250-125M110 321l249-124M143 339l251-125M178 357l249-123M213 375l248-123M248 393l251-124M283 410l250-125" />
    </g>
    <g className="mesh-guide">
      <path d="M126 141v167l182 93M473 104v229L308 415M194 73l283 143M194 73v246M82 269l252-127 186 93M340 41v333" />
      <path d="m126 182 120 61M432 186l76 39M189 330l84-42M398 319l61 32" />
    </g>
    <g stroke="#7d898e" strokeWidth=".9" strokeLinejoin="round">
      <path d="m189 307 124 63 162-81-124-62Z" fill="#efede7" />
      <path d="M189 307v10l124 63v-10Z" fill="#c6c8c2" />
      <path d="m313 370 162-81v10l-162 81Z" fill="#d6dfe0" />
      <path d="m207 310 106 54 145-72-107-54Z" fill="#e5e7e2" />
      <path d="M225 260v48m44-25v48m46-64v85m54-111v84m55-111v83" />
      <path d="m216 254 100 51 119-60-100-51Z" fill="#e9e8e1" />
      <path d="M216 254v8l100 51v-8Zm100 51 119-60v8l-119 60Z" fill="#b2bcc0" />
      <path d="m249 98 87 44v167l-87-44Z" fill={`url(#${id}-stone)`} />
      <path d="m336 142 96-48v167l-96 48Z" fill={`url(#${id}-glass)`} />
      <path d="m249 98 96-48 87 44-96 48Z" fill="#f0eee7" />
      <path d="m249 98 87 44v7l-87-44Zm87 44 96-48v7l-96 48Z" fill="#aeb7b7" />
      <path d="m249 138 87 44 96-48M249 179l87 44 96-48M249 220l87 44 96-48M249 259l87 44 96-48" />
      <path d="M269 115v157m20-147v157m20-147v157M355 139v160m19-170v160m19-169v160m19-169v160" opacity=".55" />
      <path d="m336 187 96-48v5l-96 48Zm0 41 96-48v5l-96 48Zm0 41 96-48v5l-96 48Z" fill="#dbe3e2" />
      <path d="m266 101 52 26 64-32-53-26Z" fill="#e1e2dc" />
      <path d="m281 96 29 15 38-19-29-15Z" fill="#bdc9cc" />
      <path d="M281 96v8l29 15v-8Zm29 15 38-19v8l-38 19Z" fill="#a8bcc5" />
      <path d="m362 93 23 11 19-9-23-12Z" fill="#d1d3cc" />
      <path d="m385 104 19-9v6l-19 10Zm-23-11v6l23 12v-7Z" fill="#b7bfbb" />
      <path d="m166 255 58 29v53l-58-29Z" fill="#cdd3d0" />
      <path d="m224 284 34-17v53l-34 17Z" fill="#91aeba" fillOpacity=".7" />
      <path d="m166 255 34-17 58 29-34 17Z" fill="#ecebe4" />
      <path d="m166 276 58 29 34-17M185 265v53m20-43v53m32-49v53" opacity=".8" />
      <path d="m365 310 58-29 36 18-58 29Z" fill="#e6e7e0" />
      <path d="M365 310v14l36 18v-14Z" fill="#b7c3c7" />
      <path d="m401 328 58-29v14l-58 29Z" fill="#89a7b4" fillOpacity=".7" />
      <path d="m373 313 49-24m-40 29 49-24m-41 29 49-24" opacity=".6" />
    </g>
    <g className="mesh-fine" opacity=".5">
      <path d="m238 84 97-49 108 54M236 81v8m210-4v8M446 114v143m-4-141h8m-8 139h8M267 362l38 19 100-50" />
      <path d="m345 158 77-38m-77 56 77-38m-77 62 77-38m-77 57 77-38m-77 62 77-38m-77 57 77-38" opacity=".5" />
    </g>
    <g stroke="#8a9ca4" strokeWidth=".9">
      <ellipse cx="126" cy="183" rx="21" ry="11" fill="#f4f2ed" /><path d="M105 183v8c0 6 9 11 21 11s21-5 21-11v-8" fill="#d5dedf" /><ellipse cx="126" cy="182" rx="21" ry="11" fill="#edf0ec" />
      <ellipse cx="508" cy="225" rx="21" ry="11" fill="#f4f2ed" /><path d="M487 225v8c0 6 9 11 21 11s21-5 21-11v-8" fill="#d4c3bd" /><ellipse cx="508" cy="224" rx="21" ry="11" fill="#eededb" />
      <ellipse cx="170" cy="345" rx="16" ry="8" fill="#d8e4e7" /><ellipse cx="461" cy="351" rx="16" ry="8" fill="#e5e7df" />
      <path d="m120 182 6-3 6 3-6 3Zm382 42 6-3 6 3-6 3ZM165 345h10m281 351h10" />
    </g>
    <g fill="#b17d76"><circle cx="194" cy="207" r="2.5" /><circle cx="473" cy="207" r="2.5" /><circle cx="307" cy="399" r="2.5" /></g>
    <g className="mesh-annotation"><text x="91" y="155">01 / IDENTITY</text><text x="470" y="197">03 / RESOURCE</text><text x="230" y="46">02 / PRIVATE MESH</text><text x="322" y="399">EXPLICIT BOUNDARIES</text></g>
  </svg>;
}

const paths: Record<string, ReactNode> = {
  overview: <><rect x="3" y="3" width="7" height="7" rx="1" /><rect x="14" y="3" width="7" height="7" rx="1" /><rect x="3" y="14" width="7" height="7" rx="1" /><rect x="14" y="14" width="7" height="7" rx="1" /></>,
  users: <><circle cx="9" cy="8" r="3" /><path d="M3 21v-3a6 6 0 0 1 12 0v3M16 5a3 3 0 0 1 0 6M21 21v-3a6 6 0 0 0-4-5" /></>,
  devices: <><rect x="3" y="3" width="18" height="13" rx="2" /><path d="M8 21h8M12 16v5" /></>,
  workers: <><rect x="3" y="3" width="18" height="7" rx="2" /><rect x="3" y="14" width="18" height="7" rx="2" /><path d="M7 6.5h.01M7 17.5h.01M15 6.5h3M15 17.5h3" /></>,
  network: <><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18Z" /></>,
  groups: <><circle cx="12" cy="6" r="3" /><circle cx="5" cy="18" r="3" /><circle cx="19" cy="18" r="3" /><path d="m10 9-4 6m8-6 4 6" /></>,
  configurations: <><path d="M4 5h16M4 12h16M4 19h16" /><circle cx="8" cy="5" r="2" fill="currentColor" /><circle cx="16" cy="12" r="2" fill="currentColor" /><circle cx="10" cy="19" r="2" fill="currentColor" /></>,
  resources: <><path d="M12 3 3 8l9 5 9-5-9-5ZM3 12l9 5 9-5M3 16l9 5 9-5" /></>,
  shield: <><path d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z" /><path d="m8 12 3 3 5-6" /></>,
  audit: <><path d="M8 3h12v18H4V7l4-4ZM8 3v4H4M8 11h8M8 15h8M8 18h4" /></>,
  arrow: <path d="M5 12h14m-5-5 5 5-5 5" />,
  plus: <path d="M12 5v14M5 12h14" />,
  refresh: <><path d="M20 7v5h-5M4 17v-5h5M6 7a7 7 0 0 1 12-1l2 3M4 15l2 3a7 7 0 0 0 12-1" /></>,
  logout: <><path d="M10 4H4v16h6M9 12h12m-4-4 4 4-4 4" /></>,
  check: <path d="m5 12 4 4L19 6" />,
  close: <path d="m6 6 12 12M6 18 18 6" />,
  warning: <><path d="m12 3 10 18H2L12 3Z" /><path d="M12 9v5m0 3v.01" /></>,
  lock: <><rect x="5" y="10" width="14" height="11" rx="2" /><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3" /></>,
  power: <><path d="M12 2v10M6 5a9 9 0 1 0 12 0" /></>,
  search: <><circle cx="10" cy="10" r="7" /><path d="m15 15 6 6" /></>,
};

export function Icon({ name, ...props }: SVGProps<SVGSVGElement> & { name: string }) {
  return <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}>{paths[name] ?? paths.network}</svg>;
}

export function Button({ variant = 'primary', busy = false, children, className = '', disabled, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'primary' | 'secondary' | 'ghost' | 'danger'; busy?: boolean }) {
  return <button {...props} disabled={disabled || busy} aria-busy={busy || undefined} className={`button button-${variant} ${className}`}>
    {busy && <span className="spinner" aria-hidden="true" />}{children}
  </button>;
}

export function Badge({ children, tone = 'neutral' }: { children: ReactNode; tone?: 'neutral' | 'good' | 'warning' | 'danger' }) {
  return <span className={`badge badge-${tone}`}><span className="badge-dot" />{children}</span>;
}

export function Notice({ title, children, tone = 'info' }: { title?: string; children: ReactNode; tone?: 'info' | 'error' | 'success' | 'warning' }) {
  return <div className={`notice notice-${tone}`} role={tone === 'error' ? 'alert' : 'status'}>
    <Icon name={tone === 'error' || tone === 'warning' ? 'warning' : 'shield'} />
    <div>{title && <strong>{title}</strong>}<div>{children}</div></div>
  </div>;
}

export function Field({ label, name, error, hint, children, required = false }: { label: string; name: string; error?: string; hint?: string; children: ReactNode; required?: boolean }) {
  const control = isValidElement<{ required?: boolean; 'aria-required'?: boolean }>(children) && ['input', 'select', 'textarea'].includes(String(children.type)) ? cloneElement(children, { required, 'aria-required': required || undefined }) : children;
  return <div className={`field ${error ? 'field-error' : ''}`}>
    <div className="field-label"><label htmlFor={name}>{label}</label>{required && <span className="required-mark" aria-hidden="true"> *</span>}</div>
    {control}
    {hint && <small id={`${name}-hint`}>{hint}</small>}
    {error && <small className="input-error" id={`${name}-error`} role="alert">{error}</small>}
  </div>;
}

export function EmptyState({ title, children, icon = 'resources', action }: { title: string; children: ReactNode; icon?: string; action?: ReactNode }) {
  return <div className="empty-state"><span className="empty-icon"><Icon name={icon} width="26" height="26" /></span><h3>{title}</h3><p>{children}</p>{action}</div>;
}

export function Modal({ title, children, onClose, wide = false }: { title: string; children: ReactNode; onClose: () => void; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    return () => { dialog?.close(); };
  }, []);
  return <dialog ref={ref} className={`modal ${wide ? 'modal-wide' : ''}`} aria-labelledby={titleId} onCancel={(event) => { event.preventDefault(); onClose(); }}>
    <div className="modal-heading"><h2 id={titleId}>{title}</h2><button className="icon-button" aria-label="Close dialog" onClick={onClose}><Icon name="close" /></button></div>
    {children}
  </dialog>;
}

export function formatTime(value?: string | null) {
  if (!value) return 'Not reported';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Not reported' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export function countryName(code?: string) {
  if (!code || !/^[A-Z]{2}$/.test(code)) return 'Location not specified';
  try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(code) ?? code; } catch { return code; }
}

export function safeMessage(error: unknown, fallback = 'The request could not be completed. Try again.') {
  return error instanceof Error ? error.message : fallback;
}
