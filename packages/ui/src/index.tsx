import { cloneElement, isValidElement, useEffect, useId, useRef } from 'react';
import type { ButtonHTMLAttributes, ReactNode, SVGProps } from 'react';

export { LiveNetworkFlow, trafficRates, formatTrafficBytes, isTrafficSample } from './LiveNetworkFlow';
export type { FlowNode, FlowLink, TrafficSample } from './LiveNetworkFlow';
export { TrafficActivityChart } from './TrafficActivityChart';
export type { TrafficActivityPoint } from './TrafficActivityChart';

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
