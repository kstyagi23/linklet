import { startTransition, useDeferredValue, useEffect, useRef, useState } from 'react';
import { Brand, Button, EmptyState, Icon, Notice, safeMessage } from '@linklet/ui';
import { ApiError, ControlPlaneClient } from './api';
import { Auth } from './Auth';
import { canWrite, entityName, sections } from './entities';
import { EntityEditor } from './EntityEditor';
import { ConfirmChange, WorkerTokenDialog } from './MutationDialogs';
import { CountHeader, Inventory, TableLoading } from './Inventory';
import { Overview } from './Overview';
import { MfaSetup } from './MfaSetup';
import { NetworkActivityPanel } from './NetworkActivityPanel';
import type { Collection, Entity, Identity, Overview as OverviewData, Section } from './types';

const collections = sections.filter(section => section.id !== 'overview').map(section => section.id as Collection);
type Editing = { collection: Exclude<Collection, 'audit-events'>; entity?: Entity };
type Changing = { collection: Collection; entity: Entity; state: string; label: string };

export function App({ client: providedClient }: { client?: ControlPlaneClient } = {}) {
  const [client] = useState(() => providedClient ?? new ControlPlaneClient());
  const [phase, setPhase] = useState<'restoring' | 'signed_out' | 'signed_in'>('restoring');
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [sessionMessage, setSessionMessage] = useState('');
  const [section, setSection] = useState<Section>('overview');
  const [records, setRecords] = useState<Partial<Record<Collection, Entity[]>>>({});
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [notice, setNotice] = useState('');
  const [refreshedAt, setRefreshedAt] = useState<Date | null>(null);
  const [refreshVersion, setRefreshVersion] = useState(0);
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  const [editing, setEditing] = useState<Editing | null>(null);
  const [changing, setChanging] = useState<Changing | null>(null);
  const [showWorkerToken, setShowWorkerToken] = useState(false);
  const [showMfa, setShowMfa] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const sessionVersion = useRef(0);

  useEffect(() => {
    let active = true;
    client.onSessionExpired = () => {
      sessionVersion.current += 1;
      setIdentity(null); setRecords({}); setOverview(null); setEditing(null); setChanging(null); setShowWorkerToken(false); setShowMfa(false);
      setSessionMessage('Your session has expired. Sign in again.'); setPhase('signed_out');
    };
    void (async () => {
      try {
        const restored = await client.restore();
        if (!active) return;
        if (restored) {
          const current = await client.request<Identity>('/me');
          if (active) { setIdentity(current); setPhase('signed_in'); }
        } else setPhase('signed_out');
      } catch (error) { if (active) { setSessionMessage(safeMessage(error)); setPhase('signed_out'); } }
    })();
    return () => { active = false; client.onSessionExpired = null; };
  }, [client]);

  const membership = identity?.memberships.find(item => item.organization_id === identity.organization_id);
  const permitted = !!identity?.user.email_verified && membership?.status === 'approved' && !!identity.role && ['owner', 'admin', 'operator', 'auditor'].includes(identity.role);
  useEffect(() => {
    if (!permitted || !identity) return;
    const controller = new AbortController();
    setLoading(true); setLoadError('');
    void (async () => {
      try {
        const [summary, ...results] = await Promise.all([
          client.request<OverviewData>('/admin/overview', 'GET', undefined, controller.signal),
          ...collections.map(collection => client.request<{ items: Entity[] }>(`/admin/${collection}`, 'GET', undefined, controller.signal)),
        ]);
        if (controller.signal.aborted) return;
        if (results.some(result => !Array.isArray(result.items))) throw new ApiError(502, 'invalid_response', 'The server returned an invalid collection response.');
        const counts = summary.counts;
        if (!counts || ['users', 'devices', 'workers', 'vpns', 'resources', 'configurations'].some(key => !Number.isInteger(counts[key]) || counts[key] < 0) || [summary.pending_memberships, summary.pending_devices, summary.workers_pending, summary.plans_pending].some(value => !Number.isInteger(value) || value < 0)) throw new ApiError(502, 'invalid_response', 'The server returned incomplete overview signals. No health has been inferred.');
        startTransition(() => {
          setOverview(summary); setRecords(Object.fromEntries(collections.map((collection, index) => [collection, results[index].items]))); setRefreshedAt(new Date());
        });
      } catch (error) {
        if (!controller.signal.aborted) {
          setLoadError(safeMessage(error));
          if (error instanceof ApiError && error.status === 403) {
            setRecords({}); setOverview(null);
            if (!['mfa_required', 'mfa_setup_required'].includes(error.code)) {
              try {
                const current = await client.request<Identity>('/me');
                const approved = current.memberships.some(item => item.organization_id === current.organization_id && item.status === 'approved');
                if (!controller.signal.aborted && (!approved || !current.user.email_verified || !current.role || !['owner', 'admin', 'operator', 'auditor'].includes(current.role))) { setLoading(false); setRefreshedAt(null); setIdentity(current); }
              } catch { /* The primary authorization failure remains visible; 401 handling owns logout. */ }
            }
          }
        }
      }
      finally { if (!controller.signal.aborted) setLoading(false); }
    })();
    return () => controller.abort();
  }, [client, identity, permitted, refreshVersion]);

  async function finishLogin() {
    const version = ++sessionVersion.current;
    const current = await client.request<Identity>('/me');
    if (version !== sessionVersion.current) return;
    setIdentity(current); setSessionMessage(''); setPhase('signed_in');
  }

  async function logout() {
    const version = ++sessionVersion.current;
    setLoggingOut(true); setEditing(null); setChanging(null); setShowWorkerToken(false); setShowMfa(false);
    setIdentity(null); setRecords({}); setOverview(null); setRefreshedAt(null); setPhase('signed_out'); setNotice('');
    try { await client.logout(); if (version === sessionVersion.current) setSessionMessage(''); }
    catch { if (version === sessionVersion.current) setSessionMessage('Signed out locally. Server token revocation could not be confirmed; the session remains bounded by its expiry.'); }
    finally { setLoggingOut(false); }
  }

  async function refreshIdentity() {
    setLoading(true); setLoadError('');
    try { setIdentity(await client.request<Identity>('/me')); }
    catch (error) { setLoadError(safeMessage(error)); }
    finally { setLoading(false); }
  }

  async function activityPermissionLost() {
    const version = sessionVersion.current;
    setRecords({}); setOverview(null); setRefreshedAt(null);
    setLoadError('Console authorization changed. Live telemetry and inventory have been cleared.');
    try {
      const current = await client.request<Identity>('/me');
      if (version === sessionVersion.current) setIdentity(current);
    } catch { /* Session expiry is handled by the client callback. */ }
  }

  function navigate(next: Section) { startTransition(() => { setSection(next); setSearch(''); }); }

  async function save(payload: Record<string, unknown>) {
    if (!editing) return;
    if (editing.entity) await client.request(`/admin/${editing.collection}/${editing.entity.id}`, 'PATCH', payload);
    else await client.request(`/admin/${editing.collection}`, 'POST', payload);
    setEditing(null); setNotice('Change accepted by the control plane. Worker enforcement may still be pending.'); setRefreshVersion(value => value + 1);
  }

  async function confirmChange() {
    if (!changing) return;
    await client.request(`/admin/${changing.collection}/${changing.entity.id}`, 'PATCH', { status: changing.state });
    setChanging(null); setNotice('Authorization state updated. Review desired/applied worker revisions before treating remote revocation as enforced.'); setRefreshVersion(value => value + 1);
  }

  if (phase === 'restoring') return <main className="restore-page"><Brand product="Console" /><div role="status"><span className="spinner" />Checking your session</div></main>;
  if (phase === 'signed_out' || !identity) return <Auth client={client} onLogin={finishLogin} sessionMessage={sessionMessage} />;

  if (!permitted) {
    const status = !identity.user.email_verified ? 'Email verification required' : membership?.status === 'pending' ? 'Organization approval pending' : membership?.status === 'suspended' || membership?.status === 'denied' ? 'Organization access restricted' : identity.role === 'member' ? 'Console permission required' : 'No administrative organization';
    return <main className="approval-page"><Brand product="Console" /><section className="approval-card"><span className="empty-icon"><Icon name="shield" width="28" height="28" /></span><span className="eyebrow">Account Status</span><h1>{status}</h1><p>Signed in as <strong>{identity.user.email}</strong>.</p><Notice>{!identity.user.email_verified ? 'Verify your email using the token from your email. Verification does not approve organization membership.' : membership?.status === 'approved' && identity.role === 'member' ? 'Your membership is approved, but the member role does not grant access to administrative inventory. Use Linklet Connect for your explicitly granted networks. An owner can assign Console permissions separately.' : 'An administrator must approve your membership before you can access Console. Device approval and network grants remain separate.'}</Notice>{loadError && <Notice tone="error">{loadError}</Notice>}<div className="inline-actions"><Button busy={loading} onClick={refreshIdentity}><Icon name="refresh" />Check account status</Button><Button variant="secondary" busy={loggingOut} onClick={logout}>Sign out</Button></div></section></main>;
  }

  const meta = sections.find(item => item.id === section)!;
  const write = section !== 'overview' && canWrite(identity.role, section);
  const canCreate = write && !['users', 'devices', 'workers', 'audit-events'].includes(section);
  const rows = section === 'overview' ? [] : (records[section] ?? []).filter(entity => [entity.name, entity.display_name, entity.email, entity.destination, entity.endpoint, entity.action, entity.id, entity.status].some(value => typeof value === 'string' && value.toLowerCase().includes(deferredSearch.toLowerCase().trim())));
  const issueTokens = identity.role === 'owner' || identity.role === 'admin';
  return <div className="console-shell">
    <a className="skip-link" href="#console-content">Skip to content</a>
    <div className="console-main"><header className="console-topbar"><Brand />
      <nav className="console-pill-nav" aria-label="Console sections"><button className={`console-menu-tab ${section === 'overview' ? 'console-tab-active' : ''}`} onClick={() => navigate('overview')} aria-current={section === 'overview' ? 'page' : undefined}><Icon name="overview" width="14" height="14" />Overview</button>
        {['Identity', 'Network', 'Access'].map(group => <details className="console-nav-menu" name="console-sections" key={group}><summary className={`console-menu-tab ${meta.group === group ? 'console-tab-active' : ''}`}><Icon name={group === 'Identity' ? 'users' : group === 'Network' ? 'network' : 'shield'} width="14" height="14" />{group}</summary><div className="console-nav-popover">{sections.filter(item => item.group === group).map(item => <button key={item.id} aria-current={section === item.id ? 'page' : undefined} onClick={event => { event.currentTarget.closest('details')?.removeAttribute('open'); navigate(item.id); }}><Icon name={item.icon} width="15" height="15" />{item.title}{item.id === 'users' && !!overview?.pending_memberships && <span className="nav-count">{overview.pending_memberships}</span>}{item.id === 'devices' && !!overview?.pending_devices && <span className="nav-count">{overview.pending_devices}</span>}</button>)}</div></details>)}
        <button className={`console-menu-tab ${section === 'audit-events' ? 'console-tab-active' : ''}`} onClick={() => navigate('audit-events')} aria-current={section === 'audit-events' ? 'page' : undefined}><Icon name="audit" width="14" height="14" />Audit</button>
      </nav>
      <div className="console-header-tools"><Button variant="ghost" className="console-tool-button" title="Refresh" aria-label="Refresh" onClick={() => setRefreshVersion(value => value + 1)} busy={loading}><Icon name="refresh" width="17" height="17" /></Button><span className="console-user-avatar" title={`${identity.user.display_name || identity.user.email} / ${identity.role}`}>{(identity.user.display_name || identity.user.email).slice(0, 1).toUpperCase()}</span>{!identity.user.mfa_enabled && <Button variant="ghost" className="console-tool-button" title="Set up 2FA" aria-label="Set up 2FA" onClick={() => setShowMfa(true)}><Icon name="lock" width="17" height="17" /></Button>}<Button variant="ghost" className="console-tool-button" title="Sign out" aria-label="Sign out" busy={loggingOut} onClick={logout}><Icon name="logout" width="17" height="17" /></Button></div>
      </header>
      <main id="console-content" className={`console-content ${section === 'overview' ? 'console-overview-content' : ''}`}>{section !== 'overview' && <div className="page-heading"><div><span className="eyebrow">{meta.group}</span><h1>{meta.title}</h1><p>{meta.description}</p></div><div className="inline-actions">{canCreate && <Button onClick={() => setEditing({ collection: section as Exclude<Collection, 'audit-events'> })} disabled={loading || !!loadError}><Icon name="plus" />Create {meta.singular}</Button>}{section === 'workers' && issueTokens && <Button onClick={() => setShowWorkerToken(true)} disabled={loading || !!loadError}><Icon name="plus" />Issue registration token</Button>}</div></div>}
        {notice && <div className="dismissible-notice"><Notice tone="success">{notice}</Notice><button className="icon-button" aria-label="Dismiss notification" onClick={() => setNotice('')}><Icon name="close" /></button></div>}
        {loadError && <div className="load-error"><Notice tone="error">{loadError}{refreshedAt && ' Displayed records are from the last successful refresh.'}</Notice></div>}
        {identity.role === 'auditor' && <details className="console-role-details"><summary>Auditor role: read-only workspace</summary><p>Mutations are enforced by the control plane.</p></details>}
        {section === 'overview' ? overview ? <Overview overview={overview} workers={records.workers ?? []} refreshedAt={refreshedAt} onNavigate={navigate} accountName={identity.user.display_name || identity.user.email} activity={render => <NetworkActivityPanel key={`${identity.user.id}:${identity.organization_id}:${identity.role}`} client={client} refreshVersion={refreshVersion} onPermissionLost={() => void activityPermissionLost()}>{render}</NetworkActivityPanel>} /> : loading ? <TableLoading /> : <EmptyState title="Overview unavailable" icon="overview">Refresh after the control plane is available. No health has been inferred or substituted.</EmptyState> : <>
          {section === 'workers' && <div className="role-notice"><Notice title="Contact is not connectivity">Applied/desired revisions describe worker reconciliation. A heartbeat or active credential does not prove a tunnel is reachable. Revoked credentials cannot be reactivated.</Notice></div>}
          {section === 'policies' && <div className="role-notice"><Notice title="Deny Takes Precedence">An allow does not override a matching deny. Profile attachments and policy scope remain separate, and default traffic is denied.</Notice></div>}
          {section === 'devices' && <div className="role-notice"><Notice>Devices register from Linklet Connect. Keys remain on the desktop; this UI cannot upload private keys or generate raw tunnel plans.</Notice></div>}
          <section className="inventory-panel"><div className="inventory-toolbar"><CountHeader count={rows.length}>records shown</CountHeader><div className="search-field"><Icon name="search" /><label className="sr-only" htmlFor="inventory-search">Search {meta.title.toLowerCase()}</label><input id="inventory-search" type="search" placeholder={`Search ${meta.title.toLowerCase()}`} value={search} onChange={event => setSearch(event.target.value)} /></div></div>
            {loading && !records[section] ? <TableLoading /> : <Inventory collection={section} rows={rows} records={records} role={identity.role} onEdit={entity => setEditing({ collection: section as Exclude<Collection, 'audit-events'>, entity })} onState={(entity, state, label) => setChanging({ collection: section, entity, state, label })} />}
          </section>
        </>}
        <footer className="content-footer"><span><span className={`status-dot ${loadError ? 'status-dot-warning' : ''}`} />{loading ? 'Refreshing records' : loadError ? 'Refresh failed' : refreshedAt ? 'Control plane responded' : 'Waiting for records'}</span><span className="mono">{refreshedAt ? `Last refresh ${refreshedAt.toLocaleTimeString()}` : 'No successful refresh'}</span></footer>
      </main>
    </div>
    {editing && <EntityEditor collection={editing.collection} entity={editing.entity} records={records} onClose={() => setEditing(null)} onSave={save} />}
    {changing && <ConfirmChange title={changing.label} name={entityName(changing.entity)} state={changing.state} onClose={() => setChanging(null)} onConfirm={confirmChange} />}
    {showWorkerToken && <WorkerTokenDialog client={client} onClose={() => setShowWorkerToken(false)} />}
    {showMfa && <MfaSetup client={client} email={identity.user.email} onClose={() => setShowMfa(false)} onEnabled={() => { client.clearSession(); setShowMfa(false); setIdentity(null); setRecords({}); setOverview(null); setSessionMessage('Two-factor authentication enabled. All prior sessions were revoked. Sign in again with a new authenticator code.'); setPhase('signed_out'); }} />}
  </div>;
}
