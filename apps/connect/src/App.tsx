import { startTransition, useDeferredValue, useEffect, useEffectEvent, useRef, useState } from 'react';
import { Badge, Brand, Button, countryName, EmptyState, formatTime, formatTrafficBytes, Icon, isTrafficSample, LiveNetworkFlow, Notice, safeMessage, TrafficActivityChart, trafficRates } from '@linklet/ui';
import type { FlowLink, FlowNode, TrafficActivityPoint, TrafficSample } from '@linklet/ui';
import { BridgeError, createDesktopBridge, publicErrorMessage } from './bridge';
import { createPreviewBridge } from './preview';
import { LoginForm, EnrollForm } from './AccountForms';
import { Diagnostics } from './Diagnostics';
import { sameSelection, selectionConflicts } from './selection';
import type { Catalog, ConnectBridge, Diagnostics as DiagnosticsData, Status } from './types';

const states: Record<Status['state'], { label: string; description: string; tone: 'neutral' | 'good' | 'warning' | 'danger' }> = {
  disconnected: { label: 'Disconnected', description: 'Choose your resources, then apply the complete selection.', tone: 'neutral' },
  provisioning: { label: 'Provisioning', description: 'Waiting for all required workers to acknowledge the candidate. Your previous safe selection is retained.', tone: 'warning' },
  connecting: { label: 'Connecting', description: 'The service is applying an authorized plan. Connectivity is not confirmed yet.', tone: 'warning' },
  connected: { label: 'Connected', description: 'The local service reports an active tunnel. Resource reachability remains a separate check.', tone: 'good' },
  degraded: { label: 'Degraded', description: 'The service reports an unhealthy connection. Review diagnostics before relying on access.', tone: 'warning' },
  conflict: { label: 'Selection conflict', description: 'The candidate could not be applied atomically. Resolve the conflict; no winning route is chosen silently.', tone: 'danger' },
  authorization_expired: { label: 'Authorization expired', description: 'Access leases are bounded. Sign in again and reauthorize your selection.', tone: 'danger' },
  worker_unavailable: { label: 'Worker unavailable', description: 'A required worker could not acknowledge this plan. The candidate has not been activated.', tone: 'warning' },
  failed: { label: 'Connection failed', description: 'The local service could not apply the connection. Review the error and diagnostics.', tone: 'danger' },
};

function sameTrafficContext(left: Status | null, right: Status | null) {
  return !!left && !!right && left.authenticated === right.authenticated && left.simulation === right.simulation
    && left.device?.id === right.device?.id && left.device?.status === right.device?.status
    && left.plan_id === right.plan_id && sameSelection(left.selected_configurations, right.selected_configurations);
}

function utcTimestamp(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|\+00:00)$/.test(value) && Number.isFinite(Date.parse(value));
}

function validTrafficSample(sample: TrafficSample | null | undefined, context: Status): sample is TrafficSample {
  return isTrafficSample(sample) && sample.plan_id === context.plan_id && utcTimestamp(sample.sampled_at)
    && sample.peers.every(peer => peer.last_handshake_at === null || utcTimestamp(peer.last_handshake_at));
}

function counterString(value: string | number | null) {
  if (typeof value === 'number' && !Number.isSafeInteger(value)) return null;
  return formatTrafficBytes(value) === 'Not measured' ? null : String(value);
}

function recent(timestamp: string | undefined, now: number) {
  const age = now - Date.parse(timestamp ?? '');
  return age >= -5000 && age <= 30000;
}

type Telemetry = { context: Status; sample: TrafficSample | null; previous: TrafficSample | null; peers: DiagnosticsData['peers']; receivedAt: number; activity: TrafficActivityPoint[]; activityEpoch: string | null; activityTick: number | null };

export function App({ bridge: providedBridge }: { bridge?: ConnectBridge } = {}) {
  const [bridge] = useState(() => providedBridge ?? (import.meta.env.DEV && import.meta.env.VITE_CONNECT_PREVIEW === 'true' ? createPreviewBridge() : createDesktopBridge()));
  const [status, setStatus] = useState<Status | null>(null);
  const statusRef = useRef<Status | null>(null);
  const [catalog, setCatalog] = useState<Catalog>({ vpns: [] });
  const [draft, setDraft] = useState<string[]>([]);
  const [loading, setLoading] = useState(bridge.available);
  const [catalogLoading, setCatalogLoading] = useState(false);
  const [catalogError, setCatalogError] = useState('');
  const [serviceError, setServiceError] = useState('');
  const [actionError, setActionError] = useState('');
  const [localError, setLocalError] = useState('');
  const [serverConflicts, setServerConflicts] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const generation = useRef(0);
  const [notice, setNotice] = useState('');
  const [query, setQuery] = useState('');
  const [view, setView] = useState<'overview' | 'networks'>('overview');
  const overviewRef = useRef<HTMLElement | null>(null);
  const catalogRef = useRef<HTMLElement | null>(null);
  const deferredQuery = useDeferredValue(query);
  const [diagnostics, setDiagnostics] = useState<DiagnosticsData | null>(null);
  const [telemetry, setTelemetry] = useState<Telemetry | null>(null);
  const [telemetryError, setTelemetryError] = useState('');
  const [visible, setVisible] = useState(() => !document.hidden);
  const [clock, setClock] = useState(Date.now);
  const diagnosticsRead = useRef<{ version: number; context: Status | null; promise: Promise<DiagnosticsData> } | null>(null);
  const pollInFlight = useRef(false);
  const statusReadRequired = useRef(false);
  const telemetryRetry = useRef({ failures: 0, at: 0 });

  function clearTelemetry() {
    setTelemetry(null); setTelemetryError('');
    telemetryRetry.current = { failures: 0, at: 0 }; statusReadRequired.current = false;
  }

  function readDiagnostics() {
    if (diagnosticsRead.current) return diagnosticsRead.current;
    const read = { version: generation.current, context: statusRef.current, promise: bridge.diagnostics() };
    diagnosticsRead.current = read;
    const release = () => { if (diagnosticsRead.current === read) diagnosticsRead.current = null; };
    void read.promise.then(release, release);
    return read;
  }

  function acceptStatus(next: Status, syncDraft = false) {
    const previous = statusRef.current;
    if (!sameTrafficContext(previous, next)) clearTelemetry();
    statusRef.current = next;
    setStatus(next);
    setDraft(current => syncDraft || !previous || sameSelection(current, previous.selected_configurations) ? [...next.selected_configurations] : current);
  }

  const poll = useEffectEvent(async () => {
    if (busyRef.current || document.hidden) return;
    const version = generation.current;
    const current = statusRef.current;
    const sampleTraffic = current?.authenticated && current.device?.status === 'approved' && !bridge.preview && !current.simulation
      && !statusReadRequired.current && Date.now() >= telemetryRetry.current.at;
    try {
      if (!sampleTraffic) {
        const next = await bridge.status();
        if (version !== generation.current || document.hidden) return;
        acceptStatus(next); setServiceError(''); statusReadRequired.current = false;
        return;
      }
      const read = readDiagnostics();
      if (read.version !== version || !sameTrafficContext(read.context, current)) return;
      const data = await read.promise;
      if (version !== generation.current || document.hidden || statusRef.current !== current || busyRef.current) return;
      // A diagnostic snapshot must not move a newer identity or applied selection backwards.
      if (!sameTrafficContext(current, data.status) || (data.traffic && data.traffic.plan_id !== data.status.plan_id)) {
        clearTelemetry(); statusReadRequired.current = true;
        setTelemetryError('Traffic snapshot changed. Waiting for current applied status.');
        return;
      }
      acceptStatus(data.status); setServiceError('');
      const receivedAt = Date.now();
      const sample = validTrafficSample(data.traffic, data.status) ? { ...data.traffic, received_at: data.traffic.received_at ?? new Date(receivedAt).toISOString() } : null;
      setTelemetry(previous => {
        const sameContext = sameTrafficContext(previous?.context ?? null, data.status);
        const baseline = sample && sameContext ? previous?.sample ?? null : null;
        const sameEpoch = sameContext && (!sample || previous?.activityEpoch === sample.counter_epoch);
        let activity = sameEpoch ? previous?.activity ?? [] : [];
        let activityTick = sameEpoch ? previous?.activityTick ?? null : null;
        if (sample && recent(sample.sampled_at, receivedAt) && recent(sample.received_at, receivedAt)) {
          const pairs = baseline && recent(baseline.sampled_at, receivedAt) && recent(baseline.received_at, receivedAt) ? [...trafficRates(baseline, sample).values()] : [];
          if ((activityTick === null || sample.sample_tick_ms > activityTick) && pairs.length > 0 && pairs.every(pair => pair.rxRate !== null && pair.txRate !== null)) {
            const rx = pairs.reduce((total, pair) => total + pair.rxRate!, 0);
            const tx = pairs.reduce((total, pair) => total + pair.txRate!, 0);
            const at = Date.parse(sample.sampled_at);
            if (Number.isFinite(rx) && Number.isFinite(tx) && (!activity.length || at > activity[activity.length - 1].at)) activity = [...activity, { at, rx, tx }].slice(-24);
          }
          activityTick = Math.max(activityTick ?? 0, sample.sample_tick_ms);
        }
        return { context: data.status, sample, previous: baseline, peers: data.peers, receivedAt, activity, activityEpoch: sample?.counter_epoch ?? (sameContext ? previous?.activityEpoch ?? null : null), activityTick };
      });
      setClock(receivedAt);
      setTelemetryError(data.traffic && !sample ? 'Traffic sample could not be validated. Rates are not measured.' : '');
      telemetryRetry.current = { failures: 0, at: 0 };
    } catch (error) {
      if (version !== generation.current || document.hidden) return;
      if (sampleTraffic) {
        setTelemetryError(safeMessage(error));
        const failures = Math.min(telemetryRetry.current.failures + 1, 4);
        telemetryRetry.current = { failures, at: Date.now() + Math.min(4000 * 2 ** failures, 60000) };
      } else setServiceError(safeMessage(error));
    }
    finally { if (version === generation.current) setLoading(false); }
  });

  useEffect(() => {
    if (!bridge.available) return;
    let cancelled = false; let timer: ReturnType<typeof setTimeout> | undefined;
    async function tick() {
      clearTimeout(timer);
      if (cancelled || document.hidden) return;
      if (!pollInFlight.current) {
        pollInFlight.current = true;
        try { await poll(); } finally { pollInFlight.current = false; }
      }
      if (!cancelled && !document.hidden) { clearTimeout(timer); timer = setTimeout(tick, statusReadRequired.current ? 0 : 4000); }
    }
    function visibilityChanged() {
      setVisible(!document.hidden); setClock(Date.now()); clearTimeout(timer);
      if (!document.hidden) void tick();
    }
    document.addEventListener('visibilitychange', visibilityChanged);
    void tick();
    return () => { cancelled = true; clearTimeout(timer); document.removeEventListener('visibilitychange', visibilityChanged); generation.current += 1; };
  }, [bridge]);

  const hasTelemetry = telemetry !== null;
  useEffect(() => {
    if (!hasTelemetry || !visible) return;
    const timer = setInterval(() => setClock(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [hasTelemetry, visible]);

  const authenticated = status?.authenticated ?? false;
  const deviceId = status?.device?.id;
  const deviceStatus = status?.device?.status;
  useEffect(() => {
    if (!bridge.available || !authenticated || deviceStatus !== 'approved') { setCatalog({ vpns: [] }); setCatalogError(''); return; }
    let active = true;
    setCatalogLoading(true); setCatalogError('');
    void bridge.catalog().then(next => { if (active) startTransition(() => setCatalog(next)); }).catch(error => { if (active) setCatalogError(safeMessage(error)); }).finally(() => { if (active) setCatalogLoading(false); });
    return () => { active = false; };
  }, [bridge, authenticated, deviceId, deviceStatus]);

  async function refresh() {
    if (!bridge.available || busyRef.current) return;
    const version = generation.current; setLoading(true);
    try {
      const next = await bridge.status(); if (version !== generation.current) return;
      acceptStatus(next); setServiceError('');
      if (next.authenticated && next.device?.status === 'approved') { setCatalog(await bridge.catalog()); setCatalogError(''); }
    } catch (error) { if (version === generation.current) setServiceError(safeMessage(error)); }
    finally { if (version === generation.current) setLoading(false); }
  }

  async function run(operation: () => Promise<Status>, message: string, syncDraft = false) {
    if (busyRef.current) throw new BridgeError('operation_pending');
    busyRef.current = true; generation.current += 1;
    clearTelemetry();
    setBusy(true); setActionError(''); setLocalError(''); setServerConflicts([]); setNotice('');
    try {
      const next = await operation(); acceptStatus(next, syncDraft); setServiceError(''); setNotice(message);
    } catch (error) {
      setActionError(safeMessage(error));
      if (error instanceof BridgeError) setServerConflicts(error.conflicts);
      throw error;
    } finally { busyRef.current = false; setBusy(false); }
  }

  async function apply(reconnect = false) {
    const candidate = reconnect ? status?.selected_configurations ?? [] : draft;
    try { await run(() => bridge.select([...candidate]), bridge.preview ? 'Preview candidate saved. No tunnel has been activated.' : 'Complete candidate submitted. The active selection changes only after authorization, worker acknowledgement, and local application.'); }
    catch { /* The operation error is shown beside the candidate. */ }
  }

  async function disconnect() {
    try { await run(() => bridge.disconnect(), bridge.preview ? 'Preview selection cleared. No networking was changed.' : 'Disconnect requested. Local cleanup is independent of control-plane availability; remote peer removal may remain pending.', true); }
    catch (error) { setLocalError(safeMessage(error)); }
  }

  async function logout() {
    setDiagnostics(null);
    try { await run(() => bridge.logout(), 'Signed out through the background service. Review status for pending remote cleanup.', true); setCatalog({ vpns: [] }); }
    catch { /* The background service owns credential deletion and local cleanup. */ }
  }

  async function getDiagnostics() {
    if (busyRef.current) return;
    const version = generation.current;
    const read = readDiagnostics();
    if (read.version !== version || !sameTrafficContext(read.context, statusRef.current)) {
      setTelemetryError('An earlier diagnostics read is still finishing. Local disconnect remains available.');
      return;
    }
    setBusy(true); busyRef.current = true; setLocalError('');
    try {
      const data = await read.promise;
      if (version !== generation.current || !sameTrafficContext(read.context, statusRef.current)) return;
      if (!sameTrafficContext(statusRef.current, data.status) || (data.traffic && data.traffic.plan_id !== data.status.plan_id)) {
        clearTelemetry(); statusReadRequired.current = true;
        setTelemetryError('Traffic snapshot changed. Waiting for current applied status.');
        return;
      }
      setDiagnostics(bridge.preview || data.status.simulation ? { ...data, peers: [], traffic: null, native_verified: false } : data);
    }
    catch (error) { if (version === generation.current) setLocalError(safeMessage(error)); }
    finally { setBusy(false); busyRef.current = false; }
  }

  function showPanel(next: 'overview' | 'networks') {
    setView(next);
    const panel = next === 'overview' ? overviewRef.current : catalogRef.current;
    panel?.focus(); panel?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' });
  }

  const active = status?.selected_configurations ?? [];
  const dirty = !sameSelection(draft, active);
  const localConflicts = selectionConflicts(catalog, draft);
  const locked = busy || !!status?.operation_pending || !bridge.available || !!serviceError;
  const canOperate = authenticated && deviceStatus === 'approved' && !locked;
  const simulation = bridge.preview || !!status?.simulation;
  const state = status ? states[status.state] ?? states.failed : null;
  const stateLabel = !bridge.available ? 'Desktop bridge unavailable' : serviceError ? 'Service unavailable' : loading && !status ? 'Checking local service' : simulation ? 'Simulation: no tunnel' : state?.label ?? 'Status unavailable';
  const selectedVpnCount = catalog.vpns.filter(vpn => vpn.configurations.some(configuration => draft.includes(configuration.id))).length;
  const visibleVpns = catalog.vpns.filter(vpn => [vpn.name, vpn.city, countryName(vpn.country_code), ...vpn.configurations.map(configuration => configuration.name)].some(value => value.toLowerCase().includes(deferredQuery.trim().toLowerCase())));
  const trafficEnabled = bridge.available && !simulation && authenticated && deviceStatus === 'approved';
  const currentTelemetry = trafficEnabled && sameTrafficContext(telemetry?.context ?? null, status) ? telemetry : null;
  const sample = currentTelemetry?.sample ?? null;
  const fresh = !!sample && visible && !telemetryError && !serviceError && recent(sample.sampled_at, clock) && recent(sample.received_at, clock)
    && clock >= currentTelemetry!.receivedAt && clock - currentTelemetry!.receivedAt <= 30000;
  const previousSample = currentTelemetry?.previous ?? null;
  const rates = sample ? trafficRates(previousSample && recent(previousSample.sampled_at, clock) && recent(previousSample.received_at, clock) ? previousSample : null, sample) : new Map();
  const flowNodes: FlowNode[] = [];
  const flowLinks: FlowLink[] = [];
  if (trafficEnabled) {
    const peers = new Map((sample?.peers ?? currentTelemetry?.peers ?? []).filter(peer => peer && typeof peer.vpn_id === 'string' && peer.vpn_id).map(peer => [peer.vpn_id, peer]));
    const appliedVpns = catalog.vpns.filter(vpn => vpn.configurations.some(configuration => active.includes(configuration.id)));
    const vpnIds = new Set([...peers.keys(), ...appliedVpns.map(vpn => vpn.id)]);
    if (vpnIds.size) flowNodes.push({ id: 'desktop', label: 'This Desktop', detail: status?.device?.name, kind: 'device' });
    for (const vpnId of vpnIds) {
      const peer = peers.get(vpnId);
      const vpn = catalog.vpns.find(item => item.id === vpnId);
      const rxBytes = peer ? counterString(peer.rx_bytes) : null;
      const txBytes = peer ? counterString(peer.tx_bytes) : null;
      const observed = !!peer && fresh;
      flowNodes.push({ id: `vpn:${vpnId}`, label: vpn?.name ?? `VPN ${vpnId.slice(0, 8)}`, detail: peer ? sample ? 'Reported native peer' : 'Reported peer; timestamped sample unavailable' : 'Applied selection; traffic unmeasured', kind: 'vpn' });
      flowLinks.push({ id: `peer:${vpnId}`, source: 'desktop', target: `vpn:${vpnId}`, state: observed ? 'observed' : sample && peer ? 'stale' : 'safe',
        rxRate: observed ? rates.get(vpnId)?.rxRate ?? null : null, txRate: observed ? rates.get(vpnId)?.txRate ?? null : null,
        rxBytes, txBytes, lastHandshakeAt: utcTimestamp(peer?.last_handshake_at) ? peer.last_handshake_at : null, sampledAt: sample && peer ? sample.sampled_at : null,
        detail: observed ? 'Measured native peer; resource reachability is unchecked' : sample && peer ? 'Last native sample; stale' : peer ? 'Native cumulative counters; sample time and rates unavailable' : 'Applied selection; traffic unmeasured' });
    }
  }
  const flowAvailability = !bridge.available ? 'unavailable' : simulation ? 'simulation' : fresh ? 'live' : 'waiting';
  const activityPoints = currentTelemetry?.activity ?? [];
  const measuredPairs = sample ? sample.peers.map(peer => rates.get(peer.vpn_id)) : [];
  const activityAvailability = !bridge.available ? 'unavailable' : simulation ? 'simulation' : fresh && measuredPairs.length > 0 && measuredPairs.every(pair => pair && pair.rxRate !== null && pair.txRate !== null) ? 'live' : 'waiting';
  const flowDescription = !bridge.available ? 'Traffic unavailable in this browser. The native desktop bridge is required.'
    : simulation ? 'Traffic not measured in simulation. Preview selections do not create peers or networking.'
    : !visible ? 'Traffic sampling is paused while this application is hidden.'
    : !trafficEnabled ? 'Traffic sampling starts after sign-in and explicit device approval.'
    : telemetryError ? 'Traffic sampling unavailable. Last reported connection status is unchanged.'
    : sample && !fresh ? 'Traffic sample is stale. Animation is paused until a fresh native sample arrives.'
    : !sample ? 'Waiting for measured native peer samples. Applied selections are unmeasured.'
    : 'Measured desktop-to-VPN peer traffic. These counters do not verify resource reachability.';

  return <div className={`connect-page connect-view-${view}`}><div className="connect-window">
    <header className="connect-header">
      <Brand product="Connect" compact />
      <nav className="connect-nav" aria-label="Desktop workspace">
        <button type="button" aria-pressed={view === 'overview'} aria-controls="desktop-overview" onClick={() => showPanel('overview')}>Overview</button>
        <button type="button" aria-pressed={view === 'networks'} aria-controls="authorized-networks" onClick={() => showPanel('networks')}>Networks</button>
        <button type="button" aria-label="View diagnostics" aria-haspopup="dialog" onClick={getDiagnostics} disabled={!bridge.available || !status || busy || !!serviceError}>Diagnostics</button>
      </nav>
      <div className="connect-actions" aria-label="Connection actions">
        <Button variant="ghost" aria-label="Refresh" title="Refresh status" onClick={refresh} busy={loading} disabled={!bridge.available || busy}><Icon name="refresh" /></Button>
        {bridge.available && status && (active.length > 0 || status.state !== 'disconnected' || status.operation_pending) && <Button variant="danger" className="global-disconnect" onClick={disconnect} disabled={busy || !!serviceError} busy={busy}><Icon name="power" />Disconnect</Button>}
        {authenticated && <Button variant="ghost" aria-label="Sign out" title="Sign out" onClick={logout} busy={busy}><Icon name="logout" /></Button>}
      </div>
    </header>
    {simulation && <div className="preview-banner" role="status"><Icon name="warning" />{bridge.preview ? 'Explicit development preview. Fixtures only; no daemon, credentials, tunnel, or native networking.' : 'The service is using a simulation adapter. No real tunnel has been activated.'}</div>}
    {localError && <div className="connect-local-error"><Notice tone="error" title="Local Operation Not Confirmed">{localError}</Notice></div>}
    <main className="connect-layout">
      <section id="desktop-overview" ref={overviewRef} className="flow-overview" aria-label="Connection overview" tabIndex={-1}>
        <div className="connection-heading"><div><p>Your workspace</p><h1>{stateLabel}</h1></div><details className="connection-info"><summary><Icon name="shield" />Info</summary><div className="connection-info-popover">
          <strong>Connection, not assumption</strong><p>{!bridge.available ? 'Windows, Linux, and macOS desktop only. The GUI never elevates or starts privileged networking.' : simulation ? 'You can inspect selection behavior here. No connected state or latency is fabricated.' : state?.description ?? 'The desktop bridge is checking the independent background service.'}</p>
          <p>Credentials and private keys stay in the background service. Connect sends approved configuration selections, never raw networking plans.</p>
          {authenticated && status?.device && deviceStatus === 'approved' && <dl><div><dt>Plan revision</dt><dd>{status.revision ?? 'Not applied'}</dd></div><div><dt>Applied scope</dt><dd>{active.length}</dd></div><div><dt>Current lease</dt><dd>{status.expires_at ? formatTime(status.expires_at) : 'None reported'}</dd></div><div><dt>Resource reachability</dt><dd>{status.reachability === 'unchecked' ? 'Unchecked' : 'See diagnostics'}</dd></div></dl>}
        </div></details></div>
        {serviceError && <p className="service-error" role="alert">{serviceError}</p>}
        <div className="connect-flow-slot"><LiveNetworkFlow nodes={flowNodes} links={flowLinks} availability={flowAvailability} description={flowDescription} sampleLabel={simulation ? 'No native traffic samples in simulation.' : sample ? `Sampled ${formatTime(sample.sampled_at)}` : undefined} compact className="connect-live-flow" /></div>
        {telemetryError && trafficEnabled && <p className="traffic-sampling-error" role="status">{telemetryError}</p>}
        <div className="connect-service"><span className={`service-dot ${serviceError || !bridge.available ? 'service-dot-offline' : ''}`} />{!bridge.available ? 'Native bridge unavailable in browser' : serviceError ? 'Local service unavailable' : simulation ? 'Simulation, no native networking' : status ? 'Local service responded' : 'Waiting for local service'}</div>
      </section>
      <section className={`connect-widgets ${status && (!authenticated || !status.device) ? 'connect-widgets-onboarding' : ''}`} aria-label="Activity and networks">
        <div className="connect-activity-slot" data-sample-count={activityPoints.length}><TrafficActivityChart points={activityPoints} availability={activityAvailability} title="Recent activity" className="connect-activity-chart" /></div>
        <section className="connection-account" aria-label="Connection and account">
          {!bridge.available ? <div className="native-bridge-note"><Icon name="lock" /><div><strong>Native Bridge Required</strong><p>Use the installed desktop application. This browser never fetches the IPC credential.</p></div></div> : serviceError && !status ? <Notice tone="error">Install and start the Linklet background service separately. This application cannot start it or repair privileged networking.</Notice> : loading && !status ? <div className="connect-loading" role="status"><span className="spinner" />Reading local service status</div> : status && !authenticated ? <LoginForm busy={busy} onLogin={input => run(() => bridge.login(input), 'Signed in. Device approval and catalog authorization are checked separately.')} /> : status && !status.device ? <EnrollForm busy={busy} onEnroll={name => run(() => bridge.enroll(name), 'Device registered. Wait for explicit administrator approval.')} /> : status?.device ? <>
            <div className="desktop-card"><span className="desktop-icon"><Icon name="devices" /></span><div><span className="device-label">This Desktop</span><strong>{status.device.name}</strong><small>{status.device.platform} desktop <span className="mono">/ {status.device.id.slice(0, 8)}</span></small></div><Badge tone={deviceStatus === 'approved' ? 'good' : deviceStatus === 'revoked' ? 'danger' : 'warning'}>{deviceStatus}</Badge></div>
            {deviceStatus !== 'approved' ? <div className="form-stack approval-card"><Notice tone={deviceStatus === 'revoked' ? 'error' : 'warning'} title={deviceStatus === 'revoked' ? 'Device Access Revoked' : 'Device Approval Pending'}>{deviceStatus === 'revoked' ? 'This device cannot activate new access. Contact your administrator.' : 'Your organization administrator must approve this device. Email verification and account login do not approve it.'}</Notice><Button variant="secondary" onClick={refresh} busy={loading} disabled={busy}><Icon name="refresh" />Check approval</Button></div> : <div className="device-details"><div><span>{simulation ? 'Preview saved configurations' : serviceError ? 'Last reported configurations' : 'Applied configurations'}</span><strong>{active.length}</strong></div><div><span>Lease expiry</span><strong>{status.expires_at ? formatTime(status.expires_at) : 'No active lease'}</strong></div></div>}
          </> : null}
        </section>
        <section id="authorized-networks" ref={catalogRef} className="catalog-panel" aria-label="Authorized network catalog" tabIndex={-1}>
          <div className="catalog-heading"><div><h2>Your Networks</h2><p>Authorized configurations</p></div><details className="catalog-search-menu"><summary aria-label="Search networks and configurations"><Icon name="search" /></summary><div className="catalog-search"><label className="sr-only" htmlFor="catalog-search">Search networks and configurations</label><input id="catalog-search" type="search" value={query} onChange={event => setQuery(event.target.value)} placeholder="Find a network or configuration" /></div></details></div>
          <div className="catalog-messages">
            {authenticated && deviceStatus === 'approved' && ((actionError && !localError) || status?.error) && <div className="catalog-feedback"><Notice tone="error" title="Operation Not Confirmed">{!localError && actionError ? actionError : status?.error ? publicErrorMessage(status.error) : ''}</Notice>{serverConflicts.length > 0 && <div className="conflict-routes">{serverConflicts.map((route, index) => <code key={`${index}-${route}`}>{route}</code>)}</div>}</div>}
            {notice && <div className="catalog-feedback"><Notice tone="success">{notice}</Notice></div>}
            {catalogError && <div className="catalog-feedback"><Notice tone="error">{catalogError}</Notice></div>}
          </div>
          <div className="catalog-scroll" role="region" aria-label="Network configurations" tabIndex={0}>
            {!bridge.available ? <EmptyState title="Open the desktop application" icon="lock">The authorized catalog is available only through the Tauri bridge. Browser development mode does not fetch a token or pretend to connect.</EmptyState> : !authenticated ? <EmptyState title="Sign in to see your networks" icon="shield">Only explicitly authorized configurations appear here. No public or default network is assumed.</EmptyState> : deviceStatus !== 'approved' ? <EmptyState title="Device approval comes first" icon="devices">Register this desktop and wait for approval. Its authorized catalog will be loaded after approval.</EmptyState> : catalogLoading ? <div className="catalog-loading" role="status"><span className="spinner" />Loading authorized catalog</div> : <>
              {!visibleVpns.length ? <EmptyState title={catalog.vpns.length ? 'No matching networks' : 'No authorized configurations'} icon="network">{catalog.vpns.length ? 'Adjust your search to see the available catalog.' : 'Your administrator must grant a configuration to your user, group, or device. This is not a connection error.'}</EmptyState> : <div className="vpn-list">{visibleVpns.map(vpn => <article className="vpn-group" key={vpn.id}>
                <div className="vpn-heading"><span className="country-tile" aria-label={countryName(vpn.country_code)}>{/^[A-Z]{2}$/.test(vpn.country_code) ? vpn.country_code : '--'}</span><div><h3>{vpn.name}</h3><p>{[vpn.city, countryName(vpn.country_code)].filter(Boolean).join(', ')}</p></div></div>
                <div className="configuration-list">{vpn.configurations.map(configuration => {
                  const checked = draft.includes(configuration.id); const applied = active.includes(configuration.id);
                  return <div className={`configuration-row ${checked ? 'configuration-selected' : ''}`} key={configuration.id}>
                    <label className="configuration-toggle"><input type="checkbox" aria-label={`${configuration.name} in ${vpn.name}`} checked={checked} disabled={!canOperate} onChange={event => { setDraft(current => event.target.checked ? [...current, configuration.id] : current.filter(id => id !== configuration.id)); setActionError(''); setServerConflicts([]); setNotice(''); }} /><span className="configuration-name"><strong>{configuration.name}</strong><small>{configuration.resources.length} {configuration.resources.length === 1 ? 'resource' : 'resources'}</small></span>{applied && <Badge>{simulation ? 'Preview saved' : 'Applied'}</Badge>}</label>
                    <details className="resource-details"><summary>Resource scope</summary><ul>{configuration.resources.map(resource => <li key={resource.id}><span>{resource.name}</span><code>{resource.destination}</code><small>{resource.protocol.toUpperCase()}{resource.protocol === 'icmp' ? '' : resource.port_from == null ? ' / all ports' : ` / ${resource.port_from}${resource.port_to !== resource.port_from ? `-${resource.port_to}` : ''}`}</small></li>)}</ul></details>
                  </div>;
                })}</div>
              </article>)}</div>}
            </>}
          </div>
          {authenticated && deviceStatus === 'approved' && <section className={`candidate-panel ${dirty ? 'candidate-dirty' : ''}`} aria-label="Complete candidate">
            <div className="candidate-title"><div><span className="candidate-label">Complete candidate</span><strong>{draft.length} configurations <span className="candidate-scope">across {selectedVpnCount} {selectedVpnCount === 1 ? 'VPN' : 'VPNs'}</span></strong></div><Badge tone={dirty ? 'warning' : 'neutral'}>{dirty ? 'Unapplied changes' : 'Matches applied selection'}</Badge></div>
            {(draft.length > 64 || localConflicts.length > 0) && <div className="candidate-validation">
              {draft.length > 64 && <Notice tone="error">A candidate may contain at most 64 configurations. Remove configurations before applying.</Notice>}
              {localConflicts.length > 0 && <Notice tone="error" title="Overlapping Network Destinations">{localConflicts.map((conflict, index) => <p className="selection-conflict" key={index}><strong>{conflict.left_vpn}</strong> <code>{conflict.left}</code> overlaps <strong>{conflict.right_vpn}</strong> <code>{conflict.right}</code>.</p>)}Resolve the candidate. The service independently checks current local subnets and authorization before any application.</Notice>}
            </div>}
            <p className="candidate-guidance">{status?.operation_pending ? 'An operation is pending. Wait for the service to finish.' : dirty && draft.length === 0 ? 'An empty candidate disconnects all configurations.' : 'Apply the whole selection together.'}</p>
            <div className="candidate-actions"><details className="candidate-info"><summary><Icon name="shield" />Selection info</summary><div className="candidate-info-popover"><strong>One complete candidate</strong><p>No partial activation. Current access is retained while a replacement is validated.</p><p>Only explicit Apply changes access. An empty candidate disconnects all configurations; Reset restores the reported applied selection.</p>{bridge.available && active.length > 0 && <Button variant="secondary" onClick={() => apply(true)} disabled={!canOperate} busy={busy}><Icon name="refresh" />Reconnect</Button>}</div></details><div className="candidate-buttons"><Button variant="secondary" disabled={!dirty || locked} onClick={() => { setDraft([...active]); setActionError(''); setServerConflicts([]); }}>Reset</Button><Button onClick={() => apply()} disabled={!canOperate || localConflicts.length > 0 || draft.length > 64 || (!dirty && active.length === 0)} busy={busy}>{bridge.preview ? 'Preview candidate' : active.length === 0 ? 'Connect selection' : 'Apply candidate'}<Icon name="arrow" /></Button></div></div>
          </section>}
        </section>
      </section>
    </main>
  </div>{diagnostics && <Diagnostics data={diagnostics} catalog={catalog} simulation={simulation} onClose={() => setDiagnostics(null)} />}</div>;
}
