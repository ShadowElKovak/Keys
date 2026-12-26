import { useCallback, useEffect, useState } from 'react';
import { api, formatDateTime, formatRelative } from '../api.js';
import {
  IconBan,
  IconChart,
  IconCheck,
  IconDevice,
  IconKey,
  IconList,
  IconLock,
  IconLogout,
  IconRefresh,
  IconSearch,
  IconUnlock,
  IconUser,
  IconX,
} from '../components/Icons.jsx';

const STATUS_LABEL = {
  active: 'Ativa',
  expired: 'Expirada',
  revoked: 'Revogada',
};

const STATUS_BADGE = {
  active: 'badge--success',
  expired: 'badge--muted',
  revoked: 'badge--danger',
};

const ACTION_LABEL = {
  key_generated: 'Key gerada',
  key_revoked: 'Key revogada',
  device_blocked: 'Dispositivo bloqueado',
  device_unblocked: 'Dispositivo desbloqueado',
  admin_login: 'Login administrativo',
  admin_login_failed: 'Falha de login',
};

function LoginForm({ onSuccess }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const onSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    const { ok, data } = await api('/api/admin/login', {
      method: 'POST',
      body: { username: username.trim(), password },
    });
    setLoading(false);
    if (ok && data?.status) {
      onSuccess(data.admin);
    } else {
      setError(data?.message || 'Não foi possível autenticar.');
    }
  };

  return (
    <div className="login-wrap">
      <form className="card card--glow login" onSubmit={onSubmit}>
        <div className="login__icon">
          <IconLock width={26} height={26} />
        </div>
        <h1>Painel administrativo</h1>
        <p className="muted">
          Acesso restrito. Faça login com as credenciais de administrador configuradas no servidor (
          <code className="mono">ADMIN_USERNAME</code> / <code className="mono">ADMIN_PASSWORD</code>).
        </p>

        {error && (
          <div className="alert alert--error" role="alert">
            <IconX width={18} height={18} />
            <p>{error}</p>
          </div>
        )}

        <label className="field">
          <span className="field__label">Usuário</span>
          <input
            className="input"
            type="text"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            placeholder="admin"
            required
          />
        </label>
        <label className="field">
          <span className="field__label">Senha</span>
          <input
            className="input"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            placeholder="••••••••••"
            required
          />
        </label>

        <button type="submit" className="btn btn--primary btn--block btn--lg" disabled={loading}>
          {loading ? <span className="spinner" /> : <IconUser width={18} height={18} />}
          {loading ? 'Entrando…' : 'Entrar no painel'}
        </button>
      </form>
    </div>
  );
}

function StatCard({ label, value, tone = 'purple', icon: Icon, hint }) {
  return (
    <div className={`stat card stat--${tone}`}>
      <span className="stat__icon">
        <Icon width={20} height={20} />
      </span>
      <div>
        <span className="stat__label">{label}</span>
        <strong className="stat__value">{value}</strong>
        {hint && <span className="stat__hint">{hint}</span>}
      </div>
    </div>
  );
}

function KeysTab({ keys, loading, filter, setFilter, search, setSearch, onRevoke, busyId }) {
  return (
    <div className="tab-panel">
      <div className="toolbar">
        <div className="pills" role="tablist" aria-label="Filtrar keys">
          {[
            ['all', 'Todas'],
            ['active', 'Ativas'],
            ['expired', 'Expiradas'],
            ['revoked', 'Revogadas'],
          ].map(([value, label]) => (
            <button
              key={value}
              type="button"
              role="tab"
              aria-selected={filter === value}
              className={`pill-btn ${filter === value ? 'is-active' : ''}`}
              onClick={() => setFilter(value)}
            >
              {label}
            </button>
          ))}
        </div>
        <div className="search">
          <IconSearch width={16} height={16} />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Buscar por prefixo ou dispositivo…"
            aria-label="Buscar keys"
          />
        </div>
      </div>

      <div className="table-wrap">
        <table className="table table--keys">
          <thead>
            <tr>
              <th>Key (prefixo)</th>
              <th>Dispositivo</th>
              <th>Status</th>
              <th>Verificações</th>
              <th>Criada em</th>
              <th>Expira em</th>
              <th>Ações</th>
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => (
              <tr key={k.id}>
                <td>
                  <code className="mono key-prefix">{k.key_prefix}…</code>
                </td>
                <td>
                  <span className="mono">{k.device_id}</span>
                  {k.device_blocked && (
                    <span className="badge badge--danger badge--xs">
                      <IconBan width={12} height={12} /> Dispositivo bloqueado
                    </span>
                  )}
                </td>
                <td>
                  <span className={`badge ${STATUS_BADGE[k.status] || 'badge--muted'}`}>
                    {STATUS_LABEL[k.status] || k.status}
                  </span>
                </td>
                <td>{k.verify_count}</td>
                <td title={formatDateTime(k.created_at)}>{formatDateTime(k.created_at)}</td>
                <td title={formatRelative(k.expires_at)}>{formatDateTime(k.expires_at)}</td>
                <td>
                  {k.status === 'active' ? (
                    <button
                      type="button"
                      className="btn btn--danger btn--sm"
                      onClick={() => onRevoke(k)}
                      disabled={busyId === k.id}
                    >
                      {busyId === k.id ? <span className="spinner spinner--sm" /> : <IconBan width={14} height={14} />}
                      Revogar
                    </button>
                  ) : (
                    <span className="muted small">{k.revoked_at ? `revogada por ${k.revoked_by || 'admin'}` : '—'}</span>
                  )}
                </td>
              </tr>
            ))}
            {!keys.length && !loading && (
              <tr>
                <td colSpan={7} className="empty">
                  Nenhuma key encontrada para este filtro.
                </td>
              </tr>
            )}
            {loading && !keys.length && (
              <tr>
                <td colSpan={7} className="empty">
                  <span className="spinner" /> Carregando keys…
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function DevicesTab({ devices, loading, onBlock, onUnblock, onBlockNew, busyId }) {
  const [newDevice, setNewDevice] = useState('');
  const [newReason, setNewReason] = useState('');
  const [formError, setFormError] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    const id = newDevice.trim();
    if (!id) {
      setFormError('Informe o device_id.');
      return;
    }
    setFormError(null);
    const ok = await onBlockNew(id, newReason.trim());
    if (ok) {
      setNewDevice('');
      setNewReason('');
    } else {
      setFormError('Não foi possível bloquear o dispositivo.');
    }
  };

  return (
    <div className="tab-panel">
      <form className="inline-block-form card" onSubmit={submit}>
        <div>
          <h3>Bloquear novo dispositivo</h3>
          <p className="muted small">O dispositivo bloqueado não pode gerar nem validar keys até ser desbloqueado.</p>
        </div>
        <div className="inline-block-form__fields">
          <input
            className="input mono"
            type="text"
            value={newDevice}
            onChange={(e) => setNewDevice(e.target.value)}
            placeholder="device_id"
            aria-label="device_id para bloquear"
          />
          <input
            className="input"
            type="text"
            value={newReason}
            onChange={(e) => setNewReason(e.target.value)}
            placeholder="Motivo (opcional)"
            aria-label="Motivo do bloqueio"
            maxLength={200}
          />
          <button type="submit" className="btn btn--danger">
            <IconBan width={16} height={16} /> Bloquear
          </button>
        </div>
        {formError && <p className="error-text">{formError}</p>}
      </form>

      <div className="table-wrap">
        <table className="table table--keys">
          <thead>
            <tr>
              <th>Dispositivo</th>
              <th>Keys</th>
              <th>Último acesso</th>
              <th>Status</th>
              <th>Ações</th>
            </tr>
          </thead>
          <tbody>
            {devices.map((d) => (
              <tr key={d.id}>
                <td className="mono">{d.device_id}</td>
                <td>
                  {d.active_key_count} ativa(s) / {d.key_count} total
                </td>
                <td title={formatDateTime(d.last_seen_at)}>{formatDateTime(d.last_seen_at)}</td>
                <td>
                  {d.blocked ? (
                    <span className="badge badge--danger">
                      <IconBan width={13} height={13} /> Bloqueado
                    </span>
                  ) : (
                    <span className="badge badge--success">
                      <IconCheck width={13} height={13} /> Liberado
                    </span>
                  )}
                  {d.blocked && d.blocked_reason && (
                    <span className="muted small block-reason">Motivo: {d.blocked_reason}</span>
                  )}
                </td>
                <td>
                  {d.blocked ? (
                    <button
                      type="button"
                      className="btn btn--ghost btn--sm"
                      onClick={() => onUnblock(d)}
                      disabled={busyId === `dev-${d.device_id}`}
                    >
                      {busyId === `dev-${d.device_id}` ? (
                        <span className="spinner spinner--sm" />
                      ) : (
                        <IconUnlock width={14} height={14} />
                      )}
                      Desbloquear
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn btn--danger btn--sm"
                      onClick={() => onBlock(d)}
                      disabled={busyId === `dev-${d.device_id}`}
                    >
                      {busyId === `dev-${d.device_id}` ? (
                        <span className="spinner spinner--sm" />
                      ) : (
                        <IconBan width={14} height={14} />
                      )}
                      Bloquear
                    </button>
                  )}
                </td>
              </tr>
            ))}
            {!devices.length && !loading && (
              <tr>
                <td colSpan={5} className="empty">
                  Nenhum dispositivo registrado ainda.
                </td>
              </tr>
            )}
            {loading && !devices.length && (
              <tr>
                <td colSpan={5} className="empty">
                  <span className="spinner" /> Carregando dispositivos…
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function AuditTab({ events, loading }) {
  return (
    <div className="tab-panel">
      <div className="audit-list">
        {events.map((e) => (
          <article key={e.id} className="audit card">
            <div className="audit__head">
              <span className="badge badge--info">{ACTION_LABEL[e.action] || e.action}</span>
              <span className="muted small">
                {e.actor || '—'} • {formatDateTime(e.created_at)} • {e.ip_address || 'IP desconhecido'}
              </span>
            </div>
            {e.details && (
              <pre className="json-view json-view--compact">
                <code>{JSON.stringify(e.details, null, 2)}</code>
              </pre>
            )}
          </article>
        ))}
        {!events.length && !loading && <p className="empty">Nenhum evento registrado.</p>}
        {loading && !events.length && (
          <p className="empty">
            <span className="spinner" /> Carregando auditoria…
          </p>
        )}
      </div>
    </div>
  );
}

function Dashboard({ admin, onLogout }) {
  const [stats, setStats] = useState(null);
  const [tab, setTab] = useState('keys');
  const [keys, setKeys] = useState([]);
  const [devices, setDevices] = useState([]);
  const [events, setEvents] = useState([]);
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [deviceSearch, setDeviceSearch] = useState('');
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState(null);
  const [toast, setToast] = useState(null);

  const notify = useCallback((message, kind = 'ok') => {
    setToast({ message, kind });
    setTimeout(() => setToast(null), 3200);
  }, []);

  const loadStats = useCallback(async () => {
    const { ok, data } = await api('/api/admin/stats');
    if (ok && data?.stats) setStats(data.stats);
  }, []);

  const loadKeys = useCallback(async () => {
    setLoading(true);
    const params = new URLSearchParams({ status: filter, limit: '200' });
    if (search.trim()) params.set('search', search.trim());
    const { ok, data } = await api(`/api/admin/keys?${params}`);
    setLoading(false);
    if (ok && data?.keys) setKeys(data.keys);
  }, [filter, search]);

  const loadDevices = useCallback(async () => {
    setLoading(true);
    const params = new URLSearchParams({ limit: '200' });
    if (deviceSearch.trim()) params.set('search', deviceSearch.trim());
    const { ok, data } = await api(`/api/admin/devices?${params}`);
    setLoading(false);
    if (ok && data?.devices) setDevices(data.devices);
  }, [deviceSearch]);

  const loadAudit = useCallback(async () => {
    setLoading(true);
    const { ok, data } = await api('/api/admin/audit?limit=100');
    setLoading(false);
    if (ok && data?.events) setEvents(data.events);
  }, []);

  const refreshAll = useCallback(async () => {
    await Promise.all([loadStats(), loadKeys(), loadDevices(), loadAudit()]);
  }, [loadStats, loadKeys, loadDevices, loadAudit]);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') loadStats();
    }, 20000);
    return () => clearInterval(timer);
  }, [loadStats]);

  const revokeKey = async (key) => {
    if (!window.confirm(`Revogar a key ${key.key_prefix}… do dispositivo ${key.device_id}? Esta ação é imediata.`)) {
      return;
    }
    setBusyId(key.id);
    const { ok, data } = await api(`/api/admin/keys/${key.id}/revoke`, { method: 'POST' });
    setBusyId(null);
    if (ok) {
      notify(data?.message || 'Key revogada.');
      await refreshAll();
    } else {
      notify(data?.message || 'Falha ao revogar key.', 'error');
    }
  };

  const blockDevice = async (device) => {
    const reason = window.prompt(`Motivo do bloqueio de "${device.device_id}" (opcional):`, 'Bloqueado pelo administrador');
    if (reason === null) return;
    setBusyId(`dev-${device.device_id}`);
    const { ok, data } = await api('/api/admin/devices/block', {
      method: 'POST',
      body: { device_id: device.device_id, reason },
    });
    setBusyId(null);
    if (ok) {
      notify(data?.message || 'Dispositivo bloqueado.');
      await refreshAll();
    } else {
      notify(data?.message || 'Falha ao bloquear dispositivo.', 'error');
    }
  };

  const blockNewDevice = async (deviceId, reason) => {
    setBusyId(`dev-${deviceId}`);
    const { ok, data } = await api('/api/admin/devices/block', {
      method: 'POST',
      body: { device_id: deviceId, reason },
    });
    setBusyId(null);
    if (ok) {
      notify(data?.message || 'Dispositivo bloqueado.');
      await refreshAll();
      return true;
    }
    notify(data?.message || 'Falha ao bloquear dispositivo.', 'error');
    return false;
  };

  const unblockDevice = async (device) => {
    setBusyId(`dev-${device.device_id}`);
    const { ok, data } = await api('/api/admin/devices/unblock', {
      method: 'POST',
      body: { device_id: device.device_id },
    });
    setBusyId(null);
    if (ok) {
      notify(data?.message || 'Dispositivo desbloqueado.');
      await refreshAll();
    } else {
      notify(data?.message || 'Falha ao desbloquear dispositivo.', 'error');
    }
  };

  const keysStats = stats?.keys;
  const devicesStats = stats?.devices;

  return (
    <main className="container page admin">
      <div className="admin__bar">
        <div>
          <span className="eyebrow">
            <IconChart width={14} height={14} /> Administração
          </span>
          <h1>Painel administrativo</h1>
          <p className="muted">
            Sessão de <strong>{admin.username}</strong> • keys ativas, expiradas e revogadas, dispositivos e auditoria.
          </p>
        </div>
        <div className="admin__bar-actions">
          <button type="button" className="btn btn--ghost" onClick={refreshAll}>
            <IconRefresh width={16} height={16} /> Atualizar
          </button>
          <button type="button" className="btn btn--ghost" onClick={onLogout}>
            <IconLogout width={16} height={16} /> Sair
          </button>
        </div>
      </div>

      <div className="stats">
        <StatCard label="Keys ativas" value={keysStats ? keysStats.active : '—'} tone="green" icon={IconKey} hint="válidas por 24h" />
        <StatCard label="Keys expiradas" value={keysStats ? keysStats.expired : '—'} tone="muted" icon={IconChart} hint="prazo encerrado" />
        <StatCard label="Keys revogadas" value={keysStats ? keysStats.revoked : '—'} tone="red" icon={IconBan} hint="bloqueadas pelo admin" />
        <StatCard label="Dispositivos" value={devicesStats ? devicesStats.total : '—'} tone="purple" icon={IconDevice} hint={devicesStats ? `${devicesStats.blocked} bloqueado(s)` : ''} />
        <StatCard label="Verificações" value={keysStats ? keysStats.verifications : '—'} tone="purple" icon={IconCheck} hint="total histórico" />
        <StatCard label="Geradas em 24h" value={keysStats ? keysStats.generated_24h : '—'} tone="purple" icon={IconChart} hint="últimas 24 horas" />
      </div>

      <div className="tabs" role="tablist" aria-label="Seções do painel">
        <button type="button" role="tab" aria-selected={tab === 'keys'} className={`tab ${tab === 'keys' ? 'is-active' : ''}`} onClick={() => setTab('keys')}>
          <IconKey width={16} height={16} /> Keys
        </button>
        <button type="button" role="tab" aria-selected={tab === 'devices'} className={`tab ${tab === 'devices' ? 'is-active' : ''}`} onClick={() => setTab('devices')}>
          <IconDevice width={16} height={16} /> Dispositivos
        </button>
        <button type="button" role="tab" aria-selected={tab === 'audit'} className={`tab ${tab === 'audit' ? 'is-active' : ''}`} onClick={() => setTab('audit')}>
          <IconList width={16} height={16} /> Auditoria
        </button>
      </div>

      {tab === 'keys' && (
        <KeysTab
          keys={keys}
          loading={loading}
          filter={filter}
          setFilter={setFilter}
          search={search}
          setSearch={setSearch}
          onRevoke={revokeKey}
          busyId={busyId}
        />
      )}
      {tab === 'devices' && (
        <div className="tab-panel">
          <div className="toolbar">
            <div className="search">
              <IconSearch width={16} height={16} />
              <input
                type="search"
                value={deviceSearch}
                onChange={(e) => setDeviceSearch(e.target.value)}
                placeholder="Buscar dispositivo…"
                aria-label="Buscar dispositivos"
              />
            </div>
          </div>
          <DevicesTabBlock
            devices={devices}
            loading={loading}
            onBlock={blockDevice}
            onUnblock={unblockDevice}
            onBlockNew={blockNewDevice}
            busyId={busyId}
          />
        </div>
      )}
      {tab === 'audit' && <AuditTab events={events} loading={loading} />}

      {toast && (
        <div className={`toast ${toast.kind === 'error' ? 'toast--error' : 'toast--ok'}`} role="status">
          {toast.kind === 'error' ? <IconX width={16} height={16} /> : <IconCheck width={16} height={16} />}
          {toast.message}
        </div>
      )}
    </main>
  );
}

function DevicesTabBlock(props) {
  return <DevicesTab {...props} />;
}

export default function Admin() {
  const [status, setStatus] = useState('checking');
  const [admin, setAdmin] = useState(null);

  useEffect(() => {
    let active = true;
    (async () => {
      const { ok, data } = await api('/api/admin/me');
      if (!active) return;
      if (ok && data?.admin) {
        setAdmin(data.admin);
        setStatus('authed');
      } else {
        setStatus('guest');
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const logout = async () => {
    await api('/api/admin/logout', { method: 'POST' });
    setAdmin(null);
    setStatus('guest');
  };

  if (status === 'checking') {
    return (
      <main className="container page page--center">
        <div className="loading-box card">
          <span className="spinner" /> Verificando sessão administrativa…
        </div>
      </main>
    );
  }

  if (status === 'guest') {
    return (
      <main className="container page">
        <LoginForm
          onSuccess={(a) => {
            setAdmin(a);
            setStatus('authed');
          }}
        />
      </main>
    );
  }

  return <Dashboard admin={admin} onLogout={logout} />;
}
