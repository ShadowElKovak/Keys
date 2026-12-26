import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  api,
  copyText,
  formatCountdown,
  formatDateTime,
  randomDeviceId,
} from '../api.js';
import {
  IconArrow,
  IconBan,
  IconBolt,
  IconCheck,
  IconClock,
  IconCopy,
  IconDevice,
  IconKey,
  IconLock,
  IconRefresh,
  IconShield,
  IconTerminal,
  IconX,
} from '../components/Icons.jsx';

const DEVICE_STORAGE_KEY = 'kovak_device_id';

function loadStoredDevice() {
  try {
    const value = localStorage.getItem(DEVICE_STORAGE_KEY);
    if (value) return value;
  } catch {
    /* armazenamento indisponível */
  }
  return '';
}

function useCountdown(expiresAt) {
  const [remaining, setRemaining] = useState(() =>
    expiresAt ? Math.max(0, Math.floor((new Date(expiresAt).getTime() - Date.now()) / 1000)) : 0,
  );
  useEffect(() => {
    if (!expiresAt) {
      setRemaining(0);
      return undefined;
    }
    const tick = () => setRemaining(Math.max(0, Math.floor((new Date(expiresAt).getTime() - Date.now()) / 1000)));
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [expiresAt]);
  return remaining;
}

function Countdown({ expiresAt }) {
  const remaining = useCountdown(expiresAt);
  const expired = remaining <= 0;
  return (
    <span className={`countdown ${expired ? 'is-expired' : ''}`}>
      <IconClock width={14} height={14} />
      {expired ? 'Expirada' : formatCountdown(remaining)}
    </span>
  );
}

function CopyButton({ text, label = 'Copiar' }) {
  const [copied, setCopied] = useState(false);
  const onCopy = async () => {
    const ok = await copyText(text);
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    }
  };
  return (
    <button type="button" className={`btn btn--ghost btn--sm copy-btn ${copied ? 'is-copied' : ''}`} onClick={onCopy}>
      {copied ? <IconCheck width={15} height={15} /> : <IconCopy width={15} height={15} />}
      {copied ? 'Copiado!' : label}
    </button>
  );
}

function GetKeyCard() {
  const [deviceId, setDeviceId] = useState(loadStoredDevice);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const resultRef = useRef(null);

  useEffect(() => {
    try {
      if (deviceId) localStorage.setItem(DEVICE_STORAGE_KEY, deviceId);
    } catch {
      /* ignorar */
    }
  }, [deviceId]);

  const generateDevice = () => {
    setDeviceId(randomDeviceId());
    setResult(null);
    setError(null);
  };

  const onSubmit = async (event) => {
    event.preventDefault();
    const device = deviceId.trim();
    if (!device) {
      setError({ message: 'Informe um identificador de dispositivo ou clique em "Gerar ID".' });
      return;
    }
    setLoading(true);
    setError(null);
    setResult(null);
    const { status, data } = await api('/api/keys/generate', {
      method: 'POST',
      body: { device_id: device },
    });
    setLoading(false);

    if (status === 201 && data?.key) {
      setResult({ kind: 'created', ...data });
    } else if (status === 409 && data?.reason === 'active_key_exists') {
      setResult({ kind: 'existing', ...data });
    } else {
      setError({ message: data?.message || 'Não foi possível gerar a key. Tente novamente.', reason: data?.reason });
    }
    setTimeout(() => resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }), 60);
  };

  return (
    <section id="get-key" className="getkey card card--glow" aria-labelledby="getkey-title">
      <div className="getkey__head">
        <span className="eyebrow">
          <IconBolt width={14} height={14} /> Página pública
        </span>
        <h2 id="getkey-title">
          GET <span className="grad-text">KEY</span>
        </h2>
        <p className="muted">
          Gere uma key <code className="mono">KOVAK_…</code> vinculada ao seu dispositivo. Ela é válida por{' '}
          <strong>24 horas</strong> e apenas o hash SHA-256 é armazenado no banco.
        </p>
      </div>

      <form className="form" onSubmit={onSubmit}>
        <label className="field">
          <span className="field__label">Identificador do dispositivo</span>
          <div className="field__row">
            <input
              className="input mono"
              type="text"
              name="device_id"
              value={deviceId}
              onChange={(e) => setDeviceId(e.target.value)}
              placeholder="ex.: device-a1b2c3d4e5f6"
              maxLength={128}
              autoComplete="off"
              spellCheck={false}
            />
            <button type="button" className="btn btn--ghost btn--sm" onClick={generateDevice}>
              <IconRefresh width={15} height={15} /> Gerar ID
            </button>
          </div>
          <span className="field__hint">
            Cada key pertence a um único dispositivo. Use o mesmo ID sempre que for verificar a key.
          </span>
        </label>

        <button type="submit" className="btn btn--primary btn--lg btn--block" disabled={loading}>
          {loading ? (
            <>
              <span className="spinner" /> Gerando key segura…
            </>
          ) : (
            <>
              <IconKey width={18} height={18} /> Obter minha key
            </>
          )}
        </button>
      </form>

      {error && (
        <div className="alert alert--error" role="alert">
          <IconX width={18} height={18} />
          <div>
            <strong>Não foi possível gerar</strong>
            <p>{error.message}</p>
          </div>
        </div>
      )}

      <div ref={resultRef}>
        {result?.kind === 'created' && (
          <div className="result result--success" role="status">
            <div className="result__head">
              <span className="badge badge--success">
                <IconCheck width={14} height={14} /> Key gerada
              </span>
              <Countdown expiresAt={result.expires_at} />
            </div>
            <div className="keybox">
              <code className="keybox__value">{result.key}</code>
              <CopyButton text={result.key} label="Copiar key" />
            </div>
            <div className="result__meta">
              <div>
                <span>Dispositivo</span>
                <strong className="mono">{result.device_id}</strong>
              </div>
              <div>
                <span>Expira em</span>
                <strong>{formatDateTime(result.expires_at)}</strong>
              </div>
              <div>
                <span>Validade</span>
                <strong>{result.validity_hours} horas</strong>
              </div>
            </div>
            <p className="result__warning">
              <IconLock width={15} height={15} /> Copie agora: a key não é exibida novamente. O servidor armazena
              apenas o hash.
            </p>
          </div>
        )}

        {result?.kind === 'existing' && (
          <div className="result result--info" role="status">
            <div className="result__head">
              <span className="badge badge--info">
                <IconClock width={14} height={14} /> Key ativa existente
              </span>
              <Countdown expiresAt={result.expires_at} />
            </div>
            <p>{result.message}</p>
            <div className="result__meta">
              <div>
                <span>Prefixo</span>
                <strong className="mono">{result.key_prefix}…</strong>
              </div>
              <div>
                <span>Expira em</span>
                <strong>{formatDateTime(result.expires_at)}</strong>
              </div>
            </div>
            <p className="result__warning">
              Assim que a key expirar, este dispositivo poderá gerar uma nova key.
            </p>
          </div>
        )}
      </div>
    </section>
  );
}

function VerifyTester() {
  const [key, setKey] = useState('');
  const [deviceId, setDeviceId] = useState(loadStoredDevice);
  const [loading, setLoading] = useState(false);
  const [response, setResponse] = useState(null);

  const onSubmit = async (event) => {
    event.preventDefault();
    setLoading(true);
    setResponse(null);
    const { status, data } = await api('/api/verify', {
      method: 'POST',
      body: { key: key.trim(), device_id: deviceId.trim() },
    });
    setLoading(false);
    setResponse({ status, data });
  };

  const valid = response?.data?.status === true;

  return (
    <section id="verificar" className="card" aria-labelledby="verify-title">
      <span className="eyebrow">
        <IconTerminal width={14} height={14} /> Teste ao vivo
      </span>
      <h2 id="verify-title">Verificar key</h2>
      <p className="muted">
        Envia a key e o dispositivo para <code className="mono">POST /api/verify</code>. Toda a validação acontece
        no servidor.
      </p>
      <form className="form form--grid" onSubmit={onSubmit}>
        <label className="field">
          <span className="field__label">Key</span>
          <input
            className="input mono"
            type="text"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            placeholder="KOVAK_xxxxxxxxxxxxxxxxxxxxxxxx"
            autoComplete="off"
            spellCheck={false}
            required
          />
        </label>
        <label className="field">
          <span className="field__label">Dispositivo</span>
          <input
            className="input mono"
            type="text"
            value={deviceId}
            onChange={(e) => setDeviceId(e.target.value)}
            placeholder="device-…"
            autoComplete="off"
            spellCheck={false}
            required
          />
        </label>
        <button type="submit" className="btn btn--primary" disabled={loading}>
          {loading ? <span className="spinner" /> : <IconShield width={17} height={17} />}
          {loading ? 'Verificando…' : 'Verificar'}
        </button>
      </form>

      {response && (
        <div className={`verify-result ${valid ? 'is-valid' : 'is-invalid'}`} role="status">
          <div className="verify-result__head">
            <span className={`badge ${valid ? 'badge--success' : 'badge--danger'}`}>
              {valid ? <IconCheck width={14} height={14} /> : <IconX width={14} height={14} />}
              {valid ? 'Key válida' : 'Key rejeitada'}
            </span>
            <span className="mono muted">HTTP {response.status}</span>
          </div>
          {!valid && response.data?.reason && (
            <p className="verify-result__reason">
              Motivo: <code className="mono">{response.data.reason}</code> — {response.data.message}
            </p>
          )}
          {valid && (
            <p className="verify-result__reason">
              {response.data.message} Expira em {formatDateTime(response.data.expires_at)}.
            </p>
          )}
          <pre className="json-view">
            <code>{JSON.stringify(response.data, null, 2)}</code>
          </pre>
        </div>
      )}
    </section>
  );
}

const FEATURES = [
  {
    icon: IconKey,
    title: 'Keys criptograficamente seguras',
    text: 'Geradas com crypto.randomBytes no servidor no formato KOVAK_ + 24 caracteres hexadecimais (96 bits de entropia).',
  },
  {
    icon: IconDevice,
    title: 'Uma key, um dispositivo',
    text: 'Cada key é vinculada a um único device_id. Tentativas com outro dispositivo são rejeitadas pelo servidor.',
  },
  {
    icon: IconClock,
    title: 'Validade de 24 horas',
    text: 'A expiração é calculada e comparada no banco de dados. Depois de expirar, o dispositivo pode gerar outra key.',
  },
  {
    icon: IconLock,
    title: 'Somente hash no banco',
    text: 'Nenhuma key é armazenada em texto puro: apenas o hash SHA-256 é persistido no PostgreSQL.',
  },
  {
    icon: IconShield,
    title: 'Verificação server-side',
    text: 'POST /api/verify valida existência, dispositivo, bloqueio, revogação e expiração diretamente no servidor.',
  },
  {
    icon: IconBan,
    title: 'Proteção contra abusos',
    text: 'Rate limiting por IP nas rotas públicas e no login administrativo, com bloqueio de dispositivos pelo admin.',
  },
];

const STEPS = [
  {
    n: '01',
    title: 'Gere sua key',
    text: 'Informe o ID do dispositivo na página GET KEY. O servidor cria uma key KOVAK_ aleatória e devolve a expiração em 24h.',
  },
  {
    n: '02',
    title: 'Valide no servidor',
    text: 'Seu sistema chama POST /api/verify com key + device_id. A resposta traz status, mensagem e expires_at.',
  },
  {
    n: '03',
    title: 'Administre tudo',
    text: 'No painel admin você acompanha keys ativas, expiradas e revogadas, revoga keys e bloqueia dispositivos.',
  },
];

export default function Home() {
  const features = useMemo(() => FEATURES, []);

  return (
    <main>
      <section className="hero container">
        <div className="hero__content">
          <span className="hero__badge">
            <span className="dot" /> Proteção server-side • Keys com validade de 24h
          </span>
          <h1 className="hero__title">
            Kovak <span className="grad-text">Key System</span>
          </h1>
          <p className="hero__lead">
            Sistema profissional de geração e autenticação de keys. Keys aleatórias criptograficamente seguras,
            vinculadas a um único dispositivo, armazenadas apenas como hash no PostgreSQL e verificadas sempre no
            servidor.
          </p>
          <div className="hero__actions">
            <a href="#get-key" className="btn btn--primary btn--lg">
              <IconKey width={18} height={18} /> Gerar minha key
            </a>
            <Link to="/docs" className="btn btn--ghost btn--lg">
              Ver documentação <IconArrow width={16} height={16} />
            </Link>
          </div>
          <dl className="hero__stats">
            <div>
              <dt>24h</dt>
              <dd>de validade por key</dd>
            </div>
            <div>
              <dt>96 bits</dt>
              <dd>de entropia criptográfica</dd>
            </div>
            <div>
              <dt>SHA-256</dt>
              <dd>somente hash no banco</dd>
            </div>
            <div>
              <dt>0</dt>
              <dd>keys em texto puro</dd>
            </div>
          </dl>
        </div>

        <div className="hero__visual" aria-hidden="true">
          <div className="keycard">
            <div className="keycard__top">
              <span className="keycard__brand">
                <IconShield width={16} height={16} /> KOVAK
              </span>
              <span className="badge badge--success">
                <span className="dot dot--pulse" /> ATIVA
              </span>
            </div>
            <div className="keycard__key mono">KOVAK_9f3c7a12e4b84d5fa0c1b2e3</div>
            <div className="keycard__meta">
              <span>device-a1b2c3d4e5f6</span>
              <span>expira em 23:59:41</span>
            </div>
            <div className="keycard__glow" />
          </div>
          <div className="keycard keycard--back" />
        </div>
      </section>

      <section className="container section">
        <GetKeyCard />
      </section>

      <section className="container section section--tight">
        <VerifyTester />
      </section>

      <section className="container section">
        <div className="section__head">
          <span className="eyebrow">Segurança em primeiro lugar</span>
          <h2>
            Feito para <span className="grad-text">valer de verdade</span>
          </h2>
          <p className="muted">
            Nada de validação no frontend: todas as decisões de autenticação são tomadas pelo servidor com dados
            persistidos em PostgreSQL.
          </p>
        </div>
        <div className="features">
          {features.map(({ icon: Icon, title, text }) => (
            <article key={title} className="feature card">
              <span className="feature__icon">
                <Icon width={22} height={22} />
              </span>
              <h3>{title}</h3>
              <p>{text}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="container section">
        <div className="section__head">
          <span className="eyebrow">Como funciona</span>
          <h2>Três passos simples</h2>
        </div>
        <div className="steps">
          {STEPS.map((s) => (
            <article key={s.n} className="step card">
              <span className="step__number">{s.n}</span>
              <h3>{s.title}</h3>
              <p>{s.text}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="container section">
        <div className="cta card card--glow">
          <div>
            <span className="eyebrow">Integração</span>
            <h2>Documentação completa da API</h2>
            <p className="muted">
              Endpoints, exemplos com cURL e JavaScript, tabela de motivos de rejeição e códigos de status.
            </p>
          </div>
          <Link to="/docs" className="btn btn--primary btn--lg">
            <IconTerminal width={18} height={18} /> Abrir documentação
          </Link>
        </div>
      </section>
    </main>
  );
}
