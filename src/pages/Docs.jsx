import { Link } from 'react-router-dom';
import CodeBlock from '../components/CodeBlock.jsx';
import { IconArrow, IconBolt, IconLock, IconShield, IconTerminal } from '../components/Icons.jsx';

const BASE_URL = typeof window !== 'undefined' ? window.location.origin : 'https://kovak-keysystem.appjet.app';

const VERIFY_REQUEST = `curl -X POST ${BASE_URL}/api/verify \\
  -H "Content-Type: application/json" \\
  -d '{
    "key": "KOVAK_9f3c7a12e4b84d5fa0c1b2e3",
    "device_id": "device-a1b2c3d4e5f6"
  }'`;

const VERIFY_OK = `{
  "status": true,
  "valid": true,
  "message": "Key válida.",
  "key_prefix": "KOVAK_9f3c",
  "device_id": "device-a1b2c3d4e5f6",
  "created_at": "2025-01-15T12:00:00.000Z",
  "expires_at": "2025-01-16T12:00:00.000Z",
  "expires_in_seconds": 86399,
  "verified_at": "2025-01-15T12:00:01.000Z"
}`;

const VERIFY_INVALID = `{
  "status": false,
  "valid": false,
  "message": "Esta key não pertence ao dispositivo informado.",
  "key_prefix": "KOVAK_9f3c",
  "device_id": "device-outro",
  "expires_at": "2025-01-16T12:00:00.000Z",
  "reason": "device_mismatch",
  "verified_at": "2025-01-15T12:00:01.000Z"
}`;

const VERIFY_JS = `const res = await fetch("${BASE_URL}/api/verify", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    key: userKey,            // KOVAK_xxxxxxxxxxxxxxxxxxxxxxxx
    device_id: deviceId,     // identificador do dispositivo
  }),
});

const data = await res.json();

if (data.status === true) {
  console.log("Liberado até", data.expires_at);
} else {
  console.log("Rejeitado:", data.reason, "-", data.message);
}`;

const GENERATE = `curl -X POST ${BASE_URL}/api/keys/generate \\
  -H "Content-Type: application/json" \\
  -d '{ "device_id": "device-a1b2c3d4e5f6" }'`;

const GENERATE_OK = `{
  "status": true,
  "message": "Key gerada com sucesso. Guarde-a: ela não será exibida novamente.",
  "key": "KOVAK_9f3c7a12e4b84d5fa0c1b2e3",
  "key_prefix": "KOVAK_9f3c",
  "device_id": "device-a1b2c3d4e5f6",
  "created_at": "2025-01-15T12:00:00.000Z",
  "expires_at": "2025-01-16T12:00:00.000Z",
  "expires_in_seconds": 86400,
  "validity_hours": 24
}`;

const STATUS = `curl "${BASE_URL}/api/keys/status?device_id=device-a1b2c3d4e5f6"`;

const STATUS_OK = `{
  "status": true,
  "device_id": "device-a1b2c3d4e5f6",
  "device_blocked": false,
  "has_active_key": true,
  "active_key": {
    "key_prefix": "KOVAK_9f3c",
    "expires_at": "2025-01-16T12:00:00.000Z",
    "expires_in_seconds": 86399
  }
}`;

const REASONS = [
  { code: 'missing_key', http: '400', desc: 'O campo "key" não foi enviado ou está vazio.' },
  { code: 'invalid_device_id', http: '400', desc: 'O device_id está ausente ou fora do formato permitido (3–128 caracteres).' },
  { code: 'invalid_key', http: '401', desc: 'A key não existe no banco (formato inválido ou hash não encontrado).' },
  { code: 'device_mismatch', http: '401', desc: 'A key existe, mas pertence a outro dispositivo.' },
  { code: 'device_blocked', http: '403', desc: 'O dispositivo foi bloqueado pelo administrador.' },
  { code: 'key_revoked', http: '401', desc: 'A key foi revogada pelo administrador.' },
  { code: 'key_expired', http: '401', desc: 'A validade de 24 horas expirou.' },
  { code: 'rate_limited', http: '429', desc: 'Limite de requisições excedido. Aguarde o período indicado em Retry-After.' },
  { code: 'method_not_allowed', http: '405', desc: 'Método HTTP diferente de POST em /api/verify. O endpoint aceita apenas POST (cabeçalho Allow: POST).' },
];

function EndpointHeader({ method, path, title }) {
  return (
    <div className="endpoint__head">
      <span className={`method method--${method.toLowerCase()}`}>{method}</span>
      <code className="endpoint__path mono">{path}</code>
      {title && <span className="endpoint__title">{title}</span>}
    </div>
  );
}

export default function Docs() {
  return (
    <main className="container page docs">
      <div className="page__head">
        <span className="eyebrow">
          <IconTerminal width={14} height={14} /> Referência técnica
        </span>
        <h1>
          Documentação da <span className="grad-text">API</span>
        </h1>
        <p className="muted docs__lead">
          A API do Kovak Key System valida keys diretamente no servidor: existência (via hash), vínculo com o
          dispositivo, bloqueio do dispositivo, revogação e expiração de 24 horas. Nunca valide uma key apenas no
          frontend.
        </p>
        <div className="docs__meta">
          <span className="pill">
            <IconBolt width={14} height={14} /> Base URL: <code className="mono">{BASE_URL}</code>
          </span>
          <span className="pill">
            <IconLock width={14} height={14} /> Respostas em JSON
          </span>
          <span className="pill">
            <IconShield width={14} height={14} /> Rate limit por IP
          </span>
        </div>
      </div>

      <section className="endpoint card" aria-labelledby="verify-doc">
        <EndpointHeader method="POST" path="/api/verify" title="Verificar key" />
        <h2 id="verify-doc">Autenticação de key</h2>
        <p>
          Endpoint público que recebe uma <strong>key</strong> e um <strong>identificador de dispositivo</strong>. O
          servidor consulta o PostgreSQL pelo hash SHA-256 da key e responde com o resultado da validação.
        </p>

        <h3>Corpo da requisição</h3>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Campo</th>
                <th>Tipo</th>
                <th>Obrigatório</th>
                <th>Descrição</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>
                  <code className="mono">key</code>
                </td>
                <td>string</td>
                <td>Sim</td>
                <td>
                  Key no formato <code className="mono">KOVAK_[0-9a-f]{'{24}'}</code> (o prefixo aceita maiúsculas ou
                  minúsculas).
                </td>
              </tr>
              <tr>
                <td>
                  <code className="mono">device_id</code>
                </td>
                <td>string</td>
                <td>Sim</td>
                <td>Identificador do dispositivo (3 a 128 caracteres: letras, números, ., -, _, :, @).</td>
              </tr>
            </tbody>
          </table>
        </div>

        <h3>Exemplo com cURL</h3>
        <CodeBlock code={VERIFY_REQUEST} language="bash" title="cURL" />

        <h3>Exemplo com JavaScript</h3>
        <CodeBlock code={VERIFY_JS} language="javascript" title="fetch" />

        <h3>Resposta — key válida (HTTP 200)</h3>
        <CodeBlock code={VERIFY_OK} language="json" title="200 OK" />

        <h3>Resposta — key inválida</h3>
        <p>
          Quando a validação falha, o servidor responde <code className="mono">status: false</code> com o campo{' '}
          <code className="mono">reason</code> indicando o motivo exato da rejeição:
        </p>
        <CodeBlock code={VERIFY_INVALID} language="json" title="401 Unauthorized" />

        <h3>Verificações realizadas no servidor</h3>
        <ul className="checklist">
          <li>
            <strong>Existência:</strong> o hash SHA-256 da key existe no banco de dados?
          </li>
          <li>
            <strong>Revogação:</strong> a key foi revogada pelo administrador?
          </li>
          <li>
            <strong>Dispositivo:</strong> o device_id bloqueado pelo administrador? A key pertence a este dispositivo?
          </li>
          <li>
            <strong>Expiração:</strong> o prazo de 24 horas calculado pelo PostgreSQL ainda está válido?
          </li>
        </ul>

        <h3>Tabela de motivos de rejeição</h3>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>reason</th>
                <th>HTTP</th>
                <th>Descrição</th>
              </tr>
            </thead>
            <tbody>
              {REASONS.map((r) => (
                <tr key={r.code}>
                  <td>
                    <code className="mono reason-code">{r.code}</code>
                  </td>
                  <td>{r.http}</td>
                  <td>{r.desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="endpoint card" aria-labelledby="generate-doc">
        <EndpointHeader method="POST" path="/api/keys/generate" title="Gerar key" />
        <h2 id="generate-doc">Geração de key</h2>
        <p>
          Gera uma key aleatória criptograficamente segura (<code className="mono">crypto.randomBytes</code>) no
          formato <code className="mono">KOVAK_ + 24 hex</code>, vinculada ao dispositivo informado e válida por 24
          horas. Cada dispositivo pode ter <strong>uma única key ativa</strong>: ao tentar gerar outra antes da
          expiração, a API responde <code className="mono">409 active_key_exists</code> com o prefixo e a expiração da
          key atual. Após a expiração, uma nova key pode ser gerada.
        </p>
        <p className="note">
          <IconLock width={15} height={15} /> A key completa só é retornada nesta resposta. O banco armazena apenas o
          hash SHA-256 e o prefixo (<code className="mono">KOVAK_xxxx</code>) para exibição no painel.
        </p>
        <CodeBlock code={GENERATE} language="bash" title="cURL" />
        <CodeBlock code={GENERATE_OK} language="json" title="201 Created" />
      </section>

      <section className="endpoint card" aria-labelledby="status-doc">
        <EndpointHeader method="GET" path="/api/keys/status?device_id=…" title="Status do dispositivo" />
        <h2 id="status-doc">Consultar key ativa</h2>
        <p>
          Retorna se o dispositivo possui uma key ativa (sem revelar a key), além de informar se o dispositivo está
          bloqueado.
        </p>
        <CodeBlock code={STATUS} language="bash" title="cURL" />
        <CodeBlock code={STATUS_OK} language="json" title="200 OK" />
      </section>

      <section className="endpoint card" aria-labelledby="health-doc">
        <EndpointHeader method="GET" path="/api/health" title="Healthcheck" />
        <h2 id="health-doc">Saúde do serviço</h2>
        <p>
          Informa o status do serviço e o driver de banco ativo (<code className="mono">postgres</code> para um
          PostgreSQL externo via <code className="mono">DATABASE_URL</code> ou <code className="mono">embedded</code>{' '}
          para o PostgreSQL embutido do container).
        </p>
      </section>

      <section className="endpoint card" aria-labelledby="limits-doc">
        <h2 id="limits-doc">Rate limiting e códigos de status</h2>
        <p>
          Todas as rotas públicas aplicam limite de requisições por endereço IP. Ao exceder o limite, a resposta é{' '}
          <code className="mono">HTTP 429</code> com <code className="mono">reason: "rate_limited"</code> e cabeçalhos{' '}
          <code className="mono">RateLimit-*</code> / <code className="mono">Retry-After</code>.
        </p>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Rota</th>
                <th>Código de sucesso</th>
                <th>Erros comuns</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>
                  <code className="mono">POST /api/verify</code>
                </td>
                <td>200 (válida) / 401 (inválida)</td>
                <td>400, 403, 429</td>
              </tr>
              <tr>
                <td>
                  <code className="mono">POST /api/keys/generate</code>
                </td>
                <td>201</td>
                <td>400, 403 (dispositivo bloqueado), 409 (key ativa existente), 429</td>
              </tr>
              <tr>
                <td>
                  <code className="mono">GET /api/keys/status</code>
                </td>
                <td>200</td>
                <td>400, 429</td>
              </tr>
              <tr>
                <td>
                  <code className="mono">GET /api/health</code>
                </td>
                <td>200</td>
                <td>—</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <div className="cta card card--glow">
        <div>
          <span className="eyebrow">Próximo passo</span>
          <h2>Teste agora mesmo</h2>
          <p className="muted">Gere uma key na página pública e valide com POST /api/verify em segundos.</p>
        </div>
        <Link to="/" className="btn btn--primary btn--lg">
          <IconArrow width={17} height={17} /> Ir para GET KEY
        </Link>
      </div>
    </main>
  );
}
