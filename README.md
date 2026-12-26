# Kovak Key System

Sistema de keys profissional com design preto e roxo: geração de keys criptograficamente seguras, verificação server-side, PostgreSQL, rate limiting e painel administrativo.

## Funcionalidades

- **Página pública GET KEY** (`/`) — gera uma key `KOVAK_xxxxxxxxxxxxxxxxxxxxxxxx` vinculada ao dispositivo, com contagem regressiva de 24 horas e testador de verificação.
- **Keys seguras** — `crypto.randomBytes` (96 bits de entropia), formato `KOVAK_` + 24 caracteres hexadecimais.
- **Um dispositivo por key** — cada key pertence a um único `device_id`; um dispositivo só pode ter uma key ativa por vez.
- **Validade de 24 horas** — após expirar, o dispositivo pode gerar outra key.
- **Somente hash no banco** — SHA-256 (com pepper opcional via `KOVAK_HASH_PEPPER`); a key em texto puro nunca é persistida e só é exibida uma vez na geração.
- **PostgreSQL** — usa `DATABASE_URL` (ex.: Supabase) quando definido; caso contrário usa PostgreSQL embutido (PGlite, PostgreSQL 16.4 em WebAssembly) persistido em `./.pgdata`.
- **API de autenticação** — `POST /api/verify` valida key, dispositivo, expiração, revogação e bloqueio diretamente no servidor. O frontend nunca decide validade.
- **Painel administrativo** (`/admin`) — login com sessão em cookie HttpOnly, estatísticas, visualização de keys ativas/expiradas/revogadas, revogação de keys, bloqueio/desbloqueio de dispositivos e auditoria.
- **Rate limiting** — limites por IP em rotas públicas, login e API administrativa (HTTP 429 com `Retry-After`).
- **Documentação da API** (`/docs`) — exemplos em cURL, JavaScript e Python, tabela de respostas e códigos de erro.
- **Interface responsiva** com animações suaves e respeito a `prefers-reduced-motion`.

## Stack

- Node.js (ESM) + Express 5 + `pg` / `@electric-sql/pglite`
- React 19 + Vite 8 + React Router 7
- CSS próprio (tema preto/roxo, sem dependências de UI)

## Rodando localmente

```bash
npm install
npm run build
npm start
# http://localhost:3000
```

Desenvolvimento do frontend com proxy para a API:

```bash
npm run dev        # Vite em :5173, proxy /api -> :3000
npm start          # API + build em :3000
```

Testes de integração (sobem o servidor real com banco temporário):

```bash
npm test
```

## Variáveis de ambiente

Veja `.env.example`. Principais:

| Variável | Descrição | Padrão |
| --- | --- | --- |
| `PORT` | Porta HTTP | `3000` |
| `DATABASE_URL` | PostgreSQL externo; vazio usa o embutido | — |
| `SUPABASE_DB_CA_CERT` | Certificado CA para TLS estrito | — |
| `KOVAK_PGDATA` | Diretório do PostgreSQL embutido | `./.pgdata` |
| `ADMIN_USERNAME` | Usuário do painel | `admin` |
| `ADMIN_PASSWORD` | Senha do painel (defina em produção) | `kovak-admin` |
| `KOVAK_HASH_PEPPER` | Pepper do hash das keys | — |
| `RATE_LIMIT_VERIFY` | Máx. verificações/min por IP | `60` |
| `RATE_LIMIT_GENERATE` | Máx. gerações/10 min por IP | `10` |
| `RATE_LIMIT_ADMIN_LOGIN` | Máx. logins/15 min por IP | `10` |

## API

### `POST /api/keys/generate`

```json
{ "device_id": "meu-dispositivo-01" }
```

Resposta `201`:

```json
{
  "status": true,
  "message": "Key gerada com sucesso. Guarde-a: ela não será exibida novamente.",
  "key": "KOVAK_3f9a1c0b7d2e4f6a8b0c1d2e",
  "key_prefix": "KOVAK_3f9a",
  "device_id": "meu-dispositivo-01",
  "created_at": "2025-01-01T12:00:00.000Z",
  "expires_at": "2025-01-02T12:00:00.000Z",
  "expires_in_seconds": 86400,
  "validity_hours": 24
}
```

### `POST /api/verify`

```json
{ "key": "KOVAK_3f9a1c0b7d2e4f6a8b0c1d2e", "device_id": "meu-dispositivo-01" }
```

Válida (`200`):

```json
{
  "status": true,
  "valid": true,
  "message": "Key válida.",
  "key_prefix": "KOVAK_3f9a",
  "device_id": "meu-dispositivo-01",
  "expires_at": "2025-01-02T12:00:00.000Z",
  "expires_in_seconds": 86320,
  "verified_at": "2025-01-01T12:02:40.000Z"
}
```

Inválida (`status: false` + `reason`):

| HTTP | `reason` | Significado |
| --- | --- | --- |
| 400 | `missing_key` | Campo `key` ausente |
| 400 | `invalid_device_id` | `device_id` inválido |
| 401 | `invalid_key` | Key inexistente ou formato inválido |
| 401 | `device_mismatch` | Key não pertence ao dispositivo |
| 401 | `key_revoked` | Key revogada pelo administrador |
| 401 | `key_expired` | Key expirada |
| 403 | `device_blocked` | Dispositivo bloqueado |
| 429 | `rate_limited` | Limite de requisições excedido |

### `GET /api/keys/status?device_id=...`

Informa se o dispositivo está bloqueado e se possui key ativa (sem revelar a key).

### `GET /api/health`

Status do serviço e do banco.

### Admin (`/api/admin/*`)

`POST /login` `{ username, password }` → cookie de sessão HttpOnly; `POST /logout`; `GET /me`; `GET /stats`; `GET /keys?status=active|expired|revoked|all&search=`; `POST /keys/:id/revoke`; `GET /devices?search=`; `POST /devices/block` `{ device_id, reason }`; `POST /devices/unblock` `{ device_id }`; `GET /audit`.

## Segurança

- Validação de key, dispositivo, expiração, revogação e bloqueio sempre no servidor.
- Senhas de administrador armazenadas com `scrypt` (salt aleatório, comparação em tempo constante).
- Sessões administrativas em cookie `HttpOnly`, `SameSite=Lax`, `Secure` em HTTPS, com hash SHA-256 no banco e expiração de 12 horas.
- Headers CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`.
- Rate limiting em memória por IP com limpeza periódica de janelas.
- Corpo JSON limitado a 32 KB.
- Auditoria de geração, verificações suspeitas, revogações, bloqueios e logins.
