# API security showcase

[![CI](https://github.com/dgrabowski-dev/api-security-showcase/actions/workflows/ci.yml/badge.svg)](https://github.com/dgrabowski-dev/api-security-showcase/actions/workflows/ci.yml)

I built this to see how much it takes to secure a .NET API properly, and to prove each protection with a test rather than just switching it on. It's three small services:

- **Identity:** an OpenIddict token server. Machine clients use the client-credentials flow and get signed JWT access tokens.
- **Notes API:** a small resource server. It checks issuer, audience, algorithm, token type and signature, then applies scope policies and owner-based policies per record.
- **Gateway:** YARP at the edge. It handles rate limits per IP and per caller, body-size limits and security headers, and exposes only the routes clients need.

I started from a STRIDE threat model, and every threat I mitigate has a test that proves it. CI runs those tests, then an **OWASP ZAP** baseline scan against the stack running in Docker.

```mermaid
flowchart LR
    C[Client] -->|POST /connect/token<br/>10/min per IP| GW[Gateway · YARP]
    C -->|Bearer · /api/*<br/>token bucket per caller| GW
    GW --> ID[Identity · OpenIddict]
    GW --> API[Notes API]
    API -.->|JWKS, cached| ID
```

## What the tests prove

25 tests. I run identity, API and gateway in memory together, wired the same way as in Docker, so every request goes through the gateway the way a real client's would.

| Attack or mistake | Result | Test |
|---|---|---|
| No token | 401 | `No_token_is_401` |
| Editing your own token's payload to add `notes.admin` | 401 (signature) | `A_token_with_a_changed_payload_is_rejected` |
| `alg: none` unsigned token | 401 | `An_unsigned_token_is_rejected` |
| Asking for a scope the client was not granted | 400, no token | `A_client_cannot_ask_for_a_scope_it_was_not_granted` |
| Wrong client secret | `invalid_client` | `A_wrong_secret_gets_no_token` |
| Guessing secrets quickly | 429 with `Retry-After` after the limit | `The_token_endpoint_is_rate_limited_per_client_ip` |
| Read-only client writing | 403 | `Read_scope_cannot_write` |
| Client with write scope changing **another client's** note (BOLA) | 403 to change, 404 to read, absent from the list | `Write_scope_is_not_enough_to_change_someone_elses_note` |
| One noisy client | Throttled; other clients unaffected | `Each_caller_has_its_own_api_allowance` |
| 5 KB body over a 2 KB limit | 413 at the gateway | `Oversized_bodies_are_refused_at_the_edge` |
| Endpoint added without a policy | Still requires authentication (fallback policy) | `Endpoints_without_an_explicit_policy_still_need_authentication` |
| Paths that should not be exposed | 404 or 405 | `Only_the_routes_in_the_gateway_config_are_reachable` |
| Clickjacking, sniffing, banner grabbing | Headers set, `Server` removed | `Responses_carry_security_headers_and_no_server_banner` |

Plus unit tests for the scope and owner handlers: exact scope matching (no prefix, case-sensitive), both claim formats, owner or admin.

## Run it

You need the .NET 10 SDK, or Docker.

```bash
dotnet test                                     # everything, in memory: no Docker needed

cp .env.example .env                            # fill in three 32+ character secrets
docker compose up --build                       # gateway on http://localhost:5400

TOKEN=$(curl -s localhost:5400/connect/token -d grant_type=client_credentials \
  -d client_id=editor-service -d client_secret=$EDITOR_SECRET -d "scope=notes.read notes.write" | jq -r .access_token)
curl localhost:5400/api/notes -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"title":"Hello","body":"World"}'
```

Without Docker, run the three projects (`dotnet run --project src/Notes.Identity`, then `Notes.Api` and `Notes.Gateway`). Give the identity server its secrets with `dotnet user-secrets --project src/Notes.Identity set "Identity:Clients:1:Secret" "…"`.

| Client | Scopes | Can |
|---|---|---|
| `reporting-service` | `notes.read` | Read its own notes |
| `editor-service` | `notes.read notes.write` | Create notes; change only its own |
| `admin-console` | `notes.read notes.write notes.admin` | Read and change every note |

## Known limitations

Things I've left out on purpose, or haven't got to yet:

- **Ephemeral signing keys:** a restart invalidates all tokens. In production I'd load a certificate from a key vault and rotate it with overlap.
- **Notes are kept in memory.** Storage isn't the point here; my [multi-tenant-saas-starter](https://github.com/dgrabowski-dev/multi-tenant-saas-starter) covers data isolation in SQL Server.
- **No audit log** yet.
- **Rate limits are per gateway instance** (in-memory limiter).
- **The `Location` header behind the gateway** is `/notes/{id}`, not `/api/notes/{id}`. Fixing it needs `X-Forwarded-Prefix` handling with a trusted proxy list.
- **The ZAP job in CI is configured but I haven't seen it run on GitHub yet.** I'll check the report from its first run.

## Licence

MIT
