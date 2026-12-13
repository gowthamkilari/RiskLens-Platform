# RiskLens

A small platform for tracking enterprise risks and controls, and for governing AI/ML models
before they go into use. It is split into five services behind one API gateway, backed by
PostgreSQL, and runs with a single `docker compose` command.

I built it to practise the things a risk and compliance team actually cares about: who is
allowed to do what, whether the evidence can be trusted afterwards, and how to spot controls
and models that are not good enough.

## What it does

**Risk register.** Record risks with likelihood and impact (1 to 5), attach controls, and get
an inherent score, a residual score (after the effect of tested controls) and a rating.
Gap rules flag risks with no control, controls that were never tested or are overdue,
risks that sit above the appetite, and missing owners. There is a summary with a 5x5 heatmap
and a CSV export.

**AI model governance.** Register a model, get an automatic risk tier (based on personal data,
autonomy, business impact and whether it is customer facing), and record validation runs:
data drift (Population Stability Index), fairness (disparate impact, four-fifths rule) and a
performance threshold. Approval is blocked unless the latest validation is acceptable, and the
person who registered a model cannot be the one who approves it.

**Audit trail.** Every login, change, approval and denied request is written to an append-only
log where each entry contains the hash of the one before it. `GET /audit/verify` re-computes
the chain and reports the first entry that does not match.

## Architecture

```
                 client
                   |
                   v
          +-----------------+
          |     gateway     |   JWT check, role policy, rate limits, request ids
          |      :8000      |   (the only published port)
          +--+----+----+----+
             |    |    |
     +-------+  +-+--+ +--------+
     v          v    v          v
  +------+  +------+ +------+ +-------+
  | auth |  | risk | |  ai  | | audit |<---- every service posts events here
  | 8001 |  | 8002 | | 8003 | | 8004  |
  +--+---+  +--+---+ +--+---+ +---+---+
     |         |        |         |
     +---------+--------+---------+
                    |
              PostgreSQL (one database and one login role per service)
```

| Service | Responsibility |
|---|---|
| gateway | Validates tokens, applies the role policy, rate limits, forwards requests with a signed-off identity |
| auth | Users, password hashing, lockout, issues JWTs |
| risk | Risks, controls, scoring, gap detection, summary, CSV export |
| ai | Model inventory, risk tiering, validation checks, approval workflow |
| audit | Hash-chained, append-only event log and verification |

## Running it

You need Docker with the compose plugin, and Python 3.12 for the helper scripts.

```
python scripts/gen_env.py          # writes .env with random secrets, prints the admin login
docker compose up -d --build --wait
python scripts/smoke_test.py       # runs an end-to-end check against the stack
```

The API is then at `http://localhost:8000`.

```
# log in
curl -s -X POST localhost:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<password from gen_env.py>"}'

# use the token
curl -s localhost:8000/api/v1/risk/summary -H "Authorization: Bearer <token>"
```

Routes are `/api/v1/<service>/<path>` where the service is `auth`, `risk`, `ai` or `audit`.

| Area | Endpoints |
|---|---|
| auth | `POST /auth/login`, `GET /auth/me`, `GET/POST /auth/users`, `PATCH /auth/users/{name}` |
| risk | `GET/POST /risk/risks`, `GET/PATCH/DELETE /risk/risks/{id}`, `POST /risk/risks/{id}/controls`, `PATCH/DELETE /risk/controls/{id}`, `GET /risk/gaps`, `GET /risk/summary`, `GET /risk/export/risks.csv` |
| ai | `GET/POST /ai/models`, `GET /ai/models/{id}`, `POST /ai/models/{id}/validations`, `GET /ai/models/{id}/validations`, `POST /ai/models/{id}/approve`, `POST /ai/models/{id}/retire`, `GET /ai/summary` |
| audit | `GET /audit/events`, `GET /audit/verify` |

Example validation request:

```json
{
  "baseline": [0.1, 0.4, ...],
  "current":  [0.2, 0.3, ...],
  "groups": {"group_a": {"favourable": 62, "total": 100},
             "group_b": {"favourable": 58, "total": 100}},
  "metric": {"name": "auroc", "value": 0.84, "threshold": 0.75}
}
```

Any combination of the three checks is accepted, as long as at least one is present.

## Roles

| Role | Can do |
|---|---|
| admin | Everything, including user management and deletes |
| risk_manager | Create and edit risks and controls, register models |
| model_validator | Register models, run validations, approve and retire |
| auditor | Read the audit log and verify the chain, plus read-only access elsewhere |
| viewer | Read-only access to risks and models |

The policy table lives in `services/gateway/gateway_service/policy.py`. Anything that is not
listed there is a 404, and the services check the roles again themselves.

## Security layers

- **Single entry point.** Only the gateway publishes a port. Everything else is reachable on
  the internal network only (and via network policies on Kubernetes).
- **Authentication.** Short-lived HS256 JWTs with issuer, expiry and required-claim checks;
  the algorithm is pinned so `alg: none` tokens are rejected.
- **Passwords.** scrypt with a per-password salt, a 12 character minimum, and an account lock
  for 15 minutes after 5 failed attempts. Login errors are identical for unknown users, wrong
  passwords and locked accounts, and unknown usernames still pay the hashing cost.
- **Authorisation twice.** The gateway applies the role policy, and each service re-checks the
  role from the identity it was handed.
- **Service-to-service trust.** Services only accept requests carrying the internal token, and
  identity headers are rebuilt by the gateway; anything the client sends in those headers is
  dropped.
- **Rate limiting.** Per IP for everything, a tighter limit on login, and a per-user limit once
  authenticated. Returns 429 with `Retry-After`.
- **Input handling.** Pydantic validation with length and range limits on every field,
  a 1 MB body cap, path normalisation that rejects traversal, and parameterised queries only.
- **Tamper-evident audit log.** Hash chain plus a database trigger that blocks UPDATE and
  DELETE on the audit table.
- **Secrets.** No defaults in the code. Services refuse to start if the JWT secret or internal
  token is missing or shorter than 32 characters; `gen_env.py` creates random values.
- **Containers.** Non-root user, read-only root filesystem, all capabilities dropped,
  `no-new-privileges`, resource limits, and one database role per service.
- **Output.** Security headers on every response, API docs disabled by default, and spreadsheet
  formulas neutralised in the CSV export.

## Scaling

All services are stateless, so they scale by adding instances. Each container runs several
uvicorn workers (`WEB_CONCURRENCY`), and `k8s/risklens.yaml` has two replicas of everything,
CPU based autoscaling for the gateway, risk and ai services, a topology spread, rolling updates
with no downtime, readiness and liveness probes, and network policies.

Schema creation and the audit chain append both take a PostgreSQL advisory lock, so several
workers or replicas starting together do not race.

Kubernetes notes: build and push the five images, replace the `REPLACE_ME` image names,
create the secret for real instead of using the template
(`kubectl -n risklens create secret generic risklens-secrets --from-literal=...`), and point
the `*_DATABASE_URL` values at a managed PostgreSQL. Add TLS at the ingress.

## Things I would change next

- The rate limiter keeps its counters in memory, so with several gateway replicas each one
  counts separately. A shared store such as Redis would fix that.
- Tokens are valid until they expire (30 minutes by default) even if a user is deactivated
  afterwards. Refresh tokens with a revocation list would close that gap.
- Audit events are sent on a best-effort basis. If the audit service is down, the request still
  succeeds and a warning is logged. An outbox table would make delivery reliable.
- HS256 uses one shared secret between auth and the gateway. RS256 with a public key at the
  gateway would be cleaner.
- Compose has no TLS; it is meant to sit behind a TLS terminating proxy.

## Tests

```
pip install -r requirements-dev.txt
python -m pytest -q
```

The unit tests cover password hashing, token validation (expired, forged, wrong issuer,
`alg: none`), the rate limiter, lockout rules, risk scoring and gap rules, drift and fairness
calculations, approval rules, the route policy, and tamper detection on the audit chain.
`scripts/smoke_test.py` exercises the running stack end to end, and CI runs both.

## Layout

```
libs/rl_common/        shared code: security helpers, rate limiter, logging, db helpers, auth deps
services/gateway/      API gateway and route policy
services/auth/         users and tokens
services/risk/         risk register, controls, scoring
services/ai/           model governance
services/audit/        hash-chained audit log
docker/postgres/       creates one database and role per service
k8s/                   manifests
scripts/               gen_env.py, smoke_test.py
tests/                 unit tests
```
