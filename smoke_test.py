"""End-to-end check against a running stack (docker compose up).

Usage:  python scripts/smoke_test.py [base_url]
The admin password is read from $ADMIN_PASSWORD or from the local .env file.
"""
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000").rstrip("/")
API = BASE + "/api/v1"
RUN = "%06x" % random.randrange(16 ** 6)
failures = []


def admin_credentials():
    password = os.getenv("ADMIN_PASSWORD")
    username = os.getenv("ADMIN_USERNAME", "admin")
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if not password and env_file.exists():
        for line in env_file.read_text().splitlines():
            if line.startswith("ADMIN_PASSWORD="):
                password = line.split("=", 1)[1].strip()
            if line.startswith("ADMIN_USERNAME="):
                username = line.split("=", 1)[1].strip()
    if not password:
        sys.exit("Set ADMIN_PASSWORD or create .env with scripts/gen_env.py")
    return username, password


def call(method, url, token=None, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read()
            return resp.status, raw, dict(resp.headers)
    except urllib.error.HTTPError as err:
        return err.code, err.read(), dict(err.headers)


def api(method, path, token=None, body=None, headers=None):
    status, raw, hdrs = call(method, API + path, token, body, headers)
    try:
        payload = json.loads(raw) if raw else None
    except ValueError:
        payload = raw.decode(errors="replace")
    return status, payload, hdrs


def check(name, condition, extra=""):
    print(("  ok    " if condition else "  FAIL  ") + name + (f"  {extra}" if not condition and extra else ""))
    if not condition:
        failures.append(name)


def login(username, password):
    for _ in range(3):
        status, payload, hdrs = api("POST", "/auth/login", body={"username": username, "password": password})
        if status == 429:
            time.sleep(int(hdrs.get("Retry-After", "5")) + 1)
            continue
        return status, payload
    return 429, None


def main():
    print(f"Smoke test against {BASE}  (run id {RUN})")

    print("platform")
    status, _, _ = call("GET", BASE + "/health")
    check("gateway health", status == 200)
    status, _, _ = call("GET", BASE + "/ready")
    check("all upstreams ready", status == 200)
    status, _, _ = api("GET", "/risk/risks")
    check("no token -> 401", status == 401)
    status, _, _ = api("GET", "/risk/risks", token="not.a.token")
    check("garbage token -> 401", status == 401)
    status, _, _ = api("GET", "/nothing/here", token="x")
    check("unknown service -> 404", status == 404)

    print("authentication")
    admin_user, admin_pw = admin_credentials()
    status, _ = login(admin_user, "wrong-password-123")
    check("wrong password -> 401", status == 401)
    status, payload = login(admin_user, admin_pw)
    check("admin login", status == 200 and payload and "access_token" in payload)
    admin = payload["access_token"]

    password = "Smoke-Pass-7-" + RUN
    users = {}
    for role in ("risk_manager", "model_validator", "auditor", "viewer"):
        name = f"{role.split('_')[0]}_{RUN}"
        status, _, _ = api("POST", "/auth/users", admin, {"username": name, "password": password, "roles": [role]})
        check(f"create {role} user", status == 201)
        status, payload = login(name, password)
        check(f"login as {role}", status == 200)
        users[role] = payload["access_token"]
        users[role + "_name"] = name
    status, _, _ = api("POST", "/auth/users", users["viewer"], {"username": "x" + RUN, "password": password,
                                                                  "roles": ["admin"]})
    check("viewer cannot create users", status == 403)
    status, _, _ = api("POST", "/auth/users", admin, {"username": "weak" + RUN, "password": "short", "roles": ["viewer"]})
    check("weak password rejected", status == 422)

    print("access control")
    status, _, _ = api("GET", "/risk/risks", users["viewer"])
    check("viewer can read risks", status == 200)
    risk_body = {"title": "Vendor payment file outage", "category": "third_party",
                 "likelihood": 4, "impact": 5}
    status, _, _ = api("POST", "/risk/risks", users["viewer"], risk_body)
    check("viewer cannot create risk", status == 403)
    status, _, _ = api("POST", "/risk/risks", users["viewer"], risk_body, headers={"X-User-Roles": "admin",
                                                                                    "X-User-Name": "admin"})
    check("forged identity headers are ignored", status == 403)

    print("risk register")
    rm = users["risk_manager"]
    status, risk, _ = api("POST", "/risk/risks", rm, risk_body)
    check("risk manager creates risk", status == 201 and risk["inherent_score"] == 20)
    risk_id = risk["id"]
    codes = {g["code"] for g in risk["gaps"]}
    check("gaps flag missing control and owner", {"NO_CONTROL", "RISK_NO_OWNER"} <= codes, str(codes))
    status, _, _ = api("POST", "/risk/risks", rm, {"title": "x", "category": "nope", "likelihood": 9, "impact": 0})
    check("invalid risk rejected", status == 422)
    today = time.strftime("%Y-%m-%d")
    status, _, _ = api("POST", f"/risk/risks/{risk_id}/controls", rm, {
        "name": "Daily file reconciliation", "control_type": "detective", "owner": "ops",
        "effectiveness": "effective", "last_tested": today})
    check("add control", status == 201)
    status, risk, _ = api("GET", f"/risk/risks/{risk_id}", rm)
    check("residual score drops to 8.0", status == 200 and risk["residual_score"] == 8.0, str(risk))
    status, summary, _ = api("GET", "/risk/summary", users["viewer"])
    check("summary available", status == 200 and summary["open_risks"] >= 1)
    status, raw, hdrs = call("GET", API + "/risk/export/risks.csv", users["viewer"])
    check("csv export", status == 200 and b"id,title" in raw)
    status, _, _ = api("DELETE", f"/risk/risks/{risk_id}", rm)
    check("risk manager cannot delete", status == 403)
    status, _, _ = api("DELETE", f"/risk/risks/{risk_id}", admin)
    check("admin deletes risk", status == 204)

    print("AI model governance")
    mv = users["model_validator"]
    model_body = {"name": "Invoice triage classifier", "version": "1.2.0", "owner": "finance-ops",
                  "use_case": "Routes incoming invoices to the right approval queue",
                  "uses_pii": True, "autonomy_level": 2, "business_impact": 2, "external_facing": False}
    status, model, _ = api("POST", "/ai/models", rm, model_body)
    check("register model", status == 201 and model["tier"] == "medium", str(model))
    model_id = model["id"]
    status, _, _ = api("POST", f"/ai/models/{model_id}/approve", mv)
    check("approval blocked before validation", status == 409)
    rng = random.Random(7)
    baseline = [rng.gauss(0, 1) for _ in range(1500)]
    current = [rng.gauss(0, 1) for _ in range(1500)]
    status, result, _ = api("POST", f"/ai/models/{model_id}/validations", mv, {
        "baseline": baseline, "current": current,
        "groups": {"group_a": {"favourable": 62, "total": 100}, "group_b": {"favourable": 58, "total": 100}},
        "metric": {"name": "auroc", "value": 0.84, "threshold": 0.75}})
    check("validation passes", status == 201 and result["result"] == "pass", str(result))
    status, _, _ = api("POST", f"/ai/models/{model_id}/approve", rm)
    check("risk manager cannot approve", status == 403)
    status, approved, _ = api("POST", f"/ai/models/{model_id}/approve", mv)
    check("validator approves", status == 200 and approved["status"] == "approved", str(approved))

    status, own, _ = api("POST", "/ai/models", mv, {**model_body, "name": "Self registered model"})
    own_id = own["id"]
    api("POST", f"/ai/models/{own_id}/validations", mv, {"metric": {"name": "auroc", "value": 0.9, "threshold": 0.7}})
    status, _, _ = api("POST", f"/ai/models/{own_id}/approve", mv)
    check("maker cannot approve own model", status == 409)

    shifted = [rng.gauss(2, 1) for _ in range(1500)]
    status, bad, _ = api("POST", f"/ai/models/{own_id}/validations", mv, {"baseline": baseline, "current": shifted})
    check("drift is detected", status == 201 and bad["result"] == "fail", str(bad))

    print("audit trail")
    status, _, _ = api("GET", "/audit/events", rm)
    check("risk manager cannot read audit log", status == 403)
    time.sleep(1)
    status, events, _ = api("GET", "/audit/events?limit=200", users["auditor"])
    actions = {e["action"] for e in events} if status == 200 else set()
    check("audit events recorded", {"login_success", "risk_created", "model_approved", "access_denied"} <= actions,
          str(sorted(actions)))
    status, verdict, _ = api("GET", "/audit/verify", users["auditor"])
    check("audit chain verifies", status == 200 and verdict["valid"] is True and verdict["checked"] > 10, str(verdict))

    print("account lockout")
    victim = f"victim_{RUN}"
    api("POST", "/auth/users", admin, {"username": victim, "password": password, "roles": ["viewer"]})
    for _ in range(5):
        login(victim, "definitely-wrong-1")
    status, _ = login(victim, password)
    check("account locked after repeated failures", status == 401)
    status, _, _ = api("PATCH", f"/auth/users/{victim}", admin, {"unlock": True})
    check("admin unlocks account", status == 200)
    status, _ = login(victim, password)
    check("login works after unlock", status == 200)

    print()
    if failures:
        print(f"{len(failures)} check(s) failed")
        sys.exit(1)
    print("all checks passed")


if __name__ == "__main__":
    main()
