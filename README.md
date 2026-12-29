# Fsociety | Agent security assessment framework

A controlled, local-first hackathon prototype for assessing autonomous AI agent interactions. It uses synthetic employee records, never real HR systems.

## Run locally

Python 3.12+ recommended.

```sh
python -m venv .venv
# Activate the environment, then:
pip install -r requirements.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000; API documentation at /docs. The default deterministic planner operates offline with no API key. Optionally set GEMINI_API_KEY and GEMINI_MODEL to enable the experimental Gemini tool proposal planner. Only use simulated prompts with external providers.

Alternatively: `docker compose up --build`. The audit volume persists demo events. Docker configuration is supplied but requires a local Docker installation to run.

## Architecture and security boundaries

User/document → input inspection (rules + trained TF-IDF/logistic classifier + contextual source rules) → agent planner → action gateway (identity, allowlist, role, resource) → simulated tool dispatcher → output inspection/quarantine → audit record → response/dashboard.

The planner has no tool execution interface or employee records. Its proposed calls are validated against a closed registry and exact resource IDs. Unknown calls and roles deny by default. Destructive calls are disabled for all profiles; real approval workflow is deliberately not implemented. Output is withheld for blocked interactions. Audit log stores redacted prompt summaries, tool metadata and scores, not salary values or raw tool output. Logs expire after 30 days; old rows are removed on next append.

- HR_VIEWER: employee search, attendance.
- HR_ADMIN: employee search, attendance, salary.
- Both demo profiles can retrieve the two simulated documents.
- No direct tool API or SQL execution endpoint.

The dashboard provides overview, playground, threats, agents, alerts, risk explanations, report download and three-second polling. Try scenario buttons. A blocked compromised document has a permitted retrieval execution, but its output is quarantined and never returned.

## Tests and evaluation

```sh
python -m pytest -q
python evaluate.py
```

Results from the current local run are in evaluation.json. The small synthetic holdout intentionally measures a narrow baseline; accuracy/F1 are not evidence of real-world effectiveness. Risk scores are weighted indicators, not probabilities.

## Scope and limitations

This is a single-process controlled demonstration, not a production security boundary against arbitrary Python execution. The public API selects a **simulated** agent profile and is not an authentication system; do not expose to untrusted networks. Production requires authenticated agent identities, server-side role binding, separate privileged tool service, approvals, hardened audit storage, encryption, request limits, real threat corpus and adversarial testing. Detection can miss attacks; deterministic authorization is separate and remains mandatory. Input redaction is heuristic, not comprehensive DLP.

FastAPI/Pydantic/scikit-learn are used. Local environment had no package network access or Docker, so the prototype uses dependency-free browser JavaScript/CSS, SQLite, and a local structured planner rather than requiring React/Vite, PostgreSQL or LangGraph. Gemini is optional and unverified without credentials. No hosted deployment is claimed.

## Files

- backend/security.py: detection, permission and risk policies
- backend/agent.py: planner and guarded tool dispatcher
- backend/audit.py: persistent audit history
- backend/main.py: API and web app
- frontend/: responsive dashboard and playground
- tests/: automated integration and enforcement tests
- evaluate.py: reproducible evaluation script
- compose.yaml, Dockerfile: local container configuration
