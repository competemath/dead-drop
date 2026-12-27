# `competemath/dead-drop`

Data-only declarative intake configuration and run ledger for **Tengoku**.

## Security Boundary

- **Zero CI secrets / zero publish tokens:** This repository holds **no** secrets, deploy keys, or cross-repository write tokens. It cannot trigger builds, push code, or bypass any gate on its own.
- **Registered sources only:** `competemath/emissary-archangel`'s daily `cannon-poll.yml` reads `intake.json` as untrusted data and independently re-verifies every selected source against the signed `sources.json` registries in both `competemath/tengoku` and `competemath/emissary-archangel`.
- **5-Channel Unanimous Anti-Refire Gate:** Even when `global.paused` is `false` and a source has `"enabled": true`, `cannon-poll.yml` fires **only** if all 5 independent veto channels vote `GO` (not already in `tengoku`, no open PR, no active runner / budget cap exceeded, no terminal failure for the same `(source, commit, config_hash, retry_nonce)` in `ledger/<key>.json`, and valid registration + hard server-side caps).

## Layout

- `intake.json` — Declarative source selection and per-source build/export options.
- `schema/intake.schema.json` — Strict JSON Schema enforced by `.github/workflows/validate-config.yml`.
- `updates.json` *(optional)* — Read-only OSINT telemetry catalog of currently registered Tengoku sources with significant, criteria-compliant upstream upgrades (consumed by `competemath.com/tengoku`'s restricted maintainer UI; cannot trigger builds on its own).
- `schema/updates.schema.json` — Strict JSON Schema for `updates.json`.
- `ledger/<key>.json` — Per-source execution ledger (`last_commit`, `config_hash`, `retry_nonce`, `status`, `run_url`, `pr_urls`, `failure_reason`, `updated_at`).
- `scripts/validate_intake.py` — Pure-stdlib schema, cap, updates-catalog, and maintainer-policy validator.
