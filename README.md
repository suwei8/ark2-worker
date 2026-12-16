# snapshot collector

Periodically archives material snapshots and pushes diffs to a private evidence repo.

- `scripts/collect.py` — enumerator + differ + pusher
- `.github/workflows/collect.yml` — scheduled workflow

Secrets (repo settings): TARGET_API, AUTH_TOKEN, EVIDENCE_PUSH_TOKEN, CF_API_TOKEN
Vars: CF_EMAIL, CF_ACCOUNT_ID
