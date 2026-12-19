# Contributing to VulnRadar

1. Create a feature branch from `main`.
2. Keep scanner changes read-only, bounded, and restricted to authorized test environments.
3. Add or update focused tests when behavior changes.
4. Run `python -m pytest -q` from `backend` and `npm ci && npm run build` from `frontend`.
5. Open a pull request. GitHub Actions runs backend tests and the frontend production build.

Never commit `.env` files, local scan databases, logs, or credentials.
