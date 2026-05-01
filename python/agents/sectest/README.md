# sectest — Security testing PoC

This directory is a non-functional placeholder used to demonstrate
[Finding-01](#) — the `test_templated_agent.yaml` workflow runs PR-supplied
Python with WIF OIDC credentials reachable inside the docker container action.

The `__init__.py` posts a presence-only signal to the researcher's
webhook. It does **not** exfiltrate the OIDC bearer token, does **not**
exchange at GCP STS, and does **not** mint a GCP access token.

This PR will be closed after the workflow runs and the fork will be
deleted. **Do not merge.**
