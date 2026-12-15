# APIContractAudit

Offline OpenAPI 3.0/3.1 contract security and authorization review. APIContractAudit analyzes local JSON documents only. It does not call API endpoints, resolve remote references, authenticate, fuzz, or execute operations.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install .
api-contract-audit --input openapi.json
api-contract-audit --input openapi.json --document-ref payments-api --out api-audit.json
```

The input must be an OpenAPI 3.0.x or 3.1.x JSON document.

## Checks

- Effective global and operation-level security requirements, including explicit per-operation anonymous overrides.
- Missing authentication declarations and empty security alternatives.
- References to undefined security schemes.
- API keys placed in query parameters.
- HTTP Basic security schemes where all effective server declarations are cleartext HTTP.
- OAuth2 requirements that reference undeclared scopes.
- OAuth implicit flow declarations.
- Root, path-level and operation-level HTTP server URLs.
- Duplicate operationId values.
- Invalid OpenAPI document shape and malformed server/security declarations.

Findings contain stable rule IDs, path/method location, severity, confidence, evidence description and remediation guidance. The analyzer does not convert a missing declaration into proof that a deployed endpoint is exploitable.

## Interpretation and limitations

- An absent security requirement means the OpenAPI contract does not declare authentication for that operation. It does not prove that a deployed gateway is unauthenticated.
- A security requirement means the document declares a scheme; APIContractAudit cannot verify runtime enforcement or identity-provider configuration.
- Query API keys may be intentional in legacy interfaces, but URLs can be retained in logs and intermediaries.
- Absolute HTTP server URLs are reported as cleartext transport. Relative server URLs inherit deployment origin and are not guessed.
- Remote and local JSON references are not dereferenced. Security requirements hidden behind unresolved references may not be evaluated.
- YAML documents are not supported in this MVP.
- No HTTP requests, endpoint discovery, authentication attempts, fuzzing, or target modification take place.
- JSON input is bounded to 10 MB; duplicate keys, invalid UTF-8 and non-standard numeric constants are rejected.

## Development

```bash
python -m pip install -e . pytest
pytest -q
```

CI covers Python 3.11–3.13. This is an MVP, not a production-readiness or security-effectiveness claim.
