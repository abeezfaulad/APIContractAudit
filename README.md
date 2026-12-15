# APIContractAudit

Offline OpenAPI contract security and authorization review.

APIContractAudit statically analyzes local OpenAPI 3.0/3.1 documents. It does not make HTTP requests, resolve remote references, authenticate, fuzz endpoints, or invoke operations.

Initial scope:
- Strict bounded JSON parsing.
- OpenAPI version and structural consistency checks.
- Server transport, global/operation security, security-scheme and OAuth scope checks.
- Stable operation-level findings with evidence and limitations.
- CI on supported Python versions.

Not production-ready.