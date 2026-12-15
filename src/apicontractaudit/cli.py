from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_BYTES = 10_000_000
MAX_OPERATIONS = 20_000
MAX_FINDINGS = 50_000
HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
ALLOWED_OPENAPI_PREFIXES = ("3.0.", "3.1.")


def reject_json_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON numeric constant: {token}")


def load(path: str | Path) -> dict[str, Any]:
    raw = Path(path).read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError(f"{path}: exceeds 10 MB")

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    value = json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=pairs,
        parse_constant=reject_json_constant,
    )
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected JSON object")
    return value


def _text(value: Any, field: str, limit: int = 4096) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{field} must be non-empty text of at most {limit} characters")
    return value.strip()


def _stable_id(document_ref: str, location: str, rule_id: str) -> str:
    material = document_ref + "|" + location + "|" + rule_id
    return "aca:" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def _finding(document_ref: str, location: str, rule_id: str, severity: str, title: str, description: str, remediation: str) -> dict[str, Any]:
    return {
        "finding_id": _stable_id(document_ref, location, rule_id),
        "rule_id": rule_id,
        "target": f"{document_ref}#{location}",
        "location": location,
        "title": title,
        "category": "openapi_security_contract",
        "severity": severity,
        "confidence": "high",
        "status": "observed",
        "description": description,
        "remediation": remediation,
    }


def _validate_server(server: Any, location: str) -> tuple[str, str] | None:
    if not isinstance(server, dict):
        raise ValueError(f"{location} must be a server object")
    url = _text(server.get("url"), f"{location}.url", 4096)
    parsed = urlsplit(url)
    if parsed.scheme:
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"{location}.url must use HTTP(S) when absolute")
        return url, parsed.scheme.lower()
    # OpenAPI relative server URLs inherit the API origin; do not guess the transport.
    if url.startswith("//"):
        raise ValueError(f"{location}.url must not be a scheme-relative URL")
    return url, "relative"


def _server_list(value: Any, location: str) -> list[tuple[str, str]]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 500:
        raise ValueError(f"{location} must be an array of at most 500 server objects")
    seen = set()
    result = []
    for index, server in enumerate(value):
        parsed = _validate_server(server, f"{location}[{index}]")
        if parsed[0] in seen:
            continue
        seen.add(parsed[0])
        result.append(parsed)
    return result


def _oauth_scopes(scheme: dict[str, Any]) -> set[str]:
    scopes: set[str] = set()
    flows = scheme.get("flows")
    if not isinstance(flows, dict):
        return scopes
    for flow_name, flow in flows.items():
        if flow_name not in {"implicit", "password", "clientCredentials", "authorizationCode"}:
            continue
        if not isinstance(flow, dict):
            continue
        raw_scopes = flow.get("scopes", {})
        if isinstance(raw_scopes, dict):
            scopes.update(key for key in raw_scopes if isinstance(key, str))
    return scopes


def analyze(document: dict[str, Any], document_ref: str = "openapi-document") -> dict[str, Any]:
    if not isinstance(document, dict):
        raise ValueError("OpenAPI document must be a JSON object")
    document_ref = _text(document_ref, "document_ref", 2048)
    version = document.get("openapi")
    if not isinstance(version, str) or not version.startswith(ALLOWED_OPENAPI_PREFIXES):
        raise ValueError("openapi must declare an OpenAPI 3.0.x or 3.1.x version")
    info = document.get("info")
    if not isinstance(info, dict):
        raise ValueError("info must be an object")
    _text(info.get("title"), "info.title")
    if not isinstance(info.get("version"), str) or not info["version"].strip():
        raise ValueError("info.version must be non-empty text")

    paths = document.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise ValueError("paths must be a non-empty object")
    if len(paths) > MAX_OPERATIONS:
        raise ValueError(f"paths exceeds {MAX_OPERATIONS} path entries")

    components = document.get("components", {})
    if not isinstance(components, dict):
        raise ValueError("components must be an object")
    security_schemes = components.get("securitySchemes", {})
    if not isinstance(security_schemes, dict):
        raise ValueError("components.securitySchemes must be an object")

    global_security_present = "security" in document
    global_security = document.get("security")
    if global_security_present and not isinstance(global_security, list):
        raise ValueError("security must be an array when supplied")

    root_servers = _server_list(document.get("servers"), "servers")
    findings: list[dict[str, Any]] = []
    operation_ids: dict[str, str] = {}
    operation_count = 0
    insecure_server_locations: set[str] = set()

    def add(location: str, rule: str, severity: str, title: str, description: str, remediation: str) -> None:
        findings.append(_finding(document_ref, location, rule, severity, title, description, remediation))
        if len(findings) > MAX_FINDINGS:
            raise ValueError(f"analysis exceeds {MAX_FINDINGS} findings")

    if not root_servers:
        # OpenAPI's default server is relative to the document location; transport is unknown.
        pass
    for server_url, scheme in root_servers:
        if scheme == "http":
            insecure_server_locations.add("servers")
            add(
                "servers", "ACA-SERVER-CLEARHTTP", "high",
                "OpenAPI server uses cleartext HTTP",
                f"The declared server URL uses HTTP: {server_url}.",
                "Use HTTPS for environments carrying credentials, tokens or sensitive API data.",
            )

    for path, path_item in paths.items():
        if not isinstance(path, str) or not path.startswith("/") or len(path) > 2048:
            raise ValueError(f"paths contains an invalid path key: {path!r}")
        if not isinstance(path_item, dict):
            raise ValueError(f"paths[{path!r}] must be an object")
        path_servers = _server_list(path_item.get("servers"), f"paths[{path!r}].servers")
        for server_url, scheme in path_servers:
            if scheme == "http":
                location = f"paths.{path}.servers"
                insecure_server_locations.add(location)
                add(
                    location, "ACA-SERVER-CLEARHTTP", "high",
                    "Path-level OpenAPI server uses cleartext HTTP",
                    f"The path-level server URL uses HTTP: {server_url}.",
                    "Use HTTPS for environments carrying credentials, tokens or sensitive API data.",
                )

        for method, operation in path_item.items():
            if not isinstance(method, str) or method.lower() not in HTTP_METHODS:
                continue
            if not isinstance(operation, dict):
                raise ValueError(f"paths[{path!r}].{method} must be an object")
            operation_count += 1
            if operation_count > MAX_OPERATIONS:
                raise ValueError(f"document exceeds {MAX_OPERATIONS} operations")
            method = method.lower()
            location = f"paths.{path}.{method}"

            operation_id = operation.get("operationId")
            if operation_id is not None:
                op_id = _text(operation_id, f"{location}.operationId", 256)
                previous = operation_ids.get(op_id)
                if previous is not None:
                    add(
                        location, "ACA-DUPLICATE-OPERATION-ID", "medium",
                        "OpenAPI operationId is duplicated",
                        f"operationId {op_id!r} is also used at {previous}.",
                        "Assign unique operationId values to every operation.",
                    )
                else:
                    operation_ids[op_id] = location

            operation_servers = _server_list(operation.get("servers"), f"{location}.servers")
            selected_servers = operation_servers or path_servers or root_servers
            for server_url, scheme in selected_servers:
                if scheme == "http":
                    add(
                        location, "ACA-OPERATION-CLEARHTTP", "high",
                        "Operation is served over cleartext HTTP",
                        f"The effective server list includes an HTTP URL: {server_url}.",
                        "Use HTTPS and ensure the gateway does not downgrade requests.",
                    )

            if "security" in operation:
                security = operation.get("security")
                if not isinstance(security, list):
                    raise ValueError(f"{location}.security must be an array")
            elif global_security_present:
                security = global_security
            else:
                security = None

            if security is None or security == [] or any(item == {} for item in security if isinstance(item, dict)):
                description = (
                    "No security requirement is declared globally or for this operation."
                    if security is None
                    else "The effective security requirement explicitly allows anonymous access."
                )
                add(
                    location, "ACA-OPERATION-PUBLIC", "high",
                    "Operation has no effective authentication requirement",
                    description,
                    "Declare an appropriate security requirement globally or for this operation; public operations should be explicitly documented and reviewed.",
                )
                continue

            if any(not isinstance(requirement, dict) for requirement in security):
                raise ValueError(f"{location}.security entries must be objects")
            for req_index, requirement in enumerate(security):
                for scheme_name, requested_scopes in requirement.items():
                    scheme = security_schemes.get(scheme_name)
                    if not isinstance(scheme, dict):
                        add(
                            location, "ACA-UNKNOWN-SECURITY-SCHEME", "high",
                            "Security requirement references an undefined scheme",
                            f"Security requirement references {scheme_name!r}, which is absent from components.securitySchemes.",
                            "Define the referenced security scheme or correct the operation's security requirement.",
                        )
                        continue
                    scheme_type = scheme.get("type")
                    if scheme_type == "apiKey" and scheme.get("in") == "query":
                        add(
                            location, "ACA-API-KEY-IN-QUERY", "high",
                            "API key is configured in the query string",
                            f"Security scheme {scheme_name!r} places credentials in a URL query parameter, where they may be retained in logs and intermediaries.",
                            "Prefer an authorization header or another credential transport supported by the API gateway.",
                        )
                    if scheme_type == "http" and str(scheme.get("scheme", "")).lower() == "basic":
                        effective = operation_servers or path_servers or root_servers
                        if effective and all(server_scheme != "https" for _, server_scheme in effective):
                            add(
                                location, "ACA-BASIC-NON-HTTPS", "high",
                                "HTTP Basic authentication lacks an HTTPS server declaration",
                                f"Security scheme {scheme_name!r} uses HTTP Basic while the effective server list has no HTTPS URL.",
                                "Use HTTPS for Basic authentication and ensure transport encryption is enforced at the deployment boundary.",
                            )
                    if scheme_type == "oauth2":
                        declared_scopes = _oauth_scopes(scheme)
                        if not isinstance(requested_scopes, list) or any(
                            not isinstance(scope, str) or not scope for scope in requested_scopes
                        ):
                            raise ValueError(f"{location}.security[{req_index}].{scheme_name} must contain scope strings")
                        unknown_scopes = sorted(set(requested_scopes) - declared_scopes)
                        if unknown_scopes:
                            add(
                                location, "ACA-OAUTH-UNKNOWN-SCOPE", "medium",
                                "OAuth security requirement references undeclared scopes",
                                f"Security scheme {scheme_name!r} does not declare: {', '.join(unknown_scopes)}.",
                                "Define the scope in an OAuth flow or remove the invalid requirement.",
                            )
                        flows = scheme.get("flows", {})
                        if isinstance(flows, dict) and "implicit" in flows:
                            add(
                                location, "ACA-OAUTH-IMPLICIT-FLOW", "high",
                                "OAuth implicit flow is configured",
                                f"Security scheme {scheme_name!r} includes the OAuth implicit flow.",
                                "Prefer Authorization Code with PKCE for user-agent clients; review the OAuth deployment threat model.",
                            )
                    if scheme_type == "apiKey" and scheme.get("in") not in {"header", "query", "cookie"}:
                        add(
                            location, "ACA-APIKEY-LOCATION-INVALID", "high",
                            "API key security scheme has an invalid location",
                            f"Security scheme {scheme_name!r} has an unsupported API key location.",
                            "Use header, query or cookie as specified by the OpenAPI security scheme contract.",
                        )

    findings.sort(key=lambda item: (item["target"], item["rule_id"], item["finding_id"]))
    return {
        "schema_version": "1.0",
        "mode": "offline_openapi_security_audit",
        "network_activity": False,
        "openapi_version": version,
        "document_ref": document_ref,
        "operation_count": operation_count,
        "findings": findings,
        "summary": {
            "findings": len(findings),
            "high": sum(item["severity"] == "high" for item in findings),
            "medium": sum(item["severity"] == "medium" for item in findings),
            "low": sum(item["severity"] == "low" for item in findings),
        },
        "limitations": [
            "The document is parsed as JSON only; YAML input is not supported.",
            "No HTTP requests, authentication attempts, endpoint enumeration, fuzzing or live validation are performed.",
            "Remote and local JSON references are not dereferenced; security requirements hidden behind unresolved references may not be evaluated.",
            "An OpenAPI security declaration is a contract statement, not proof that the deployed gateway enforces it.",
            "Server URL analysis cannot determine reverse-proxy transport guarantees or environment-specific server substitutions.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="OpenAPI 3.0/3.1 JSON document")
    parser.add_argument("--document-ref", default="openapi-document")
    parser.add_argument("--out")
    args = parser.parse_args()
    try:
        report = analyze(load(args.input), args.document_ref)
        if args.out:
            if Path(args.out).resolve() == Path(args.input).resolve():
                raise ValueError("--out must not overwrite the input file")
            Path(args.out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        else:
            print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"api-contract-audit: refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
