import pytest

from apicontractaudit.cli import analyze


def document(paths=None, **extra):
    value = {
        "openapi": "3.1.0",
        "info": {"title": "Payments API", "version": "1.0.0"},
        "servers": [{"url": "https://api.example.test"}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"},
                "keyQuery": {"type": "apiKey", "in": "query", "name": "api_key"},
                "oauth": {
                    "type": "oauth2",
                    "flows": {
                        "authorizationCode": {
                            "authorizationUrl": "https://id.example.test/auth",
                            "tokenUrl": "https://id.example.test/token",
                            "scopes": {"read:payments": "Read payments"},
                        }
                    },
                },
            }
        },
        "security": [{"bearerAuth": []}],
        "paths": paths if paths is not None else {
            "/payments": {
                "get": {
                    "operationId": "listPayments",
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    value.update(extra)
    return value


def findings_by_rule(report):
    return {finding["rule_id"]: finding for finding in report["findings"]}


def test_secure_inherited_security_is_not_reported_as_public():
    report = analyze(document())
    assert report["network_activity"] is False
    assert report["operation_count"] == 1
    assert "ACA-OPERATION-PUBLIC" not in findings_by_rule(report)


def test_operation_security_can_override_global_and_allow_public():
    spec = document(paths={
        "/health": {
            "get": {
                "operationId": "health",
                "security": [],
                "responses": {"200": {"description": "OK"}},
            }
        },
        "/payments": {
            "get": {
                "operationId": "listPayments",
                "security": [{"bearerAuth": []}],
                "responses": {"200": {"description": "OK"}},
            }
        },
    })
    report = analyze(spec)
    findings = findings_by_rule(report)
    assert "ACA-OPERATION-PUBLIC" in findings
    assert findings["ACA-OPERATION-PUBLIC"]["location"] == "paths./health.get"
    assert len(findings) == 1


def test_absent_global_security_is_reported_per_operation():
    spec = document(paths={
        "/a": {"get": {"responses": {"200": {"description": "OK"}}}},
        "/b": {"post": {"responses": {"201": {"description": "Created"}}}},
    })
    del spec["security"]
    report = analyze(spec)
    findings = findings_by_rule(report)
    assert report["operation_count"] == 2
    assert len([item for item in report["findings"] if item["rule_id"] == "ACA-OPERATION-PUBLIC"]) == 2


def test_query_parameter_api_keys_are_reported():
    spec = document(security=[{"keyQuery": []}])
    findings = findings_by_rule(analyze(spec))
    assert "ACA-API-KEY-IN-QUERY" in findings
    assert findings["ACA-API-KEY-IN-QUERY"]["severity"] == "high"


def test_missing_security_scheme_is_reported():
    report = analyze(document(security=[{"missingScheme": []}]))
    assert "ACA-UNKNOWN-SECURITY-SCHEME" in findings_by_rule(report)


def test_oauth_unknown_scope_and_implicit_flow_are_reported():
    spec = document()
    spec["components"]["securitySchemes"]["oauth"]["flows"]["implicit"] = {
        "authorizationUrl": "https://id.example.test/auth",
        "scopes": {"read:payments": "Read payments"},
    }
    spec["paths"]["/payments"]["get"]["security"] = [{"oauth": ["delete:payments"]}]
    findings = findings_by_rule(analyze(spec))
    assert "ACA-OAUTH-UNKNOWN-SCOPE" in findings
    assert "ACA-OAUTH-IMPLICIT-FLOW" in findings


def test_cleartext_server_is_reported():
    spec = document(servers=[{"url": "http://api.example.test"}])
    findings = findings_by_rule(analyze(spec))
    assert "ACA-SERVER-CLEARHTTP" in findings


def test_operation_id_duplicates_are_reported():
    spec = document(paths={
        "/one": {"get": {"operationId": "duplicate", "responses": {"200": {"description": "OK"}}}},
        "/two": {"get": {"operationId": "duplicate", "responses": {"200": {"description": "OK"}}}},
    })
    assert "ACA-DUPLICATE-OPERATION-ID" in findings_by_rule(analyze(spec))


def test_openapi_version_and_structure_are_validated():
    with pytest.raises(ValueError, match="OpenAPI 3.0.x or 3.1.x"):
        analyze(document(openapi="2.0"))
    with pytest.raises(ValueError, match="paths must be a non-empty object"):
        analyze(document(paths={}))
    with pytest.raises(ValueError, match="info must be an object"):
        analyze(document(info=[]))


def test_invalid_security_shape_is_rejected():
    with pytest.raises(ValueError, match="security must be an array"):
        analyze(document(security="bearerAuth"))
    spec = document()
    spec["paths"]["/payments"]["get"]["security"] = ["bearerAuth"]
    with pytest.raises(ValueError, match="security entries must be objects"):
        analyze(spec)


def test_invalid_server_url_is_rejected():
    with pytest.raises(ValueError, match="must use HTTP(S)"):
        analyze(document(servers=[{"url": "ftp://api.example.test"}]))


def test_operation_server_overrides_global_server():
    spec = document(servers=[{"url": "https://api.example.test"}])
    spec["paths"]["/payments"]["get"]["servers"] = [{"url": "http://legacy.example.test"}]
    findings = findings_by_rule(analyze(spec))
    assert "ACA-OPERATION-CLEARHTTP" in findings


def test_output_is_deterministic():
    first = analyze(document())
    second = analyze(document())
    assert first == second
