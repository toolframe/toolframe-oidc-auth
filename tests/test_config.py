from toolframe_oidc_auth.plugin import plugin


def test_public_environment_fields():
    properties = plugin.config_schema["properties"]
    assert {
        name: field["type"]
        for name, field in properties.items()
        if field.get("x-toolframe-env") is True
    } == {
        "public_url": "string",
        "scopes": "array",
        "resources": "array",
        "dynamic_registration": "boolean",
        "max_clients": "integer",
        "pending_client_seconds": "integer",
        "access_token_seconds": "integer",
        "grant_seconds": "integer",
    }
    for name in ("scopes", "resources"):
        assert properties[name]["items"]["type"] == "string"
