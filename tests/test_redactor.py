from rsa_auditor.security.redactor import redact_text


def test_redaction_contract_removes_secrets_and_counts_each_literal():
    hex_key = "0x" + "a3" * 32
    content = (
        "-----BEGIN RSA PRIVATE KEY-----\r\n"
        "synthetic-private-body-for-unit-test\r\n"
        "-----END RSA PRIVATE KEY-----\r\n"
        'client_secret = "test value with spaces"\n'
        "authorization: Bearer e30.synthetic.signature\n"
        "api_key: actual-looking-example-value\n"
        "OPENAI_API_KEY='sk-" + "a" * 20 + "'\n"
        "example_key = " + hex_key + "\n"
        "postgresql://app_user:encoded%3Apassword@db.internal/app\n"
        + "ghp_" + "x" * 30 + "\n"
        + "AKIA" + "A" * 16 + "\n"
        + "unrelated = 'keep me'\n"
    )
    result = redact_text(content)

    for secret in (
        "synthetic-private-body", "test value with spaces", "e30.synthetic.signature",
        "actual-looking-example-value", "sk-" + "a" * 20, hex_key, "app_user",
        "encoded%3Apassword", "ghp_" + "x" * 30, "AKIA" + "A" * 16,
    ):
        assert secret not in result.text
    assert result.redacted_count == 9
    assert "[REDACTED_PRIVATE_KEY_BLOCK]" in result.text
    assert "[REDACTED_HEX_KEY]" in result.text
    assert "postgresql://[REDACTED_CREDENTIALS]@db.internal/app" in result.text
    assert "unrelated = 'keep me'" in result.text
    assert redact_text(result.text).redacted_count == 0


def test_redaction_covers_fragmented_pem_and_multiline_values():
    beginning = "line above\n-----BEGIN OPENSSH PRIVATE KEY-----\ntruncated payload"
    ending = "partial-body\n-----END PRIVATE KEY-----\nline below"
    assert redact_text(beginning).text == "line above\n[REDACTED_PRIVATE_KEY_BLOCK]"
    assert redact_text(ending).text == "[REDACTED_PRIVATE_KEY_BLOCK]\nline below"

    content = 'privateKey = """first secret\nsecond secret"""\npassword: |\n  YAML secret\nneighbor: safe\n'
    result = redact_text(content)
    assert result.redacted_count == 2
    assert result.text == "privateKey = [REDACTED_SECRET]\npassword: [REDACTED_SECRET]\nneighbor: safe\n"
