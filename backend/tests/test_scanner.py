import pytest
from app.scanner import validate_target, TargetError

def test_rejects_non_http_scheme():
    with pytest.raises(TargetError):
        validate_target("file:///etc/passwd")

def test_requires_scheme():
    with pytest.raises(TargetError):
        validate_target("example.com")

def test_rejects_malformed_port():
    with pytest.raises(TargetError):
        validate_target("http://127.0.0.1:not-a-port", ["127.0.0.1"])

def test_private_ip_requires_allowlist():
    with pytest.raises(TargetError):
        validate_target("http://127.0.0.1")

def test_private_ip_explicit_allowlist():
    assert validate_target("http://127.0.0.1", ["127.0.0.1"]) == "http://127.0.0.1"

