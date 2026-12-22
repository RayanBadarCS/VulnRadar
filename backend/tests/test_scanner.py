import pytest
import httpx

from app import scanner
from app.scanner import assess, validate_target, TargetError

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

def test_normalizes_browser_url_fragment():
    assert validate_target("http://127.0.0.1:8765/#contact", ["127.0.0.1"]) == "http://127.0.0.1:8765/"


@pytest.mark.parametrize("address", ["10.4.5.6", "127.0.0.1", "169.254.20.30"])
def test_hostname_resolving_to_non_global_address_requires_exact_allowlist(monkeypatch, address):
    monkeypatch.setattr(
        scanner.socket,
        "getaddrinfo",
        lambda host, port, type: [(2, 1, 6, "", (address, port))],
    )

    requests = []

    def handler(request):
        requests.append(request.url.host)
        return httpx.Response(404, text="not found", request=request)

    url = "http://lab-target.test:8765/"
    with pytest.raises(TargetError):
        assess(url, ["other.test"], transport=httpx.MockTransport(handler))
    assert requests == []

    result = assess(url, ["lab-target.test"], transport=httpx.MockTransport(handler))
    assert result["target"] == url
    assert len(requests) == 8
    assert set(requests) == {address}


def test_allowlisted_loopback_lab_is_scanned_through_pinned_address(monkeypatch):
    monkeypatch.setattr(
        scanner.socket,
        "getaddrinfo",
        lambda host, port, type: [(2, 1, 6, "", ("127.0.0.1", port))],
    )
    requests = []

    def handler(request):
        requests.append((request.url.host, request.headers.get("host")))
        return httpx.Response(404, text="not found", request=request)

    result = assess(
        "http://127.0.0.1:8765/",
        allowed_hosts=["127.0.0.1"],
        transport=httpx.MockTransport(handler),
    )

    assert result["target"] == "http://127.0.0.1:8765/"
    assert len(requests) == 8
    assert {host for host, _ in requests} == {"127.0.0.1"}
    assert {host_header for _, host_header in requests} == {"127.0.0.1:8765"}


def test_hostname_connection_is_pinned_to_the_address_checked_at_validation(monkeypatch):
    lookups = []

    def rebinding_lookup(host, port, type):
        lookups.append((host, port))
        ip = "93.184.216.34" if len(lookups) == 1 else "127.0.0.1"
        return [(2, 1, 6, "", (ip, port))]

    monkeypatch.setattr(scanner.socket, "getaddrinfo", rebinding_lookup)
    requests = []

    def handler(request):
        requests.append((request.url.host, request.headers.get("host")))
        return httpx.Response(404, text="not found", request=request)

    result = assess("http://rebind.test:8765/", transport=httpx.MockTransport(handler))

    assert len(lookups) == 1
    assert result["target"] == "http://rebind.test:8765/"
    assert len(requests) == 8
    assert {host for host, _ in requests} == {"93.184.216.34"}
    assert {host_header for _, host_header in requests} == {"rebind.test:8765"}


def test_https_hostname_preserves_sni_while_connection_uses_pinned_ip(monkeypatch):
    monkeypatch.setattr(
        scanner.socket,
        "getaddrinfo",
        lambda host, port, type: [(2, 1, 6, "", ("93.184.216.34", port))],
    )
    requests = []

    def handler(request):
        requests.append((request.url.host, request.headers.get("host"), request.extensions.get("sni_hostname")))
        return httpx.Response(404, text="not found", request=request)

    result = assess("https://rebind.test/", transport=httpx.MockTransport(handler))

    assert result["target"] == "https://rebind.test/"
    assert len(requests) == 8
    assert {host for host, _, _ in requests} == {"93.184.216.34"}
    assert {host_header for _, host_header, _ in requests} == {"rebind.test"}
    assert {sni for _, _, sni in requests} == {"rebind.test"}

