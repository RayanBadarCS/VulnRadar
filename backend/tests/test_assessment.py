import httpx
import pytest

from app.scanner import assess


BASE = "http://127.0.0.1:8765/"


def run_assessment(responses, base=BASE):
    seen = []

    def handler(request):
        seen.append(request.url.path)
        status, headers, body = responses.get(request.url.path, (404, {}, "not found"))
        return httpx.Response(status, headers=headers, content=body, request=request)

    result = assess(base, ["127.0.0.1"], transport=httpx.MockTransport(handler))
    return result, seen


def test_assessment_checks_headers_cookies_and_sends_fixed_request_budget():
    result, seen = run_assessment({
        "/": (200, {"Set-Cookie": "session=abc; Path=/"}, "<html>demo</html>"),
        "/robots.txt": (200, {"Content-Type": "text/plain"}, "User-agent: *"),
    })
    ids = {x["check_id"] for x in result["findings"]}
    assert "HDR-CSP" in ids
    assert "HDR-NOSNIFF" in ids
    assert "COOKIE-SECURE" in ids
    assert "COOKIE-HTTPONLY" in ids
    assert "COOKIE-SAMESITE" in ids
    assert "INFO-PUBLIC-FILE" in ids
    csp = next(x for x in result["findings"] if x["check_id"] == "HDR-CSP")
    assert csp["affected_component"] == "HTTP response header: Content-Security-Policy"
    assert "injection flaw" in csp["potential_impact"]
    assert result["requests_made"] == 8
    assert len(seen) == 8
    assert all(path.startswith("/") for path in seen)


def test_assessment_does_not_report_present_baseline_headers():
    headers = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Strict-Transport-Security": "max-age=31536000",
        "Set-Cookie": "session=abc; Secure; HttpOnly; SameSite=Lax",
    }
    result, _ = run_assessment({"/": (200, headers, "<html>safe</html>")})
    ids = {x["check_id"] for x in result["findings"]}
    assert not any(cid.startswith("HDR-") or cid.startswith("COOKIE-") for cid in ids)


@pytest.mark.parametrize(
    ("path", "body", "expected"),
    [
        ("/.env", "API_KEY=synthetic-demo-secret", "EXP-ENV"),
        ("/.git/HEAD", "ref: refs/heads/main\n", "EXP-GIT"),
        ("/server-status", "Apache Server Status scoreboard", "EXP-STATUS"),
        ("/phpinfo.php", "phpinfo() configuration output", "EXP-PHPINFO"),
        ("/backup.zip", b"PK\x03\x04synthetic archive", "EXP-BACKUP"),
    ],
)
def test_confirmed_exposure_markers_create_findings(path, body, expected):
    result, _ = run_assessment({path: (200, {}, body)})
    assert expected in {x["check_id"] for x in result["findings"]}


def test_generic_success_response_is_only_a_low_confidence_review_note():
    result, _ = run_assessment({"/.env": (200, {"Content-Type": "text/html"}, "Welcome to the site")})
    item = next(x for x in result["findings"] if x["url"].endswith("/.env"))
    assert item["check_id"] == "REVIEW-PATH"
    assert item["confidence"] == "LOW"
    assert item["severity"] == "INFO"


def test_environment_marker_in_unrelated_html_is_not_confirmed_exposure():
    result, _ = run_assessment({"/.env": (200, {"Content-Type": "text/html"}, "Welcome API_KEY help page")})
    ids = {x["check_id"] for x in result["findings"]}
    assert "EXP-ENV" not in ids
    assert "REVIEW-PATH" in ids


def test_https_page_reports_literal_http_resources():
    result, _ = run_assessment({"/": (200, {}, '<img src="http://127.0.0.1:8765/logo.png">')}, "https://127.0.0.1/")
    assert "WEB-MIXED-CONTENT" in {x["check_id"] for x in result["findings"]}


def test_large_probe_is_bounded_and_not_misclassified_as_confirmed_exposure():
    result, _ = run_assessment({"/.env": (200, {"Content-Type": "text/plain"}, b"x" * 20_000 + b"\nAPI_KEY=late-marker")})
    ids = {x["check_id"] for x in result["findings"]}
    assert "EXP-ENV" not in ids
    review = next(x for x in result["findings"] if x["check_id"] == "REVIEW-PATH")
    assert "truncated at safety limit" in review["evidence"]


def test_non_success_root_does_not_report_missing_response_headers():
    result, _ = run_assessment({"/": (503, {}, "temporarily unavailable")})
    assert not any(x["check_id"].startswith("HDR-") for x in result["findings"])
