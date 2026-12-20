from fastapi.testclient import TestClient
from app import main


def sample_result():
    return {
        "target": "https://example.test/",
        "final_url": "https://example.test/",
        "status_code": 200,
        "elapsed_ms": 10,
        "requests_made": 8,
        "findings": [{
            "check_id": "HDR-CSP", "title": "Missing CSP", "severity": "MEDIUM",
            "confidence": "HIGH", "url": "https://example.test/",
            "affected_component": "HTTP response header: Content-Security-Policy",
            "potential_impact": "A missing policy reduces browser defense in depth.",
            "evidence": "Content-Security-Policy absent", "remediation": "Add CSP.",
            "reference": "Nuclei-inspired response check",
        }],
        "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 1, "LOW": 0, "INFO": 0},
        "summary": {"total": 1, "risk_score": 10},
    }


def test_invalid_scheme_returns_client_error():
    client = TestClient(main.app)
    response = client.post("/api/scans", json={"target": "file:///etc/passwd"})
    assert response.status_code == 400


def test_scan_is_saved_listed_and_report_escapes_finding_text(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB", tmp_path / "scans.sqlite")
    result = sample_result()
    result["findings"][0]["title"] = "<script>alert(1)</script>"
    monkeypatch.setattr(main, "assess", lambda target, allowlist: result)
    client = TestClient(main.app)
    created = client.post("/api/scans", json={"target": "https://example.test/"})
    assert created.status_code == 200
    scan_id = created.json()["id"]

    assert client.get(f"/api/scans/{scan_id}").json()["findings"][0]["check_id"] == "HDR-CSP"
    history = client.get("/api/scans").json()
    assert len(history) == 1 and history[0]["id"] == scan_id
    report = client.get(f"/api/scans/{scan_id}/report")
    assert report.status_code == 200
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in report.text
    assert "Component and potential impact" in report.text
    assert "HTTP response header: Content-Security-Policy" in report.text
    assert "Print / Save as PDF" in report.text
    style = report.text.split("<style>", 1)[1].split("</style>", 1)[0]
    assert "color:#000!important" in style and "background:#fff!important" in style
    assert "#087e78" not in style and "#edf5f3" not in style


def test_unknown_scan_returns_404(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB", tmp_path / "empty.sqlite")
    response = TestClient(main.app).get("/api/scans/not-a-real-id")
    assert response.status_code == 404


def test_comparison_reports_resolved_introduced_and_unchanged_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB", tmp_path / "comparison.sqlite")
    result = sample_result()
    before = dict(result)
    before["findings"] = [
        {**result["findings"][0], "check_id": "FIXED", "title": "Resolved item"},
        {**result["findings"][0], "check_id": "STAYS", "title": "Still present"},
    ]
    after = dict(result)
    after["findings"] = [
        {**result["findings"][0], "check_id": "STAYS", "title": "Still present"},
        {**result["findings"][0], "check_id": "NEW", "title": "New item"},
    ]
    results = iter((before, after))
    monkeypatch.setattr(main, "assess", lambda target, allowlist: next(results))
    client = TestClient(main.app)
    first = client.post("/api/scans", json={"target": "https://example.test/"}).json()
    second = client.post("/api/scans", json={"target": "https://example.test/"}).json()

    comparison = client.get(f"/api/scans/{first['id']}/compare/{second['id']}")
    assert comparison.status_code == 200
    assert comparison.json()["counts"] == {"resolved": 1, "introduced": 1, "unchanged": 1}


def test_comparison_rejects_different_target_urls(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB", tmp_path / "different-targets.sqlite")
    result = sample_result()
    results = iter((result, {**result, "target": "https://other.example.test/"}))
    monkeypatch.setattr(main, "assess", lambda target, allowlist: next(results))
    client = TestClient(main.app)
    first = client.post("/api/scans", json={"target": "https://example.test/"}).json()
    second = client.post("/api/scans", json={"target": "https://other.example.test/"}).json()

    comparison = client.get(f"/api/scans/{first['id']}/compare/{second['id']}")
    assert comparison.status_code == 400
