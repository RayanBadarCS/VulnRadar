"""Safe, deliberately small HTTP assessment checks inspired by Nuclei and Nikto."""
from __future__ import annotations

import ipaddress
import re
import socket
import time
from urllib.parse import urlparse, urljoin

import httpx

PATHS = ["/.env", "/.git/HEAD", "/server-status", "/phpinfo.php", "/backup.zip", "/robots.txt", "/.well-known/security.txt"]
PAGE_BODY_LIMIT = 250_000
PROBE_BODY_LIMIT = 12_000


class TargetError(ValueError):
    pass


def _canonical_host(host: str) -> str:
    host = host.rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        try:
            return host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise TargetError("Enter a valid target hostname.") from exc


def _resolve_target(raw: str, allowed_hosts: list[str] | None = None) -> tuple[str, str, tuple[str, ...]]:
    raw = raw.strip()
    try:
        parsed = urlparse(raw)
        port = parsed.port
    except ValueError:
        raise TargetError("Enter a valid URL with a valid port.")
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise TargetError("Enter a full http:// or https:// URL without credentials.")
    host = _canonical_host(parsed.hostname)
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            resolved = socket.getaddrinfo(host, port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
            addresses = list(dict.fromkeys(ipaddress.ip_address(item[4][0]) for item in resolved))
        except (OSError, ValueError):
            raise TargetError("The target hostname could not be resolved.")
    if not addresses:
        raise TargetError("The target hostname did not resolve to an address.")
    private = any(not addr.is_global for addr in addresses)
    allow = {_canonical_host(h.strip()) for h in (allowed_hosts or []) if h.strip()}
    if private and host not in allow:
        raise TargetError("Private, loopback, and link-local targets require that exact hostname in the lab allowlist.")
    if host in {"localhost", "localhost.localdomain"} and host not in allow:
        raise TargetError("Local targets require that exact hostname in the lab allowlist.")
    normalized = parsed._replace(fragment="").geturl()
    return normalized, host, tuple(str(addr) for addr in addresses)


def validate_target(raw: str, allowed_hosts: list[str] | None = None) -> str:
    validated, _, _ = _resolve_target(raw, allowed_hosts)
    return validated


class PinnedTransport(httpx.BaseTransport):
    """Connect only to an address checked by `_resolve_target`, preserving HTTP Host and TLS SNI."""

    def __init__(self, pinned_addresses: dict[str, str], delegate: httpx.BaseTransport | None = None):
        self.pinned_addresses = pinned_addresses
        self.delegate = delegate or httpx.HTTPTransport(retries=0, verify=True)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        hostname = _canonical_host(request.url.host)
        address = self.pinned_addresses.get(hostname)
        if address is None:
            raise httpx.ConnectError("Target host was not resolved and validated for this assessment.", request=request)
        headers = request.headers.copy()
        if "host" not in headers:
            headers["Host"] = request.url.netloc.decode("ascii")
        extensions = request.extensions.copy()
        if request.url.scheme == "https":
            extensions["sni_hostname"] = hostname
        pinned_request = httpx.Request(
            request.method,
            request.url.copy_with(host=address),
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )
        response = self.delegate.handle_request(pinned_request)
        return response

    def close(self) -> None:
        self.delegate.close()


def finding(check_id: str, title: str, severity: str, confidence: str, url: str, evidence: str, remediation: str, source: str = "") -> dict:
    impacts = {
        "HDR-CSP": "A missing policy gives browsers less protection if the page contains an injection flaw.",
        "HDR-NOSNIFF": "Some browsers may interpret served content as a different, riskier file type.",
        "HDR-FRAME": "The page may be easier to embed in a deceptive frame if no equivalent CSP policy is set.",
        "HDR-REFERRER": "Full page URLs may be sent to other sites as referrer information.",
        "HDR-HSTS": "A first visit may be more exposed to protocol downgrade or interception risks.",
        "COOKIE-SECURE": "A session cookie could be sent over an unencrypted connection if HTTP is available.",
        "COOKIE-HTTPONLY": "Client-side script can read this cookie if a separate script injection issue exists.",
        "COOKIE-SAMESITE": "Cross-site requests may carry this cookie, increasing CSRF exposure where defenses are absent.",
        "INFO-SERVER-VERSION": "Version details can help an attacker narrow down software-specific attack paths.",
        "EXP-ENV": "Configuration secrets could enable access to connected services or sensitive data.",
        "EXP-GIT": "Repository metadata can reveal source history and implementation details useful for further attacks.",
        "EXP-STATUS": "Operational details can expose internal activity and server configuration clues.",
        "EXP-PHPINFO": "Runtime and environment details can help attackers identify additional weaknesses.",
        "EXP-BACKUP": "An exposed archive may contain source code, configuration, or private records.",
        "WEB-MIXED-CONTENT": "An insecure resource could be altered in transit and affect page content or user interactions.",
        "REVIEW-PATH": "No sensitive content was confirmed; risk depends on what the resource contains.",
        "INFO-PUBLIC-FILE": "No direct security impact is confirmed; review the published content for unintended details.",
    }
    components = {
        "HDR-CSP": "HTTP response header: Content-Security-Policy",
        "HDR-NOSNIFF": "HTTP response header: X-Content-Type-Options",
        "HDR-FRAME": "HTTP response header: frame protection",
        "HDR-REFERRER": "HTTP response header: Referrer-Policy",
        "HDR-HSTS": "HTTP response header: Strict-Transport-Security",
        "COOKIE-SECURE": "HTTP session cookie configuration",
        "COOKIE-HTTPONLY": "HTTP session cookie configuration",
        "COOKIE-SAMESITE": "HTTP session cookie configuration",
        "INFO-SERVER-VERSION": "HTTP Server response header",
        "WEB-MIXED-CONTENT": "HTML resource references",
    }
    parsed = urlparse(url)
    component = components.get(check_id, f"Web resource {parsed.path or '/'}")
    finding_type = "informational observation" if severity == "INFO" else "security finding"
    return {"check_id": check_id, "title": title, "severity": severity, "confidence": confidence, "finding_type": finding_type, "url": url, "affected_component": component, "potential_impact": impacts.get(check_id, "Review the affected resource to determine whether it exposes information or functionality beyond its intended audience."), "evidence": evidence[:700], "remediation": remediation, "reference": source}


def limited_get(client: httpx.Client, url: str, limit: int) -> tuple[httpx.Response, bytes, bool]:
    """Read a bounded response body so an authorized target cannot exhaust memory."""
    with client.stream("GET", url) as response:
        chunks: list[bytes] = []
        size = 0
        truncated = False
        for chunk in response.iter_bytes():
            remaining = limit - size
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                truncated = True
                break
            chunks.append(chunk)
            size += len(chunk)
            if size >= limit:
                # Read one more chunk only to distinguish exact-size from truncated.
                continue
        body = b"".join(chunks)
        return response, body, truncated


def assess(url: str, allowed_hosts: list[str] | None = None, *, transport: httpx.BaseTransport | None = None) -> dict:
    url, hostname, addresses = _resolve_target(url, allowed_hosts)
    started = time.perf_counter()
    findings: list[dict] = []
    requests_made = 0
    timeout = httpx.Timeout(5.0, connect=3.0)
    pinned = PinnedTransport({hostname: addresses[0]}, transport)
    with httpx.Client(timeout=timeout, follow_redirects=False, verify=True, transport=pinned, headers={"User-Agent": "VulnRadar/1.0 (course security assessment; contact: project team)"}) as client:
        response, page_bytes, _ = limited_get(client, url, PAGE_BODY_LIMIT)
        requests_made += 1
        # Redirects are disabled, so the requested URL remains the assessment URL.
        # Keep the hostname visible in findings even though the transport uses a pinned IP.
        final = url
        headers = {k.lower(): v for k, v in response.headers.items()}
        body = page_bytes.decode(response.encoding or "utf-8", errors="replace")

        # Nuclei-inspired: explicit, evidence-backed passive checks.
        response_usable = 200 <= response.status_code < 400
        required = [
            ("HDR-CSP", "Content-Security-Policy", "MEDIUM", "Add a restrictive Content-Security-Policy tailored to the application."),
            ("HDR-NOSNIFF", "X-Content-Type-Options", "LOW", "Set X-Content-Type-Options: nosniff."),
            ("HDR-FRAME", "X-Frame-Options", "LOW", "Set frame-ancestors in Content-Security-Policy or X-Frame-Options."),
            ("HDR-REFERRER", "Referrer-Policy", "LOW", "Set a privacy-conscious Referrer-Policy, such as strict-origin-when-cross-origin."),
        ]
        for cid, name, severity, fix in required:
            if not response_usable:
                break
            if cid == "HDR-FRAME" and ("x-frame-options" in headers or "frame-ancestors" in headers.get("content-security-policy", "").lower()):
                continue
            if name.lower() not in headers:
                findings.append(finding(cid, f"Missing {name}", severity, "HIGH", final, f"Response status {response.status_code}; {name} header absent.", fix, "Nuclei-inspired response check"))
        if response_usable and urlparse(final).scheme == "https" and "strict-transport-security" not in headers:
            findings.append(finding("HDR-HSTS", "Missing Strict-Transport-Security", "MEDIUM", "HIGH", final, "HTTPS response did not include Strict-Transport-Security.", "After confirming all subdomains support HTTPS, set an appropriate Strict-Transport-Security policy.", "Nuclei-inspired response check"))
        server = headers.get("server") if response_usable else None
        if server and any(ch.isdigit() for ch in server):
            findings.append(finding("INFO-SERVER-VERSION", "Server banner discloses version details", "INFO", "MEDIUM", final, f"Server: {server[:160]}", "Suppress detailed version tokens where practical and keep the server patched.", "Nikto-inspired banner check"))
        for cookie in (response.headers.get_list("set-cookie") if response_usable else []):
            attrs = {part.strip().split("=", 1)[0].lower() for part in cookie.split(";")[1:]}
            name = cookie.split("=", 1)[0][:80]
            for attr, severity, fix in [("secure", "MEDIUM", "Set Secure on cookies sent over HTTPS."), ("httponly", "LOW", "Set HttpOnly on cookies not accessed by client-side JavaScript."), ("samesite", "LOW", "Set an appropriate SameSite cookie attribute.")]:
                if attr not in attrs:
                    findings.append(finding(f"COOKIE-{attr.upper()}", f"Cookie missing {attr.title()} attribute", severity, "HIGH", final, f"Set-Cookie name={name}; {attr} attribute absent.", fix, "Nikto-inspired cookie check"))

        # Nikto-inspired safe exposure probes: fixed, small, non-mutating GET list.
        for path in PATHS:
            probe = urljoin(final.rstrip("/") + "/", path.lstrip("/"))
            requests_made += 1
            try:
                r, probe_bytes, probe_truncated = limited_get(client, probe, PROBE_BODY_LIMIT)
            except httpx.HTTPError:
                continue
            text = probe_bytes.decode(r.encoding or "utf-8", errors="replace")
            evidence = f"HTTP {r.status_code}; content-type={r.headers.get('content-type','unknown')}; inspected_bytes={len(probe_bytes)}" + ("; body truncated at safety limit" if probe_truncated else "")
            if path == "/.env" and r.status_code == 200 and re.search(r"(?im)^\s*(?:export\s+)?(?:[A-Z0-9_]*(?:SECRET|PASSWORD|DATABASE_URL|API_KEY)[A-Z0-9_]*)\s*=\s*\S+", text):
                findings.append(finding("EXP-ENV", "Environment file appears publicly accessible", "CRITICAL", "HIGH", probe, evidence + "; response contains configuration-like assignments (values omitted).", "Remove the file from the web root, rotate any exposed secrets, and deny access at the server." , "Nikto-inspired safe exposure probe"))
            elif path == "/.git/HEAD" and r.status_code == 200 and re.search(r"(?m)^\s*ref:\s+refs/[A-Za-z0-9._/-]+\s*$", text):
                findings.append(finding("EXP-GIT", "Git metadata appears publicly accessible", "HIGH", "HIGH", probe, evidence + f"; body begins {text[:100]!r}", "Move repository metadata outside the web root and deny access to .git paths.", "Nikto-inspired safe exposure probe"))
            elif path == "/server-status" and r.status_code == 200 and ("server status" in text.lower() or "scoreboard" in text.lower()):
                findings.append(finding("EXP-STATUS", "Server status page appears exposed", "MEDIUM", "HIGH", probe, evidence + "; status-page markers found.", "Restrict status pages to authorized administrators or localhost.", "Nikto-inspired safe exposure probe"))
            elif path == "/phpinfo.php" and r.status_code == 200 and "phpinfo()" in text.lower():
                findings.append(finding("EXP-PHPINFO", "PHP information page appears exposed", "MEDIUM", "HIGH", probe, evidence + "; phpinfo marker found.", "Remove diagnostic pages from production and review disclosed configuration details.", "Nikto-inspired safe exposure probe"))
            elif path == "/backup.zip" and r.status_code == 200 and probe_bytes.startswith(b"PK\x03\x04"):
                findings.append(finding("EXP-BACKUP", "ZIP backup appears publicly accessible", "HIGH", "HIGH", probe, evidence + "; ZIP signature confirmed.", "Remove backups from the public document root and assess whether sensitive data was exposed.", "Nikto-inspired safe exposure probe"))
            elif path in ("/robots.txt", "/.well-known/security.txt") and r.status_code == 200 and not probe_truncated:
                findings.append(finding("INFO-PUBLIC-FILE", f"Public file found: {path}", "INFO", "HIGH", probe, evidence, "Review the published content to ensure it contains no sensitive information.", "Nikto-inspired safe content check"))
            elif path not in ("/robots.txt", "/.well-known/security.txt") and r.status_code == 200 and not probe_truncated:
                findings.append(finding("REVIEW-PATH", f"Interesting path returned HTTP 200: {path}", "INFO", "LOW", probe, evidence + "; content was not confirmed as sensitive.", "Manually verify whether this resource should be public.", "Nikto-inspired safe content check"))

        # Mixed content is only meaningful when the fetched page itself is HTTPS.
        if urlparse(final).scheme == "https":
            insecure = re.findall(r"(?:src|href)=[\"']http://[^\"']+", body, flags=re.I)
            if insecure:
                findings.append(finding("WEB-MIXED-CONTENT", "HTTPS page references insecure HTTP resources", "MEDIUM", "MEDIUM", final, f"Found {len(insecure)} HTTP resource reference(s); example: {insecure[0][:180]}", "Serve page resources over HTTPS and update hard-coded HTTP links.", "Nuclei-inspired passive HTML check"))

    # Stable deduplication and severity summary.
    unique = list({x["check_id"] + x["url"]: x for x in findings}.values())
    counts = {s: sum(1 for x in unique if x["severity"] == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    risk_score = min(100, counts["CRITICAL"]*40 + counts["HIGH"]*20 + counts["MEDIUM"]*10 + counts["LOW"]*3)
    target_type = "private/laboratory" if any(not ipaddress.ip_address(address).is_global for address in addresses) else "public/authorized"
    return {"target": url, "final_url": final, "target_type": target_type, "status_code": response.status_code, "elapsed_ms": round((time.perf_counter()-started)*1000), "requests_made": requests_made, "findings": unique, "severity_counts": counts, "methodology": "One initial GET plus seven fixed, read-only GET probes; passive header, cookie, HTML, banner, and safe exposure checks inspired by Nuclei and Nikto.", "limitations": ["No crawling, JavaScript execution, authentication testing, fuzzing, exploitation, or CVE confirmation.", "Findings are indicators requiring human validation and apply only to the enabled checks.", "Private and laboratory targets require an exact allowlist entry."], "summary": {"total": len(unique), "risk_score": risk_score, "risk_score_explanation": "Risk score = CRITICAL×40 + HIGH×20 + MEDIUM×10 + LOW×3; INFO findings do not add points; score is capped at 100."}}
