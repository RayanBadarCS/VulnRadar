from __future__ import annotations
import csv, html, io, json, os, sqlite3, uuid
from datetime import datetime, timezone
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field
from .scanner import assess, TargetError

DB = Path(os.getenv("VULNRADAR_DB", "/tmp/vulnradar.db" if os.getenv("VERCEL") else Path(__file__).resolve().parents[1] / "vulnradar.db"))
app = FastAPI(title="VulnRadar", version="1.0.0", description="Safe, evidence-led web assessment for authorized targets.")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "https://rayanbadarcs.github.io"], allow_methods=["*"], allow_headers=["*"])

def connect():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, target TEXT NOT NULL, result TEXT NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS scan_notes (scan_id TEXT PRIMARY KEY, note TEXT NOT NULL, updated_at TEXT NOT NULL)")
    return con

class ScanRequest(BaseModel):
    target: str = Field(min_length=8, max_length=2048)
    lab_allowlist: list[str] = Field(default_factory=list, max_length=10)

class ScanNoteRequest(BaseModel):
    note: str = Field(default="", max_length=5000)

@app.get("/api/health")
def health():
    return {"status": "ok", "name": "VulnRadar", "version": "1.0.0"}

@app.post("/api/scans")
def create_scan(req: ScanRequest):
    try:
        result = assess(req.target, req.lab_allowlist)
    except TargetError as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(502, f"Assessment could not complete: {type(e).__name__}: {str(e)[:180]}")
    scan_id, created = str(uuid.uuid4()), datetime.now(timezone.utc).isoformat()
    with connect() as con:
        con.execute("INSERT INTO scans VALUES (?,?,?,?)", (scan_id, created, req.target, json.dumps(result)))
    return {"id": scan_id, "created_at": created, **result}

@app.post("/api/scans/{scan_id}/rerun")
def rerun_scan(scan_id: str):
    """Create a fresh assessment from a previously saved public target."""
    with connect() as con:
        row = con.execute("SELECT target FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Scan not found")
    return create_scan(ScanRequest(target=row["target"], lab_allowlist=[]))

@app.get("/api/scans")
def list_scans():
    with connect() as con:
        rows = con.execute("SELECT id,created_at,target,result FROM scans ORDER BY created_at DESC LIMIT 100").fetchall()
    output = []
    for row in rows:
        data = json.loads(row["result"])
        finding_titles = [item.get("title", "Unknown finding") for item in data.get("findings", [])]
        output.append({"id": row["id"], "created_at": row["created_at"], "target": row["target"], "summary": data["summary"], "severity_counts": data["severity_counts"], "status_code": data["status_code"], "finding_titles": finding_titles})
    return output

@app.get("/api/scans/report.csv", response_class=PlainTextResponse)
def history_report():
    with connect() as con:
        rows = con.execute("SELECT id,created_at,target,result FROM scans ORDER BY created_at DESC LIMIT 100").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["scan_id", "completed_at", "target", "status_code", "total_findings", "risk_score", "critical", "high", "medium", "low", "info"])
    for row in rows:
        data = json.loads(row["result"])
        counts = data.get("severity_counts", {})
        writer.writerow([row["id"], row["created_at"], row["target"], data.get("status_code", ""), data.get("summary", {}).get("total", 0), data.get("summary", {}).get("risk_score", ""), counts.get("CRITICAL", 0), counts.get("HIGH", 0), counts.get("MEDIUM", 0), counts.get("LOW", 0), counts.get("INFO", 0)])
    return PlainTextResponse(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=vulnradar-scan-history.csv"})

@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    with connect() as con:
        row = con.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Scan not found")
    return {"id": row["id"], "created_at": row["created_at"], **json.loads(row["result"])}

@app.get("/api/scans/{scan_id}/notes")
def get_scan_note(scan_id: str):
    get_scan(scan_id)
    with connect() as con:
        row = con.execute("SELECT note,updated_at FROM scan_notes WHERE scan_id=?", (scan_id,)).fetchone()
    return {"scan_id": scan_id, "note": row["note"] if row else "", "updated_at": row["updated_at"] if row else None}

@app.put("/api/scans/{scan_id}/notes")
def save_scan_note(scan_id: str, req: ScanNoteRequest):
    get_scan(scan_id)
    updated = datetime.now(timezone.utc).isoformat()
    with connect() as con:
        con.execute("INSERT INTO scan_notes(scan_id,note,updated_at) VALUES (?,?,?) ON CONFLICT(scan_id) DO UPDATE SET note=excluded.note,updated_at=excluded.updated_at", (scan_id, req.note.strip(), updated))
    return {"scan_id": scan_id, "note": req.note.strip(), "updated_at": updated}

@app.get("/api/scans/{baseline_id}/compare/{retest_id}")
def compare_scans(baseline_id: str, retest_id: str):
    baseline = get_scan(baseline_id)
    retest = get_scan(retest_id)
    if baseline["target"] != retest["target"]:
        raise HTTPException(400, "Baseline and retest must use the same target URL.")
    baseline_items = {f"{x['check_id']}|{x['url']}": x for x in baseline["findings"]}
    retest_items = {f"{x['check_id']}|{x['url']}": x for x in retest["findings"]}
    resolved = [baseline_items[k] for k in baseline_items.keys() - retest_items.keys()]
    introduced = [retest_items[k] for k in retest_items.keys() - baseline_items.keys()]
    unchanged = [retest_items[k] for k in baseline_items.keys() & retest_items.keys()]
    return {
        "baseline_id": baseline_id,
        "retest_id": retest_id,
        "baseline_created_at": baseline["created_at"],
        "retest_created_at": retest["created_at"],
        "resolved": sorted(resolved, key=lambda x: (x["severity"], x["title"])),
        "introduced": sorted(introduced, key=lambda x: (x["severity"], x["title"])),
        "unchanged": sorted(unchanged, key=lambda x: (x["severity"], x["title"])),
        "counts": {"resolved": len(resolved), "introduced": len(introduced), "unchanged": len(unchanged)},
    }

@app.get("/api/scans/{scan_id}/report.csv", response_class=PlainTextResponse)
def report_csv(scan_id: str):
    data = get_scan(scan_id)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["target", "scan_date", "status_code", "severity", "finding_id", "title", "confidence", "url", "evidence", "potential_impact", "remediation"])
    for finding in data["findings"]:
        writer.writerow([data["target"], data["created_at"], data["status_code"], finding["severity"], finding["check_id"], finding["title"], finding["confidence"], finding["url"], finding["evidence"], finding["potential_impact"], finding["remediation"]])
    return PlainTextResponse(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=VulnRadar-{scan_id}.csv"})

@app.get("/api/scans/{scan_id}/report", response_class=HTMLResponse)
def report(scan_id: str):
    data = get_scan(scan_id)
    rows = "".join(f"<tr><td>{html.escape(x.get('finding_type', 'informational observation' if x['severity'] == 'INFO' else 'security finding').title())}</td><td>{html.escape(x['severity'])}</td><td>{html.escape(x['title'])}<br><small>{html.escape(x['check_id'])} · {html.escape(x['confidence'])} confidence</small></td><td><code>{html.escape(x['url'])}</code><br>{html.escape(x['evidence'])}</td><td>{html.escape(x.get('affected_component','Web resource'))}<br>{html.escape(x.get('potential_impact','Validate impact in context.'))}</td><td>{html.escape(x['remediation'])}</td></tr>" for x in data["findings"])
    counts = html.escape(json.dumps(data["severity_counts"]))
    limitations = "".join(f"<li>{html.escape(item)}</li>" for item in data.get("limitations", []))
    return f"<!doctype html><html><head><meta charset=utf-8><title>VulnRadar · CSC-357 Project 7 Report</title><style>@page{{margin:16mm}}*{{box-sizing:border-box;color:#000!important}}html,body{{background:#fff!important;color:#000!important}}body{{font:15px Arial,sans-serif;max-width:1100px;margin:40px auto;padding:0 20px}}h1,h2{{color:#000}}table{{border-collapse:collapse;width:100%}}td,th{{padding:12px;border:1px solid #000;text-align:left;vertical-align:top}}th{{background:#fff}}small{{color:#000}}code{{overflow-wrap:anywhere}}.report-actions{{display:flex;gap:12px;align-items:center;margin:18px 0}}.report-actions button{{background:#fff;color:#000;border:1px solid #000;padding:10px 14px;font:inherit;cursor:pointer}}@media print{{body{{max-width:none;margin:0;padding:0}}.report-actions{{display:none}}a{{color:#000;text-decoration:none}}}}</style></head><body><div class='report-actions'><button type='button' onclick='window.print()'>Print / Save as PDF</button><span>In the print dialog, choose “Save as PDF” to download a copy.</span></div><h1>VulnRadar Assessment Report</h1><h2>CSC-357 · Penetration Testing · Project 7</h2><p><b>Project team:</b> Rayan Badar and Usman Ghani<br><b>Target:</b> <b>{html.escape(data['target'])}</b><br><b>Target type:</b> {html.escape(data.get('target_type','authorized target'))}<br><b>Completed:</b> {html.escape(data['created_at'])} · HTTP {data['status_code']} · {data['requests_made']} requests · {data['elapsed_ms']} ms</p><h2>Methodology</h2><p>{html.escape(data.get('methodology','Safe, read-only assessment checks.'))}</p><h2>Summary</h2><p>{data['summary']['total']} items · risk score {data['summary']['risk_score']}/100 · {counts}</p><p><b>Risk-score calculation:</b> {html.escape(data['summary'].get('risk_score_explanation','Risk score is a prioritization aid, not a CVSS score.'))}</p><h2>Findings and informational observations</h2><p>Security findings indicate conditions requiring review. Informational observations are contextual and are not automatically vulnerabilities.</p><table><thead><tr><th>Type</th><th>Severity</th><th>Finding</th><th>Evidence</th><th>Component and potential impact</th><th>Remediation</th></tr></thead><tbody>{rows or '<tr><td colspan=6>No findings from enabled checks.</td></tr>'}</tbody></table><h2>Limitations</h2><ul>{limitations}</ul><p><small>All results are indicators requiring analyst validation and apply only to the checks listed in this report.</small></p></body></html>"

