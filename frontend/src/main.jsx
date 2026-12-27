import React, { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ShieldCheck,
  Clock3,
  BookOpen,
  Users,
  PanelLeftClose,
  PanelLeftOpen,
  Sun,
  Moon,
  Search,
  ArrowRight,
  LoaderCircle,
  AlertTriangle,
  Download,
  ExternalLink,
  Info,
} from "lucide-react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from "recharts";
import "./clean.css";
import "./brand.css";
import "./site.css";
import "./theme.css";
import "./site-sections.css";
import "./layout-fixes.css";
const API =
  import.meta.env.VITE_API_BASE_URL ||
  (import.meta.env.PROD
    ? "https://vuln-radar-gold.vercel.app/api"
    : "http://localhost:8000/api");
const colors = {
  CRITICAL: "#df5360",
  HIGH: "#f08b58",
  MEDIUM: "#e9b949",
  LOW: "#55a78a",
  INFO: "#8095a2",
};
function App() {
  const [page, setPage] = useState("assessment"),
    [open, setOpen] = useState(
      () => localStorage.getItem("vulnradar-sidebar") !== "closed",
    ),
    [theme, setTheme] = useState(
      () => localStorage.getItem("vulnradar-theme") || "light",
    ),
    [target, setTarget] = useState("https://example.com"),
    [allow, setAllow] = useState(""),
    [busy, setBusy] = useState(false),
    [scan, setScan] = useState(null),
    [history, setHistory] = useState([]),
    [baseline, setBaseline] = useState(null),
    [comparison, setComparison] = useState(null),
    [note, setNote] = useState(""),
    [noteSaving, setNoteSaving] = useState(false),
    [error, setError] = useState(""),
    [requestController, setRequestController] = useState(null),
    [filter, setFilter] = useState("ALL"),
    [sort, setSort] = useState("SEVERITY"),
    [progress, setProgress] = useState(0),
    [progressLabel, setProgressLabel] = useState("");
  const go = (p) => {
    setPage(p);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("vulnradar-theme", theme);
  }, [theme]);
  useEffect(() => {
    document.documentElement.dataset.sidebar = open ? "open" : "closed";
    localStorage.setItem("vulnradar-sidebar", open ? "open" : "closed");
  }, [open]);
  const refresh = () =>
    fetch(API + "/scans")
      .then((r) => r.json())
      .then(setHistory)
      .catch(() => {});
  useEffect(refresh, []);
  async function selectScan(x) {
    const r = await fetch(API + "/scans/" + x.id);
    if (!r.ok) throw Error("Unable to load saved assessment");
    const d = await r.json();
    setTarget(d.target);
    setScan(d);
    const noteResponse = await fetch(API + "/scans/" + x.id + "/notes");
    if (noteResponse.ok) setNote((await noteResponse.json()).note || "");
    setError("");
    go("assessment");
  }
  async function rerunScan() {
    if (!scan) return;
    setBusy(true);
    setError("");
    try {
      const r = await fetch(`${API}/scans/${scan.id}/rerun`, { method: "POST" });
      const d = await r.json();
      if (!r.ok) throw Error(d.detail || "Unable to re-run assessment");
      setScan(d);
      setNote("");
      refresh();
    } catch (e) {
      setError(e.message + " Ensure the API is running at localhost:8000.");
    } finally {
      setBusy(false);
    }
  }
  async function saveNote() {
    if (!scan) return;
    setNoteSaving(true);
    try {
      const r = await fetch(`${API}/scans/${scan.id}/notes`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ note }),
      });
      if (!r.ok) throw Error("Unable to save note");
      setNote((await r.json()).note);
    } catch (e) {
      setError(e.message);
    } finally {
      setNoteSaving(false);
    }
  }
  async function compareLatestScans() {
    if (history.length < 2) return;
    setError("");
    try {
      const baselineScan = history[1];
      const latestScan = history[0];
      const [comparisonResponse, latestResponse] = await Promise.all([
        fetch(`${API}/scans/${baselineScan.id}/compare/${latestScan.id}`),
        fetch(`${API}/scans/${latestScan.id}`),
      ]);
      const comparisonData = await comparisonResponse.json();
      const latestData = await latestResponse.json();
      if (!comparisonResponse.ok) throw Error(comparisonData.detail || "Unable to compare scans");
      if (!latestResponse.ok) throw Error("Unable to load the latest scan");
      setBaseline(baselineScan);
      setComparison(comparisonData);
      setScan(latestData);
      setTarget(latestData.target);
      go("assessment");
    } catch (e) {
      setError(e.message);
    }
  }
  function validateTarget(value, allow) {
    const raw = value.trim();
    if (!/^https?:\/\//i.test(raw))
      return "Enter a complete web address beginning with http:// or https://.";
    let url;
    try {
      url = new URL(raw);
    } catch {
      return "Enter a valid website address.";
    }
    if (!url.hostname || url.username || url.password)
      return "Enter a valid website address without embedded credentials.";
    const host = url.hostname.toLowerCase();
    const privateHost =
      host === "localhost" ||
      host === "::1" ||
      /^127\./.test(host) ||
      /^10\./.test(host) ||
      /^192\.168\./.test(host) ||
      /^169\.254\./.test(host) ||
      /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(host);
    if (
      privateHost &&
      !allow
        .split(",")
        .map((x) => x.trim().toLowerCase())
        .includes(host)
    )
      return `Private or local targets require the exact hostname (${host}) in the lab allowlist.`;
    return "";
  }
  async function run(e) {
    e.preventDefault();
    const validation = validateTarget(target, allow);
    if (validation) {
      setError(validation);
      return;
    }
    setBusy(true);
    setNote("");
    const controller = new AbortController();
    setRequestController(controller);
    setProgress(8);
    setProgressLabel("Preparing authorized read-only checks");
    setError("");
    const progressLabels = [
      "Checking response headers",
      "Reviewing cookies and page content",
      "Inspecting safe public paths",
      "Organizing evidence and recommendations",
    ];
    let step = 0;
    const progressTimer = setInterval(() => {
      step = Math.min(step + 1, progressLabels.length - 1);
      setProgress((p) => Math.min(p + 18, 86));
      setProgressLabel(progressLabels[step]);
    }, 650);
    try {
      const r = await fetch(API + "/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          lab_allowlist: allow
            .split(",")
            .map((x) => x.trim())
            .filter(Boolean),
        }),
        signal: controller.signal,
      });
      const d = await r.json();
      if (!r.ok) throw Error(d.detail || "Assessment failed");
      setScan(d);
      refresh();
      if (baseline && baseline.target === d.target) {
        const c = await fetch(
          API + "/scans/" + baseline.id + "/compare/" + d.id,
        );
        if (c.ok) setComparison(await c.json());
      }
      go("assessment");
    } catch (e) {
      if (e.name !== "AbortError")
        setError(e.message + " Ensure the API is running at localhost:8000.");
    } finally {
      clearInterval(progressTimer);
      setProgress(busy ? 100 : 0);
      setProgressLabel("");
      setRequestController(null);
      setBusy(false);
    }
  }
  return (
    <div className="shell">
      <aside className="rail">
        <div className="brand-row">
          <a className="brand" href="#" onClick={() => go("assessment")}>
            <img
              src={`${import.meta.env.BASE_URL}assets/vulnradar-mark.svg`}
              alt=""
            />
            <span>VulnRadar</span>
          </a>
          <button
            className="rail-toggle"
            onClick={() => setOpen(false)}
            aria-label="Collapse sidebar"
          >
            <PanelLeftClose size={17} />
          </button>
        </div>
        <div className="rail-label">WORKSPACE</div>
        <Nav
          active={page === "assessment"}
          icon={<ShieldCheck size={16} />}
          text="Assessment"
          onClick={() => go("assessment")}
        />
        <Nav
          active={page === "how"}
          icon={<BookOpen size={16} />}
          text="How it works"
          onClick={() => go("how")}
        />
        <Nav
          active={page === "about"}
          icon={<Users size={16} />}
          text="About"
          onClick={() => go("about")}
        />
        <Nav
          active={page === "history"}
          icon={<Clock3 size={16} />}
          text="History"
          onClick={() => go("history")}
        />
        <div className="rail-bottom">
          <ShieldCheck size={16} />
          <span>
            Course project
            <br />
            <small>CSC-357 · Security lab</small>
          </span>
        </div>
      </aside>
      <main className="main" id="top">
        <header>
          <button
            className="sidebar-toggle"
            onClick={() => setOpen(!open)}
            aria-label={open ? "Close sidebar" : "Open sidebar"}
          >
            {open ? <PanelLeftClose size={18} /> : <PanelLeftOpen size={18} />}
          </button>
          <div className="header-actions">
            <div className="header-note">
              <span className="status-dot" /> Assessment service ready
            </div>
            <button
              className="theme-toggle"
              onClick={() => setTheme(theme === "light" ? "dark" : "light")}
            >
              {theme === "light" ? <Moon size={17} /> : <Sun size={17} />}
              <span>{theme === "light" ? "Dark mode" : "Light mode"}</span>
            </button>
          </div>
        </header>
        <div className="breadcrumbs">
          <a href="#" onClick={() => go("assessment")}>
            Home
          </a>
          <span>/</span>
          <b>{pageTitle(page)}</b>
        </div>
        {page === "assessment" ? (
          <Assessment
            target={target}
            setTarget={setTarget}
            allow={allow}
            setAllow={setAllow}
            busy={busy}
            run={run}
            rerun={rerunScan}
            cancel={() => requestController?.abort()}
            error={error}
            scan={scan}
            baseline={baseline}
            comparison={comparison}
            filter={filter}
            setFilter={setFilter}
            sort={sort}
            setSort={setSort}
            progress={progress}
            progressLabel={progressLabel}
            note={note}
            setNote={setNote}
            saveNote={saveNote}
            noteSaving={noteSaving}
          />
        ) : page === "how" ? (
          <How />
        ) : page === "about" ? (
          <About />
        ) : (
          <History
            items={history}
            onSelect={selectScan}
            onCompareLatest={compareLatestScans}
            onBaseline={(x) => {
              setBaseline(x);
              setTarget(x.target);
              setScan(null);
              setComparison(null);
              go("assessment");
            }}
            baseline={baseline}
          />
        )}
        <footer>
          <span>VulnRadar · CSC-357 Penetration Testing · Project 7</span>
          <span>
            <Info size={13} /> Authorized, read-only assessment only
          </span>
        </footer>
      </main>
    </div>
  );
}
function Nav({ active, icon, text, onClick }) {
  return (
    <button className={"nav " + (active ? "active" : "")} onClick={onClick}>
      {icon}
      <span>{text}</span>
    </button>
  );
}
function pageTitle(p) {
  return p === "assessment"
    ? "Website assessment"
    : p === "how"
      ? "How it works"
      : p === "about"
        ? "About VulnRadar"
        : "Scan history";
}
function Assessment({
  target,
  setTarget,
  allow,
  setAllow,
  busy,
  run,
  rerun,
  cancel,
  error,
  scan,
  baseline,
  comparison,
  filter,
  setFilter,
  progress,
  progressLabel,
  note,
  setNote,
  saveNote,
  noteSaving,
}) {
  return (
    <>
      <section className="hero">
        <div className="hero-copy">
          <div className="hero-kicker">
            <span /> VULNRADAR <i>/</i> WEB SECURITY ASSESSMENT
          </div>
          <h2>
            Website security,
            <br />
            <em>made easier to review.</em>
          </h2>
          <p>
            Check common security settings and exposed resources. Understand
            what was found, where it appeared, and what you can do next.
          </p>
          <a href="#assessment" className="hero-cta">
            Start an assessment <ArrowRight size={16} />
          </a>
          <div className="hero-guard">
            <ShieldCheck size={15} /> Read-only checks <b>·</b> Authorized
            targets only
          </div>
        </div>
        <div className="hero-visual">
          <div className="visual-head">
            <span>WHAT VULNRADAR REVIEWS</span>
            <span className="visual-status">
              <i /> READY
            </span>
          </div>
          <div className="visual-score">
            <div className="score-ring">
              <span>08</span>
              <small>requests max</small>
            </div>
            <div>
              <strong>A focused review</strong>
              <p>
                Security headers and cookies
                <br />
                Public paths and page content
              </p>
            </div>
          </div>
          <div className="visual-rule">
            <span className="rule-mark good">✓</span>
            <div>
              <b>Safe, read-only checks</b>
              <small>No forms or data changes</small>
            </div>
            <span className="rule-end">01</span>
          </div>
          <div className="visual-rule">
            <span className="rule-mark">↗</span>
            <div>
              <b>Findings with evidence</b>
              <small>Location and suggested next step</small>
            </div>
            <span className="rule-end">02</span>
          </div>
        </div>
      </section>
      <section className="scan-card" id="assessment">
        <div className="eyebrow">START HERE</div>
        <h3>Enter the website you’re allowed to check</h3>
        <p className="instruction">
          Use the full address, including <code>https://</code>. VulnRadar makes
          up to eight read-only requests and does not submit forms.
        </p>
        <form onSubmit={run}>
          <label htmlFor="target">WEBSITE ADDRESS</label>
          <div className="input-wrap">
            <Search size={17} />
            <input
              id="target"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              required
            />
            <button className="run" disabled={busy}>
              {busy ? (
                <>
                  <LoaderCircle className="spin" size={16} /> Checking…
                </>
              ) : (
                <>
                  Start check <ArrowRight size={16} />
                </>
              )}
            </button>
          </div>
          <button
            type="button"
            className="demo-target"
            onClick={() => {
              setTarget("http://127.0.0.1:8765/");
              setAllow("127.0.0.1");
            }}
          >
            Use safe demo lab
          </button>
          <details>
            <summary>Scanning a private classroom lab?</summary>
            <div className="allow-box">
              <p>
                Enter the exact host for an authorized private or local
                laboratory target.
              </p>
              <label htmlFor="allow">LAB HOST OR IP ADDRESS</label>
              <input
                id="allow"
                value={allow}
                onChange={(e) => setAllow(e.target.value)}
                placeholder="127.0.0.1"
              />
            </div>
          </details>
          <div className="form-foot">
            <span>
              <ShieldCheck size={14} /> Read-only · time-limited · authorized
              targets only
            </span>
          </div>
        </form>
        {busy && (
          <div className="scan-progress" role="status" aria-live="polite">
            <div className="progress-meta">
              <b>Assessment in progress</b>
              <span>{progress}%</span>
            </div>
            <div className="progress-track">
              <div
                className="progress-fill"
                style={{ width: `${progress}%` }}
              />
            </div>
            <p>
              <LoaderCircle className="spin" size={15} />
              {progressLabel}
            </p>
            <button type="button" className="cancel-scan" onClick={cancel}>
              Cancel assessment
            </button>
          </div>
        )}
        {error && (
          <div className="error">
            <AlertTriangle size={16} />
            {error}
          </div>
        )}
      </section>
      {baseline && (
        <div className="baseline-notice">
          <div>
            <b>Retest baseline selected</b>
            <span>
              {baseline.target} ·{" "}
              {new Date(baseline.created_at).toLocaleString()}
            </span>
          </div>
          <button
            onClick={() => {
              setBaseline(null);
              setComparison(null);
            }}
          >
            Clear baseline
          </button>
        </div>
      )}
      {scan ? (
        <>
          <Results
            scan={scan}
            rerun={rerun}
            baseline={baseline}
            comparison={comparison}
            filter={filter}
            setFilter={setFilter}
            note={note}
            setNote={setNote}
            saveNote={saveNote}
            noteSaving={noteSaving}
          />
          {comparison && <Comparison data={comparison} />}
        </>
      ) : (
        <How compact />
      )}
    </>
  );
}
function How() {
  return (
    <section id="how-it-works" className="how-section">
      <div className="how-heading">
        <div className="eyebrow">A STRAIGHTFORWARD PROCESS</div>
        <h3>How the assessment works</h3>
        <p>Three simple steps. No exploit attempts or changes to your site.</p>
      </div>
      <div className="how-grid">
        <article>
          <span>01</span>
          <h4>Choose an authorized site</h4>
          <p>
            Enter its address and, for a private lab, the exact allowlisted
            host.
          </p>
        </article>
        <article>
          <span>02</span>
          <h4>Review common settings</h4>
          <p>
            VulnRadar checks headers, cookies, page content, and fixed public
            paths.
          </p>
        </article>
        <article>
          <span>03</span>
          <h4>Understand the results</h4>
          <p>
            Each result includes evidence, confidence, location, and
            remediation.
          </p>
        </article>
      </div>
    </section>
  );
}
function Results({ scan, rerun, filter, setFilter, sort, setSort, note, setNote, saveNote, noteSaving }) {
  const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  const shown = scan.findings
      .filter((x) => filter === "ALL" || x.severity === filter)
      .sort((a, b) =>
        sort === "SEVERITY"
          ? rank[a.severity] - rank[b.severity] ||
            a.title.localeCompare(b.title)
          : sort === "TITLE"
            ? a.title.localeCompare(b.title)
            : a.url.localeCompare(b.url),
      ),
    chart = Object.entries(scan.severity_counts).map(([name, value]) => ({
      name,
      value,
    }));
  return (
    <section className="results">
      <div className="result-head">
        <div>
          <div className="eyebrow">ASSESSMENT RESULTS</div>
          <h3>What we found</h3>
          <p className="result-target">
            Checked: <code>{scan.target}</code> · HTTP {scan.status_code} ·{" "}
            {scan.elapsed_ms} ms
          </p>
        </div>
        <div className="export-actions">
          <button className="export export-secondary" type="button" onClick={rerun} disabled={false}>
            <LoaderCircle size={15} /> Re-run assessment
          </button>
          <a
            className="export"
            href={`${API}/scans/${scan.id}/report`}
            target="_blank"
          >
            <Download size={15} /> Printable report / PDF{" "}
            <ExternalLink size={13} />
          </a>
          <a
            className="export export-secondary"
            href={`${API}/scans/${scan.id}/report.csv`}
            download
          >
            <Download size={15} /> Download CSV
          </a>
        </div>
      </div>
      <div className="scan-notes">
        <div>
          <div className="eyebrow">ANALYST NOTES</div>
          <p>Record validation steps, evidence context, or follow-up actions for this assessment.</p>
        </div>
        <textarea value={note} onChange={(e) => setNote(e.target.value)} maxLength={5000} placeholder="Add a note about this assessment..." />
        <div className="scan-notes-footer"><span>{note.length}/5000 characters</span><button type="button" onClick={saveNote} disabled={noteSaving}>{noteSaving ? "Saving…" : "Save note"}</button></div>
      </div>
      <div className="result-summary">
        <strong>{scan.summary.total}</strong>
        <span>items to review</span>
        <small>These are indicators, not proof of a security breach.</small>
      </div>
      <div className="result-grid">
        <div className="chart-card">
          <h4>Findings by severity</h4>
          <ResponsiveContainer width="100%" height={160}>
            <BarChart data={chart}>
              <XAxis dataKey="name" />
              <YAxis allowDecimals={false} />
              <Tooltip />
              <Bar dataKey="value">
                {chart.map((x, i) => (
                  <Cell key={i} fill={colors[x.name]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="method-card">
          <h4>Assessment coverage</h4>
          <Coverage title="Response headers and cookies" tag="SETTINGS" />
          <Coverage
            title="Common public file locations"
            tag="SAFE GET REQUESTS"
          />
          <Coverage title="HTTP resources on HTTPS pages" tag="PAGE CONTENT" />
        </div>
      </div>
      <div className="findings-head">
        <h3>
          Review each item <span>{shown.length}</span>
        </h3>
        <label>
          Filter{" "}
          <select value={filter} onChange={(e) => setFilter(e.target.value)}>
            {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
          <span className="sort-label">Sort</span>
          <select value={sort} onChange={(e) => setSort(e.target.value)}>
            <option value="SEVERITY">Severity</option>
            <option value="TITLE">Title</option>
            <option value="URL">URL</option>
          </select>
        </label>
      </div>
      <div className="finding-list">
        {shown.map((f, i) => (
          <article className="finding" key={f.check_id + i}>
            <div
              className="sev"
              style={{
                color: colors[f.severity],
                background: colors[f.severity] + "18",
              }}
            >
              {f.severity}
            </div>
            <div className="finding-body">
              <details className="finding-details" open>
                <summary className="finding-title">
                  {f.title}
                  <span>{f.check_id}</span>
                </summary>
                <p className="evidence">
                  <b>Evidence</b>
                  <br />
                  {f.evidence}
                </p>
                <p className="evidence">
                  <b>Potential impact</b>
                  <br />
                  {f.potential_impact}
                </p>
                <p className="evidence">
                  <b>Where</b> · {f.affected_component} · <code>{f.url}</code>
                </p>
                <div className="fix">
                  <b>Suggested next step</b>
                  <br />
                  {f.remediation}
                  <FindingStatus id={`${scan.id}-${f.check_id}-${f.url}`} />
                </div>
              </details>
            </div>
            <div className="confidence">
              {f.confidence}
              <small>confidence</small>
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}
function FindingStatus({ id }) {
  const key = `vulnradar-status-${id}`;
  const [status, setStatus] = useState(
    () => localStorage.getItem(key) || "Open",
  );
  return (
    <label className="finding-status">
      Status
      <select
        value={status}
        onChange={(e) => {
          setStatus(e.target.value);
          localStorage.setItem(key, e.target.value);
        }}
      >
        <option>Open</option>
        <option>In progress</option>
        <option>Resolved</option>
        <option>Accepted risk</option>
      </select>
    </label>
  );
}
function Comparison({ data }) {
  return (
    <section className="comparison-card">
      <div className="comparison-heading">
        <div>
          <div className="eyebrow">RETEST COMPARISON</div>
          <h4>Baseline versus current assessment</h4>
        </div>
      </div>
      <div className="comparison-counts">
        <div>
          <strong className="resolved-count">{data.resolved.length}</strong>
          <span>Resolved</span>
        </div>
        <div>
          <strong>{data.unchanged.length}</strong>
          <span>Remaining</span>
        </div>
        <div>
          <strong className="new-count">{data.introduced.length}</strong>
          <span>New</span>
        </div>
      </div>
    </section>
  );
}
function Coverage({ title, tag }) {
  return (
    <div className="coverage">
      <span className="check">✓</span>
      <div>
        {title}
        <small>{tag}</small>
      </div>
    </div>
  );
}
function About() {
  return (
    <section className="page-card about-page">
      <div className="eyebrow">ABOUT VULNRADAR</div>
      <h2>A focused security review workspace.</h2>
      <p>
        VulnRadar is an original educational application for CSC-357 Project 7.
        It implements safe checks inspired by Nuclei and Nikto without executing
        or wrapping either tool.
      </p>
      <div className="team-cards">
        <ProfileCard
          initials="RB"
          name="Rayan Badar"
          role="Penetration Tester"
          detail="Namal University · Penetration Testing"
        />
        <ProfileCard
          initials="UG"
          name="Usman Ghani"
          role="Penetration Tester"
          detail="Namal University · Penetration Testing"
        />
      </div>
    </section>
  );
}
function ProfileCard({ image, initials, name, role, detail }) {
  return (
    <div className="profile-card">
      {image ? (
        <img src={image} alt={`${name} profile`} />
      ) : (
        <div className="profile-placeholder">{initials}</div>
      )}
      <h3>{name}</h3>
      <b>{role}</b>
      <small>{detail}</small>
    </div>
  );
}
function History({ items, onSelect, onBaseline, onCompareLatest, baseline }) {
  const [q, setQ] = useState("");
  const [sort, setSort] = useState("NEWEST");
  const common = Object.entries(
    items
      .flatMap((x) => x.finding_titles || [])
      .reduce((a, title) => ((a[title] = (a[title] || 0) + 1), a), {}),
  ).sort((a, b) => b[1] - a[1])[0];
  const trend = items.reduce(
    (a, x) => {
      Object.entries(x.severity_counts || {}).forEach(
        ([k, v]) => (a[k] = (a[k] || 0) + v),
      );
      return a;
    },
    { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
  );
  const risk =
    trend.CRITICAL * 10 + trend.HIGH * 6 + trend.MEDIUM * 3 + trend.LOW;
  const score = Math.max(0, Math.round(100 - Math.min(100, risk)));
  const shown = items.filter((x) =>
    `${x.target} ${x.status_code} ${x.summary.total}`
      .toLowerCase()
      .includes(q.toLowerCase()),
  ).sort((a, b) => sort === "OLDEST"
    ? new Date(a.created_at) - new Date(b.created_at)
    : sort === "FINDINGS"
      ? b.summary.total - a.summary.total
      : sort === "STATUS"
        ? a.status_code - b.status_code
        : new Date(b.created_at) - new Date(a.created_at));
  return (
    <section className="page-card">
      <div className="eyebrow">SAVED ON THIS COMPUTER</div>
      <h2>Scan history</h2>
      <p>Choose a previous assessment to return to the workspace.</p>
      <div className="history-actions">
        <button type="button" className="export" onClick={onCompareLatest} disabled={items.length < 2}>
          Compare latest two scans
        </button>
        {items.length < 2 && <span>Complete at least two scans to compare them.</span>}
      </div>
      <div className="history-stats">
        <div>
          <strong>{items.length}</strong>
          <span>Total scans</span>
        </div>
        <div>
          <strong>{items.reduce((n, x) => n + x.summary.total, 0)}</strong>
          <span>Total findings</span>
        </div>
        <div>
          <strong>
            {
              items.filter((x) => x.status_code >= 200 && x.status_code < 400)
                .length
            }
          </strong>
          <span>Successful responses</span>
        </div>
        <div>
          <strong>{common ? common[1] : 0}</strong>
          <span>Most common finding{common ? `: ${common[0]}` : ""}</span>
        </div>
      </div>
      <div className="trend-panel">
        <div className="score-card">
          <strong>{score}</strong>
          <span>Security score</span>
          <small>Higher is better</small>
        </div>
        <div className="trend-bars">
          {Object.entries(trend).map(([name, value]) => (
            <div className="trend-bar" key={name}>
              <span>{name}</span>
              <i>
                <b style={{ width: `${Math.min(100, value * 10)}%` }} />
              </i>
              <em>{value}</em>
            </div>
          ))}
        </div>
      </div>
      <div className="history-tools">
        <input
          aria-label="Search scan history"
          placeholder="Search by URL, status, or findings"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <span>
          {shown.length} of {items.length} scans
        </span>
        <label className="history-sort">Sort
          <select value={sort} onChange={(e) => setSort(e.target.value)}>
            <option value="NEWEST">Newest first</option>
            <option value="OLDEST">Oldest first</option>
            <option value="FINDINGS">Most findings</option>
            <option value="STATUS">HTTP status</option>
          </select>
        </label>
        <a className="export export-secondary history-export" href={`${API}/scans/report.csv`} download>
          <Download size={15} /> Export history CSV
        </a>
      </div>
      {shown.length ? (
        <div className="history-table">
          {shown.map((x) => (
            <div
              className="history-row"
              key={x.id}
              onClick={() => onSelect(x)}
              role="button"
              tabIndex="0"
            >
              <span className="host">{x.target}</span>
              <span>{new Date(x.created_at).toLocaleString()}</span>
              <span>{x.summary.total} findings</span>
              <span>{x.status_code}</span>
              <button
                className="baseline-button"
                onClick={(e) => {
                  e.stopPropagation();
                  onBaseline(x);
                }}
              >
                {baseline && baseline.id === x.id
                  ? "Selected baseline"
                  : "Use as baseline"}
              </button>
            </div>
          ))}
        </div>
      ) : items.length ? (
        <div className="empty">No scans match your search.</div>
      ) : (
        <div className="empty">Completed checks will appear here.</div>
      )}
    </section>
  );
}
createRoot(document.getElementById("root")).render(<App />);
