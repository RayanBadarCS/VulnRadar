import React, { useEffect, useState } from 'react';
import { BrowserRouter, Link, NavLink, Outlet, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { AlertTriangle, ArrowRight, BookOpen, Check, Clock3, Download, ExternalLink, Info, LoaderCircle, Moon, Search, ShieldCheck, Sun, Users } from 'lucide-react';
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';

const API = 'http://localhost:8000/api';
const severityColors = { CRITICAL: '#c94343', HIGH: '#d96d38', MEDIUM: '#bb8b1e', LOW: '#348361', INFO: '#647c8d' };

export default function App() {
  return <BrowserRouter><SiteLayout /></BrowserRouter>;
}

function SiteLayout() {
  const [theme, setTheme] = useState(() => localStorage.getItem('vulnradar-theme') || 'light');
  const location = useLocation();
  useEffect(() => { document.documentElement.dataset.theme = theme; localStorage.setItem('vulnradar-theme', theme); }, [theme]);
  const nav = [['/', 'Home'], ['/assessment', 'Assessment'], ['/about', 'About'], ['/history', 'Scan history']];
  return <div className="site-shell">
    <header className="site-header"><div className="header-inner">
      <Link className="brand" to="/"><img src="/assets/vulnradar-mark.svg" alt=""/><span>VulnRadar</span></Link>
      <nav className="main-nav" aria-label="Main navigation">{nav.map(([to, label]) => <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => isActive ? 'nav-link selected' : 'nav-link'}>{label}</NavLink>)}</nav>
      <div className="header-tools"><span className="service-state"><i/> Assessment service</span><button className="theme-toggle" onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')} aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`} title={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}>{theme === 'light' ? <Moon size={17}/> : <Sun size={17}/>}<span>{theme === 'light' ? 'Dark' : 'Light'}</span></button></div>
      <MobileMenu nav={nav} current={location.pathname}/>
    </div></header>
    <main className="page-container"><Outlet /></main>
    <SiteFooter />
  </div>;
}

function MobileMenu({ nav, current }) {
  return <nav className="mobile-nav" aria-label="Mobile navigation">{nav.map(([to, label]) => <NavLink key={to} to={to} end={to === '/'} className={current === to ? 'mobile-link selected' : 'mobile-link'}>{label}</NavLink>)}</nav>;
}

function Crumbs({ current }) { return <div className="breadcrumbs"><Link to="/">Home</Link><span>/</span><b>{current}</b></div>; }

function HomePage() {
  return <>
    <Crumbs current="Welcome"/>
    <section className="hero home-hero"><div className="hero-copy"><div className="hero-kicker"><span/> WEB SECURITY ASSESSMENT <i>·</i> CSC-357</div><h1>Understand your<br/><em>website’s security.</em></h1><p>VulnRadar checks common web settings and exposed resources, then explains what it found in plain language.</p><Link to="/assessment" className="hero-cta">Start an assessment <ArrowRight size={16}/></Link><div className="hero-guard"><ShieldCheck size={16}/> Read-only checks <b>·</b> Authorized targets only</div></div><HeroOverview/></section>
    <section className="home-section"><div className="section-heading"><div className="eyebrow">A FOCUSED, EXPLAINABLE CHECK</div><h2>Useful security information, without the guesswork.</h2><p>Review the evidence and decide what needs attention.</p></div><div className="feature-grid"><Feature num="01" title="Check common settings" text="Review response headers, cookie protections, server banners, and mixed content."/><Feature num="02" title="Look for exposed resources" text="Use a short fixed list of safe requests to identify selected public files and diagnostic pages."/><Feature num="03" title="Understand each result" text="See where an indicator appeared, how confident the check is, and what remediation to consider."/></div></section>
    <section className="home-callout"><div><div className="eyebrow">READY WHEN YOU ARE</div><h2>Start with a site you’re authorized to assess.</h2><p>Use an approved classroom lab or a website you have explicit permission to test.</p></div><Link to="/assessment" className="primary-link">Open assessment <ArrowRight size={16}/></Link></section>
  </>;
}

function HeroOverview() {
  return <div className="hero-overview"><div className="overview-header"><b>ASSESSMENT OVERVIEW</b><span><i/> READY</span></div><div className="overview-main"><div className="check-count"><strong>08</strong><small>requests max</small></div><div><h2>Focused coverage</h2><p>Headers and cookies<br/>Public paths and page content</p></div></div><div className="overview-line"><span className="overview-icon"><Check size={14}/></span><div><b>Read-only requests</b><small>No forms or data changes</small></div></div><div className="overview-line"><span className="overview-icon">↗</span><div><b>Evidence with each result</b><small>Location and suggested next step</small></div></div><small className="overview-foot">Original checks inspired by Nuclei and Nikto</small></div>;
}

function AssessmentPage() {
  const [target, setTarget] = useState('https://example.com');
  const [allow, setAllow] = useState('');
  const [busy, setBusy] = useState(false);
  const [scan, setScan] = useState(null);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('ALL');
  const navigate = useNavigate();
  const location = useLocation();
  useEffect(() => {
    const scanId = location.state?.scanId;
    if (scanId) fetch(`${API}/scans/${scanId}`).then(r => { if (!r.ok) throw new Error('Saved scan could not be loaded.'); return r.json(); }).then(setScan).catch(e => setError(e.message));
  }, [location.state]);
  async function run(e) {
    e.preventDefault(); setBusy(true); setError(''); setScan(null);
    try {
      const response = await fetch(API + '/scans', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ target, lab_allowlist: allow.split(',').map(x => x.trim()).filter(Boolean) }) });
      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || 'Assessment failed');
      setScan(result); setFilter('ALL');
    } catch (e) { setError(e.message + ' Ensure the API is running at localhost:8000.'); }
    finally { setBusy(false); }
  }
  return <>
    <Crumbs current="Website assessment"/>
    <PageTitle eyebrow="VULNRADAR SCANNER" title="Website assessment" description="Check a website you’re authorized to assess for common security settings and exposed resources."/>
    <section className="assessment-card"><div className="card-heading"><div><div className="eyebrow">START HERE</div><h2>Enter the website address</h2><p>Use the full address, including https://. The scan makes up to eight read-only requests and does not submit forms.</p></div><span className="step-pill">STEP 1</span></div>
      <form onSubmit={run}><label htmlFor="target">WEBSITE ADDRESS</label><div className="target-control"><Search size={18}/><input id="target" type="url" value={target} onChange={e => setTarget(e.target.value)} placeholder="https://example.org" required/><button className="primary-button" disabled={busy}>{busy ? <><LoaderCircle className="spin" size={16}/> Checking…</> : <>Start check <ArrowRight size={16}/></>}</button></div>
        <details className="lab-disclosure"><summary>Scanning a private classroom lab?</summary><div className="allow-box"><p>For a private or local lab, enter the exact host from the website address. VulnRadar will allow that host for this scan.</p><label htmlFor="allow">LAB HOST OR IP ADDRESS</label><input id="allow" value={allow} onChange={e => setAllow(e.target.value)} placeholder="For example: 127.0.0.1"/></div></details><div className="form-note"><ShieldCheck size={15}/> Read-only · time-limited · authorized targets only</div>
      </form>{error && <div className="error"><AlertTriangle size={16}/>{error}</div>}
    </section>
    {!scan ? <section className="assessment-guide"><div className="eyebrow">WHAT THIS SCAN COVERS</div><div className="guide-columns"><p><b>Response settings</b><br/>Security headers, cookie flags, and server version details.</p><p><b>Common public paths</b><br/>A fixed set of safe checks for selected exposed resources.</p><p><b>Page content</b><br/>A passive check for HTTP resources included by HTTPS pages.</p></div></section> : <ScanResults scan={scan} filter={filter} setFilter={setFilter} onHistory={() => navigate('/history')}/>}
  </>;
}

function ScanResults({ scan, filter, setFilter, onHistory }) {
  const shown = scan.findings.filter(x => filter === 'ALL' || x.severity === filter);
  const chart = Object.entries(scan.severity_counts).map(([name, value]) => ({ name, value }));
  return <section className="results-card"><div className="results-title"><div><div className="eyebrow">ASSESSMENT RESULTS</div><h2>What we found</h2><p>Checked <code>{scan.target}</code> · HTTP {scan.status_code} · {scan.elapsed_ms} ms</p></div><div className="result-actions"><a className="secondary-button" href={`${API}/scans/${scan.id}/report`} target="_blank" rel="noreferrer"><Download size={15}/> Printable report <ExternalLink size={13}/></a><button className="text-button" onClick={onHistory}>View scan history</button></div></div>
    <div className="result-overview"><div className="finding-total"><strong>{scan.summary.total}</strong><span>{scan.summary.total === 1 ? 'item to review' : 'items to review'}</span><small>Indicators need human validation.</small></div><div className="result-chart"><h3>Findings by severity</h3><ResponsiveContainer width="100%" height={150}><BarChart data={chart} margin={{ top: 5, right: 8, left: -22, bottom: 0 }}><XAxis dataKey="name" tick={{ fill: '#677987', fontSize: 12 }} axisLine={false} tickLine={false}/><YAxis allowDecimals={false} tick={{ fill: '#677987', fontSize: 12 }} axisLine={false} tickLine={false}/><Tooltip contentStyle={{ background: '#fff', border: '1px solid #d8e1e7', borderRadius: 5, color: '#243947' }}/><Bar dataKey="value" radius={[3,3,0,0]}>{chart.map((item, i) => <Cell key={i} fill={severityColors[item.name]}/>)}</Bar></BarChart></ResponsiveContainer></div><div className="checked-summary"><h3>Included in this check</h3><p><Check size={14}/> Headers and cookies</p><p><Check size={14}/> Common public file paths</p><p><Check size={14}/> HTTPS page content</p><small>{scan.requests_made} read-only requests sent</small></div></div>
    <div className="findings-heading"><h3>Findings <span>{shown.length}</span></h3><label>Filter by severity <select value={filter} onChange={e => setFilter(e.target.value)}>{['ALL','CRITICAL','HIGH','MEDIUM','LOW','INFO'].map(x => <option key={x}>{x}</option>)}</select></label></div>
    <div className="findings-list">{shown.length ? shown.map((finding, i) => <Finding key={finding.check_id + i} finding={finding}/>) : <div className="no-findings"><ShieldCheck size={24}/><b>No findings in this category</b><span>Try another filter to see other results.</span></div>}</div>
  </section>;
}

function Finding({ finding }) {
  return <article className="finding-row"><span className="severity-tag" style={{ color: severityColors[finding.severity], background: `${severityColors[finding.severity]}18` }}>{finding.severity}</span><div className="finding-content"><h4>{finding.title}<small>{finding.check_id}</small></h4><div className="finding-meta">{finding.confidence} confidence <span>·</span> <code>{finding.url}</code></div><div className="finding-evidence"><b>Evidence</b><p>{finding.evidence}</p></div><div className="finding-fix"><b>Suggested next step</b><p>{finding.remediation}</p></div></div></article>;
}

function AboutPage() {
  return <><Crumbs current="About VulnRadar"/><PageTitle eyebrow="ABOUT THE PROJECT" title="Security checks, made understandable." description="VulnRadar is a student-built web application for learning how common website security indicators can be assessed and reported."/>
    <div className="about-layout"><article className="about-main"><section><h2>Why we built VulnRadar</h2><p>Website security reviews can produce technical signals that are difficult to interpret. This project brings a small set of safe checks into one clear workflow and explains each result with evidence and practical remediation guidance.</p><p>VulnRadar is our semester project for the Penetration Testing course. We implement the selected checks ourselves and use the interface to show how an assessment moves from an authorized target to findings and a report.</p></section><section><h2>What the application checks</h2><ul><li>Common web security response headers and cookie attributes.</li><li>Server version banner disclosure and mixed HTTP resources on HTTPS pages.</li><li>A small fixed list of public diagnostic and configuration paths.</li><li>Severity, confidence, evidence, affected URL, and remediation guidance.</li></ul></section><section><h2>Reference tools and our implementation</h2><p>The course topic is inspired by Nuclei and Nikto. VulnRadar implements a selected educational subset in its own Python scanner. It does not invoke either reference tool. Its bounded checks are intended to be explainable in class and safe for approved lab environments.</p></section><section className="about-safety"><h2>Responsible use</h2><p>Only assess a site you own or have explicit permission to test. Private and local lab addresses require an exact host allowlist. Requests are read-only and time-limited. Findings are indicators for human validation, not proof of compromise or a guarantee of security.</p></section></article><aside className="about-sidebar"><div className="course-card"><BookOpen size={20}/><div className="eyebrow">COURSE</div><h3>Penetration Testing</h3><p>CSC-357 · Semester project</p><small>Namal University, Mianwali</small></div><div className="team-card"><div className="eyebrow">PROJECT TEAM</div><h3>Made by</h3><TeamMember initials="RB" name="Rayan Badar"/><TeamMember initials="UG" name="Usman Ghani"/></div><div className="reference-card"><div className="eyebrow">PROJECT 7</div><b>Automated Vulnerability Assessment</b><p>Selected reference tools</p><div><span>Nuclei</span><span>Nikto</span></div></div></aside></div>
  </>;
}

function TeamMember({ initials, name }) { return <div className="team-member"><span>{initials}</span><div><b>{name}</b><small>Student developer</small></div></div>; }

function HistoryPage() {
  const [items, setItems] = useState([]); const [error, setError] = useState(''); const navigate = useNavigate();
  useEffect(() => { fetch(API + '/scans').then(async r => { if (!r.ok) throw new Error('Could not load scan history.'); return r.json(); }).then(setItems).catch(e => setError(e.message)); }, []);
  return <><Crumbs current="Scan history"/><PageTitle eyebrow="LOCAL SCAN RECORDS" title="Scan history" description="Open a saved assessment to review its findings and report."/><section className="history-card"><div className="card-heading"><div><div className="eyebrow">SAVED ON THIS COMPUTER</div><h2>Recent assessments</h2></div><span className="step-pill">LAST 100</span></div>{error ? <div className="error"><AlertTriangle size={16}/>{error}</div> : items.length ? <div className="history-table-wrap"><table className="history-table"><thead><tr><th>Website</th><th>Date checked</th><th>Items to review</th><th>HTTP status</th><th></th></tr></thead><tbody>{items.map(item => <tr key={item.id}><td><code>{item.target}</code></td><td>{new Date(item.created_at).toLocaleString()}</td><td>{item.summary.total}</td><td>{item.status_code}</td><td><button className="table-link" onClick={() => navigate('/assessment', { state: { scanId: item.id } })}>Open <ArrowRight size={14}/></button></td></tr>)}</tbody></table></div> : <div className="history-empty"><Clock3 size={24}/><b>No saved checks yet</b><span>Completed assessments will appear here.</span><Link to="/assessment" className="text-button">Start an assessment <ArrowRight size={14}/></Link></div>}</section></>;
}

function PageTitle({ eyebrow, title, description }) { return <div className="page-title"><div className="eyebrow">{eyebrow}</div><h1>{title}</h1><p>{description}</p></div>; }
function Feature({ num, title, text }) { return <article className="feature-card"><span>{num}</span><h3>{title}</h3><p>{text}</p></article>; }

function SiteFooter() {
  return <footer className="site-footer"><div className="footer-inner"><div className="footer-top"><Link className="footer-brand" to="/"><img src="/assets/vulnradar-mark.svg" alt=""/>VulnRadar</Link><p>A student project for the Penetration Testing course at Namal University.</p><div className="footer-nav"><Link to="/assessment">Assessment</Link><Link to="/about">About</Link><Link to="/history">Scan history</Link></div></div><div className="footer-bottom"><span>Namal University · CSC-357 · Rayan Badar and Usman Ghani</span><span>Authorized testing only · Findings require human review</span></div></div></footer>;
}
