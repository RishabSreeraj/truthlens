import React, { useState, useRef } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity, AlertCircle, AlertTriangle, ArrowDownRight, ArrowRight, AudioLines,
  BadgeCheck, Bell, Check, CheckCircle2, ChevronDown, CircleHelp, Clock3,
  FileImage, FileSearch, Globe, History, Home, Info, Languages, LockKeyhole,
  Menu, MessageSquareText, Mic, ScanEye, Search, Settings2, Shield,
  ShieldAlert, ShieldCheck, Sparkles, Upload, X, Zap
} from "lucide-react";
import { createWorker } from "tesseract.js";
import "./styles.css";

const initialHistory = [
  { id: 1, kind: "Message", title: "Unusual account verification request", status: "High concern", score: 88, time: "Today, 10:42 AM" },
  { id: 2, kind: "URL", title: "parcel-tracking-check.example", status: "Needs review", score: 56, time: "Yesterday, 6:18 PM" },
  { id: 3, kind: "Message", title: "College event announcement", status: "Low concern", score: 12, time: "Yesterday, 2:05 PM" }
];

const patterns = [
  { re: /urgent|immediately|within \d+ (minute|hour)|act now|last chance|today only/i, label: "Pressure or urgency", detail: "The content pushes the recipient to act quickly, which can reduce careful checking." },
  { re: /password|otp|one.time password|pin\b|cvv|card details|bank details|login credentials/i, label: "Sensitive information request", detail: "It refers to information that should not be shared in response to an unsolicited message." },
  { re: /click here|verify now|confirm your account|account.{0,20}(blocked|suspended|locked)/i, label: "Account or link pressure", detail: "It encourages an immediate account action or verification through the message." },
  { re: /prize|winner|won|claim your reward|free gift|lottery/i, label: "Unexpected reward", detail: "Unexpected prizes or rewards can be used to lure people into sharing information or opening links." },
  { re: /payment|transfer|send money|processing fee|refund|upi/i, label: "Payment-related request", detail: "It involves money or a payment action that should be independently verified." },
  { re: /government|police|court|tax|fine|legal action/i, label: "Authority or consequence claim", detail: "It invokes an authority or serious consequence. Verify through an official channel rather than the message." }
];

function assessText(value) {
  const matches = patterns.filter(p => p.re.test(value));
  const links = value.match(/https?:\/\/[^\s]+|www\.[^\s]+/gi) || [];
  if (links.length) matches.push({ label: "Link included", detail: "A link is present. Its destination and ownership need to be checked independently." });
  const score = Math.min(96, matches.reduce((n, m) => n + (m.label === "Sensitive information request" ? 40 : 20), 8));
  const level = score >= 60 ? "High concern" : score >= 30 ? "Needs review" : "Low concern";
  return {
    score, level, matches,
    summary: matches.length
      ? "This content contains signals commonly associated with deceptive or risky messages. These signals are not proof of fraud; verify the sender and request independently."
      : "No strong warning patterns were detected by this basic scan. That does not prove the content is genuine. Check the sender and any claims through trusted channels.",
    actions: ["Do not share passwords, OTPs, PINs or payment details.", "Avoid opening unexpected links or attachments.", "Contact the organisation using a number or website you already know is genuine."]
  };
}

function assessUrl(raw) {
  let parsed;
  try { parsed = new URL(raw.startsWith("http") ? raw : `https://${raw}`); }
  catch { return { score: 0, level: "Unable to assess", matches: [{ label: "Invalid URL", detail: "Enter a complete, valid web address." }], summary: "The address could not be parsed.", actions: ["Check the spelling and try again."] }; }
  const host = parsed.hostname.toLowerCase();
  const flags = [];
  if (parsed.protocol !== "https:") flags.push({ label: "No HTTPS connection", detail: "The address does not use HTTPS. This alone does not prove a site is malicious." });
  if (/(\d{1,3}\.){3}\d{1,3}/.test(host)) flags.push({ label: "IP address used as host", detail: "The address uses a numeric IP instead of a recognisable domain name." });
  if (host.includes("xn--")) flags.push({ label: "Punycode domain", detail: "The domain uses an encoded format that can sometimes make lookalike names harder to notice." });
  if (host.split(".").length > 4) flags.push({ label: "Unusually nested subdomains", detail: "Several subdomain levels can make the actual registered domain less obvious." });
  if (/@/.test(raw)) flags.push({ label: "At-symbol in address", detail: "An at-symbol can make the visible part of a URL differ from the actual host." });
  if (/[a-z0-9-]{25,}/i.test(host)) flags.push({ label: "Long or unusual hostname", detail: "The hostname is unusually long. Compare it with the organisation's known official domain." });
  const score = Math.min(90, flags.length * 22 + (parsed.protocol !== "https:" ? 10 : 0));
  return {
    score, level: score >= 55 ? "High concern" : score >= 25 ? "Needs review" : "Low concern",
    matches: flags.length ? flags : [{ label: "No obvious URL pattern flagged", detail: "This basic check did not find common structural warning signs. It does not confirm that the website is safe." }],
    summary: "This is a lightweight URL-structure check only. It does not visit the website, verify ownership, or query a live threat-intelligence database.",
    actions: ["Do not enter credentials or payment details unless you independently trust the site.", "Check the registered domain carefully against the organisation's official website.", "If the link arrived unexpectedly, navigate to the service directly instead."]
  };
}

function App() {
  const [page, setPage] = useState("Overview");
  const [mode, setMode] = useState("Message");
  const [input, setInput] = useState("");
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState(() => {
    try { return JSON.parse(localStorage.getItem("truthlens-history")) || initialHistory; } catch { return initialHistory; }
  });
  const [busy, setBusy] = useState(false);
  const [fileName, setFileName] = useState("");
  const [mobileNav, setMobileNav] = useState(false);
  const [serviceMode, setServiceMode] = useState("Checking services…");

  React.useEffect(() => {
    fetch("/api/health").then(r => r.ok ? r.json() : Promise.reject()).then(d => {
      const active = [d.ai_enabled && "Gemini", d.reputation_enabled && "Live URL checks", d.voice_enabled && "Gnani voice"].filter(Boolean);
      setServiceMode(active.length ? `${active.join(" + ")} connected` : "Demo analysis mode");
    }).catch(() => setServiceMode("Local demo mode"));
  }, []);

  const saveHistory = (entry) => {
    const next = [entry, ...history].slice(0, 12);
    setHistory(next);
    localStorage.setItem("truthlens-history", JSON.stringify(next));
  };

  const runScan = async (overrideText = null, overrideMode = null) => {
    const content = (overrideText ?? input).trim();
    const scanMode = overrideMode ?? mode;
    if (!content) return;
    setBusy(true);
    setResult(null);
    try {
      const response = await fetch("/api/analyze", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind: scanMode.toLowerCase(), content })
      });
      if (!response.ok) throw new Error("API unavailable");
      const data = await response.json();
      const entry = { id: Date.now(), kind: scanMode, title: content.slice(0, 48) + (content.length > 48 ? "…" : ""), status: data.level, score: data.score, time: "Just now" };
      setResult({ ...data, entry }); saveHistory(entry);
      return data;
    } catch {
      // Vite-only preview fallback: keep the app usable without the Python API.
      const data = scanMode === "URL" ? assessUrl(content) : assessText(content);
      data.engine = "Local demo rules";
      const entry = { id: Date.now(), kind: scanMode, title: content.slice(0, 48) + (content.length > 48 ? "…" : ""), status: data.level, score: data.score, time: "Just now" };
      setResult({ ...data, entry }); saveHistory(entry);
      return data;
    } finally { setBusy(false); }
  };

  const scanScreenshot = async (file) => {
    if (!file) return;
    setBusy(true); setResult(null);
    let worker;
    try {
      worker = await createWorker("eng");
      const { data: { text } } = await worker.recognize(file);
      if (!text.trim()) throw new Error("No readable text found in this image.");
      setInput(text.trim()); setMode("Message");
      const response = await fetch("/api/analyze", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ kind: "message", content: text.trim() }) });
      const data = response.ok ? await response.json() : assessText(text.trim());
      const entry = { id: Date.now(), kind: "Screenshot", title: text.trim().slice(0, 48), status: data.level, score: data.score, time: "Just now" };
      setResult({ ...data, entry, extractedText: text.trim() }); saveHistory(entry);
    } catch (err) { setResult({ score: 0, level: "Unable to analyse", matches: [{ label: "Screenshot processing issue", detail: err.message || "Could not read the selected image." }], summary: "Try a clearer screenshot with readable text.", actions: ["Choose a PNG, JPG or WEBP image with visible text."] }); }
    finally { if (worker) await worker.terminate(); setBusy(false); }
  };

  const nav = [
    { label: "Overview", icon: Home },
    { label: "Message scanner", icon: MessageSquareText },
    { label: "URL inspector", icon: Globe },
    { label: "Screenshot scanner", icon: FileImage },
    { label: "Scan history", icon: History },
    { label: "Voice assistant", icon: AudioLines }
  ];

  const choosePage = (label) => {
    setPage(label);
    setResult(null);
    setInput("");
    setFileName("");
    if (label === "URL inspector") setMode("URL");
    else if (label === "Message scanner") setMode("Message");
    setMobileNav(false);
  };

  const startPage = page === "Overview" ? "Message scanner" : page;
  const showScanner = ["Message scanner", "URL inspector", "Screenshot scanner"].includes(page);

  return <div className="app-shell">
    <aside className={`sidebar ${mobileNav ? "open" : ""}`}>
      <div className="brand"><div className="brand-mark"><ScanEye size={23}/></div><span>Truth<span className="brand-light">Lens</span></span></div>
      <div className="workspace-label">WORKSPACE</div>
      <nav>{nav.map(item => <button key={item.label} className={`nav-item ${page === item.label ? "active" : ""}`} onClick={() => choosePage(item.label)}><item.icon size={18}/><span>{item.label}</span>{item.label === "Scan history" && <span className="nav-count">{history.length}</span>}</button>)}</nav>
      <div className="sidebar-bottom">
        <button className="voice-card voice-card-button" onClick={() => choosePage("Voice assistant")}><div className="voice-icon"><AudioLines size={18}/></div><div><b>Voice assistant</b><small>Gnani · speech in and out</small></div><span className="live-dot"/></button>
        <button className="nav-item muted" onClick={() => alert("Settings will be added in the next iteration.")}><Settings2 size={18}/>Settings</button>
        <div className="profile"><div className="avatar">TL</div><div><b>TruthLens user</b><small>Personal workspace</small></div><ChevronDown size={16}/></div>
      </div>
    </aside>

    <main className="main">
      <header className="topbar">
        <button className="mobile-menu icon-button" onClick={() => setMobileNav(!mobileNav)}><Menu size={20}/></button>
        <div className="crumb">Workspace <span>/</span> <b>{page}</b></div>
        <div className="top-actions"><div className="secure-pill"><span/> {serviceMode}</div><button className="icon-button" title="Notifications"><Bell size={18}/></button><div className="avatar small">TL</div></div>
      </header>

      <div className="content">
        {page === "Overview" && <Overview history={history} onStart={choosePage}/>}
        {showScanner && <Scanner page={page} mode={mode} setMode={setMode} input={input} setInput={setInput} result={result} busy={busy} runScan={runScan} scanScreenshot={scanScreenshot} fileName={fileName} setFileName={setFileName}/>}
        {page === "Scan history" && <HistoryPage history={history}/>}
        {page === "Voice assistant" && <VoiceAssistant onAnalyze={runScan} />}
      </div>
      <footer className="footer"><span>TRUTHLENS</span><span>Don't just trust. Verify.</span><span><ShieldCheck size={13}/> Privacy-first demo</span></footer>
    </main>
  </div>;
}

function Overview({ history, onStart }) {
  return <>
    <div className="welcome-row"><div><div className="eyebrow"><Sparkles size={14}/> YOUR DIGITAL SAFETY SPACE</div><h1>See beyond<br/><em>the message.</em></h1><p className="lead">A clearer way to understand suspicious messages, links and online content. Check the signals before you take action.</p><div className="welcome-buttons"><button className="primary-btn" onClick={() => onStart("Message scanner")}><ScanEye size={17}/> Scan something <ArrowRight size={16}/></button><button className="secondary-btn" onClick={() => onStart("URL inspector")}><Globe size={17}/> Inspect a URL</button></div></div><div className="hero-art"><div className="orbit orbit-one"/><div className="orbit orbit-two"/><div className="hero-shield"><ShieldCheck size={72}/><div className="shield-spark">✦</div></div><div className="float-tag tag-top"><span className="tag-dot green"/> Evidence-led checks</div><div className="float-tag tag-bottom"><Activity size={14}/> Risk signals explained</div></div></div>
    <div className="section-heading"><div><h2>What would you like to check?</h2><p>Choose a scan type to get started.</p></div><span className="section-note"><LockKeyhole size={14}/> Your input stays in this demo</span></div>
    <div className="feature-grid">
      <Feature icon={MessageSquareText} title="Message scanner" desc="Review suspicious SMS, chats and emails for common warning signs." tag="TEXT ANALYSIS" onClick={() => onStart("Message scanner")}/>
      <Feature icon={Globe} title="URL inspector" desc="Check a web address for unusual or potentially misleading URL patterns." tag="LINK CHECK" onClick={() => onStart("URL inspector")}/>
      <Feature icon={FileImage} title="Screenshot scanner" desc="Extract text from a screenshot and check it for common warning signs." tag="IMAGE INPUT" onClick={() => onStart("Screenshot scanner")}/>
    </div>
    <div className="section-heading history-heading"><div><h2>Recent activity</h2><p>Your latest demo scans.</p></div><button className="text-btn" onClick={() => onStart("Scan history")}>View history <ArrowRight size={15}/></button></div>
    <HistoryTable history={history.slice(0, 3)}/>
    <div className="notice"><Info size={17}/><p><b>Important:</b> TruthLens is an early prototype. A low-risk result does not guarantee that content is genuine. Always verify important requests through trusted, independent channels.</p></div>
  </>;
}

function Feature({ icon: Icon, title, desc, tag, onClick }) {
  return <button className="feature-card" onClick={onClick}><div className="feature-top"><div className="feature-icon"><Icon size={20}/></div><ArrowDownRight size={18} className="feature-arrow"/></div><div className="feature-tag">{tag}</div><h3>{title}</h3><p>{desc}</p><span className="feature-link">Open scanner <ArrowRight size={14}/></span></button>;
}

function Scanner({ page, mode, setMode, input, setInput, result, busy, runScan, scanScreenshot, fileName, setFileName }) {
  const isScreenshot = page === "Screenshot scanner";
  const isUrl = page === "URL inspector" || mode === "URL";
  const placeholder = isUrl ? "Paste a URL, for example https://example.com/login" : "Paste the message, email or suspicious text you want to review…";
  return <>
    <div className="page-title"><div className="eyebrow"><ScanEye size={14}/> CONTENT INTELLIGENCE</div><h1>{page}</h1><p>{isScreenshot ? "Upload an image to prepare it for screenshot analysis." : isUrl ? "Inspect the structure of a web address and understand potential warning signs." : "Review a message for common signs of manipulation, impersonation and suspicious requests."}</p></div>
    <div className="scanner-layout">
      <section className="panel input-panel">
        <div className="panel-head"><div><span className="panel-kicker">NEW ANALYSIS</span><h2>{isScreenshot ? "Upload a screenshot" : isUrl ? "Enter a web address" : "Paste content to analyse"}</h2></div><span className="step-chip">STEP 01</span></div>
        {!isScreenshot && <div className="mode-tabs"><button className={!isUrl ? "selected" : ""} onClick={() => setMode("Message")}><MessageSquareText size={15}/> Message</button><button className={isUrl ? "selected" : ""} onClick={() => setMode("URL")}><Globe size={15}/> URL</button></div>}
        {!isScreenshot && !isUrl && <div className="demo-samples"><span>TRY A DEMO SAMPLE</span><button type="button" onClick={() => setInput("URGENT: Your bank account will be suspended today. Share your OTP and password to restore access immediately.")}>Suspicious bank alert</button><button type="button" onClick={() => setInput("Hi team, our project meeting is scheduled for 3 PM tomorrow in Lab 204. Please bring your notes.")}>Ordinary announcement</button></div>}
        {isScreenshot ? <label className="upload-zone"><input type="file" accept="image/png,image/jpeg,image/webp" onChange={e => { const f=e.target.files?.[0]; setFileName(f?.name || ""); if(f) scanScreenshot(f); }}/><div className="upload-icon"><Upload size={24}/></div><b>{fileName || "Drop your screenshot here"}</b><span>or click to browse · PNG, JPG or WEBP</span><small>{fileName ? "Extracting text and checking for warning signs…" : "Text is extracted in your browser before analysis."}</small></label> : <><textarea value={input} onChange={e => setInput(e.target.value)} placeholder={placeholder} rows={8}/><div className="input-meta"><span>{input.length} characters</span><button className="clear-btn" onClick={() => setInput("")}><X size={13}/> Clear</button></div></>}
        <div className="privacy-line"><LockKeyhole size={14}/> Your content is sent to the configured local backend for analysis.</div>
        <button className="primary-btn scan-button" disabled={busy || isScreenshot || !input.trim()} onClick={() => runScan()}>{busy ? <><span className="spinner"/> Analysing signals…</> : isScreenshot ? <><Upload size={17}/> Select an image above</> : <><Sparkles size={17}/> Analyse with TruthLens <ArrowRight size={16}/></>}</button>
      </section>
      <aside className="panel side-panel"><div className="side-panel-icon"><Shield size={21}/></div><h3>What TruthLens looks for</h3><ul><li><Check size={15}/> Urgency and pressure tactics</li><li><Check size={15}/> Requests for sensitive information</li><li><Check size={15}/> Suspicious links and claims</li><li><Check size={15}/> Unexpected payments or rewards</li></ul><div className="side-divider"/><div className="mini-note"><Info size={15}/><span>Signals are indicators, not proof. Always verify the source independently.</span></div></aside>
    </div>
    {result && <ResultCard result={result}/>}
    {!result && <div className="empty-result"><div className="empty-icon"><FileSearch size={25}/></div><div><b>Your analysis will appear here</b><p>Submit content to see the detected signals, explanation and recommended next steps.</p></div></div>}
  </>;
}

function ResultCard({ result }) {
  const color = result.score >= 60 ? "red" : result.score >= 30 ? "amber" : "green";
  return <section className="panel result-panel"><div className="result-head"><div><span className="panel-kicker">ANALYSIS COMPLETE</span><h2>What we found</h2></div><span className={`risk-pill ${color}`}><span/> {result.level}</span></div><div className="result-summary"><div className={`score-ring ${color}`}><strong>{result.score}</strong><small>signal score</small></div><div className="summary-copy"><h3>{result.level}</h3><p>{result.summary}</p></div></div><div className="result-columns"><div><h4>Detected signals <span>{result.matches.length}</span></h4>{result.matches.map((m,i) => <div className="signal" key={i}><AlertTriangle size={16}/><div><b>{m.label}</b><p>{m.detail}</p></div></div>)}</div><div><h4>Recommended next steps</h4>{result.actions.map((a,i) => <div className="action" key={i}><span>{i+1}</span><p>{a}</p></div>)}</div></div><div className="result-disclaimer"><Info size={15}/> {result.engine || "Analysis engine"}. {result.reputation_checked ? `Google Safe Browsing v5 checked the submitted URL(s): ${result.reputation_matches || 0} threat match(es). ` : result.reputation_available === false ? "Live reputation service could not be reached. " : "Live reputation checking is not configured or no URL was present. "}Findings are indicators, not proof of fraud. Verify important claims independently.</div></section>;
}

function audioBlobToWav(blob) {
  return new Promise(async (resolve, reject) => {
    let context;
    try {
      const bytes = await blob.arrayBuffer();
      context = new (window.AudioContext || window.webkitAudioContext)();
      const decoded = await context.decodeAudioData(bytes);
      const channels = decoded.numberOfChannels;
      const sampleRate = decoded.sampleRate;
      const frames = decoded.length;
      const pcm = new ArrayBuffer(44 + frames * channels * 2);
      const view = new DataView(pcm);
      const write = (offset, value) => [...value].forEach((c, i) => view.setUint8(offset + i, c.charCodeAt(0)));
      write(0, "RIFF"); view.setUint32(4, 36 + frames * channels * 2, true); write(8, "WAVE");
      write(12, "fmt "); view.setUint32(16, 16, true); view.setUint16(20, 1, true);
      view.setUint16(22, channels, true); view.setUint32(24, sampleRate, true);
      view.setUint32(28, sampleRate * channels * 2, true); view.setUint16(32, channels * 2, true);
      view.setUint16(34, 16, true); write(36, "data"); view.setUint32(40, frames * channels * 2, true);
      let offset = 44;
      for (let i = 0; i < frames; i++) for (let ch = 0; ch < channels; ch++) {
        const sample = Math.max(-1, Math.min(1, decoded.getChannelData(ch)[i]));
        view.setInt16(offset, sample < 0 ? sample * 0x8000 : sample * 0x7fff, true); offset += 2;
      }
      await context.close(); resolve(new Blob([pcm], { type: "audio/wav" }));
    } catch (error) { if (context) await context.close().catch(() => {}); reject(error); }
  });
}

function VoiceAssistant({ onAnalyze }) {
  const [recording, setRecording] = useState(false);
  const [busy, setBusy] = useState(false);
  const [transcript, setTranscript] = useState("");
  const [language, setLanguage] = useState("en-IN");
  const [status, setStatus] = useState("Ready when you are. Record a short message to begin.");
  const [error, setError] = useState("");
  const [audioUrl, setAudioUrl] = useState("");
  const recorderRef = useRef(null);
  const streamRef = useRef(null);
  const chunksRef = useRef([]);
  const timerRef = useRef(null);

  const startRecording = async () => {
    setError(""); setTranscript(""); setAudioUrl("");
    try {
      if (!navigator.mediaDevices?.getUserMedia || !window.MediaRecorder) throw new Error("This browser does not support microphone recording. Try the latest Chrome or Edge.");
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      streamRef.current = stream;
      const recorder = new MediaRecorder(stream);
      recorderRef.current = recorder; chunksRef.current = [];
      recorder.ondataavailable = event => { if (event.data.size) chunksRef.current.push(event.data); };
      recorder.onstop = async () => {
        clearTimeout(timerRef.current);
        stream.getTracks().forEach(track => track.stop());
        setRecording(false); setBusy(true); setStatus("Preparing your recording for Gnani…");
        try {
          const raw = new Blob(chunksRef.current, { type: recorder.mimeType || "audio/webm" });
          const wav = await audioBlobToWav(raw);
          const form = new FormData(); form.append("audio_file", wav, "truthlens-recording.wav");
          setStatus("Transcribing with Gnani Prisma…");
          const response = await fetch("/api/voice/transcribe", { method: "POST", body: form });
          const data = await response.json();
          if (!response.ok) throw new Error(data.detail || "Speech recognition failed.");
          setTranscript(data.transcript);
          if (data.detected_language_code) setLanguage(data.detected_language_code);
          setStatus(`Transcribed successfully${data.detected_language_code ? ` · ${data.detected_language_code}` : ""}. Review the text, then analyse it.`);
        } catch (err) { setError(err.message || "Could not process the recording."); setStatus("Recording could not be processed."); }
        finally { setBusy(false); }
      };
      recorder.start(); setRecording(true); setStatus("Listening… Speak clearly, then stop. Maximum 25 seconds.");
      timerRef.current = setTimeout(() => { if (recorder.state === "recording") recorder.stop(); }, 25000);
    } catch (err) { setError(err.message || "Microphone permission was not available."); }
  };

  const stopRecording = () => { if (recorderRef.current?.state === "recording") recorderRef.current.stop(); };

  const analyzeAndSpeak = async () => {
    if (!transcript.trim()) return;
    setBusy(true); setError(""); setAudioUrl("");
    try {
      setStatus("Checking your spoken message with TruthLens…");
      const result = await onAnalyze(transcript.trim(), "Message");
      const spoken = `${result.level}. ${result.summary} Recommended next step: ${(result.actions || []).slice(0, 2).join(" ")}`.slice(0, 1700);
      setStatus("Generating spoken explanation with Gnani Timbre…");
      const response = await fetch("/api/voice/speak", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text: spoken, language: language || "en-IN" }) });
      if (!response.ok) { const data = await response.json(); throw new Error(data.detail || "Text-to-speech failed."); }
      const url = URL.createObjectURL(await response.blob()); setAudioUrl(url);
      setStatus("Analysis complete. Your spoken explanation is ready.");
      const player = new Audio(url); await player.play();
    } catch (err) { setError(err.message || "Could not complete the voice analysis."); setStatus("Voice response could not be generated."); }
    finally { setBusy(false); }
  };

  React.useEffect(() => () => { clearTimeout(timerRef.current); streamRef.current?.getTracks().forEach(t => t.stop()); if (audioUrl) URL.revokeObjectURL(audioUrl); }, [audioUrl]);

  return <>
    <div className="page-title"><div className="eyebrow"><AudioLines size={14}/> GNANI VOICE INTEGRATION</div><h1>Talk to TruthLens</h1><p>Speak in a supported Indian language or English. TruthLens transcribes your recording, checks the message and reads the explanation aloud.</p></div>
    <div className="voice-layout">
      <section className="panel voice-main-panel">
        <div className="voice-orb"><AudioLines size={38}/></div>
        <h2>{recording ? "I'm listening…" : busy ? "Working on it…" : "Ask TruthLens"}</h2>
        <p className="voice-status">{status}</p>
        <button className={`record-button ${recording ? "recording" : ""}`} disabled={busy} onClick={recording ? stopRecording : startRecording}>
          {recording ? <><span className="record-square"/> Stop recording</> : <><Mic size={18}/> Start speaking</>}
        </button>
        <div className="voice-language"><label htmlFor="voice-language">Response language</label><select id="voice-language" value={language} onChange={e => setLanguage(e.target.value)}><option value="en-IN">English</option><option value="ml-IN">മലയാളം (Malayalam)</option></select><span>Speech recognition automatically detects the spoken language. Choose the language for the spoken reply.</span></div>
        <div className="voice-hint"><Info size={14}/> Your browser will ask for microphone permission. Recordings are sent to the TruthLens backend for Gnani transcription.</div>
        {error && <div className="voice-error"><AlertCircle size={15}/>{error}</div>}
        <div className="voice-transcript"><div className="voice-transcript-head"><b>Recognised speech</b><span>{transcript.length} characters</span></div><textarea value={transcript} onChange={e => setTranscript(e.target.value)} placeholder="Your transcribed words will appear here. You can edit them before analysis…" rows={5}/><button className="primary-btn scan-button" disabled={busy || !transcript.trim()} onClick={analyzeAndSpeak}><Sparkles size={16}/> Analyse and read result aloud <ArrowRight size={15}/></button></div>
        {audioUrl && <audio className="voice-audio" controls src={audioUrl}/>}
      </section>
      <aside className="panel side-panel"><div className="side-panel-icon"><ShieldCheck size={21}/></div><h3>How voice mode works</h3><ul><li><Check size={15}/> Gnani Prisma converts speech into text</li><li><Check size={15}/> TruthLens checks the recognised message</li><li><Check size={15}/> Gnani Timbre speaks the explanation</li></ul><div className="side-divider"/><div className="mini-note"><Info size={15}/><span>Short recordings work best. Review the transcript before analysis in case speech recognition makes a mistake.</span></div></aside>
    </div>
  </>;
}

function HistoryPage({ history }) {
  return <><div className="page-title"><div className="eyebrow"><History size={14}/> YOUR ACTIVITY</div><h1>Scan history</h1><p>Review recent analyses stored in this browser.</p></div><div className="panel history-panel"><HistoryTable history={history}/></div><div className="notice"><Info size={17}/><p>History is stored locally in this browser for this prototype. It is not synced to an account or cloud database.</p></div></>;
}

function HistoryTable({ history }) {
  return <div className="history-table"><div className="table-head"><span>CONTENT</span><span>TYPE</span><span>RESULT</span><span>TIME</span></div>{history.map(item => <div className="table-row" key={item.id}><div className="history-title"><div className="history-icon">{item.kind === "URL" ? <Globe size={16}/> : <MessageSquareText size={16}/>}</div><b>{item.title}</b></div><span className="type-text">{item.kind}</span><span className={`table-status ${item.score >= 60 ? "red" : item.score >= 30 ? "amber" : "green"}`}><i/>{item.status}</span><span className="time-text">{item.time}</span></div>)}{!history.length && <div className="no-history">No scans yet. Your completed scans will appear here.</div>}</div>;
}

createRoot(document.getElementById("root")).render(<App/>);
