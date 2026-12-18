"use client";
import { useState, useEffect, useRef } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Database,
  FileSearch,
  Layers,
  LayoutDashboard,
  Link2,
  Lock,
  Radio,
  ShieldCheck,
} from "lucide-react";
import Guide from "./Signal";
import ScanGlobe from "./ScanGlobe";
import Report, { type Result } from "./Report";
import dynamic from "next/dynamic";
import type { Tool } from "./Tools";
import { identify, type Candidate } from "./indicators";

const Tools = dynamic(() => import("./Tools"));

// Animate the placeholder only. The input's value and accessible name remain stable.
const hints = ["domain", "IP address", "URL", "file hash"];
function useHint(active: boolean) {
  const [hint, setHint] = useState("Check domain");
  useEffect(() => {
    const reduced = matchMedia("(prefers-reduced-motion: reduce)");
    let timer: number;
    function start() {
      clearTimeout(timer);
      setHint("Check domain");
      if (reduced.matches || !active) return;
      let index = 0,
        length = hints[0].length,
        deleting = true;
      function tick() {
        length += deleting ? -1 : 1;
        setHint("Check " + hints[index].slice(0, length));
        let delay = deleting ? 53 : 90;
        if (!length) {
          index = (index + 1) % hints.length;
          deleting = false;
          delay = 190;
        } else if (length === hints[index].length) {
          deleting = true;
          delay = 1750;
        }
        timer = window.setTimeout(tick, delay);
      }
      timer = window.setTimeout(tick, 1750);
    }
    start();
    reduced.addEventListener("change", start);
    return () => {
      clearTimeout(timer);
      reduced.removeEventListener("change", start);
    };
  }, [active]);
  return hint;
}

type Scan = { target: string; providers: string[] };

function Scanning({ scan, back }: { scan: Scan; back: () => void }) {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const start = performance.now();
    const timer = window.setInterval(() => {
      setSeconds(Math.floor((performance.now() - start) / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  return (
    <article className="scanning">
      <button className="scanBack" onClick={back}>
        <ArrowLeft size={16} /> Back
      </button>
      <section className="scanStage" role="status">
        <ScanGlobe />
        <h1 className={scan.target.length > 32 ? "digest" : undefined}>
          {scan.target}
        </h1>
        <p>
          <span>Scanning for threats…</span>
          <time aria-hidden="true">{seconds}s</time>
        </p>
        <small>{scan.providers.join(" · ")}</small>
      </section>
    </article>
  );
}

const indicatorKinds = [
  { label: "URL host", matches: (t?: string) => t === "URL host" },
  { label: "Domain", matches: (t?: string) => t === "Domain" },
  { label: "IPv4 / IPv6", matches: (t?: string) => t === "IPv4" || t === "IPv6" },
  { label: "SHA-256", matches: (t?: string) => t === "SHA-256" },
];

export default function Page() {
  const [tool, setTool] = useState<Tool | null>(null);
  const [feeds, setFeeds] = useState(false);
  const [input, setInput] = useState("");
  const [focused, setFocused] = useState(false);
  const [routes, setRoutes] = useState<Record<string, string[]>>({});
  const [error, setError] = useState("");
  const [scan, setScan] = useState<Scan | null>(null);
  const busy = !!scan;
  const [result, setResult] = useState<Result | null>(null);
  const hint = useHint(!tool && !focused && !input && !result && !busy);
  const ref = useRef<HTMLInputElement>(null),
    seq = useRef(0);
  useEffect(() => {
    // Consume the one-shot dashboard action before any async work or React remount.
    if (location.pathname === "/dashboard/ioc%20checker") {
      try {
        const raw = sessionStorage.getItem("pendingFeedCheck");
        sessionStorage.removeItem("pendingFeedCheck");
        if (raw) {
          const { value, recipients, at } = JSON.parse(raw);
          const item = identify(value);
          const age = Date.now() - at;
          if (item && age >= 0 && age < 60000 && Array.isArray(recipients) && recipients.length) {
            setInput(value);
            void run(item, recipients);
          } else setError("Check expired. Reopen the record to try again.");
        }
      } catch {
        setError("Could not read the dashboard selection. Paste the indicator to check it.");
      }
    }
    const controller = new AbortController();
    fetch("/api/config", { signal: controller.signal })
      .then((response) => (response.ok ? response.json() : null))
      .then((config) => {
        if (config?.live) {
          setRoutes(config.routes);
          setFeeds(!!config.feeds);
        }
      })
      .catch(() => {}); // Retry on submission if startup is slow.
    return () => controller.abort();
  }, []);

  function reset() {
    setTool(null);
    seq.current++;
    setScan(null);

    setInput("");
    setError("");
    setResult(null);
  }
  async function run({ value: target, kind }: Candidate, approved?: string[]) {
    const ticket = ++seq.current;
    setScan({
      target,
      providers: approved ?? routes[kind] ?? [],
    });
    window.scrollTo(0, 0);
    setError("");
    setResult(null);
    try {
      let recipients = approved ?? routes[kind];
      if (!recipients) {
        const config = await fetch("/api/config");
        if (!config.ok)
          throw Error("Live checks unavailable. Refresh to retry.");
        const data = await config.json();
        if (ticket !== seq.current) return;
        if (!data.live) throw Error("Live checks are unavailable.");
        setRoutes(data.routes);
        setFeeds(!!data.feeds);
        recipients = data.routes[kind];
        setScan((s) => s && { ...s, providers: recipients ?? [] });
      }
      if (!recipients?.length)
        throw Error("No providers available for this indicator.");
      const response = await fetch("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ value: target, recipients }),
        signal: AbortSignal.timeout(20000),
      });
      if (response.status === 429) {
        const wait = response.headers.get("Retry-After");
        throw Error(
          wait
            ? `Another check just started. Try again in ${wait} seconds.`
            : "Daily check limit reached. Try again after midnight UTC.",
        );
      }
      if (!response.ok)
        throw Error(
          response.status === 400
            ? "Only a public host or SHA-256 is eligible."
            : "Check unavailable. Try again later.",
        );
      const data = await response.json();
      if (ticket === seq.current) {
        setResult(data);
        window.scrollTo(0, 0);
      }
    } catch (e) {
      if (ticket === seq.current)
        setError(e instanceof Error ? e.message : "Check unavailable");
    } finally {
      if (ticket === seq.current) setScan(null);
    }
  }
  function submit() {
    if (busy) return;
    const v = input.trim();
    if (!v) return setError("Enter a URL, domain, IP address or SHA-256 hash.");
    const item = identify(v);
    if (!item)
      return setError(
        "Use a public domain, IP, HTTP(S) link without credentials or SHA-256 hash.",
      );
    return run(item);
  }

  const detected = input.trim() ? identify(input.trim()) : null;
  const providerList = Array.from(
    new Set(Object.values(routes).flat()),
  );

  return (
    <>
      <header className="siteHeader">
        <div className="wrap nav">
          <div className="brandGroup">
            <button
              suppressHydrationWarning
              className="brand"
              aria-label="ProbeSafe"
              onClick={() => reset()}
            >
              <img
                src="/probesafe.svg"
                width="154"
                height="23"
                alt="ProbeSafe"
              />
            </button>
            <span className="brandBadge">
              <i aria-hidden="true" />
              IOC Triage
            </span>
          </div>
          <nav className="navActions" aria-label="Primary navigation">
            <button
              suppressHydrationWarning
              className={!tool ? "navPill active" : "navPill"}
              onClick={() => {
                reset();
                window.scrollTo(0, 0);
              }}
            >
              <ShieldCheck size={15} />
              <span className="hideMobile">Checker</span>
            </button>
            <button
              suppressHydrationWarning
              className={tool === "Bulk check" ? "navPill active" : "navPill"}
              onClick={() => {
                reset();
                setTool("Bulk check");
                window.scrollTo(0, 0);
              }}
            >
              <Layers size={15} />
              <span className="hideMobile">Bulk</span>
            </button>
            <button
              suppressHydrationWarning
              className={tool === "Extract IOCs" ? "navPill active" : "navPill"}
              onClick={() => {
                reset();
                setTool("Extract IOCs");
                window.scrollTo(0, 0);
              }}
            >
              <FileSearch size={15} />
              <span className="hideMobile">Extract</span>
            </button>
            <a href="/dashboard" className="navPill dashboardLink">
              <LayoutDashboard size={15} />
              <span>Dashboard</span>
            </a>
            <a
              className="githubLink"
              href="https://github.com/shubhamrawat-gh/Trust-Issues"
              target="_blank"
              rel="noopener noreferrer"
              aria-label="Open source repository on GitHub in a new tab"
              title="View on GitHub"
            >
              <img src="/github.svg" width="20" height="20" alt="" />
            </a>
          </nav>
        </div>
      </header>
      <main className={result || scan || tool ? "wrap" : undefined}>
        {tool ? (
          <Tools
            key={tool}
            mode={tool}
            feeds={feeds}
            routes={routes}
            back={reset}
          />
        ) : scan ? (
          <Scanning scan={scan} back={reset} />
        ) : result ? (
          <Report
            r={result}
            url={/^https?:/i.test(input.trim())}
            clear={() => {
              reset();
              window.scrollTo(0, 0);
              requestAnimationFrame(() =>
                ref.current?.focus({ preventScroll: true }),
              );
            }}
          />
        ) : (
          <>
            <section className="wrap hero">
              <article className="heroMain">
                <div className="heroEyebrow">
                  <ShieldCheck size={14} />
                  Zero-execution reputation lookup
                </div>
                <h1>
                  Check a suspicious <span>link or address.</span>
                </h1>
                <p className="intro">
                  Review threat reports for a URL, domain, IP address or file
                  hash without opening the destination.
                </p>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (
                      !window.matchMedia("(prefers-reduced-motion: reduce)")
                        .matches
                    ) {
                      const button = e.currentTarget.querySelector("button");
                      button?.animate(
                        [
                          { transform: "scale(.94)" },
                          { transform: "scale(1.035)", offset: 0.6 },
                          { transform: "scale(1)" },
                        ],
                        { duration: 270, easing: "ease-out" },
                      );
                      button?.querySelector("svg")?.animate(
                        [
                          { transform: "translateX(0)" },
                          {
                            transform: "translateX(7px)",
                            opacity: 0,
                            offset: 0.4,
                          },
                          {
                            transform: "translateX(-6px)",
                            opacity: 0,
                            offset: 0.41,
                          },
                          { transform: "translateX(0)" },
                        ],
                        { duration: 260 },
                      );
                    }
                    submit();
                  }}
                >
                  <div className="entry">
                    <Link2 size={20} />
                    <input
                      suppressHydrationWarning
                      autoComplete="off"
                      spellCheck={false}
                      ref={ref}
                      aria-label="URL, domain, IP address or file hash"
                      placeholder={focused ? "Paste an indicator" : hint}
                      onFocus={() => setFocused(true)}
                      onBlur={() => setFocused(false)}
                      value={input}
                      onChange={(e) => {
                        setInput(e.target.value);
                        setError("");
                      }}
                    />
                    <button suppressHydrationWarning className="black">
                      Check
                      <ArrowRight size={17} />
                    </button>
                  </div>
                  <div className="typeChips" aria-hidden="true">
                    {indicatorKinds.map(({ label, matches }) => (
                      <span
                        key={label}
                        className={
                          matches(detected?.type)
                            ? "typeChip active"
                            : "typeChip"
                        }
                      >
                        {label}
                      </span>
                    ))}
                  </div>
                  {error && (
                    <p className="warn" role="alert">
                      {error}
                    </p>
                  )}
                </form>
                <nav className="toolLinks" aria-label="Investigation tools">
                  <button
                    suppressHydrationWarning
                    className="toolTile"
                    onClick={() => {
                      reset();
                      setTool("Bulk check");
                      window.scrollTo(0, 0);
                    }}
                  >
                    <Layers size={16} />
                    Bulk check
                  </button>
                  <button
                    suppressHydrationWarning
                    className="toolTile"
                    onClick={() => {
                      reset();
                      setTool("Extract IOCs");
                      window.scrollTo(0, 0);
                    }}
                  >
                    <FileSearch size={16} />
                    Extract IOCs
                  </button>
                </nav>
              </article>

              <aside className="heroDeck" aria-label="Inspection telemetry">
                <div className="deckHeader">
                  <strong>Inspection Telemetry</strong>
                  <span className="deckStatus">
                    <i aria-hidden="true" />
                    {providerList.length ? "Ready" : "Standby"}
                  </span>
                </div>
                <div className="deckGrid">
                  <div className="deckStat">
                    <small>Configured providers</small>
                    <strong>
                      {providerList.length ? providerList.length : "—"}
                    </strong>
                  </div>
                  <div className="deckStat">
                    <small>Local threat feeds</small>
                    <strong>{feeds ? "Active" : "Optional"}</strong>
                  </div>
                </div>
                <div className="deckList">
                  <div className="deckRow">
                    <Lock size={16} />
                    <span>
                      <strong>Host-only links:</strong> URL paths, query strings
                      and credentials never leave your browser.
                    </span>
                  </div>
                  <div className="deckRow">
                    <Radio size={16} />
                    <span>
                      <strong>Read-only scoring:</strong> Multi-source verdicts
                      prioritize review without blocking traffic.
                    </span>
                  </div>
                  <div className="deckRow">
                    <Database size={16} />
                    <span>
                      <strong>Zero stored history:</strong> Files and pasted
                      logs stay in this tab; only selected values are checked.
                    </span>
                  </div>
                </div>
              </aside>
            </section>
            <Guide routes={routes} feeds={feeds} />
          </>
        )}
      </main>
    </>
  );
}
