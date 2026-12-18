import { useEffect, useRef, useState } from "react";
import {
  Bug,
  Database,
  FileCheck2,
  FileWarning,
  Fingerprint,
  Globe2,
  Link2Off,
  Network,
  ShieldAlert,
} from "lucide-react";

const flows = [
  [Bug, "Malware", "Engine verdicts"],
  [Link2Off, "Phishing link", "Domain report"],
  [FileWarning, "Suspicious file", "Hash report"],
  [ShieldAlert, "IP abuse", "Abuse history"],
] as const;

// Keep adjacent cards in separate bands. Choose a new height only offscreen.
const delays = [-1.58, -5.25, -8.58, -12.33];
function placeCard(card: HTMLElement, index: number) {
  const direction = index % 2 ? 1 : -1;
  card.style.setProperty("--lane", String(direction * (0.48 + Math.random() * 0.52)));
}

// Interpolate between random samples instead of re-rolling dots every frame.
function makeWave() {
  const samples = Float32Array.from({ length: 2048 }, () => Math.random());
  function noise(x: number) {
    const i = Math.floor(x);
    const t = x - i;
    const a = samples[i & 2047];
    return a + (samples[(i + 1) & 2047] - a) * t * t * (3 - 2 * t);
  }
  return { noise, offset: 0 };
}

function SignalWave({ visible }: { visible: boolean }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const pattern = useRef<ReturnType<typeof makeWave> | null>(null);
  useEffect(() => {
    const canvas = ref.current!;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const reduced = matchMedia("(prefers-reduced-motion: reduce)");
    const wave = pattern.current ??= makeWave();
    const { noise } = wave;
    let frame = 0, last = 0;
    function paint() {
      const w = canvas.clientWidth, h = canvas.clientHeight;
      ctx!.clearRect(0, 0, w, h);
      ctx!.fillStyle = "#22d3ee";
      // Sample a moving wave on a fixed lattice so every dot stays sharp.
      const step = w < 310 ? 5 : 6;
      const rows = Math.max(1, Math.floor(h / (2 * step)));
      for (let x = 2; x < w; x += step) {
        const u = (x - wave.offset) / Math.max(w, 360);
        const phase = u * 5 + .68 * noise(u * 7);
        const peak = Math.max(0, Math.cos(phase * 2 * Math.PI)) ** 3;
        const ripple = .16 * noise(u * 37 + 137) + .14 * noise(u * 71 + 503);
        const height = .06 + ripple + peak * (.32 + .54 * noise(u * 9 + 87));
        const skew = (noise(u * 23 + 311) - .5) * .46;
        const limit = Math.ceil(rows * height * (1 + Math.abs(skew)));
        for (let row = -limit; row <= limit; row++) {
          const amplitude = rows * height * (1 + Math.sign(row) * skew);
          const strength = Math.max(0, Math.min(1, amplitude - Math.abs(row) + .6));
          const brightness = .52 + .48 * noise(x * 1.37 + row * 43);
          ctx!.globalAlpha = strength * brightness * (.93 - .48 * Math.abs(row) / rows);
          ctx!.fillRect(x, Math.round(h / 2) + row * step, 1.6, 1.6);
        }
      }
    }
    function tick(now: number) {
      wave.offset += Math.min(50, now - last) * .038;
      last = now;
      paint();
      frame = requestAnimationFrame(tick);
    }
    function sync() {
      cancelAnimationFrame(frame);
      canvas.width = canvas.clientWidth * 2;
      canvas.height = canvas.clientHeight * 2;
      ctx!.scale(2, 2);
      last = performance.now();
      paint();
      if (visible && !reduced.matches && !document.hidden) frame = requestAnimationFrame(tick);
    }
    const observer = new ResizeObserver(sync);
    observer.observe(canvas);
    document.addEventListener("visibilitychange", sync);
    reduced.addEventListener("change", sync);
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
      document.removeEventListener("visibilitychange", sync);
      reduced.removeEventListener("change", sync);
    };
  }, [visible]);
  return <canvas ref={ref} className="trace" />;
}

function Filter() {
  const [visible, setVisible] = useState(false);
  const figure = useRef<HTMLElement>(null);
  useEffect(() => {
    figure.current!.querySelectorAll<HTMLElement>(".pass").forEach(placeCard);
    const observer = new IntersectionObserver(([entry]) =>
      setVisible(entry.isIntersecting),
    );
    observer.observe(figure.current!);
    return () => observer.disconnect();
  }, []);
  return (
    <figure ref={figure} className="signal" data-stop={!visible}>
      <figcaption className="flowTitle">
        <span>Threat signals</span>
        <span>Evidence report</span>
      </figcaption>
      <div className="flow incoming" aria-hidden><SignalWave visible={visible} /></div>
      <div className="flow output" aria-hidden><div className="trace" /></div>
      <div className="conveyor" aria-hidden>
        {flows.map(([Icon, label, report], i) => (
          <div
            key={label}
            className="pass"
            style={{ animationDelay: delays[i] + "s" }}
            onAnimationIteration={(event) => {
              if (event.animationName === "flowAcross") placeCard(event.currentTarget, i);
            }}
          >
            <span className="threatCard"><span><Icon size={17} />{label}</span></span>
            <span className="evidenceCard"><span><FileCheck2 size={17} />{report}</span></span>
          </div>
        ))}
      </div>
    </figure>
  );
}

export default function Guide({
  routes,
  feeds,
}: {
  routes: Record<string, string[]>;
  feeds: boolean;
}) {
  const topics = [
    [
      "URLs and domains",
      "For links, only the host leaves your browser. Google’s favicon service also receives the host to look up its icon. Paths, queries and fragments stay private. A host report cannot verify an individual page.",
      routes.domains,
      Globe2,
    ],
    [
      "IP addresses",
      "Check a public IPv4 or IPv6 address for abuse reports. Network details give context and do not affect the risk score.",
      routes.ip_addresses,
      Network,
    ],
    [
      "File hashes",
      "Paste a SHA-256 fingerprint to look up existing reports. Your file stays on your device.",
      routes.files,
      Fingerprint,
    ],
  ] as const;
  return (
    <div className="guideFrame">
      <Filter />
      <section className="guide">
        <div className="guideHead">
          <h2>What gets checked?</h2>
          <p>
            Live checks send the host, IP address or hash to configured providers.
            They may log it.
          </p>
        </div>
        <div className="scopeGrid">
          {topics.map(([name, body, list, Icon]) => (
            <article className="scopeCard" key={name}>
              <div className="scopeCardTop">
                <span className="scopeIcon" aria-hidden="true">
                  <Icon size={17} />
                </span>
                <h3>{name}</h3>
              </div>
              <p>{body}</p>
              <div className="scopeTags">
                {list && list.length > 0 ? (
                  list.map((provider) => (
                    <span className="scopeTag" key={provider}>
                      {provider}
                    </span>
                  ))
                ) : (
                  <span className="scopeTag">
                    {list ? "No providers available" : "Configured on server"}
                  </span>
                )}
              </div>
            </article>
          ))}
        </div>
        {feeds && (
          <div className="feedBanner">
            <Database size={18} />
            <div>
              <strong>Public threat feeds</strong>
              <p>
                Database checks compare exact hosts, IP addresses and file hashes against
                ThreatFox, MalwareBazaar, URLhaus, IPsum, Criminal IP C2 Daily and HaGeZi TIF Mini.
                Feed coverage varies by indicator type. Missing records cannot establish safety.
              </p>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
