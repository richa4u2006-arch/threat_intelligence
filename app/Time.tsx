import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { localTime, relativeAge, timelineEvents } from "./timestamps";
import { Copy } from "lucide-react";
import type { Result } from "./Report";

export function CopyValue({
  value,
  label = "Copy",
}: {
  value: string;
  label?: string;
}) {
  const [status, setStatus] = useState("");
  return (
    <button
      className="copyValue"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setStatus("Copied");
        } catch {
          setStatus("Copy blocked");
        }
        setTimeout(() => setStatus(""), 2000);
      }}
    >
      <Copy size={14} />
      {status || label}
    </button>
  );
}

const Clock = createContext<number | null>(null);

// Share one minute tick across all timestamps in a result or batch.
export function ScanClock({ children }: { children: ReactNode }) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now() / 1000), 60000);
    return () => window.clearInterval(timer);
  }, []);
  return <Clock.Provider value={now}>{children}</Clock.Provider>;
}

export function ScanTime({ seconds }: { seconds: number }) {
  const now = useContext(Clock);
  const date = new Date(seconds * 1000);
  if (!Number.isFinite(date.getTime())) return null;
  return (
    <time
      className="scanTime"
      dateTime={date.toISOString()}
      title={date.toUTCString()}
    >
      {localTime(seconds)}{" "}
      <span>{relativeAge(seconds, now ?? Date.now() / 1000)}</span>
    </time>
  );
}

export function Timeline({ r }: { r: Result }) {
  return (
    <section className="reportBlock">
      <h2>Threat timeline</h2>
      <p>
        Times use your local time zone. Feed imports and report generation are
        separate from provider observations.
      </p>
      <ol className="timeline">
        {timelineEvents(r).map((e) => (
          <li key={e.source + e.label}>
            <div>
              <strong>{e.label}</strong>
              <small>{e.source}</small>
            </div>
            <ScanTime seconds={e.stamp} />
          </li>
        ))}
      </ol>
    </section>
  );
}

const meaning: Record<string, string> = {
  ransomware: "Ransomware can lock files and demand payment.",
  trojan: "A trojan can disguise malicious software as a useful program.",
  spyware: "Spyware can collect private information without consent.",
  infostealer: "An information stealer can collect passwords and session data.",
  worm: "A worm can spread between devices.",
  keylogger: "A keylogger can capture passwords and other typed text.",
  rat: "A remote access trojan can allow someone else to control a device.",
  adware: "Adware can display unwanted advertisements.",
  rootkit: "A rootkit can conceal malicious activity.",
  botnet: "A botnet can let an operator coordinate compromised devices.",
};

export function Classification({ r }: { r: Result }) {
  const fields = r.rows.filter(
    (row) => Object.keys(row.classification ?? {}).length,
  );
  const types = new Set(
    fields.flatMap((row) =>
      (row.classification.Category || "").toLowerCase().split(", "),
    ),
  );
  return (
    <section className="reportBlock">
      <h2>Threat classification</h2>
      <p>
        {fields.length
          ? "Each source uses its own labels. A match alone cannot confirm an infection."
          : "No source supplied classification details for this check."}
      </p>
      {fields.map((row) => (
        <div className="classRow" key={row.name}>
          <strong>
            {row.name}
            {row.stale ? " · Historical" : ""}
          </strong>
          <dl>
            {Object.entries(row.classification).map(([name, value]) => (
              <div key={name}>
                <dt>{name}</dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
        </div>
      ))}
      {Array.from(types)
        .filter((type) => Object.hasOwn(meaning, type))
        .map((type) => (
          <p key={type}>{meaning[type]}</p>
        ))}
    </section>
  );
}
