import Evidence, { type EvidenceData } from "./Evidence";
import { Classification, ScanClock, ScanTime, Timeline } from "./Time";
import { useState } from "react";
import {
  ArrowLeft,
  Download,
  CircleHelp,
  FileText,
  Globe2,
  Network,
  Fingerprint,
  ChevronDown,
} from "lucide-react";
export type Result = {
  voting?: {
    vote: string;
    positive: number;
    voters: Record<string, boolean>;
    quarantine: boolean;
  };
  databaseOnly?: boolean;
  favicon?: string;
  policy: string;
  drivers: string[];
  subject: string;
  scope: string;
  band: string;
  score: number | null;
  rule: number;
  answered: number;
  action: string;
  at: string;
  explanation: string;
  ai?: string | null;
  network?: string;
  rows: {
    name: string;
    status: string;
    answered: boolean;
    stale: boolean;
    signal: string;
    priority: number | null;
    details?: EvidenceData;
    counts?: { malicious: number; suspicious: number; harmless: number };
    fact: string;
    date: string | null;
    classification?: Record<string, string>;
    timestamp?: number;
    originalEpochs?: Record<string, string>;
    events?: Record<string, number>;
    feed?: boolean;
    match?: boolean;
    snapshot?: number;
  }[];
};

function SubjectIcon({ report }: { report: Result }) {
  const [failed, setFailed] = useState(false);
  if (report.scope === "IP address") return <Network />;
  if (report.scope === "File hash") return <Fingerprint />;
  if (!failed && report.favicon?.startsWith("data:image/png;base64,")) {
    return <img src={report.favicon} alt="" onError={() => setFailed(true)} />;
  }
  return <Globe2 />;
}

function Dial({ score }: { score: number | null }) {
  return (
    <div className="dial">
      <svg viewBox="0 0 180 180" fill="none" aria-hidden="true">
        <circle
          cx="90"
          cy="90"
          r="84"
          pathLength="100"
          stroke="currentColor"
          strokeWidth="6"
          strokeDasharray=".28 .72"
          opacity=".28"
        />
        <circle cx="90" cy="90" r="71" stroke="rgba(148, 163, 184, 0.22)" strokeWidth="10" />
        {!!score && (
          <circle
            className="scoreArc"
            cx="90"
            cy="90"
            r="71"
            pathLength="100"
            transform="rotate(-90 90 90)"
            stroke="currentColor"
            strokeLinecap="round"
            strokeWidth="10"
            strokeDasharray={score + " 100"}
          />
        )}
      </svg>
      <div>
        {score ?? "—"}
        <small>{score === null ? "Unscored" : "out of 100"}</small>
      </div>
    </div>
  );
}
function Findings({ r }: { r: Result }) {
  const vt = r.rows.find((row) => row.counts);
  const counts = vt?.details?.stats || vt?.counts;
  const verdicts = Object.entries(counts ?? {}).filter(
    ([key, n]) =>
      n > 0 || ["malicious", "suspicious", "harmless"].includes(key),
  );
  const hasVerdicts = verdicts.some(([, count]) => count > 0);
  return (
    <section className="sheet findings">
      <div className="eyeline">
        {hasVerdicts ? "VirusTotal verdicts" : "Source coverage"}
        <span>
          {r.answered}/{r.rows.length} sources responded
        </span>
      </div>
      {hasVerdicts ? (
        <>
          <div className="segments" aria-hidden>
            {verdicts.map(([label, n]) => (
              <span key={label} className={label} style={{ flex: n }} />
            ))}
          </div>
          <div className="quantities">
            {verdicts.map(([label, n]) => (
              <div key={label}>
                <strong>{n}</strong>
                <span>
                  <i className={label} />
                  {label}
                </span>
              </div>
            ))}
          </div>
          <small>
            {vt?.stale ? "Outside the scoring window" : "Engine verdicts"}
            {vt?.timestamp && (
              <>
                {" "}
                · <ScanTime seconds={vt.timestamp} />
              </>
            )}
          </small>
        </>
      ) : (
        <div className="coverage">
          {r.rows.map((row) => (
            <div key={row.name}>
              {row.name}
              <span>{row.status}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
export default function Report({
  r,
  url,
  clear,
  backLabel = "New check",
}: {
  backLabel?: string;
  r: Result;
  url: boolean;
  clear: () => void;
}) {
  const details = r.rows.find((row) => row.details)?.details;
  const drivers = r.rows.filter((_, i) => r.drivers.includes("E" + (i + 1)));
  const [download, setDownload] = useState<"idle" | "busy" | "failed">("idle");
  async function getReport() {
    setDownload("busy");
    try {
      const { saveReport } = await import("./reportPdf");
      await saveReport(r, url);
      setDownload("idle");
    } catch {
      setDownload("failed");
    }
  }
  return (
    <ScanClock>
      <article className={"report level" + r.rule} aria-live="polite">
        <div className="toolbar actions">
          <button onClick={clear}>
            <ArrowLeft size={16} />
            {backLabel}
          </button>
          <button disabled={download === "busy"} onClick={getReport}>
            <Download size={16} />
            {download === "busy" ? "Preparing PDF…" : "Get report"}
          </button>
        </div>
        {download === "failed" && (
          <p role="alert" className="warn">
            Could not create the PDF. Try Get report again.
          </p>
        )}
        <div className="eyeline">
          {r.scope} report · <ScanTime seconds={Date.parse(r.at) / 1000} />
        </div>
        <h1 className={r.subject.length > 32 ? "subject digest" : "subject"}>
          <span className="subjectIcon" aria-hidden="true">
            <SubjectIcon report={r} />
          </span>
          <span>{r.subject}</span>
        </h1>
        {url && <p>Host only. The specific page was not checked.</p>}
        {r.databaseOnly && (
          <p>Database check only. No external lookup was requested.</p>
        )}
        {r.network && (
          <p>
            <a href="https://ipinfo.io/" rel="noreferrer">
              IPinfo
            </a>{" "}
            · {r.network}
          </p>
        )}
        <div className="summaryGrid">
          <section className="sheet verdict">
            <div>
              <div className="eyeline">Risk priority</div>
              <h2>{r.band}</h2>
              <p>{r.action}</p>
              {drivers.length > 0 && (
                <small>
                  Based on {drivers.map((row) => row.name).join(" and ")}
                </small>
              )}
            </div>
            <Dial score={r.score} />
          </section>
          <Findings r={r} />
        </div>
        {r.voting && (
          <section className="interpret" aria-label="Provider vote">
            <h2>Provider vote</h2>
            <div>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: 12,
                  marginBottom: 8,
                }}
              >
                <strong>{r.voting.vote}</strong>
                <span
                  className={
                    r.voting.quarantine
                      ? "quarantineBadge active"
                      : "quarantineBadge"
                  }
                >
                  {r.voting.quarantine
                    ? "Quarantine · review only"
                    : "No quarantine tag"}
                </span>
              </div>
              <p>
                {Object.keys(r.voting.voters).length} of 3 verdicts available ·{" "}
                {r.voting.positive} flagged malware
              </p>
              {Object.entries(r.voting.voters).map(([name, flag]) => (
                <p key={name}>
                  {name} · {flag ? "Flagged" : "Lower risk"}
                </p>
              ))}
              <p>
                {r.voting.vote === "Unknown"
                  ? "Three verdicts are required. Missing or outdated reports and context alone don’t count."
                  : "The vote is separate from risk priority and cannot guarantee safety."}{" "}
                Nothing was blocked.
              </p>
            </div>
          </section>
        )}
        <section className="interpret">
          <h2>
            <FileText size={19} /> Assessment
          </h2>
          <p>{r.explanation}</p>
        </section>
        <Classification r={r} />
        <Timeline r={r} />
        <h2>Source evidence</h2>
        <p className="coverageNote">
          {r.answered} of {r.rows.length} sources responded. A missing record
          cannot establish safety.
        </p>
        {r.rows.some((row) => row.feed) && (
          <p className="coverageNote">
            Feed matches ·{" "}
            {r.rows
              .filter((row) => row.match)
              .map((row) => row.name)
              .join(", ") ||
              (r.rows.some((row) => row.feed && row.answered)
                ? "None in responding feeds"
                : "Feeds unavailable")}
          </p>
        )}
        <table>
          <thead>
            <tr>
              <th>Provider</th>
              <th>Finding</th>
              <th>Evidence</th>
              <th>Observed locally</th>
            </tr>
          </thead>
          <tbody>
            {r.rows.map((row, i) => {
              const status = row.stale
                ? "Stale"
                : row.status !== "Report"
                  ? row.status
                  : (
                      {
                        strong: "Warning",
                        caution: "Caution",
                        negative: "Lower risk",
                      } as Record<string, string>
                    )[row.signal] || "Reported";
              return (
                <tr key={row.name} tabIndex={-1} id={"E" + (i + 1)}>
                  <th scope="row">
                    <small>E{i + 1}</small> {row.name}
                  </th>
                  <td>
                    <span className={"flag " + (!row.stale ? row.signal : "")}>
                      {status}
                    </span>
                  </td>
                  <td>{row.fact}</td>
                  <td>
                    {row.timestamp ? (
                      <ScanTime seconds={row.timestamp} />
                    ) : (
                      row.date || "—"
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {r.rows.some(
          (row) => row.name === "Safe Browsing" && row.status === "Report",
        ) && (
          <p>
            Advisory provided by{" "}
            <a href="https://safebrowsing.google.com/" rel="noreferrer">
              Google
            </a>
            . The HTTPS homepage may be dangerous. See{" "}
            <a
              href="https://developers.google.com/search/docs/monitor-debug/security/social-engineering"
              rel="noreferrer"
            >
              deceptive sites
            </a>{" "}
            and{" "}
            <a
              href="https://developers.google.com/search/docs/monitor-debug/security/malware"
              rel="noreferrer"
            >
              harmful software
            </a>
            .
          </p>
        )}
        {details && (
          <Evidence
            data={details}
            events={r.rows.find((row) => row.details)?.events}
          />
        )}
        <details>
          <summary>
            <CircleHelp size={16} />
            How to read this score
            <ChevronDown size={16} />
          </summary>
          {r.rows.map((row) => (
            <p key={row.name}>
              <strong>{row.name}</strong> ·{" "}
              {row.status === "Context"
                ? "Context only"
                : row.priority === null
                  ? row.stale
                    ? "Outside the scoring window"
                    : "No usable rating"
                  : row.priority + " / 100"}
            </p>
          ))}
          <p>
            The highest current source priority sets the score. Sources can
            share data, so their scores are never added. This ranks urgency, not
            the probability of harm.
          </p>
          <p>
            VirusTotal uses the number and share of flagged verdicts. Suspicious
            votes carry half the weight of malicious ones. An exact current
            malware or Google threat listing scores 80. IP abuse confidence
            scales from 25 to 90 for positive findings.
          </p>
          <p>
            Low is below 25, Moderate starts at 25, High at 60 and Critical at
            85. Low requires all scoring sources to respond, at least five
            harmless verdicts and no unresolved warnings. Reports older than 30
            days are excluded. Insufficient evidence stays Unknown.
          </p>
          <small>
            Policy {r.policy} · Rule {r.rule}
          </small>
        </details>
      </article>
    </ScanClock>
  );
}
