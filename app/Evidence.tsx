import { useState, type ReactNode } from "react";
import { ScanTime } from "./Time";
import { ChevronDown } from "lucide-react";

type Engine = { name: string; category: string; verdict: string | null };
export type EvidenceData = {
  engines: Engine[];
  stats: Record<string, number>;
  dns: Record<string, number>;
  dnsDate: string | null;
  registrar: string | null;
  created: string | null;
  expires: string | null;
  issuer: string | null;
  validFrom: string | null;
  validUntil: string | null;
  certificateDate: string | null;
};
const order = [
  "malicious",
  "suspicious",
  "failure",
  "timeout",
  "undetected",
  "harmless",
];
const rank = (e: Engine) =>
  order.includes(e.category) ? order.indexOf(e.category) : order.length;

export default function Evidence({
  data: d,
  events = {},
}: {
  data: EvidenceData;
  events?: Record<string, number>;
}) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("");
  const engines = d.engines
    .filter(
      (e) =>
        (!filter || e.category === filter) &&
        e.name.toLowerCase().includes(query.trim().toLowerCase()),
    )
    .sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
  function moment(label: string, fallback: string | null) {
    if (events[label] != null) return <ScanTime seconds={events[label]} />;
    return fallback && /^\d{4}-\d{2}-\d{2}$/.test(fallback) ? fallback : null;
  }
  const groups: { title: string; items: [string, ReactNode][] }[] = [
    {
      title: "Registration",
      items: [
        ["Registrar", d.registrar],
        ["Created", moment("Domain registered", d.created)],
        ["Expires", moment("Domain expires", d.expires)],
      ],
    },
    {
      title: "HTTPS certificate",
      items: [
        ["Issuer", d.issuer],
        ["Valid from", moment("Certificate valid from", d.validFrom)],
        ["Valid until", moment("Certificate valid until", d.validUntil)],
        ["Observed", moment("Certificate observed", d.certificateDate)],
      ],
    },
    {
      title: "DNS records",
      items: [
        ...Object.entries(d.dns),
        ["Observed", moment("DNS observed", d.dnsDate)],
      ],
    },
  ];
  const available = groups.filter((group) =>
    group.items.some(([, value]) => value != null),
  );
  return (
    <>
      {d.engines.length > 0 && (
        <details className="engineList">
          <summary>
            VirusTotal · {d.engines.length} engine results
            <ChevronDown size={16} />
          </summary>
          <div className="filters">
            <input
              type="search"
              placeholder="Find an engine"
              aria-label="Find an engine"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <select
              aria-label="Filter verdicts"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            >
              <option value="">All verdicts</option>
              {Array.from(new Set(d.engines.map((e) => e.category)))
                .sort()
                .map((c) => (
                  <option value={c} key={c}>
                    {c}
                  </option>
                ))}
            </select>
          </div>
          <small aria-live="polite">
            {engines.length} of {d.engines.length} engines · Undetected means
            the engine gave no verdict.
          </small>
          <div
            className="engineScroll"
            tabIndex={0}
            role="region"
            aria-label="Engine results"
          >
            {engines.map((e, i) => (
              <div className="engine" key={e.name + i}>
                <strong>{e.name}</strong>
                <span
                  className={
                    "flag " +
                    (e.category === "malicious"
                      ? "strong"
                      : e.category === "suspicious"
                        ? "caution"
                        : "")
                  }
                >
                  {e.category}
                </span>
                <span>{e.verdict || "—"}</span>
              </div>
            ))}
          </div>
        </details>
      )}
      {!!available.length && (
        <section className="domainFacts">
          <h2>Domain details</h2>
          <p>
            From VirusTotal’s last observations. Times are local. These records
            do not change the score.
          </p>
          <div>
            {available.map((g) => (
              <section key={g.title}>
                <h3>{g.title}</h3>
                <dl>
                  {g.items.map(
                    ([name, val]) =>
                      val != null && (
                        <div key={name}>
                          <dt>{name}</dt>
                          <dd>{val}</dd>
                        </div>
                      ),
                  )}
                </dl>
              </section>
            ))}
          </div>
        </section>
      )}
    </>
  );
}
