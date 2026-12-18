"use client";

import { useEffect, useState, useRef } from "react";
import {
  ListFilter,
  ArrowUpRight,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Database,
  Download,
  Globe2,
  Hash,
  LayoutGrid,
  Menu,
  Network,
  Radio,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import {
  ReducedMotionConfig,
  useShouldReduceMotion,
  useMotionTokens,
} from "@animate-ui/react/utils/motion";
import { Button } from "@animate-ui/react/primitives/buttons/button";
import {
  CopyButton,
  CopyButtonIcon,
} from "@animate-ui/react/primitives/buttons/copy";
import Globe, { type Pin } from "./Globe";
import Papa from "papaparse";
import {
  Card,
  CardContent,
  CardFooter,
  CardHeader,
  CardTitle,
} from "../components/ui/card";
import "flag-icons/css/flag-icons.min.css";
import "./dashboard.css";

type Feed = {
  name: string;
  hours: number;
  updated: string | null;
  total: number | null;
  state: string;
};
type Day = {
  published: string;
  n: number;
  repeated: number;
};
type Overview = {
  timeline: { day: string; total: number | null; imports: number | null }[];
  counts: Record<string, number>;
  feeds: Feed[];
  days: Day[];
  comparisons: Day[];
  pins: Pin[];
  tags: { tag: string; n: number }[];
  span: number;
  checked: string;
};
type Listing = {
  field: "country" | "tag" | "repeat";
  value?: string | null;
  start: string;
  end: string;
};
type Inspect = (filter: Listing, label: string) => void;
type Row = {
  published?: string;
  inbound?: string;
  outbound?: string;
  confidence?: number;
  scan_time?: string;
  assessment: string;
  reason: string;
  matches: string[];
  synced?: string;
  fresh: boolean;
  event_day: string;
  date_basis: string;
  country?: string;
  indicator: string;
  kind: string;
  source: string;
  category: string;
  family: string;
  imported_at: string;
  first_seen: string;
  last_seen: string;
};
const groups = [
  { key: "", title: "All indicators", Icon: Database },
  { key: "ip_addresses", title: "IP addresses", Icon: Network },
  { key: "domains", title: "Domains", Icon: Globe2 },
  { key: "files", title: "File hashes", Icon: Hash },
];
const names = {
  ip_addresses: "IP address",
  domains: "Domain",
  files: "SHA-256",
};
const fmt = (n: number) => n?.toLocaleString("en-US") ?? "—";
const stamp = (s: string) =>
  s
    ? new Date(s).toLocaleString("en-GB", {
        timeZone: "UTC",
        day: "numeric",
        month: "short",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      })
    : "Unavailable";
const day = (s: string) =>
  new Date(s + "T00:00:00Z").toLocaleDateString("en-GB", {
    timeZone: "UTC",
    day: "numeric",
    month: "short",
  });
const region = new Intl.DisplayNames(["en"], { type: "region" });
const short = (s: string) => s.replace(/ feed$/, "");
const c2 = "Criminal IP C2 Daily";

function Trend({ days, inspect }: { days: Day[]; inspect: Inspect }) {
  const [cursor, setCursor] = useState<number | null>(null);
  if (!days.length) return <p>Waiting for consecutive daily listings.</p>;
  const index = Math.min(cursor ?? days.length - 1, days.length - 1);
  const high = Math.max(
    4,
    Math.ceil(Math.max(...days.map((d) => d.repeated)) / 4) * 4,
  );
  const current = days[index];
  return (
    <div className="ti-plot">
      <div className="ti-value">
        {current.repeated}{" "}
        <small>
          of {current.n} IPs · {day(current.published)}
        </small>
      </div>
      <div className="ti-graph" onMouseLeave={() => setCursor(null)}>
        {[4, 3, 2, 1, 0].map((n) => (
          <div key={n} style={{ top: (4 - n) * 25 + "%" }}>
            <span>{(high * n) / 4}</span>
          </div>
        ))}
        {days.map((d, i) => (
          <button
            key={d.published}
            aria-label={day(d.published) + ", " + d.repeated + " repeat IPs"}
            onFocus={() => setCursor(i)}
            onClick={() =>
              inspect(
                { field: "repeat", start: d.published, end: d.published },
                "Repeat IPs",
              )
            }
            onMouseEnter={() => {
              if (matchMedia("(hover: hover) and (pointer: fine)").matches)
                setCursor(i);
            }}
            title={day(d.published) + " · " + d.repeated + " repeat IPs"}
            className={i === index ? "picked" : ""}
          >
            <i style={{ height: (100 * d.repeated) / high + "%" }} />
            {(i === 0 ||
              i === days.length - 1 ||
              i === Math.floor(days.length / 2)) && (
              <span>{day(d.published)}</span>
            )}
          </button>
        ))}
      </div>
    </div>
  );
}

function Flag({ code }: { code?: string }) {
  return code && /^[A-Z]{2}$/.test(code) ? (
    <i aria-hidden="true" className={"ti-flag fi fi-" + code.toLowerCase()} />
  ) : null;
}

function Options({
  values,
  active,
  choose,
  name,
}: {
  values: string[];
  active: string;
  choose: (x: string) => void;
  name: string;
}) {
  const { spring } = useMotionTokens();
  return (
    <div className="ti-switch" role="group" aria-label={name}>
      {values.map((x) => (
        <button key={x} aria-pressed={active === x} onClick={() => choose(x)}>
          {x === active && (
            <motion.i layoutId={name} transition={spring.selection} />
          )}
          <span>{x}</span>
        </button>
      ))}
    </div>
  );
}

function Rank({
  days,
  inspect,
  data,
}: {
  days: Day[];
  inspect: Inspect;
  data: Overview | null;
}) {
  const [by, setBy] = useState("Countries");
  const tags = by === "C2 tags";
  const rows: [string, number][] = tags
    ? (data?.tags || []).map((r) => [r.tag, r.n])
    : (data?.pins || []).slice(0, 6).map((r) => [r.country, r.n]);
  const { transition } = useMotionTokens();
  return (
    <section className="ti-panel ti-rank">
      <div className="ti-between">
        <Options
          name="Rank by"
          values={["Countries", "C2 tags"]}
          active={by}
          choose={setBy}
        />
        <small>Listings</small>
      </div>
      <motion.div
        key={by}
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={transition.swap}
      >
        {rows.length ? (
          rows.map(([k, n]) => {
            const title =
              (!k ? "Unknown" : tags ? k.replace(/^c2_/i, "") : region.of(k)) ||
              "Unknown";
            return (
              <button
                className="ti-bar"
                key={k ?? "unknown"}
                title={title}
                onClick={() =>
                  inspect(
                    {
                      field: tags ? "tag" : "country",
                      value: k,
                      start: days[0].published,
                      end: days.at(-1).published,
                    },
                    title,
                  )
                }
              >
                <span>
                  {!tags && <Flag code={k} />}
                  {title}
                </span>
                <div>
                  <i style={{ width: (100 * n) / rows[0][1] + "%" }} />
                </div>
                <b>{fmt(n)}</b>
              </button>
            );
          })
        ) : (
          <p>No listings available</p>
        )}
      </motion.div>
    </section>
  );
}

const bands = ["Critical", "High", "Moderate", "Context only", "Unknown"];
function Assessment({ row }: { row: Row }) {
  const level = { Critical: 5, High: 4, Moderate: 3 }[row.assessment];
  return (
    <span className="ti-severity" title={row.reason}>
      <span data-level={row.assessment}>
        {level && (
          <em aria-hidden="true">
            {[1, 2, 3, 4, 5].map((i) => (
              <i key={i} className={i <= level ? "filled" : ""} />
            ))}
          </em>
        )}
        {row.assessment}
      </span>
    </span>
  );
}

function Timeline({
  data,
  date,
  period,
  choose,
}: {
  data: Overview | null;
  date: string;
  period: string;
  choose: (value: string, period: string) => void;
}) {
  const days = data?.timeline || [];
  const today = days[0]?.day;
  const focus = days.find((d) => d.day === date);
  const first = new Date(today?.slice(0, 7) + "-01T00:00:00Z");
  // Include the preceding week if the seven selectable days cross a month boundary.
  const monday = -((first.getUTCDay() + 6) % 7);
  const offset =
    today && Number(today.slice(-2)) - 7 < monday ? monday - 7 : monday;
  const last = new Date(
    Date.UTC(first.getUTCFullYear(), first.getUTCMonth() + 1, 0),
  ).getUTCDate();
  return (
    <Card className="ti-calendar">
      <div className="ti-between">
        <strong>Timeline</strong>
        <span>UTC</span>
      </div>
      <div className="ti-period">
        {["today", "24h", "7d"].map((v, i) => (
          <Button
            key={v}
            hoverScale={1}
            aria-pressed={!date && period === v}
            onClick={() => choose("", v)}
          >
            {["Today", "24h", "7 days"][i]}
          </Button>
        ))}
      </div>
      {today && (
        <>
          <strong>
            {first.toLocaleDateString("en-GB", {
              month: "long",
              year: "numeric",
              timeZone: "UTC",
            })}
          </strong>
          <div className="ti-calendar-days">
            {["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"].map((w) => (
              <b key={w}>{w}</b>
            ))}
            {Array.from(
              { length: Math.ceil((last - offset) / 7) * 7 },
              (_, i) => {
                const iso = new Date(first.getTime() + (i + offset) * 86400000)
                  .toISOString()
                  .slice(0, 10);
                const d = days.find((x) => x.day === iso);
                const n = Number(iso.slice(-2));
                if (!d)
                  return (
                    <span key={iso}>
                      {iso.slice(0, 7) === today.slice(0, 7) ? n : ""}
                    </span>
                  );
                return (
                  <Button
                    hoverScale={1}
                    key={iso}
                    aria-label={iso + " UTC"}
                    aria-current={iso === today ? "date" : undefined}
                    aria-pressed={
                      date === iso ||
                      (!date &&
                        (period === "7d" ||
                          (period === "today" && iso === today)))
                    }
                    title={
                      day(iso) +
                      " · " +
                      (d.total == null
                        ? "No retained records"
                        : fmt(d.total) +
                          " records · " +
                          fmt(d.imports) +
                          " import dates only")
                    }
                    onClick={() => choose(iso, "7d")}
                  >
                    {n}
                  </Button>
                );
              },
            )}
          </div>
          <span>
            {focus
              ? day(focus.day) +
                " · " +
                (focus.total == null
                  ? "No retained records"
                  : fmt(focus.total) + " across feeds")
              : day(days[days.length - 1].day) +
                " – " +
                day(today) +
                " · 7 days"}
          </span>
        </>
      )}
    </Card>
  );
}
function Details({ row, close }: { row: Row; close: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const reduced = useShouldReduceMotion();
  const { transition } = useMotionTokens();
  const [copied, setCopied] = useState(false);
  const [recipients, setRecipients] = useState<string[] | null>(null);
  const [handoffError, setHandoffError] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/config", { signal: controller.signal })
      .then((r) => (r.ok ? r.json() : null))
      .then((config) =>
        setRecipients(config?.live ? config.routes[row.kind] || [] : []),
      )
      .catch(() => {
        if (!controller.signal.aborted) setRecipients([]);
      });
    return () => controller.abort();
  }, [row.kind]);
  const hidden = { opacity: 0, x: reduced ? 0 : "100%" };
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <motion.dialog
      ref={ref}
      aria-label="Indicator details"
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
      onClose={close}
      className="ti-dialog"
      initial={hidden}
      animate={{ opacity: 1, x: 0 }}
      transition={transition.sheet}
      exit={{ ...hidden, transition: transition.dismiss }}
    >
      <div className="ti-between">
        <h2>Indicator details</h2>
        <button aria-label="Close" onClick={close}>
          <X />
        </button>
      </div>
      <code>{row.indicator}</code>
      <div className="ti-why">
        <strong>Source priority</strong>
        <Assessment row={row} />
        <p>{row.reason}</p>
      </div>
      {Object.entries({
        Type: names[row.kind],
        Source: row.source,
        "Feed details": row.category,
        [row.source === c2 ? "C2 tag" : "Malware family"]: row.family,
        "Inbound rating": row.inbound,
        "Outbound rating": row.outbound,
        "Other current listings":
          row.matches
            .filter((name) => name !== row.source)
            .map(short)
            .join(", ") || "None",
        "Last sync UTC": row.synced && stamp(row.synced),
        "Feed status": row.fresh ? "Current" : "Overdue",
        Confidence: row.confidence != null ? row.confidence + "%" : null,
        "Scan time": row.scan_time && row.scan_time + " (zone unspecified)",
        "First seen UTC": row.first_seen && stamp(row.first_seen),
        "Last seen UTC": row.last_seen && stamp(row.last_seen),
        Country: row.country && (
          <span className="ti-country">
            <Flag code={row.country} />
            {region.of(row.country)}
          </span>
        ),
        Published: row.published,
        "Imported UTC": row.imported_at && stamp(row.imported_at),
      }).map(
        ([label, value]) =>
          value && (
            <div className="ti-pair" key={label}>
              <span>{label}</span>
              {value}
            </div>
          ),
      )}
      <p>
        {handoffError
          ? "Could not open the checker. Enable session storage or copy the indicator."
          : recipients === null
            ? "Loading checker settings…"
            : recipients.length
              ? "Open in checker sends this indicator to " +
                recipients.join(", ") +
                " for existing reports." +
                (row.kind === "domains"
                  ? " Google also receives the domain for its icon."
                  : "")
              : "Live checks unavailable."}
      </p>
      <div className="ti-between">
        <CopyButton
          hoverScale={1}
          className="ti-btn"
          content={row.indicator}
          onCopiedChange={setCopied}
        >
          <CopyButtonIcon icon={<Copy />} copiedIcon={<Check />} />
          {copied ? "Copied" : "Copy"}
        </CopyButton>
        <Button
          hoverScale={1}
          className="ti-btn primary"
          disabled={!recipients?.length}
          onClick={() => {
            try {
              sessionStorage.setItem(
                "pendingFeedCheck",
                JSON.stringify({
                  value: row.indicator,
                  recipients,
                  at: Date.now(),
                }),
              );
              location.assign("/dashboard/ioc%20checker");
            } catch {
              setHandoffError(true);
            }
          }}
        >
          Open in checker <ArrowUpRight />
        </Button>
      </div>
    </motion.dialog>
  );
}

export default function Intelligence() {
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);
  if (!mounted) return <div className="ti" />;
  return (
    <ReducedMotionConfig>
      <Dashboard />
    </ReducedMotionConfig>
  );
}
function Dashboard() {
  const { transition } = useMotionTokens();
  const [listing, setListing] = useState<Listing | null>(null);
  const [caption, setCaption] = useState("");
  const [date, setDate] = useState(""),
    [period, setPeriod] = useState("24h"),
    [basis, setBasis] = useState("feed");
  const [severity, setSeverity] = useState(""),
    [family, setFamily] = useState("");
  function calendar(value: string, nextPeriod = "24h") {
    setPeriod(nextPeriod);
    setDate(value);
    setListing(null);
    setPage(0);
    toggle(false);
    table.current?.scrollIntoView({ block: "start" });
  }
  function reset() {
    setDate("");
    setPeriod("24h");
    setBasis("feed");
    jump();
  }
  function inspect(filter: Listing, label: string) {
    jump("ip_addresses", c2);
    setDate("");
    setBasis("feed");
    setListing(filter);
    setCaption(label);
  }
  const [data, setData] = useState<Overview | null>(null),
    [error, setError] = useState(false);
  const [tick, refresh] = useState(0),
    [pending, setPending] = useState(true);
  const [kind, setKind] = useState(""),
    [source, setSource] = useState(""),
    [query, setQuery] = useState(""),
    [page, setPage] = useState(0);
  const [rows, setRows] = useState<Row[]>([]),
    [more, setMore] = useState(false),
    [loading, setLoading] = useState(true),
    [failed, setFailed] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  const [selected, select] = useState<Row | null>(null),
    [span, range] = useState(7),
    [menu, toggle] = useState(false),
    [health, showHealth] = useState(false);
  const table = useRef<HTMLDivElement>(null),
    search = useRef<HTMLInputElement>(null);
  function jump(k = "", s = "") {
    setListing(null);
    setSeverity("");
    setFamily("");
    setKind(k);
    setSource(s);
    setPage(0);
    setQuery("");
    toggle(false);
    table.current?.scrollIntoView({ block: "start" });
  }
  useEffect(() => {
    document.title = "Threat intelligence · ProbeSafe";
    const timer = setInterval(() => {
      if (!document.hidden) refresh((n) => n + 1);
    }, 60000);
    function key(e: KeyboardEvent) {
      if (e.key === "Escape") toggle(false);
      if (e.key === "/" && !selected && e.target !== search.current) {
        e.preventDefault();
        search.current?.focus();
      }
    }
    window.addEventListener("keydown", key);
    return () => {
      clearInterval(timer);
      window.removeEventListener("keydown", key);
    };
  }, [selected]);
  useEffect(() => {
    const c = new AbortController();
    setPending(true);
    fetch("/api/dashboard?span=" + span, { signal: c.signal })
      .then((r) => {
        if (!r.ok) throw Error();
        return r.json();
      })
      .then((d) => {
        setData(d);
        setDate((old) =>
          d.timeline.some((item) => item.day === old) ? old : "",
        );
        setListing((old) =>
          old && old.start >= d.timeline.at(-1).day ? old : null,
        );
        setError(false);
      })
      .catch(() => {
        if (!c.signal.aborted) setError(true);
      })
      .finally(() => {
        if (!c.signal.aborted) setPending(false);
      });
    return () => c.abort();
  }, [tick, span]);
  useEffect(() => {
    setRows([]);
    setMore(false);
  }, [
    kind,
    source,
    page,
    query,
    listing,
    date,
    period,
    basis,
    severity,
    family,
  ]);
  useEffect(() => {
    const c = new AbortController();
    setLoading(true);
    const timer = setTimeout(
      () =>
        fetch("/api/records", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          signal: c.signal,
          body: JSON.stringify({
            kind,
            query,
            source,
            page,
            listing,
            day: date || null,
            window: period,
            basis,
            severity,
            family,
          }),
        })
          .then((r) => {
            if (!r.ok) throw Error();
            return r.json();
          })
          .then((d) => {
            setRows(d.rows);
            setMore(d.more);
            setFailed(false);
          })
          .catch(() => {
            if (!c.signal.aborted) setFailed(true);
          })
          .finally(() => {
            if (!c.signal.aborted) setLoading(false);
          }),
      query || family ? 280 : 0,
    );
    return () => {
      clearTimeout(timer);
      c.abort();
    };
  }, [
    tick,
    kind,
    source,
    page,
    query,
    listing,
    date,
    period,
    basis,
    severity,
    family,
  ]);
  const total = data && Object.values(data.counts).reduce((a, b) => a + b, 0);
  const days = data?.days || [],
    feeds = data?.feeds || [];
  const healthy = feeds.filter((f) => f.state === "Current").length;
  function save() {
    const file = URL.createObjectURL(
      new Blob(
        [
          Papa.unparse(
            rows.map((r) => ({
              ...r,
              matches: r.matches.join(" | "),
            })),
            { escapeFormulae: true },
          ),
        ],
        {
          type: "text/csv",
        },
      ),
    );
    const a = document.createElement("a");
    a.href = file;
    a.download = "feed-records-page-" + (page + 1) + ".csv";
    a.click();
    setTimeout(() => URL.revokeObjectURL(file), 1000);
  }
  return (
    <div className="ti">
      {menu && (
        <button
          className="ti-shade"
          aria-label="Close menu"
          onClick={() => toggle(false)}
        />
      )}
      <aside className={menu ? "open" : ""}>
        <a href="/dashboard" className="ti-brand">
          <img src="/probesafe.svg" width="144" alt="ProbeSafe" />
        </a>
        <button
          className={!source && !kind ? "active" : ""}
          onClick={() => {
            reset();
            window.scrollTo(0, 0);
          }}
        >
          <LayoutGrid />
          Overview
        </button>
        <a href="/dashboard/ioc%20checker">
          <ShieldCheck />
          IOC checker
          <ArrowUpRight className="ti-end" />
        </a>
        <button onClick={() => jump()}>
          <ListFilter />
          Indicator search
        </button>
        <Timeline
          data={data}
          date={date}
          period={listing ? "" : period}
          choose={calendar}
        />
        <small>Indicator groups</small>
        {groups.slice(1).map(({ key, title, Icon }) => (
          <button
            key={key}
            className={kind === key ? "active" : ""}
            onClick={() => jump(key)}
          >
            <Icon />
            {title}
          </button>
        ))}
        <small>Sources</small>
        {feeds.map((f) => (
          <button
            key={f.name}
            className={source === f.name ? "active" : ""}
            onClick={() => jump("", f.name)}
          >
            <i className={"ti-light " + (error ? "off" : f.state)} />
            {short(f.name)}
          </button>
        ))}
        <button
          className="ti-bottom"
          onClick={() => {
            toggle(false);
            showHealth(true);
            window.scrollTo(0, 0);
          }}
        >
          <Radio />
          Feed health{" "}
          <span className="ti-end">
            {data && !error ? healthy + "/" + feeds.length : "—"}
          </span>
        </button>
      </aside>
      <div className="ti-content">
        <div className="ti-top">
          <button
            className="ti-menu"
            aria-label="Menu"
            onClick={() => toggle(true)}
          >
            <Menu />
          </button>
          <h1>Threat intelligence</h1>
          <span className="ti-end">
            {pending
              ? "Refreshing…"
              : error
                ? "Refresh failed"
                : "Checked " + stamp(data?.checked) + " UTC"}
          </span>
          <button
            title="Refresh dashboard"
            aria-label="Refresh dashboard"
            disabled={pending}
            onClick={() => refresh((n) => n + 1)}
          >
            <RefreshCw />
          </button>
        </div>
        <div className="ti-inner">
          {error && (
            <p role="alert">
              Database refresh failed.{" "}
              {data
                ? "Showing the last successful snapshot."
                : "Check the local database connection and dashboard setup."}
            </p>
          )}
          <AnimatePresence initial={false}>
            {health && (
              <motion.div
                style={{ overflow: "hidden" }}
                initial={{ height: 0, opacity: 0 }}
                animate={{ height: "auto", opacity: 1 }}
                transition={transition.disclosure}
                exit={{
                  height: 0,
                  opacity: 0,
                  transition: transition.disclosure,
                }}
              >
                <section className="ti-panel ti-status">
                  <div className="ti-between">
                    <h2>Feed health</h2>
                    <button
                      aria-label="Close feed health"
                      onClick={() => showHealth(false)}
                    >
                      <X />
                    </button>
                  </div>
                  <p>
                    Last successful sync in UTC · dashboard refreshes every
                    minute
                  </p>
                  {feeds.map((f) => (
                    <button key={f.name} onClick={() => jump("", f.name)}>
                      <strong>{f.name}</strong>
                      <span>{fmt(f.total)} records</span>
                      <span>Every {f.hours}h</span>
                      <span>{stamp(f.updated)}</span>
                      <b>{f.state}</b>
                    </button>
                  ))}
                </section>
              </motion.div>
            )}
          </AnimatePresence>
          <section className="ti-stats" aria-label="Indicator totals">
            {groups.map(({ key, title, Icon }) => {
              const count = key ? data && (data.counts[key] ?? 0) : total;
              const percent = total ? (count / total) * 100 : null;
              return (
                <Card key={key} className="ti-stat">
                  <CardHeader>
                    <CardTitle>
                      <Icon aria-hidden="true" />
                      {title}
                    </CardTitle>
                  </CardHeader>
                  <CardContent id={"count-" + key}>{fmt(count)}</CardContent>
                  <CardFooter>
                    {!key ? (
                      data ? (
                        "Across " + feeds.length + " feeds"
                      ) : (
                        "—"
                      )
                    ) : percent === null ? (
                      "—"
                    ) : (
                      <>
                        <span>{percent.toFixed(1)}% of total</span>
                        <span aria-hidden="true" className="ti-share">
                          <span style={{ width: percent + "%" }} />
                        </span>
                      </>
                    )}
                  </CardFooter>
                </Card>
              );
            })}
          </section>
          <div className="ti-between ti-sub">
            <h2>
              Criminal IP · C2 daily feed
              {days.length > 0 && (
                <small>
                  {day(days[0].published)} – {day(days.at(-1).published)}
                </small>
              )}
            </h2>
            <Options
              name="Date range"
              values={["3D", "7D"]}
              active={span + "D"}
              choose={(v) => range(parseInt(v))}
            />
          </div>
          {data && feeds.find((f) => f.name === c2)?.state !== "Current" && (
            <p role="alert">
              C2 refresh overdue or failed. Check the listing dates below.
            </p>
          )}
          <div className="ti-charts">
            <section className="ti-panel">
              <div className="ti-between ti-trend-title">
                <h2>Repeat IPs</h2>
                <small>Seen the day before</small>
              </div>
              <Trend
                inspect={inspect}
                key={data?.span}
                days={data?.comparisons || []}
              />
            </section>
            <Globe
              pins={data?.pins || []}
              open={(code) =>
                inspect(
                  {
                    field: "country",
                    value: code,
                    start: days[0].published,
                    end: days.at(-1).published,
                  },
                  region.of(code) || code,
                )
              }
            />
            <Rank days={days} inspect={inspect} data={data} />
          </div>
          <div ref={table} className="ti-panel ti-table">
            <div className="ti-between">
              <h2>{listing ? "C2 listings" : "Feed records"}</h2>
              {(listing ||
                kind ||
                source ||
                query ||
                family ||
                severity ||
                date ||
                period !== "24h" ||
                basis !== "feed") && (
                <button className="ti-clear" onClick={reset}>
                  Clear filters <X />
                </button>
              )}
              <button
                disabled={failed || loading || !rows.length}
                className="ti-btn"
                onClick={save}
              >
                <Download />
                Export page
              </button>
            </div>
            <div className="ti-record-time">
              {!listing && (
                <>
                  <select
                    aria-label="Recent records"
                    value={date || period}
                    onChange={(e) => {
                      const v = e.target.value;
                      calendar(
                        v.includes("-") ? v : "",
                        v.includes("-") ? "7d" : v,
                      );
                    }}
                  >
                    <option value="today">Today</option>
                    <option value="24h">Last 24 hours</option>
                    <option value="7d">Last 7 days</option>
                    {data?.timeline.map((d) => (
                      <option key={d.day} value={d.day}>
                        {day(d.day)} UTC
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Date basis"
                    value={basis}
                    onChange={(e) => {
                      setBasis(e.target.value);
                      setPage(0);
                    }}
                  >
                    <option value="feed">All date types</option>
                    <option value="dated">Observed or published</option>
                    <option value="import">Import dates only</option>
                  </select>
                </>
              )}
              <small>
                {listing
                  ? "Criminal IP publication dates"
                  : date &&
                      data?.timeline.find((d) => d.day === date)?.imports &&
                      basis === "feed"
                    ? fmt(data.timeline.find((d) => d.day === date).imports) +
                      " records have only import dates across all feeds"
                    : "Retained records · UTC"}
              </small>
            </div>
            <div className="ti-filters">
              <label>
                <Search />
                <input
                  ref={search}
                  maxLength={253}
                  placeholder="Search indicators"
                  aria-label="Search indicators"
                  value={query}
                  onChange={(e) => {
                    setQuery(e.target.value);
                    setPage(0);
                  }}
                />
                <kbd>/</kbd>
              </label>
              <label>
                <input
                  placeholder="Family or C2 tag"
                  aria-label="Malware family or C2 tag"
                  value={family}
                  maxLength={140}
                  onChange={(e) => {
                    setFamily(e.target.value);
                    setPage(0);
                  }}
                />
              </label>
              <select
                aria-label="Assessment"
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value);
                  setPage(0);
                }}
              >
                <option value="">All assessments</option>
                <optgroup label="Source priority">
                  {bands.map((v) => (
                    <option key={v}>{v}</option>
                  ))}
                </optgroup>
              </select>
              {listing ? (
                <button className="ti-btn ti-scope" onClick={() => jump()}>
                  {caption} · {day(listing.start)}
                  {listing.start !== listing.end
                    ? " – " + day(listing.end)
                    : ""}
                  <X />
                </button>
              ) : (
                <>
                  <select
                    aria-label="Indicator group"
                    value={kind}
                    onChange={(e) => {
                      setKind(e.target.value);
                      setPage(0);
                    }}
                  >
                    {groups.map((g) => (
                      <option value={g.key} key={g.key}>
                        {g.title}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Source"
                    value={source}
                    onChange={(e) => {
                      setSource(e.target.value);
                      setPage(0);
                    }}
                  >
                    <option value="">All sources</option>
                    {feeds.map((f) => (
                      <option key={f.name}>{f.name}</option>
                    ))}
                  </select>
                </>
              )}
            </div>
            <div className="ti-row ti-head">
              <span>Indicator</span>
              <span>Source</span>
              <span>Family / C2 tag</span>
              <span>Priority</span>
              <span>Confidence</span>
              <span>Date · UTC</span>
            </div>
            {loading && !rows.length ? (
              <p>Reading records…</p>
            ) : failed ? (
              <p role="alert">
                Records unavailable.{" "}
                <button onClick={() => refresh((n) => n + 1)}>Retry</button>
              </p>
            ) : !rows.length ? (
              <p>
                No matching records.{" "}
                <button onClick={reset}>Clear filters</button>
              </p>
            ) : (
              rows.map((r) => (
                <button
                  className="ti-row"
                  key={r.indicator + r.source + r.event_day}
                  disabled={loading}
                  onClick={(event) => {
                    opener.current = event.currentTarget;
                    select(r);
                  }}
                >
                  <span>
                    <code>{r.indicator}</code>
                    <small>
                      <Flag code={r.country} />
                      {r.country || names[r.kind]}
                    </small>
                  </span>
                  <span>{short(r.source)}</span>
                  <span title={r.family || undefined}>{r.family || "—"}</span>
                  <Assessment row={r} />
                  <span className="ti-conf">
                    {r.confidence == null ? "—" : r.confidence + "%"}
                  </span>
                  <span>
                    {r.date_basis === "Published"
                      ? r.published
                      : stamp(
                          r.date_basis === "Imported"
                            ? r.imported_at
                            : r.last_seen || r.first_seen,
                        )}
                    <small>{r.date_basis}</small>
                  </span>
                  <ChevronRight />
                </button>
              ))
            )}
            <div className="ti-paging">
              <button
                disabled={!page || loading}
                aria-label="Previous page"
                onClick={() => setPage(page - 1)}
              >
                <ChevronLeft />
              </button>
              Page {page + 1}
              <button
                disabled={!more || loading || failed}
                aria-label="Next page"
                onClick={() => setPage(page + 1)}
              >
                <ChevronRight />
              </button>
            </div>
          </div>
        </div>
      </div>
      <AnimatePresence
        onExitComplete={() =>
          requestAnimationFrame(() => {
            const target = opener.current;
            if (target?.isConnected && !target.disabled)
              target.focus({ preventScroll: true });
            else search.current?.focus({ preventScroll: true });
          })
        }
      >
        {selected && <Details row={selected} close={() => select(null)} />}
      </AnimatePresence>
    </div>
  );
}
