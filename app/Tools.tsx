import { useEffect, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, FileUp } from "lucide-react";
import { collect, downloadCsv, type Candidate } from "./indicators";
import { CopyValue, ScanClock, ScanTime } from "./Time";
import Report, { type Result } from "./Report";

export type Tool = "Bulk check" | "Extract IOCs";
type Props = {
  mode: Tool;
  back: () => void;
  feeds: boolean;
  routes: Record<string, string[]>;
};
type Outcome = { item: Candidate; report: Result };

function status(r: Result) {
  if (!r.answered) return "Unavailable";
  if (!r.databaseOnly) return r.band;
  if (r.rows.some((row) => row.match))
    return r.band === "Unknown" ? "Unscored match" : r.band;
  return r.rows.some((row) => !row.answered)
    ? "Partial · no match"
    : "No match";
}

function classification(r: Result) {
  return [
    ...new Set(
      r.rows.flatMap((row) => {
        const c = row.classification;
        return (
          c?.Family || c?.Category || c?.Threat || (row.match ? row.name : [])
        );
      }),
    ),
  ].join(", ");
}

async function request(path: string, body: object, signal: AbortSignal) {
  const response = await fetch("/api/" + path, {
    method: "POST",
    signal: AbortSignal.any([signal, AbortSignal.timeout(35000)]),
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (response.status === 429) {
    const delay = response.headers.get("Retry-After");
    throw Error(
      delay
        ? "Rate limit reached. Retry in " + delay + " seconds."
        : "Daily limit reached.",
    );
  }
  if (response.status === 400)
    throw Error("Invalid indicator or source configuration. Review your list.");
  if (!response.ok) throw Error("Check unavailable. Try again later.");
  return response.json();
}

function wait(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(timer);
        reject(signal.reason);
      },
      { once: true },
    );
  });
}

export default function Tools({ mode, back, feeds, routes }: Props) {
  const extracting = mode === "Extract IOCs";
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const [review, setReview] = useState<ReturnType<typeof collect>>();
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [outcomes, setOutcomes] = useState<Outcome[]>([]);
  const [active, setActive] = useState<Outcome>();
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState("Input order");
  const [filter, setFilter] = useState("All types");
  const task = useRef<AbortController | null>(null);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => () => task.current?.abort(), []);

  const selected = review?.items.filter((item) => chosen.has(item.value)) ?? [];
  const values = selected.map((item) => item.value);
  const names = [
    ...new Set(selected.flatMap((item) => routes[item.kind] ?? [])),
  ];
  const results = busy || outcomes.length > 0;
  const extended =
    selected.length > 0 &&
    selected.length <= 10 &&
    selected.every((item) => routes[item.kind]?.length);
  const filtered = (review?.items ?? []).filter(
    (item) =>
      (filter === "All types" || item.type === filter) &&
      item.value.includes(query.toLowerCase()),
  );
  const visible = outcomes.filter(
    ({ item, report }) =>
      (filter === "All types" || item.type === filter) &&
      [item.value, report && classification(report), report && status(report)]
        .join(" ")
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  if (sort === "Highest risk")
    visible.sort((a, b) => (b.report?.score ?? -1) - (a.report?.score ?? -1));
  if (sort === "Indicator")
    visible.sort((a, b) => a.item.value.localeCompare(b.item.value));

  function clearFilters() {
    setQuery("");
    setFilter("All types");
    setSort("Input order");
  }
  function edit() {
    setError("");
    setReview(undefined);
    setOutcomes([]);
    setChosen(new Set());
    clearFilters();
  }
  function preview() {
    try {
      const data = collect(text, extracting);
      if (!data.items.length)
        throw Error(
          "No eligible indicators found. Check for public hosts, public IPs or SHA-256 hashes.",
        );
      setReview(data);
      setChosen(new Set(data.items.map((x) => x.value)));
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }
  async function read(file: File) {
    setError("");
    try {
      if (!/\.(txt|csv|log)$/i.test(file.name) || file.size > 1000000)
        throw Error();
      const content = new TextDecoder("utf-8", { fatal: true }).decode(
        await file.arrayBuffer(),
      );
      if (content.includes("\0")) throw Error("Choose a plain text file.");
      setText(content);
    } catch {
      setText("");
      setError("Choose a UTF-8 TXT, LOG or CSV file up to 1 MB.");
    }
  }
  async function check(database: boolean) {
    if (!selected.length || busy || (!database && !extended)) return;
    const controller = new AbortController();
    task.current = controller;
    const signal = controller.signal;
    setError("");
    setBusy(true);
    setOutcomes([]);
    clearFilters();
    try {
      if (database) {
        const reports: Result[] = await request("batch", { values }, signal);
        if (!signal.aborted)
          setOutcomes(
            reports.map((report, i) => ({ item: selected[i], report })),
          );
      } else {
        for (const item of selected) {
          signal.throwIfAborted();
          const started = Date.now();
          const report = await request(
            "check",
            { value: item.value, recipients: routes[item.kind] },
            signal,
          );
          signal.throwIfAborted();
          setOutcomes((list) => [...list, { item, report }]);
          if (item !== selected.at(-1))
            await wait(Math.max(0, 16500 - (Date.now() - started)), signal);
        }
      }
    } catch (e) {
      setError(
        signal.aborted
          ? "Stopped. No more checks will run."
          : (e as Error).message + " Remaining checks stopped.",
      );
    } finally {
      setBusy(false);
    }
  }

  function save() {
    if (!results)
      return downloadCsv("indicators", [
        ["Indicator", "Type"],
        ...selected.map((i) => [i.value, i.type]),
      ]);
    downloadCsv("investigation", [
      [
        "Indicator",
        "Type",
        "Result",
        "Priority",
        "Classification",
        "Source evidence",
        "Report UTC",
        "Action",
      ],
      ...visible.map(({ item, report: r }) => [
        item.value,
        item.type,
        status(r),
        String(r.score ?? ""),
        classification(r),
        r.rows
          .map((x) => x.name + " · " + x.status + " · " + x.fact)
          .join(" | "),
        r.at,
        r.action,
      ]),
    ]);
  }
  if (active)
    return (
      <Report
        r={active.report}
        url={active.item.type === "URL host"}
        backLabel="Back to results"
        clear={() => {
          setActive(undefined);
          window.scrollTo(0, 0);
        }}
      />
    );
  return (
    <article className="tools">
      <nav className="actions">
        <button onClick={back}>
          <ArrowLeft size={16} /> Single check
        </button>
        {review && !busy && (
          <button
            onClick={() => {
              if (results) {
                setOutcomes([]);
                clearFilters();
                setError("");
              } else edit();
            }}
          >
            {results ? "Review selection" : "Edit input"}
          </button>
        )}
        <button
          onClick={() => {
            task.current?.abort();
            edit();
            setText("");
          }}
          disabled={busy}
        >
          Clear
        </button>
      </nav>
      {error && (
        <p className="warn" role="alert">
          {error}
        </p>
      )}
      {!review ? (
        <section className="toolBody">
          <h1>{mode}</h1>
          <p className="intro">
            {extracting
              ? "Find domains, URL hosts, public IPs and SHA-256 hashes in text or logs using regular expressions."
              : "Enter one indicator per line or choose a CSV with an Indicator column. Review up to 500 unique values."}
          </p>
          <div className="listInput">
            <textarea
              aria-label={mode + " input"}
              value={text}
              onChange={(e) => {
                setText(e.target.value);
                setError("");
              }}
              spellCheck={false}
              autoComplete="off"
              placeholder={
                extracting ? "Paste text or logs" : "Paste indicators"
              }
            />
            <div>
              <input
                hidden
                ref={input}
                type="file"
                accept=".txt,.csv,.log"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) void read(file);
                  e.target.value = "";
                }}
              />
              <button onClick={() => input.current?.click()}>
                <FileUp size={17} /> Choose file
              </button>
              <button className="black" onClick={preview}>
                {extracting ? "Extract" : "Review"} <ArrowRight size={17} />
              </button>
            </div>
          </div>
          <small>
            TXT, CSV or LOG · Up to 1 MB. Files and raw text stay in this tab.
            Links are reduced to hosts.
          </small>
        </section>
      ) : (
        <section className="batch">
          <h1>{results ? "Check results" : "Review indicators"}</h1>
          <p aria-live="polite">
            {results
              ? outcomes.length + " of " + selected.length + " checked"
              : selected.length + " of " + review.items.length + " selected"}
            {!!review.duplicates && " · " + review.duplicates + " repeated"}
            {!!review.rejected &&
              " · " + review.rejected + " invalid or unsupported"}
          </p>
          {!results && (
            <>
              <p>
                Only selected hosts, public IPs and hashes leave this tab.
                Database checks use stored public feeds. Extended checks also
                contact configured providers, with up to 10 checks against the
                daily limit.
              </p>
              <small>
                {names.join(" · ")}
                {selected.some((x) => x.kind === "domains") && names.length > 0
                  ? " · Google favicon service"
                  : ""}
              </small>
              <div className="actions">
                <button
                  className="black"
                  disabled={!selected.length || !feeds}
                  onClick={() => check(true)}
                >
                  Check database
                </button>
                <button disabled={!extended} onClick={() => check(false)}>
                  Extended check <ArrowRight size={16} />
                </button>
              </div>
              {!feeds && <small>Database checks unavailable.</small>}
              {!extended && selected.length > 0 && (
                <small>
                  {selected.length > 10
                    ? "Select up to 10 for extended checks."
                    : "Some selected indicators have no configured provider."}
                </small>
              )}
            </>
          )}
          {busy && (
            <div className="actions">
              <progress max={selected.length} value={outcomes.length} />
              <button onClick={() => task.current?.abort()}>Cancel</button>
              <small>Checking sources and respecting provider cooldowns…</small>
            </div>
          )}
          <div className="batchControls">
            <input
              type="search"
              aria-label="Filter indicators"
              placeholder="Filter results"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <select
              aria-label="Indicator type"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            >
              {Array.from(
                new Set(["All types", ...review.items.map((x) => x.type)]),
              ).map((t) => (
                <option key={t}>{t}</option>
              ))}
            </select>
            {results ? (
              <select
                aria-label="Sort by"
                value={sort}
                onChange={(e) => setSort(e.target.value)}
              >
                <option>Input order</option>
                <option>Highest risk</option>
                <option>Indicator</option>
              </select>
            ) : (
              <>
                <button
                  onClick={() =>
                    setChosen(new Set(filtered.map((x) => x.value)))
                  }
                >
                  Select visible
                </button>
                <button onClick={() => setChosen(new Set())}>
                  Deselect all
                </button>
                {!!selected.length && (
                  <CopyValue value={values.join("\n")} label="Copy selected" />
                )}
              </>
            )}
            <button
              disabled={results ? !visible.length : !selected.length}
              onClick={save}
            >
              Export CSV
            </button>
          </div>
          {results ? (
            <div>
              <ScanClock>
                {visible.map(({ item, report }) => (
                  <div className="batchRow" key={item.value}>
                    <div>
                      <small>{item.type}</small>
                      <strong>{item.value}</strong>
                      <small>
                        <ScanTime seconds={Date.parse(report.at) / 1000} />
                      </small>
                    </div>
                    <div>
                      {status(report)}
                      <small>{classification(report)}</small>
                    </div>
                    <small>
                      {report.answered} of {report.rows.length} sources
                    </small>
                    <button
                      onClick={() => {
                        setActive({ item, report });
                        window.scrollTo(0, 0);
                      }}
                    >
                      Report <ArrowRight size={15} />
                    </button>
                  </div>
                ))}
              </ScanClock>
            </div>
          ) : (
            filtered.map((item) => (
              <div className="batchRow" key={item.value}>
                <label>
                  <input
                    type="checkbox"
                    checked={chosen.has(item.value)}
                    onChange={() => {
                      const set = new Set(chosen);
                      if (!set.delete(item.value)) set.add(item.value);
                      setChosen(set);
                    }}
                  />
                  {item.value}
                </label>
                <small>{item.type}</small>
                <button
                  onClick={() => {
                    const items = review.items.filter((v) => v !== item);
                    if (items.length) setReview({ ...review, items });
                    else edit();
                  }}
                >
                  Remove
                </button>
              </div>
            ))
          )}
          {!busy && !(results ? visible : filtered).length && (
            <p>No indicators match this filter.</p>
          )}
        </section>
      )}
    </article>
  );
}
