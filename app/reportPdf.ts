import pdfMake from "pdfmake/build/pdfmake";
import fonts from "pdfmake/build/vfs_fonts";
import type { Content, TDocumentDefinitions, Size } from "pdfmake/interfaces";
import type { Result } from "./Report";
import { timelineEvents } from "./timestamps";

pdfMake.addVirtualFileSystem(fonts);
pdfMake.setUrlAccessPolicy(() => false);
const ink = "#161616",
  grey = "#575757",
  orange = "#b63806";
const utc = (seconds: number) =>
  new Date(seconds * 1000).toISOString().slice(0, 19).replace("T", " ");
const section = (text: string): Content => ({
  text,
  fontSize: 15,
  bold: true,
  margin: [0, 17, 0, 6],
  headlineLevel: 2,
});
const note = (text: string): Content => ({
  text,
  color: grey,
  margin: [0, 4, 0, 3],
});

// Allow long hashes, labels and names to wrap within the text column.
function wrap(value: string) {
  if (/^\d+(?:\.\d+)?(?: ms)?$/.test(value)) return value;
  return value
    .replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, " ")
    .replace(/(\S{16})(?=\S)/gu, "$1\u200b");
}
function table(headers: string[], widths: Size[], rows: string[][]): Content {
  return {
    fontSize: 9,
    margin: [0, 5, 0, 4],
    table: {
      widths,
      headerRows: 1,
      dontBreakRows: true,
      keepWithHeaderRows: 1,
      body: [
        headers.map((text) => ({
          text,
          bold: true,
          color: "#ffffff",
          fillColor: ink,
        })),
        ...rows.map((row, i) =>
          row.map((cell, j) => ({
            text: wrap(cell),
            bold: j === 0,
            fillColor: i % 2 ? "#f5f5f5" : "#ffffff",
          })),
        ),
      ],
    },
    layout: {
      hLineWidth: () => 0,
      vLineWidth: () => 0,
      paddingTop: () => 6,
      paddingBottom: () => 6,
      paddingLeft: () => 7,
      paddingRight: () => 7,
    },
  };
}

function technical(r: Result): string[][] {
  const rows: string[][] = [];
  if (r.network) rows.push(["IPinfo", "Network", r.network]);
  r.rows.forEach((row, i) => {
    const source = "E" + (i + 1);
    function add(key: string, value: string | number) {
      if (value != null && value !== "")
        rows.push([source, key, String(value)]);
    }
    Object.entries(row.classification ?? {}).forEach(([key, v]) => add(key, v));
    const d = row.details;
    if (!d) return;
    add("Registrar", d.registrar);
    add("Registered", d.created);
    add("Registration expiry", d.expires);
    add("Certificate issuer", d.issuer);
    add("Certificate observed", d.certificateDate);
    add(
      "Certificate validity",
      [d.validFrom, d.validUntil].filter(Boolean).join(" to "),
    );
    add("DNS observed", d.dnsDate);
    add(
      "DNS record counts",
      Object.entries(d.dns)
        .map(([k, n]) => k + " × " + n)
        .join(", "),
    );
    add(
      "Verdict totals",
      Object.entries(d.stats)
        .map(([k, n]) => k + " × " + n)
        .join(", "),
    );
  });
  return rows;
}

function nextStep(r: Result) {
  if (r.scope === "File hash")
    return "Compare the SHA-256 digest with the publisher’s official checksum before running the file. A digest identifies an exact file. Even a one-byte change produces a different lookup.";
  if (r.scope === "IP address")
    return "Compare the address and event time with your network logs. Shared hosting and reassignment can affect attribution. An IP address alone cannot identify a person.";
  return "Verify the destination using a trusted bookmark or an independent contact. A host-level result cannot establish who sent a message or what a specific page contains.";
}

export function documentFor(r: Result, url: boolean): TDocumentDefinitions {
  const generated = utc(Date.parse(r.at) / 1000);
  const events = timelineEvents(r);
  const facts = technical(r);
  const engines = r.rows.find((row) => row.details)?.details?.engines ?? [];
  const current = r.rows.filter((row) => row.priority != null);
  const missing = r.rows.filter((row) => !row.answered);
  const historical = r.rows.filter((row) => row.stale);
  const narrative = [
    missing.length
      ? "Unavailable sources include " +
        missing.map((x) => x.name).join(", ") +
        ". Their absence reduces coverage."
      : "",
    historical.length
      ? "Excluded from current scoring because the observation date was missing, in the future or older than 30 days — " +
        historical.map((x) => x.name).join(", ") +
        "."
      : "",
    r.databaseOnly
      ? "This lookup used stored public feeds only. Snapshot coverage depends on the feed and its last successful refresh."
      : "Only existing reputation reports and available feed records were checked.",
    "No destination was opened and no file was uploaded. An absent record or an undetected verdict cannot establish safety.",
  ].filter(Boolean);
  const content: Content[] = [
    {
      text: "Threat investigation",
      fontSize: 28,
      bold: true,
      margin: [0, 0, 0, 4],
    },
    {
      text:
        r.scope +
        (url ? " · URL host only" : "") +
        "   /   " +
        generated +
        " UTC",
      color: grey,
      margin: [0, 0, 0, 12],
    },
    {
      text: r.subject.length <= 64 ? r.subject : wrap(r.subject),
      bold: true,
      fontSize: r.subject.length > 42 ? 11 : 17,
      margin: [0, 0, 0, 14],
    },
    {
      table: {
        widths: ["*", "*", "*"],
        body: [
          ["Review priority", "Score", "Source coverage"].map((text) => ({
            text,
            color: grey,
            fontSize: 9,
            fillColor: "#f3f3f3",
          })),
          [
            r.band,
            r.score === null ? "Unscored" : r.score + " / 100",
            r.answered + " of " + r.rows.length,
          ].map((text, i) => ({
            text,
            bold: true,
            fontSize: 16,
            color: i === 0 && r.rule <= 3 ? orange : ink,
            fillColor: "#f3f3f3",
          })),
        ],
      },
      layout: {
        hLineWidth: () => 0,
        vLineWidth: () => 0,
        paddingTop: (i) => (i ? 0 : 10),
        paddingBottom: (i) => (i ? 10 : 2),
        paddingLeft: () => 12,
      },
    },
    section("Executive summary"),
    { text: r.explanation },
    section("Recommended action"),
    { text: r.action, bold: true },
    note(nextStep(r)),
    ...(r.voting
      ? [
          section("Provider vote"),
          {
            text:
              r.voting.vote +
              " · " +
              (r.voting.quarantine
                ? "Quarantine (review only)"
                : "No quarantine tag"),
            bold: true,
          },
          {
            text:
              Object.keys(r.voting.voters).length +
              " of 3 verdicts available · " +
              r.voting.positive +
              " flagged malware",
          },
          ...Object.entries(r.voting.voters).map(([name, flag]) => ({
            text: name + (flag ? " · Flagged" : " · Lower risk"),
          })),
          note(
            "Three verdicts are required. Missing evidence cannot establish safety. Nothing was blocked.",
          ),
        ]
      : []),
    section("Evidence register"),
    table(
      ["Source", "Outcome", "Finding", "Priority"],
      [101, 65, "*", 39],
      r.rows.map((row, i) => [
        "E" + (i + 1) + "  " + row.name,
        row.stale ? "Historical" : row.status,
        row.fact,
        row.priority == null ? "—" : String(row.priority),
      ]),
    ),
    note(
      "Coverage includes explicit no-record responses. A dash means the source contributed no numerical priority.",
    ),
    {
      text: "Evidence and method",
      pageBreak: "before",
      fontSize: 23,
      bold: true,
    },
    section("Observation history"),
    table(
      ["Time in UTC", "Original epoch", "Event", "Source"],
      [96, 99, 108, "*"],
      events.map((e) => [utc(e.stamp), e.epoch, e.label, e.source]),
    ),
    note(
      "Epoch values are Unix seconds unless marked ms. ISO dates are converted to seconds. First seen refers to the source’s observation. Import and report times do not establish creation or infection dates.",
    ),
    section("Scoring rationale"),
    {
      text: current.length
        ? "The highest eligible priority was " +
          Math.max(...current.map((x) => x.priority)) +
          ". " +
          (r.score === null
            ? "A warning, contextual match or coverage gap prevented a Low rating."
            : "The result follows " + r.drivers.join(", ") + ".")
        : "No eligible source supplied a current numerical rating. The result remains Unknown.",
    },
    note(
      "Policy " +
        r.policy +
        " uses the highest current priority once to avoid counting overlapping feeds twice. The score ranks review urgency. It is not a probability.",
    ),
    note(
      "Low starts below 25. Moderate begins at 25, High at 60 and Critical at 85. Only observations from the previous 30 days can contribute points.",
    ),
    ...r.rows
      .filter((row) => row.counts)
      .map((row) => {
        const { malicious, suspicious, harmless } = row.counts;
        const weight = malicious + suspicious / 2;
        return note(
          "VirusTotal reported " +
            malicious +
            " malicious, " +
            suspicious +
            " suspicious and " +
            harmless +
            " harmless verdicts. " +
            (weight
              ? "Each suspicious vote counts half. With weighted votes W = " +
                weight +
                " and harmless votes H = " +
                harmless +
                ", the priority is 25 + 55W/(W + 6) + 20W/(W + H + 5), rounded to the nearest point."
              : "With no flagged votes, five or more harmless verdicts are needed for a source priority of 10."),
        );
      }),
    ...r.rows
      .filter((row) => row.name === "AbuseIPDB" && row.priority != null)
      .map(() =>
        note(
          "AbuseIPDB contributes 25 plus 0.65 times its positive confidence score, rounded to the nearest point.",
        ),
      ),
    note(
      "A current exact malware record or Safe Browsing listing contributes 80. Community lists supply context only. Overlapping listings do not increase the score.",
    ),
    section("Coverage and limitations"),
    ...narrative.map(note),
  ];
  if (facts.length)
    content.push(
      section("Technical findings and classification"),
      table(["Source", "Field", "Reported value"], [55, 120, "*"], facts),
      note(
        "Labels are attributed to individual sources. Providers can disagree on malware names and categories.",
      ),
    );
  if (engines.length)
    content.push(
      {
        text: "Security engine appendix",
        fontSize: 22,
        bold: true,
        pageBreak: "before",
      },
      note(
        "All " +
          engines.length +
          " engine results from VirusTotal’s last analysis, independent of filters on the results page. An undetected entry is an absence of a verdict.",
      ),
      table(
        ["Engine", "Category", "Reported verdict"],
        [145, 92, "*"],
        engines.map((e) => [e.name, e.category, e.verdict || "—"]),
      ),
    );
  return {
    info: { title: "AegisTrace investigation report", author: "AegisTrace" },
    pageSize: "A4",
    pageMargins: [44, 68, 44, 56],
    defaultStyle: {
      font: "Roboto",
      fontSize: 10.5,
      lineHeight: 1.22,
      color: ink,
    },
    header: {
      margin: [44, 26, 44, 0],
      stack: [
        {
          columns: [
            { text: "AEGISTRACE", fontSize: 12, bold: true },
            {
              text: r.databaseOnly ? "Database check" : "Reputation check",
              alignment: "right",
              color: grey,
              fontSize: 9,
            },
          ],
        },
        {
          canvas: [
            {
              type: "line",
              x1: 0,
              y1: 7,
              x2: 507,
              y2: 7,
              lineWidth: 0.8,
              lineColor: "#dcdcdc",
            },
            {
              type: "line",
              x1: 0,
              y1: 7,
              x2: 42,
              y2: 7,
              lineWidth: 2,
              lineColor: "#06b6d4",
            },
          ],
        },
      ],
    },
    footer: (page, total) => ({
      margin: [44, 17, 44, 0],
      fontSize: 9,
      color: grey,
      columns: [
        { text: "AegisTrace   /   " + generated + " UTC" },
        { text: page + "  /  " + total, alignment: "right" },
      ],
    }),
    pageBreakBefore: (node, context) =>
      node.headlineLevel === 2 &&
      context.getFollowingNodesOnPage().length === 0,
    content,
  };
}

export async function saveReport(r: Result, url: boolean) {
  await pdfMake
    .createPdf(documentFor(r, url))
    .download("AegisTrace-" + r.at.slice(0, 10) + ".pdf");
}
