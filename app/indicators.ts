import ipaddr from "ipaddr.js";
import Papa from "papaparse";

export type Candidate = { value: string; type: string; kind: string };
const domain = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const internal =
  /\.(example|invalid|internal|test|lan|local|localhost|home|corp|onion|arpa)$/;
const digest = /^[0-9a-f]{64}$/;
const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function identify(raw: string): Candidate | null {
  let value = raw.trim().toLowerCase();
  const link = /^https?:\/\//.test(value);
  if (link) {
    if (/[\s\\]/.test(value) || !/^https?:\/\/[^/?#]+/.test(value)) return null;
    try {
      const url = new URL(value);
      if (url.username || url.password) return null;
      value = url.hostname.replace(/^\[|\]$/g, "");
    } catch {
      return null;
    }
  }
  if (value.length > 253) return null;
  if (!link && digest.test(value))
    return { value, type: "SHA-256", kind: "files" };
  if (domain.test(value) && !internal.test(value))
    return { value, type: link ? "URL host" : "Domain", kind: "domains" };
  if (!ipv4.test(value) && !/^[0-9a-f:]*:[0-9a-f:]+$/.test(value)) return null;
  try {
    const ip = ipaddr.parse(value);
    if (ip.range() !== "unicast") return null;
    if (ip.kind() === "ipv4" && ip.toString() !== value) return null;
    return {
      value: ip.toString(),
      type: link ? "URL host" : ip.kind() === "ipv4" ? "IPv4" : "IPv6",
      kind: "ip_addresses",
    };
  } catch {
    return null;
  }
}

// Consume whole URLs first so paths, credentials and queries cannot turn into separate candidates.
const tokens = /[a-z][a-z0-9+.-]{0,20}:\/\/[^\s<>"']+|[^\s<>"',;=()[\]{}]+/gi;
export function collect(text: string, extract: boolean) {
  if (text.length > 1_000_000) throw Error("Choose up to 1 MB of text.");
  const entries = new Map<string, Candidate>();
  let rejected = 0,
    duplicates = 0;
  function add(token: string) {
    if (!token.trim()) return;
    const item = identify(token);
    if (!item) {
      rejected++;
      return;
    }
    if (entries.has(item.value)) {
      duplicates++;
      if (item.type !== "URL host") return;
    }
    entries.set(item.value, item);
    if (entries.size > 500)
      throw Error(
        "More than 500 unique indicators. Split this list into smaller groups.",
      );
  }
  if (extract) {
    for (const m of text.matchAll(tokens)) {
      let end = m[0].length;
      while (end && ".!?".includes(m[0][end - 1])) end--;
      let token = m[0].slice(0, end);
      if (/^[a-z\d.-]+:\d{1,5}$/i.test(token)) continue;
      if (/^[a-z\d.-]+:$/i.test(token)) token = token.slice(0, -1);
      add(token);
    }
  } else {
    const parsed = Papa.parse<string[]>(text, {
      delimiter: ",",
      skipEmptyLines: "greedy",
    });
    if (parsed.errors.length) throw Error("Check the CSV quotation marks.");
    const header = parsed.data[0]?.findIndex((v) =>
      /^(indicator|value|ioc)$/i.test(v.trim()),
    );
    for (const [i, row] of parsed.data.entries()) {
      if (header >= 0) {
        if (i) add(row[header] ?? "");
      } else for (const cell of row) add(cell);
    }
  }
  return {
    items: Array.from(entries.values()),
    duplicates,
    rejected: extract ? 0 : rejected,
  };
}

export function downloadCsv(name: string, rows: string[][]) {
  const csv = Papa.unparse(rows, { escapeFormulae: true, quotes: true });
  const uri = URL.createObjectURL(
    new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" }),
  );
  const anchor = document.createElement("a");
  anchor.href = uri;
  anchor.download = name + ".csv";
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(uri), 1000);
}
