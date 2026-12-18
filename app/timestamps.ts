import type { Result } from "./Report";

const local = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "long",
});
const relative = new Intl.RelativeTimeFormat("en", { numeric: "always" });
const units = [
  ["year", 365.25 * 86400],
  ["month", 30.4375 * 86400],
  ["day", 86400],
  ["hour", 3600],
  ["minute", 60],
] as const;

export function localTime(seconds: number) {
  return local.format(seconds * 1000);
}

export function relativeAge(seconds: number, now: number) {
  const offset = seconds - now;
  for (const [unit, length] of units) {
    if (Math.abs(offset) >= length)
      return relative.format(Math.trunc(offset / length), unit);
  }
  return offset > 0 ? "in less than a minute" : "just now";
}

export function timelineEvents(r: Result) {
  const at = Date.parse(r.at) / 1000;
  const events = [
    {
      source: "AegisTrace",
      label: "Report generated",
      stamp: at,
      epoch: String(at),
    },
  ];
  for (const row of r.rows) {
    const labels = { ...row.events };
    if (row.timestamp && !Object.values(labels).includes(row.timestamp)) {
      const label =
        row.name === "Safe Browsing" ? "Listing checked" : "Observation";
      labels[label] = row.timestamp;
    }
    if (row.snapshot) labels["Feed imported"] = row.snapshot;
    for (const [label, stamp] of Object.entries(labels)) {
      if (!Number.isFinite(stamp)) continue;
      const raw = row.originalEpochs?.[label];
      const epoch =
        raw && Number(raw) !== stamp ? raw + " ms" : (raw ?? String(stamp));
      events.push({ source: row.name, label, stamp, epoch });
    }
  }
  return events.sort((a, b) => a.stamp - b.stamp);
}
