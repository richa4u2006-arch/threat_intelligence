import test from "node:test";
import assert from "node:assert/strict";
import { localTime, relativeAge, timelineEvents } from "../app/timestamps.ts";

test("ages use the viewer's clock, including future expirations", () => {
  const now = 1735689600;
  assert.equal(relativeAge(now, now), "just now");
  assert.equal(relativeAge(now - 60, now), "1 minute ago");
  assert.equal(relativeAge(now - 7200, now), "2 hours ago");
  assert.equal(relativeAge(now + 172800, now), "in 2 days");
  assert.equal(localTime(now), new Date(now * 1000).toLocaleString(undefined, {
    dateStyle: "medium", timeStyle: "long",
  }));
});

test("chronology retains original epoch precision and separates feed refresh", () => {
  const events = timelineEvents({
    at: "2025-01-02T00:00:00Z",
    rows: [{
      name: "Provider", timestamp: 1735689600.125, snapshot: 1735689601.25,
      events: { "Latest analysis": 1735689600.125, "Certificate valid until": 1735862400 },
      originalEpochs: { "Latest analysis": "1735689600125" },
    }],
  });
  assert.deepEqual(events.map(e => e.label), [
    "Latest analysis", "Feed imported", "Report generated", "Certificate valid until",
  ]);
  assert.equal(events[0].epoch, "1735689600125 ms");
  assert.equal(events[1].epoch, "1735689601.25");
});
