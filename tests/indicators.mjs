import test from "node:test";
import assert from "node:assert/strict";
import { collect, identify } from "../app/indicators.ts";

test("extract without leaking URL components or credentials", () => {
  const list = collect(
    "Visit https://example.org/path?token=hidden.com and example.org. https://user:secret@private.org",
    true,
  );
  assert.deepEqual(
    list.items.map((x) => x.value),
    ["example.org"],
  );
  assert.equal(list.duplicates, 1);
});
test("IP and digest validation", () => {
  for (const value of [
    "127.0.0.1",
    "10.0.0.1",
    "[::1]",
    "::1",
    "999.0.0.2",
    "host.local",
    "a".repeat(63),
  ])
    assert.equal(identify(value), null);
  assert.equal(
    identify("2606:4700:4700:0:0:0:0:1111").value,
    "2606:4700:4700::1111",
  );
  assert.equal(identify("A".repeat(64)).type, "SHA-256");
});
test("structured CSV and validation limits", () => {
  const data = collect(
    'Indicator,Notes\n"example.org","ignore, domain.com"\ninvalid,other',
    false,
  );
  assert.equal(data.items.length, 1);
  assert.equal(data.rejected, 1);
  assert.throws(() =>
    collect(
      Array.from({ length: 501 }, (_, i) => i + ".example.org").join("\n"),
      false,
    ),
  );
  assert.throws(() => collect("x".repeat(1000001), true));
});
