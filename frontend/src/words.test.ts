import assert from "node:assert/strict";
import { test } from "node:test";
import { ago, headline, list } from "./words.ts";

const cells = (...s: string[]) => s.map((state) => ({ state })) as any;

test("a dead sensor is said before anything else", () => assert.match(headline(cells("proven", "proven"), ["zeek"]), /^Zeek has gone silent/));
test("missed attacks are named", () => assert.equal(headline(cells("proven", "blind", "stale"), []), "Silence can be trusted in 1 of 3 places. 1 would miss an attack."));
test("nothing proven is not dressed up", () => assert.match(headline(cells("untested"), []), /cannot be trusted anywhere/));
test("times read naturally", () => {
  assert.equal(ago(7200), "2 hours ago");
  assert.equal(ago(60), "1 minute ago");
});
test("lists", () => assert.equal(list(["a", "b", "c"]), "a, b and c"));
