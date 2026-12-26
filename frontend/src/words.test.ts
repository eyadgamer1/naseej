import assert from "node:assert/strict";
import { test } from "node:test";
import { about, ago, headline, inText, list } from "./words.ts";

const cells = (...s: string[]) => s.map((state) => ({ state })) as any;

test("a dead sensor is said before anything else", () => assert.match(headline(cells("proven", "proven"), ["zeek"]), /^Zeek is off\./));
test("missed attacks are named", () => assert.equal(headline(cells("proven", "blind", "stale"), []), "1 of 3 checks are protected. 1 missed a test attack. 1 needs a new test."));
test("nothing proven is not dressed up", () => assert.match(headline(cells("untested"), []), /^0 of 1 checks are protected\. 1 is not tested yet\.$/));
test("times read naturally", () => {
  assert.equal(ago(7200), "2 hours ago");
  assert.equal(ago(60), "1 minute ago");
});
test("lists", () => assert.equal(list(["a", "b", "c"]), "a, b and c"));
test("abbreviations keep their capitals", () => assert.deepEqual(["DNS tunnel", "Data theft"].map(inText), ["DNS tunnel", "data theft"]));
test("an alert group is named after its most severe alert", () => {
  const mark = (technique: string | null, severity: number, count: number) => ({ host: "web-01", technique, end: 0, severity, count });
  assert.equal(about({ marks: [mark("T1046", 2, 30), mark("T1190", 1, 5)], actor_name: "attacker" }), "Web injection");
  assert.equal(about({ marks: [mark(null, 2, 1)], actor_name: "client-01" }), "Other alert");
});
