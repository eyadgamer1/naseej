import assert from "node:assert/strict";
import { test } from "node:test";
import { about, ago, falseAlarm, headline, inText, list, matches, nextSteps, techniques } from "./words.ts";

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
test("all attacks of a mixed group are listed once, most severe first", () => {
  const mark = (technique: string | null, severity: number, count: number) => ({ host: "web-01", technique, end: 0, severity, count });
  assert.deepEqual(techniques([mark("T1046", 2, 30), mark("T1190", 1, 5), mark(null, 1, 1), mark("T1046", 3, 1)]), ["T1190", "T1046"]);
});
test("next steps fit the attack, with a fallback", () => {
  assert.match(nextSteps("T1110")[1], /password/);
  assert.equal(nextSteps(undefined).length, 3);
});
test("the false alarm word is honest", () => {
  const one = { text: "x", events: [] };
  const word = (canary: string | null, severity: number, n: number) => falseAlarm({ canary, severity, against: Array(n).fill(one) }).word;
  assert.deepEqual([word("canary-1", 1, 1), word(null, 1, 0), word(null, 1, 1), word(null, 3, 1), word(null, 2, 2)],
    ["Likely", "Nothing here points to it", "Possible", "Likely", "Likely"]);
});
test("filters match severity, sensor, device, IP and rule", () => {
  const t = { title: "SQL injection", severity: 1, actor: "10.0.0.9", actor_name: "attacker", targets: ["10.0.0.5"], target_names: ["web-01"], marks: [] } as any;
  const seen = { engines: ["suricata"], rules: "SQL injection 9000002" };
  const hit = (severity: number, sensor: string, query: string) => matches(t, { severity, sensor, query }, seen);
  assert.deepEqual([hit(0, "", ""), hit(1, "suricata", "WEB-01"), hit(0, "", "10.0.0.9"), hit(0, "", "9000002")], [true, true, true, true]);
  assert.deepEqual([hit(2, "", ""), hit(0, "zeek", ""), hit(0, "", "dns")], [false, false, false]);
});
