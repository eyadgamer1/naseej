import assert from "node:assert/strict";
import { test } from "node:test";
import { grain, layout, thickness } from "./paint.ts";

const host = (name: string, techniques: string[]) => ({ name, ip: "", volume: [], states: Object.fromEntries(techniques.map((t) => [t, ""])) });

test("strands fill the width without overlapping", () => {
  const l = layout({ hosts: [host("a", ["1", "2"]), host("b", ["1"])], times: [1, 2, 3] }, 900, 10);
  assert.equal(l.strands.length, 3);
  assert.equal(l.height, 30);
  assert.ok(l.bands[0].x1 < l.bands[1].x0);
  assert.ok(l.bands[1].x1 <= 900);
});
test("no hosts is not an error", () => assert.equal(layout({ hosts: [], times: [] }, 900, 10).strands.length, 0));
test("more traffic never makes a thinner thread", () => {
  const w = [0, 10, 1e3, 1e6, 1e12].map((b) => thickness(b, 30));
  assert.deepEqual(w, [...w].sort((a, b) => a - b));
  assert.ok(w.at(-1)! < 30);
});
test("grain is steady and in range", () => {
  assert.equal(grain(3, 4), grain(3, 4));
  for (let i = 0; i < 500; i++) assert.ok(grain(i, i * 7) >= 0 && grain(i, i * 7) < 1);
});
