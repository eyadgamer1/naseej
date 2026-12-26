import assert from "node:assert/strict";
import test from "node:test";
import { options, segments } from "./marks.ts";

const flat = (text: string, marks: [number, number][]) => segments(text, marks).map((s) => [s.text, s.marks]);

test("no marks gives one plain segment", () => {
  assert.deepEqual(flat("abc", []), [["abc", []]]);
  assert.deepEqual(flat("", [[0, 1]]), []);
});
test("overlapping marks split and keep both", () => {
  assert.deepEqual(flat("abcdef", [[1, 4], [2, 5]]), [["a", []], ["b", [0]], ["cd", [0, 1]], ["e", [1]], ["f", []]]);
});
test("out of range, inverted and empty marks are clamped or dropped", () => {
  assert.deepEqual(flat("abc", [[-5, 1], [2, 99], [2, 1], [1, 1], [7, 9], [NaN, 2]]), [["a", [0]], ["b", []], ["c", [1]]]);
});
test("offsets count characters like the backend, not UTF-16 units", () => {
  assert.deepEqual(flat("\u{1F600}ab", [[1, 2]]), [["\u{1F600}", []], ["a", [0]], ["b", []]]);
});
test("options split at rule borders, not inside quotes, and join back exactly", () => {
  const rule = 'alert http any any -> any any (msg:"a; (b) \\" c"; content:"x";  nocase; sid:1;)';
  const parts = options(rule);
  assert.equal(parts.join(""), rule);
  assert.deepEqual(parts, ["alert http any any -> any any (", 'msg:"a; (b) \\" c"; ', 'content:"x";  ', "nocase; ", "sid:1;", ")"]);
  for (const odd of ["", 'broken "quote; here', ";;", "plain"]) assert.equal(options(odd).join(""), odd);
});
