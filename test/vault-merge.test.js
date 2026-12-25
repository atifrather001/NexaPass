const test = require("node:test");
const assert = require("node:assert");
const { mergeEntries, sameEntries, looksReplaced } = require("../vault-merge");

const e = (id, password = "p", updatedAt = 1) => ({ id, title: id, password, updatedAt });
const merge = (b, l, r) => mergeEntries(b, l, r, () => "new");
const ids = (list) => list.map((x) => x.id).sort();

test("entries added on both computers are all kept", () => {
  assert.deepEqual(ids(merge([e("a")], [e("a"), e("l")], [e("a"), e("r")])), ["a", "l", "r"]);
});

test("a deletion on either side carries over", () => {
  const base = [e("a"), e("b"), e("c")];
  assert.deepEqual(ids(merge(base, [e("b"), e("c")], [e("a"), e("c")])), ["c"]);
});

test("an edit beats a deletion", () => {
  assert.equal(merge([e("a")], [], [e("a", "new", 2)])[0].password, "new");
  assert.equal(merge([e("a")], [e("a", "new", 2)], [])[0].password, "new");
});

test("a one-sided edit wins", () => {
  assert.equal(merge([e("a")], [e("a", "x", 2)], [e("a")])[0].password, "x");
  assert.equal(merge([e("a")], [e("a")], [e("a", "x", 2)])[0].password, "x");
});

test("edits on both sides keep the newest and a copy of the other", () => {
  const out = merge([e("a")], [e("a", "mine", 2)], [e("a", "theirs", 3)]);
  assert.equal(out.find((x) => x.id === "a").password, "theirs");
  assert.equal(out.find((x) => x.id === "new").password, "mine");
});

test("the same content edited twice makes no copy", () => {
  assert.equal(merge([e("a")], [e("a", "x", 2)], [e("a", "x", 3)]).length, 1);
});

test("sameEntries ignores order", () => {
  assert.ok(sameEntries([e("a"), e("b")], [e("b"), e("a")]));
  assert.ok(!sameEntries([e("a")], [e("a", "x")]));
});

test("a blank or unrelated vault is recognised as a replacement", () => {
  assert.ok(looksReplaced([e("a"), e("b")], []));
  assert.ok(looksReplaced([e("a"), e("b")], [e("z")]));
  assert.ok(!looksReplaced([e("a"), e("b")], [e("a")]));
  assert.ok(!looksReplaced([e("a")], []));
});
