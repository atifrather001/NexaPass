/**
 * NexaPass - merging two copies of a vault.
 *
 * When the vault file is shared between computers, both may change it. This
 * does a three-way merge per entry: `base` is the list both sides started
 * from, `local` is this computer's list and `remote` is what the file has now.
 *
 *  - changed on one side only: that change wins (including deletions)
 *  - deleted on one side, edited on the other: the edited entry is kept
 *  - edited on both sides: the newest edit wins and the other one is kept as a
 *    separate entry, so a password is never lost silently
 */
(function (root) {
  function canonical(entry) {
    if (!entry) return "";
    return JSON.stringify(Object.keys(entry).sort().map((k) => [k, entry[k]]));
  }

  function content(entry) {
    return JSON.stringify(
      ["title", "category", "username", "password", "url", "notes"].map((k) => entry[k] || "")
    );
  }

  function byId(entries) {
    return new Map(entries.map((e) => [e.id, e]));
  }

  function mergeEntries(base, local, remote, newId) {
    const b = byId(base);
    const l = byId(local);
    const r = byId(remote);
    const merged = [];

    for (const id of new Set([...r.keys(), ...l.keys()])) {
      const was = canonical(b.get(id));
      const mine = l.get(id);
      const theirs = r.get(id);
      if (canonical(mine) === canonical(theirs) || canonical(mine) === was) {
        if (theirs) merged.push(theirs);
      } else if (canonical(theirs) === was) {
        if (mine) merged.push(mine);
      } else if (!mine || !theirs) {
        merged.push(mine || theirs);
      } else {
        const mineWins = (mine.updatedAt || 0) >= (theirs.updatedAt || 0);
        const winner = mineWins ? mine : theirs;
        const loser = mineWins ? theirs : mine;
        merged.push(winner);
        if (content(winner) !== content(loser)) {
          merged.push({ ...loser, id: newId(), title: `${loser.title || "Untitled"} (other version)` });
        }
      }
    }
    return merged;
  }

  function sameEntries(a, b) {
    if (a.length !== b.length) return false;
    const other = byId(b);
    return a.every((e) => canonical(e) === canonical(other.get(e.id)));
  }

  /** True when the file no longer holds any of the entries we knew about. */
  function looksReplaced(base, remote) {
    if (base.length < 2) return false;
    const ids = new Set(remote.map((e) => e.id));
    return !base.some((e) => ids.has(e.id));
  }

  const api = { mergeEntries, sameEntries, looksReplaced };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.NPMerge = api;
})(typeof window !== "undefined" ? window : globalThis);
