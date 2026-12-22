# -*- coding: utf-8 -*-
"""Put the shards of a sweep together.

    python build/mutation/merge_shards.py multicast pass1 ../mc-2 ../mc-3

Reads build/mutation/results/<block>-<pass>.tsv of this worktree and of each one
named, and writes this one's anew, in the order the mutants stand in. It refuses
a mutant measured twice, one never measured, and one the source does not have.
"""

import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from sweep_folder import BLOCKS, mutants_in


def rows(path):
    for line in io.open(path, encoding="utf-8"):
        p = line.rstrip("\n").split("\t")
        if len(p) >= 6:
            yield (p[0], p[1], p[2], p[5]), line


def main():

    if len(sys.argv) < 4 or sys.argv[1] not in BLOCKS or sys.argv[2] not in ("pass1", "pass2"):
        sys.exit("usage: merge_shards.py <block> <pass1|pass2> <worktree>...")

    name, which = sys.argv[1], sys.argv[2]
    own         = os.path.join(HERE, "results", "%s-%s.tsv" % (name, which))
    tail        = os.path.join("build", "mutation", "results", "%s-%s.tsv" % (name, which))
    found       = {}

    for path in [own] + [os.path.join(w, tail) for w in sys.argv[3:]]:
        for key, line in rows(path):
            if key in found:
                sys.exit("measured twice: %s" % (key,))
            found[key] = line

    # What there is to measure: every mutant in pass 1, in pass 2 what pass 1 left.
    wanted, seen = [], {}
    if which == "pass1":
        for rel, line_no, op, _, _ in mutants_in(BLOCKS[name]):
            k = (rel, str(line_no), op)
            wanted.append(k + (str(seen.get(k, 0)),))
            seen[k] = seen.get(k, 0) + 1
    else:
        for key, line in rows(os.path.join(HERE, "results", "%s-pass1.tsv" % name)):
            if line.split("\t")[3] not in ("KILLED", "BUILD-FAILED"):
                wanted.append(key)

    missing = [k for k in wanted if k not in found]
    strange = [k for k in found if k not in set(wanted)]
    if missing or strange:
        sys.exit("%d not measured, %d unknown: %s" % (len(missing), len(strange), (missing + strange)[:5]))

    with io.open(own, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(found[k] for k in wanted)

    print("%d rows in %s" % (len(wanted), own))


if __name__ == "__main__":
    main()
