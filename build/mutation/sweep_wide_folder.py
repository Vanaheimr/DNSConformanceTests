# -*- coding: utf-8 -*-
"""Second pass for a block: re-judge its survivors with the wider bench.

The first pass asks "do the tests of one project catch this", which is not the
question worth asking: the DNS code is shared, and a mutant in `DomainName` that
the record tests cannot see may well be caught by the server or DNSSEC ones. A
mutant is only a gap once no project sees it.

Only survivors are re-run, which is what makes it affordable, and the block's own
judge is left out because pass 1 already asked it.

    python build/mutation/sweep_wide_folder.py core

Three outcomes:
  KILLED-ELSEWHERE     another project caught it — the first pass was too narrow
  SURVIVED-EVERYWHERE  no test in any of these projects notices the change
  BUILD-FAILED         not a viable mutant (pass 1 should have filtered these)

A replay is the same loop with the block's own judge as the whole bench, for when
that judge's tests changed after pass 1. It plants every survivor at the revision
pass 1 measured, so it runs in a checkout of the new tests pinned to that
revision, with every tracker that revision fails marked KnownIssue:

    python build/mutation/sweep_wide_folder.py multicast --replay

  KILLED-ON-REPLAY     the new tests catch what the old ones did not
  SURVIVED-ON-REPLAY   still nothing in the judge notices
"""

import io
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from sweep_folder import (BLOCKS, SRCROOT, ROOT, project, assembly, read, write,
                          run, run_groups, shard_of, failed_tests, failing_again,
                          TIMEOUT, TIMED_OUT, BUILD_FLAGS)

# Every conformance project that needs neither Docker nor WSL. The interop lane
# is left out on purpose: its judges live outside this machine's control, and a
# mutant "surviving" because BIND was unavailable would be a lie.
BENCH = ["WireFormat", "Edns", "Dnssec", "Server", "Client", "SecureTransports",
         "Multicast", "ResourceRecords"]

FAILED = re.compile(r"(?:Fehler|Failed):\s*(\d+)")

# The one thing that tells "the compiler rejected this mutant" apart from "this
# machine could not build at all". Without it a locked output file, a wedged
# test host or a full disk is recorded as a property of the code - which is how
# 179 lines that had already built in pass 1 came to be filed as not viable.
COMPILER_ERROR = re.compile(r": error CS[0-9]+", re.IGNORECASE)


def not_the_mutants_fault(Result):
    """True when a build failed for a reason the mutation cannot explain."""
    return COMPILER_ERROR.search((Result.stdout or "") + (Result.stderr or "")) is None

# The only two pass 1 verdicts that are answers. KILLED means the block's own
# judge caught the mutant and there is nothing left to ask; BUILD-FAILED means the
# compiler rejected it, checked against an actual `error CS` rather than a return
# code, so it is not a program and cannot be tested.
#
# Everything else is a row pass 1 never settled - a timeout, a run whose summary
# could not be read, a mutant the harness refused to plant - and every one of them
# has to be asked again here. Stated as what is finished rather than as a list of
# what is not, because the failure this guards against is a row falling out
# silently: a verdict name nobody thought of lands on the re-measure side, which
# costs a run, while the other way round costs a line and says nothing.
#
# DNSClient.cs:558 is the line that paid for the lesson. It came out of pass 1 as
# PARSE-ERROR, matched neither of the two verdicts this test used to name, never
# entered pass 2, and so never reached the classifier that would have flagged it
# as unmeasured. Neither killed nor surviving - absent. See MUTATION.md, "245 real
# gaps, and the one that vanished".
SETTLED = ("KILLED", "BUILD-FAILED")

TOTAL  = re.compile(r"(?:gesamt|total):\s*(\d+)", re.IGNORECASE)


def build(proj):
    return run(["dotnet", "build", proj, "-v", "q", "--nologo"])


def build_all(bench):
    """One build for the whole bench rather than seven.

    A mutant that survives everywhere pays for every project in the bench, and
    seven `dotnet build` invocations cost fourteen seconds more than one over
    the solution — measured, not assumed. Over a few hundred survivors that is
    an hour of the run spent starting the same tool again.

    A replay's bench is one project, and the solution would build the other
    eleven for nothing."""
    if len(bench) == 1:
        return run(["dotnet", "build", project(bench[0])] + BUILD_FLAGS)
    return run(["dotnet", "build", os.path.join(ROOT, "DNSConformanceTests.slnx")]
               + BUILD_FLAGS)

# A test that is red for a documented reason cannot serve as a detector: it fails
# for the mutant and for the clean tree alike. TestCategories.KnownIssue marks
# exactly those - an RFC requirement Hermod is known to violate, with an entry in
# FINDINGS.md and the test left red as the tracking signal PLAN.md section 9 asks
# for. The sweep leaves them out so that a documented deviation and a broken
# bench do not look the same from here.
KNOWN_ISSUE = ["--filter", "TestCategory!=KnownIssue"]

# A replay of a block whose judge is large may name the test classes whose tests
# changed since pass 1 ("replay_classes"): the rest of the judge already said
# what it says about these mutants in pass 1, and asking it again only costs
# time. Set by main() for a replay only.
REPLAY_CLASSES = ()

# What the last test run printed, kept for a baseline that is not clean.
LAST_OUTPUT = ""

# A kill by this many tests or fewer is asked for again, those tests alone.
FEW = 20


def run_tests(name, timeout=1800):

    global LAST_OUTPUT
    counted, LAST_OUTPUT = run_groups(name, timeout, REPLAY_CLASSES)
    return counted


def judge(name, timeout=1800):
    """What a project says about the mutant in place: its count, and the tests that
    noticed. A failure no test repeats is taken for the machine's, not the mutant's."""

    counted, printed = run_groups(name, timeout, REPLAY_CLASSES)

    if counted is TIMEOUT or counted is None or not 0 < counted[0] <= FEW:
        return counted, []

    first = failed_tests(printed)
    again = failing_again(name, first, timeout) if first else None

    if again is None:
        return counted, first
    if not again:
        print("  not repeated: %s: %s" % (name, "; ".join(first)), flush=True)
        return (0, counted[1]), []
    return counted, again


def main():

    args    = [a for a in sys.argv[1:] if not a.startswith("--")]
    replay  = "--replay" in sys.argv
    shard, shards = shard_of(sys.argv)

    if not args or args[0] not in BLOCKS:
        sys.exit("usage: sweep_wide_folder.py <%s> [limit] [--replay] [--shard=i/n]" % "|".join(sorted(BLOCKS)))

    name    = args[0]
    limit   = int(args[1]) if len(args) > 1 else 0
    block   = BLOCKS[name]

    # A replay asks the block's own judge again and nothing else: what the rest
    # of the bench says about these mutants is pass 2's answer, and it stays true.
    bench   = [block["judge"]] if replay else [b for b in BENCH if b != block["judge"] and
                                                   b in block.get("wide_bench", BENCH)]

    # A pass 1 that asked only some of the judge's classes (judge_classes) has
    # not heard the judge's whole answer: pass 2 asks it first, about every
    # survivor, and the rest of the bench only where wide_only lets it. The same
    # where the judge gained tests between the passes (judge_again).
    partial = not replay and bool(block.get("judge_classes") or block.get("judge_again"))
    if partial:
        bench = [block["judge"]] + bench

    def bench_for(rel):
        if not partial or "wide_only" not in block or rel in block["wide_only"]:
            return bench
        return [block["judge"]]

    # replay_classes is either the classes for every file of the block, or a
    # map from a file to its own: the baseline asks all of them, a mutant only
    # those of its file.
    global REPLAY_CLASSES
    wanted = block.get("replay_classes", ()) if replay else ()
    def classes_for(rel):
        if isinstance(wanted, dict):
            return tuple(wanted.get(rel, ()))
        return tuple(wanted)
    REPLAY_CLASSES = (tuple(sorted({c for v in wanted.values() for c in v}))
                      if isinstance(wanted, dict) else tuple(wanted))

    killed, survived = (("KILLED-ON-REPLAY", "SURVIVED-ON-REPLAY") if replay else
                        ("KILLED-ELSEWHERE", "SURVIVED-EVERYWHERE"))

    pass1   = os.path.join(HERE, "results", "%s-pass1.tsv" % name)
    results = os.path.join(HERE, "results", "%s-%s.tsv" % (name, "replay" if replay else "pass2"))

    if not os.path.exists(pass1):
        sys.exit("no first pass to read: " + pass1)

    # Counted over every row, not just the surviving ones: at LOC.cs:487 the
    # survivors are candidates 0, 1 and 3, and counting survivors alone would
    # send the third re-plant at candidate 2 - the one a test kills.
    survivors, tally = [], {}
    for line in io.open(pass1, encoding="utf-8"):
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        key = (p[0], int(p[1]), p[2])
        k   = int(p[5]) if len(p) >= 6 else tally.get(key, 0)
        tally[key] = tally.get(key, 0) + 1
        if p[3] not in SETTLED and (replay or partial or "wide_only" not in block or p[0] in block["wide_only"]):
            survivors.append((p[0], int(p[1]), p[2], k))

    # Round-robin over the files rather than straight down the list. Pass 1
    # orders by file, so a straight read spends its first hour on one of them
    # and says nothing about the rest — and the first verdicts are the ones that
    # tell you whether the harness is working at all.
    by_file = {}
    for s_ in survivors:
        by_file.setdefault(s_[0], []).append(s_)

    interleaved = []
    while any(by_file.values()):
        for rel in sorted(by_file):
            if by_file[rel]:
                interleaved.append(by_file[rel].pop(0))
    survivors = [s_ for i, s_ in enumerate(interleaved) if i % shards == shard]

    def load_done(path):
        found, tally = set(), {}
        if not os.path.exists(path):
            return found
        for line in io.open(path, encoding="utf-8"):
            p = line.rstrip("\n").split("\t")
            if len(p) >= 3:
                key = (p[0], p[1], p[2])
                k   = p[5] if len(p) >= 6 else str(tally.get(key, 0))
                tally[key] = tally.get(key, 0) + 1
                found.add(key + (k,))
        return found

    done = load_done(results)

    print("block      %s" % name)
    print("bench      %s" % ", ".join(bench))
    print("survivors  %d, %d already recorded\n" % (len(survivors), len(done)), flush=True)

    # A green baseline on every bench project, and the test count each one has,
    # so a mutant that changes the count is visible rather than averaged away.
    if build_all(bench).returncode != 0:
        sys.exit("baseline build of the solution failed")

    # A replay whose classes differ by file needs a baseline for each set of
    # classes: a mutant runs only its own, and compared with the union every
    # one of them would "move the test count".
    sets     = (sorted({classes_for(rel) for rel in wanted})
                if isinstance(wanted, dict) else [REPLAY_CLASSES])

    expected = {}
    caps     = {}

    for b in bench:

        for classes in sets:

            REPLAY_CLASSES = classes

            measured = time.time()
            counted  = run_tests(b)
            seconds  = time.time() - measured

            if counted is TIMEOUT or counted is None or counted[0] != 0:
                # A red baseline says which test only in what dotnet printed.
                with io.open(os.path.join(HERE, "results", "%s-baseline-failure.log" % name), "w", encoding="utf-8") as f:
                    f.write(LAST_OUTPUT)
                sys.exit("baseline is not clean for %s %s: %s" % (b, "|".join(classes), counted))

            expected[(b, classes)] = counted[1]

            # Each project gets its own bound, ten times its clean run. Without
            # one a single mutant that spins costs thirty minutes per project
            # rather than per pass.
            caps[(b, classes)] = max(120, int(seconds * 10))

            print("  baseline %-18s %4d tests in %3.0f s (a mutant gets %d s)%s"
                  % (b, counted[1], seconds, caps[(b, classes)],
                     ("  " + "|".join(classes)) if classes else ""), flush=True)

    print()

    # A line can carry the same operator more than once, so (file, line,
    # operator) names several mutants and not one. The occurrence index is what
    # tells them apart: pass 2 needs it to re-plant the one that survived, and a
    # resumed run needs it to tell the third occurrence from the first.
    nth = [0]

    def record(rel, line_no, op, verdict, detail):
        with io.open(results, "a", encoding="utf-8") as f:
            f.write("%s\t%s\t%s\t%s\t%s\t%d\n"
                    % (rel, line_no, op, verdict, detail, nth[0]))

    import genmut

    started = time.time()
    counts  = {}
    witnesses = {}
    ran     = 0

    for rel, line_no, op, occurrence in survivors:

        nth[0] = occurrence

        if replay:
            REPLAY_CLASSES = classes_for(rel)
            if isinstance(wanted, dict) and not REPLAY_CLASSES:
                sys.exit("no replay_classes for " + rel)

        if (rel, str(line_no), op, str(occurrence)) in done:
            continue

        if limit and ran >= limit:
            break

        ran += 1

        path = os.path.join(SRCROOT, rel.replace("/", "\\"))
        text, nl, bom = read(path)
        lines = text.replace("\r\n", "\n").split("\n")

        candidates = [m for m in genmut.mutants_for(path, rel)
                      if m[1] == line_no and m[2] == op]

        # Not "there must be exactly one". There may be several, and the index
        # says which. A count that no longer reaches it means the line changed
        # under the measurement, and that is worth stopping on rather than
        # planting whichever mutant happens to be first.
        if occurrence >= len(candidates):
            record(rel, line_no, op, "SETUP-ERROR",
                   "occurrence %d of %d - the line no longer generates it"
                   % (occurrence + 1, len(candidates)))
            continue

        mutated = candidates[occurrence][4]

        try:

            lines[line_no - 1] = mutated + "  /*MUTANT*/"
            write(path, "\n".join(lines), nl, bom)

            back, _, _ = read(path)
            if "/*MUTANT*/" not in back:
                record(rel, line_no, op, "SETUP-ERROR", "marker not on disk")
                continue

            verdict, detail = survived, ""

            # Break on the first kill: one project noticing is the whole answer,
            # and the remaining builds would cost a minute each to confirm it.
            before = {b: os.path.getmtime(assembly(b)) for b in bench}

            built = build_all(bench)

            if built.returncode != 0:

                if not_the_mutants_fault(built):
                    sys.exit(("the build failed with no compiler error in it, so this "
                              "is the machine and not the mutant. Stopping rather than "
                              "recording %s:%d as not viable:" + chr(10) + chr(10) + "%s")
                             % (rel, line_no,
                                ((built.stdout or "") + (built.stderr or ""))[-3000:]))

                record(rel, line_no, op, "BUILD-FAILED", "not a viable mutant")
                counts["BUILD-FAILED"] = counts.get("BUILD-FAILED", 0) + 1
                continue

            stale = [b for b in bench_for(rel) if os.path.getmtime(assembly(b)) <= before[b]]
            if stale:
                record(rel, line_no, op, "STALE-BINARY",
                       "not rebuilt: " + ", ".join(stale))
                counts["STALE-BINARY"] = counts.get("STALE-BINARY", 0) + 1
                continue

            # The judge first where it was not asked in full: it is the likeliest to
            # notice. Then the others side by side; the first in the bench's order that
            # noticed is the one named, whichever finished first.
            asked  = bench_for(rel)
            first  = asked[:1] if partial else []
            others = asked[len(first):]

            def answers():
                for b in first:
                    yield b, judge(b, timeout=caps[(b, REPLAY_CLASSES)])
                if others:
                    with ThreadPoolExecutor(len(others)) as pool:
                        yield from zip(others, pool.map(lambda b: judge(b, timeout=caps[(b, REPLAY_CLASSES)]), others))

            for b, (counted, noticed) in answers():

                if counted is TIMEOUT:
                    verdict = "TIMED-OUT"
                    detail  = "%s was still running after %d s" % (b, caps[(b, REPLAY_CLASSES)])
                    break

                if counted is None:
                    verdict, detail = "PARSE-ERROR", "no summary line from %s" % b
                    break

                failed, total = counted
                if failed > 0:
                    verdict = killed
                    detail  = "%s: %d of %d failed" % (b, failed, total)
                    if noticed:
                        detail += ": " + "; ".join(noticed[:3]) + (" ..." if len(noticed) > 3 else "")
                        witnesses.setdefault(b, set()).update(noticed)
                    break

                if total != expected[(b, REPLAY_CLASSES)]:
                    verdict = killed
                    detail  = "%s: the test count moved from %d to %d" % (b, expected[(b, REPLAY_CLASSES)], total)
                    break

            record(rel, line_no, op, verdict, detail)
            counts[verdict] = counts.get(verdict, 0) + 1

        finally:
            write(path, text, nl, bom)

        if ran % 5 == 0:
            rate = (time.time() - started) / ran
            left = (len(survivors) - len(done) - ran) * rate / 60.0
            print("  %4d/%d  %s  (%.0fs each, ~%.0f min left)"
                  % (ran, len(survivors) - len(done),
                     "  ".join("%s %d" % (k, v) for k, v in sorted(counts.items())),
                     rate, left), flush=True)

    for b in bench:
        build(project(b))

    # A test that fails on its own without any mutant says nothing about one: its first
    # connection may take longer in a process of its own than the time the test gives it.
    for b, tests in sorted(witnesses.items()):
        for t in failing_again(b, sorted(tests)) or []:
            print("  fails without a mutant as well, its kills prove nothing: %s: %s" % (b, t))

    print("\nran %d in %.0f min" % (ran, (time.time() - started) / 60.0))
    for k, v in sorted(counts.items()):
        print("  %-22s %4d" % (k, v))
    print("sources restored and rebuilt")
    print("results: %s" % results)


if __name__ == "__main__":
    main()
