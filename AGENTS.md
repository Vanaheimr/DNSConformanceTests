# Working on DNSConformanceTests

This repository tests the DNS client and server of
[Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod) against the DNS RFCs and
against foreign implementations: BIND, Knot, ldns, native DNS-SD and the public
resolvers. The code under test is not here. It is in the submodule
`libs/Hermod`. Use English for code, comments, documentation and commit
messages.

This file is the short version. The documents below have the reasons. They are
long, so search them for the RFC, the finding or the file you are working on.

## Find the right file

| Area | Where |
| --- | --- |
| The DNS code under test | `libs/Hermod/Hermod/DNS/`, described in its [README](libs/Hermod/Hermod/DNS/README.md) |
| Hermod's own DNS tests | `libs/Hermod/HermodTests/DNS/` |
| Conformance tests, one project per area | `conformance/` |
| Tests with foreign programs and servers | `interop/` |
| The independent codec, probes, scripted servers and fixtures | `src/DNSConformance.Core/` |
| Test zones and signed DNSSEC material | `fixtures/` |
| What each RFC section is covered by, and what is open | [PLAN.md](PLAN.md), section 4 |
| Every deviation found, and how ambiguous RFC text is read | [FINDINGS.md](FINDINGS.md) |
| How well the tests watch the code | [MUTATION.md](MUTATION.md) and `build/mutation/` |
| Status, test counts, test categories, WSL setup | [README.md](README.md) |

## Build and test

You need the .NET 11 SDK. The offline tests use loopback sockets and nothing
else.

```sh
git submodule update --init --recursive
dotnet build DNSConformanceTests.slnx
dotnet test DNSConformanceTests.slnx --no-build --filter "TestCategory!=Online&TestCategory!=WSL&TestCategory!=Docker&TestCategory!=Multicast&TestCategory!=KnownIssue"
dotnet test conformance/DNSConformance.Dnssec.Tests          # one area
dotnet test DNSConformanceTests.slnx --filter "TestCategory=KnownIssue"
```

- The third command is what CI runs, on Windows and on Debian. The nightly adds
  the live resolvers, the foreign tools and a run against Hermod's `master`.
- A test whose prerequisite is missing skips and says why. A skip is not a pass:
  report it.
- `MSB3202` or `CS0234` about Styx, CBOR or TOTP means that a submodule is
  missing.
- `git submodule update` puts `libs/Hermod` back on the pinned commit. If you
  moved it on purpose, check it before you build, or you test the wrong Hermod.
- The DNSSEC signatures under `fixtures/zones/signed/` last thirty days. If all
  DNSSEC tests turn Bogus at once, look at `FixtureFreshnessTests` first and
  sign again: `wsl -e sh fixtures/zones/resign.sh`. CI signs its own.

## Rules to keep

- **Never test Hermod with Hermod.** Read what it writes with `RawDns`, and
  build what it reads with `RawDns`, RFC vectors or a foreign program. If
  `RawDns` is wrong, fix it by the RFC, not to match Hermod.
- **The RFC decides**, not what Hermod does today and not what BIND does. Put the
  section in `[Property("RFC", "…")]` and quote the requirement in a comment.
  Check every quote against the text of the RFC.
- **Fix Hermod in Hermod.** A defect found here becomes a branch there, with a
  regression test beside the fix. Do not work around it in a test or a fixture.
- **A red test falls into one of three groups**: a defect of the suite, a
  deviation of Hermod, or an ambiguous RFC. PLAN.md, section 9, says what to do
  with each.
- **See a new test fail before you trust it.** A test that asserts an absence
  needs a control which proves that there was contact at all.
- **A failure that comes and goes is a finding.** Find out whether the test or
  Hermod is at fault before you repeat the run or raise a timeout.
- **A test needs no network unless its category says so.** The categories are in
  `TestCategories.cs`.
- **Do not commit a submodule by accident.** `git add -A` and `git commit -a`
  record whatever commit it is on. Add files by name.

## Findings and the pin

1. A deviation gets the next free number in FINDINGS.md. Look at open pull
   requests and branches first, because others may have taken it. A defect that
   violates no RFC gets no number.
2. Its tests arrive first, red and tagged `KnownIssue`, and PLAN.md marks them
   as open.
3. The fix goes into Hermod, and all of HermodTests has to pass, not only the
   DNS tests.
4. The pin follows: move `libs/Hermod` to a commit that is on Hermod's `master`,
   take the `KnownIssue` tags off, and mark the finding as fixed in FINDINGS.md
   and PLAN.md.

## Mutation sweeps

`build/mutation/sweep_folder.py` changes Hermod's sources in place, for hours.
While it runs, do not build, test or edit in that checkout, and do not read
sources from its working tree; use `git -C libs/Hermod show HEAD:<path>`. Give
each sweep a worktree of its own. MUTATION.md, *How it runs*, has the rest.

## Style

Follow the code around you: framework type names (`String`, `Int32`, `Boolean`),
aligned columns, `#region` blocks, and test names that state the behaviour. A
failure message says which requirement is violated. Keep each file's line endings
and byte order mark; shell scripts have LF.

## Prepare the change

- Build the solution and run the offline tests. After moving a submodule, build
  the whole solution first.
- When the number of tests changes, measure it again and update README.md and
  PLAN.md.
- This repository is public. Commit no private keys, and no text of standards that may
  not be redistributed.
- State which checks you ran and which you left out.
