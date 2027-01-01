# Mutation Sweep — what the suite would notice

Every other document here says what the suite **asserts**. This one says what it
**misses**, and it is the only number in the repository that was not chosen by
the person writing the tests.

A conformance suite grades a DNS stack. Nothing grades the suite. A test can be
green because the code is right, or green because the test asks nothing — and
from the outside those look identical. Four tests in this suite turned out to be
the second kind, each found by accident: a compiler error that happened to sit
beside `Is.False.Or.True`, a `.Trim()` in a measurement helper, a test that never
looked at the address family it was named after, and a bound that only asked
whether something *ever* happened.

Mutation testing asks the question directly. Change one thing in the code under
test — flip a comparison, invert a condition, make a rejection succeed — rebuild,
and run the suite. If no test fails, nothing in the suite is watching that line.
The count that belongs here is the one in README's status line, which moves every
round; naming it twice only guarantees one of the two goes stale.

---

## Seven blocks, all measured

The DNS code lives in seven folders and the sweep started with one of them. That
was not a judgement about the others — it was where the work began, and saying so
is the difference between a measurement and a claim. The map, with the cheapest
test project that exercises each:

| block | folder | judged by | mutants | state |
|---|---|---|---:|---|
| `records` | `DNS/ResourceRecords` without the three files of `svcparam` | ResourceRecords | 615 | measured twice, **closed** |
| `core` | `DNS` (the files directly in it) | ResourceRecords | 480 | measured twice, **closed** |
| `tsig` | `DNS/TSIG` | SecureTransports | 95 | measured twice, **2 open** |
| `dnssec` | `DNS/DNSSEC` | Dnssec | 324 | measured three times, **1 open** |
| `client` | `DNS/Client` without the four files of `streams` | Client | 516 | measured three times, **27 open** |
| `multicast` | `DNS/Multicast` | Multicast | 648 | measured three times, **54 open** |
| `server` | `DNS/Server` | Server | 414 | measured twice, **34 open**, 1 never measured |
| `svcparam` | `SVCB.cs`, `HTTPS.cs` and `SVCParameterPresentation.cs` in `DNS/ResourceRecords` | ResourceRecords | 131 | a slice, measured twice, **1 open**, 3 that never finish |
| `streams` | `DNSTCPClient.cs`, `DNSTLSClient.cs`, `DNSStreamPipeline.cs` and `DNSKeepalivePolicy.cs` in `DNS/Client` | Client | 168 | a slice, measured three times, **9 open** |
| `presentation` | `ADNSResourceRecord.cs`, `RRSIG.cs`, `SPF.cs`, `TXT.cs` and `URI.cs` in `DNS/ResourceRecords` | ResourceRecords | 190 | a slice, measured once, **closed**, 5 that never finish |
| `specialuse-client` | `SpecialUseNames.cs`, `NameResolution.cs` and `DNSClient.cs` in `DNS/Client` | Client | 229 | a slice, measured once on .NET 11, **4 open** |
| `specialuse-server` | `SpecialUseZones.cs`, `AuthoritativeDNSRequestHandler.cs`, `InMemoryDNSZone.cs`, `IDNSZoneStore.cs` and `DNSServer.cs` in `DNS/Server` | Server | 276 | a slice, measured once on .NET 11, **24 open**, 22 of them the `server` block's, 1 never measured |
| `dso-wire` | `DNS/DSO` | Server | 102 | a slice, measured once, **closed** |
| `dso-server` | `DNSStreamSession.cs`, `DNSPushSession.cs` and `DNSDelegatedDSOSession.cs` in `DNS/Server` | Server | 170 | a slice, measured twice, **13 open** |
| `dso-client` | `DNSStreamDSO.cs`, `DSOEstablishment.cs`, `DNSPushClient.cs`, `DNSPushDiscovery.cs`, `DNSPushWatcher.cs`, `DNSDelegatedDSO.cs` and `DNSSubscribeHold.cs` in `DNS/Client` | Client | 620 | a slice, measured twice, **47 open**, 2 that never finish |
| `push-proxy` | `DNSPushProxy.cs` and `DNSPushClients.cs` in `DNS/Server` | Server | 41 | a slice, measured once, **closed** |
| `forwarding` | `ForwardingDNSRequestHandler.cs` and `DNSBatchResponder.cs` in `DNS/Server` | Server | 81 | a slice, measured twice, **1 open** |
| `ssh-client` | `DNSSSHClient.cs` in `DNS/Client` | Client | 109 | a slice, measured once, **3 open** |
| `delegated-client` | `DNSDelegatedClient.cs` in `DNS/Client` | Client | 45 | a slice, measured once, **closed** |
| `serve-stale` | `DNSStaleRRsets.cs`, and the lines of `DNSClient.cs` that use it, in `DNS/Client` | Client | 82 | a slice, measured once, **6 open**, 1 that never finishes |
| `client-changes` | the lines changed since their last sweep in thirteen files of `DNS/Client` | Client | 209 | a slice, measured once, **19 open** |
| `server-changes` | the same in eight files of `DNS/Server` | Server | 117 | a slice, measured once, **1 open**, 2 that never finish |
| `records-changes` | the same in twelve files of `DNS`, `DNS/Helpers` and `DNS/ResourceRecords` | ResourceRecords | 113 | a slice, measured once, **closed** |
| `dnssec-changes` | the same in three files of `DNS/DNSSEC` | Dnssec | 30 | a slice, measured once, **closed** |
| `tsig-changes` | the same in `TSIGSigner.cs` | SecureTransports | 9 | a slice, measured once, **closed** |

The last eighteen rows are not blocks. They are the files a fix rewrote after its
block had been measured, swept again at the fix's revision with the block's
judge, and given ledgers of their own: findings 88 and 89 rewrote the SvcParam
presentation, and finding 87 the TCP and TLS clients' queries. Findings 90 to
92 changed both again, and both were swept a second time at the fixes' revision.
Vanaheimr/Hermod#219 changed the stream clients a third time, and the `streams`
slice was swept again at its revision. Findings 98 to 100 changed five files of
the `records` block after its second measurement, and the `presentation` slice
measured them at the fixes' revision. Findings 101 to 109 brought the special-use
names to the client and the server after both blocks had been measured, and the
two `specialuse` slices measured the eight files at `3ec1d3ae`, the first sweep
on .NET 11. DNS Stateful Operations and DNS Push Notifications came after
every block had been measured, and the three `dso` slices measured them at
`1cbbfbc2`, `dso-server` and `dso-client` again at `258364b4`, and the push proxy
as `push-proxy` at `a69263c9`. The server that forwards and DNS over SSH are
as new: `forwarding` was measured at `b63844fa` and again at `e5a50491`,
`ssh-client` at `b63844fa`, and the client that asks through another protocol as
`delegated-client` at `4cd6bd84`. Findings 130 and 131 rewrote what is kept for
serving stale, and `serve-stale` was measured at the fix, `b25cdb3c`. The five
`-changes` slices take no file whole: they are the lines that changed since a file was
last measured, at `b25cdb3c`. The counts in
the table are each slice's latest measurement. See *The result: what changed since each
file's last sweep*, *The result: serving stale*,
*The result: DNS through another protocol*, *The result: a server that forwards, and DNS over SSH*, *The result: the push proxy*, *The result: DSO and DNS
Push*, *The result: the
special-use names of findings 101 to
109*, *The result: the presentation readers of findings 98 to
100*, *The result: the stream clients after #219*, *The result: both slices
again, after findings 90 to 92*, and before them *The result: the stream
clients, measured* and *The result: the SvcParam presentation, measured again*.

One line of `sweep_folder.py` runs any of them. The `multicast` row used to carry
a warning here: its judge had **four tests** for 598 mutable places, so whatever
that block reported would have been a statement about the tests rather than about
mDNS. By the time it was swept it had **thirty-one**, written against RFC 6762
and 6763 first, which is the order that makes a measurement worth taking — first
the tests a reading of the RFC asks for, then the sweep to say what they still do
not reach. The sweep then said something the warning had not foreseen: all
thirty-one were about the responder, and not one of the querier's 192 mutants
died. See *The result: multicast*. The warning stands for any block measured the
other way round, and for any half of a block nobody wrote tests for. Measured
again with the querier tests in place, pass 1 killed 80 of the client's and the
browser's 232 (*The result: multicast after findings 78 to 85*).

**Three of those counts used to be wrong, and how they were wrong is worth
keeping.** The table said 70 for `tsig`, 202 for `dnssec` and 551 for `multicast`;
counting them again gives 94, 227 and 598. It is not staleness — none of those
three folders changed between the two revisions the sweeps ran at, and
`genmut.py` has not changed since it was written. The numbers were simply wrong
when they were typed, and nothing caught them because the column looks measured
and only two of its rows were. The `tsig` sweep is what found it: it announced 94
mutants against a row promising 70.

The `dnssec` row said 323 for a different reason, and a good one: the
validator was rewritten, and the block was measured a second time, against
`bbbf88b6`. 227 is still right for `53f20591`. It says 324 because the block
was measured a third time, at `38f6a355`, after finding 77 had given the signer
one comparison more (*The result: DNSSEC, measured a third time*). The `multicast` row said 592 for
the same kind of reason: 598 was right for `53f20591`, and three of the folder's
files changed before the sweep measured `925c80d5`. It says 632 now because the
block was measured a second time, at `0f595ac4`, after findings 78 to 85, and
648 since the third, at `281ff456`, after findings 93 to 97 (*The result:
multicast, measured a third time*).

The four rows that were right — `records`, `core`, `client`, `server` — are right to
the mutant. The `records` row said 687 for the whole folder at `973fed31`. It
says 615 because the block was measured a second time, at `38f6a355`, without
the three files the `svcparam` slice measures (*The result: the resource
records, measured again*). The `core` row said 478 at `e592b5e7`. It says 480 because the
block was measured a second time, at `38f6a355`, after finding 57's fix had
replaced one comparison and the compression table and finding 76 had added one
each (*The result: the code every query passes through, measured again*). The
`client` row said 558 for the whole folder at `cc8323d5`, and 487 at `d906af2d`,
where the block was measured a second time without the four files the `streams`
slice measures (*The result: the client, measured again*). It says 516 because
the block was measured a third time, at `cf1e9954`, after `NameResolution.cs`
had come into the folder (*The result: the client, measured a third time*). The
`server` row said 361 at `cc8323d5`. It says 414 because the block was measured
a second time, at `38f6a355`, after CA2007 had put `ConfigureAwait(false)` on
every await in the folder (*The result: the server, measured again*). The `tsig`
row said 94 at `53f20591`. It says 95 because the block was measured a second
time, at `38f6a355`, after a dead comparison had gone and finding 58 had given
`BuildErrorResponse` the two operators that decide whether a refusal is signed
(*The result: transaction security, measured again*).



---

---

---

## The two hundred and eighty-four that no test host can see

`await x.ConfigureAwait(false)` says: do not resume on the caller's
synchronization context. Read as `true` it says the opposite, and the two
programs differ — in a UI application or classic ASP.NET, where library code that
captures a context can deadlock the caller that is waiting on it.

A test host has no synchronization context. Both continuations go to the thread
pool, and from here the two readings are **indistinguishable, which is not the
same as equivalent**. Two hundred and ninety-three of these sit across the measured blocks, and
not one of them is work waiting to be done: no test written for a DNS
conformance suite will ever close one.

The count was thirty-nine when the class was named. The `client` block added
sixty-eight in one sweep, which is the shape of the thing: the transports are
where a DNS library awaits most, so they are where the rule it never states
matters most. The second `dnssec` sweep added ten more, net, in the code the
validator's rewrite brought. And `multicast` added eighty-two, the most of any
block — thirty-seven in the responder alone, which awaits every probe, every
announcement and every send, and the rest in the client, the browser, the two
transports and the hybrid client. Its second sweep added one, net: the fix for
findings 78 to 85 rewrote two of the client's awaits into two others, and gave
the browser one more, before its first query. The `client` block's second sweep
leaves the four stream files to the `streams` slice and counts fifty-seven, and
the slice counts forty-three: a hundred in the folder where the first sweep
found sixty-eight. The `server` block's second sweep counts eighty-one where the
first counted twenty-nine. `360c8e28` wrote `ConfigureAwait(false)` on every
await in `DNS` that did not have it yet, fifty of them in the server folder and
forty-four of those in `DNSServer.cs`, and `3f5d5961` gave DoH/2's new
`DisposeAsync` two more. The `records` block's second sweep added two, A's and
AAAA's, which `360c8e28` had given the call, and this count had missed them.
The `client` block's third sweep adds seven, all in `NameResolution.cs`, which
awaits each step from the name to the connected socket.

Counting them as open gaps said the opposite for months. Rounding them into
`noise` would have said they are not code, which they are. So they now have a
kind of their own — `host-only` — printed on its own line and mistaken for
neither.

| block | real gaps | of those open | host-only |
|---|---:|---:|---:|
| `records` | 57 | 0 | 2 |
| `core` | 18 | 0 | 1 |
| `dnssec` | 13 | **1** | 19 |
| `tsig` | 22 | **2** | — |
| `server` | 69 | **34** | 81 |
| `client` | 77 | **27** | 64 |
| `streams` | 26 | **9** | 43 |
| `multicast` | 103 | **54** | 83 |
| `specialuse-client` | 18 | **4** | 15 |
| `specialuse-server` | 37 | **24** | 68 |

The DNSSEC block had been carrying **nine** open lines for months. Eight were
these. What was actually left there was one: the depth limit of the chain walk,
where both readings are conformant because no RFC names a limit. The second
sweep of the block, after the validator was rewritten, found thirty-eight, all
but three in new code, and what its rounds left is the same depth limit — see
*The result: DNSSEC, measured again*. The row above is the third, at
`38f6a355`, and it left the same one (*The result: DNSSEC, measured a third
time*).

**The argument had already been written twice before it had a name.** One entry
in the core ledger and one in the DNSSEC ledger had each worked out, separately,
that *a test host has no synchronization context for the two readings to differ
about* — and one of them added *it is a rule about library code, not a rule about
DNS*. Both are gone now, replaced by the class. Two arguments reached the same
place from different blocks, which is usually the sign that the thing wants a
name.

### What does judge them, and what it would say

The property is real and the instrument for it is a static one, not a test:
**CA2007** flags every `await` in library code that does not say which context it
wants. Until 2026-10-01 it was not enabled — no `.editorconfig`, no analyzer
configuration, no mention of the rule anywhere in the tree.

Which mattered, because the convention was not actually held. Counted textually
across `Hermod/DNS`, of roughly 258 awaits about 70 carried no `ConfigureAwait`
at all. The compiler, once asked, said **68** — 44 of them in `DNSServer.cs`,
where the listener loops logged and read and wrote on whatever context their
caller happened to have.

So the lines the sweep kept pointing at were pointing at something — just not at
anything a test could reach. The question they raise is not *does a test notice
`false` versus `true`* but *is the library consistent about it*, and the answer
was no, in about a quarter of its awaits.

**It is on now**, in Hermod's own `.editorconfig`, scoped to `Hermod/DNS`, and
all 68 say `ConfigureAwait(false)`. Sixty-seven of them took the call on the line
that already ended the expression, so no line moved and no ledger row went
stale. The sixty-eighth was an `await using`, which cannot take the call: lines
984 to 988 of `DNSServer.cs` now declare the stream plainly, and line 989, which
had been blank, configures its disposal. The one open row inside that edit,
`leaveInnerStreamOpen: false` at line 986, is still on line 986 — indented less,
which is all that changed about it. The rest of the library would raise the rule
about fifteen hundred times and is left as it was: DNS is what this suite
measures, and the rest is Hermod's own decision.

**What it does not do is close a single host-only row.** CA2007 accepts
`ConfigureAwait(true)` as readily as `false` — it asks that the choice be made,
not which one — so the mutation each of those rows records still compiles clean
and still passes. The class keeps its argument unchanged, and the next sweep will
find it up to sixty-eight larger: every place that now says what it means is one
more place a mutant can say the opposite.


## The five that had fallen out

Four blocks had been reported closed while carrying a line that had never been
answered. The [guards section](#four-ways-to-mistake-the-machine-for-the-code)
says how they got there: `(file, line, operator)` named more than one mutant,
pass 2 refused what it could not tell apart, and the triage read only
`SURVIVED-EVERYWHERE`, so the refusal left no trace at all.

They are measured here at **`cc8323d5`** rather than at the revisions their blocks
were swept on, because that is where the code is: two have moved and one has been
rewritten around. The anchor text locates them and is checked on arrival, every
occurrence of the operator is planted rather than the first, and the bench is four
projects, because these lines belong to three different blocks and a gap is a gap
only when nothing anywhere notices.

**Seven of the eleven were already dead.** Not by anything done for them — by
tests written in the rounds that came *after* the original sweep, for lines
beside them. `DNSSECCanonical.cs`'s root shortcut, both readings of the revoked
key's tag comparison, both of `RemoveTrustAnchor`'s: all closed by the
`encoders-and-counts`, `trust-anchors` and `validator-rest` rounds, and nobody
knew, because the lines were not in the file those rounds read.

**Three predictions were wrong, all in the same direction.** Two of the canonical
form's readings and both of the validator's were argued here as probably
unreachable before the run, on the grounds that only the root or only a
single-label name could reach them. They were already covered. That is the whole
case for measuring rather than reasoning, and it is worth more than the four
predictions that came out.

Of the four that survive:

`DNSZoneFile.cs:270` keeps two of its three readings, and they are equivalent for
a reason that is visible four lines below them:

```csharp
if (depth == 0 && joined.Length == 0 && line.Trim().Length == 0)
    continue;                                  // the shortcut
...
if (complete.Length > 0)                       // the guard
    yield return (complete, ownerOmitted, startedAt);
```

The second test already refuses to emit an empty record, so the first is a
shortcut and not a guard: a blank line that falls past it is appended, makes an
empty `complete`, and is dropped there instead. The only state the shortcut skips
setting is `ownerOmitted` and `startedAt`, and the next line that actually starts
a record sets both again, because `joined` is empty by then. The third reading —
the one that would skip *non-blank* lines — fails twenty-six tests.

`DNSTransactionSecurity.cs:73` keeps both of its readings and stays **open**.
`IsActive` has no caller: not in Hermod's DNS code, not in this suite. It is
public API with no consumer, which is the same case as `InMemoryDNSZone.Remove`
and the five server options — a real mutation in code a black-box conformance
suite has no standing to judge. So the `tsig` block stops being closed, on one
line, for a reason written down rather than rounded away.

### A guard that could not see what Python had thrown away

Recording the first of these cost an hour, because the entry went into a second
`"DNS/DNSZoneFile.cs"` block in a table that already had one. Python keeps the
last of two identical keys and says nothing, so the entry was gone before
anything could look at it — and the stray-entry check at the bottom of
`make_closed_folder.py` cannot help, because it can only test entries that
survived. Its own comment names this failure as something that had happened
before.

The file now parses itself before it does anything else, walks every `dict`
literal and refuses to run on a repeated key. Self-tested by planting one:

```
the same key appears twice in a ledger table, so Python kept only the last of them:
  line 142: 'DNS/DNSZoneFile.cs'
```


## One row per mutant

The multicast ledger found that the triage kept one row per file, line and
operator, and dropped every other occurrence of that operator on the line. Six
blocks had been classified that way before. Their pass-2 files held 28 more
survivors than their classifications did: 19 in `records`, 5 in `client`, and one
each in `core`, `tsig`, `dnssec` and `server`. Each block was classified again,
one row per mutant, and each new row was held against the ledger entry on its
line. That entry had been written for one row and now covers several.

| block | survivors | real gaps | open | the new rows |
|---|---:|---:|---:|---|
| `records` | 358 → 370 | 240 → 252 | 0 → **2** → 0 | twelve more mutants on eight lines, eleven killed; the quote test of SVCB and HTTPS was open in both, and two tests close it |
| `core` | 204 → 205 | 132 → 133 | 0 | `DNSZoneFile.cs:270`, its second equivalent reading |
| `tsig` | 41 → 42 | 41 → 42 | 1 → **2** | `DNSTransactionSecurity.cs:73`, the second reading of a line already open |
| `dnssec` | 66 → 67 | 46 → 47 | **1** | `DNSSECValidator.cs:693`, killed |
| `server` | 122 → 123 | 86 → 87 | **34** | `DNSMessagePipeline.cs:419`, split: one killed, one equivalent |
| `client` | 379 → 384 | 245 → 246 | **86** | `DNSClient.cs:889`, killed, and four `#region` defaults |

Tallies written in the rounds before this section count rows the old way. The
tables at the top, the block summaries and *Standing state* count mutants.

### Seven rows that were not survivors

`records` was swept by the first harness, before the occurrence column existed.
Its pass 2 left the records project out of the bench, as every pass 2 leaves out
the block's own judge. But it re-planted every occurrence on a line where any of
them had survived pass 1, because it had no way to say which. So seven of its
`SURVIVED-EVERYWHERE` rows are mutants the records tests had already killed in
pass 1: six on LOC's three hemisphere lines and one on SVCB's quoted-string
scanner. Keyed by line and operator, that could not show, because each of those
lines has a real survivor as well. Counted by occurrence, the seven would have
been gaps, and the ledger's bare line numbers would have filed them as killed by
rounds that never planted them.

So `classify.py` now numbers the occurrences of both passes and keeps a mutant
only when it survived both. The numbering is by order, and that was checked
rather than assumed. `genmut.py` lists a line's occurrences left to right, both
passes walked its catalogue in that order, and pass 1 holds all 672 mutants
`genmut.py` finds at `973fed31`, with the same count on every line. The nineteen
hidden rows are twelve survivors.

### What the ledgers had claimed unseen

A ledger entry that names a bare line covers every occurrence on it. For each new
row, the question was whether the round that wrote the entry had planted that
occurrence, or only the one the old row stood for.

Where a round's own results say so, nothing more was needed:

- `records-bounds2.tsv` planted all three `&&` of the printable range in HTTPS
  and in SVCB.
- `records-branch2.tsv` planted every spelling of LOC's eastern hemisphere.
- The DNAME round planted "all seven mutants of the six rows", and the seventh is
  the second `==` of `DNSSECValidator.cs:693`.

The rest were planted again, one occurrence at a time, at Hermod `f3c0517c`, on
the line whose text is identical to the measured one. Identical text gives
identical candidates, so occurrence *k* there is occurrence *k* here. A mutant
the block's judge did not notice went on to the other seven projects.
`DNSZoneFile.cs:270`'s two readings had been argued equivalent rather than
planted, and went in as well. So did the DNAME line, as the run's positive
control.

| line | occurrences | verdict |
|---|---|---|
| `DNSSECValidator.cs:693` | both | killed, by `A_Cname_Synthesized_From_A_Signed_Dname_Needs_No_Signature` |
| `DNSClient.cs:889` | both | killed, by `A_Client_Told_Not_To_Follow_Returns_The_Alias_Alone` among three |
| `DNSMessagePipeline.cs:419` | the second `\|\|` | killed, by `A_Sig_That_Covers_A_Type_Is_Not_A_Transaction_Signature` |
| `DNSMessagePipeline.cs:419` | the first `\|\|` | survives all eight projects: equivalent, for the reason line 418 is |
| `DNSZoneFile.cs:270` | the two that survived pass 1 | survive all eight projects: equivalent, as argued |
| `LOC.cs:471`, `:486` | six | killed, by the hemisphere tests |
| `TXT.cs:338`, `:503` | four | killed |
| `HTTPS.cs:340` | the first `==` | killed, by `Https_Splits_Its_Parameters_The_Same_Way` |
| `HTTPS.cs:340`, `SVCB.cs:434` | the second `==` | **survives all eight projects**, until the tests below |

The verdicts, with every failing test named, are
`results/occurrences-verified.tsv`. Three ledger entries changed. Line 419 of
the pipeline is now an occurrence in `SERVER_KILLED` and another in
`SERVER_EQUIVALENT`, where the round that closed half of it had to file the
whole line and leave a paragraph saying which half. The other two are below.

### The quote nobody escapes

The two survivors are one line in two files. HTTPS has its own copy of SVCB's
parameter splitter, which is why the `branch` round wrote its test twice.

```csharp
if (Input[i] == '"' && (i == 0 || Input[i - 1] != '\\'))
    inQuote = !inQuote;
```

The splitter cuts the SvcParams at spaces, except inside quotes, and a quote with
a backslash before it opens and closes nothing. The round's tests put a space
inside quotes, `alpn="h2 h3"`, and that kills the first `==`, the test of whether
the character is a quote at all. The second `==`, `i == 0`, guards the look
behind. Read as `i != 0`, every quote after the first character toggles,
escaped or not, and a quote at the first character reads `Input[-1]` and throws.
No test writes a backslash before a quote, so nothing can tell the two readings
apart.

The ledger listed both lines as killed, as bare line numbers. In HTTPS that
claim covered an occurrence the round never planted. In SVCB it was worse: the
first `==` had died in pass 1, so the only survivor on the line was the one no
test kills, and the entry closed exactly that. They are open, and not equivalent.
RFC 1035 §5.1's backslash is "used to quote that character so that its special
meaning does not apply", and the look behind is the splitter honouring it.

So `make_closed.py` takes the same entries `make_closed_folder.py` does, a line,
a line and an operator, or both and the occurrence. An entry naming an operator
that closes nothing is refused, as it is in the folder ledger. The two lines are
claimed operator by operator in the `branch` round now, without their second
`==`.

That `==` has two tests of its own, `An_Escaped_Quote_Does_Not_End_A_Quoted_Value`
for SVCB and `Https_Lets_An_Escaped_Quote_Stay_Inside_The_Value_As_Well` for
HTTPS. Both hand the splitter the same parameters:

```
key65000="a\" port=8080"
```

Read as written, that is one parameter, `key65000`. With the escaped quote taken
for the end of the value, `port=8080` comes out as a second one. The text behind
the quote has to look like a parameter: the splitter's caller drops a fragment
that names no key, and a stray `b"` would have left the result the same either
way. The tests ask which parameters come out and not what the value holds,
because the parser hands the value over with its backslash still in it, and that
is a question of its own.

Planted again under them, at Hermod `4f116936`, each mutant fails its own type's
test and nothing else, and the first `==` of each line, the control, still falls.
The ledger has the two as the `quote` round, and **the `records` block is closed
again**.

### The records headline

`report.py` counted keys too, and the records numbers in this file and in the
README came from it. It also read the working tree rather than `973fed31`, and
by now that tree classified 255 real gaps where the pinned triage had 240. It
counts mutants now and reads `records-classified.tsv`, the file `standing.py`
reads. Of the 605 viable mutants, the record tests catch 179 and another project
56, and 370 survive: 118 not really code and 252 real gaps. The score as
measured stays at 38.8 %, and with the noise removed it is 48.3 % rather than
48.6 %.


## The result: the client, measured a third time

The second measurement of this block, at `d906af2d`, ended with 13 rows open
(*The result: the client, measured again*, below). By **`cf1e9954`**, the
suite's pin when this sweep started, four Hermod commits had changed four of
the block's files, by 312 lines added and 5 removed:
- `9cc63f9c` and `38f6a355` are the fix that measurement's round asked for. The
  UDP client's TCP retry is handed the caller's token and the query's
  stopwatch, and `DNSInfo.Invalid` the timeout and the runtime its caller has.
- `8ba53f6e` brought `NameResolution.cs`, the one place Hermod turns a host
  into the addresses to connect to. It resolves with the DNS client it is
  given, never with the resolver of the operating system. The TLS warden, the
  HTTP/2 and HTTP/3 clients, SMTP, SSH and Hermod's other clients resolve
  through it, and nothing in Hermod's DNS code calls it.
- `cf1e9954` has DoH's JSON mode quote Google's bare TXT and SPF text before
  the zone-file reader sees it. The `presentation` slice measured the readers
  of that fix and left this call to this block (*What this slice does not
  measure*).

The block was swept again at `cf1e9954` with the same judge and the same two
passes, without the four files of the `streams` slice. The second
measurement's files moved to `results/client-d906af2d/` unchanged, and its
ledger stays in the history of `make_closed_folder.py`.

| | `d906af2d` | `cf1e9954` |
|---|---:|---:|
| mutants | 487 | 516 |
| not viable (would not compile) | 79 | 82 |
| killed by Client, pass 1 | 208 | 247 |
| killed by another project | 7 | 7 |
| survived everywhere | 193 | 180 |
| real gaps | 97 | 77 |
| killed by a test written for them | 36 | 1 |
| killed by not finishing | 1 | 1 |
| equivalent | 47 | 48 |
| open | **13** | **27** |

The 180 are 77 real gaps, 64 `ConfigureAwait(false)` that no test host can
see, and 39 that are not code. The 29 new mutants are `NameResolution.cs`'s 24,
four on DoH's two new lines and one in the UDP client's retry.

### Thirty-six that died where they were planted

Every row of `d906af2d` was followed to its line at `cf1e9954` by the text of
both revisions. The 36 that the second measurement's round killed die in pass 1
now, each on its own line. The retry's catch, `:786` there, is `:801` here,
fifteen lines down with the retry's new parameter and its comment. No other
mutant on a line the two revisions share changed its verdict, in either
direction. So the ledger keyed to `cf1e9954` carries none of those kills.

### The same three that do not finish, and the same stack overflow

Pass 1 ran out of time on the same three rows as at `d906af2d`:
- `DNSClient.cs:982`, the race that does not end;
- `DNSUDPClient.cs:430`, the transaction id check made `==`;
- `:660`, which was `:653`, the `return true` of a response whose signature
  verified.

Pass 2 killed the same seven as before. `:430` and `:660` fail five of the
Server project's tests. `DNSClient.cs:654` takes SecureTransports from 167
tests to 120. DoH's `:152`, `:1450` twice and `:1457` fail SecureTransports'
tests. `:982` survives every project again, and the ledger records it killed by
not terminating, as it was.

`DNSUDPClient.cs:314`, the guard in front of `OneQuestionPerQuery`, came back
without a verdict from both passes again. Planted by hand at `cf1e9954`, and run
on `Truncated_Udp_Response_Triggers_Tcp_Retry` alone, it crashes the test host.
Run without `--blame`, the test runner says only that the host crashed. With
`--blame`, the host's last words are "Stack overflow." and frame after frame of
`OneQuestionPerQuery.AskEachTypeAsync`. Its row in `client-pass1.tsv` says
KILLED, and its pass-2 row is gone. `client-pass1.tsv.before-verdict-fix` and
`client-pass2.as-measured.tsv` keep what the sweep wrote.

### A kill nothing could have made

Pass 2 reported one kill that the second measurement did not have.
`NameResolution.cs:168` was killed by the Multicast project, 2 of 220 failed.
The mutant is `ConfigureAwait(true)` on the socket connect of
`ConnectAsync(Socket, …)`, which no test host can tell apart. Nothing the
Multicast project runs reaches it:
- In Hermod, `NameResolution` is called by the TLS warden, the HTTP/2 and
  HTTP/3 clients, `PublicAddresses`, SMTP's MTA-STS resolver, SSH, Modbus,
  `UDPSender` and Argus. None of these is in the DNS code.
- No file of the Multicast project or of the suite's `src` names any of them.

The row was taken out of `client-pass2.tsv` and judged again on its own. It
survives all seven projects. The two failures were the Multicast project's own,
which is the shape *one-test kills* warned about. `client-pass2.as-measured.tsv`
keeps the reported kill, so the rejudged row can be compared with it.

### Twenty-four mutants in a file nothing tested

`NameResolution.cs` has 24 mutants:
- 3 do not compile;
- the Client project kills none of the others in pass 1;
- 21 survive every project.

Of the 21, 7 are `ConfigureAwait(false)` and 14 are real gaps. At `cf1e9954` no
test in the suite called `NameResolution` at all. The 14 are:
- `TryLiteral`'s five `return true`s (`:60`, `:67`, `:81`, `:87`, `:93`) and
  its `return false` (`:97`). They cover an IPv4 address, an IPv6 address as a
  URI writes it, one with its zone written by hand, and the two checks for
  `localhost`.
- `:72` and `:78`, the brackets around an address and the check that it is
  IPv6.
- `:133`, the `RecursionDesired: true` that `ResolveAsync` asks with, and
  `:139`, which refuses an empty answer.
- `:220`, `ConnectCallback`'s refusal when no address is allowed.
- Three settings of the HTTP handler's socket: `NoDelay` (`:224`), the stream
  that owns the socket (`:229`) and `UseProxy = false` (`:253`).

They stay open here, and none is argued. The file changed after `cf1e9954`.
Since `56f2c957`, `TryLiteral` takes every name below `localhost.` as the
loopback addresses (finding 101). Since `56f2c957` and `6ff76e99`,
`ResolveAsync` refuses "invalid" and `.onion` names before it asks a DNS client
(findings 102 and 105).
`SpecialUseNameTests` calls `ResolveAsync` for all three kinds of name, and
those cases were written after this sweep started. They belong to the next
measurement of the file (below), not to this one.

### Google's TXT, written bare

`DNSHTTPSClient.cs:1705` to `:1707` are new in `cf1e9954`:

```csharp
if ((type == (UInt16) DNSResourceRecordTypes.TXT ||
     type == (UInt16) DNSResourceRecordTypes.SPF) &&
    !TXT.IsPresentationFormat(data, out _))
```

The `==` of `:1705` dies in pass 1, because every other type would be quoted
too. Both mutants of `:1706` die as well. The `||` read as `&&` survives
everywhere: no type is both TXT and SPF, so the bare text is never quoted. The
suite's JSON tests wrote TXT and SPF data as Cloudflare does, quoted, and such
data never reaches the quoting. Google's form had been given only to TXT's own
JSON reader, in the ResourceRecords project, and never to the DoH client.

`JsonAnswerTests.Google_Writes_A_Txt_Bare_And_It_Is_Read_As_One_Text` writes
it as Google does, in three cases:
- `v=spf1 a mx -all` as a TXT;
- `v=DMARC1; p=none` as a TXT, where the semicolon would start a comment;
- `v=spf1 a mx -all` as an SPF.

Each has to arrive as one character-string, the record its quoted form
describes. Planted at `88540b71`, where `DNSHTTPSClient.cs` is as it was at
`cf1e9954`, the `&&` fails that test and no other of the six `JsonAnswerTests`.
Pass 1 had the rest of the Client project miss it. The line's `==`, the
control, fails five of the six. The ledger keys the round by operator.

### One more equivalent

`DNSUDPClient.cs:709`, new in `9cc63f9c`, is what is left of the query's
deadline when the TCP retry starts:

```csharp
timeoutCTS.CancelAfter(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero);
```

`>=` changes only the case where nothing is left, and there both arms are
`TimeSpan.Zero`. The second measurement's 47 equivalents were read again
against `cf1e9954`. Five of the UDP client's are fifteen lines further down
(`:714`, `:717`, `:1344`, `:1354`, `:1360`). The `finally` that closes the
retry's socket is `:901` now.

### Where the 27 are

| file | open | what it is |
|---|---:|---|
| `NameResolution.cs` | 14 | above |
| `DNSUDPClient.cs` | 7 | the answer to an address family the host does not have (`:514`, and five fields of it, `:523` to `:532`), and the TCP retry's twelve-octet guard (`:740`) |
| `DNSHTTPSClient.cs` | 5 | the reconnect test (`:1061`, twice), the chunked flag on each send (`:1121`, `:1141`), and the twelve-octet guard (`:1227`) |
| `DNSClient.cs` | 1 | which interfaces are read (`:352`) |

The thirteen outside `NameResolution.cs` are the second measurement's thirteen
on their new lines, open for the reasons given there (*Where the 49 are* and
*Thirty-five of thirty-five*). For the two twelve-octet guards, the reason is the
one given once `38f6a355` was pinned: with its fix, both readings report the
times, and only the transaction id still differs.

### The files the special-use fixes changed

From `56f2c957` to `88540b71`, the fixes for findings 101 to 109 changed this
block again. `SpecialUseNames.cs` is new, and `DNSClient.cs` answers the
special-use names itself. `NameResolution.cs` answers `localhost` names and
refuses "invalid" and `.onion` names. Outside the block they changed:
- in `server`: `SpecialUseZones.cs`, which is new,
  `AuthoritativeDNSRequestHandler.cs`, `InMemoryDNSZone.cs`,
  `IDNSZoneStore.cs` and `DNSServer.cs`;
- in `core`: `DNSPacket.cs`.

This ledger stays keyed to `cf1e9954`, and its rows on those files are true of
the code they were measured on. Those files are measured next, at `88540b71`,
and `NameResolution.cs`'s fourteen go with them.

### What the second measurement's chapter now is

*The result: the client, measured again*, below, is the measurement at
`d906af2d`, and its line numbers are that revision's. Its rounds, its
equivalents and its account of the stack overflow stand. Its 13 open rows are
the 13 of *Where the 27 are* that lie outside `NameResolution.cs`.


## The result: DSO and DNS Push

DNS Stateful Operations (RFC 8490) and DNS Push Notifications (RFC 8765) came
to Hermod after every block had been measured, and nothing of them was in any
measurement. Three slices measure them at `1cbbfbc2`, after findings 114 and
115, on .NET 11:

- `dso-wire`, the folder `DNS/DSO`: DSO messages and TLVs as they are read and
  written, and the TLVs of RFC 8765. Judged by the Server project, whose tests
  build and read every DSO message themselves.
- `dso-server`, `DNSStreamSession.cs` and `DNSPushSession.cs` in `DNS/Server`:
  a DSO session on the server, and its subscriptions and PUSH messages.
- `dso-client`, `DNSStreamDSO.cs`, `DSOEstablishment.cs`, `DNSPushClient.cs`,
  `DNSPushDiscovery.cs` and `DNSPushWatcher.cs` in `DNS/Client`: the client's
  DSO session, the push client, finding a push server, and the watcher that
  polls where none takes the subscription.

The rest of what changed since `3ec1d3ae` (the SSH client, the stream clients,
`DNSClient` and the server around the sessions) is left for a later slice.

| | `dso-wire` | `dso-server` | `dso-client` |
|---|---:|---:|---:|
| mutants | 102 | 98 | 464 |
| not viable (would not compile) | 16 | 13 | 69 |
| killed by the judge, pass 1 | 38 | 23 | 147 |
| no verdict in pass 1 | 0 | 0 | 2 |
| killed by another project | 9 | 0 | 0 |
| survived everywhere | 39 | 62 | 246 |
| not really code | 7 | 0 | 4 |
| host-only (`ConfigureAwait`) | 0 | 23 | 65 |
| real gaps | **32** | **39** | **177** |
| killed by a test written for them | 23 | 22 | 89 |
| equivalent | 9 | 11 | 53 |
| open | **0** | **6** | **35** |

By file:

| file | mutants |
|---|---:|
| `DSOMessage.cs` | 50 |
| `DSOPushTLVs.cs` | 29 |
| `DSOTLV.cs` | 23 |
| `DNSStreamSession.cs` | 51 |
| `DNSPushSession.cs` | 47 |
| `DNSStreamDSO.cs` | 177 |
| `DNSPushClient.cs` | 142 |
| `DNSPushWatcher.cs` | 124 |
| `DNSPushDiscovery.cs` | 20 |
| `DSOEstablishment.cs` | 1 |

### A second pass only where it can see something

Pass 2 asks every other project about each survivor. For `dso-client` that
would have been 246 survivors at about four minutes each, sixteen hours, and
most of it spent asking projects that cannot construct the classes the mutants
sit in. `DNSPushClient`, `DNSPushDiscovery` and `DNSPushWatcher` are built by
the Client project's tests alone; the Server project names their options, not
them. For those three the Client project's verdict in pass 1 is the whole
bench's. `DNSStreamDSO` and `DSOEstablishment` lie under every TCP and TLS
client, so the Server and SecureTransports projects run them, and pass 2 asked
those two projects about their 88 survivors. Neither killed one. `dso-server`
went to the whole bench, and nothing else killed any of its 62 either.
`sweep_folder.py` records the restriction in the block (`wide_bench`,
`wide_only`).

### The tests, and a replay that asks only them

The triage wrote 85 cases for the real gaps, all in classes that existed: 14
in `DsoServerTests` and 21 in `DnsPushServerTests` for the server and the
wire, and 15 in `DsoClientTests`, 21 in `DnsPushClientTests` and 14 in
`DnsPushDiscoveryTests` for the client. Among them:

- On the wire: a request that cannot be read is aborted, one case for each way
  of being unreadable; a SUBSCRIBE that cannot be read is FORMERR and a
  RECONFIRM that cannot be read is aborted; a label of 63 octets is
  subscribed; an inactivity timeout of zero is granted as zero (§6.4.2 says
  "or even zero"); a server that stops may send a Retry Delay of none.
- On the server: a CNAME belongs to a subscription of any type, class ANY gets
  the records of the name, and a DS at a delegation is the parent's; a PUSH of
  exactly 16,382 octets is sent, and a record too large for any PUSH makes no
  empty one; owner names in a PUSH are compressed; the initial PUSH counts
  against the changes that may wait. Keepalives alone do not keep a session
  active, and any other DSO message does (§6.3); a subscribed session that
  sends nothing is aborted after twice its keepalive interval (§6.5.2); an
  established session is not held to the read timeout of a plain stream.
- On the client: two callers at once share one Keepalive and its outcome; a
  server that never answers it is aborted after 30 seconds (§5.1.1); the
  timeouts in the response to a later Keepalive are kept (§7.1), and one that
  has already elapsed closes the session at once (§7.1.1); a query defers the
  Keepalive, and an outstanding one keeps the session active. A subscription
  keeps its session active until it is unsubscribed, and a SUBSCRIBE
  awaiting its response does so without holding back the Keepalive. Five more
  PUSH messages that cannot be read end the session; a TTL of no meaning is
  ignored, and records age out by their TTL once the session is gone. The
  watcher answers its DNS client from the push, polls the resolver and not the
  client's cache, reports only real changes, and lets a server that can be
  reached again take over, with the polled records staying until its first
  PUSH.

One test found nothing to fix: a DS at a delegation is subscribed in the
parent, as RFC 4035 §2.6 places it, and Hermod does so already.

A replay asks the block's judge about the gaps again with the new tests in
place. Until now it ran the judge's whole project for every mutant. A block can now name the test classes
its replay asks (`replay_classes` in `sweep_folder.py`), for the whole block
or per file, and `sweep_wide_folder.py --replay` runs those alone. Each file
of `dso-client` asks its own: `DNSStreamDSO.cs` the DSO client and push client
tests, `DSOEstablishment.cs` the DSO client tests, `DNSPushClient.cs` the push
client tests, and the discovery and the watcher their own class, 31 to 75 cases
for a mutant.

The first replay of `dso-client` reported twelve kills that were nothing of
the kind. The baseline had counted the tests of all four classes, 106, and
each mutant ran only its file's: 75, 43 or 31, a "moved test count" every
time. The baseline now runs once for each set of classes, and the twelve were
replayed again. All twelve survived, and nine of them were the triage's
equivalents. `dso-client-replay.tsv.before-count-fix` keeps the first replay.

### Four tests that asked less than they meant to

Four rows the triage expected a test to kill survived the replay.

- `DNSPushWatcher.cs:337`, the guard that keeps a poll with no answer from
  reporting an empty change. The test's first poll was meant to fail with a
  SERVFAIL, but `DNSClient` asks once more after one (`MaxRetries` is 1), and
  the second answer was the record. The watcher never saw a failed poll. With
  two SERVFAILs it does, and the mutant reports a third, empty, change.
- `DNSPushWatcher.cs:879`, `ForceUpdate: true` on the poll's query. The test
  put an address into the client's cache and expected the mutant's poll to
  read it from there. But a watch first finds the zone (§6.1), with an SOA
  query for the name, and the NODATA it gets takes the client's cache entry
  for the name, address and all. The test now lets a first watch learn the
  zone, checks that the cache holds the old address, and watches again: the
  mutant's poll reads 192.0.2.80 where the resolver says .81.
- `DNSStreamDSO.cs:527`, `&&` read as `||` where a caller that joined a
  session reads its outcome. The triage expected the NOTIMP case of two calls
  at once to see it. But every path that ends an establishment without a
  session sets the session to null first, so the mutant differs only for an
  established session that ended before the joiner woke, and then only if a
  server Keepalive had changed its timeouts in between. That is a race, and it
  is open.
- `DNSStreamDSO.cs:734`, occurrence 0, `session is null && …` in
  `EndLongLived`. With a session present the mutant reads as the original. It
  differs when the UNSUBSCRIBE comes after the session ended, or on another
  connection: an UNSUBSCRIBE racing the session's end before the push client
  has heard of it. Open as well.

Two more were never replayed: `DNSPushWatcher.cs:646` `==`→`!=` and `801`,
which move the polled records out and back when a push server takes over. The
mutant loses that race nearly always, and the triage left both out of the
replay as doubtful. Planted by hand, each fails
`A_Server_That_Can_Be_Reached_Again_Takes_Over_And_The_Polled_Records_Stay`
in two runs of two.

The two rows pass 1 could not measure, `DNSPushWatcher.cs:681` and `830`, spin
instead of polling, and the class hangs on older tests that have no deadline.
They timed out in the replay too. Planted by hand,
`Without_A_Zone_Or_A_Push_Server_The_Records_Are_Asked_For` fails on each
within twenty seconds. They stay unmeasured in the classification, which
counts them neither as gaps nor as closed.

`results/dso-client-replay.tsv` records the six hand-planted verdicts, and
`dso-client-replay.tsv.before-hand-check` keeps what the replay measured.

### A test that lost a race of its own

The first replay of `dso-server` never started: its baseline was 1 of 72
red. Eight runs of the 72 afterwards were green, under load as well. The
second replay ran, and recorded two kills that the triage had called
equivalent: `DNSStreamSession.cs:718`, where the constructor sets the two
fields together and `||` and `&&` cannot differ, and `DNSPushSession.cs:629`.
Both said 1 of 72.

Planted by hand and run three times each with a test log, 718 passed all
three, and 629 failed once. The test was
`The_Initial_Push_Counts_Against_The_Changes_That_May_Wait(one more than may
wait)`, and the failure was that its SUBSCRIBE got no response. With one
change fewer allowed than the initial PUSH holds, the server aborts the
connection as soon as it queues that PUSH, and the RST can overtake the
response: on Windows a RST discards what the client has not read yet. The test
now sends the SUBSCRIBE and reads to the end, takes a response if one came,
and asserts that no PUSH did and that the end was a RST. Twenty runs of it are
green. The two rows are corrected to survived, and
`dso-server-replay.tsv.before-hand-check` keeps the measured file.

`sweep_wide_folder.py` now writes the output of a baseline that is not clean
to `results/<block>-baseline-failure.log`, so that a red baseline names its
test.

### What the three slices left

**`dso-wire` is closed.** Its nine equivalents are lengths of 65,535 octets
that no DSO message reaches (the largest is a PUSH, capped at 16,382), the
text a Keepalive TLV gives the log, two refusals behind `DSOMessage.IsDSO`,
which every caller asks first, RCODE 15, compression of a name that is the
first thing written, and a name of 256 octets that `DNSServiceName` refuses
either way.

**`dso-server` leaves six open:**

| line | what |
|---|---|
| `DNSPushSession.cs:318` | `Ended = true`, which only a dispose racing a zone change sees |
| `DNSPushSession.cs:352` | the early queue, which fills only while a write is blocked |
| `DNSStreamSession.cs:204` | `TCPReadTimeout > 0`, an option no RFC gives a meaning |
| `DNSStreamSession.cs:223` | `busy = true` while a message is handled: no seam reaches the instant |
| `DNSStreamSession.cs:331` | `!Established \|\| Busy`, with no seam either |
| `DNSStreamSession.cs:844` | the `RetryDelaySent` half of the guard, occurrence 1 |

Its equivalents are a batch with no change, which makes no PUSH; the recount
after an UNSUBSCRIBE of nothing; extra wakes of a writer that drains its
whole queue; a removal and an addition of one identity in one revision, which
the zone never reports; the class of a SUBSCRIBE's zone lookup, which decides
only Found against NoData; two deadline ties; and the two rows above.

**`dso-client` left 35 open, and leaves 34.** One was a question about Hermod
and not about the tests:

- `DNSStreamDSO.cs:1842`. While one Keepalive was unanswered, Hermod sent no
  second. RFC 8490 §6.5.1: "If, at any time during the life of the DSO Session,
  the keepalive interval value [...] elapses without any DNS messages being
  sent or received on a DSO Session, the client MUST take action to keep the
  DSO Session alive by sending a DSO Keepalive message." A Keepalive that went
  out is a message sent, so the next interval runs from it, and when that one
  passes in silence the sentence asks for another. Hermod waited for the
  answer instead. That was finding 116. Hermod `fd6bc3c1` fixed it by taking
  the guard away, so the line the mutant sat on is gone, and the ledger
  records the row as superseded.

The other 34 are races and windows no test can hold open:

| file | lines | what |
|---|---|---|
| `DNSStreamDSO.cs` | 502, 709 | a write that throws after its message was built |
| `DNSStreamDSO.cs` | 589, 595, 696, 702, 1485, 1681, 1687, 1795, 1801 | a session whose connection was replaced, or a cancel, between the callback and the write |
| `DNSStreamDSO.cs` | 1739, 1744 (`\|\|`), 1745, 1778 | closing an idle session against activity in the same instant |
| `DNSStreamDSO.cs` | 527 (`\|\|`), 734 (occurrence 0) | above |
| `DNSPushClient.cs` | 639, 759, 818, 1032 | the windows of one subscription attempt |
| `DNSPushDiscovery.cs` | 144, 145 | a stale SOA answer whose SOA does not enclose the name |
| `DNSPushWatcher.cs` | 646 (`&&`, twice), 782, 805, 883 | the first PUSH before the change hook is attached, and exceptions `DNSClient` does not throw |
| `DNSPushWatcher.cs` | 1098 (two), 1100, 1198 (`\|\|`) | a lost session whose re-SUBSCRIBE is refused, and the first PUSH after a takeover: a TLS push server the test can script would reach them |
| `DNSPushWatcher.cs` | 1219, 1222 | AA and RA on an answer the client builds itself, which no rule fixes |

The equivalents are one-tick boundaries, and guards behind others that decide
first. Each is in `make_closed_folder.py` with its reason.

### Measured again at `258364b4`

The three slices above measured `1cbbfbc2`. Since then Hermod gained three
files the slices never saw: `DNSDelegatedDSO.cs` and `DNSDelegatedDSOSession.cs`,
a DSO session carried by another protocol (white paper §4.3), and
`DNSSubscribeHold.cs`, finding 117's hold on every SUBSCRIBE to a server that
refused one. `DNSPushWatcher.cs` grew from 1,295 lines to 2,046, for subscriptions at the
client's own name servers. `dso-server` and `dso-client` were measured again
at `258364b4`, with the new files in them. `dso-wire` was not:
`DNS/DSO` has not changed since. The sweep at `1cbbfbc2` is kept in
`results/dso-server-1cbbfbc2/` and `results/dso-client-1cbbfbc2/`.

| | `dso-server` | `dso-client` |
|---|---:|---:|
| mutants | 170 | 620 |
| not viable | 26 | 105 |
| killed by the judge's classes, pass 1 | 66 | 283 |
| no verdict in pass 1 | 0 | 2 |
| killed by the whole project or the bench, pass 2 | 0 | 1 |
| survived everywhere | 78 | 229 |
| not really code | 1 | 6 |
| host-only (`ConfigureAwait`) | 44 | 89 |
| real gaps | **33** | **134** |
| killed by the tests written since, on replay | 7 | 19 |
| killed by the cases of the carrier's ends, planted by hand | | 6 |
| killed by the cases of the push port, planted by hand | | 1 |
| killed by the cases of white paper §5.2 and §5.4, planted by hand | 2 | |
| equivalent | 11 | 61 |
| open | **13** | **47** |

Pass 1 asked only the judge's DSO and DNS Push classes (`judge_classes` in
`sweep_folder.py`). The whole Client project takes an hour per mutant, and
the classes take minutes. Pass 2 then asked the whole judge project about
every survivor, and the bench only where `wide_only` lets it.
`classify_folder.py` had assumed that pass 2 asked about the `wide_only`
files alone. It took pass 1's verdict for every other file. So
`DNSPushClient.cs:857`, killed in pass 2, came back as a survivor. Now a
verdict from pass 2 wins over pass 1's.

**Ten of pass 2's eleven kills were the machine.** Each read "1 of 538"
(one of 538 Client tests). Planted again by hand, the whole Client project
passes with nine of them, and with `dso-server`'s one. Those rows are
corrected to survived, and the measured files are kept as
`*-pass2.as-measured.tsv`. The eleventh, `DNSPushClient.cs:857`, is real.
A_Session_Lost_During_A_Retry_Doubles_The_Backoff fails with it 3 of 3
times, run with its class, and the baseline passes 3 of 3 times. Run alone,
the case passes with the mutant too.

**The replay had five false kills of its own, and they had one cause.**
The replay asked each file's survivors of the classes that had grown since
pass 1:

- the cases of #140;
- `DnsPushServerChoiceTests`, `DnsPushValidatingClientTests` and
  `DnsPushWithoutTheServerTests`;
- on the server side, `DnsPushProxyAndLimitsTests`.

It ran at `258364b4`, the revision the line numbers belong to. Three cases
need a Hermod after it, and they stayed out of the replay.

Every kill was planted again by hand and run with the same classes. The
failing test is now named in each row. Five rows failed no test the second
time: `DNSPushClient.cs:543` and `:1303`, `DNSPushWatcher.cs:1616`,
`DNSSubscribeHold.cs:61` and `DNSStreamDSO.cs:810`. All five had run with
`DnsPushAtTheNameServersTests`. Two of its Retry Delay cases flaked on the
CI runners in the same days, and #141 found both races:

- one in the test;
- one in Hermod's watcher, which could wake a millisecond before the
  channel's delay was over and then wait for the next query.

The five rows are corrected to survived, and the measured files are kept
as `*-replay.as-measured.tsv`.

**Two mutants never finish.** `DNSPushWatcher.cs:931` (`&&` to `||`) and
`:1120` (`false` to `true`) ran into the harness's time limit in pass 1, and
again in the replay. Planted by hand, with NUnit's 60-second timeout on every
case, 1120 ran into a 20-minute limit as well. 931 kept the test host running
for two days, until it was stopped. Neither is counted as a gap, and neither
as killed.

**`dso-server` leaves 13 open.** It left 15. Two of them had a sentence of the
white paper behind them and no case, and now have one in
`DnsPushProxyAndLimitsTests`:

- `Type_ANY_Outside_The_Zone_Is_REFUSED_And_Not_Followed_Upstream` (§5.2) kills
  `DNSStreamSession.cs:798` (`||`);
- `Every_Subscription_And_Its_End_Is_Told_With_The_Login_The_Name_And_The_Type`
  (§5.4) kills `DNSPushSession.cs:291`.

Each was planted by hand on Hermod `281ff456`, where line 798 is line 813, and
fails the one case named 3 of 3 times.

| file | lines | what |
|---|---|---|
| `DNSDelegatedDSOSession.cs` | 94, 95, 96 | the carried stream's `CanRead`, `CanSeek` and `CanWrite`, which nothing that reads the session is known to ask; not yet shown |
| `DNSDelegatedDSOSession.cs` | 391, 430 | `current == Served`, a session replaced while its end is handled |
| `DNSDelegatedDSOSession.cs` | 467, 618 | `Closed` and `disposed`, which only a second close, or a dispose racing it, sees |
| `DNSPushSession.cs` | 343 | `Ended = true`, which only a dispose racing a zone change sees (318 before) |
| `DNSPushSession.cs` | 397 | the early queue, which fills only while a write is blocked (352 before) |
| `DNSStreamSession.cs` | 217 | `TCPReadTimeout > 0`, an option no RFC gives a meaning (204 before) |
| `DNSStreamSession.cs` | 236, 344 | `busy` and `!Established \|\| Busy`, with no seam (223 and 331 before) |
| `DNSStreamSession.cs` | 936 (`\|\|`) | the `RetryDelaySent` half of the guard (844 before) |

**`dso-client` leaves 47 open.** It left 56, eight of them in
`DNSDelegatedDSO.cs` at the carrier's ends. Three new cases of
`DnsPushOverADelegateClientTests` were written for them:

- `Without_The_Connection_Nothing_Goes_Out_However_Often_The_Backoff_Passes`
  kills 275, 300 and 542;
- `A_Request_Queued_Behind_A_Batch_Does_Not_Go_Out_Once_The_Connection_Is_Gone`
  kills 548 and 549;
- `A_Carrier_That_Knows_No_SubscribeDNS_Is_A_Server_Without_DSO` now asks
  for the DSOTYPENI, and kills 654.

Each mutant was planted by hand and fails the one case named, and the
fixture passes without it. The other two are equivalent:

- **450.** A response timeout starts only once its batch was sent. The pump
  hands that batch's responses to their waiters in the same turn.
- **674.** The requests of a batch that failed see `Sent` false first, and
  take themselves out of the waiting list.

`DNSPushWatcher.cs:1034` is killed as well: the push port held back by a
Retry Delay, the twin of 1007. No case reached it at `258364b4`.

- `A_Retry_Delay_On_The_Push_Port_Is_Waited_Out_There` and
  `A_Push_Port_That_Turns_The_Subscription_Down_Is_Asked_Again_After_Its_Retry_Delay`
  fail with it 3 of 3 times.
- The second case found that the push port was asked only in the turn of
  the connection for queries, which a DSOTYPENI holds back for an hour.
- Hermod `281ff456` asks the push port by holds of its own, and the mutant
  was planted on it.

Most of the 47 are the races the table above already had, at their new
lines. The new ones are in the carried session and in DANE:

| file | lines | what |
|---|---|---|
| `DNSStreamDSO.cs` | 508, 715 | a write that throws after its message was built |
| `DNSStreamDSO.cs` | 595, 601, 702, 708, 1491, 1698, 1704, 1816, 1822 | a session whose connection was replaced, or a cancel, between the callback and the write |
| `DNSStreamDSO.cs` | 1760, 1765 (`\|\|`), 1766, 1799, 1723 | closing an idle session against activity in the same instant, and the time of the last message put back after a write that did not go out |
| `DNSStreamDSO.cs` | 533 (`&&`), 740 (`\|\|`) | a joiner that wakes after its session ended; EndLongLived with no session, or another one |
| `DNSPushClient.cs` | 662, 790, 1071 | the windows of one subscription attempt |
| `DNSPushDiscovery.cs` | 144, 145 | a SOA query that times out or is stale ends the zone search: Hermod's documented choice, which RFC 8765 §6.1 does not make for it |
| `DNSDelegatedDSO.cs` | 460, 487, 488 | an end between a waiter's result and the lock |
| `DNSDelegatedDSO.cs` | 566, 625, 755 | what is dropped or ended on dispose |
| `DNSDelegatedDSO.cs` | 719 (`\|\|`, twice) | MESSAGE IDs, which differ only once 65,535 of them have wrapped onto one still in use |
| `DNSPushWatcher.cs` | 1073 (`==`), 1526, 1531, 1534, 1558 (`&&`, `==`), 1559, 1562, 1570, 1574, 1575 | DANE for a discovered push server |
| `DNSPushWatcher.cs` | 1149, 1265 | catch filters: a cancellation that did not come from the watch's own token |
| `DNSPushWatcher.cs` | 1158 | a SUBSCRIBE that throws, reported as taken |
| `DNSPushWatcher.cs` | 1963, 1966 | AA and RA on the answer made from pushed records, which no rule fixes (1219 and 1222 before) |

48 of the equivalents are carried over from `1cbbfbc2`, on lines whose text is
unchanged. Their reasons keep that revision's line numbers. The new ones are
one-tick boundaries in the hold, the carried session and the watcher. Two of
them take a guard behind another that decides first. `End` at a disconnect
sends nothing, because the carried session is no longer connected. Each is in
`make_closed_folder.py` with its reason.

## The result: the push proxy

`DNSPushProxy.cs` watches a name upstream once for all its subscribers (white
paper §5.3), and `DNSPushClients.cs` counts a client's subscriptions (§5.2).
The suite had one case for the proxy, T10's hundred stations, and three for the
limit. A reading of §5.3 asked for five more, and they were written before the
sweep ran:

- a later station is pushed what is left of the TTL;
- while the upstream is unreachable, nothing is pushed;
- a station back within the linger is pushed on past it;
- past the linger the upstream is asked no more, and the next station starts
  anew;
- a proxy that is gone takes no session with it.

| | `push-proxy` |
|---|---:|
| mutants | 41 |
| not viable | 11 |
| killed by the judge's class, pass 1 | 15 |
| killed by the whole Server project, pass 2 | 0 |
| survived everywhere | 15 |
| host-only (`ConfigureAwait`) | 10 |
| real gaps | **5** |
| killed by two more cases, planted by hand | 3 |
| equivalent | 2 |
| open | **0** |

It was measured at `a69263c9`, in three worktrees side by side, a third of the
mutants each. The result files are the three parts put together.

The three gaps were in the two guards `current == Upstream`. Both keep the end
of one watch from taking the entry of the next one for the same name:

- **661.** Two watches end at the same time when stations come and go while the
  upstream is silent. The next station then has to wait for the second one.
  With the guard gone its watch collides with that one, and it is never pushed
  anything. The first version of the case missed both mutants. It counted the
  queries upstream to see the second watch begin, and an unanswered query is
  sent again. It now looks at the watches.
- **622.** It looked equivalent: a watch seems to end only once. But a linger set
  to zero while a name still lingers ends its watch at once, and the old linger
  ends it again.

Each was planted on `281ff456`, whose `DNSPushProxy.cs` is the one measured.
The named case fails with it 3 of 3 times and passes without it 3 of 3 times.
Hermod had none of these wrong.

## The result: DNS through another protocol

`DNSDelegatedClient.cs` asks a name server through another protocol, in batches, as
DNS over OCPP does. It had not been swept, and the suite had no test for it. 28
cases came first, written from the white paper, and they found finding 127 before
any mutant was planted. The sweep then asked what they had left out.

| | `delegated-client`, `4cd6bd84` |
|---|---:|
| mutants | 45 |
| not viable | 16 |
| killed by the judge's class, pass 1 | 12 |
| no verdict in pass 1 | 2 |
| killed by the whole project, pass 2 | 3 |
| survived everywhere | 14 |
| host-only (`ConfigureAwait`) | 5 |
| `#region` names | 2 |
| real gaps | **7** |
| equivalent | 7 |
| open | **0** |

- **440**, the one gap. When the sender of the batches fails, it fails what waits and
  notes that no sender is at work, so that the next query starts one. The mutant
  notes the opposite, and no query is ever sent again. The way to make the sender
  fail outside of a batch is a context whose `Equals` throws, which is code of the
  caller. `A_Sender_That_Failed_Fails_What_Waits_And_The_Next_Query_Has_One_Of_Its_Own`
  was written after pass 1 and is the one test that catches it in pass 2. Planted by
  hand, it fails 3 of 3 times, and passes without it 3 of 3 times. Hermod had it
  right.
- **363 and 401**, the two without a verdict. With either no batch is ever sent, and
  the class waited out its deadlines for longer than pass 1 gives it. Pass 2 gives
  more, and counts 26 failures for each.

Three of the seven equivalents are ones the other clients have at the same place:
the two `ForceUpdate` defaults and `UseCompression`. A fourth is their empty list of
EDNS options. The other three are a delay of zero that is waited for, a second that
is set to a second, and which of two catches takes an exception when both do the
same. Pass 2 ran in three worktrees side by side.

## The result: what changed since each file's last sweep

A finding is fixed, a feature arrives, and lines nobody has mutated stand between lines
that were measured long ago. The slices above are one answer: sweep the whole file again.
This is another. A block may now say, for each file, at which revision it was last
measured (`since`), and only the mutants on lines that changed after it are planted. Five
such blocks, one for each judge, took the 37 files in which Hermod had such lines at
`b25cdb3c`. The lines `serve-stale` has are left out (`not_lines`).

| | `tsig-` | `dnssec-` | `records-` | `server-` | `client-changes` | |
|---|---:|---:|---:|---:|---:|---:|
| mutants | 9 | 30 | 113 | 117 | 209 | **478** |
| not viable | 1 | 1 | 7 | 22 | 48 | 79 |
| killed in pass 1 | 0 | 6 | 56 | 42 | 54 | 158 |
| killed in pass 2 | 5 | 21 | 27 | 16 | 29 | 98 |
| never finishes | 0 | 0 | 0 | 2 | 0 | 2 |
| survived everywhere | 3 | 2 | 23 | 35 | 78 | 141 |
| host-only | 0 | 0 | 0 | 14 | 23 | 37 |
| attributes, regions, defaults | 0 | 1 | 14 | 0 | 1 | 16 |
| real gaps | 3 | 1 | 9 | 21 | 54 | 88 |
| killed by new cases, planted again | 0 | 1 | 1 | 12 | 9 | 23 |
| equivalent | 3 | 0 | 8 | 8 | 26 | 45 |
| open | 0 | 0 | 0 | 1 | 19 | **20** |

Pass 1 left whole paths without a test, and the cases for them were written between the
passes. So pass 2 asks the judge once more, and first (`judge_again`); most of its kills
are those cases at work: the import of a stored signing key, the TSIGs of a response of
several messages, DSO on the TLS client, DNS Push at a name server asked through a
delegate. What pass 2 left was read again, and more cases came of it. Hermod had none of
it wrong, and no finding came of the round.

### A kill that nothing repeats

The machine was busy with other work throughout, and a test that waits for a timer can
fail for want of a processor. The sweep took that for a kill. Of 54 kills in pass 1 of
`client-changes` that rested on five tests or fewer, 24 did not come again when the same
tests were asked alone. They went to pass 2 as survivors (`UNCONFIRMED`), where 19
survived. The 17 of the server's first pass that were as weak all came again.

Pass 2 now asks for itself. A project where twenty tests or fewer failed runs those once
more, and a failure none of them repeats is no kill. The names of the tests stand beside
the verdict. And at the end every test a kill rests on runs without a mutant: one that
fails then as well has proved nothing.

The run began before the harness asked for itself, so 22 of its weaker kills on the server
and the client were planted again by hand and put to the project that had noticed them. 20
were noticed again, each by a test that is about the line. Two were not: `DNSPushWatcher`
1040, which is an equivalent, and `DNSPushClient` 871. Five more had been taken for kills on
lines no test can notice: three `ConfigureAwait`, a `#region`, and the default of a parameter
its method ignores. All seven count as survivors, and `*-pass2.as-measured.tsv` keeps what
the run said.

Three of the seven rested on `An_Answer_That_Arrives_After_The_Timeout_Is_Skipped_Over_Dot`,
which gave the TLS handshake and the first answer 400 milliseconds together. It now has its
session before it counts. Whether that was the cause is not proved: the old version passed
43 times when it was asked again, 36 of them beside the rest of the suite.

That default, planted again, failed a test once more, and again one it cannot reach:
`A_Server_That_Takes_No_Connection_Has_Said_Nothing_About_DSO` had bound a port and let it
go, to have one that nobody listens on. Hermod reported a connection that was dropped, which
it says only after it has written to one, so somebody had been given the port meanwhile.
`RefusedTcpPort` holds it, bound and not listening, for this case and two older ones that
did the same.

### Tests that asked too little

- **A quiet session was not quiet for long enough.** The case that a carried session is
  not ended for its silence waited 17 seconds, and a session on a connection of its own is
  ended after 30. It waits 32 now.
- **Nobody left a parameter unsaid.** `ForceUpdate` may be null, which is no wish for an
  update. Every case said false or true, or took the default, so what null means could be
  turned around unnoticed. Two cases pass null now.
- **A server that serves a stream** was measured through its own listeners alone. What
  `ServeFramedStreamAsync` does for a caller's stream, and for a channel of SSH, had no
  case: `FramedStreamTests` and `DnsOverSshServerTests` are new. Two of its defaults
  decide what a caller gets who does not say, so they are policy and not noise
  (`POLICY_DEFAULTS`).

### Two that never finish

**507 and 834** in `DNSServer.cs`, `>=` for `>` on the number of inherited sockets: the
server takes an empty list of sockets for its listeners, and never listens. Every test that
starts one waits for ever. Both passes ran out of time, and so did `FramedStreamTests`
alone after 150 seconds, which need a quarter of a second without the mutant.

### Twenty left open

- **Twelve are races.** `DNSTCPClient` 821, 840 (two), 894 and 929 and `DNSTLSClient` 1135,
  1167 (two), 1224 and 1268 ask whether the connection in hand is still the one that was
  meant, and `DNSClient` 1930 whether the servers were changed since a query began. Only a
  thread that stops between two statements gives them another answer. `DNSPushWatcher` 1391,
  the second `||`, is close to them: records of an earlier session do not age if the next
  subscription ends before its first PUSH.
- **Six are the `false` a client reports when it did not send or did not close**:
  `DNSTCPClient` 846, 886 and 898, and `DNSTLSClient` 1173, 1216 and 1228. Each is the
  answer to a caller that no longer wants the message, or could not have the lock.
- **871** in `DNSPushClient.cs`: with the default turned round, a name whose subscription
  was refused is asked for again as soon as the delay is over, not at the first query after
  it. RFC 8765 §6.2.2 names the delay and says nothing about how soon after it.
- **1086** in `DNSServer.cs`: a TLS listener on `[::]` serves both families only where the
  address was given as "any". With an IPv6 address of that value it serves IPv6 alone, while
  UDP and TCP serve both. No RFC says which, so it has no number.

## The result: serving stale

Findings 128 to 131 were all in one feature, `DNSClient.ServeStale`, and the fix of the
last two rewrote it: `DNSStaleRRsets.cs` keeps RRsets where whole answers had been kept.
The sweep takes that file and the lines of `DNSClient.cs` that refresh it, ask it, and
mark an answer that is partly stale. It is the first slice that takes a file in part.

| | `serve-stale`, `b25cdb3c` |
|---|---:|
| mutants | 82 |
| not viable | 8 |
| killed by the judge's class, pass 1 | 35 |
| killed by the whole project, pass 2 | 1 |
| never finishes | 1 |
| survived everywhere | 37 |
| attributes | 6 |
| real gaps | **31** |
| killed by new cases, in a replay | 17 |
| equivalent | 8 |
| open | **6** |

It ran in two worktrees side by side. Hermod had none of the 17 wrong. What they show is
what the first 32 cases had not asked:

- **414 and 398.** With either, a denial of the IPv6 address takes the IPv4 address with
  it. No case had kept two types of one name.
- **348.** A new answer does not take back what the name had been. An alias stays behind
  the address that took its place, and an answer with a time to live of zero leaves the
  old address to be served.
- **121 and 475.** Both end in an exception. The first where a query for everything finds
  nothing, the second where an alias is asked for as such while the server is down.
- **248.** An alias whose address is too old to be served is handed out alone. That reads
  as "there is no address" (RFC 2308 §2.2), which nobody said.
- **508.** A stale address loses its signature.
- **535, two.** A stale answer claims to be authenticated though the server did not say so.
- **1675 and 355.** A client that is told to use no cache serves what it kept before, or
  keeps what it is answered meanwhile.
- **252, 278, 290, 524 and 1425**, and the second one at 248: an alias for a client that
  follows none, an alias that is asked for and denied, the DNAME an alias was made from,
  the truncation flag, and a fresh answer that is said to be stale.

**481**, with `||` between the two bounds of the loop over the names above, never
finishes: it begins again at the first dot after the last one. Both passes and the replay
ran out of time over it.

**Six stay open:**

- **358, 363, 434 and 437** are what happens at 10,000 RRsets: the limit itself, and what
  is thrown out there. No RFC names a limit.
- **105**: a truncated answer takes back what it does not replace, or a truncated NXDOMAIN
  takes nothing back. `A_Truncated_Answer_Is_Not_Kept` allows both on purpose.
- **539**: whether a stale answer has the `DNSSECStatus` that its parts had. Hermod's
  client does not set it. The caller does, with the validator.

The class waits for times to live to pass, and with 44 cases that took 100 seconds. Every
case has a name server and a client of its own, so they now wait beside each other, which
takes 8. It was green six times in a row that way.

## The result: a server that forwards, and DNS over SSH

`ForwardingDNSRequestHandler.cs` answers from its zones and asks further up for
the rest, and `DNSBatchResponder.cs` answers queries that arrive as messages of
another protocol. `DNSSSHClient.cs` carries DNS over an SSH channel. None of the
three had been swept.

| | `forwarding`, `b63844fa` | `forwarding`, `e5a50491` | `ssh-client`, `b63844fa` |
|---|---:|---:|---:|
| mutants | 82 | 81 | 109 |
| not viable | 13 | 13 | 20 |
| killed by the judge's classes, pass 1 | 35 | 61 | 34 |
| killed by the whole project, pass 2 | — | 0 | 1 |
| survived everywhere | 34 | 7 | 54 |
| host-only (`ConfigureAwait`) | | 4 | 31 |
| `#region` names | | 0 | 2 |
| real gaps | | **3** | **21** |
| killed by a new case and a stricter one, planted by hand | | — | 2 |
| equivalent | | 2 | 16 |
| open | | **1** | **3** |

Both sweeps found a defect of Hermod's before they found anything else.

- **Finding 125.** A mutant of the forwarder that always took over the options of
  the local handler's answer survived, and it was better than the original: that
  one dropped the DNS Cookie. 36 cases were written, Hermod fixed it, and the
  slice was measured again. The first measurement is kept in
  `results/forwarding-b63844fa/`.
- **Finding 126.** Nothing asked for the retry after a write that fails, and the
  way to make a write fail is a channel whose window is full. The write never
  failed, it waited.

### A new case and a stricter one, and what they caught

- **959.** The client asks a connection that lasts for a channel once, also when
  it is refused one. The case for it counted how often the *connection* was asked
  for, and the mutant asks the same connection for a second channel. It counts
  the refused channels now.
- **1274.** A RECONFIRM waits behind a full window, and the server ends the
  session with a Retry Delay. The mutant tells the caller that it was sent.
  `A_Reconfirm_Whose_Session_Ended_While_It_Waited_Is_Not_Sent_And_Not_Said_To_Be`
  is new. Hermod had it right.

Each was planted by hand on `4cd6bd84`, whose `DNSSSHClient.cs` is the one
measured. The named case fails with it 3 of 3 times and passes without it 3 of 3
times.

### The one kill of pass 2, and three that were none

`DNSSSHClient.cs:639` is the guard that sends a query for several types through
`OneQuestionPerQuery`. With `>=` a query for one type asks itself again, until
the test host dies of a stack overflow, as `DNSTCPClient.cs:287` does. Pass 1
came back without a verdict, and pass 2 saw 150 tests where there are 577.

Pass 2 ran in three worktrees side by side, and one of them recorded three kills
of "1 of 577": lines 615, 1221 and 1328. 615 is a `#region` name and 1221 a
`ConfigureAwait`, which no test can fail for. Planted again, 615 and 1221 pass the
whole Client project once and 1328 four times. All three are corrected to
survived, and `ssh-client-pass2.as-measured.tsv` keeps what was measured. Which
test had failed was not recorded.

### What is open

- **`ForwardingDNSRequestHandler.cs:254`**: an alias is followed out of the zone
  and back for 16 rounds, or for 15. No RFC names a number. That a chain of
  twenty is followed and a circle of twenty ends is pinned.
- **`DNSSSHClient.cs:1149`** (`&&`, twice): a query looks for its channel's stream
  in the instant after its write in which another query closes that channel.
- **`DNSSSHClient.cs:1328`**: something begins on an idle session between its timer
  and the stream lock.

The last three are races that no test can hold open from outside.

### Eighteen equivalents

Four are ones the other clients have at the same place: the two `ForceUpdate`
defaults, `UseCompression` and the empty list of EDNS options. Three are what a
stream says it can do, which nobody asks. Most of the rest are one idea. A channel that
is gone is noticed at several places, one behind the other, and each mutant takes
one of them away: the next one gives the same answer. The four callers of
`WriteDSOAsync` make the same of an exception as of the null it returns, and a
session whose channel is gone is ended by its reader, whether or not its timer
noticed first. Each is in `make_closed_folder.py` with its reason.

## The result: the special-use names of findings 101 to 109

Hermod `56f2c957` to `88540b71` fixed findings 101 to 109 after the `client`
and the `server` block had been measured, and the code they brought had not
been swept:
- `SpecialUseNames.cs`, the names of RFC 6761, RFC 7686, RFC 6762 §22.1 and
  RFC 8880 §7.2 and the answers a client makes for them itself;
- `SpecialUseZones.cs`, the answers an authoritative server gives for them;
- the places that consult the two: `DNSClient.cs`, `NameResolution.cs`,
  `AuthoritativeDNSRequestHandler.cs`, `InMemoryDNSZone.cs`,
  `IDNSZoneStore.cs` and the multicast listener of `DNSServer.cs`.

`NameResolution.cs` was a gap of its own before that: the client block's third
measurement found it called by no test. Finding 112 then added the KX
additional section processing to the handler.

Two slices measure these eight files, `specialuse-client` with the Client
project as its judge and `specialuse-server` with the Server project, both at
`3ec1d3ae` on .NET 11 and with the same two passes as a block. The `client`
ledger stays keyed to `cf1e9954` and the `server` ledger to `38f6a355`, and
their rows on these files are true of the code they were measured on.

| | `specialuse-client` | `specialuse-server` |
|---|---:|---:|
| mutants | 229 | 276 |
| not viable (would not compile) | 40 | 43 |
| killed by the judge, pass 1 | 132 | 101 |
| no verdict in pass 1 | 2 | 4 |
| killed by another project | 12 | 19 |
| survived everywhere | 45 | 112 |
| no verdict at all | 0 | 1 |
| not really code | 12 | 7 |
| host-only (`ConfigureAwait`) | 15 | 68 |
| real gaps | **18** | **37** |
| killed by a test written for them | 9 | 1 |
| equivalent | 5 | 12 |
| open | **4** | **24** |

By file:

| file | mutants |
|---|---:|
| `DNSClient.cs` | 136 |
| `SpecialUseNames.cs` | 67 |
| `NameResolution.cs` | 26 |
| `DNSServer.cs` | 116 |
| `InMemoryDNSZone.cs` | 71 |
| `AuthoritativeDNSRequestHandler.cs` | 70 |
| `IDNSZoneStore.cs` | 13 |
| `SpecialUseZones.cs` | 6 |

`SpecialUseZones.cs` loses five of its six in pass 1, and the sixth is a
parameter default. The 24 open rows of the server slice are not what the
special-use names brought: 22 of them are open in the `server` block as well,
on the same code, and are counted there.

### Measured twice, and what the tests between changed

The client slice had a first pass 1 at `88540b71` on .NET 10, on 2026-11-10,
before `NameResolutionTests` existed. A Visual Studio update replaced the SDK
under the running sweep, pass 2 stopped after 10 of 68 rows, and the suite then
moved to .NET 11. The files of that run are in
`results/specialuse-client-88540b71/`. The three client files did not change
between `88540b71` and `3ec1d3ae`, so the two runs measure the same lines:

| pass 1 | `88540b71`, .NET 10 | `3ec1d3ae`, .NET 11 |
|---|---:|---:|
| killed | 121 | 132 |
| survived | 66 | 55 |
| no verdict | 2 | 2 |

Eleven rows changed, all from survived to killed, and no row changed the other
way. Nine are lines of `NameResolution.cs` that `NameResolutionTests` reaches:
an address as itself, the brackets and the zone of a URL, "localhost", a host
name asked with recursion desired, and the handler that connects only to an
address it was allowed. Two are the `>=` of the link-local reverse domains in
`SpecialUseNames.cs` (245 and 254), which the three rows for the domains
themselves kill: every row before them asked a name below one.

The move to .NET 11 changed no verdict on its own.

### Five rows without a verdict, and one with the wrong one

A mutant gets ten times the clean run. Five rows of the two slices ended
without a verdict, and all five were planted again by hand:

- `SpecialUseNames.cs:225`, `Name.Labels.Count > 0` read as `>= 0`, survived
  the Client project, and in pass 2 the Edns project printed no summary line.
  Planted by hand, the Server project fails 1 of 229:
  `A_Name_Outside_Every_Served_Zone_Is_Refused(".")`, where the root has no
  last label to read.
- `DNSServer.cs:374`, `427` and `722` make every bind throw. The fixture
  retries each server, so the Server project does not go red within the 165 s
  a mutant gets. `ServerWildcardTests` run on its own fails 12 of 12 after
  127 s, for each of the three. The `server` block recorded the same three the
  same way at `38f6a355`.
- `DNSServer.cs:297`, `var retry = false` read as `true`, starts the bind loop
  with its retry flag set. It did not finish at `38f6a355` either, and it is
  the one row of the two slices that has no verdict.

`DNSClient.cs:690` crashes the Client project's host with a stack overflow, as
it did on its old line at `cf1e9954`, and SecureTransports kills it in pass 2.

One row had a verdict and the wrong one. Pass 2 recorded
`NameResolution.cs:85` as killed by the Multicast project, 2 of 220, while the
condition two lines above it survived every project, and the two guard the same
branch. Planted by hand twice, the Multicast project passes 220 of 220 both
times. Other sessions were building on the machine during the sweep, and the
two failures were theirs. The row is open, and the file as measured is beside
the corrected one.

That made every kill of pass 2 that rested on a single test doubtful. There
are twelve in the two slices, and each was planted again by hand and run
against the project that had killed it. All twelve fail the one test again:
three in `SpecialUseNames.cs` against the Server project, eight in
`InMemoryDNSZone.cs` against Dnssec, and `DNSServer.cs:1391` against
SecureTransports.

### What the client slice left

Eighteen real gaps.

**Nine are closed by tests.** Seven are `SpecialUseNames` asked directly:

- `IsIPv4OnlyReverse` has no caller in Hermod, so nothing said whether the two
  reverse names themselves are ones (132).
  `SpecialUseNames_Knows_The_Ipv4only_Reverse_Names` asks it the name, a name
  below, one beside and one above.
- The overload of `TryAnswer` that takes no opinion on link-local names has no
  caller either: `DNSClient` hands its own option to the other. With its `true`
  read as `false` it leaves a .local name to the servers (364).
  `SpecialUseNames_Answers_A_Link_Local_Name_Unless_Told_Not_To` asks both
  overloads, the second as the control.
- The header bits of an answer made here (469 to 478): valid, no timeout,
  authoritative, not truncated, no recursion offered.
  `An_Answer_Made_Here_Says_That_Nothing_Was_Sent` asserts the five on an
  NXDOMAIN, an address and a PTR.

The eighth is "localhost6", which `NameResolution` takes for `::1`
(`NameResolution.cs:97`). No RFC says so, and it is no name below "localhost.",
so nothing else catches it.
`Localhost6_Is_The_IPv6_Loopback_Address_Without_A_DNS_Client` says what
Hermod does with it. The ninth is the client block's race on its new line
(1032), killed by not ending.

Each of the eight mutants was planted again and fails the test written for
it, and no other.

**Five are equivalent**: the client block's five in `DNSClient.cs`, on their
new lines. They were read again against `88540b71` when the fixes landed.

**Four are open.**

- `NameResolution.cs:82` and `85`, the family check and the `return true` of
  the branch that hands a text with a colon to .NET's parser after Hermod's own
  has refused it. `2001:db8::1`, `::ffff:192.0.2.1`, `fe80::1%14` and
  `fe80::1%014` were tried, with brackets and without, and Hermod's parser
  takes every one of them. No text was found that reaches the branch, and
  without one it cannot be called dead either.
- `NameResolution.cs:252`, `NoDelay = true` on the socket the HTTP handler
  connects. It changes when segments leave, and no test of what arrives sees
  it.
- `DNSClient.cs:364`, the `OperationalStatus.Up` filter on the host's network
  interfaces, open in the `client` block as well.

### What the server slice left

Thirty-seven real gaps.

**One is closed by a test.** RFC 6762 §22.1 item 5 is about the unicast queries
an authoritative server receives: by default it answers a .local name
NXDOMAIN. What arrives on the server's multicast listener is the other
question, and `DNSServer.cs:634` marks the request so that the zone answers
it. Read as `false`, that listener answers NXDOMAIN like the unicast one, and
no test asked the multicast listener anything.
`A_Link_Local_Name_Asked_On_The_Multicast_Listener_Is_Answered_From_The_Zone`
starts one server in its default configuration with a record at
`printer.local.` and asks both listeners. The multicast one answers with the
record, and the unicast one, the control, with NXDOMAIN.

**Twelve are equivalent.** Nine are the server block's on their new lines.
Three are new:

- `AuthoritativeDNSRequestHandler.cs:528`, `specialUse = true` after a
  NotAuthoritative answer was replaced by the negative one. The flag keeps
  `FollowCanonicalNames` from running, and run anyway that method asks the
  store for a CNAME at a name the store has just called NotAuthoritative, and
  returns.
- `IDNSZoneStore.cs:138`, the default of `NotAuthoritative`'s parameter. Its
  one caller names the argument.
- `InMemoryDNSZone.cs:1130`, the last round of the loop that collects every
  owner name and everything above it. It adds the root, and the set is read
  only for test names and private-address reverse names.

**Twenty-four are open**, and 22 of them are the `server` block's:

| file | lines | what |
|---|---|---|
| `DNSServer.cs` | 290, 318, 330 (two), 331, 332, 341 | the bind retry |
| `DNSServer.cs` | 596, 598 | the multicast listener's socket options |
| `DNSServer.cs` | 990, 1155, 1393, 1394 | the TLS stream's ownership, the read timeout, the DoH port check |
| `InMemoryDNSZone.cs` | 269 (three), 270 (two), 273 | `Remove` |
| `InMemoryDNSZone.cs` | 499 | the signature refresh |
| `AuthoritativeDNSRequestHandler.cs` | 268, 549 | the two chain limits |

The two that are new are `AuthoritativeDNSRequestHandler.cs:359` and `360`,
in the KX additional section processing of finding 112. Both mutants look up
the addresses of an exchanger that is the root, which the original leaves out.
A zone of the root with a KX that names the root and an address at the root
would tell them apart. RFC 2230 §3.1 asks for the addresses "for the host
specified by EXCHANGER" and does not say what a root exchanger is, so a test
would pin a choice of Hermod's and no rule. They are left open.

### What these slices do not measure

Both are keyed to `3ec1d3ae`. Hermod `c5240c06`, the suite's pin since DNS over
SSH, added code to `DNSClient.cs` and `DNSServer.cs`, and that code is in no
measurement. The other six files are unchanged there.


## The result: the presentation readers of findings 98 to 100

Hermod `cf1e9954` fixed findings 98 to 100 after the `records` block had been
measured a second time, and the code it brought had not been swept:
- the mnemonic lookup `TryParseMnemonic`;
- URI's target as text;
- `TryParseCharacterStrings`, the one reader of every character-string, with
  its escapes. TXT and SPF share it, and so do TXT's JSON reader and its
  zone-file reader.

Sweeping the block again for this code would have measured 615 mutants to learn
about the few dozen the fix brought. The `presentation` slice is therefore the
five files `cf1e9954` changed in `DNS/ResourceRecords`. It was swept at that
revision, which is the suite's pin, with the block's judge and the same two
passes. The `records` ledger stays keyed to `38f6a355`, and its rows on these
five files are true of the code they were measured on.

| | |
|---|---:|
| mutants | 190 |
| not viable (would not compile) | 18 |
| killed by ResourceRecords, pass 1 | 130 |
| no verdict in pass 1 | 7 |
| killed by another project | 2 |
| survived everywhere | 35 |
| not really code | 17 |
| no verdict, after a recheck by hand | 5 |
| real gaps | **18** |
| killed by a test written for them | 5 |
| equivalent | 13 |
| open | **0** |

By file, the 190 are:

| file | mutants |
|---|---:|
| `ADNSResourceRecord.cs` | 123 |
| `TXT.cs` | 48 |
| `RRSIG.cs` | 11 |
| `URI.cs` | 5 |
| `SPF.cs` | 3 |

The mnemonic lookup is a dictionary and has no mutant that compiles. The class,
type and bitmap readers that call it lose all six of theirs in pass 1, and so
does every mutant of `URI.cs`, `SPF.cs` and `RRSIG.cs` that is code. The 17 not
code are:
- `[NotNullWhen]` arguments;
- `UseCompression = true` defaults;
- the `#region` lines that repeat those defaults.

What is left is `TXT.cs`, and in it the character-string reader.

### Five that never come back

A mutant gets ten times the clean run, which is 120 s for this judge. Seven did
not finish in it, and all seven are in `TryParseCharacterStrings` and
`TryParseEscape`. In each, the reader's loop stops moving forward.

Pass 2 killed two of them in the Client project, whose DoH tests read
Cloudflare's quoted TXT data:
- `TXT.cs:646`, `while (true)` never entered: 9 of 262 failed;
- `TXT.cs:675`, `&&`→`||`, where every character ends an unquoted string: 2 of
  262 failed.

The other five were planted one at a time, with the new tests below in place.
`ZoneFileLexerTests` was run on its own with a bound of 600 s:

| | with the mutant |
|---|---|
| `TXT.cs:639` `==`→`!=` | **still running after 600 s** |
| `TXT.cs:663` `==`→`!=` | **still running after 600 s** |
| `TXT.cs:717` `false`→`true` | **still running after 600 s** |
| `TXT.cs:739` `false`→`true` | **still running after 600 s** |
| `TXT.cs:747` `false`→`true` | **still running after 600 s** |

`:639` and `:663` break every quoted string. `:639` takes its opening quote for
the end of an unquoted string, and `:663` takes every character but a quote for
the end of one. Either way, the reader adds an empty string and does not move.
`:717`,
`:739` and `:747` are the escape refusals. `TryParseEscape` says it read the
escape it refused, without moving past it, and the reader asks it again for
ever. The suite reaches each of these refusals: the backslash at the end, the
backslash with fewer than three digits, and `\256` are all cases in
`ZoneFileLexerTests`.

This is the `svcparam` slice's verdict again (*Three that never come back*).
The five stay TIMED-OUT, because nothing more is true. A test with a deadline
would not change that, because every other test that reads such a line would
hang beside it. The pass-1 rows record the recheck.

Pass 2's rows for `:717`, `:739` and `:747` say TIMED-OUT now too, as
`svcparam`'s do. SURVIVED-EVERYWHERE is true of the other seven projects and
says nothing about the judge. `presentation-pass2.tsv.before-timeout-recheck`
keeps what the sweep measured.

### Thirteen equivalents, on new lines

The `records` block's ten equivalents in `ADNSResourceRecord.cs` and three in
`TXT.cs` survive here again:
- Four ADNS lines kept their numbers.
- The other six ADNS lines are 41 lines further down, behind the mnemonic
  lookup.
- TXT's 459, 515 and 516 are 530, 586 and 587.

Each was read again against `cf1e9954`, along with what its argument leans on:
- Both call sites of `InTheClassTheLineStated` still ask for a record before
  calling it.
- `RDataOf`, `ReadBackFromWire` and the owner rewrite still write into fresh
  streams with empty tables.
- The type bitmap's two walkers did not change.
- TXT's `SplitText` and `ParseKeyValues` did not change either.

### Five new, and two kinds of case

The five real gaps the fix brought are in `TryParseEscape` and the line that
calls it, and the suite reached every one of them. It never asked what the
reader does when it goes wrong in a way that still ends in a refusal.

**Three are refusals turned into something else:**
- `:682` says it read a bad escape, and hands back no strings.
- `:716` reads a backslash at the end one character past it.
- `:735` `>=`→`>` reads two digits at the end one character past them.

On a zone-file line, all three end where the original does. `TryParseZoneFile`
catches the exception, or the constructor's refusal of no strings, and returns
null. Through `TryParseFromJSON` they do not. Google's JSON API hands over a
TXT's text bare, and a text that begins with a quote and does not read as
character-strings to the end is that text: the reader's refusal is what keeps
it. With the mutants, the record is lost. Three cases in `TxtRejectionTests`
now give Google's text with a backslash the presentation format cannot read:
`"ab\`, `"a\12` and `"a\256b"`.

**Two are the `\DDD` guard's `||`s.** The guard checks the two characters after
the first digit. The suite's `"\1x"` and `"\12"` cannot tell it from a guard
that checks only the third character, or that refuses only when both are wrong:
- In `"\1x"` both are wrong.
- In `"\12"` the third is the closing quote. A reader that takes it into the
  escape loses the end of the string, and refuses the line for that instead.

`"\1 2"` has only the second character wrong, and `"\12 b"` only the third.
BIND 9.20 refuses both as "syntax error".

Each mutant was planted on its own at `cf1e9954`, and each fails only the cases
written for it:

| row | fails |
|---|---|
| `TXT.cs:682` | the three JSON cases |
| `TXT.cs:716` | `"ab\` |
| `TXT.cs:735` `>=`→`>` | `"a\12` |
| `TXT.cs:735` `\|\|`→`&&` | `"\1 2"`, and `"a\12`, where it reads past the end |
| `TXT.cs:736` `\|\|`→`&&` | `"\1 2"` and `"\12 b"` |

The ledger keys the round by operator. `standing.py presentation` reports
nothing open and five rows without a verdict.

### What this slice does not measure

`DNSHTTPSClient.cs` turns Google's bare TXT text into the presentation format
with `TXT.PresentationOf` before its zone-file reader sees it. That call is in
the `client` block. That block is stale since `cf1e9954` and the commits before
it, and `NameResolution.cs` is new there. It was measured at `cf1e9954` next
(*The result: the client, measured a third time*).


## The result: the resource records, measured again

The first measurement of this block, at `973fed31`, ended closed (*The result:
the record types*, below). Nine rounds of tests had killed its real gaps, the
rest were equivalent, and four sat on lines that fixes had replaced. By
**`38f6a355`**, five Hermod commits had changed eight of the block's files, by
134 lines added and 31 removed:
- `e592b5e7`, findings 55 and 56, gave SIG and RRSIG one reader for Type
  Covered. It also rewrote TXT's quoted reader for `\X` and `\DDD`, and sent a
  single quoted string through it as well.
- `9f797748`, finding 66, lets an NSEC's next domain name hold any octets.
- `cf4f3c81` has URI's length guard state RFC 7553's minimum.
- `18ccace4` gives `DNSSRVEndpoint` an `Equals` and a `CompareTo`.
- `360c8e28`, CA2007, put `ConfigureAwait(false)` on A's and AAAA's awaits.

The suite pins `ce2f06b8`. Nothing under `Hermod/DNS` differs between the two,
so the measurement describes the pinned code as well.

The block was swept again at `38f6a355` with the same judge and the same two
passes, **without the three files of the `svcparam` slice**. Those were
measured on their own at `4edc4c98` and are the same at `38f6a355` (*The
result: both slices again, after findings 90 to 92*). `sweep_folder.py` skips
them for this block now, as it skips the `streams` files for `client`. The
first measurement's files moved to `results/records-973fed31/` unchanged, and
its ledger stays in the history of `make_closed.py`. Its column below is
counted over the same files: 598 of its 687 mutants.

| | `973fed31` | `38f6a355` |
|---|---:|---:|
| mutants | 598 | 615 |
| not viable (would not compile) | 54 | 54 |
| killed by ResourceRecords, pass 1 | 168 | 344 |
| killed by another project | 54 | 45 |
| survived everywhere | 322 | 172 |
| not really code | 114 | 113 |
| host-only (`ConfigureAwait`) | — | 2 |
| real gaps | 208 | 57 |
| killed by a test written for them | 160 | 0 |
| equivalent | 44 | 42 |
| the line is gone | 4 | 0 |
| open | **0** | **15** |

Pass 1 kills 176 more:
- **157 old survivors.** They are the rounds' 145 (below), ten that only
  another project had killed, `:433`, which had been declared equivalent
  (below), and a default the triage had filed as not code.
- **21 new mutants**, of the 31 the changed code brought. Sixteen of the 31 are
  in `DNSSRVEndpoint`'s `Equals` and `CompareTo`, twelve in TXT's quoted
  reader, one in URI's guard, and two are `ConfigureAwait`.
- **Two old kills fewer.** `SIG.cs:111` moved to pass 2 (below), and
  `SIG.cs:265`'s line was replaced by finding 55.

Pass 2's 45 kills:
- Dnssec's 24: CDS's and CDNSKEY's delete sentinel, OPT's DO bit, and
  `SIG.cs:111`;
- Edns's 12;
- WireFormat's 7, a name in each of seven types that goes out uncompressed;
- one each by Client and SecureTransports: a cookie option with no server
  cookie, and an option with no data.

### Where the 160 went

**145 die again**, all in pass 1. **8** sat on lines of TXT's quoted reader
that `e592b5e7` replaced, and the reader that replaced them has seven survivors
of its own (below). **7 survive everywhere**, and none of them is a test that
stopped working:

The first ledger keyed its rounds by line. A round planted one mutant on a
line, saw it fall, and the entry named the line, so every other operator on
that line was closed with it, unseen. *One row per mutant* asked whether a
round had planted what an entry covers, but only for the occurrences that
classifying by mutant had added. The operators that were rows already were not
asked about. The client's ledger had the same blind spot at `DNSCache.cs:869`
and `:975` (*Where the 79 went*). These seven are lines with two operators, and
the round had seen one:

| line | killed by the round | survives |
|---|---|---|
| `ADNSResourceRecord.cs:690` | `true-to-false` | `&&` read as `\|\|` |
| `ADNSResourceRecord.cs:832` | `\|\|` read as `&&` | `< 0` read as `<= 0`, `> UInt32.MaxValue` read as `>=` |
| `RRSIG.cs:291` | `true-to-false` | `&&` read as `\|\|` |
| `SSHFP.cs:169` | `==` read as `!=`, `!=` read as `==` | `&&` read as `\|\|` |
| `SSHFP.cs:172` | the same | `&&` read as `\|\|` |
| `DHCID.cs:191` | — | `>= HeaderLength` read as `>` |

`DHCID.cs:191` is the other way round: the round's test reads a DHCID of
exactly its header from the wire, `\# 3 000201`, which kills `:157`, the wire
constructor's guard. `:191` is the same guard in the constructor that takes the
data, which the presentation form reaches, and the entry named both lines.

One more row moved, and is still killed. `SIG.cs:111`, `IsTransactionSignature`,
died in pass 1 at `973fed31`, when SIG's writer asked it whether to print
`TYPE0`. Finding 55 removed that special case, and the property's callers now
are the SIG(0) signer and the server's message pipeline. Dnssec kills it, with
13 tests.

### One verdict the second pass could not be trusted with

Pass 2 recorded `SRV/SRVSpec.cs:321` as killed by "SecureTransports: 1 of 167".
The line is `#region Operator >  (SRVSpec1, SRVSpec2)`, and the mutation turned
the `>` in the region's name into `>=`, which no compiler reads. Measured again
on its own, it survives everywhere, and the classification files it as not
code. It was re-measured by the steps *Eleven verdicts the second pass could not
be trusted with* gives for the `core` block. `records-pass2.as-measured.tsv`
keeps the file as the run left it.

### Forty-two equivalents, read again

Of the first measurement's 44, 42 stand. Thirty-nine sit on lines of files that
did not change. Outside the folder, two things they rely on changed, and the
arguments hold against both:
- `DomainName.Serialize` and `DNSServiceName.Serialize` still start an empty
  offset table when they are handed none. The four arguments that a name is
  written with nothing to point at (`ADNSResourceRecord.cs:567`, `:622`,
  `:1387`, `IPSECKEY.cs:419`) rest on that.
- `DomainName` now measures RFC 1035 §2.3.4's 255 octets on the wire, the root
  label included, which is stricter than before. The ten 65535 guards rest on
  that limit.

The other three are TXT's, on lines that moved. `:515` and `:516` are
`ParseKeyValues`' `equals < 0` again, seven lines further down, behind the same
skip of a string that starts with `=`. `:459` is the splitter's `current.Length
> 0` after its loop. Its argument was that only an empty text leaves the
builder empty. An empty text now returns before the loop, so the builder always
holds the text's last rune at that line, and the ledger words it that way.

**One argument was wrong.** `ADNSResourceRecord.cs:433`, `isEscaped = false`
read as `true`, is the record lexer's escape never ending. The argument was that
whatever the lexer then fails to split is rejoined with single blanks before any
RDATA parser sees it, so nothing could tell. It dies in pass 1 now, and planted
on its own it fails one test:
`An_Escape_Quotes_One_Character_And_Not_The_Rest_Of_The_Line`. That test was
written the day after this block's first sweep, for the master file's own lexer
in the `core` block. Its record continues over three lines in parentheses, after
an escape:
- with the escape ended, the lexer drops the grouping parentheses;
- with it stuck, they are data, and the TXT string reads `has\;semi ( more )`.

The argument had considered whitespace and missed the parentheses.

And one line is gone: `URI.cs:192`, the guard that let an RDLENGTH of four
through. `cf4f3c81` replaced it with one that states RFC 7553 §4.5's minimum,
and that one is open (below).

### Fifteen open

The seven above, and eight in code that changed since the first measurement:
- `TXT.cs:564` to `:589`, seven mutants of the quoted reader that `e592b5e7`
  wrote. They are its test for three digits, its refusal of a `\DDD` above 255,
  and its refusal of a backslash at the end of the text.
- `URI.cs:199`, `RDLength < 5` read as `<= 5`, which refuses a target of one
  octet.

Tests can kill most of them as they are:
- a valid SSHFP in RFC 3597 §5's generic form, which every `||` refuses;
- a DHCID of exactly its header, written in base64;
- signature times at 1970 and at the last second of 2106, both of which the
  reader takes;
- a `\X` followed by two digits, such as `"\;12"`, and a `\255`.

Reading what the others guard turned up three things to take further, in the
round of tests that follows this measurement:
- **The type and class readers take what .NET's `Enum.TryParse` takes.** That
  includes a comma-separated list, combined bitwise: `A,MX` is read as MX in a
  record's header, in an RRSIG's Type Covered and in an NSEC's bit map, and
  `IN,CH` as CH. For a class it also includes a bare decimal. The header tries
  the class before the TTL, so `host.example. 1 IN A 192.0.2.1` comes out with
  TTL 0, and `host.example. 3 A 192.0.2.1` in class CH. Finding 23 removed the
  class reader's own fallback to a decimal. `Enum.TryParse` has one as well,
  for the six classes that have names, and finding 23's test used 3600, which
  has none. `ADNSResourceRecord.cs:690` and `RRSIG.cs:291` are these readers.
- **A URI's target is read as a `URL` of Hermod's HTTP layer.** RFC 7553 §4.4
  makes it a URI "as specified in RFC 3986". A target without `://` gets
  `https://` put in front of it: `mailto:a@example.com` comes out as
  `https://mailto:a@example.com`, and a target of one octet, `a`, as
  `https://a`. `urn:isbn:0451450523` is refused. `URI.cs:199` is the length
  guard in front of that parse.
- **A quoted TXT string the reader refuses is read a second time, as unquoted
  text with the quotes taken off.** `"a\256b"` becomes the six characters
  `a\256b`, and a string whose closing quote is escaped is taken as it stands.
  `TXT.cs:564`, `:575`, `:588` and `:589` are those refusals.

### Eight of fifteen

Six cases, for the eight rows a test reaches without a fix. Planted on its own
at `38f6a355`, each mutant fails the case written for it and nothing else:

| row | the case that kills it |
|---|---|
| `SSHFP.cs:169`, `:172` | `A_Fingerprint_In_The_Generic_Form_Is_The_Same_Record`: a valid SHA-1 and SHA-256 fingerprint in RFC 3597 §5's generic form |
| `DHCID.cs:191` | `A_Dhcid_Of_Exactly_Its_Header_Has_An_Empty_Digest`, written in base64 now as well as in the generic form |
| `ADNSResourceRecord.cs:832`, both | `A_Signature_Time_At_Either_End_Of_The_Field_Reads`: `19700101000000` and `21060207062815` |
| `TXT.cs:565`, `:566` | `"\;12"` is `;12`: a `\X` quotes one character even when two digits follow it |
| `TXT.cs:574` | `"a\255b"`: 255 is the largest octet there is, and still one |

Two cases more go to the refusal of a signature time outside the field: the
seconds just past either end, so both sides of each comparison are asked.

The ledger keys this round by operator. An entry that names an operator and
matches no open row stops `make_closed.py`, so the first ledger's mistake cannot
be made in it.

The seven left are the three things above. `ADNSResourceRecord.cs:690` and
`RRSIG.cs:291` are the mnemonic readers, `URI.cs:199` is the guard in front of
the URL parse, and `TXT.cs:564`, `:575`, `:588` and `:589` are the quoted
reader's refusals. A test can kill each of them only by asking what the reader
ought to do in those cases, and at `38f6a355` it does something else. Those
are findings 98, 99 and 100, whose trackers are red until Hermod changes.

### Seven of seven, by three fixes

Hermod `cf1e9954` fixed findings 98 to 100, and the seven rows went with them:

| row | now |
|---|---|
| `ADNSResourceRecord.cs:690`, `RRSIG.cs:291` | the line is gone: a mnemonic is looked up by its name, and `Enum.TryParse`'s two conditions are not there to be joined the wrong way |
| `TXT.cs:564`, `:575`, `:588`, `:589` | the line is gone: one reader for every character-string replaced the quoted reader, and nothing overrules its refusals |
| `URI.cs:199` | killed. Planted on the same line at `cf1e9954`, `RDLength < 5` read as `<= 5` fails the one-octet case of `UriTargetTests` and nothing else |

The ledger has the six as superseded and the seventh as the round
`finding-99`, keyed by operator. `standing.py records` prints nothing left, and
the block is **closed** again.

It is closed for the code it measured. The fixes brought new code that no sweep
has seen: `TryParseMnemonic`, `TryParseCharacterStrings` with its escapes, and
URI's target as text. Measuring it is a slice's job, as `svcparam` was for the
code Vanaheimr/Hermod#191 moved, and the `presentation` slice has measured it
(*The result: the presentation readers of findings 98 to 100*, above).

### What the first measurement's chapter now is

*The result: the record types*, below, with *One row per mutant*, *The records
headline* and *Standing state*, is the measurement at `973fed31`. Its line
numbers are that revision's. Its kills stand except the seven above, and its
equivalents stand except `:433`.


## The result: DNSSEC, measured a third time

The second measurement of this block, at `bbbf88b6`, ended with one row open.
Its rounds had killed 34 gaps with tests written for them, and 12 were
equivalent. The open row was the depth limit of the walk down from an anchor,
which no RFC sets (*The result: DNSSEC, measured again*, below).

By **`38f6a355`**, one Hermod commit had changed one of the block's seven files,
by 12 lines added and 2 removed: `925c80d5`, findings 76 and 77, which lets the
signer sign a root zone with NSEC3. Two places in the signer had broken on the
root:
- the walk that collects empty non-terminals kept a name only if it ended in a
  dot and the apex, and for the root that is two dots;
- an NSEC3's owner was the hash, a dot and the apex, which for the root is
  `<hash>..`.

Outside the folder, the same commit lets `DomainName` take the root's wildcard
`*.`, which the validator builds when a name error is proven at the root.

The suite pins `ce2f06b8`. Nothing under `Hermod/DNS` differs between the two,
so the measurement describes the pinned code as well.

The block was swept again at `38f6a355` with the same judge and the same two
passes. The second measurement's files moved to `results/dnssec-bbbf88b6/`
unchanged, and its ledger stays in the history of `make_closed_folder.py`.

| | `bbbf88b6` | `38f6a355` |
|---|---:|---:|
| mutants | 323 | 324 |
| not viable (would not compile) | 60 | 60 |
| killed by Dnssec, pass 1 | 196 | 231 |
| killed by another project | 0 | 0 |
| survived everywhere | 67 | 33 |
| not really code | 1 | 1 |
| host-only (`ConfigureAwait`) | 19 | 19 |
| real gaps | 47 | 13 |
| killed by a test written for them | 34 | 0 |
| equivalent | 12 | 12 |
| open | **1** | **1** |

The first column counts the ledger as it stands. The second chapter's own table
was written before its rounds, and it says 38 open. The 35 more kills in pass 1
are the 34 of the second measurement's rounds plus the one new mutant. The third
sweep finds no new gap.

### Thirty-four kills, found again

All 34 rows that the second measurement's rounds closed are killed again. All
of them die in pass 1, by Dnssec, which holds their tests. They cover:
- the proofs that a delegation is unsigned;
- the DS step of the walk up;
- the walk down from the anchor;
- the CNAME synthesised from a verified DNAME;
- the root as a closest encloser.

Pass 2 killed nothing, as in both measurements before.

### One new mutant, killed

The mutant is `DNSSECZoneSigner.cs:357`, `Apex == "."` read as `!=`:
- every zone but the root takes the dot alone as the suffix its names must end
  in, and every name ends in it;
- the root takes two dots again, and no name ends in them.

The root zone therefore loses its empty non-terminals. Finding 77's test,
`A_Root_Zone_Signed_With_Nsec3_Keeps_Its_Chain_One_Label_Below_The_Root`, puts
`host.tld.` in the root and asks for the NSEC3 of `tld.`. Pass 1 recorded one
failure of 380. Planted on its own, the mutant fails that test and no other.

### One verdict the second pass could not be trusted with

Pass 2 recorded `DenialOfExistence.cs:370`, `queryName.Length > 0` read as
`>= 0`, as killed by "Client: 1 of 262". It is one of the twelve equivalents,
and Client cannot reach it:
- `VerifyNSEC` is reached only through `DNSSECValidator`;
- no Client test creates a `DNSSECValidator`;
- the client's aggressive NSEC cache calls only `CompareCanonical`.

Measured again on its own, the mutant survives everywhere. It was re-measured
by the same steps *Eleven verdicts the second pass could not be trusted with*
gives for the `core` block. `dnssec-pass2.as-measured.tsv` keeps the file as
the run left it.

### Twelve equivalents, read again

All twelve stand. Eleven sit on lines that did not move, in two files that did
not change. Outside the folder, only one thing they rely on changed: the
validator's wildcard at the root is a name now. One argument meets it, and it
still holds. The argument for 450 is that `FindCover` is never handed a name
whose hash matches an owner. That stays true for the wildcard, because
`FindMatch` looks at it first, as it does at every other name.

The twelfth is the signer's belt in front of the empty-non-terminal walk. It
sits five lines further down now, at 386, and finding 77 changed the walk
itself. The argument was that a step past the end leaves a name the check after
it refuses, because the name does not end in a dot and the apex. That check now
asks for `insideTheZone`, which for the root is the dot alone. A name with no
dot does not end in a dot either, and neither does the empty name. The ledger
now words the argument that way.

### The depth limit, still open

`DNSSECValidator.cs:1101`, `depth < 20` read as `<=`, stays open for the
reason *The result: DNSSEC* gives: no RFC names a limit on a chain of trust,
so both readings are conformant.

### What the second measurement's chapter now is

*The result: DNSSEC, measured again*, below, is the measurement at `bbbf88b6`.
Its line numbers are that revision's. Its rounds and its equivalents stand.

## The result: the code every query passes through, measured again

The first measurement of this block, at `e592b5e7`, ended with nothing open:
114 gaps killed by tests written for them in seven rounds, 18 equivalent, and
one superseded by finding 57 (*The result: the code every query passes
through*, below). By **`38f6a355`**, six Hermod commits had changed three of the
block's eleven files, by 112 lines added and 16 removed:

- `3c24141d`, finding 57: a name's length is counted in the octets of its wire
  form, as RFC 1035 §2.3.4 counts it, and not in characters.
- `53f20591`: the compression table pointed at the wrong octet, and now advances
  label by label.
- `9f797748`: an NSEC's next domain name is read from the wire as it stands,
  through the new `DomainName.FromWire`.
- `925c80d5`, finding 76: the root's wildcard `*.` is a name.
- `05855f8c` and `38f6a355`: a query that fails or is refused reports the
  timeout and the runtime it had.

The suite has pinned `ce2f06b8` since Vanaheimr/DNSConformanceTests#91, merged
while this sweep ran. Nothing under `Hermod/DNS` differs between the two, so the
measurement describes the pinned code as well.

The block was swept again at `38f6a355` with the same judge and the same two
passes. The first measurement's files moved to `results/core-e592b5e7/`
unchanged, and its ledger stays in the history of `make_closed_folder.py`.

| | `e592b5e7` | `38f6a355` |
|---|---:|---:|
| mutants | 478 | 480 |
| not viable (would not compile) | 103 | 103 |
| killed by ResourceRecords, pass 1 | 110 | 120 |
| killed by another project | 60 | 167 |
| survived everywhere | 205 | 90 |
| not really code | 71 | 71 |
| host-only (`ConfigureAwait`) | 1 | 1 |
| real gaps | 133 | 18 |
| killed by a test written for them | 114 | 0 |
| equivalent | 18 | 18 |
| superseded | 1 | 0 |
| open | **0** | **0** |

The first column counts the files as they stand, not the first chapter's table.
The two mutants of `DNSZoneFile.cs:270` it lists as not judged were measured
later, and the `ConfigureAwait` it counted among its 132 gaps is host-only now.
The block gained two mutants net: finding 57 took one comparison away and put
one back, and the compression table and finding 76 brought one each.

**Score as measured: 76.1 %. With the noise removed: 93.8 %.** The first
measurement's were 45.3 % and 55.9 %. The 117 kills more are the 114 of the
first measurement's rounds and the three new mutants, and the second sweep
finds no new gap.

### 114 kills, found again

All 114 rows the first measurement's rounds closed are killed again. Eight die
in pass 1: the seven of the zone-file round, whose tests are in
ResourceRecords, and `DomainName.cs:465`, the refusal finding 57 now returns.
The other 106 die in pass 2, each in the project its round's tests went to:

| project | kills | the rounds |
|---|---:|---|
| WireFormat | 67 | names, service and instance names, questions, the reading helpers |
| SecureTransports | 20 | the host-name patterns of RFC 9525 |
| Client | 19 | `DNSInfo`'s header flags and the results of a query that got no answer |

That is most of the step from 60 to 167. The rest are the 60 the first sweep's
pass 2 already killed, each killed again by the same project, and one new
mutant.

### Three new mutants, all killed

- `DomainName.cs:462`, `Text.Length + 1 > 255` read as `>=`: finding 57's check
  refuses a name of exactly 255 octets. ResourceRecords kills it in pass 1.
- `DNSTools.cs:424`, `i < labels.Length` read as `<=`: the loop that writes a
  name and fills the compression table indexes one label past the end and
  throws. ResourceRecords kills it in pass 1.
- `DomainName.cs:488`, `textToValidate.Length == 2` read as `!=`: the strip
  finding 76 wrote turns `*.` into an empty string the regex refuses again, and
  any longer wildcard name into the root, which skips the regex. Dnssec kills it
  in pass 2, 3 of 380, where finding 76's tests are.

### Eleven verdicts the second pass could not be trusted with

**Six runs came back without a summary.** Pass 2 recorded six `PARSE-ERROR`s
among nine rows, 119 to 127 of 257, five in WireFormat and one in
SecureTransports, all between about 17:00 and 17:12. Two MSBuild nodes that
the sweep did not start began at 17:06. It builds with `-nodeReuse:false`, and
they ran with node reuse on, so another build on the machine is the likeliest
cause. The row just before the six, a mutant of an attribute, failed 13 of
Client's 262 tests. Measured again, five of the six are killed. The two that
the first sweep killed in pass 2 died where they died then, `DNSInfo.cs:364` in
Server with six failures and `DNSInfo.cs:375` in Client with three. The other
three are rows of the first ledger, and they died where its tests are. The
sixth, `[NotNullWhen(false)]` on `DomainName.cs:427`, survives, as a mutant of
an attribute does.

**Five kills came from projects that cannot see the code.** Four are not code
at all. Two of them are the `true` of a `[NotNullWhen(true)]`, which only the
compiler reads, and two are the `==` in a `#region Operator ==` line, which
nobody reads. Client failed one test of 262 on two of them and the 13 on a
third, and Multicast one of 220 on the fourth. The fifth is
`DNSZoneFile.cs:275`, one of the first ledger's equivalents, recorded killed by
"Multicast: 1 of 220". Only `InMemoryDNSZone`'s `AddZoneFile` calls the
zone-file reader, and only the Dnssec and ResourceRecords tests call that, so
the Multicast tests never get there. Measured again, all five survive
everywhere.

The eleven were re-measured by the sweep itself: their rows were taken out of
`core-pass2.tsv` and `sweep_wide_folder.py` measured what was missing.
`core-pass2.as-measured.tsv` keeps the file as the run left it, which is the
same treatment *One verdict the harness could not read* gave DNSSEC's.

A one-test kill in pass 2 is not evidence on its own. Five of 257 runs failed
tests that the mutant could not have reached, and all five were in projects
whose tests run against the clock. Every other kill in this sweep falls where a
round's tests or the first sweep put it.

### Eighteen equivalents, read again

All eighteen of the first measurement's equivalents stand. Four moved: the three
in `DomainName.cs` by 48 lines, and the QR bit in `DNSInfo.cs` by two. They were
read again against `38f6a355` rather than moved with their numbers, and so was
the code they lean on.

- **`DomainName.cs:510`, `513` and `516`.** The label-length and hyphen checks
  sit behind a regex that allows neither. Two names skip the regex: the root,
  and since finding 76 the root's wildcard `*.`. Their labels are the empty one
  and the asterisk, neither long nor hyphenated. `FromWire` builds its name from
  labels and never reaches `TryParse`.
- **`DNSNamePattern.cs:347`.** No name with an empty first label among two or
  more can be built. `FromWire`'s labels come from `TryParseLabels`, which
  refuses an empty label.
- **`DNSTools.cs:96`.** Its only callers, `TSIGSigner` and `SIG0Signer`, still
  refuse a message shorter than twelve octets before they call it.

Nothing else they lean on has changed.

### What the first measurement's chapter now is

*The result: the code every query passes through*, below, is the measurement at
`e592b5e7`, and its line numbers are that revision's. Its rounds and its
equivalents stand. Its superseded row is gone with its line: the check finding
57 put in its place is `DomainName.cs:462`, and pass 1 kills it.

## The result: transaction security, measured again

The first measurement of this block, at `53f20591`, ended with two rows open:
both readings of a property nothing calls (*The result: transaction security*
and *The five that had fallen out*, below). By the suite's pin, **`38f6a355`**,
two Hermod commits had changed the folder, by 93 lines added and 17 removed.
`cc8323d5` took out the owner-name ternary in `TryStripSIG0` whose dead branch
the first measurement had found. `7d86efd6`, the fix for finding 58, made
`BuildErrorResponse` sign a BADTIME refusal and write the server's clock into
it.

The block was swept again at `38f6a355` with the same judge and the same two
passes. The first measurement's files moved to `results/tsig-53f20591/`
unchanged, and its ledger stays in the history of `make_closed_folder.py`.

| | `53f20591` | `38f6a355` |
|---|---:|---:|
| mutants | 94 | 95 |
| not viable (would not compile) | 5 | 5 |
| killed by SecureTransports, pass 1 | 26 | 24 |
| killed by another project | 21 | 44 |
| survived everywhere | 42 | 22 |
| real gaps | 42 | 22 |
| killed by a test written for them | 20 | 1 |
| equivalent | 19 | 19 |
| superseded | 1 | 0 |
| open | **2** | **2** |

The first column counts the two mutants the harness refused at first as what
they turned out to be once they were measured, two survivors (*The five that had
fallen out*). The block gained one mutant net: the ternary's comparison went,
and the line that decides whether a refusal is signed brought two. Every
survivor is a real gap, as before. The classifier found nothing in the folder
that is not code, and `DNS/TSIG` has not one `await`, so no `ConfigureAwait`
either.

The two open rows are the ones the first measurement left. `IsActive` in
`DNSTransactionSecurity.cs:73` still has no caller, in Hermod's DNS code or in
this suite, and its two `||` are what they were.

### Twenty kills that moved to the second pass

The twenty gaps the first measurement's rounds closed are all killed again, and
all twenty in pass 2: fifteen by Dnssec, five by ResourceRecords. That is where
their tests are. `TsigSigningTests`, `Sig0SigningTests` and
`TransactionSignatureStrippingTests` are in the Dnssec project and
`TkeyExchangeTests` is in ResourceRecords, and none of them are in
SecureTransports, the block's judge. Those twenty are most of the step from 21
to 44. The other three are below: two verdicts that moved on lines that did not
change, and the new line's second mutant.

### Two verdicts that moved, on lines that did not

`DNSTransactionSecurity.cs:197` is the last `return true` of
`TryAcceptResponse`, which the UDP, DoT and DoH clients ask about every response.
It is reached whenever no TSIG key is configured, so read as `false` it refuses
every answer such a client receives. At `53f20591` SecureTransports failed 14 of its 156 tests on it. At `38f6a355` it
was still running after the 169 s a mutant gets, and in pass 2 Server fails 5
of 154. The line and the method around it are as they were. The verdict is a
kill either way, so it was not measured again.

`TKEYExchange.cs:264`, `i < Left.Length` read as `<=` in the XOR of RFC 2930
§4.1, was killed in the first sweep's pass 1 by one SecureTransports test of
156. It cannot have been. Nothing in Hermod outside `TKEYExchange.cs` calls
`TKEYExchange`, at `53f20591` or now, and no file of the SecureTransports
project has ever mentioned TKEY. The test that failed failed for a reason of its
own, which makes the kill noise. The mutant is reachable, and this time
ResourceRecords kills it, 5 of 562. Most of `TkeyExchangeTests` use a shared
secret shorter than the two digests it is XORed against, so the mutant reads one
octet past the secret's end.

### Nineteen equivalents, read again

All nineteen of the first measurement's equivalents stand. Six moved: five in
`TSIGSigner.cs`, behind what finding 58 added to `BuildErrorResponse`, and one in
`SIG0Signer.cs`, behind the comment written above the line the ternary was on.
They were read again against `38f6a355` rather than moved with their numbers,
and so was the code outside the folder they lean on. `TryStripTSIG` and
`TryStripSIG0` still set both outputs before their single `return true`.
`DNSTools`, whose `FindLastRecordOffset` and `ExtractName` the length and offset
arguments rest on, has not changed since `53f20591`. And SIG(0)'s
`Request.Length > 0` is still equivalent next to TSIG's, which its test still
kills, for the reason *Two guards that look identical and are not* gives.

The superseded row is gone with its line. `SIG0Signer.cs:459` was the ternary,
and nothing mutable is left where it was.

### The key a refusal is handed

One survivor is new: the line finding 58 wrote to choose between the two kinds
of refusal.

```csharp
var signable = Error == BADTIME && Key is not null;
```

RFC 8945 asks opposite things of them. §5.2.1 and §5.2.2 say a BADKEY and a
BADSIG response *"MUST be unsigned"*, and §5.3.2: *"It MUST NOT send back a
signed error message."* §5.2.3 says a BADTIME one *"MUST be signed by the same
key as the request"*.

Hermod's server is the only caller, and it passes the key for BADTIME and for
nothing else:

```csharp
result.Error == TSIGSigner.BADTIME ? key : null
```

Through the server the key is there exactly when the error is BADTIME, so the
two terms never disagree. Read as `!=`, the first term turns the BADTIME refusal
unsigned, and the Server project fails one test of its 154. Planted again on its
own, that test is the one written for finding 58,
`TsigServerTests.A_Badtime_Refusal_Is_Signed_And_A_Badsig_One_Is_Not`. Read as
`||`, the second term would sign whatever it is handed a key for. The server
hands it none outside BADTIME, and nothing anywhere failed.

That is not equivalence. `BuildErrorResponse` is public, and its documentation
leaves the key out only *"when the failure was that no such key exists"*. A MAC
that does not verify under a key this party holds is not that failure. Neither
is a key whose name matches and whose algorithm does not. A caller that reads
the documentation may well pass the key along for BADSIG or BADKEY, and under
the mutant that caller sends a signed refusal.

`TsigSigningTests.A_Key_Or_Mac_Refusal_Is_Unsigned_Even_When_The_Key_Is_At_Hand`
hands `BuildErrorResponse` the same key three times, with BADTIME, BADSIG and
BADKEY, and reads the three refusals with RawDns. BADTIME is the positive
control. It comes back signed, with 32 octets of MAC and six of Other Data, so
the key is one the signer can use, and an unsigned BADSIG is the error code's
doing. Planted, the `||` mutant fails the test on BADSIG's MAC size, *But was:
32*. The `!=` mutant fails it on BADTIME's, *But was: 0*. Hermod passes it, so
there is nothing to number.

### What the first measurement's chapter now is

*The result: transaction security*, below, is the measurement at `53f20591`, and
its line numbers are that revision's. Its rounds, its equivalents and its
account of the dead ternary stand. One of its numbers is corrected here: of the
26 that SecureTransports killed in pass 1, one was the noise at
`TKEYExchange.cs:264`.

## The result: the server, measured again

The first measurement of this block, at `cc8323d5`, ended with 34 rows open and
one mutant that never finished (*The result: the server*, below). By the
suite's pin, **`38f6a355`**, three Hermod commits had changed the folder, by 101
lines added and 64 removed. `360c8e28` wrote `ConfigureAwait(false)` on every
await in `DNS` that did not have it yet (CA2007). `3f5d5961` gave the DoH/2
server a `DisposeAsync` that stops it and lets go of its HTTP/1.1 renderer, and
made `DNSServer.Stop()` dispose of its two DoH listeners rather than only stop
them.
`925c80d5`, the fix for finding 76, changed a comment here and the parser
elsewhere.

The block was swept again at `38f6a355` with the same judge and the same two
passes. The first measurement's files moved to `results/server-cc8323d5/`
unchanged, and its ledger stays in the history of `make_closed_folder.py`.

| | `cc8323d5` | `38f6a355` |
|---|---:|---:|
| mutants | 361 | 414 |
| not viable (would not compile) | 63 | 63 |
| killed by Server, pass 1 | 106 | 116 |
| killed by another project | 69 | 78 |
| survived everywhere | 122 | 156 |
| never finished | 1 | 1 |
| `ConfigureAwait(false)`, host-only | 29 | 81 |
| real gaps | 87 | 69 |
| killed by a test written for them | 19 | 2 |
| equivalent | 34 | 33 |
| open | **34** | **34** |

The 156 are 69 real gaps, 81 `ConfigureAwait(false)` that no test host can see,
and six that are not code. The 53 mutants the folder gained are the 52
`ConfigureAwait(false)` the two commits wrote and the guard of the new
`DisposeAsync`.

### The same thirty-four

Every row the first measurement left open is open again, on the same line save
one: DoH/2's `ServeHTTP11ViaALPN && certificate is not null` moved from `:222` to
`:226`. None of the code they sit in changed, and the reasons in *The result:
the server* stand as written:

| | open | why |
|---|---:|---|
| `DNSServer.cs` | 13 | the bind retry policy (six), the "no IPv6 on this host" filter, two multicast socket options, `leaveInnerStreamOpen`, a zero `TCPReadTimeout`, and the two DoH port-collision tests |
| `InMemoryDNSZone.cs` | 7 | six in `Remove`, which nothing that speaks DNS calls, and the boundary of the signature refresh |
| `DNSOverHTTPSServer.cs` | 6 | options of the embedded HTTP server: `AutoStart`, maintenance and warden tasks, certificate revocation |
| `DNSServerOptions.cs` | 5 | the transport and compression defaults, which every fixture states |
| `AuthoritativeDNSRequestHandler.cs` | 2 | the CNAME and DNAME chain limits, which no RFC names |
| `DNSOverHTTP2Server.cs` | 1 | `ServeHTTP11ViaALPN`, which the DoH fixture does not offer |

`DNSServer.cs:297`, `retry` stuck `true`, is the one that never finishes. Planted
again by hand under `ServerWildcardTests`, it was still running after 600 s, and
it keeps its TIMED-OUT as before.

### Nine timeouts, and the same nine

Pass 1 gave a mutant 200 s, ten times the clean run, and nine did not finish in
it: the same nine lines as at `cc8323d5`. Four of them died in pass 2, where
Dnssec fails 27 of its 379 tests on each: `AuthoritativeDNSRequestHandler.cs:311`
and `:349`, and `DNSMessagePipeline.cs:347` and `:416`. The other five were
planted one at a time and judged by one test class run on its own, twelve tests
in 154 ms clean:

| | with the mutant |
|---|---|
| `DNSServer.cs:374` `==`→`!=` | **12 of 12 failed**, 2 m 5 s |
| `DNSServer.cs:427` `==`→`!=` | **12 of 12 failed**, 2 m 5 s |
| `DNSServer.cs:718` `==`→`!=` | **12 of 12 failed**, 2 m 5 s |
| `DNSServer.cs:330` `&&`→`\|\|` | 0 of 12 failed, 159 ms |
| `DNSServer.cs:297` `false`→`true` | **still running after 600 s** |

The numbers are the first measurement's to the second, and so are the
corrections. Three rows are KILLED, one is SURVIVED and a gap, and `297` keeps
its timeout. `server-pass1.tsv.before-timeout-recheck` and
`server-pass2.tsv.before-timeout-recheck` keep what the sweep measured.

### Thirty-three equivalents, read again

Thirty-two of the first measurement's thirty-four stand. Most are on their old
lines. Five in `ZoneDenialOfExistence.cs` moved two lines on, and the three in
`DNSOverHTTP2Server.cs` moved thirty-two. They were read again against
`38f6a355` rather than moved with their numbers, and so was the code outside the
folder that some of them lean on. `TSIGSigner.cs` changed for finding 58, and
`TryStripTSIG` in it did not. `AHTTPPDU`'s body reader changed and still answers
`[]` when there is no body stream or a Content-Length of zero. `HTTPMethod`
gained a method and `TryParse` did not change. One argument is sharper than it
was. `DNSOverHTTPSServer.cs:313` guards an explicit read of a POST body, and the
constructor call a few lines below asks every request for `Request.HTTPBody`,
whose getter runs the same reader and keeps what it read. The guard only decides
where the body is read, and the body is read once either way.

Two of the thirty-four are gone, for two different reasons.

**One expired, as its entry said it would.** `DNSMessagePipeline.cs:374`, the
BADTIME conditional, was equivalent only because `BuildErrorResponse` signed
nothing. The ledger entry said *this entry expires with finding 58*. Planted on
its own, the mutant fails one test of the Server project's 154,
`TsigServerTests.A_Badtime_Refusal_Is_Signed_And_A_Badsig_One_Is_Not`, the test
written for that finding.

**And one was wrong from the start** (below).

One is new. `DNSMessagePipeline.cs:490`, `end < 0 ? null : response[..end]`,
reads the answer of `FindEndOfQuestions`. That function sets its stream to
offset 12 before it reads a question and returns the stream's position or −1.
Zero is not among its answers, so `< 0` and `<= 0` agree on every one. The first
measurement recorded the line killed by Dnssec, one test of 326. That row was one
of the 179 that pass 2 filed as not viable, in a row, after one test run came
back without a summary (`server-pass2.tsv.as-measured` keeps them), and it got
its verdict when they were measured again. Nothing in the line or in the
function under it has changed since, and the second sweep finds no project that
fails. The kill was noise in that re-measurement.

### A body that was never sent, and a server that was not stopped

The first measurement's chapter said of the empty-POST test that it *asks for
400 and gets 400 — with the mutation in place as well, by a different route.
The HTTP layer hands an empty array and never a null.* That holds for HTTP/1.1.
It does not hold for HTTP/2, and it did not at `cc8323d5` either.

RFC 9113 §8.1 makes the DATA frames of a message *"zero or more"*, and §8.8.1
sends a request without content as a single HEADERS frame that ends the stream.
Hermod's HTTP/2 connection creates a body buffer only for a stream that stays
open after its headers, so a POST ended by its HEADERS frame reaches the DoH
resource with no body at all. The original refuses it with 400, because a null
is the first thing `queryBytes is null || queryBytes.Length == 0` asks about.
The mutant, `&&`, goes on to read the length of the null, and the DoH/2
handler's catch turns the exception into a 500.

The empty-POST test could not see it. .NET sends empty content as content, and
it reaches the resource as an empty array, not a null: with the mutant planted,
that test still passes over HTTP/2.
`Server_Refuses_A_Post_That_Carries_No_Content_At_All` sends a POST with no
content at all, on both versions. It is the same malformed request under RFC
8484 §4.1 and wants the same 400. Planted, the mutant fails it over HTTP/2 with
*But was: 500* and passes it over HTTP/1.1.

The second is `DNSOverHTTP2Server.cs:407`, the guard at the top of the
`DisposeAsync` that `3f5d5961` added:
`if (Interlocked.Exchange(ref disposed, 1) == 1) return;`. Read as `!=`, the
first call returns at once, so `Stop()` never runs and the listener keeps the
port the server reported. No RFC asks anything of a disposed server, and Hermod
does the right thing, so there is nothing to number. It is what the API does
with what it opened, which is what `ClientLifecycleTests` asks of the clients.
`DohServerLifecycleTests.A_Disposed_Http2_Server_Accepts_No_Connection`
connects before disposing and after. The first connection is the positive
control: it shows that the port is the server's before the test asks for it to
be gone. Planted, the mutant fails it, and the two empty-POST tests beside it
pass.

### What the first measurement's chapter now is

*The result: the server*, below, is the measurement at `cc8323d5`, and its line
numbers are that revision's. Its rounds, its findings, its account of the
timeouts and of `DNSServer.cs` stand. Two of its statements are corrected
here: the null the HTTP layer never hands, which HTTP/2 does, and the Dnssec
kill of `DNSMessagePipeline.cs:490`, which was noise.

## The result: the client, measured again

The first measurement of this block, at `cc8323d5`, ended with 79 rows open
(*The result: the client*, below). By the suite's pin, **`d906af2d`**, 23 Hermod
commits had changed the folder's other files by 1533 lines added and 306
removed. A cached answer now holds the RRset asked for with its signatures and
the alias chain that leads to it (`e2caece9`). `Query_IPAddressesToConnect`
waits RFC 8305's Resolution Delay for the second address family (`d0e33483`).
A server listed twice is one server (`0b4fee16`), and a pooled connection can
be closed by name. Since finding 86 every query carries one question
(`fb7772d4`). Findings 60 to 63 changed what the client reports when it could
not ask, and three commits changed what a query does when its client is disposed
under it.

The block was swept again at `d906af2d` with the same judge and the same two
passes, **without the four files of the `streams` slice**. Those were measured
on their own at `0f595ac4` and are the same at `d906af2d` (*The result: the
stream clients after #219*). `sweep_folder.py` skips them for this block now,
and the count in the table at the top is the slice's. The first measurement's
files moved to `results/client-cc8323d5/` unchanged, and its ledger stays in the
history of `make_closed_folder.py`. Its column below is counted over the same
files: 455 of its 558 mutants, and every one of its 79 open rows.

| | `cc8323d5` | `d906af2d` |
|---|---:|---:|
| mutants | 455 | 487 |
| not viable (would not compile) | 63 | 79 |
| killed by Client, pass 1 | 59 | 208 |
| killed by another project | 10 | 7 |
| survived everywhere | 323 | 193 |
| real gaps | 221 | 97 |
| killed by a test written for them | 89 | — |
| killed by not finishing | — | 1 |
| equivalent | 20 | 47 |
| the line is gone | 33 | — |
| open | **79** | **49** |

The 193 are 97 real gaps, 57 `ConfigureAwait(false)` that no test host can see,
and 39 that are not code.

### Where the 79 went

Pass 1 kills **40** of them, on the line each moved to. Sixteen are the
`ForceUpdate` defaults of `IDNSClient`'s convenience lookups. Fourteen are DoH's
JSON mode: the flags it reads, the fan-out over several types, a record without
a name, and which endpoint Google's JSON client asks. Five are DoH's constructor
defaults for recursion and for TLS. Two are the check that tells DoH's own
deadline from the caller's cancellation. The last three are `DNSClient`'s two
`Dispose(Disposing: true)`, whose parameter decides whether the cache and the
pooled transports are disposed, and the UDP client's `IsConnected => false`.
**25** are equivalent at `d906af2d` (below). **5** sat on lines
a fix replaced. In DoH's query: the order of the two recursion settings, which
finding 63 reversed; the reconnect test, which now asks what `SendRequest` asks
(`:1061`, open below); and both mutants of the check for a cancelled client,
which the two commits about disposal replaced with the query's own token. And
the `IsValid: true` of the UDP client's answer to an address family the host
does not have, which finding 62 made `false`. **9** are open.

None of the first measurement's 89 kills is lost. Four rows the old ledger
called killed survive, and none of them is a test that stopped working:

- `DNSCache.cs:869` and `:975` carry two mutants each. The ledger keyed by line
  recorded both lines killed for the one mutant a test catches, and said in a
  comment that the other belongs to the clock family. Keyed by operator now,
  the killed halves die in pass 1, and the clock halves are equivalent with
  their family.
- `DNSUDPClient.cs:360`, `Serialize(ms, UseCompression: false)`, died at
  `cc8323d5` because two types made two questions and the second name could be a
  pointer. Since finding 86 there is one question, and nothing to point at.
- `DNSClient.cs:982` is `:870` again, the race that does not end: `>= 0` keeps
  calling `Task.WhenAny` on an empty list for ever. Pass 1 stopped the judge
  after 606 s, and pass 2's projects never race two servers. It is recorded
  killed by not terminating, as it was.

And one that another project killed survives: `DNSUDPClient.cs:507`, the filter
that sends `AddressFamilyNotSupported` to its own answer. At `cc8323d5` that
answer was `IsValid: true`, and with `!=` every socket error became a valid empty
answer, which the Server project noticed. Since finding 62 it is `IsValid: false`
like `DNSInfo.Failed` beside it, and the two differ in one field. The suite holds
two positions on that field (below).

### Two lines that crash, and three that run out of time

`DNSUDPClient.cs:314` and `DNSClient.cs:654` are the guard that sends a query for
several types through `OneQuestionPerQuery`. With `>= 1` a query for one type
goes there too, and `OneQuestionPerQuery` asks for each type by calling `Query`
again. The stack overflows and the test host dies before it prints a summary,
in every project that asks a question through that client. `DNSClient.cs:654` died in pass 2, where
SecureTransports' count fell from 164 to 118. `DNSUDPClient.cs:314` came back
without a verdict from pass 1, from pass 2, and from pass 2 run again for it
alone. Planted by hand and run on
`TcpFallbackAndFramingTests.Truncated_Udp_Response_Triggers_Tcp_Retry` alone,
the Client project's host dies of a stack overflow in
`OneQuestionPerQuery.AskEachTypeAsync`. Its row in
`client-pass1.tsv` says KILLED, and its pass-2 row is gone. Both files keep
their originals as `.before-verdict-fix`. It is the shape `DNSTCPClient.cs:287`
had in the `streams` slice and DoH's `:834` had at `cc8323d5`.

Three rows timed out in pass 1. `DNSClient.cs:982` is the race above.
`DNSUDPClient.cs:430` is the transaction id check made `==`, which ignores every
datagram that answers the query. `:653` is the `return true` of a response
whose signature verified, made `false`, which discards it. Both wait out every
Client test's deadline, and the Server project fails on both in pass 2. The
other kills of pass 2 are DoH's: `:152`, the zero transaction id RFC 8484 §4.1
asks for, and `:1450` and `:1457`, the EDNS padding of RFC 8467, which
SecureTransports reads.

### Forty-seven equivalents

**Fourteen of DNSCache are one argument and one identity.** Thirteen compare a
moment stored as `Timestamp.Now + TTL` against a `Timestamp.Now` read later, and
each mutant moves the comparison across the single tick where the two are equal,
which no test can arrange. Nine are the first measurement's nine, one of which,
`:975`'s clock half, it had filed under the kill of the same line. Three are new
in `TryGetAnswer`, and one is `:869`'s clock half, filed the same way. The
fourteenth is `:745`, RFC 2308 §5's minimum written as a
conditional, where both arms are the same number when the two fields are equal.

**The first measurement's other seven, read again.** In DNSClient: `:456`, the
guard on `AddToCache`, whose four call sites still never pass what it guards
against. `:801`, an option list that becomes the same OPT record either way and
belongs to a query that never reaches the wire. `:876`, the RFC 8198 path behind
a `DNSSECStatus` that nothing in Hermod assigns. `:1559`, a `ForceUpdate` the
transports do not read. `:1832`, a dispose flag in front of a body that is
idempotent without it. And `DNSUDPClient.cs:429`'s two mutants, a datagram
pre-filter that `DNSInfo.ReadResponse` and the `continue` after it repeat.
Three more of the first measurement's went with the code they sat in:
`DNSClient`'s cache-hit gate, which `e2caece9` replaced with
`DNSCache.TryGetAnswer`.

**Shapes the streams slice found first.** Six `ForceUpdate` defaults on the UDP
and DoH transports, read by nothing below `DNSClient`. The empty option lists of
`DNSUDPClient.cs:336` and `DNSHTTPSClient.cs:998`: `OPT`'s constructor does
`Options ?? []`, so `[]` and `null` write the same octets. The UDP client's two
`UseCompression` flags, `:360` and `:702`: one question, and the OPT record's
owner is the root, which `DNSServiceName.Serialize` writes as one zero octet
before it looks at the offsets. And three dispose rows in `DNSUDPClient`:
`:1329` guards one `lifetime.Cancel()` on a source that is never disposed, and
`:1339` and `:1345` pass a `Disposing` that `Dispose(Boolean)` never reads.

**New in this measurement.** `DNSUDPClient.cs:699`, `ownsSocket: false` on the
TCP retry's stream: with `true` the stream closes the socket at the end of the
`try`, and the `finally` after it closes it anyway. Six `true`s in DoH's three
constructors are AHTTPClient's `ConsumeRequestChunkedTEImmediately` and
`ConsumeResponseChunkedTEImmediately`. The request flag goes onto every request
the client sends, and the client reads it only on a response. The response flag
is the default for a `SendRequest` that is handed `null`, and both of DoH's
sends hand it `true`. And six fields of the object `TryParseJSONResponse` writes
for an empty body before it returns `false`: its only caller takes the object
only on `true`, and otherwise runs on into the binary path, where an empty body
becomes `DNSInfo.Failed`.

### Where the 49 are

| file | open | what it is |
|---|---:|---|
| `DNSCache.cs` | 17 | `TryGetAnswer`, new in `e2caece9`: a miss, a record put in on its own, which signatures and which aliases go with an RRset, a DNAME that does not lead to the CNAME's target, an expired link, a loop |
| `DNSHTTPSClient.cs` | 9 | the recursion default, the reconnect test, a statusless timeout, an empty JSON body, the twelve-octet guard, disposal, and the chunked flag on each send |
| `DNSUDPClient.cs` | 8 | the answer to an address family the host does not have, the TCP retry's twelve-octet guard and its cancellation filter |
| `DNSServerConfig.cs` | 5 | `Equals`, new in `0b4fee16` |
| `DNSClient.cs` | 5 | the search defaults of a client given servers, which interfaces are read, and `CloseConnection`'s answers |
| `IDNSClient.cs` | 5 | `Query_IPAddressesToConnect`: the `ForceUpdate` defaults of its three overloads, and which family answered first |

Thirty-eight are on lines the first measurement did not have. Nine were open
there. The two others are `DNSUDPClient.cs:507`, above, and DoH's
`body.Length < 12`, now `:1227`, which the first measurement recorded equivalent.

**That equivalence was argued from half the object.** A twelve-octet body has no
question, so RFC 5452 §9.1 refuses it, and the mutant only moves the refusal
from `DNSInfo.ReadResponse` to the length guard. The argument listed what the
two refusals share: response code, `IsValid`, `IsTimeout` and empty sections. It
left out two fields they do not share. `DNSInfo.Invalid`, which `ReadResponse`
returns, reports a timeout and a runtime of zero. `DNSInfo.Failed`, which the
guard returns, reports the timeout the query was given and the time it ran. The
UDP client's TCP retry has the same guard at `:725`, open since `cc8323d5`.
Whether a refused response should say how long its query had and took is a
question for a test, not for the ledger, and both rows stay open until one
answers it.

Four rows stay open by choice rather than for want of a test:

- `DNSHTTPSClient.cs:1121` and `:1141` hand `SendRequest` `true` for consuming a
  chunked response at once. With `false` the same chunked stream is read by
  `ReadHTTPBodyStream` instead, and the octets are the same. One thing differs:
  the read is then bounded by `AHTTPClient.RequestTimeout` as well as by the
  query's deadline. That setting defaults to 120 s and the DoH client never sets
  it, so the deadline comes first unless a caller gives a query more than that. A test would have
  to decide which of two timeouts bounds a chunked DoH body, and no RFC does.
- `DNSClient.cs:352` reads only interfaces that are up when it searches for IPv6
  resolvers. Windows puts `fec0:0:0:ffff::1` to `::3` on adapters that are down,
  so on this machine both readings find one (`ClientDefaultsTests` says why).
- `DNSUDPClient.cs:507` sends an `AddressFamilyNotSupported` to an answer that
  reports `RecursionDesired` as asked, and every other socket error to
  `DNSInfo.Failed`, which reports it clear. Finding 60 holds that an answer the
  client makes up repeats the RD it was asked for. `HeaderFlagsAndFailedQueryTests`
  holds that a failure claims no header bit. The mutant differs in nothing else,
  and a test for it would have to pick one of the two positions.

`DNSUDPClient.cs:516` to `:525`, the fields of that answer, are reachable only on
a host without one of the two address families.

### Thirty-five of thirty-five, and two answers that misreported their time

The first round of tests is for the 35 open rows that a test can reach without
taking a side. Each mutant was planted on its own at `d906af2d` under the
Client project's 262 tests, and each fails a test written for it.

- **The cached answer, `DNSCache.cs`, seventeen rows.** `CachedAliasChainTests`
  drives `TryGetAnswer` directly. It covers a chain through a CNAME and through a
  DNAME, each link with its RRSIG beside it (RFC 4035 §3.1.1, RFC 6672 §5.3.1), a
  DNAME in the cache that leads somewhere else, an expired link, a loop (RFC 1034
  §3.6.2), a name nothing was cached for, and records put in one by one rather
  than as a response. Each of the four lines with two mutants loses both.
- **The addresses to connect to, `IDNSClient.cs`, five rows.** `ResolutionDelayTests`
  asks a server that answers each type on its own schedule. The other family's
  answer within RFC 8305 §3's Resolution Delay is taken. One past it is not waited
  for, and a NODATA answer first does not end the wait. Three more cases of
  `ConvenienceLookupCacheTests` read the `ForceUpdate` default of each
  `Query_IPAddressesToConnect` overload.
- **Servers and connections, `DNSClient.cs` and `DNSServerConfig.cs`, nine rows.**
  A client given servers and handed `null` for both searches asks only those
  servers. A server listed twice is one server. Two servers that differ in
  transport, port, address or name are two. `CloseConnection` says whether there
  was a pooled connection, and closes it.
- **DoH, four rows.** A query that mentions recursion nowhere still asks for it.
  A server that hangs up on the request is a failure, not a timeout. An empty JSON
  body is a failure like any other. A disposed client refuses the next query and
  sends nothing.

**Three of the tests are red at `d906af2d`, for two defects.** Neither defect
breaks an RFC, so neither is a finding (the rule `0b0c6f1` wrote down). Both
are about values every caller reads.

- **A UDP query whose TCP retry runs out of time is a failure, not a timeout.**
  The retry was handed the UDP attempt's token, which carries the deadline as
  well as the caller's cancellation. Its catches tell the two apart by asking
  whether that token was cancelled, and it always was. So the catch written for
  a caller who cancelled took the deadline too.
  `A_Udp_Query_Whose_Tcp_Fallback_Runs_Out_Of_Time_Says_So` gets `IsTimeout`
  false.
- **A refused response reports a timeout and a runtime of zero.** This is what
  the open rows `DNSHTTPSClient.cs:1227` and `DNSUDPClient.cs:725` asked.
  `DNSInfo.Invalid` sets both to zero. The DoH client and the UDP client's TCP
  retry hand it to their caller. `A_Refused_Response_Still_Reports_The_Time_The_Query_Had_And_Took`
  and `A_Refused_Tcp_Retry_Reports_The_Time_The_Query_Had_And_Took` send a bare
  twelve-octet header, which is refused for carrying no question.

The three carry `KnownIssue` until the Hermod fix is pinned. Planted at the
fix, the mutants of three open rows say what the fix changes:

- `DNSUDPClient.cs:786` is the retry's catch for a client disposed under it. The
  mutant turns `&&` into `||`, and so takes every cancellation the caller did not
  cause, the deadline included. At `d906af2d` the token the retry was given was
  cancelled by the deadline too, so the mutant's condition was false there as
  well. With the fix the deadline is the retry's own, and the timeout test fails. The row is killed
  once the fix is pinned.
- `:1227` and `:725` heal the two refused-response tests at `d906af2d`. The
  length guard's `DNSInfo.Failed` reports the times that `Invalid` dropped. With
  the fix both readings report them, and the mutants survive. One difference is
  left. Twelve octets that carry another transaction id come back with that id
  from `Invalid`, and with the query's own id from `Failed`. No RFC says which id
  a refused response should report, so both rows stay open, with that as the
  reason.

`DNSHTTPSClient.cs:1061`'s two mutants survive as well. The reconnect test asks
what `SendRequest` asks again inside it, so whatever the DoH client lets through,
`SendRequest` reconnects. The first mutant needs a connection where only one of
`!IsConnected` and `!IsHTTPConnected` is true. The fourth needs one whose lifetime
is over while its `TcpClient` is still held, and `SendRequest` reconnects that
one too. Whether either difference reaches a caller is still open.

That leaves **14 open**: the nine of *Where the 49 are* that stay open by choice
or for a second host, `:725`, `:786` and `:1227`, and both of `:1061`.

**Pinned at `38f6a355`.** Hermod's fix hands the retry the caller's token and the
query's stopwatch, and gives `DNSInfo.Invalid` the timeout and the runtime its
caller has. The three trackers pass, and `:786` dies as it did when planted at
the fix. That leaves **13 open**.

### What the first measurement's chapter now is

*The result: the client*, below, is the measurement at `cc8323d5`, over the
whole folder, and its line numbers are that revision's. Its rounds, its findings
and its account of the harness stand. Its *246 real gaps, and the one that
vanished* is replaced by this chapter's *Where the 49 are*, and what it says of
the four stream files is the `streams` slice's now.

## The result: multicast, measured a third time

Findings 93 to 97 were fixed after the second measurement, in the browser, the
client, the responder and the transport: names compare by RFC 6762 §16's rule, a
response heard before the first probe is ignored (§8.1), a pointer is asked for at
80, 85, 90 and 95 % of its lifetime (§5.2), only records of class IN answer a
question of class IN (RFC 1034 §3.7.1), and a host knows its own queries by every
address it sends from. The block was swept again at **`281ff456`**, the suite's pin.
The files of the second measurement moved to `results/multicast-0f595ac4/`
unchanged, and its ledger stays in the history of `make_closed_folder.py`.

| | `0f595ac4` | `281ff456` |
|---|---:|---:|
| mutants | 632 | 648 |
| not viable (would not compile) | 112 | 113 |
| killed by Multicast, pass 1 | 189 | 301 |
| killed by Multicast's socket tests, pass 2 | — | 36 |
| killed by another project | 0 | 0 |
| survived everywhere | 331 | 198 |
| real gaps | 236 | 103 |
| killed by tests written since | 141 | 5 |
| killed by the second host, carried over | — | 3 |
| equivalent | 41 | 41 |
| open | **54** | **54** |

The 198 are 103 real gaps, the same 83 `ConfigureAwait(false)` that no test host can
see, and 12 that are not code.

### How it ran

The sweep was split over four worktrees, each with every fourth mutant
(`--shard=i/4`), and `merge_shards.py` put the parts together. It refuses a mutant
measured twice, one never measured, and one the source does not have. Both passes
took five hours and a quarter, and neither had a timeout or a refused row.

The judge is the Multicast project, and seventeen of its tests use the host's own
sockets. Those want the link to themselves, so pass 1 asked the other 203 (`judge_classes`), and
pass 2 asked all 220 before it asked the seven other projects, with the socket tests
behind a lock that holds for the whole machine.

**Two kills of pass 2 were not kills.** `MulticastDNSClient.cs:390` is a
`ConfigureAwait`, and `UDPMulticastDNSTransport.cs:636` is in a file the Client
project does not reach; pass 2 had each killed by that project, "1 of 569 failed".
Planted again by hand, each passed all 569 in three runs, and pass 2 run again for the
two had both survive. `multicast-pass2.as-measured.tsv` keeps the rows as they came.

Seven of pass 1's kills on new code rested on one or two failing tests. Planted again
by hand, all seven failed the same number.

### What carried over

Of the 141 mutants the tests written since `0f595ac4` had killed, 134 die in this
sweep without help, 99 in pass 1 and 35, all of them the transport's, in pass 2. Four
are gone with their lines. Three of those stood on conditions finding 96 gave a
class, and every mutant of the new conditions dies. The fourth was the flag that kept
the query at 80 % from being repeated, which is a counter now.

The last three are `UDPMulticastDNSTransport.cs:625`, `:636` and `:648`, and this sweep
did not measure them. They need a source off the link, which the two tests of *Three
from a second host* take from WSL, and both were skipped: the Windows firewall let
nothing from WSL reach a test host it had no rule for. The ledger carries the three over
from `d906af2d`, where each was planted and failed one of the two. The transport has
changed since in the name of its address type and nothing else.

All 41 equivalents were read again, and all stand. One stands for another reason.
`MulticastDNSBrowser.cs:765`, `lifetime > TimeSpan.Zero` made `>=`, used to be followed
by `remaining < 0`, which answered the mutant by itself. Finding 95's fix turned that
comparison round: it is `elapsed >= 0` for a lifetime of zero now, which is true, and
the mutant would send a query. What keeps it from doing so is the cache. It hands out
only what expires after the present moment, and nothing is received later than that, so
no pointer it hands out has a lifetime of zero. Moving the entry to its new line without
reading it would have kept an argument that is no longer true.

### Six in the fixes' code

The fixes took 14 mutants away and brought 30. Seven do not compile, sixteen die in pass
1, and one, `IsOwnAddress`'s `||` made `&&` (`UDPMulticastDNSTransport.cs:705`), in
pass 2. Six survived. Four methods, five cases, were written for them, and each
mutant was planted on its own at `281ff456` under the project's 225 tests, three times.

**Five die**, each in the case written for it and in nothing else:

| rows | test | what it asks |
|---|---|---|
| client `:946` | `An_Nsec_Denies_Only_For_Its_Own_Name_And_Class` (2) | RFC 6762 §6.1: an NSEC record speaks "for that name and rrclass" |
| client `:1073`, `:1101` | `A_Pointer_From_The_Cache_Comes_With_The_Records_It_Leads_To_And_No_Others` | RFC 6763 §12.1's records beside a cached pointer, in class IN, and no others at the same names |
| browser `:640` | `An_Address_Of_Another_Class_That_Expires_Costs_The_Instance_Nothing` | RFC 1034 §3.7.1: the same address in class CH is another record |
| browser `:764` | `Four_Unanswered_Queries_Are_Not_Followed_By_A_Fifth` | §5.2: after four queries the record runs out |

The fifth query cannot show at the client's defaults. It would be due at 100 % of the
lifetime, where the record is gone. The test moves the first query to half of the
lifetime, so that all four are out by 67 % and a fifth would be due at 70.

**One stays open.** `:766`, `elapsed >= lifetime * …` made `>`, moves a query by one
maintenance tick where the two are equal to the clock's last digit, and the random
variation is drawn from a source without a seed. It takes the place of `:739`, which was
open for the same reason and is gone.

### Where the 54 are

The other 53 were open at `0f595ac4`, on the same text, and the reasons given in the
chapter below stand: *The responder's thirty-seven*, *The client's twenty-nine and the
browser's twenty-eight*, *The message's twenty-seven and the helpers' thirty-three* and
*The transport's sixty*.

| file | open | lines |
|---|---:|---|
| `UDPMulticastDNSTransport.cs` | 10 | 60, 72, 206, 246, 259, 574 (three), 612, 725 |
| `MulticastDNSResponder.cs` | 9 | 453, 456, 579, 624, 756, 888, 1305, 1366 (the first), 1544 |
| `MulticastDNSBrowser.cs` | 9 | 138, 310, 550, 594 (the first), 752, 766, 976, 985, 1105 |
| `InMemoryMulticastDNSNetwork.cs` | 7 | 73, 190 (two), 255, 314, 401, 402 |
| `MulticastDNSMessage.cs` | 6 | 628, 671, 674, 726, 729, 745 |
| `MulticastDNSClient.cs` | 5 | 88, 535, 554, 860, 1163 |
| `HybridDNSClient.cs` | 4 | 161, 166, 180, 185 |
| `MulticastDNSTypeBitmap.cs` | 3 | 105 (three) |
| `MulticastDNS.cs` | 1 | 196 |

The next chapter is the second measurement's, and its line numbers are `0f595ac4`'s.


## The result: multicast after findings 78 to 85

The first measurement of this block ended on a request: sweep it again at the
new revision before the next round of tests is written for it. Findings 78 to
85 were fixed by then, in Vanaheimr/Hermod `b4f1e201`, which rewrote much of
what the client and the browser do when they ask: how a query is split when its
known answers do not fit one packet (§7.2), what a browser makes of a question
another host has just asked (§7.3), which cached records count as known (§7.1),
the first query's delay and the intervals after it (§5.2), the QU bit of a
retransmission (§5.4), and how an instance takes its TXT and SRV records (RFC
6763 §6.1, §5). `05855f8c` changed one more line of the client. The block was
swept again at **`0f595ac4`**, the suite's pin, with the same judge and the same
two passes. This time the judge had the querier tests from the start: 97 tests
in pass 1, where the first measurement had 31. Its files moved to
`results/multicast-925c80d5/` unchanged, and its ledger stays in the history of
`make_closed_folder.py`.

| | `925c80d5` | `0f595ac4` |
|---|---:|---:|
| mutants | 592 | 632 |
| not viable (would not compile) | 107 | 112 |
| killed by Multicast, pass 1 | 98 | 189 |
| killed by another project | 0 | 0 |
| survived everywhere | 387 | 331 |
| real gaps | 293 | 236 |
| killed by the querier tests, on replay | 71 | — |
| equivalent | 1 | 7 |
| the line is gone | 2 | — |
| open | **219** | **229** |

`b4f1e201` took 9 mutants away and brought 49, all in `MulticastDNSClient.cs`
and `MulticastDNSBrowser.cs`. The 331 are 236 real gaps, 83
`ConfigureAwait(false)` that no test host can see, and 12 that are not code. The
83 are the first measurement's 82 and one more: the fix rewrote two of the
client's awaits into two others, and the browser now awaits its first query's
delay.

### The querier's half, in pass 1 this time

At `925c80d5` pass 1 killed none of the client's and the browser's 192 mutants,
because none of the 31 tests built either. Now it kills 80 of their 232. Of the
71 rows the replay had killed, 67 die again on the same text. Three sat on the
condition `b4f1e201` split in two: the client's check that only standard,
successful messages count began with `!message.IsResponse`, and queries now
pass it too, because §7.3 wants the browser to see them. Both mutants on the
check's new line, `MulticastDNSClient.cs:808`, die, one of them in 47 tests. The
71st is `MulticastDNSMessage.cs:319`, which is open again (below).

Three rows the first measurement left open die now:

- `MulticastDNSClient.cs:72`, `RequestUnicastResponses = true`, the QU bit of a
  question's first transmission. With `false`,
  `Only_The_First_Transmission_Of_A_Question_Asks_For_A_Unicast_Reply` fails,
  finding 78's repro.
- `MulticastDNSBrowser.cs:949`, the `return false` for an address the instance
  already has. With `true` an address heard again is a change, and three tests
  fail.
- `MulticastDNSMessage.cs:481`, which reads the TC bit. With `==` every query
  reads as truncated, a browser never counts another host's query as its own,
  and `A_Question_Another_Host_Just_Asked_Is_Not_Asked_Again` fails.

Pass 2, the seven other projects, killed none of the 331, as it killed none of
the 387 at `925c80d5`.

### Six timeouts that were the test's

Pass 1 reported six rows TIMED-OUT, the judge still running after 207 s:

| row | mutation |
|---|---|
| `MulticastDNSClient.cs:699` | `current.Count > 0 \|\| groups.Count == 0`, `\|\|` made `&&` |
| `MulticastDNSClient.cs:699` | the same, `==` made `!=` |
| `MulticastDNSClient.cs:702` | `index == 0 ? Questions : []`, `==` made `!=` |
| `MulticastDNSBrowser.cs:463` | `Interlocked.Exchange(ref duplicateQuestionSeen, 0) == 0`, `==` made `!=` |
| `MulticastDNSMessage.cs:323` | a query's `IsResponse`, `false` made `true` |
| `InMemoryMulticastDNSNetwork.cs:300` | `isRunning = true`, made `false` |

Each of them keeps the browser's first query off the link: no packet, a packet
without its question, a query skipped, a query that reads as a response, a link
that never starts. And `A_Question_Another_Host_Just_Asked_Is_Not_Asked_Again`,
finding 81's repro, which Vanaheimr/DNSConformanceTests#70 moved onto the test's
clock, waited for that query like this:

```csharp
while (link.BrowseQueries.Length == 0)
{
    clock.AdvanceTo(due);
    due = (await clock.NextWait())!.Value;
}
```

A browser that sends nothing still waits, one doubled interval after another,
and the clock obliges each wait at once. The loop never ends. TIMED-OUT is a
verdict about neither the code nor the test (*Four ways to mistake the machine
for the code*), and here it was a statement about the test.

The loop now stops after ten waits and asserts that a query went out (in this
branch, before the results). Planted again under it, all six fail, 5 to 95 of
the 97 tests, in 38 s to 1.4 min: KILLED, with the recheck in each row's
detail, and `multicast-pass1.tsv.before-timeout-recheck` keeps the rows as
measured. No other verdict rested on the loop. A mutant that survived passed
that test, so its loop ended, and one that was killed was killed either way.

### A machine that slept

Pass 1 was interrupted once. The machine went to standby at 09:38 and woke at
19:11, with the build of a mutant of `UDPMulticastDNSTransport.cs:258` in
progress. The build came back after nine and a half hours as failed, with no
compiler error in it. That is the guard from *Four ways to mistake the machine
for the code*, and it did what it is there for: it stopped the sweep rather
than record the mutant as not viable. The run resumed from the 489 rows
recorded, and pass 2 ran with the machine held awake.

### Seven equivalents

`UnicastResponseRequested` on the question's primary constructor,
`MulticastDNSMessage.cs:39`, is the first measurement's, for the same reason:
every caller passes it. The six new ones are all in `b4f1e201`'s code.

- `MulticastDNSClient.cs:182`, `remaining > TimeSpan.Zero` in
  `IsKnownAnswerAt`, made `>=`. The remaining TTL is never negative, so the
  mutant's conjunct is always true. The original's is true wherever it is
  asked. Each caller reads the clock and then takes its entries from
  `CachedRecords`, which reads it again and keeps only entries that expire after
  that second reading. An entry with nothing left at the first reading needs a
  clock that ran backward between two readings of one synchronous call.
- `MulticastDNSClient.cs:532`, `remaining < interval ? remaining : interval`,
  made `<=`. Where the two are equal both pick the same value. The line it
  replaced, 490 at `925c80d5`, was the same, and was open there.
- `MulticastDNSClient.cs:671`, the `true` that the size measurement hands
  `Query` as `Truncated`, made `false`. The TC bit is one bit of the header's
  third octet and changes no length. The packets that go out are built
  elsewhere, with a TC bit of their own.
- `MulticastDNSClient.cs:691`, `SizeOf(current) > MaxQuerySize`, made `>=`. A
  known answer that fills a packet to the octet is closed into a group of its
  own at once, where the original keeps it open. Nothing can join it, since
  every record adds octets: the next one overflows the group, and the original
  closes it then, as it was. The groups come out the same. That is an argument,
  and it was checked: the method run over abstract sizes, every list of up to
  five known answers from nine sizes under three limits and three question
  sizes, 597,870 cases, gives no difference for this mutant and one for each of
  the five others on lines 671 to 699.
- `MulticastDNSBrowser.cs:442`, `maxDelay > minDelay ? … : minDelay`, made
  `>=`. Where the two are equal the random share is of a zero difference. The
  draw the mutant adds comes from `Random.Shared`, which is not seeded.
- `MulticastDNSBrowser.cs:446`, `if (delay > TimeSpan.Zero)` around the first
  query's delay, made `>=`. At zero the mutant awaits `Task.Delay`, which answers
  a cancelled token with a cancelled task and zero with a completed one, and
  sets no timer for either. The first ends the loop in the catch, where the
  original ends it in the `while` that tests the same token; the second goes on
  at once.

### Thirteen in new code, one moved, one back

Of the 229 open, 214 were open at `925c80d5` and are on the same
text. Fifteen were not. Thirteen are in `b4f1e201`'s new code. One moved:
`MulticastDNSClient.cs:921`'s `&&` is now `:1048`, while `:490`'s `<`, the other
row the first measurement saw edited, is now `:532` and equivalent. And
`MulticastDNSMessage.cs:319` is back.

**The split into packets, §7.2.** `MulticastDNSClient.cs:671` `==` made `!=`,
`:678` `<=` made `<`, both mutants of `:683`, and `:699`'s `>` made `>=`. They
are the questions measured against the wrong packet, a packet filled to the
octet, a known answer too large to share the first packet with the questions,
two too large in a row, and a last one too large, which leaves an empty packet
behind it.
`Known_Answers_That_Do_Not_Fit_One_Packet_Continue_In_Truncated_Packets` sends
250 known answers of 95 octets each. Fifteen go in a packet with the question
or without it, and none of them is near an edge.

**Known answers, §7.1.** `MulticastDNSClient.cs:183`, `remaining + remaining
>= ExpiresAt - ReceivedAt`, made `>`. At exactly half its TTL a record is still
a known answer, and on the test's clock that instant is easy to reach.
`:1048`'s `&&` made `||` lists records of the queried type, and records below
half their TTL of every other.

**Another host's question, §7.3.** `MulticastDNSBrowser.cs:412`'s `||` made
`&&` counts a truncated query, whose remaining known answers are still on their
way. The three `&&` made `||` on `:415` to `:417` count a question that is QU,
or of another type, class or name. The one test sends exactly the browser's own
question, untruncated.

**RFC 6763.** `MulticastDNSBrowser.cs:648`'s `&&` made `||` reports an update
whenever an SRV record of an instance expires, whether or not the one the
instance uses has changed. `:933`'s `&&` made `||` treats a TXT record as no
change whenever either side is empty: a TXT that has emptied is ignored, and so
is one that has filled, or it is taken in silence where the instance had none.

`:965`, `return false` made `true`, is `Apply`'s answer to a record that
matches none of its cases. Every caller hands it records chosen by the name the
case then compares, and the two comparisons disagree in one place: the
browser's instance key is `ToLowerInvariant`, which folds `É` to `é`, and
`DNSServiceName.Equals` folds only `A` to `Z`. RFC 6762 §16 is on the second
one's side: "No other automatic equivalences should be assumed. In particular,
all UTF-8 multibyte characters (codes 0x80 and higher) are compared by simple
binary comparison of the raw byte values." So the row is reachable through two
instance names that differ only in the case of an accented letter, which the
browser keeps as one instance. That was a candidate finding when this was
measured. It is finding 93, fixed in `c5b4ce08` (*Fourteen of fifteen*, below).

**`MulticastDNSMessage.cs:319`**, `Truncated = false` on a query, is back.
Since finding 83 the client sets the TC bit of every query itself, so the
default reaches the wire only in a responder's probes, and no test reads a
probe's TC bit. §18.5: "In query messages, if the TC bit is set, it means that
additional Known-Answer records may be following shortly."

`UDPMulticastDNSTransport.cs:566` survives, as the first measurement's third
planting said it would.

### Where the 229 are

| file | open | at `925c80d5` | what it is |
|---|---:|---:|---|
| `UDPMulticastDNSTransport.cs` | 60 | 60 | the sockets: interfaces, group membership, and §11's link check |
| `MulticastDNSResponder.cs` | 37 | 37 | probe and announcement counts and delays, conflicts, goodbyes, splitting a response, the rate limit |
| `MulticastDNSClient.cs` | 36 | 32 | the options' defaults, the cache path, the query loop's timing, cache flush and expiry, and now §7.2's split and §7.1's half TTL |
| `MulticastDNSBrowser.cs` | 35 | 29 | the interval cap, address updates, when an instance counts as resolved, and now §7.3 and RFC 6763's SRV and TXT changes |
| `MulticastDNSMessage.cs` | 28 | 28 | the parser's refusals, the header bits it reads, the TC and cache-flush defaults |
| `MulticastDNS.cs` | 8 | 8 | which names are link-local: §3's `.local` and §4's reverse zones |
| `MulticastDNSTypeBitmap.cs` | 7 | 7 | the NSEC bitmap: trimming its trailing zeros, and the bounds it reads within |
| `InMemoryMulticastDNSNetwork.cs` | 7 | 7 | the test link itself |
| `HybridDNSClient.cs` | 6 | 6 | defaults and disposal |
| `MulticastDNSRecordExtensions.cs` | 5 | 5 | comparing two records in a conflict |

Seven of the ten files hold the rows they held at `925c80d5`, on the same text.
Among them are the sixty in `UDPMulticastDNSTransport.cs`, which the bench cannot
reach, and what *Where the 219 are* says of them stands.

### Fourteen of fifteen, and the one finding 93 took away

The first round of tests is for the fifteen rows of *Thirteen in new code, one
moved, one back*. Thirteen tests were written for them, and one that was already
there got one more assertion. Each mutant was then planted on its own at
`c5b4ce08`, the suite's pin since finding 93, under the Multicast project's 117
tests. Fourteen fail one to four of the new tests and nothing else. `:965`
survives.

| rows | test | what it asks |
|---|---|---|
| `MulticastDNSClient.cs:671`'s `==`, `:678` | `Known_Answers_That_Fill_A_Packet_To_The_Octet_Stay_In_It` | five known answers, sent once with room to spare, then under a limit of exactly that packet's length, and of one octet less |
| `:683`, both, and `:699` | `A_Known_Answer_Too_Large_For_Any_Packet_Goes_In_A_Packet_Of_Its_Own`, with one and with two | the question alone, then one packet for each, and no empty packet before, between or after |
| `:183`, `:1048` | `A_Query_Lists_What_It_Knows_Of_The_Name_Down_To_Half_The_Ttl` | sixty seconds on: an AAAA record of 120 is listed, and a TXT record of 100 is not |
| `MulticastDNSBrowser.cs:412`, `:415` to `:417` | `Only_The_Same_Qm_Question_Stands_In_For_The_Browsers_Own`, five cases | a truncated query, and a question that is QU or of another type, class or name, half a second before the browser's own is due |
| `:648` | `An_Srv_Record_That_Expires_Changes_The_Instance_Only_If_It_Was_In_Use`, both cases | of two SRV records, the one in use expires and the next takes over, or the other one expires and nothing changes |
| `:933` | `A_Txt_Record_That_Empties_Or_Fills_Is_Reported_As_An_Update`, both cases | a TXT record that empties, and one for an instance that had none |
| `MulticastDNSMessage.cs:319` | `Probing_And_Announcements_Have_The_Required_Wire_Shape` | a probe lists no known answers, and so sets no TC bit (§18.5) |

The §7.2 tests call the client's public `SendQueryAsync` with known answers they
build themselves, so the edges are reached directly rather than by caching 250
pointers and hoping one of them lands there. The size of a packet is read rather
than computed. What five known answers come to depends on name compression, so
the test sends them once and takes the length off that packet.

`:965` was the candidate, and it is finding 93 now. Its fix took away the row's
only input. The browser's key and `SameName` fold the way `DNSServiceName.Equals`
does, so every caller that reads `Apply`'s answer hands it a record its case
matches. The callers that hand it anything else discard the answer. The ledger
records the row as equivalent from `c5b4ce08` on, and names the callers. At
`0f595ac4` it was reachable, and finding 93's browser tracker is the test that
reached it, red there.

That leaves **214 open**. Seven were the client's, seven the browser's and one
the message's; the other seven files hold what they held.

### The responder's thirty-seven

The second round is for `MulticastDNSResponder.cs`, whose 37 rows were open at
both measurements, on the same text. Every test in the block's first measurement
was about the responder, and still none of them had called `UpdateAsync`, heard a
response before the first probe, asked from off the link, or looked at when an
answer goes out. Twenty-one cases were written, and each of the 37 mutants was
then planted on its own at `c5b4ce08`, under the Multicast project's 138 tests.
The line numbers here are the sweep's; at `c5b4ce08` those after 965 sit two lines
further down, and those after 1510 five.

**Twenty-two die.**

| rows | test | what it asks |
|---|---|---|
| `:199`, `:598`, `:599`, `:1030` | `A_Response_Heard_While_Probing_Counts_From_The_First_Probe_On` | §8.1: from the first probe on, a record of any type at the name is a conflict, and before it a record of another type is nothing |
| `:573`, both | `A_Publication_Of_Shared_Records_Only_Is_Not_Probed` | §8.1: probing is for records that are to be unique |
| `:690` | `A_Publication_Withdrawn_While_Probing_Says_No_Goodbye` | §10.1: records never announced get no goodbye |
| `:720`, `:753` | `A_Changed_Address_Is_Announced_As_Often_As_The_First_And_Without_A_Goodbye` | §8.4: an update repeats the announcing step, with the cache-flush bit |
| `:746` | `A_Shared_Record_Taken_Out_Gets_A_Goodbye_Before_The_Rest_Is_Announced` | §8.4: a shared record's old rdata gets a goodbye first |
| `:790` | `Only_A_Unicast_Query_From_The_Local_Link_Is_Answered` | §5.5: a unicast query from off the link is ignored |
| `:791` | `A_Query_With_A_Nonzero_Opcode_Or_Rcode_Is_Ignored` | §18.3, §18.11 |
| `:843`, `:868` | `Only_An_Answer_From_A_Shared_Record_Set_Waits` | §6: a unique answer goes out at once, a shared one waits 20 to 120 ms |
| `:848`'s second `!=`, `:889`'s | `A_Question_Of_Class_Any_Is_Answered_As_One_Of_Class_In` | QCLASS 255, answered and given an NSEC as class IN would be |
| `:912` | `A_Negative_Answer_Goes_Where_The_Question_Asked` | §5.4: a negative answer to a QM question is multicast |
| `:1139`, `:1145` | `A_Record_May_Be_Multicast_Again_Exactly_One_Second_Later` | §6: at one second, at least one second has elapsed, for the answer and its additional record |
| `:1353`'s `\|\|` | `Records_Too_Many_For_One_Packet_Are_Announced_In_Several` | §17: no packet larger than the MTU holds more than one record |
| `:1353`'s second and third `>` | `A_Record_Too_Large_For_A_Packet_Is_Announced_Alone` | §17: a record too large for a packet goes alone, with no empty packet beside it |

`UpdateAsync` had no test at all: five of the rows were in it, and three of them
die now. The probing tests run on the test's clock with the delay before the first
probe fixed at 100 ms, which is what gives "before the first probe" a moment to
happen in. Their third case is **finding 94**: another address for the name,
heard in that moment, costs Hermod the name, where §8.1 says "Apparently
conflicting Multicast DNS responses received *before* the first probe packet is
sent MUST be silently ignored". It is not in this round. Its tracker comes with
the finding.

**Six are equivalent**, each with its argument in the ledger. `:750` hands an
update's goodbye an empty list, for which `Split` yields no packet. `:986` differs
only where two probes' records compare equal, which the check above it has already
let go as identical. `:1164` differs where a TTL equals the legacy cap, and then
sets the override to the TTL the record has. Both of `:1377` yield an empty packet
only where `Split` was handed nothing, and no caller hands it nothing. `:1503` is
`RandomDelay`'s `Max <= Min`, Min either way.

**Nine stay open**, because the RFC does not decide them:

- `:453` and `:456` refuse a probe count or an announcement count of one. The RFC
  asks for three probes and at least two announcements, so both configurations
  are outside it.
- `:579` waits on a zero delay before the first probe. That differs only for a
  publication cancelled before that probe: the in-memory link still delivers what
  is sent with a cancelled token, and UDP's send lock refuses it.
- `:624` and `:756` wait a full announcement interval before the first
  announcement, after probing or of an update. §8.3 asks for at least two "one
  second apart", and says nothing of when the first goes out.
- `:888` lets a query for type NSEC draw a synthesized NSEC. §6.1 does not say
  what such a query should draw.
- `:1292` adds every record of a type, or every record at a name, to the
  additional records. RFC 6763 §12 says what to include, not what to leave out.
- `:1353`'s first `>` splits where `Split`'s estimate fills a packet exactly. The
  estimate counts names uncompressed, and §17 holds either way.
- `:1528`, `isDisposed = true`, lets a disposed responder be started again. That
  is .NET's contract, not the RFC's.

That leaves **186 open**: 214 less the 22 killed and the 6 equivalent. The
responder holds the nine above; `UDPMulticastDNSTransport.cs` still holds its
sixty.

### The client's twenty-nine and the browser's twenty-eight

The third round is for `MulticastDNSClient.cs` and `MulticastDNSBrowser.cs`, whose
57 rows were open at both measurements. No test had looked at the flags of what a
lookup returns, at a lookup the cache answers, or at the moment a record runs out;
none had played a browser the same record twice, or let an instance go that was never
reported. Twenty-seven cases were written, and one assertion more, and each of the 57
mutants was then planted on its own at `cdc03cc6`, under the Multicast project's 166
tests. The client's lines have not moved since the sweep; the browser's after 1035
sit four lines further down.

**Thirty-four die.**

| rows | test | what it asks |
|---|---|---|
| client `:1113` to `:1116`, `:1121` | `A_Lookup_Reports_What_A_Multicast_Answer_Is_Whatever_The_Header_Said` | §18.4 to §18.7: an answer is authoritative, whole and not recursive, whatever the header said, from the link and from the cache |
| client `:65`, `:439`, `:468`, the three of `:489`, `:493` | `Only_What_The_Cache_Cannot_Answer_Or_The_Caller_Forces_Is_Asked` | a cached record answers a lookup through either overload, and ForceUpdate asks anyway |
| client `:956` | `A_Lookup_Lists_Neither_A_Goodbye_Nor_Its_Own_Answer_Among_The_Additional_Records` | §10.1: a goodbye is no additional record, and neither is the answer |
| client `:914`'s `&&` | `A_Goodbye_For_A_Record_Never_Heard_Costs_Nothing_Else_In_Its_Packet` | §10.1: nothing else in the packet is lost |
| client `:763` | `A_Record_Is_No_Answer_From_The_Moment_Its_Ttl_Has_Run_Out` | §5.2: at the end of its TTL the interval has passed |
| client `:999`, `:1000` | `A_Record_That_Expires_On_A_Sweep_Is_Reported_Expired_Once` | reported on the sweep it expires on, and only there |
| client `:904` | `Cache_Flush_Spares_What_Arrived_Exactly_One_Second_Before` | §10.2: "received more than one second ago" |
| client `:1050` | `A_Query_Lists_What_It_Knows_Of_The_Name_Down_To_Half_The_Ttl` (+1 assertion) | §10.2: no cache-flush bit in a known answer |
| browser `:552`, `:958` | `A_Record_Heard_Again_Is_No_Update` | a repetition is no change |
| browser `:952`, `:961` | `A_New_Address_Of_A_Reported_Instance_Is_An_Update` | IPv4 and IPv6 |
| browser `:586` | `An_Address_Reaches_Its_Instance_While_Another_Is_Still_Unresolved` | an instance without a host is no obstacle |
| browser `:664`, `:678` | `An_Address_That_Expires_Changes_Only_The_Instances_On_Its_Host` | IPv4 and IPv6 |
| browser `:635` | `An_Instance_That_Was_Never_Reported_Goes_Without_A_Report` | a removal answers an addition |
| browser `:574`, `:983` | `A_Record_Heard_Again_For_An_Instance_Known_In_Full_Draws_No_Query` | nothing is missing, so nothing is asked |
| browser `:981`, `:982`, `:983` | `An_Instance_Heard_Again_Is_Asked_About_What_It_Still_Lacks` | an address, or RFC 6763 §6's TXT record |
| browser `:741` | `The_Query_At_Eighty_Percent_Is_Not_Repeated_Before_Eighty_Five` | §5.2: one query at 80 % |
| browser `:752`'s second `==`, `:760` | `An_Instance_Whose_Pointer_Was_Cleared_From_The_Cache_Goes_After_Seventy_Five_Minutes` | §10's longest TTL: it goes, with a report and without a query |

Two of them throw where the original does not: client `:914`'s `&&` reads the expiry
of a record that is not cached, and browser `:586` the host name of an instance that
has none. Neither exception gets out, since Hermod's event invoker logs a failing
handler, so what the tests see is what it cost: an address after the goodbye that is
never cached, and one that never reaches its instance.

The test for `:741` is how **finding 95** came up. It asks whether the query at 80 %
is sent again on every tick, and it is not; but no query follows at 85, 90 or 95 %
either, where §5.2 plans them, "if no answer is received". Its tracker comes with the
finding.

**Nine are equivalent**, each with its argument in the ledger. Client `:170`,
`:546`, `:905` and `:914`'s `>`, and browser `:490`, differ where the two sides are
equal, and set or compute there what the original does. Client `:628` keeps a unicast
question that expires at that moment, and the only reader of the list prunes it again
before it looks. Browser `:94`: an instance's host and port are set together, in one
place, and never unset. Browser `:570`'s second `&&` hands an instance the cached
addresses of its host, which it already has. Browser `:738`: a lifetime of zero leaves
a comparison that no remaining TTL satisfies.

**Fourteen stay open**, because the RFC does not decide them:

- client `:88` turns `IncludeLinkLocalIPv6` on by default. Whether a caller is handed
  a link-local address without its scope is Hermod's choice.
- client `:529` and `:548` differ only for a cancellation in the very instant of the
  deadline: the mutant hands `Task.Delay` a wait of zero with the cancelled token, and
  gets a cancelled task back, where the original ends the lookup without looking.
- client `:854` accepts a unicast answer at the exact end of the window kept open for
  it. §6 asks for "a recently sent query (e.g., sent within the last two seconds)",
  and leaves the end to the implementation.
- client `:1148` and browser `:1056`, `isDisposed = true`, let a disposed object be
  stopped again. That is .NET's contract, not the RFC's.
- browser `:128` is in `ToString`.
- browser `:291` decides how an instance the cache had resolved before the browser
  started is reported later. The RFC has no events.
- browser `:529` is for a goodbye delay of zero, outside §10.1's one second.
- browser `:570`'s first `&&` differs only in an exception a TXT record for an
  instance without a host throws in the browser's handler, after the record was
  applied and where nothing else would have followed. The invoker logs it.
- browser `:728` is the moment an instance whose pointer left the cache unseen goes.
  The RFC sets no such bound; the test above pins only that it goes.
- browser `:739` moves the query at 80 % by one tick where the remaining TTL is
  exactly a fifth. Both fall inside §5.2's 80-82 % for any lifetime of 50 seconds and
  more; below that the tick, not the comparison, sets the moment.
- browser `:946` and `:955` differ only for an address record whose owner is the
  instance's own name: every caller of `Apply` but `ApplyCached` filters addresses by
  the host's name first, and DNS-SD puts no address record at an instance name.

That leaves **143 open**: 186 less the 34 killed and the 9 equivalent. The client
holds five of them and the browser nine; `UDPMulticastDNSTransport.cs` still holds
its sixty, and `MulticastDNSMessage.cs` twenty-seven.

### The message's twenty-seven and the helpers' thirty-three

The fourth round is for `MulticastDNSMessage.cs` (27 rows) and the five small files
around it: `MulticastDNS.cs` (8), `MulticastDNSTypeBitmap.cs` (7),
`InMemoryMulticastDNSNetwork.cs` (7), `HybridDNSClient.cs` (6) and
`MulticastDNSRecordExtensions.cs` (5). Most of the message's rows are its reader's.
Everywhere else the reader is reached through a querier or a responder, and both drop
a packet they cannot read, whether the reader refused it or said it had read it and
handed over nothing; so here it is asked directly, in a test class of its own.
Thirty-three cases were written, and two assertions more, and each of the 60 mutants
was then planted on its own at `3050ab75`, under the Multicast project's 200 tests.
`MulticastDNS.cs`'s lines after 196 sit one line further down; the others have not
moved.

**Thirty-three die.**

| rows | test | what it asks |
|---|---|---|
| message `:390`, `:425`, `:431`, `:468`, `:471`, `:522`, `:528`, `:539`, `:709`, `:712`, `:740`, `:748` | `A_Packet_That_Cannot_Be_Walked_Is_Refused` (10) | RFC 1035 §3.1, §4.1, §4.1.4: a packet the layout cannot walk is no message |
| message `:387` | `A_Header_Alone_Is_A_Message` | RFC 1035 §4.1: any section may be empty |
| message `:480`, `:482` | `The_Header_Bits_Are_Read_Where_They_Are` (2) | RFC 1035 §4.1.1 |
| message `:88` | `A_Question_Is_Answered_By_Records_Of_Its_Name_Type_And_Class` (4) | RFC 1035 §3.2.3, §3.2.5 |
| message `:733` | `Compressed_Names_In_A_Response_Are_Decoded` | §18.14: compressed names MUST be decoded, in PTR rdata too |
| message `:114`, `:351` | `Probing_And_Announcements_Have_The_Required_Wire_Shape` (+2 assertions) | §10.2: no cache-flush bit in a probe; §18.5: no TC bit in a response |
| `MulticastDNS.cs` both of `:200`, `:201` to `:205` | `Only_Names_Of_Local_Significance_Go_To_Multicast_Dns` (8) | §3, §12 |
| hybrid `:122`, `:140` | `A_Hybrid_Lookup_Leaves_A_Cached_Name_To_The_Cache` (2) | the cache answers through either overload |
| bitmap `:65`'s `==` | `The_Synthesized_Nsec_Bitmap_Ends_With_Its_Last_Type` | RFC 4034 §4.1.2: no trailing zero octets |
| extensions `:152` | `A_Rival_Probe_With_Our_Records_And_One_More_Takes_The_Name` | §8.2.1: the list with records remaining wins |
| extensions `:42` | `The_Tie_Break_Compares_The_Rdata_Uncompressed` | §8.2.1: "raw uncompressed rdata" |
| extensions `:86`, `:87` | `A_Unique_Record_Taken_Out_With_Its_Whole_Set_Gets_A_Goodbye` (2) | §10.1: another type at the name, or the type at another name, is not the same RRSet |

Three of the reader's mutants, `:712`, `:740` and `:748`, say a name was walked
without moving past it. The reader then takes the name's first four octets for a type
and a class, and finds the rest of the packet to be a message.

The test for `:42` had to be written twice. The first named `zz.local.` and survived
the mutant: Hermod compresses a name only where the whole of it was written before,
never a suffix of it. The test now has a CNAME record at `www.contested.local.` name
`contested.local.`, a suffix of the record's own name, which is where the mutant
compresses.

The test first written for `:88` went through the client, and it is how **finding
96** came up. The client does not ask `MulticastDNSQuestion.Matches` at all, and its
own match let an address of class CH answer a lookup of class IN, from the link and
from the cache; a browser makes an instance of a service announced in class CH as well.
`:88` is killed on the method itself, and the tracker comes with the finding.

**Six are equivalent**, each with its argument in the ledger. Message `:412` makes
writable a stream nobody writes to. Message `:615` compresses each question against a
dictionary of its own, where a name never finds itself. Bitmap `:65`'s `>` would read
before the window only in a window without a set bit, and there is none. Bitmap `:97`
and `:110` read two last octets and a ninth bit that add no type either way, and
extensions `:67` returns an empty RDATA as the empty memory the original returns.

**Twenty-one stay open**, because the RFC does not decide them:

- message `:628` compresses every record within itself. §18.14 recommends that for the
  names of records and for the rdata of the types it lists; it forbids it for the rdata
  of other types, and none of the records published here carries a name there.
- message `:671` and `:674` are in `ToString`.
- message `:726` and `:729` say a pointer at the very end of the packet was walked. The
  next test refuses the same packet, since neither a question's type and class nor a
  record's fixed fields fit after it; only the error message differs.
- message `:745` refuses a name of 128 labels as well as one of 129. Both are longer
  than RFC 1035 §2.3.4's 255 octets, and whether such a name costs its packet or only
  its question, the RFC does not say.
- `MulticastDNS.cs` `:196` is for a null or blank string, which names nothing.
- bitmap `:105`, all three, read a bitmap whose block length is zero or above 32, or
  runs past the RDATA. §6.1 lets a querier ignore such an NSEC record; what one that
  does not reads from it, the RFC does not say.
- hybrid `:161` and `:180`, `isDisposed = true`, and `:166` and `:185`, which inner
  clients a dispose disposes, are .NET's contract.
- the seven of `InMemoryMulticastDNSNetwork.cs` are the in-memory link the tests run on.
  Whether a host hears its own multicast is a socket option, not a rule of the RFC, and
  starting, stopping and disposing the link is .NET's contract.

That leaves **104 open**: 143 less the 33 killed and the 6 equivalent.
`UDPMulticastDNSTransport.cs` holds sixty of them. Of the rest the responder and the
browser hold nine each, the in-memory link seven, the message six, the client five, the
hybrid client four, the bitmap three, and `MulticastDNS.cs` one.

### The transport's sixty

The fifth round is for `UDPMulticastDNSTransport.cs`, the sixty rows that *Where the
219 are* left to a file the bench could not reach. Every other multicast test runs
over `InMemoryMulticastDNSNetwork`, which hands the responder and the client each
datagram with the interface, the destination and §11's verdict already attached. The
transport is where a socket produces them, so its tests are a class of their own,
`MulticastSocketConformanceTests`, over the host's own sockets. Each test takes a port
of its own, away from 5353, so that the host's own responder stays out of it, and
sends from a plain socket wherever it can, so that what is sent does not depend on the
code under test. The tests need an interface that is up and can multicast, which puts
them in the `Multicast` category: outside CI's offline gate, run by the nightly's
multicast step and on a developer's machine. The multicast block's judge is the
Multicast project with only `KnownIssue` left out, so a sweep on a machine with such an
interface runs them as well.

Fourteen cases were written, and each of the 60 mutants was then planted on its own at
`a12603df` under them. The in-memory tests never build the transport, and the sweep had
all sixty survive those. The host had three interfaces that are up and multicast, each
with an IPv4 address and an IPv6 link-local address, and a loopback interface that
multicasts too, as Windows' does. None of the lines has moved since `0f595ac4`.

**Thirty-five die.**

| rows | test | what it asks |
|---|---|---|
| `:136`, `:199`, `:215`, `:545`'s `&&`, `:548`, `:549`, `:665` | all fourteen | the transport starts at all: each of these throws in `StartAsync` |
| `:467`, `:539` | all fourteen | it hears what reaches it: `:467` drops every datagram, `:539` takes the interfaces that are down |
| `:40`, `:45`, `:258`, `:287`, `:545`'s `==`, `:563`, `:566` | `A_Multicast_To_The_Group_Is_Heard_On_Every_Interface_That_Is_Up` (2) | §3: queries go to 224.0.0.251 and FF02::FB, and a transport at its defaults hears both on every interface that is up |
| `:66`, `:218`, `:262`, `:399` | `Two_Transports_On_One_Port_Each_Hear_What_The_Other_Multicasts` (2) | §15.1: SO_REUSEADDR, so that every implementation on a host binds the port; §15: what one multicasts, the other hears |
| `:304`, `:421`'s `&&` (both) | `A_Transport_Of_One_Address_Family_Is_Heard_Over_That_Family_Alone` (2) | §20: an IPv4-only host and an IPv6-only host |
| `:609` | the group test's third assertion | §11: a datagram to the group is on the link "regardless of source IP address" |
| `:614`, `:635`, `:643`'s `>=`, `:646`, `:647`, `:650`, `:651` | `A_Unicast_From_The_Receiving_Interfaces_Subnet_Is_On_The_Local_Link` (5) | §11: (I & M) == (P & M), and the first n bits of an IPv6 prefix |
| `:400`, `:401`, `:402`, each `!=` | `A_Response_Goes_Out_On_The_Interface_The_Query_Came_In_On_Alone` | §14 and §6.2: an address goes out only on the interface it is valid on |
| `:384` | `A_Legacy_Query_Is_Answered_By_Unicast_To_Its_Source` | §6.7 |

`:66` turns multicast loopback off. Windows reads that option on the receiving side, so
the planted transport stopped hearing the plain socket's multicasts as well; Linux
reads it on the sending side, where the test with two transports is the one that sees
it. The §11 cases on the loopback interface are the ones that reach the prefix
arithmetic: 127.1.0.1 differs from 127.0.0.1 in the octet after the prefix, which is
where `:646` reads one octet too many, and `::1` is a prefix of all 128 bits, where
`:643`'s `>=` refuses it and `:646` and `:650` read past the address. Linux's loopback
interface does not multicast, so these cases are skipped there.

Two predictions were wrong, both about precedence. `:548` and `:549` were meant for the
test that names one interface, and neither gets that far: in
`wanted is not null && !wanted.Contains(Name) && !wanted.Contains(Id)` either `&&` made
`||` leaves a `Contains` on a null set unguarded when no names are given, so the
transport throws as it starts. The named-interface test stays, for §14's own sake, and
closes nothing alone. `:400` and `:401`'s `||` made `&&` were meant for the
response test, and are equivalent: `&&` binds before the `||` around it.

**Twelve are equivalent**, each with its argument in the ledger. `:222` and `:266` turn
the packet information off, and `Socket.ReceiveMessageFromAsync` turns it on itself
before it receives: the planted transport still reported each multicast's interface and
destination, and both come from there. `:271` (both) and `:421`'s `>=` count IPv6
addresses where an IPv6 index exists only if there are some. `:400`'s `&&` is
`(Index == X && IPv4Index == X) || IPv6Index == X`, which is the original, since Index
is IPv4Index where there is one and IPv6Index where not. `:401`'s `&&` differs only for
an interface whose IPv4 and IPv6 indexes differ, and the operating systems .NET runs on
give an interface one index. `:580` and `:583` ask for the index of a family the
interface has no address of, which is that same index and goes unused. `:643`'s `&&` and
`<=`, and `:644`, are for prefix lengths no interface reports.

**Thirteen stay open:**

- `:60`, `:72` and `:206` decide which interfaces and addresses a transport takes by
  default: the loopback interface, the IPv6 link-local addresses, any IPv6 address at
  all in `LocalAddresses`. As with the client's `:88`, that is Hermod's choice; §6.2
  binds what a response carries, and the responder carries what it was given.
- `:246` writes a warning to the log.
- `:259` makes the IPv6 socket dual-mode beside the IPv4 one. Which of the two receives
  an IPv4 datagram is the operating system's choice, and here the IPv4 socket, bound
  first, received every one.
- `:574` (all three) and `:612` differ only for an interface that carries one address
  family: the first three skip such an interface, and `:612` looks for an IPv4 source's
  interface among the IPv6 indexes. Every interface of this host carries both. On a
  host with an IPv4-only interface, a container without IPv6 for one, the tests above
  decide them.
- `:625`, `:636` and `:648` are §11 for a source that is not on the link: `:625` sends a
  datagram to the group through the subnet check, which an on-link source passes, and
  `:636` and `:648` say yes to a source of the other family or outside the prefix. A
  single host sends only from its own addresses, and Windows sends each only from the
  interface it belongs to: a socket bound to one interface's address and told to
  multicast on another sent from its own. So every source is on the link, and these
  three need a second host.
- `:703`, `isDisposed = true`, is .NET's contract.

**And finding 97.** `:72` and `:206` decide what `LocalAddresses` lists, and inside
Hermod one place reads the list: the client's check whether a multicast query it hears
is its own, so that §7.3 does not let it stand in for the next. Over IPv6 a host's own
query comes back from the interface's link-local address, which the list leaves out by
default, and a browser on the host's sockets sent every second query of its series.
The tracker, `A_Browser_Does_Not_Take_Its_Own_Query_For_Another_Hosts`, is in the same
class and red at `a12603df`, with two queries where four were due. With
`IncludeLinkLocalIPv6` set, which is what `:72`'s mutant makes the default, it passes.

That leaves **57 open**: 104 less the 35 killed and the 12 equivalent.
`UDPMulticastDNSTransport.cs` holds thirteen of them. Of the rest the responder and the
browser hold nine each, the in-memory link seven, the message six, the client five, the
hybrid client four, the bitmap three, and `MulticastDNS.cs` one.

### Three from a second host

`:625`, `:636` and `:648` stayed open for want of a second host. On Windows there is
one: the WSL virtual machine, behind a virtual switch of its own, whose root can write
any source address into a packet through a raw socket. Two tests in the same class,
in the `WSL` category as well, have it send to the transport from 198.51.100.7, an
address on no subnet of any interface, and from its own address the same way, as the
positive control:

- `A_Unicast_From_Off_The_Link_Is_Not_On_The_Local_Link`: §11 checks a unicast's source
  against the subnets of the interface that received it. The VM's own address passes,
  198.51.100.7 does not. `:636` says yes to it for the IPv6 prefix of that interface,
  and `:648` at the first octet that differs.
- `A_Multicast_From_Off_The_Link_Is_On_The_Local_Link`: a datagram to 224.0.0.251 is on
  the link "regardless of source IP address". `:625` sends it through the subnet check,
  which 198.51.100.7 fails.

Each of the three was planted on its own at `d906af2d`, under the class's seventeen
cases, and each failed one of the two new ones. Where WSL shares the host's interfaces
(mirrored networking), or is not there, or on Linux, the two say so and are skipped.

That leaves **54 open**. `UDPMulticastDNSTransport.cs` holds ten: the defaults, the log
line, dual mode, the interfaces of one address family, and disposal.

### What the first measurement's chapter now is

*The result: multicast*, below, is the measurement at `925c80d5`, and its line
numbers are that revision's. Its account of the replay, the occurrences and the
defaults still stands. Its *Where the 219 are* is replaced by this chapter's,
and what its *What is now stale* asked for is done.


## The result: the stream clients after #219

Finding 92's fix left one close without the stream lock: the reader's, when a
read fails. It checked the connection's number and then closed whatever the
field held, and a reconnect between the two steps had it close the new
connection (FINDINGS.md, finding 92, *What that does not change*).
Vanaheimr/Hermod#219 closes that window. Each client keeps the connection it
last opened as one record, written under the lock once the connection is made:
its number and its TcpClient, and on DoT its TLS stream. `StreamOf` and
`CloseConnectionOf` ask the record where they used to ask the counter and the
field. Only `DNSTCPClient.cs` and `DNSTLSClient.cs` changed. The slice was swept
a third time at **`0f595ac4`**, the suite's pin, with the same judge and the same
two passes. The second measurement's files moved to `results/streams-4edc4c98/`
unchanged, and its ledger stays in the history of `make_closed_folder.py`.

| | `4edc4c98` | `0f595ac4` |
|---|---:|---:|
| mutants | 161 | 168 |
| not viable (would not compile) | 39 | 40 |
| killed by Client, pass 1 | 53 | 52 |
| killed by another project | 3 | 3 |
| survived everywhere | 66 | 73 |
| real gaps | 22 | 26 |
| equivalent | 13 | 17 |
| open | **9** | **9** |

The 168 are the 161 less the six mutants of the guards #219 rewrote in
`StreamOf` and `CloseConnectionOf`, and thirteen in what it wrote: four in each client's `StreamOf`, two in each
`CloseConnectionOf`, and one in the DoT client's record, `tcpClient is TcpClient
made && tlsStream is SslStream session`, which does not compile with `||`
because neither variable is then assigned. Every `!=` of the new guards fails
between 4 and 26 of the Client project's 239 tests, and every `||` made `&&`
survives. The 73 are 26 real gaps, 43 `ConfigureAwait(false)` that no test host
can see, and 4 `#region` lines. The 3 that another project killed are the DoT
client's padding again, `DNSTLSClient.cs:822` twice and `:829`, in
SecureTransports.

**Three of the second measurement's kills were not kills.** At `4edc4c98` pass 1
reported `DNSTLSClient.cs:439`, `:534` and `:543` killed, "1 of 239 failed" each.
The first is the `false` in the name of a `#region`, which the compiler never
reads. The other two hand `ConfigureAwait` a `true` in place of a `false`, which
no test host can see. At `0f595ac4` they are lines 450, 545 and 554, and pass 1
had all three survive. Planted by hand, 545 and 554 each passed all 239 tests
in three runs. So the 53 of that measurement were 50 and its 66 survivors 69,
and the three were never gaps. Its pass 2 had two such kills in Multicast
(below). These three were in the judge itself.

**The crash came back.** `DNSTCPClient.cs:287` is the guard that sends a query
for several types through `OneQuestionPerQuery`, `Count > 1`. With `>=` a query
for one type goes there too, and asks itself again. As at `4edc4c98`, pass 1
came back without a verdict, and planted by hand the Client project's host died
of a stack overflow in
`The_Answer_Sent_First_Is_Not_Held_Behind_The_Ones_Asked_Before_It`. The row in
`streams-pass1.tsv` says KILLED, and `.before-verdict-fix` keeps the original.

### Seventeen equivalents

Thirteen are the second measurement's, each on the line it moved to and for the
same reason (*Thirteen equivalents*, below). The four new ones are the guard of
`StreamOf`, `Connection != Volatile.Read(ref connection) || current is null ||
current.Number != Connection`, with either `||` made `&&`, at
`DNSTCPClient.cs:621` and `DNSTLSClient.cs:898`.

- `A && B || C` hands a query its connection's stream after the counter has
  moved past that connection, as long as it is still the one recorded: between
  a reconnect's count and its record, or after a connect that failed. A connect
  is counted only when the field holds no TcpClient or one that is not
  connected. `ReconnectAsync` starts by closing what the field holds, and the
  field is emptied only by a close of the TcpClient in it. A close under the
  stream lock is over before the count, which needs the lock. The reader's
  close runs without it, but holding the read turn, and `StreamOf` is called
  only under that turn. So the recorded connection's TcpClient is closed or not
  connected, and the mutant returns null as the original does.
- `A || B && C` hands a query of the current number whatever connection is
  recorded, even another number's. A query registers on a number only after
  that number's connect has recorded it, so while a number is current the
  record is not another's.
- Both throw where the original returns null: when the number is current and
  nothing is recorded. Nothing reads with such a number. A DoT query whose
  connect failed returns before it registers, and a TCP query's `GetStream()`
  throws first, on a TcpClient that is disposed or null.

The two rows these replace, `StreamOf`'s guard at `DNSTCPClient.cs:587` and
`DNSTLSClient.cs:876`, were open at `4edc4c98`. They let an older connection's
query read from the TcpClient in the field, which could be a newer connection's.
The record leaves that query its own connection's TcpClient, which is closed or
not connected by then, so what those rows needed a race for no longer makes a
difference.

### Nine left open

Eight can be reached only through a race.

- `DNSStreamPipeline.cs:234` `==`→`!=` and `:236` `&&`→`||`, which queries `End`
  ends and whether that drains the pipeline, as before. #219 changed what the
  reader's close closes, not when its `End` follows: a query that takes the
  stream lock between the two still connects anew and registers before the
  `End`.
- `DNSTCPClient.cs:435` and `DNSTLSClient.cs:600` `&&`→`||`, the guard on asking
  again after a write fails, as before.
- `DNSTCPClient.cs:653` and `DNSTLSClient.cs:927` `||`→`&&`, new: the guard of
  `CloseConnectionOf`, `current is null || current.Number != Connection`. With
  `&&` the close no longer asks whose connection is recorded. It closes the
  recorded one whatever its number, which is the close #219 removed, and throws
  where nothing is recorded. The keepalive policy closes under the stream lock,
  and only the connection it was told of last, once an answer has been read on
  it. That connection is the one recorded. The reader hands in the number it was reading, which was
  recorded when its connection was made. Another number is recorded only if a
  newer connection is made between the read's failure and the reader's close.
  That is finding 92's window, and wider: before #219 a reader overtaken before
  its check closed nothing, and the mutant closes the newer connection from the
  read's failure on.
- `DNSKeepalivePolicy.cs:210` `||`→`&&` and `:329` `true`→`false`, for the
  reasons given below. The policy did not change.

One is open because the RFCs are: `DNSStreamPipeline.cs:412`, the framed
message shorter than the 12-octet header (*Seven left open*, below).

### What the second measurement's chapter now is

*The result: both slices again, after findings 90 to 92*, below, is the second
measurement at `4edc4c98`, and its line numbers are that revision's. What its
section on the stream clients says about the tests is still true, apart from
the three kills above. Its *Nine left open* is replaced by this chapter's.


## The result: both slices again, after findings 90 to 92

Findings 90 to 92 were fixed after both slices had been measured.
Vanaheimr/Hermod#209 taught `SVCParameterPresentation.Read` to refuse a key
written twice and a ServiceMode record that is not self-consistent. #210 changed
one branch of `DNSStreamPipeline.ReadOneAsync`, and #211 rewrote
`DNSKeepalivePolicy` to speak for one connection and moved the TIMEOUT 0 drain
out of both clients into it. Both slices were swept again at **`4edc4c98`**,
whose tree is the one Hermod's master has as `f11dad26`, the suite's pin: the
same files, the same judges and the same two passes, in a worktree of its own.

The first measurement's files moved to `results/svcparam-cbdd1bb1/` and
`results/streams-cbdd1bb1/` unchanged, and the ledgers that closed its gaps stay
in the history of `make_closed_folder.py`. As with DNSSEC, nothing was carried
over by number. A gap that a test closed is killed by that test in the new pass
1 and never reaches the classification, and every entry in the new ledgers was
written for a row of the new one.

### The SvcParam presentation

| | `cbdd1bb1` | `4edc4c98` |
|---|---:|---:|
| mutants | 124 | 131 |
| not viable (would not compile) | 15 | 17 |
| killed by ResourceRecords, pass 1 | 72 | 95 |
| no verdict in pass 1 | 3 | 3 |
| killed by another project | 0 | 0 |
| survived everywhere | 34 | 16 |
| real gaps | 30 | 12 |
| killed by the new tests, on replay | 20 | 2 |
| equivalent | 9 | 9 |
| open | **1** | **1** |

The 16 are 12 real gaps and the same 4 that are not code. The 20 that the first
round's tests killed died again in pass 1. So did the three mutants of the
self-consistency check #209 added, on `mandatory`'s listed keys and on
`no-default-alpn` without `alpn`. Its check of a key written twice is a
`HashSet.Add`, which gives the operators nothing to change. Nine of the twelve gaps are the nine
equivalents of the first measurement, each on the line it moved to and for the
same reason. One is the port's leading zeros, open for the reason it was open
before (*One left open, because the RFC leaves it open*, below). The three
without a verdict are the same three as before, in the reader's main loop.
Planted by hand, `SvcParamTestVectorTests` on its own was still running after
600 s with each of them.

The other two are one line, twice: the `ServiceMode: priority > 0` that SVCB and
HTTPS hand the reader. §2.4.3 holds "a ServiceMode RR" to self-consistency.
§2.4.2 says that in AliasMode "recipients MUST ignore any SvcParams that are
present", and lets a zone-file parser warn about them rather than refuse them.
Every test of finding 90 asked a record of priority 1. With `>=` a record of
priority 0 is held to ServiceMode's rules as well, and no test noticed.

`In_AliasMode_SvcParams_Need_Not_Be_Self_Consistent_But_A_Key_Is_Still_Written_Once`,
in `SvcParamFailureVectorTests`, reads three AliasMode records. Figure 14's
`mandatory=key123` and a lone `no-default-alpn` must be read. Figure 11's key
written twice must not, because §2.1's "keys MUST NOT be repeated" is about the
presentation format and knows no mode. Planted by hand on either line, the
mutant fails that type's case and nothing else of the project's 562. The replay
kills it on both lines.

### The stream clients

| | `cbdd1bb1` | `4edc4c98` |
|---|---:|---:|
| mutants | 163 | 161 |
| not viable (would not compile) | 39 | 39 |
| killed by Client, pass 1 | 22 | 53 |
| killed by another project | 8 | 3 |
| survived everywhere | 94 | 66 |
| real gaps | 47 | 22 |
| killed by the new tests, on replay | 26 | — |
| equivalent | 14 | 13 |
| open | **7** | **9** |

The 66 are 22 real gaps, 41 `ConfigureAwait(false)` that no test host can see,
and 3 `#region` lines. The 3 that another project killed are the TLS client's
padding, in SecureTransports, as at `cbdd1bb1`. The other five that SecureTransports
killed then were on lines #211 replaced.

The 26 that the first round's tests killed died again in pass 1. 21 are on lines
that only moved. The other 5 were on lines #211 replaced: the clients' own
`closeWhenDrained` flag, set and cleared on both, and the URL constructor's
policy. Their successors are the connection `DNSKeepalivePolicy` marks, at lines
183 and 222, and the three constructors that now hand it `CloseConnectionOf`,
and pass 1 killed every mutant there. #210 changed one enum member,
`Ending.Failed` to `Ending.Broken`, which no operator of the sweep touches. The
trackers of finding 91 are what watch it.

**Two of pass 2's kills were not kills.** `DNSTCPClient.cs:300` and
`DNSStreamPipeline.cs:282` were reported killed by Multicast, "1 of 97 failed"
each. Multicast constructs neither stream client. Planted by hand on a quiet
machine, each fails nothing of Multicast's 97 in three runs of three, and nothing
of ResourceRecords', the one project pass 2 never reached for them because it
stops at the first kill. Both are survivors, and both are equivalents of the
first measurement on their new lines. This is `UDPMulticastDNSTransport.cs:566`
again (*A replay, because the judge changed*, below), from the other side: a
flake in the Multicast project reads as a kill of whatever is planted at the
time.

`DNSTCPClient.cs:267` is the first measurement's crash again: `Count > 1` with
`>=` in the guard that sends a query for several types through
`OneQuestionPerQuery`. This time pass 1 did not file it as a survivor. The host
died before it printed a summary, and the row came back without a verdict. Planted by
hand, the Client project's host dies of a stack overflow in
`The_Answer_Sent_First_Is_Not_Held_Behind_The_Ones_Asked_Before_It`, after two of
239 tests. The row in `streams-pass1.tsv` says KILLED, and its pass-2 row is
gone. The two flakes' pass-2 rows say SURVIVED-EVERYWHERE, with what pass 2 had
said in their last column. Both files keep their originals as
`.before-verdict-fix`.

### Thirteen equivalents

Twelve are the first measurement's, each on the line it moved to and for the
same reason: four `ForceUpdate` defaults, two empty option lists, two
`UseCompression` flags, the idleness default, and three conditions the pipeline
decides twice. The idleness default is now `DNSKeepalivePolicy.cs:140`, and the
three constructors that build the policy still pass their own test.

The thirteenth is `DNSStreamPipeline.cs:184`, the start of a busy period, and its
argument had to be written again. It used to rest on the drain being waited on
only after the answer that carried TIMEOUT 0 was withdrawn. Since #211 the drain
is waited on by the next query that finds its connection marked. If nothing is
outstanding then, the original's signal is complete too. If something is, it was
outstanding beside the answer that carried the 0, and the period has had two
registrations by then. The result is the same.

And one equivalent of the first measurement is no longer one. `disposed = true`
in `DNSKeepalivePolicy.Dispose` made `Dispose` idempotent and nothing else.
#211 has `ApplyAsync` and `Connected` read the flag, and the row is open now
(below).

### Nine left open

Eight can be reached only through a race.

- `DNSStreamPipeline.cs:234` `==`→`!=` and `:236` `&&`→`||`, which queries `End`
  ends and whether that drains the pipeline. They matter only when `End` ends one
  connection while another one has queries outstanding. Finding 92's window is
  closed: the keepalive policy closes a connection only under the stream lock,
  and only the one its answer came on. What is left is the reader's own failure.
  It closes its connection and then ends its queries, and a query that takes the
  stream lock between the two connects anew and registers before the `End`.
- `DNSTCPClient.cs:403` and `DNSTLSClient.cs:581` `&&`→`||`, the guard on asking
  again after a write fails, as before. They differ from the original when the
  client is disposed in the middle of the first write, or when the second write
  fails too.
- `DNSTCPClient.cs:587` `||`→`&&` and `DNSTLSClient.cs:876` `&&`→`||`, the check
  that a stream still belongs to the connection asking for it. They differ only
  while a query of an older connection is still reading and a newer connection
  is up, which is the same window as the first two.
- `DNSKeepalivePolicy.cs:210` `||`→`&&`, new. An answer read on a connection that
  is no longer the client's, or after the client was disposed, must say nothing
  about keepalive. The mutant lets either through when the other is false. An
  answer reaches `ApplyAsync` after it was withdrawn, so its connection can go
  idle, be closed by the timer and be replaced by the next query in between.
  What the mutant then changes is the timeout the client reports and which
  deadline is armed, and the close it may ask for checks the connection again
  under the lock.
- `DNSKeepalivePolicy.cs:329` `true`→`false`, new: the flag that `Dispose` sets.
  Without it a second `Dispose` changes and disposes the timer again, which a
  disposed `Timer` takes without complaint, and so does `Connected`'s change of
  it. What remains is `ApplyAsync`, for an answer read before the client's own
  close of the connection and handed over after `keepalive.Dispose()`. The
  mutant lets it set the timeout of a client that is gone. Nothing in that
  window happens in an order a test can ask for.

One is open because the RFCs are, and for the reason it was open before.
`DNSStreamPipeline.cs:412` skips a framed message shorter than the 12-octet
header, and with `<=` one of exactly 12 octets is skipped too (*Seven left open*,
below).

### What the first measurement's chapter now is

*The result: the stream clients, measured* and *The result: the SvcParam
presentation, measured again*, below, are the first measurement at `cbdd1bb1`.
Their line numbers are that revision's, and their files are in the two
directories named above. What they say about the tests is still true. What they
say about the open rows is replaced by this chapter.


## The result: the stream clients, measured

Finding 87 was fixed after its block had been measured. The `client` block was
swept at `cc8323d5`, and Vanaheimr/Hermod#192 then gave both stream clients a
pipeline: `DNSStreamPipeline.cs`, 461 lines that keep the queries outstanding on
a connection and hand each answer to the query it belongs to, and new query paths
in `DNSTCPClient.cs` and `DNSTLSClient.cs` that hold the stream lock only to
connect and to write. `DNSKeepalivePolicy.cs` learned to ask whether anything is
still outstanding before it closes an idle connection. `streams` is those four
files, judged by the Client project and measured at **`cbdd1bb1`** in a worktree
of its own, like the `svcparam` slice. The `client` ledger stays keyed to
`cc8323d5`, and the rows it still held open in these four files are closed there
by what this slice measured (*What moved in the client ledger*, below).

This chapter is the slice's first measurement. Its files are in
`results/streams-cbdd1bb1/`, its line numbers are `cbdd1bb1`'s, and what it left
open was measured again after findings 91 and 92 (*The result: both slices
again*, above).

| | |
|---|---:|
| mutants | 163 |
| not viable (would not compile) | 39 |
| killed by Client, pass 1 | 22 |
| killed by another project | 8 |
| survived everywhere | 94 |
| real gaps | **47** |
| killed by the new tests, on replay | 26 |
| equivalent | 14 |
| open | **7** |

The 94 are 47 real gaps, 43 `ConfigureAwait(false)` that no test host can see,
and 4 `#region` lines. Of the 8 that another project killed, every one died in
SecureTransports, whose KeepaliveTests and DoT tests drive the same two clients.

### Two crashes that pass 1 filed as survivors

Two of pass 1's survivors were not survivors. `DNSTCPClient.cs:272` and
`DNSTLSClient.cs:469` are the same line in the two clients:
`if (resourceRecordTypes.Count > 1)` sends a query for more than one type through
`OneQuestionPerQuery`, which asks once per type by calling `Query` again. With
`>=` in its place a query for one type does the same, and `Query` calls itself
until the stack runs out. The test host died after 41 of the Client project's
215 tests, and pass 1 recorded "0 of 41 failed" and filed SURVIVED. Pass 2 has
always called a test count that moved a kill, and here it said so for the TLS
line, in SecureTransports. For the TCP line the Server project's host died before
it printed any summary at all, which pass 2 records as no verdict.

`sweep_folder.py` now judges the way pass 2 does: a total that moved is a run
that did not finish. The two rows in that measurement's `streams-pass1.tsv` are judged again from the
counts they already carried, and say KILLED. Their pass-2 rows are gone, because
pass 2 sees only what pass 1 left alive. The originals are kept beside them as
`.before-verdict-fix`. The TCP line was also planted by hand: the Client project's
host died in `A_Reused_Connection_Still_Carries_One_Cookie_Per_Query`, its first
test that asks a TCP query, after 41 of 215.

### What the Client project did not ask

The tests the stream clients had were written for a client that waited for each
answer. They ask one query at a time, against servers that answer each query
before they read the next one and treat every connection alike. The survivors are
where the pipeline does things those servers can never see happen.

`StreamScriptServer` is the server the new tests needed. It reads a query the
moment it arrives, on every connection, tells its connections apart, and leaves
every move to the test: answer, hold, cut the answer off half way, close, reset.

- **`ConnectionTeardownTests`**, RFC 7766 §6.2.4. Close or reset a connection
  between queries, and the next query is asked again on a new one. A server that
  ends every connection it is given gets the query and one retry, and the caller
  gets a failure rather than a client that opens connections until the deadline.
  RFC 7858 §7 says why the bound matters. The two halves of the retry condition,
  "broken" and "first attempt", had nothing that told them apart; now all eight
  mutants of them die here.
- **`PipelinedKeepaliveTests`**, RFC 7828 §3.2.2 with an answer still
  outstanding. Nothing more goes out on the connection that said TIMEOUT 0, the
  outstanding answer is waited for on it rather than asked again elsewhere, and
  the close is done once. A DoT client built from a URL keeps an idle timeout the
  same as one built from an address: the two constructors build their keepalive
  policies separately.
- **`AnswerHandoverTests`**, RFC 7766 §7. Three queries pipelined, the third
  answered first, and it returns while the other two are still held. A reader that
  handed over an answer and then made its owner wait for the turn to read would
  process responses in the order the requests were sent after all.
- **`ClientLifecycleTests`** gained two. A disposed client refuses the next query
  with `ObjectDisposedException` and sends nothing. And a client whose first
  connection was refused connects for the next query (*A refused connection*,
  below).

### Three replays

The first replay planted the 102 rows pass 1 had left alive under the tests as
they were first written, and 23 of the 33 real gaps that are not equivalent
died. Two of its verdicts were not what the tests had been written for. The
reset test never reached the write it was about, and a TCP mutant died in a test
about TIMEOUT 0 by timing alone. Both were followed up, the second with a test of
its own, and a second replay planted the 33 again: 25 died. What it said about
the reset test was not yet right either (*A reset that was a close, and then
late*, below), and a third replay planted the 33 once more under the tests as
they stand. That one is the record, `results/streams-cbdd1bb1/streams-replay.tsv`.
The two before it are kept beside it as `streams-replay.round1.tsv` and
`.round2.tsv`. Of the
33, 26 died in the third replay: the 23 of the first, the reconnect after a
refused connect over DoT at `DNSTLSClient.cs:558`, and the write's retry at
`DNSTCPClient.cs:406` and `DNSTLSClient.cs:587`.

### A reset that was a close, and then late

The reset test was written for the write. A reset that reaches the client while
nothing is outstanding is met by nobody, so the next query's write is what has
to fail and be asked again: the `catch (IOException) when (!disposed && attempt
== 1)` around the write, at `DNSTCPClient.cs:406` and `DNSTLSClient.cs:587`. Its
`attempt != 1` mutant survived the first replay on both lines.

The server did not reset. `StreamScriptServer.Reset()` set a linger of zero and
called `TcpClient.Close()`, and `TcpClient.Close()` shuts the socket down before
it closes it. The shutdown sends a FIN, and the client takes that for an orderly
close: a read returns 0, and a write goes through. Only the RST the server sends
back for that write makes the next one fail. Two bare sockets on the same
machine show it, read for read and write for write. With `Socket.Close(0)`
instead, a RST and nothing before it, the first read and the first write both
throw, forty times in forty. So the test had been asking the same thing as the
close test next to it, and the write's catch was never reached.

`Reset()` closes the socket now, and the second replay killed the TCP mutant.
The TLS mutant survived it, and a run of the whole project with the TCP mutant
planted by hand let that one through as well. The reset was still the server's
to send, from its query handler, after its answer. Over DoT that came after the
client's next write: traced, the write went through and the read after it broke,
in three runs of three. Over TCP it did under the load of a full run. Why the
handler is that late was not chased, because the test no longer depends on it.
And a reset sent early is no better. On Windows a RST that reaches a connection
before the client has read what arrived on it discards what arrived, twenty
times in twenty on two bare sockets, and the answer to the first query would go
with it.

The test sends the reset itself now, once the first query has returned, and
waits 250 ms before the second. Planted by hand, both mutants die in eight runs
of eight against the class, and in two runs of two against the whole project,
and the third replay kills both.

### A refused connection, and an equivalence that was never one

The `client` ledger recorded `!IsConnected || tcpClient is null` as equivalent
(`DNSTLSClient 455` and `DNSTCPClient 276` at `cc8323d5`). The argument was that
with `&&`, a client that is disconnected but still holds its `TcpClient` writes
into it, the write throws, and a `catch (IOException)` eight lines below
reconnects and asks again. The same line survived pass 2 here, at TCP 383 and TLS
558. Read again, the argument does not hold, and did not at `cc8323d5` either.
`GetStream()` comes before that `try`, then and now. A `TcpClient` that is not
connected throws there, `InvalidOperationException` or `ObjectDisposedException`,
and no retry catches either one. The test that seemed to confirm the argument
closes the connection from the server's side. That leaves `Connected` true until
something fails, so the original does not reconnect there either, and the
`catch (IOException)` is what both of them reach.

And there is a way to hold such a client. `ATCPClient` puts the new `TcpClient`
in its field before it connects, and a connect that is refused disposes it
without taking it out again. The original sees `!IsConnected` at the next query
and connects again. The mutant sees a client that is not null, does not
reconnect, and fails that query and every query after it, for as long as the
client lives.
`A_Stream_Client_Whose_Connection_Was_Refused_Connects_For_The_Next_Query` asks
once with nothing listening and once with a server up on the same port. Planted
by hand, each mutant fails it, and nothing else in its two classes, in two runs
of two, and the second and third replays kill both.

The first replay had killed the TCP line already, in
`After_Timeout_Zero_No_Query_Goes_Out_On_The_Connection_And_Its_Outstanding_Answer_Is_Waited_For`
over TCP. That kill came from timing. In the whole project the mutant died in
five runs of five, in its own class alone in two runs of three, and with the
line traced, in neither of two. The TLS line survived the same test. The kill is
not counted for it.

The two `client` ledger entries are withdrawn. They are superseded now, with the
line they moved to and the test that kills it there, and the reason they were
wrong.

### Fourteen equivalents

Four are `ForceUpdate = false`, a parameter that both stream clients forward and
nothing reads. The client ledger's `DNSClient 1467` grepped for a reader at
`cc8323d5` and found one, in `DNSClient`, and the pipeline left that alone. Two
are the empty option list that `OPT`'s constructor turns into the same empty list
null becomes. Two are the `UseCompression` flag of a query that, since finding
86, has one question and no other name but the OPT record's root, which is
written as a single zero octet without asking. Two are in `DNSKeepalivePolicy`:
an idleness default no caller leaves to it, and the flag that makes `Dispose`
idempotent around a timer that is already idempotent.

The last four are in the pipeline, and each is a condition the code decides
twice. A busy period's first registration may skip making a fresh "drained"
signal, because by the time anything waits on it a second registration has made
one. `>=` on the number of queries `End` ended adds only the case where the
signal is already complete. `||` in the hand-over loop changes who releases a
read turn that was granted to a query whose answer had already arrived, and not
whether it is released. And offering a message to more candidates offers it to
queries that refuse it: another ID fails the first line of
`DNSInfo.ReadResponse`, and a TSIG that does not verify returns null rather than
throwing. Each is in the ledger with the line that makes it so.

### Seven left open

Six can be reached only through a race, and a race is not a test.

- `DNSStreamPipeline.cs:235` `==`→`!=` and `:237` `&&`→`||`. Both matter only when
  `End` closes one connection while another one has queries outstanding. A client
  holds one connection at a time, and the old one's queries are ended before a
  new one is made, except in the window finding 92 opened.
- `DNSTCPClient.cs:406` and `DNSTLSClient.cs:587` `&&`→`||`, the guard on asking
  again after a write fails. They differ from the original when the client is
  disposed in the middle of the first write, or when the second write fails
  too, which needs the new connection to be reset between its connect and its
  first write.
- `DNSTCPClient.cs:590` `||`→`&&` and `DNSTLSClient.cs:882` `&&`→`||`, the check
  that a stream still belongs to the connection asking for it. They differ only
  while a query of an older connection is still reading and a newer connection
  is up. A connection is replaced only after its queries were ended, or by a
  close that finding 92 landed on the wrong connection.

One is open because the RFCs are. `DNSStreamPipeline.cs:409` skips a framed
message shorter than the 12-octet header. With `<=` a message of exactly 12
octets is skipped too. That changes one case: a header with the query's ID that
claims a question it does not carry. Hermod reads past its end, the read throws,
and the query fails. With the mutant the message is skipped and the query waits
for its answer. RFC 5452 §9.1 has a response whose question does not match
"considered invalid", and RFC 7766 §7 has one that does not match skipped. A
message whose question cannot be read at all is in neither sentence. A test would
pin which of the two Hermod chose, so the row stays open, with the reason here.

### What moved in the client ledger

The `client` block still held seven rows open in these four files, and the
streams slice answers all of them. `DNSTLSClient.cs:355` and `:375`, the URL
constructor's `true` to its base class and its `RecursionDesired ?? true`, moved
to lines 390 and 410 and were killed there in pass 1: they are superseded, with
the line they moved to. `DNSTCPClient.cs:208` and `:228` and `DNSTLSClient.cs:395`
and `:415` are the `ForceUpdate` defaults, and `DNSKeepalivePolicy.cs:203` is the
idempotent `Dispose`. They are equivalent at `cc8323d5` for the reasons their
successors are here. The block now has **79** open rows, down from 86. And two
rows that had been closed as equivalent are superseded instead, `DNSTLSClient.cs:455`
and `DNSTCPClient.cs:276` (*A refused connection*, above): 97 killed, 29
equivalent, 41 superseded, 79 open.

`DNSTLSClient.cs:674` stays where it was, without a verdict, because a row the
harness never measured cannot take a ledger entry. It was the read loop of a
framed response, `while (totalRead < responseLength)`, and timed out with `<=`.
The pipeline moved that loop into `DNSStreamPipeline.cs:373`, where the same
mutant is measured and killed in pass 1, 12 of 215.

### What is still unmeasured

The slice measured the four files of #192 and nothing else. The rest of the
client folder changed since `cc8323d5` too. `OneQuestionPerQuery.cs` is new with
finding 86 and has never been swept. `DNSHTTPSClient.cs`, `DNSUDPClient.cs`,
`DNSClient.cs` and `IDNSClient.cs` were all changed by fixes since, and the
`client` ledger's rows on them are kept true by superseded entries rather than
by a measurement of what is there now. The next measurement of this folder should
be the whole `client` block again, at the revision the suite pins by then.

The fixes for findings 90 to 92 came after both slices. They have been measured
since, with both slices swept again at `4edc4c98` (*The result: both slices
again*, above).


## The result: the SvcParam presentation, measured again

Findings 88 and 89 were fixed after their block had been measured. The
`records` block was swept at `973fed31` and is closed. Vanaheimr/Hermod#191 then
took the SvcParam presentation out of `SVCB.cs` and `HTTPS.cs` and gave it a
reader and a writer of its own, `SVCParameterPresentation.cs`: 685 lines, none
of which any sweep had seen. Re-sweeping the whole block for it would have
measured 739 mutants to learn about 124, so `sweep_folder.py` now takes
*slices*: a block's root and judge, and the files the fix rewrote. `svcparam` is
the three files of #191, measured at **`cbdd1bb1`**, the suite's pin, in a
worktree of its own. Its results, its classification and its ledger are its own,
keyed to that revision. The `records` ledger stays keyed to `973fed31`. Its rows
on the old parameter splitter are still true of the code they were measured on,
and this slice measures the code that replaced it.

This chapter is the slice's first measurement. Its files are in
`results/svcparam-cbdd1bb1/`, its line numbers are `cbdd1bb1`'s, and the slice
was measured again after finding 90 (*The result: both slices again*, above).

| | |
|---|---:|
| mutants | 124 |
| not viable (would not compile) | 15 |
| killed by ResourceRecords, pass 1 | 72 |
| no verdict in pass 1 | 3 |
| killed by another project | 0 |
| survived everywhere | 34 |
| real gaps | **30** |
| killed by the new tests, on replay | 20 |
| equivalent | 9 |
| open | **1** |

The 34 are 30 real gaps and 4 that are not code: the `UseCompression = true`
default of each serialiser and the `#region` line that repeats it. Of the 124,
98 are in `SVCParameterPresentation.cs`, and every one of the 30 gaps is there
or in a `ToString()`.

### The middle of every key, and none of its edges

Finding 89's tests are RFC 9460's own vectors, Appendix D.2: a port of 53, two
IPv6 hints, an alpn list with an escaped comma. They pin the middle of every
key, and the sweep says that is all they pin. Each of `port`'s bounds could move
by one, `alpn` could refuse an alpn-id of 255 octets, a hint could take an
address of the other family or a zone index, a backslash in a list could escape
anything, and a decimal escape could be two digits and a blank. No test noticed
any of it.

Nor did any test write a key on its own at the end of a line. The reader looks
for an `=` after each key, and at the end of the line there is no character left
to look at. Three mutants made it look anyway, and a fourth did the same to the
value of an `=` that ends the line. Every test had a value after its last key.

`SvcParamKeyFormatTests` asks each key at its edges, one step inside the rule and
one step outside, for SVCB and for HTTPS. Two of its cases are about the text
rather than a key. U+0080 is the first character the reader writes as two
octets, which needed a reading of its own (FINDINGS.md, *Interpretations*). And
an `=` with nothing after it has to read the same at the end of the line as in
its middle, whichever of the two answers the reader gives.

### A writer whose checks never failed

The writer gives each key its own presentation where the octets are well formed
for it, and falls back to `keyNNNNN` where they are not, so that nothing is lost
either way. One check per key decides which. Every test so far handed them
well-formed octets, so no check had ever said no, and the mutants that loosened
them survived.

`SvcParamOpaqueFormTests` reads eleven malformed values from the RFC 3597 generic
form: a `mandatory` that is empty, odd, out of order, lists a key twice or lists
itself; an alpn-id of no octets and one longer than its value; a port of three
octets; hints of no address and of the wrong length. It writes each one, reads
the line back and compares the octets. A second test writes an empty value in
the `keyNNNNN` form, which must be the key alone.

### Nine equivalents, six of them a refusal by another route

Four survivors make the reader index one character past the end of its text
instead of throwing a `FormatException` there: a quote never closed, a backslash
at the end, a decimal escape cut short, and the same backslash in a list.
`SVCB.TryParseFromJSON` and `HTTPS.TryParseFromJSON` catch every exception, and
the zone-file reader reaches them through those, so the record is refused either
way and the reason it reports is the same. A fifth drops the check of a decimal
escape's second digit, and `Int32.Parse` then throws a `FormatException` of its
own for it. A sixth lets an `=` with nothing after it into the list reader,
which throws one line later because the list has no item.

The other three refuse nothing. The test for the unknown-key form starts with
`keyName.Length > 3`, and the one name of three characters that ever reaches it
is `ech`, which fails the next clause either way: `key` alone has no number and
was passed over above. The last two are `ToString()`, which is debugging text
rather than the presentation format, and whose empty branch writes what
`EscapeValue` writes for nothing.

Every one of the nine is in the ledger with the line that makes it equivalent.

### Three that never come back

All three verdicts pass 1 could not give were the reader's main loop. A mutant
gets ten times the clean run, which is 120 s for this judge, and none of the
three finished in it. Each was planted by hand, and `SvcParamTestVectorTests`
was run on its own with a bound of 600 s:

| | with the mutant |
|---|---|
| `SVCParameterPresentation.cs:114` `>=`→`>` | **still running after 600 s** |
| `SVCParameterPresentation.cs:121` `!=`→`==` | **still running after 600 s** |
| `SVCParameterPresentation.cs:125` `==`→`!=` | **still running after 600 s** |

They are the same mutant three times. The loop moves forward only by reading a
key. If a key is ever read as the empty name, the loop passes it over and
continues, and it continues from where it was. Line 114 makes that happen at the
end of every line, and line 121 at the start of every parameter. Line 125 does it
after the first `keyNNNNN=` that has a value, as two of RFC 9460's own vectors
do. The reader then never returns, and neither does `TryParseZoneFileString`.

This is the server block's `retry` flag again, and it keeps the verdict that one
kept: TIMED-OUT, because nothing more is true. It differs in one respect. The
server's loop spun in a background task and nothing on Hermod's surface showed
it. Here the call itself never returns, which a test with a deadline could
report. That test would not change the verdict. Every other test in the project
that reads a SvcParam would hang beside it, so the project would still time out.
The rows in that measurement's `svcparam-pass1.tsv` record the recheck, and their pass-2 rows say
TIMED-OUT too, so the triage does not count three hangs as gaps. Pass 2's
SURVIVED-EVERYWHERE is true of the other seven projects and says nothing about
the judge, and `.before-timeout-recheck` keeps it. The replay planted all three
again under the new tests, and all three timed out again.

### One left open, because the RFC leaves it open

`SVCParameterPresentation.cs:375` is a single `if` for §7.2's port, and the first
of its three `||` survives:

```csharp
if (text.Length == 0 || text.Length > 5 || !text.All(Char.IsAsciiDigit) ||
    !UInt16.TryParse(text, out var port))
```

With `&&` there, the empty value still fails `TryParse`, so all that changes is
a port longer than five digits: `000080` is read as 80 where it was refused.
§7.2 asks for "a single decimal integer between 0 and 65535 in ASCII" and says
nothing about leading zeros. Hermod reads `00080` and refuses `000080`, and no
reading of the RFC prefers one over the other. A test would pin Hermod's choice
rather than the RFC's, so the row stays open, with the reason here.

### A check that does not exist

A mutant can only alter a check that exists. Reading the reader to classify its
survivors showed one that does not. Every value is checked against its key, and
nothing looks at two keys together. RFC 9460 Appendix D.3 lists six failure
cases, and Hermod refused four of them, each a single value its key cannot take.
It read the other two: a key written twice, and a `mandatory` that lists a key
the record does not hold. §7.1.1's own self-consistency rule, `no-default-alpn`
without `alpn`, goes the same way. That was finding 90, fixed since, and
`SvcParamFailureVectorTests` pins it.


## The result: multicast

Measured against Hermod **`925c80d5`**, `libs/Hermod/Hermod/DNS/Multicast/**`,
in a worktree of its own. Pass 1 was judged by Multicast and pass 2 by the
remaining seven projects. Because the judge's tests changed between the two, a
replay judged the survivors by Multicast once more.

| | |
|---|---:|
| mutants | 592 |
| not viable (would not compile) | 107 |
| killed by Multicast, pass 1 | 98 |
| killed by another project | 0 |
| survived everywhere | 387 |
| real gaps | **293** |
| killed by the querier tests, on replay | 71 |
| equivalent | 1 |
| the line is gone | 2 |
| open | **219** |

The 387 are 293 real gaps, 82 host-only and 12 that are not code. 99 of the 107
that do not compile are `greater-to-ge` on a generic argument list, the class the
client block named.

### Thirty-one tests, and every one of them about the responder

Pass 1 killed 98, and all of them in code the responder runs through: the
responder itself, the message, the record extensions, the type bitmap, the
helpers and the in-memory link. `MulticastDNSClient.cs` has 107 mutants and
`MulticastDNSBrowser.cs` 85, and pass 1 killed **none of the 192**. Not one of
the thirty-one tests built a client or a browser.

Pass 2 did not help. The other seven projects killed none of the 387. As with
DNSSEC, the folder has one judge, and nothing else to ask.

So the querier tests were written while the sweep was still running: 66 cases,
with the suite as the other host on the link. Every answer the client hears is
built with `RawDnsWriter`, and every query it sends is read back with
`RawDnsReader`. They found eight deviations, findings 78 to 85, all fixed since.

### A replay, because the judge changed

A verdict belongs to the tests that gave it, and the querier tests are newer
than pass 1. To ask what they catch of what pass 1 left, the survivors have to be
planted again under them at the revision pass 1 measured. That is
`sweep_wide_folder.py multicast --replay`. Its bench is the block's own judge and
nothing else, in a checkout of the tracker commit pinned to `925c80d5`. The
trackers of findings 78 to 85 fail there by design, and the replay leaves them
out as KnownIssue. That gives 87 tests and 387 survivors, and the replay reported
72 kills.

**One of the 72 was not a kill.** `UDPMulticastDNSTransport.cs:566` is a branch
in the enumeration of network interfaces, and the replay reported it as "1 of 87
failed". No conformance test constructs that transport. The replay ran
alongside pass 2, which kept the machine busy for twelve hours, and it recorded
how many tests failed but not which.

So every kill was planted a third time, on a quiet machine, after five clean
baselines, with the failing tests named. 71 of them fail again, and the names
fit the lines: the NSEC bitmap kills fail the NSEC tests, and the browser's SRV
comparison fails `A_Changed_Port_Is_Reported_As_An_Update`. 70 fail exactly as
many tests as on replay. `MulticastDNSClient.cs:698` failed 41 on replay and 40
now; it is still a kill, and the one extra failure was most likely the same
flake. 566 fails nothing. The 71 are the ledger's `querier` round, and 566 is
open.

The first attempt at that third planting measured nothing. At the console
logger's `normal` verbosity, `dotnet test` prints its summary in a form the
summary regexes do not match. The script recorded its baselines instead of
requiring them, so 77 runs went by as `PARSE-ERROR` before anything said so.
This is the third time the summary's two forms have cost a run.

### Ten survivors the triage could not see

The sweep numbers occurrences, because one line can carry the same operator
twice and pass 2 has to plant the occurrence that survived. The three scripts
after it did not. `classify_folder.py` kept the first occurrence of each file,
line and operator and dropped the rest, and `make_closed_folder.py` and
`standing.py` keyed on the same three. In this block that hid ten survivors.
On two lines, the replay kills one occurrence and not the other:

```csharp
if (length == 0 || length > 32 || offset + length > TypeBitMaps.Length)   // MulticastDNSTypeBitmap.cs:105
if (refresh.Count == 0 && expired.Count == 0)                              // MulticastDNSBrowser.cs:676
```

On the first line, `offset + length >= TypeBitMaps.Length` refuses every bitmap
that ends where the record does, and the NSEC tests fail. `length >= 32` refuses
only a full 32-octet block, which no test sends. On the second line,
`refresh.Count != 0` dies, and `expired.Count != 0` does not.

All three scripts now carry the occurrence, as a sixth column of the
classification and a seventh of the ledger. A ledger entry can name a line, a
line and an operator, or all three and the occurrence. The check for stray
entries now asks whether each entry closed something, where it used to ask
whether anything on the entry's line was closed. That was the one question that
could not tell two occurrences apart.

For the six blocks measured before, the ledgers and the standing came out byte
for byte as they were. Their pass-2 files held 28 more such rows: 19 in
`records`, 5 in `client`, and one each in `core`, `tsig`, `dnssec` and `server`.
They had a round of their own, and seven of the nineteen turned out not to be
survivors at all — see *One row per mutant*.

### Three defaults the RFC decides

By the rule in *A default is noise when nothing on the wire reaches it*, two of
this block's parameter defaults were policy all along. The replay showed it:
both were classified as noise and both died.

- **`UnicastResponseRequested = false`** (line 70) is the QU bit the browser's
  questions go out with, and RFC 6762 §5.4 decides it.
- **`Truncated = false`** on a query (line 319) is the TC bit every query the
  client sends goes out with, and §18.5 and §7.2 decide what it means.

Both are listed by name now, together with **`CacheFlush = false`** (line 114).
The records a probe proposes go out on that default, and §10.2 allows the
cache-flush bit only in the resource record sections of responses.

A name-based listing covers both places a name appears in the file, and the
second place of each pair says something:

- `UnicastResponseRequested` on the record's primary constructor (line 39) is
  passed by every caller. It is in the ledger as equivalent, with that reason.
- `Truncated` on a *response* (line 351) is the open row of this block that says
  the most. Every response the responder sends goes out on it, §18.5 says "In
  multicast response messages, the TC bit MUST be zero on transmission", and no
  test looks.

`SourceIsOnLocalLink = false` and `OwnsClients = false` stay noise. Every call
passes the first, and no RFC has anything to say about the second.

### Where the 219 are

| file | open | what it is |
|---|---:|---|
| `UDPMulticastDNSTransport.cs` | 60 | the sockets: interfaces, group membership, and §11's link check |
| `MulticastDNSResponder.cs` | 37 | probe and announcement counts and delays, conflicts, goodbyes, splitting a response, the rate limit |
| `MulticastDNSClient.cs` | 32 | the options' defaults, the cache path, the query loop's timing, cache flush and expiry |
| `MulticastDNSBrowser.cs` | 29 | the interval cap, address updates, when an instance counts as resolved |
| `MulticastDNSMessage.cs` | 28 | the parser's refusals, the header bits it reads, the TC and cache-flush defaults |
| `MulticastDNS.cs` | 8 | which names are link-local: §3's `.local` and §4's reverse zones |
| `MulticastDNSTypeBitmap.cs` | 7 | the NSEC bitmap: trimming its trailing zeros, and the bounds it reads within |
| `InMemoryMulticastDNSNetwork.cs` | 7 | the test link itself |
| `HybridDNSClient.cs` | 6 | defaults and disposal |
| `MulticastDNSRecordExtensions.cs` | 5 | comparing two records in a conflict |

**Sixty of them are in a file the bench cannot reach.** The conformance tests run
over `InMemoryMulticastDNSNetwork`. Only the native `dns-sd` interop builds
`UDPMulticastDNSTransport`, and the interop lane is not in the bench, by design.
Most of the sixty are socket options and interface selection, which a wire test
has no way to ask about.

One group is different. Fifteen of the sixty are `IsSourceOnLocalLink` and the
prefix comparison beneath it, which decide whether a source is on the local link.
§11 says a querier "MUST only accept responses to that query that
originate from the local link". The in-memory link hands that verdict to the
client and the responder as an input, `SourceIsOnLocalLink`. The querier tests
use it, and kill the client's reading of it at line 687. The computation behind
it has no test.

### What is now stale

The fix for findings 78 to 85 (`b4f1e201`) rewrote parts of
`MulticastDNSClient.cs` and `MulticastDNSBrowser.cs` after the sweep: 313 lines
added, 37 removed.

- At `f3c0517c`, the suite's pin today, the folder has 632 mutants, 40 more than
  were measured. All 40 are in those two files, and none has been swept.
- Two rows had their line replaced. Both are the `> now + 1 s` that was finding
  82, and both are superseded.
- Two rows sit on lines the fix edited without removing what was mutated:
  `MulticastDNSClient.cs:490`'s `<` and `:921`'s `&&`. They are open, at line
  numbers that no longer point at them.

The block wants sweeping again at the new revision before the next round of tests
is written for it. It has been, at `0f595ac4`: see *The result: multicast after
findings 78 to 85*, above.


## The result: the client

558 mutants. Pass 1 ran 545 of them in 280 minutes on top of the 13 a crashed
earlier run had already recorded, and the totals reconcile to the mutant: 7
build-failed, 1 killed and 5 survived separate the two files, which is exactly
the 13.

**93 do not compile, and they are not a storm.** The longest run of consecutive
build failures is 8, and they fall into three classes that each say something
about the generator rather than the code:

- **81 are `greater-to-ge` on a generic argument list.**
  `ConcurrentDictionary<DNSServerConfig, IDNSClientWithTransport>` becomes
  `…IDNSClientWithTransport>=`. The operator fires on the closing angle bracket.
- **8 are `logical-and-to-or` across an `out var`.**
  `TryParse(currentName, out var currentServiceName, out _) && …` with `||`
  leaves the variable not definitely assigned — CS0165, and the mutant is not a
  program.
- **3 are `while (true)` becoming `while (false)`**, in the receive loops of the
  UDP, TCP and TLS transports.

Six lines got no verdict: five timed out and one produced no summary line. All
six sit in waiting paths — `DNSClient.cs` 539/558/870, `DNSUDPClient.cs`
282/387/587 — which is where a mutant that moves a deadline or a retry bound
would be expected to hang rather than answer.

### Six findings fixed, and thirty-seven rows closed by moving

All six open findings are fixed in Hermod, one commit each. The mutation consequence
is a category that had been empty in this block until now: **37 rows superseded**,
the line the sweep measured either gone or somewhere else. Client block **119 → 86
open**, and the ledger reconciles — 97 killed, 26 equivalent, 37 superseded, 86 open,
246 real gaps.

Four of the thirty-seven had to leave `CLIENT_EQUIVALENT` first, because **the reason
they were equivalent was the defect**. That is the shape worth taking away from this
round: an unreachable mutant is not always a fact about the test suite.

#### Twenty-nine rows, one parameter default

`Boolean? RecursionDesired = true` appeared as a parameter default 64 times across
eight files, and 29 of those lines were open or equivalent rows. All of them now read
`= null`, which has nothing mutable on it.

The change is not cosmetic and the arithmetic is the whole argument. Finding 63's
resolution order had to become `RecursionDesired ?? this.RecursionDesired ?? true` —
but with the parameter defaulting to `true`, the argument is never absent, so the
field is never consulted and `client.RecursionDesired = false` still does nothing.
Swapping the order alone fixes nothing; changing the default alone fixes nothing. The
rule those 29 rows stood for is re-measured where the fix put it — the one expression
each call resolves to, `DNSClient.cs:581` and `DNSUDPClient.cs:262` — and killed
there.

#### The two rows whose mutants came back to life

**`DNSClient.cs:695`** was equivalent because the value it decided was discarded
downstream. It is now the hoisted resolution, and it dies.

**`DNSClient.cs:917`** was equivalent because no chain could make `MaxCNAMEFollows`
bind. That was true, and it was the evidence for finding 61: the chase took its next
hop by calling `Query` again, so the counter counted one call rather than the descent.

And then the first attempt at that fix was wrong in a way only the test caught.
Carrying the budget down *by value* bounds the recursion — the original defect — but
not the work: a call with budget `B` loops up to `B` times and each iteration recurses
with `B - hop - 1`, so `W(B) = 1 + W(B-1) + … + W(0) = 2^B`. A chain of eight distinct
names cost **256 queries** for one client request. The test written for the row
expected 9 and said 256.

RFC 1035 §7.1 is specific about the shape and the first fix had missed it: "The
counter should be set to some initial value and decremented whenever the resolver
performs any action." *One* counter, spent by whoever acts. A budget handed down by
value gives every call its own allowance, which is a different thing that happens to
terminate. The set and the counter now travel together in one object shared by the
descent, and the boundary at `DNSClient.cs:1014` dies to a chain longer than the
limit.

#### Two green tests that rested on one defect

Neither was found by failing.

`Recursion_Unmentioned_Everywhere_Is_Still_Asked_For` asserted that RD reaches the
wire with all three defaults left to speak. Green, with three live mutants under it,
because the value never arrived anywhere. It was **withdrawn** as part of reporting
finding 63 and is **back** now that the fix made what it asserts observable — the same
test, over code that carries its value through.

`FramedTransportQueryTests.The_Recursion_Bit_Says_What_The_Client_Was_Built_With` went
red on the fix, correctly: its helper specified the call value while the test asserted
the constructor's, and only the wrong precedence made the two agree.

#### And one row that needed a test at the right altitude

`DNSUDPClient.cs:291`'s final `?? true` is not reachable through a `DNSClient` at all:
the transport is built fresh per query and handed an already-resolved value. The two
stream transports had this covered by `FramedTransportQueryTests`; the UDP client did
not, and the row stayed open until a test drove the client directly.

#### The harness lesson, and it is the second of the session

The re-measurement was run over an **uncommitted** Hermod fix. The verify scripts
restore each mutant with `git checkout -- <file>`, which restores to HEAD rather than
to the state they found — so the first mutant's cleanup silently reverted the fix, and
every verdict after it was measured against a tree nobody intended. It showed up as
two runs of the same mutant disagreeing, which is the only reason it was caught: the
baseline is checked once, at the start.

Same shape as the copy of `sweep_folder.run` earlier in this session, and as the
hand-rolled `>` replacement the round before: a tool assumption that held until it
did not. **Commit before measuring.**

#### What is now stale

`DNSClient.cs` and `DNSUDPClient.cs` gained lines, so every classified row below the
edits in those two files has a line number that no longer points at what it was
measured on. The other six client files took same-line substitutions only and are
unaffected. Of the 86 open rows, the ones in those two files — `DNSUDPClient.cs` 15
and `DNSClient.cs` 3 — must be re-located before the next round, and the block wants
re-sweeping at the new revision when there is time for it.

### Fifty-one rows, three findings, and a harness I wrote twice

`DNSClient.cs` had 51 of the block's 164 open rows — the largest single file left
that no scope question was blocking. All 51 planted before a line of test was
written, then every one of them re-measured afterwards. **33 killed, 12
equivalent, 6 open**, and the file goes from 51 to 6.

The two halves are not symmetric and that is the point of doing both. Planting
first found **two rows that were already dead**: 290, and 539 by seventeen tests
at once. Re-measuring afterwards found **three rows I had claimed wrongly** — and
those three turned into a finding.

#### The pattern, for the fifth time

Eight of the twelve equivalences are one shape: a condition this file decides
twice, where the second decision cannot disagree with the first.

- **621, 625, 626** — the per-record TTL check on a cache hit. `TryGetDNSInfo`
  calls `FilterExpiredRecords` before it returns, which drops every answer whose
  `EndOfLife` has passed and returns null when none is left. So every record
  DNSClient then tests is live already, and neither which record it picks as the
  gate nor which side of the boundary it compares can change the outcome.
- **1535** — `if (attempts <= MaxRetries)` fourteen lines above
  `while (attempts <= MaxRetries)`. Not equivalent, as it turned out: the inner
  one guards only a log line and a 200 ms pause, so it is a *different rule* on
  the same condition. See below.
- **405** — the guard on `AddToCache`, whose two operands are already false at all
  four of its call sites.
- **1740** — a flag that makes an idempotent body idempotent.

The other four are values the code computes and discards, which is the same
observation from the other side. **696** is the clearest: `QueryDNSServerAsync`
assigns `effectiveQuery = DNSQuery`, rebuilds it with the per-server cookie and
the client subnet — and then never reads it. Every use downstream is of
`DNSQuery`, and only of its `Questions` and its `RecursionDesired`. The options
reach the wire by the *other* path, the transfer onto
`transportClient.EDNSOptions`. Two mechanisms for one job, one of them inert; and
whoever removes the working one will not notice, because the dead one still looks
like it does the job.

#### Two mutants that could not be reached, and were findings instead

**917** (`hop < MaxCNAMEFollows`) survives, and the question was which chain makes
the eighth hop differ from the ninth. None does: the next hop is not taken by the
loop but by calling `Query` again, so `visited` is created afresh at every hop and
never holds more than two names, and `hop` counts one call rather than the
descent. `a` aliased to itself is still caught. `a → b → a` is not — measured at
**fourteen questions** for a two-name cycle, where twelve is all the scripted peer
was willing to answer. The descent ended at the peer's silence, not at a decision
of the resolver's. RFC 1034 §5.2.2 asks for the opposite in one sentence and
RFC 1035 §7.1 names "circular CNAME references" as the reason a bound must exist.
**Finding 61**, and 917 becomes reachable when it is fixed.

**765** is dead code by design: the RFC 8198 denial cache is guarded by
`firstResponse?.DNSSECStatus == Secure`, and `DNSSECStatus` is assigned nowhere in
`Hermod/DNS`. It is a settable property a caller fills in afterwards, and the
object read here was made inside the call. The comment above it already said so.

#### The third place the client answers without asking anyone

Eighteen mutants sit across three hand-built `DNSInfo` objects in this file, and
`SynthesizedAnswerTests` reached two of them. Its own entry recorded the third as
out of reach: it needs every server query to *raise* rather than time out, and a
refused port and a silent one both return a `DNSInfo` instead.

The way in was in `DNSServerConfig`'s doc comment the whole time. A server may be
named without an address — "what a DNS-over-HTTPS or DNS-over-TLS endpoint is
before its socket connects" — and `AddressOf` raises for one rather than returning
null. So "cannot be reached" was a report on two attempts, not on the code, and
finding 60 carries the correction.

What is there is **finding 62**. The site answers `NameError` with `IsValid: true`,
and RFC 1035 §4.1.1 makes that code "Meaningful only for responses from an
authoritative name server" — while the same object clears AA, because no name
server responded. Hermod already has the right vocabulary and uses it three lines
away: `DNSInfo.Invalid` is `ServerFailure` with `IsValid` false. Recorded without a
red test on purpose, because three assertions in the suite deliberately pin the
present behaviour and flipping them is part of deciding the question rather than of
reporting it.

#### A test that passed and should not have

`Recursion_Unmentioned_Everywhere_Is_Still_Asked_For` asserted that RD reaches the
wire when all three of `DNSClient`'s defaults are left to speak. Green. Then 466,
495 and 695 were re-measured against it and **all three survived**.

A green test with three live mutants under it has one reading: the value it was
watching never arrives anywhere. `DNSClient` resolves
`this.RecursionDesired ?? RecursionDesired ?? true`, hands it to the transport
client — and the transport resolves RD again from its own field, which its own
constructor defaulted to `true`, and a non-null field wins over the argument.
`GetOrCreateTransportClient` passes no `RecursionDesired`, so this is true on every
transport. RD is 1 on every query a `DNSClient` sends, whatever the caller said.

Both ways of saying otherwise were then measured and both fail: the property, and
the per-call parameter. **Finding 63**, and the withdrawn test is replaced by a red
one that asserts the control alongside the two failures. 466, 495 and 695 are
equivalent until it is fixed — which is the honest entry, since nothing downstream
can tell their readings apart.

#### 1535 is a pause, not a retry

I had predicted the existing count test would kill it. It did not, and the reason
is the fifth instance of the decided-twice pattern:

```csharp
attempts++;

if (attempts <= MaxRetries)          // 1535
{ log; await Task.Delay(200ms); }
}
while (attempts <= MaxRetries);      // 1549
```

1549 decides the retry; 1535 decides only whether to pause first. Remove its
condition and the same two datagrams go out, back to back — which no count can
see. So it is a rule of its own, and it was worth having: SERVFAIL is what a name
server answers when it is in trouble, and the answer to trouble is not the same
question arriving in the same millisecond. Timed rather than counted, as a **lower
bound**, which is the direction that survives load — a scheduled delay can be late
but never early.

#### Six that stay, and why each one does

- **521, 673, 1042** — finding 60. A KnownIssue test closes nothing.
- **322** — `OperationalStatus == Up` for IPv6 discovery. Its sibling 311 dies, and
  the difference is this machine rather than the code: IPv4 DNS is configured on
  exactly one interface and that one is up, so "up" and "not up" disagree. The
  IPv6 addresses `fec0:0:0:ffff::1` through `::3` are the legacy site-local
  defaults and sit on nearly every adapter, three disconnected VPN tunnels
  included, so both readings find something. The test says which of the two
  questions it could answer, per address family, and writes that line into the run
  rather than passing silently.
- **1746, 1752** — `Dispose(Disposing: true)`. The consequence *is* visible from
  outside: the cache's sweep timer stops when it is disposed, and `DNSCache`
  reports its entry count through `ToString()`. Reaching it costs an eleven-second
  wait per site, because `DNSClient` builds its cache with the default ten-second
  interval and takes no argument for it. A test that waits eleven seconds to assert
  a negative, twice, is worse than a recorded reason. It becomes a millisecond
  affair the day `DNSClient` accepts a clean-up interval.

#### The harness I wrote twice, and twenty-one hours of a spinning core

Line **870** is killed by not terminating: `while (count > 0)` against `>= 0`
leaves the loop calling `Task.WhenAny` on an empty list, which throws into the
generic catch above it and goes round again. Every test that queries through
`DNSClient` hangs, so the suite does not fail — it does not finish. That is a
verdict, and the original sweep had already recorded it among the six lines that
got none.

What is worth writing down is the second measurement. The verify script for this
round wedged on that mutant for **twenty-one hours**. `subprocess.run(timeout=600)`
killed `dotnet test`, the testhost that had inherited the pipe kept running inside
the infinite loop, and the wait afterwards blocked on a pipe nobody would close.
One process burned **74 715 seconds of CPU**. The `finally` that restores the
source never ran, so the mutant sat in the working tree the whole time.

`sweep_folder.py` has solved this, with a comment on it:

> Windows does not take a process's children down with it, and `dotnet test`
> leaves a testhost behind that inherited the pipe. Killing only the child
> therefore leaves the wait afterwards blocked on a pipe nobody will close —
> which is how a thirty-minute timeout became five and a half hours.

I wrote a second runner rather than importing the first. It is the same lesson the
previous round paid for with a hand-rolled `>` replacement that struck a lambda
arrow: **a hand-rolled copy of the harness is not the harness**, and the copy is
always the suspect when the two disagree. The verify script now imports `run`,
`build`, `read`, `write` and `run_tests` from `sweep_folder`, and the scratch runner
is gone.

#### One gap found in a test before it was written down

The pooled-transport test asserts one COOKIE option per query. With one configured
option beside the cookie it would have passed under the mutant that replaces the
*wrong* option: with two codes in the list, a search for the wrong one finds the
only other entry, each assignment writes over the other's slot, and the list ends
up holding one of each in the opposite order — which RFC 6891 §6.1.2 makes
indistinguishable, since it defines no order. Three codes and the same mutation
loses one option and duplicates another. The test configures two.

### The first file in this block to close, and nine rows that are one argument

All twenty-nine remaining rows of `DNSCache` planted before a line of test was
written. Twenty died. The nine that did not are **one argument rather than nine**,
and with them recorded the file has no open row left — the first in this block.

#### Three sites, eighteen fields, and one of them the RFC argues for

The sweep reported every field of all three hand-built `DNSInfo` sites surviving,
which is the same observation as nobody having read what these answers say.

Two of the sites are names the cache holds before anything is asked. RFC 6761
§6.3.3:

> Name resolution APIs and libraries SHOULD recognize localhost names as special
> and SHOULD always return the IP loopback address for address queries

and SHOULD NOT send such queries onward at all. The pre-seeded entry is how this
library keeps that, and `IsAuthoritativeAnswer: true` on it is the one AA in the
whole client that the RFC argues *for* rather than against: §4.1.1 makes AA a
claim that the responder is an authority for the name, and for `localhost` the
library is — the answer comes from the specification, not from a zone anybody
could contradict.

`loopback.` is **not** a name any RFC makes special; §6.3 covers `localhost.` and
nothing else. It is this library's own convenience and is asserted as one. What is
worth pinning there is that it has not drifted from its neighbour: two entries with
the same six fields, written twenty lines apart, are exactly the arrangement in
which one quietly does.

The third site is the opposite case and makes the contrast the point: a record
*handed* to the cache comes back unauthoritative, because there is no responding
name server behind it any more.

#### Two tests where the clock could not come out

The sweep is a timer, and what these two are about is what it does, so the trick
that fixed the earlier flake — remove the clock entirely — was not available. The
margin is ten cycles instead of a fraction of one, what is asserted is the state
afterwards rather than when it changed, and the TTLs involved are zero and an hour,
which no amount of scheduling brings closer together.

They close the two rows in the sweep that are not clock comparisons. 777's
`&&`: the sweep removes an entry only when the entry is past its end of life **and**
every answer in it has expired, and the entry half alone is always the weaker one,
because an entry's lifetime is the smallest TTL it holds. With `||` a mixed-TTL
entry is thrown away while most of it is still good, and RFC 1035 §3.2.1 gives the
TTL to the record. And 804: dropping a zone from the NSEC range cache when its list
has emptied, where `!=` drops zones whose lists have not — throwing away every
range they still hold, which is RFC 8198's entire saving.

#### The nine

Every one of them compares a stored moment against a clock read at the moment of
comparison, and every mutant moves the comparison across the single point where the
two are equal — 463 and 729 on an entry's or a range's expiry, 506 and 510 on a
record's, 619 on a NODATA entry's, and 777/778/792/803 inside the sweep.

That point is not hard to reach; it is **not reachable**. Every stored moment is
`Timestamp.Now + TTL` evaluated when the thing was stored, every `now` is
`Timestamp.Now` read later when it is looked at, and equality would need the second
reading to land on the same hundred-nanosecond tick as the first plus the TTL. A
zero TTL comes closest and still misses: it makes the stored moment the construction
instant, which is already behind any later reading, so both readings of the
comparison agree that it has passed.

What a black-box test can say there is what both readings produce, on both sides of
each comparison — a record that may not be cached is not served, one with time left
is — and `CacheBoundaryTests` says it.

#### And a generator that mutated the wrong character

Two of the twenty-nine came back `BUILD-FAILED`, which would have read as "not a
viable mutant" and closed them for the wrong reason. They were not:

```
Where(rr =>= rr.EndOfLife > now).
```

The throwaway script that generated this round's mutant list replaced the *first*
`>` on the line, and the first `>` is the lambda arrow. Re-measured at the right
character, both survive and join the nine.

`genmut.py` gets this right — the sweep had reported them as viable survivors,
which is how the contradiction surfaced at all. The lesson is about the shortcut,
not the harness: a hand-rolled operator applied by `str.replace` is not the same
tool as the one that produced the verdicts it is being checked against, and where
the two disagree the shortcut is the thing to doubt first.

### Inside the frame, and the third condition decided twice

`DNSTCPClient` and `DNSTLSClient` together: fourteen mutants planted before a line
of test was written, five tests, eight closed and six shown equivalent.

Planting first paid differently this time. In the round below it found a row the
suite had killed for weeks; here **all fourteen were genuinely open**, which is
its own answer — `TcpFallbackAndFramingTests` covers the framing thoroughly (the
two-octet prefix of RFC 7766 §8, reassembly of a dribbled response, connection
reuse, a server closing the connection) and nothing had ever looked at the message
*inside* the frame.

Every rule is asserted twice, once per transport. The two classes have no common
type to test through and their query paths are near-identical line for line, so a
rule proved for one says nothing about the other — and the sweep reports them as
separate lines because they are.

| | what it decides |
|---|---|
| 286 / 192 | RFC 1035 §4.1.1 on RD: the bit is the difference between a stub and something walking the delegation chain itself, so it follows the caller rather than a constant |
| 432 / 245 | the per-query fallback behind it, reachable only by putting the property back to null — the constructor's own `?? true` means it never is otherwise |
| 423 / 236 | the substitution of ANY, which is for a caller who named no types and must not happen to one who named some |
| 605 / 258 | `Serialize`'s `UseCompression`: two types at one name make two questions, so the second is a candidate for the §4.1.4 pointer — legal on paper, sent by nothing |

#### Three conditions this code decides twice

The six that survive are not six separate arguments. Each is a condition Hermod
settles a second time, and the second settlement has the same effect as the first:

- **The framed length floor** (709 / 473). RFC 7766 §8 puts a length in front, so a
  response can declare exactly twelve octets and be internally consistent. It is
  still not an answer: QDCOUNT is zero and RFC 5452 §9.1 matches on "Query ID,
  Query name, Query type, Query class", three of which are absent rather than
  wrong. Both readings refuse it — one at the length, one at the question — and the
  object the caller gets is the same. The same argument closes `DNSHTTPSClient`
  1027, where it was found by writing the test backwards.
- **The reconnect guard** (455 / 276). Dropping the pre-emptive check means the
  write throws instead, into a `catch (IOException)` eight lines below that
  reconnects and retries the whole exchange. Same answer, one failed round trip
  later. `TcpFallbackAndFramingTests` already closes a connection on the client and
  passes with the mutant planted — which is what pointed at the second recovery
  rather than at a missing test.
- **And one that is not that pattern at all** (434 / 247): `EDNSOptions.Count > 0 ?
  EDNSOptions : null`. The mutant passes an empty list where null was, and `OPT`'s
  constructor does `this.Options = Options ?? []` — the two are the same state
  before anything is written, and serialisation sums over `Options` for the
  RDLENGTH. Byte-identical. The OPT record itself was never at stake: it exists
  because `UDPPayloadSize > 0`, not because the list is non-null.

Together with the UDP transaction-ID guard in the round below, that is **three
places in this block where a condition is decided twice and both decisions have
the same effect**. The surviving mutants there are a property of a defensive
design rather than a hole in the bench, and saying so is only worth anything
because each one was read down to the second decision rather than filed under
"probably equivalent".

#### Five tests that asserted nothing

The first version of this fixture used `Assert.Multiple(async () => { … await … })`
in four places, and all five tests were green.

`Assert.Multiple` takes an `Action`. An async lambda handed to it becomes `async
void`: it returns at the first `await`, the block ends, and the assertions run
detached from the test that was supposed to be making them. Whether anything is
checked at all then depends on scheduling. Every value is now awaited into a local
before the block, which removes the question rather than answering it.

Nothing here caught that — the tests passed either way, which is the point. It was
noticed because two of them took six seconds, and a test that spends six seconds
on four assertions is doing something other than asserting.

### A check made twice, and a verdict that had gone stale

`DNSUDPClient`, three tests, seven mutants closed and two shown equivalent — and
the round began by measuring instead of writing, which is what made it short.

**The first thing planted was a mutant a test already existed for.**
`UdpClientBehaviorTests.Spoofed_Response_Does_Not_Kill_The_Pending_Query` asserts
RFC 5452 §4.2 exactly: a wrong-ID datagram is ignored and the genuine reply still
awaited. Turning the `||` of the ID guard into `&&` makes that guard a no-op for
any datagram of two octets or more — and the test stays green.

It stays green because the ID is checked **twice**. Whatever gets past the
pre-filter reaches `DNSInfo.ReadResponse`, which compares the ID again and returns
`Invalid`, and the caller answers `if (!response.IsValid) continue;` — the same
`continue` the pre-filter would have taken. Moving the `<` to `<=` likewise changes
only *where* a two-octet datagram is dropped. Neither changes what the client does
or how long it waits: the difference is one parse and one log line.

So both of line 386's mutants are equivalent, and the reason is a property worth
having rather than a redundancy to trim. The file's own comment says the check and
the reaction have to be decided together — and it decides them twice, the same way
both times. `UdpDatagramAcceptanceTests` asserts the behaviour both readings
produce: a two-octet datagram carrying a matching transaction ID must not end the
query. Three of the four attributes RFC 5452 §9.1 wants matched are not merely
wrong in such a datagram but absent, and the one that is present is the one
sixteen guessable bits long.

**And line 282 was not a gap at all.** `resourceRecordTypes.Count == 0` guards the
default to ANY, and planting `!= 0` fails sixteen of the suite's tests, because
every query with explicit types turns into an ANY query. The sweep recorded it
surviving, and the sweep was right when it ran: the tests that catch it were
written afterwards, several of them in the rounds above. **A verdict has a date**,
and for a block still being worked, an open row can mean "nobody has closed this"
or "nobody has re-measured". Planting first tells them apart for the price of one
build, which is cheaper than the test it saves writing.

The rest is the empty-query answer. `DNSServiceName.IsNullOrEmpty()` treats null as
empty, so the site is reachable, and five of its six fields go down the way the
three sites in `DNSClient` did — AA and RA by §4.1.1, the others pinned as
behaviour. The sixth is 268, `RecursionDesired`, and it stays open as **finding
60**, which turns out to be five sites and not three: `DNSUDPClient` has two of its
own, and they write *opposite* literals for the same field. One of them is wrong
for every call, and there is no call for which both are right — which is the
clearest evidence available that no value was ever chosen.

Line 317 is `Serialize(ms, UseCompression: false)`. Two types at one name make two
questions, so the second name is a candidate for the pointer RFC 1035 §4.1.4
describes — legal on paper, and nothing sends it. Whether the flag reached the
question section at all was genuinely unknown before the mutant was planted. It
does, and the test catches it.

### Where 2xx ends, and a boundary a stricter rule already covers

`DNSHTTPSClient`, four tests, three mutants closed and one shown equivalent.

RFC 8484 §4.2.1 ties a DNS response to the status *class* rather than to one code:

> A successful HTTP response with a 2xx status code [...] is used for any valid
> DNS response, regardless of the DNS response code.

One sentence, two rules, and a client can break them in opposite directions. A
**300** carrying a perfectly good DNS answer has to be refused on the status
alone — §5 adds that a DoH client should "use the same semantic processing of
non-successful HTTP status codes as other HTTP clients", and for those a 3xx is a
redirection, never a payload. A **203** has to be accepted, which is the whole
reason the sentence says 2xx and not 200: RFC 9110 §15.3.4 gives 203 to a payload
a proxy has transformed, and the resolver behind that proxy still answered.

Testing either needed a status code the suite's own DoH server could not send, so
`ScriptedDoHServer` gained a `StatusCode` property — the way `StrictContentType`
and `JSONResponse` were added before it. `SecureTransports` drives the same server
and its 164 tests are unchanged.

**One line's three mutants die three different deaths.** Line 834 decides two
things at once: the JSON API's `?type=` holds one value, so two types need two
requests, while a question section holds as many as it likes. One mutant fails
the test. The other two do not survive either, and the reason is worth keeping:
`QueryHTTPMultiTypeJSONAsync` calls `QueryHTTP` once per type, and `QueryHTTP` is
the method holding the guard — so a guard that fires on a *single* type recurses
into itself without bound. Both `>= 1` and `||` make a one-type JSON query fan out
to itself, the stack overflows, and the test host dies. **A dead process is not a
failed assertion**, and the sweep reads it as `PARSE-ERROR` and would file it as
unmeasured forever. It is recorded as closed with the mechanism named, because a
program that does not terminate is caught by any test at all.

#### A test written backwards, and the guard it made unreachable

`body.Length < 12` guards the response body, and twelve octets is a whole DNS
message — RFC 1035 §4.1.1 gives the header exactly that size. So the first version
of the test asserted that a bare header is *read*, and expected the NXDOMAIN those
twelve octets carried.

It is refused instead, and correctly. A twelve-octet body has QDCOUNT zero, and
RFC 5452 §9.1 has a resolver match a response to "Query ID, Query name, Query
type, Query class". With no question section there is nothing to match. **Being
well-formed is not the same as being an answer to this question.**

Which settles the guard as well: its boundary cannot be reached from outside at
all. At exactly twelve the stricter rule behind it refuses the same message, and
the two readings differ only in whether `Invalid` or `Failed` says so — and those
two agree on the response code, on `IsValid`, on `IsTimeout` and on every empty
section. Equivalent, with that reason, and the test became the rule that makes it
unreachable.

Reading the failure was its own mistake. `Assert.Multiple` reported both
assertions and the output was cut before the second, which made the result look
like a third code path rather than plain `DNSInfo.Invalid`. One diagnostic line
settled it in one run — which is the cheaper move than a third read of the source,
and it took two reads to remember that.

### Eighteen fields nobody had read

Three places in `DNSClient` hand back a `DNSInfo` that no server sent: no servers
configured, a cached NSEC already proving the name absent (RFC 8198), and every
server query having thrown. Each builds the object by hand, and the sweep reported
**all eighteen of their fields surviving** — which is the same observation as
nobody ever having read what these answers say.

RFC 1035 §4.1.1 settles two of the six wherever the message came from. AA
"specifies that the responding name server is an authority for the domain name in
question section"; RA "denotes whether recursive query support is available in the
name server". No name server responded, so there is nothing to be an authority and
nothing to offer recursion, and `false` is the only honest value for either. The
other three — TC, `IsTimeout`, `IsValid` — are pinned as behaviour and say so where
they appear: the last two are Hermod's vocabulary, not the RFC's.

Ten of twelve, at the two sites a black-box test can reach. The third needs every
server query to *throw* rather than time out, and a timeout produces a `DNSInfo`,
so its six stay open with that written down rather than guessed at.

The sixth field is **finding 60**: a literal where a variable belongs. §4.1.1 on
RD — "this bit may be set in a query and is copied into the response" — and
Hermod's own field is named `RecursionRequested`, which says the same in different
words. All three sites write `RecursionDesired: true` while the caller's value sits
in a parameter of the very method they are in, and forty lines further down that
same method uses it properly for the query that does go out. A caller asking with
recursion off is told recursion was requested: the client misreporting the one
thing in the exchange it knows for certain.

Its test is red and carries `KnownIssue`, which is **why lines 521 and 673 stay out
of the ledger**. The sweep excludes red tests, so a `KnownIssue` test closes
nothing; recording them would be recording the fix rather than the measurement.

#### A mutant that outlived its own run

After the verification script planted its twelve mutants it restored the sources
and did not rebuild, so the build output still held the last one — line 680,
`IsTimeout: true` at the NSEC site. Three consecutive full suite runs then
reported the same failure at exactly that field, which read as a deterministic
interaction and was a stale binary judging itself.

That is worth setting beside the flake in the round below, because from the
outside the two look identical and are not. Four hundred milliseconds of margin
was a real timing fault *in the test*; this was a correct test reading a poisoned
*binary*. The first is fixed by removing the clock, the second by rebuilding, and
telling them apart needed the diagnostic that made the difference disappear.
`sweep_folder.py` prints "sources restored and rebuilt" for precisely this reason;
the verification scripts do it now too.

### Following an alias, and the guard that only one query can see

`DNameFollowingTests` covered the DNAME half of the chase in detail — which names
a DNAME rewrites and which it must leave alone. The CNAME half had **nothing**:
whether an alias is followed, whether the record at the end of the chain reaches
the caller, whether a query for the alias itself stops where RFC 1034 §3.6.2 stops
it, and how often a client asks again after SERVFAIL.

| line | what it decides |
|---:|---|
| 1549 | the retry loop runs while `attempts <= MaxRetries`, so `MaxRetries + 1` questions |
| 889 | a client told not to follow asks once and returns the alias |
| 890 | and a response that is not NOERROR is not a chain to walk |
| 901 | the guard that declines to chase when the caller asked for the alias |
| 980 | both mutants: the record at the end must reach the caller, and an NXDOMAIN carrying the CNAMEs that led to the absent name is a denial showing its working |

The retry count is countable because **SERVFAIL is an answer rather than silence**:
nothing at the transport retransmits, so every datagram was that loop's decision.
It is taken at two settings, because one number is equally consistent with a loop
that ignores `MaxRetries` and happens to agree at the default. RFC 2308 §2.1
describes the NXDOMAIN-with-CNAMEs packet that 980 turns on.

**The test written for 901 did not kill 901.** Asking for CNAME is stopped twice
over: the outer guard declines to chase, and even without it the answer *is* a
CNAME, so the inner `hasRequestedType` test sees the type that was asked for and
stops anyway. The mutant is invisible there. It shows only under ANY, where a
CNAME is not "of type ANY", nothing downstream notices, and the chase runs —
turning "everything here" into "everything somewhere else". The test that catches
it asks ANY at an alias and counts one question. Written down because the first
version was green, plausible, and evidence of nothing.

1489 stays open and out of the ledger: it is the retry inside the cookie-rejection
path, no test here reaches it, and it was planted and seen to survive rather than
assumed.

### The cache read by itself, and four hundred milliseconds that were not margin

`DNSCache` is the one cluster in this block a black-box suite has an unobstructed
claim on: a cache has inputs and outputs, needs no network, and the class is fully
public.

`CacheExpiryTests` records in its own comments why the scripted-server route
cannot reach the read filter — the cache both filters expired records on read
**and** sweeps them on a timer, either of which produces the same answer from
outside, so a mutation of one is covered by the other. Building the cache with an
hour between sweeps leaves the filter as the only thing that can reply. That one
line of setup is what turned five lines from unreachable into measured:

| line | what it decides |
|---:|---|
| 702 | the root is among the zones an unqualified name is tried against — RFC 8198's own headline case, since the root zone is NSEC-signed |
| 745 | one NSEC whose next name is its own owner is a zone holding nothing but its apex (RFC 4034 §4.1.1); that equality is the only place the wrap rule is decided by one |
| 671 | a refetched NSEC must replace the range it supersedes, or the wider stale gap goes on denying names that now exist |
| 518 | an expired answer must not be served beside a live one, both mutants |
| 519 | and the same for an authority record |

Line 572 goes down equivalent rather than open: `soa.Minimum < soa.TimeToLive ?
soa.Minimum : soa.TimeToLive` is RFC 2308 §5's minimum written as a conditional,
and the mutant moves the comparison to `<=`, which changes only the case where the
two fields are equal — where both arms return the same number. The test for the
rule is there and checks it from both sides, which is worth having and is not what
closes the line.

Line 671 is closed on two different grounds, because the ledger keys on `(file,
line)` and cannot say "one of the two". Its `logical-or-to-and` is what the
replacement test kills. Its `le-to-less` is a different thing and no test reaches
it: `e.Expiry <= now` against `<` differs only when a stored expiry equals, to the
tick, a `Timestamp.Now` read at a later call than the one that computed it. Killed
and unreachable, on one line.

#### The clock that had to come out

Two of these were first written with a one-second TTL and a wait of 1400 ms. The
authority one then failed twice in a full suite run and passed on the third: four
hundred milliseconds is not margin when ninety other tests are holding sockets
open, and **a test that answers differently depending on what ran beside it is not
evidence about the code**.

So the clock came out entirely. RFC 1035 §3.2.1 and §4.1.3 both say of the TTL
field: "Zero values are interpreted to mean that the RR can only be used for the
transaction in progress, and should not be cached." A zero-TTL record reaches its
end of life at the instant it is constructed, so it is already past by the time
anything reads it — no waiting, no margin, and a stronger statement than the
original: not "this expired in time" but "this may not be served from a cache at
all". Each now has a live control beside it, because "one answer came back" is
otherwise equally consistent with a cache that only ever returns one.

RFC 2181 §8 was the first citation reached for the zero-TTL rule and does not
contain it. It was checked before it was written down.

### The prediction that was wrong, and what being wrong said

Pass 2 put the 393 survivors and the 5 timeouts to the other seven projects in
401 minutes and killed **14**. That is 3.5%.

| block | pass 2 killed elsewhere |
|---|---:|
| `server` | 37% |
| `tsig` | 33% |
| `core` | 23% |
| `records` | 13% |
| `dnssec` | 5.6% |
| `client` | **3.5%** |

The lowest of any block, and the opposite of what was written here before the run
started. The reasoning had been: every conformance project talks to its server
through `DNSClient`, so the wider bench should catch a great deal.

It does not, and the reason is the suite's own design. The projects talk to
Hermod's servers over the suite's raw wire — `RawDnsWriter` out, `RawDnsReader`
back — precisely so that Hermod never supplies both halves of a verdict. Hermod's
client is barely on the path at all. **The low number is not a thin bench; it is
the bench being independent**, measured from the other side.

That has a consequence for the 246 gaps below, and it is a question rather than an
answer: a suite that deliberately does not use Hermod's client may not be able to
close gaps in it at all from here. The lane that could is `interop`, which drives
Hermod against foreign servers and `dig` — four projects and 131 tests, of which
98 run today and 33 skip. Which of the 246 are structural in that sense is not
known yet, and the first cluster worked will start to say.

The 33 were put down here as "none of which run while Docker is down", which was
wrong twice over and worth correcting rather than quietly fixing. The daemon is
up — 26.1.5 inside the Debian WSL instance, which is exactly where the tests look
for it, since they reach it through `Wsl.Run(..., asRoot: true)` rather than
through a Windows client. What is missing is the **images**: `cznic/knot`,
`coredns/coredns`, `mvance/unbound` and `zonemaster/cli`, together 185 MiB
compressed. Every one of the 33 skips says so in its own message, and
`ForeignServerFixture` deliberately does not pull on demand — "a test run that
quietly downloads a hundred megabytes is a test run whose first failure is a
timeout somewhere unrelated". The diagnosis had come from running `docker info`
in a Windows shell that has no `docker` client at all, and reading "command not
found" as "daemon down".

### 246 real gaps, and the one that vanished

| file | gaps |
|---|---:|
| `DNSClient.cs` | 68 |
| `DNSHTTPSClient.cs` | 54 |
| `Cache/DNSCache.cs` | 37 |
| `IDNSClient.cs` | 33 |
| `DNSUDPClient.cs` | 29 |
| `DNSTLSClient.cs` | 13 |
| `DNSTCPClient.cs` | 11 |
| `DNSKeepalivePolicy.cs` | 1 |

`IDNSClient.cs` is worth a note because it looked alarming and is not: 98 mutants
and 1 killed, which reads like a file nothing enters. 90 of its survivors turned
out to be `#region` directive text, default parameter values on an interface
declaration, and `ConfigureAwait` — `noise-region`, `noise-default` and
`host-only`. 33 remain. A file can be almost entirely made of places these
operators cannot meaningfully change.

**And one mutant is missing from that table.** `DNSClient.cs:558` was recorded
`PARSE-ERROR` in pass 1 — no verdict. Pass 2 reads pass 1 and carries forward the
rows that say `SURVIVED` or `TIMED-OUT`; a `PARSE-ERROR` matches neither, so the
row never entered pass 2, and the classifier reads pass 2. The line is neither
killed nor surviving. It is simply gone, and nothing printed a warning, because
the warning that exists — `unmeasured-*` — only fires for rows that reach the
second pass.

This is the third variant of one failure mode, and worth naming as such: **a
mutant with no verdict disappearing through whichever door has not been shut
yet.** First the classifier read only `SURVIVED-EVERYWHERE` and dropped four
other verdicts. Then the ledger's `listed()` matched bare line numbers and would
have closed three of those falsely. Now the row does not reach the classifier at
all. Each door was found by looking for it after the last one; none was found by
the harness noticing.

Every block was checked for the same hole: `client` has the one `PARSE-ERROR`,
and the ten timeouts across `client` and `server` are carried correctly. One
line, and a door to shut.

The door is shut. `sweep_wide_folder.py` now decides by what is *finished* rather
than by a list of what is not: `SETTLED = ("KILLED", "BUILD-FAILED")`, and every
other row goes to the second pass. Stated that way round on purpose — a verdict
name nobody has thought of yet lands on the re-measure side, which costs a run,
rather than on the dropped side, which costs a line and says nothing. The rule
was checked against the file before it was trusted: 398 rows under the old test,
399 under the new one, and the difference is exactly the `PARSE-ERROR`.

**And the line turned out to be dead.** Re-measured across all seven other
projects, `DNSClient.cs:558` comes back `KILLED-ELSEWHERE` — something in another
project's tests already catches it. It was never one of the 246; it was a mutant
with an answer that nobody had gone to collect. Which is the least dramatic
possible ending and the reason the hole was worth closing anyway: the cost of
losing a row is not that a gap goes unfixed, it is that nobody can tell which of
the two it was.

## The result: the server

Measured against Hermod **`cc8323d5`**, `libs/Hermod/Hermod/DNS/Server/**`, judged
in pass 1 by Server and in pass 2 by the remaining seven projects.

| | |
|---|---:|
| mutants | 361 |
| not viable (would not compile) | 63 |
| killed by Server | 106 |
| killed by another project | 69 |
| survived everywhere | 122 |
| never finished | 1 |
| real gaps | **115** |

**Pass 2 earned its keep here, where for DNSSEC it bought nothing.** It caught 69
of the 195 survivors handed to it — better than one in three, against 21 of 63 for
`tsig` and none at all for `dnssec`. The difference is how many projects touch the
folder. Everything that speaks to a server runs through `DNS/Server`, so a
mutation the Server tests miss has seven more chances to be seen; DNSSEC has
exactly one judge and there is no second opinion to be had.

Where the 115 are:

| file | gaps | what it is |
|---|---:|---|
| `DNSServer.cs` | 36 | the listeners: binding, the transports, the sockets |
| `ZoneDenialOfExistence.cs` | 15 | what an authoritative server proves absent |
| `InMemoryDNSZone.cs` | 14 | the zone itself: lookup, wildcard, referral |
| `DNSOverHTTPSServer.cs`, `DNSOverHTTP2Server.cs`, `DNSOverHTTPSResource.cs` | 23 | DoH |
| `DNSMessagePipeline.cs` | 10 | what a message meets on the way in and out |
| `AuthoritativeDNSRequestHandler.cs` | 8 | the answer itself |
| `DNSServerOptions.cs`, `DNSCookies.cs` | 9 | the options, and cookies |

### A SIG that covers a type, and a file that answers nothing

RFC 2931 §3 identifies the whole mechanism by a single field: a SIG(0) is
*"identified by having a 'type covered' field of zero"*. A SIG record with any
other value is an ordinary RFC 2535 signature over an RRset, travelling in the
additional section where a transaction signature would sit. It authenticates
nothing about the request, so the request is unsigned and has to be served as
one — and a server that fed it to verification instead would refuse an ordinary
message on the strength of a record the sender is entitled to include.

The test signs a query properly and then changes that one field, locating it
through the suite's own parser rather than by counting octets. The signature
stops matching, which is the point: nothing may look at it.

`DNSMessagePipeline.cs:419` carries the same operator twice and the two mutants
now have different answers, which is what was predicted and is why the line was
left open two rounds ago rather than claimed as equivalent. The first connective
guards a null `TryStripSIG0` cannot produce and stays. The second is the
type-covered test itself, and it is now dead. The ledger keyed on file, line and
operator then and could not say *one of two*, so the line was filed under the
round that closed half of it, and this paragraph carried which half. It keys on
the occurrence now: the second `||` is killed by this round, and the first is
equivalent, for the reason line 418 is — see *One row per mutant*.

### DNSServer.cs, where a black-box suite has nothing to say

Thirty-six gaps, half of them `ConfigureAwait(false)`, and of the other eighteen
**not one is closeable by a test from outside**. That is not a failure of imagination; it is what the file is.

Five are equivalent outright. `length > sharedBuffer.Length` cannot fire in
either reading: the buffer comes from `ArrayPool.Shared.Rent(UInt16.MaxValue)`,
which allocates at least that much and in practice the next power of two, while
`length` is a `UInt16`. The two `DualMode = false` lines say in their own comments
that they are unobservable while the IPv4 listener is bound, which the round on
the four timeouts had already confirmed from the other direction. And the two
mutations of `bound.Count < endPoints.Count && !portChosenBySystem` change which
runs write a warning to the log and nothing that reaches a socket.

The remaining thirteen are real mutations that this suite cannot reach, and each
for a different reason, which is the interesting part:

| | |
|---|---|
| the bind retry policy — six lines | reachable only through a port race, and a race is not a test |
| the "no IPv6 on this host" filter | needs a host without IPv6 |
| two multicast socket options | the multicast listener is switched off in every fixture |
| `leaveInnerStreamOpen` | a resource lifetime, visible only through exhaustion |
| a zero `TCPReadTimeout` | a configuration nothing sets |
| the two DoH port-collision tests | start-up validation, and no RFC says what a server does when two of its own listeners want one port |

A conformance suite judges what comes back on the wire. This file decides how the
socket that carries it was opened, and almost nothing about that survives the
journey to an answer. Naming that is worth more than thirteen tests that would
each assert a configuration this suite chose itself.

### Both edges of a window, and a length that was never the one deciding

Nine gaps in the two smallest files left. Three fall, all in `DNSCookies.cs`, and
the five in `DNSServerOptions.cs` are open for a reason worth naming.

RFC 9018 §4.3 sizes the replay window: a server *"SHOULD allow cookies within a
1-hour period in the past and a 5-minute period into the future"*. A period **of**
an hour — so a cookie exactly an hour old is inside it, and one exactly five
minutes ahead is too. Both edges belong to the window, and a comparison one step
out shortens it by a second at each end.

That one is asked of the function directly, which is a departure from the house
rule and so gets its reason written down. The seam is already there — `Create`
and `Validate` both take the moment to use — the running server takes its clock
from the wall, and what is measured is a window against the timestamp *inside* the
cookie. From outside the edge cannot be reached at all. What the test asserts is
the window, not the keyed hash beneath it; the hash is what the tests around it
exercise, over the wire, against a cookie this process did not make.

**The length check took two attempts, and the first one is the lesson.** RFC 7873
§4.2 gives the Server Cookie *"a variable length, from 8 to 32 octets"*, so a
COOKIE option of 16 to 40 is well formed whatever a server mints. Hermod mints
sixteen. Every other legal length arrives and has to be turned away as a cookie
that does not check out — not as a malformed option, which is the other side of a
line the existing length test already covers with 7, 9, 15 and 41 octets of
*option*, none of which reach the validator at all.

The first version of the test sent those lengths as octets of zero, and the
mutant survived it. A cookie of zeros carries a timestamp of zero, so the replay
window rejected it fifty-six years late and the length never became the check
that mattered. The timestamp is in the clear and an attacker sets it freely, so
the test now sets it too — and with the window satisfied, a nine-octet server
cookie carries the mutant past the length check and into a read off the end of
the array.

Both of those were predictions that came out wrong in the same round, and neither
was about the RFC: the first missed which check fires first, the second missed
which of two guards the version octet belongs to. `160` stays, because the
version is inside the eight octets the hash is computed over — a cookie with the
wrong version has a MAC that cannot match, so the explicit check decides nothing
the comparison below it does not decide again.

**And the five options.** `EnableUDPUnicast`, `EnableUDPMulticast`,
`EnableTCPUnicast`, `EnableTLSUnicast`, `UseCompression` — every one a real
mutation, and none of them reachable, because every fixture that builds a
`DNSServer` states all five. The suite always has an opinion, so the defaults
never apply. Reaching them means a fixture that deliberately withholds one, which
is a decision about what this suite should assert rather than an omission.

Worth one line while passing, and not acted on: **`EnableUDPMulticast` defaults to
true**, so a server built with no opinion joins a multicast group. No RFC forbids
it and nothing here asserts it either way.

### A media type named in order to exclude it

Twenty-three gaps across the three DoH files. Three fall, and two of them are the
same sentence of RFC 9110:

> a value of 0 means "not acceptable"

`application/dns-message;q=0` names the one media type this server has, in order
to rule it out. It is a refusal written as a mention, and to anything that
compares media types and stops there it looks exactly like a request for that
type. The `AcceptsDNSMessages` check reads the quality first and says so in its
own comment, and both halves of that check — the comparison and the `return
false` under it — were unwatched.

**The existing test aims one step short.** It sends `Accept: application/json`,
which is refused before the quality is ever consulted: the type simply is not the
one on offer. §12.4.2's case is the other one, where the type *is* on offer and
the field withdraws it.

The third is the ceiling. A DNS message is at most 65535 octets, because that is
what RFC 1035 §4.2.2's two-octet length prefix can count — so 65535 is the
largest one allowed rather than the first one too many, and a comparison one step
out refuses the largest message a client may legitimately send.

**Only the inside of that boundary can be asked for.** One octet more never
reaches the check at all: the HTTP layer declines the body and resets the
connection — `ENHANCE_YOUR_CALM` over h2 — so the 413 the resource would generate
is written for a request that cannot arrive. The test says so, and asks for the
half that can be wrong in a way anyone would notice.

### Twenty that stay, and two tests that closed nothing

Two of the four predictions came out. The other two are worth more than the two
that did.

**A test can assert the right status for the wrong reason.** The empty-POST test
asks for 400 and gets 400 — with the mutation in place as well, by a different
route. The HTTP layer hands an empty array and never a null, so the first half of
`queryBytes is null || queryBytes.Length == 0` is dead, and the second is
redundant with the parser below, which refuses a nought-octet message anyway. The
test states something true and cannot tell the two paths apart, which is not the
same as stating nothing.

**And a 405 is not always the same 405.** The other test sends a PUT and asks for
a body with the refusal, which is RFC 9110 §15.5.6 and §6.4.1 and which nothing
had asked for. It killed nothing, because the line it was aimed at answers a
different case: `'{methodText}' is not an HTTP method this server knows` fires
where `HTTPMethod.TryParse` returns null, and that happens only for a name that
breaks §9.1's token syntax — an unknown but well-formed name becomes a new
`HTTPMethod` and is refused further along as a method this *resource* does not
allow. A `:method` that breaks the token rules is refused by the client stack
before it reaches a socket. The branch is unreachable from any client this suite
can drive; the test stays, because what it asserts is true and was untested.

The rest divide as before. Six more are unreachable guards — the body-read guard
whose comment warns of a wait that cannot happen, a `:path` beginning with a
question mark where HTTP/2 requires a slash, the 500 path, and the SOA minimum
whose two branches return the same number where the comparison could differ.
Seven are `ConfigureAwait(false)`. Six are options of the embedded HTTP server —
`AutoStart`, `DisableMaintenanceTasks`, certificate revocation — which no
specification about DNS constrains, and which are the same case as
`InMemoryDNSZone.Remove`: real mutations in code this suite has no standing to
judge.

The last is `ServeHTTP11ViaALPN && certificate is not null`, and it is open for a
third reason again: the DoH fixture does not offer that switch, so both readings
build the same renderer. Reaching it means new fixture surface for a behaviour no
RFC asks for, which is a decision rather than an omission.

### A conditional that was a comment, and the first open finding

`DNSMessagePipeline.cs:374` looked like the most careful line in the file:

```csharp
ErrorResponse = TSIGSigner.BuildErrorResponse(
                    Buffer,
                    result.Error,
                    result.Error == TSIGSigner.BADTIME ? key : null
                );
```

RFC 8945 draws a sharp line there. §5.2.3: *"A response indicating a BADTIME
error MUST be signed by the same key as the request"*, with the server's clock
in Other Data so the sender can resynchronise. §5.3.2, for the other failures:
the server *"MUST NOT send back a signed error message"*. Two refusals that must
differ, and one conditional that appears to make them differ.

The mutation survived, and following that led to the answer: `BuildErrorResponse`
builds every refusal with `MAC: []` and `OtherData: []`, unconditionally. The key
reaches the record's owner name and algorithm and stops. When it is null the
fallback constructs an equivalent key from the request's own TSIG, so **both
readings of that conditional emit identical bytes**. The line states an intention
the code below it does not carry out.

So the mutant is equivalent — and its ledger entry says when it stops being so.
The moment a BADTIME reply is signed, the two readings differ, and the test
written for the finding kills the mutation. An equivalence that expires is worth
more written down than a gap left open.

**And this is [finding 58](FINDINGS.md), the first to land open.** The existing
tests asked both refusals for their RCODE, which is the half they agree on;
nothing looked inside the TSIG, where §5 requires them to disagree. Hermod
answers BADTIME unsigned and with no server time, so a client with a drifting
clock is told what is wrong and not what to correct it to — and an unsigned
refusal can be forged by anyone able to send a packet, which is the class of
attack TSIG exists to close. The BADSIG half is already right.

Per [PLAN.md §9](PLAN.md) the test stays red as the tracking signal. It carries
the `KnownIssue` category, and the sweep now excludes that category: a test that
fails for a documented reason fails for the mutant and the clean tree alike, so
while it is open it can detect nothing, and leaving it in would have stopped
every future run at `baseline is not clean`.

### Four edges, and eighteen lines that say why they cannot move

Two files and twenty-two gaps. Four fall, and how the other eighteen divide is
the more useful half.

**The edge of the requestor's buffer, which is consulted twice.** RFC 6891 §6.2.3
calls the advertised payload size *"the number of octets of the largest UDP
payload that can be reassembled and delivered in the requestor's network stack"*.
A message of exactly that many octets is therefore one the requestor can take:
the boundary belongs on the inside. The server checks it once for the whole
answer and again for each shortened one it tries on the way down, and both
checks were unwatched.

The suite already asked whether an oversized answer gets truncated. That question
is satisfied by a response of *any* size as long as TC is set, so it said nothing
about where the edge is.

The new tests compute no sizes at all. They ask once to learn what the server
produces, then ask again advertising exactly that many octets — so the assertion
holds whatever the records encode to, and no arithmetic in the test file can
drift away from the wire.

**And what survives the shedding.** §6.1.1 has no exception for the case where
nothing could be kept:

```csharp
for (var count = answers.Length - 1; count >= 0; count--)
{
    ...                                   // AdditionalRRs: responseOPT
    if (bytes.Length <= limit) return bytes;
}
return Serialize(new DNSResponse(..., AnswerRRs: [], AdditionalRRs: []));
```

Read the bound as `count > 0` and the loop never tries the empty answer, so a
single oversized record falls past it into the return below — which drops the OPT
record with everything else. The difference is not "fewer answers". It is an EDNS
response that stops being one: a truncated reply without an OPT tells the client
the server does not speak EDNS, and the retry may then be made without it, taking
the DO bit with it.

**And twelve octets.** RFC 1035 §4.1.1's header is twelve octets, which is the
shortest message that can be answered at all — the transaction id is in the first
two, and the reply needs nothing else. One octet of slack in `if
(RequestBytes.Length < 12)` turns a FORMERR into silence, and silence is what a
client reads as *server unreachable*: it retries, backs off, and moves to the
next name server, when the truth was that its own query was malformed. The
existing test for a truncated request sends a header **plus** a fragment of a
name, so it stays clear of the edge.

### The handler, where nothing fell and that is the answer

Eight gaps in `AuthoritativeDNSRequestHandler.cs`, no kills, and three different
reasons.

**Two are dead code.** `HasValidServerCookie`'s `return false` for a server with
no cookie secret has one caller, whose condition opens with
`DNSCookieSecret is not null` — the line answers for a state the method is never
in. And `FollowCanonicalNames` returns early for QTYPE CNAME and ANY, but it is
called only where the store answered `NoData`, and a node holding a CNAME answers
`Found` to a query for CNAME or ANY. The guard is correct, its own comment says
why, and it cannot be reached.

**Two are limits no specification names.** The CNAME chain stops at sixteen and
the DNAME redirection at sixteen; read as seventeen, both still terminate and
both are still conformant. RFC 1034 §4.3.2 warns that a chain may loop and gives
no number, and RFC 6672 §2.2 calls *"fairly lengthy valid chains of DNAME RRs"*
legitimate. Same category as `DNSSECValidator.cs:863`.

**Four are `ConfigureAwait(false)`**, which joins the eight already open in the
DNSSEC block: not equivalent, and with no reading a test host can take, because
there is no synchronization context there for the two to differ about.

**A prediction was wrong here, in the same way as the last one.** `237` was
expected to fall to the two new CNAME tests. It did not, and the reason was four
lines away in a *different method*: the caller. The round before that, `371`
survived because the answer lived in a call made before it. Reading a function
without reading its call sites has now produced two wrong predictions in two
rounds, from opposite directions.

The two tests stay regardless. RFC 1034 §3.6.2 states the restart rule and then
takes one case back out of it — *"The one exception to this rule is that queries
which match the CNAME type are not restarted"* — and the existing test asked that
of `alias`, whose target holds no CNAME. A server that wrongly restarted would
look for a CNAME at the target, find none, and return the same single record. The
rule was being tested at the one name where it cannot show.

### One `||` whose two halves disagree

`DNSMessagePipeline.cs:419` carries the same operator twice and gets no ledger
entry, because its two mutants have different answers:

```csharp
if (!SIG0Signer.TryStripSIG0(Buffer, out var unsigned, out var sig) ||
    unsigned is null || sig is null || !sig.IsTransactionSignature)
```

`TryStripSIG0` has one `return true` with both outputs set above it, so the null
terms cannot decide anything and turning the first `||` into `&&` changes nothing
that can arrive. Turning the second one into `&&` drops
`!sig.IsTransactionSignature` from the expression entirely — and a SIG record
whose type covered is not zero, which RFC 2931 §3 says is not a transaction
signature at all, would then be sent to verification instead of served as the
unsigned request it is. One dead guard and one real gap under one key. It stays
open until the second has a test; closing it now would close both.

### The bit that gates three other answers, a bare DS, and the last candidate of a walk

Fourteen gaps in `InMemoryDNSZone.cs`. Five fall.

**Three of them were one line written three times.**

```csharp
if (DNSSECOK && Zone.Denial is not null)
```

An authoritative server arrives at RFC 4035 §3.2.1 from four directions — a
wildcard answer, a wildcard holding no such type, a plain NODATA, and "no such
name" — and the same gate stands at each. One test covered it, asking
`zz.dnssec.test.` with the DO bit clear, which is the fourth. The other three
carried the identical condition with nothing watching it. §3.2.1 does not single
out the NXDOMAIN case: a server answering a query with the bit clear *"MUST NOT
perform any of the additional processing described below"*, whatever the answer
turns out to be.

**A referral that works perfectly for everyone who is not checking.** §3.1.4
leaves no room: *"the name server MUST return both the DS RRset and its
associated RRSIG RR(s) in the Authority section along with the NS RRset"*. The
call is `WithSignatures(delegationSigners, atDelegation, true)`, and read as
`false` the DS goes out bare. The delegation still works, the child still
answers, every name under it resolves — for anyone not validating. A resolver
that *is* validating holds a DS it cannot believe, and the correct response to
that is to call the whole child Bogus. The failure is invisible exactly until it
matters.

That test writes its zone out record by record, signature included. Nothing in it
verifies the signature — selecting and sending it is the server's whole job here
— and a fabricated one keeps the test independent of which key material happens
to be on disk this month.

**And the last candidate of a walk.** RFC 6672 §2.3 lets a DNAME share an owner
name with an NS RRset in exactly one place: *"DNAME RRs MUST NOT appear at the
same owner name as an NS RR unless the owner name is the zone apex."* Every DNAME
in this suite sat below the apex, which is the ordinary case and also the easy
one — the walk up from QNAME finds it with labels to spare. At the apex it is the
**last** candidate that walk will ever consider, so `labels.Length - skip >=
apexDepth` read as `>` loses it and nothing else. A zone whose entire purpose is
to mirror a name space somewhere else then answers as though the DNAME were not
there, for every name it holds.

The same section draws the other line — *"such a DNAME cannot be used to mirror a
zone completely, as it does not mirror the zone apex"* — so the second test asks
the apex for itself and gets its SOA. A walk that started one step too *high*
would pass the first test and fail that one.

### Nine that stay, and only two of them equivalent

**Two are provably the same value.** `489` is
`signingKeys is null || !SignaturesExpireAt.HasValue`, and the two fields are
assigned once each, six lines apart inside `Sign`, with no path between them that
can fail — so they are null together and set together, and where both operands
always agree, `||` and `&&` cannot. `894` is `return Records.Length > 0`, where
`Add` never creates an empty list and `Remove` drops the key the moment its list
empties: a `TryGetValue` that succeeded has found records.

**Seven are not equivalent, and six of those are not this suite's to close.**
They sit in `Remove(DomainName, Type?, Class?)`, and the mutations are real
enough — `&&` read as `||` removes records matching the type *or* the class
rather than both, and `==` read as `!=` removes everything except what was named,
which is a zone quietly destroying itself. None of it is reachable. Hermod
answers every opcode but zero with NOTIMP, so there is no RFC 2136 dynamic update
and no query that edits a zone; nothing in Hermod's own DNS code calls `Remove`;
and neither does this suite. It is public API with no consumer, and a black-box
conformance suite has no specification to hold it to. Writing tests for it would
be writing Hermod's unit tests inside a suite that exists to do something else.
They stay open, and the reason is written here rather than hidden in a ledger
entry claiming they are equivalent.

The seventh is `SignaturesExpireAt.Value - DateTime.UtcNow > Before`, one more
for the list of **boundaries that need a seam**. An RRSIG's expiration is a
whole number of seconds and `UtcNow` is not, so the one instant where the two
readings differ cannot be reached from outside. Only a `Now` parameter makes it
reachable, which is what the four in the DNSSEC block are waiting for and what
Hermod has twice accepted on request.

### A zone that holds nothing but its own apex

Fifteen gaps in `ZoneDenialOfExistence.cs`, and the file turns on one sentence of
RFC 4034 §4.1.1: *the value of the Next Domain Name field in the last NSEC record
in the zone is the name of the zone apex*. A zone with one name has one NSEC,
which is therefore both the first and the last — so its next name is its own
owner, and the span it describes is everything below the apex rather than an
interval inside it.

```csharp
var above = CompareCanonical(Name, owner) > 0;
var below = CompareCanonical(Name, next)  < 0;
var wraps = CompareCanonical(owner, next) >= 0;

if (wraps ? (above || below) : (above && below))
    return nsec;
```

Read `wraps` as `>` instead of `>=` and a chain of one record stops wrapping.
Every name below the apex is then neither strictly after the owner nor strictly
before the next, the covering search finds nothing, and the NXDOMAIN goes out
with no proof at all — which a validating resolver has to treat as Bogus rather
than as absent. Every other test here works with chains of three names or more,
where owner and next always differ. That is why nothing noticed.

This is not a contrived zone. It is what a signer produces for an empty one: a
name held away from the world, or a zone that has just been created.

The test writes the zone out record by record rather than signing it, which buys
two things. The NSEC is *stated* rather than produced, so what is measured is the
server's selection of it and nothing else. And with no RRSIG travelling beside
it, the duplicate check in `Collect` has nothing to hide behind: in an apex-only
zone the two halves of §3.1.3.2 — that the name is absent, and that no wildcard
could have answered — resolve to the same single record, and the RFC asks for it
once. The NSEC3 hash is computed in the test too, for the reason the rest of this
file already gives: a test that hashed the way the server hashes would agree with
it where both were wrong.

Three of the fifteen fall. The wrap at 311, the duplicate check at 597, and the
hash comparison at 443 — that last one only in the NSEC3 zone. `CompareHashes`
walks the shorter of the two arrays and answers by length if it reaches the end;
two identical twenty-octet hashes are the only call where it *does* reach the
end, and a bound one too generous reads past it.

**The fourth prediction was wrong, and that is the part worth keeping.** `371` is
the NSEC3 twin of `311`, the same mutation on the same expression one screen
down, and it was expected to die with it. It survived. The NSEC3 form of
`ForNameError` asks for a *matching* record before it asks for any covering one:

```csharp
Collect(proof, MatchingNSEC3(closestEncloser));
Collect(proof, CoveringNSEC3(NextCloser(QName, closestEncloser)));
Collect(proof, CoveringNSEC3(Wildcard(closestEncloser)));
```

In a one-record zone the record the covering calls would return is the record the
matching call already returned, and `Collect` drops the duplicate. The answer is
identical whether the wrap works or not. The NSEC branch two screens up has no
matching call — only two covering ones — so the same mutation empties the proof
there. **Same operator, same expression, same zone, opposite verdicts**, and the
difference is four lines away in a different method. Reading the two as
symmetrical because they look symmetrical is what the measurement caught.

### The twelve that stay, and why they are three different things

Twelve equivalences in one file is more than any round so far, which is reason to
separate them rather than wave at them.

**Two compute the same value.** `445` is `Left[i] < Right[i] ? -1 : 1` under an
`if` that has already established the two differ, and less-than cannot disagree
with less-or-equal where equality is excluded. `565` is
`Skip >= Labels.Length ? "." : String.Join('.', Labels.Skip(Skip)) + "."`, where
at equality the second branch joins nothing and appends the dot — which is the
dot the first branch returns.

**Eight guard a state no caller produces.** Every call of `CoveringNSEC` and
`CoveringNSEC3` passes a name the zone does not hold; that is what those calls
are *for*. So a name equal to an owner, or to a next name, never arrives, and the
strictness of the comparison is never consulted — `306`, `307`, `369`, `370`.
RFC 4034 §4.1.3 wants it strict all the same: a name equal to an owner is
*matched*, not covered, and proving it absent would be proving a lie. `333`,
`352` and `424` guard nulls their callers cannot pass, and `528` tests whether
QNAME is its own closest provable encloser, which a name that exists cannot be.
Right, and unreachable — the same category as the eighteen guards in the `tsig`
block.

**Two are shadowed by a path that supplies the same answer.** `371` above, and
`466`, whose walk loses exactly the apex candidate and whose `return` below the
loop is the apex.

### Four mutants with no verdict, and what three of them turned out to be

Four came back TIMED-OUT rather than killed or survived. A mutant gets ten times
the clean run here, which is 120 s, and none of the four finished in it. A
timeout is a statement about the instrument, so each was planted by hand and one
test class — twelve tests, 144 ms clean — was run on its own:

| | with the mutant |
|---|---|
| `DNSServer.cs:374` `==`→`!=` | **12 of 12 failed**, 2 m 5 s |
| `DNSServer.cs:427` `==`→`!=` | **12 of 12 failed**, 2 m 5 s |
| `DNSServer.cs:718` `==`→`!=` | **12 of 12 failed**, 2 m 5 s |
| `DNSServer.cs:297` `false`→`true` | **still running after 600 s** |

Three of them are kills the harness could not afford to wait for. Each makes
every bind throw, and the fixture answers a server that publishes no endpoint by
waiting five seconds and trying again — about ten seconds per test before it
gives up, which over the project's 140 tests is some twenty minutes against a
bound of two. The suite is red the whole way. It is simply never asked. Their
rows are corrected to KILLED, and `server-pass1.tsv.before-timeout-recheck`
keeps what was measured — the same treatment `DNSSECZoneSigner.cs:34`'s
PARSE-ERROR got, for the same reason.

The fourth is a different animal and keeps its TIMED-OUT, which is the true
verdict:

```csharp
for (var attempt = 1; ; attempt++)
{
    var bound  = new List<T>();
    var retry  = false;              // planted as true
    ...
    if (!retry) { ...; return bound; }
    foreach (var listener in bound) Release(listener);
}
```

With `retry` stuck true the loop binds every endpoint, releases them all and
starts again, for ever, at full speed and with real socket calls. It runs inside
a background listener task and reads no cancellation token, so `Stop()` cannot
reach it: every fixture that gives up leaves one more of them spinning. Nothing
on Hermod's public surface reports this — `listenerTasks` is private, `Start()`
returns successfully with every listener doomed, and a caller can only infer the
failure from an endpoint that never appears, which is what the fixture's own
comment already says it has to do.

**And that the loop terminates at all is not visible from the loop.** `for (;;)`
is bounded only because `retry` is set in exactly one place — an exception filter
three levels down that also tests `attempt < attempts`. It is correct. A reader
has to go and find that out.

One more went the other way, and it is the reason to check both directions.
`DNSServer.cs:330`'s `&&`→`||` also timed out in pass 1, and pass 2 then gave it
SURVIVED-EVERYWHERE — which says the other seven projects miss it and says
nothing at all about the block's own judge. Run on its own it passes 12 of 12 in
132 ms: the filter it guards needs a `SocketException` before it is reached at
all, so pass 1's timeout was a hiccup and not a slow red. Corrected to SURVIVED,
and it stays a gap.

### A default is noise when nothing on the wire reaches it

The triage calls a parameter default noise. The DNSSEC block needed an exception
for two of them, which are listed by name because no pattern can tell "the usual
value" from "the safe value". This block has four, and the interesting part is
that **none** of them needed the exception — for two different reasons, and the
difference is worth more than the verdict.

```csharp
Boolean  DNSSECOK            = false,     // IDNSZoneStore.cs:182, InMemoryDNSZone.cs:510
Boolean  ServeHTTP11ViaALPN  = true,      // DNSOverHTTP2Server.cs:271
Boolean  RequireDNSCookies   = false)     // AuthoritativeDNSRequestHandler.cs:90
```

The first three are unreachable. Every caller of `Lookup` passes `DNSSECOK`
explicitly — the handler computes it from the request's DO bit, per RFC 4035
§3.2.1, and the suite's one direct caller writes `DNSSECOK: true` — so the
default sits on no path that a wire test can travel. The ALPN one is sharper
still: the **same** default one overload up, at `DNSOverHTTP2Server.cs:191`, is
killed by SecureTransports. The policy is pinned; line 271 only repeats it for a
convenience overload nothing in the suite calls.

`RequireDNSCookies` is reachable and still not policy. Six fixture sites do
construct the handler with the default, but the branch it guards has four
conjuncts:

```csharp
if (DNSCookieSecret is not null &&
    RequireDNSCookies           &&
    ReadRequestCookie(Request) is not null &&
    !HasValidServerCookie(Request))
```

and none of those six sets a cookie secret, so the branch is dead whichever way
the flag reads. The two tests that do exercise it pass the flag explicitly. And
RFC 7873 §5.2.3 leaves the choice to the server: nothing in the specification
says the default must be permissive, which is what separates this from RFC 5155
§6's opt-out, where the default decides what every zone proves.

So the rule the two blocks together give is not "defaults are noise" and not
"defaults are policy". **A default is noise when no wire path reaches it, or when
no RFC constrains it. It is policy when the suite's own fixtures run on it and a
specification has something to say about which way it should read.**

---

## The result: DNSSEC, measured again

The first measurement of this block, in the chapter below, was taken at Hermod
`53f20591`, and in twelve rounds every gap it found was closed but one. Then
the validator was rewritten. The fixes for findings 65 and 67 to 73 made it
verify the signatures it used to only look for, read a denial only from records
whose signatures verified, and call an answer Insecure only where a delegation
proves it. `DNSSECValidator.cs` went from 1270 lines to 2163, and none of the
new ones had been swept.

Measured against Hermod **`bbbf88b6`**, the same folder and the same two
passes, in a worktree of its own: the sweep writes its mutants into Hermod's
source for three and a half hours, and any other build of that checkout in the
meantime would have built them too.

| | `53f20591` | `bbbf88b6` |
|---|---:|---:|
| mutants | 227 | 323 |
| not viable (would not compile) | 35 | 60 |
| killed by Dnssec | 102 | 196 |
| killed by another project | 0 | **0** |
| survived everywhere | 85 | 67 |
| refused by the harness | 5 | 0 |
| real gaps | 75 | 47 |
| host-only | 9 | 19 |
| declared equivalent | 9 | 9 |
| **open** | 1 | **38** |

The first column is the first sweep as its ledger counts it today; the table in
its own chapter says 84 real gaps because it was written before `host-only` had
a name. Sixty-seven mutants survived, and the classification had 66 rows until
it learned to tell occurrences apart: line 693 carries two `==`, and the triage
kept one row per file, line and operator. It has 67 now, and the second column
says 47 real gaps — see *One row per mutant*.

The verdicts are `results/dnssec-pass1.tsv` and `dnssec-pass2.tsv`, classified
in `dnssec-classified.tsv`. The first sweep's files moved to
`results/dnssec-53f20591/` unchanged, and the ledger tables that closed its
gaps stay in the history of `make_closed_folder.py`. None was carried over by
number, and none needed to be: a gap a test had closed is killed by that test in
the new pass 1 and never reaches the classification. Thirty-nine of the
sixty-five were killed again, and twenty-five sit on lines the rewrite replaced,
whose successors were measured as new mutants. The sixty-fifth is below.

**Pass 2 bought nothing here, again**, and for the reason the first chapter
gives: DNSSEC is touched by one project, and there is no second opinion
available for this code.

Where the 38 are:

| what | open | lines |
|---|---:|---|
| what may count as the proof that a delegation is unsigned | 14 | `DenialOfExistence.cs` 157–259, `DNSSECValidator.cs` 1406–1423 |
| the DS step of the walk up from an answer | 6 | 720, 1178 (two), 1202, 1203, 1350 |
| the walk down from the anchor, for an answer that came unsigned | 7 | 1572, 1681, 1692 (two), 1693, 1713, 1733 |
| a CNAME synthesised from a verified DNAME | 7 | 684, 685 (two), 687, 689, 693 (two) |
| the rest | 4 | `DenialOfExistence.cs` 300, 370; `DNSSECValidator.cs` 1101, 1854 |

### The proofs nobody forges

The tests that came with findings 72 and 73 say what a proof is *for*: an
answer below a proven unsigned delegation is Insecure, a missing DS without a
proof is Bogus. What survives is the other half — what the proof itself has to
be — and almost every row is a refusal no test asks for.

`match is not null && IsDelegation(match)`, read as `||`, takes the NSEC at the
child's name as proof whether or not its bitmap holds NS. RFC 6840 §4.4 says the
validator "MUST check for the presence of the NS bit", and the method's own
remarks say why: without it the genuine NSEC of any ordinary name proves a
zone cut there unsigned, and an attacker who invents the cut and signs below it
with a key of their own gets Insecure instead of Bogus. `IsDelegation` read with
`||` at 259 is the same hole from the other side. The opt-out conditions at 165
and 166, and the parameter set at 246 and 247 that an NSEC3 has to share to be
part of the chain at all, are the same story for NSEC3.

In `DenialSignedBy`, `rrSet.Count > 0 && rrSetSigs.Any(...)` read as `||` puts
every NSEC in the authority section into the proof whether its signature
verifies or not, and the `&&` at 1423 read as `||` accepts a signature that is
inside its validity window and verifies nothing. That is finding 70, *a denial
was read from NSEC records nobody signed*, one path over: the DS path came with
the fixes for findings 72 and 73 and makes the check finding 70's fix made, and
no test of it hands the validator an NSEC whose signature does not verify.
`NameBelow`'s check on the DS RRset's own signature, at 1692 and 1693, is the
same shape on the way down.

### The walk down, and a name it never asks about

`ProveUnsigned` starts at the closest anchor and asks about every name between
there and the owner, one label at a time. `index >= 0` read as `> 0` stops one
step short and never asks about the owner itself — which matters exactly when
the owner *is* the unsigned delegation, an A record at the apex of an unsigned
child. The test that proves a delegation unsigned asks about `www.u.p.test`,
one label below `u.p.test`, and no test asks about the delegation's own name.

### A CNAME with nothing behind it

`SynthesizedFromAVerifiedDNAME` lets an unsigned CNAME through when a verified
DNAME of the same answer implies it, by RFC 6672 §2.2's substitution. Every
condition inside the search survives, `return false` read as `true` among
them, which would count a CNAME as synthesised from a DNAME nobody verified or
one it does not even lie under. They survive because **no test hands the
validator a DNAME at all**. The suite's DNAME tests ask what Hermod's server
sends and what its client follows; the one that validates a DNAME answer is
`delv`'s, and it judges the server. The function's first line, which refuses
anything that is not a CNAME, is caught — it runs on every unsigned record —
and the search behind it has never been given anything to search.

### Two lines that had been closed

**`CoveredByATrustAnchor` lost its caller.** The first sweep's round on it,
*Two readings that fail in opposite directions*, killed both mutations of its
first condition, through `ValidateAsync`'s branch for an answer with no proof. The
fix for finding 72 replaced that branch: `ProveUnsigned` picks the closest
anchor itself. The predicate is left with two callers in the DS step of the walk
up, and from there one of its two readings is still caught — `&&`, the root
anchor that covers nothing — and the other is not. `!=` makes an anchor below
the root cover every name there is, and the test that would see it needs that
anchor and a signed zone outside it whose DS is missing. The function did not
change, and its test is still green and still right. What changed is that
nothing reaches the line through the door the test was written for.

**`DenialOfExistence.cs:300` was never closed at all.** The first sweep recorded
it `KILLED`, one failing test of 260, and so it never entered the
classification. Planted again at `53f20591`, with fresh fixtures because that
revision's own have expired and a baseline that is green first, it fails
nothing. It cannot: `skip <= labels.Length` against `<` decides whether the root
is tried as a closest encloser, and `FindMatch` compares hashes, so the root
matches only an NSEC3 whose owner is the hash of the root — which exists only in
a root zone signed with NSEC3. No test signs one and no fixture is one. Whatever
failed that day had nothing to do with the line, and the first ledger's one open
line was two.

**A kill is one red test, and the harness never asks which.** It is the right
rule: a test that fails is a test that noticed. But 51 of the 196 kills here,
and 28 of the first sweep's 102, rest on a single failing test, and one of those
28 was a test failing for its own reasons. A kill by one test, on a line no test
could reach, is the shape to suspect.

### What carried over

**All nine equivalent mutants survived again**, on lines whose text did not
change, and each argument was read again against the new code rather than moved
with its number — what makes a mutation equivalent is usually a caller, and the
callers changed. All nine hold. Two are worded anew: `GetParentZone`'s last
caller asks only whether the answer is null, and `Covers` has gained a caller
that sits behind the same NODATA loop as the others.

**The depth limit is still open**, at 1101 now, for the reason it always was:
both readings are conformant, because no RFC names a limit.

**`host-only` went from nine to nineteen**: twelve awaits in the new code, and
two gone with the code they were in. The measured blocks hold 117 of them now.

### A CNAME the DNAME has to account for

Six rows, and all six fall to `DNameValidationTests`: four answers built from
BIND's `dname.dnssec.test`, whose `redirect` DNAME and the A record at
`host.target` are signed by `dnssec-signzone`, and a CNAME written out by hand
beside them, because a synthesized CNAME is never signed and a forged one is
the point.

RFC 6672 §5.3.1 makes the validator's job two checks: "verification of the
DNAME RR and then that the CNAME was properly synthesized is sufficient proof."
The first test is the answer a server gives for `host.redirect`, and it is
Secure. Without it a validator could refuse every DNAME redirection there is,
and every other test here would still pass. The other three are answers the
DNAME does not explain, each from the RFC:

- **A target rewritten.** §5.3.4's own attack, `foo.bar.example.com CNAME
  bla.bla.example`. The DNAME still verifies; it just no longer accounts for
  the CNAME beside it.
- **A CNAME at the DNAME's own name.** §2.3: "the owner name of a DNAME is not
  redirected itself", and the same section rules out a CNAME there at all.
- **A CNAME across a label boundary.** §2.2: "Only whole labels are replaced",
  and its table has the row `ab.example.com.` under `b.example.com.`, no match.
  The forgery is `abredirect` pointing at `a.target`. That is what a check that
  cuts the owner's length off the end of a string, and takes the character
  before it for a dot, would accept. Pointed anywhere else, it would fail on the
  targets and say nothing about the boundary.

One of the three wrong answers needed more than "not Secure". At the DNAME's
own name the substitution, run anyway, has no labels left to keep, and three of
the mutants then fail on their own arithmetic. That surfaces as Indeterminate,
and only a test that asks for Bogus tells it from the refusal it replaced.

All seven mutants of the six rows were planted one at a time and run against
the whole project. Each failed at least one of the four tests, and none failed
anything else.

**The `dnssec` block: 46 real gaps, 6 closed, 9 equivalent, 31 open.**

### What proves a delegation unsigned, and who may say so

The other thirty-one rows are one question asked from three places: the
proof that a delegation is unsigned. That is the one claim that lets a chain of
trust stop short of an answer without the answer being Bogus, so it is the claim
an attacker wants believed — every signed RRset that can be made to look as
though it lies below an unsigned delegation can be stripped and still pass as
Insecure. Twenty-seven fall to new tests, three are equivalent, and one stays
open.

**The step up from a signed answer** (`UnsignedDelegationTests`, the first
three; `TrustAnchorSetTests`; `KeySetAuthenticationTests`). RFC 4035 §5.2 wants
the DS "authenticated using some DNSKEY RR in the parent's apex DNSKEY RRset".
The walk learns the parent's name from the DS RRset's own signature, so a DS
signed by `o.example.` for `c.p.test.` has to be refused by name. Followed, it
would climb into a zone no anchor covers and come back Insecure. A DS the child
signed for itself would lead back to the child, round and round until the depth
limit said Indeterminate — which is why the tests ask for Bogus rather than for
anything but Secure.

A proof that the DS is absent is the parent's too ("MUST use the parent NSEC
RR"). And it counts only once the walk has authenticated the parent's keys
above it. Taken at the word of the key set it came with, it would let anyone
who can answer two queries call any signed zone below an anchor unsigned.

`CoveredByATrustAnchor`, the line that had lost its caller, has a test that
reaches it again: *Whether a missing DS is a forgery depends on the anchors*. It is the twin of
the test that used to reach it, for a signed answer. And the key set's own
signature is held to §5.3.1's first condition, "the same owner name". Nothing
false gets through by moving it, and that test's remarks say so; the rule is
still the rule.

**The walk down for an unsigned answer** (`UnsignedDelegationTests`, the next
four). An A record at `u.p.test.`, the apex of the unsigned child, is the one
answer where the delegation is the owner itself. A walk one step short never
asks about it. Every earlier test had its unsigned delegation directly below the
anchor. On the internet it almost never is, so the walk now crosses a signed
zone cut on its way down: the DS checked, its signature checked, the child's key
set checked, and the next proof read with the child's keys. It is tried once with
a DS whose signature `p.test.`'s keys do not verify. And it goes on through a
name of the zone that is no zone cut — an ordinary name, and an empty
non-terminal, which is what a `_tcp` label or the second level of a registry
is.

**What the proof has to be** (`UnsignedDelegationTests`, the last three;
`Nsec3DelegationProofTests`). RFC 6840 §4.4 names its attack: reuse "an NSEC or
NSEC3 RR matching a non-delegation name to spoof an unsigned delegation at that
name". The genuine NSEC of `www.p.test.` does that, and its SOA bit is clear as
well as its NS bit, so a check of either bit alone lets it through. The proof's
signature has to verify, which is finding 70's rule on another path. It has to
carry the zone's own name as signer: a signature made with `p.test.`'s key in
`u.p.test.`'s name is `u.p.test.`'s.

The NSEC3 forms of the same proof are:

- a record matching a delegation, read only from the reference chain. Its decoy
  is built like the one in `DenialProofTests`;
- an opt-out span below an ordinary closest encloser;
- the same span below an "ancestor delegation", which RFC 6840 §4.1 says "MUST
  NOT be used to assume nonexistence of any RRs below that zone cut".

**The root as closest encloser.** `skip <= labels.Length` decides whether the
root is tried, in the walk that reads the denial (300) and in the walk that then
reads its bitmap (218). For a top-level domain the root is the only ancestor
there is. So the root zone is signed with NSEC3 here, by hand, and a TLD in one
of its opt-out spans is proven an unsigned delegation.

The same zone was meant to deny `zz.` as well, and that test found finding 76.
At the root the wildcard is `*.`, and `DomainName.ParseLenient("*.")` throws.
The stripped wildcard label leaves an empty string where the root's `.` should
be. The validator throws from `VerifyNSEC3`. The server catches the same
refusal on purpose and sends the name error without the wildcard's cover. The
server's tracker then found finding 77 on its way: the zone signer cannot sign
a root zone with NSEC3 at all. The five trackers were red at `bbbf88b6`, and
Vanaheimr/Hermod#162 fixed both; FINDINGS.md has the rest.

**Three are equivalent**, and the ledger says why:

- 1178, `proof != Insecure || provenBy is null`. Every return of
  `ProveNoDelegationSigner` pairs Insecure with a parent and every other verdict
  with null, so `&&` cannot differ.
- 1422, `rrSet.Count >= 0`. It adds an empty set, which is nothing.
- 370, the guard in front of the empty-non-terminal clause. Where it differs —
  the root — the clause asks whether a name trimmed of its dots ends in one.

**One stays open**: the depth limit at 1101, for the reason it always had.

All thirty-one mutants of these rows were planted one at a time against the
whole project. The twenty-seven failed the tests written for them and nothing
else, and the four above survived.

**The `dnssec` block: 47 real gaps, 34 closed, 12 equivalent, 1 open.**

---

## The result: DNSSEC

*The first measurement, and the twelve rounds that closed it. Its line numbers
are `53f20591`'s.*

Measured against Hermod **`53f20591`**, `libs/Hermod/Hermod/DNS/DNSSEC/**`, judged
in pass 1 by Dnssec and in pass 2 by the remaining seven projects.

| | |
|---|---:|
| mutants | 227 |
| not viable (would not compile) | 35 |
| killed by Dnssec | 102 |
| killed by another project | **0** |
| survived everywhere | 85 |
| refused by the harness | 5 |
| real gaps | **84** |

**Pass 2 bought nothing here, and that is the finding about the shape of the
suite.** For `tsig` it caught 21 of 63 survivors, because transaction security is
something every other part of the stack touches. DNSSEC is touched by exactly one
project, so a mutation the DNSSEC tests miss is a mutation nothing sees. There is
no second opinion available for this code.

Where the 84 are:

| file | gaps | what it is |
|---|---:|---|
| `DNSSECValidator.cs` | 47 | the chain of trust: RRSIG, DS, the walk, RFC 5011 |
| `DenialOfExistence.cs` | 19 | NSEC and NSEC3 proofs |
| `DNSSECZoneSigner.cs` | 10 | what a signed zone is made of |
| `DNSSECSigning.cs` | 3 | the algorithms |
| `DNSSECCanonical.cs`, `DNSSECSigningKey.cs` | 4 | canonical form, key handling |

Fifty-seven of them are branches, which is the highest proportion of any block so
far. This is code that decides, and half of what it decides is unwatched.

### A rule the triage was missing, again

The classifier calls a parameter default noise, because most of them are: a
default is usually the usual value, and changing it changes nothing about what
the code can do. Two in this block are not.

```csharp
public sealed record NSEC3Parameters(Byte[]   Salt,
                                     UInt16   Iterations   = 0,
                                     Boolean  OptOut       = false)
```

RFC 5155 §6's opt-out leaves insecure delegations out of the NSEC3 chain. As a
default it decides what every zone signed without an opinion proves — and the
mutation that flips it survives the whole suite. The other is
`DNSSECSigningKey.Generate`'s `KeySigningKey = false`: a key made without an
opinion is a zone signing key, and the two sit at different places in the chain.

These are listed by name in `classify_folder.py` rather than matched, because no
pattern can tell "the usual value" from "the safe value" — the name can, and a
rule that cannot be written down should not be pretended into a regex. The list
is the second exception the triage has needed, after the `[NotNullWhen]` one, and
both were found the same way: by reading what the sweep had thrown away.

### One verdict the harness could not read

Pass 1 reported `DNSSECZoneSigner.cs:34` as PARSE-ERROR — the test run produced no
summary line it could parse, which is not a verdict either way. It was re-run on
its own: the mutant builds, the suite runs, 256 pass and nothing fails. The
verdict is SURVIVED and the first attempt was a hiccup in a forty-four-minute run.

The row was corrected in `dnssec-pass1.tsv` and the file as it was measured is
kept beside it as `dnssec-pass1.as-measured.tsv`, which is the same treatment the
contaminated pass-2 file got in the records block. A result that is quietly
rewritten is not a measurement any more. Both are in `results/dnssec-53f20591/`
since the block was measured again.

---



### The three files nothing else had reached

Six gaps in three small files, none of which any other round had gone near, and
the last of the block that a test can take.

**A DNSKEY's RDATA is a public key.** RFC 4034 §2.1 says so, and every reader of
one holds nothing else: a validator learns keys off the wire and never sees a
private half. Asking a key object for its private parameters is not a milder
request that merely returns more — a key that has only the public half refuses
it outright. So an encoder written that way works perfectly in the signer's own
process, where the key was just generated, and throws in **every validator that
ever reads a DNSKEY back**. Two lines, one for RSA and one for ECDSA, and the
test strips both keys to their public parameters and asserts the encoding is
unchanged.

**RFC 3110 §2's exponent length has a boundary nobody reaches.** One octet when
it fits, otherwise a zero octet and a two-octet length — so 255 octets is the
last exponent written the short way. Real keys use 65537, three octets, which is
why the comment beside the code already said the long form "is exactly why
implementations get it wrong".

Getting there needed a key object that holds parameters and nothing else. Windows
CNG refuses to import a 255-octet exponent at all — *Unknown error
(0xc1000001)* — and it is right to refuse, because no such key is usable. But
the question is what the **encoder** writes when handed one, and §2 answers that
whether or not a platform will hold the key. A four-line `RSA` subclass returns
the parameters it was given and refuses the private half, which reaches the
boundary and, as a by-product, is also a key with no private half at all.

**Two names carry a labels field of zero** (RFC 4034 §3.1.3 counts neither the
root's null label nor a leading asterisk): the root apex, which has no labels,
and a name synthesised from the root zone's own wildcard `*.`, whose asterisk is
the one label there was. RFC 4035 §5.3.2 reconstructs the signed name from that
count, and the two must not be reconstructed the same way — one is signed under
its own name and the other under `*.`. A reconstruction that confused them would
hand the verifier octets the signer never hashed, and would do it only for the
root zone, which is the one zone every validator has an anchor for.

**The canonical comparison runs out of octets on exactly two inputs**: when one
RDATA is a prefix of another, and when two are equal. RFC 4034 §6.3 puts the
shorter first and calls the equal pair equal, and those are the only two cases
where the loop reaches its bound rather than returning early — so a bound one
step too far reads off the end of the array there and nowhere else. Both
functions are public and pure, and neither had a test of its own: they were
reached only through a signature that verified or did not, which says nothing
about why.

**And a CDS RRset of two records is a rollover, not a contradiction.** RFC 8078
§4's delete signal is one record and nothing beside it, which is why a sentinel
standing next to ordinary records is refused — but the refusal has to be about
the sentinel and not about the count. §3's algorithm rollover has the child
publish a DS for the old key and the new one at once, and a parent that read
"more than one record" as the contradiction would refuse every rollover it was
asked to make.

---

### Two readings that fail in opposite directions

What was left of the validator once the chain, the denial path and the probe had
been taken: the anchor set, the RRset an RRSIG covers, and the arithmetic above
the root.

**The anchor set is two public lines and one private predicate**, and between
them they decide whether a name is inside the island of trust at all. That
decision is what turns a missing signature into a verdict: RFC 4035 §4.3
separates Bogus from Insecure, and the separation is not about the answer but
about whether the resolver had grounds to expect a signature. An answer with no
proof from a zone under an anchor is what stripping the records looks like; the
same message from outside every anchor is an unsigned zone going about its
business.

`CoveredByATrustAnchor` had two mutations, and **they fail in opposite
directions**:

```csharp
return anchorName.Length == 0 ||
       name.Equals  (anchorName, ...) ||
       name.EndsWith("." + anchorName, ...);
```

Inverting the first test makes **every** name covered by any anchor at all, so
every unsigned zone becomes a forgery. Turning the first `||` into an `&&` makes
a **root anchor cover nothing** — and the root anchor is the one a resolver
actually ships with. The empty name there is not a name that fails to match; it
is the one that matches all of them. Three anchor sets and the same empty answer
pin all of it, including the "at or above" that has to include "at": an anchor
for exactly the queried name covers it, and a validator looking only for a strict
suffix would stop trusting the very zone it was handed an anchor for.

The removal API is the same identity rule one place further out. RFC 4034 §5.1's
"not a unique identifier" is why every lookup in this library matches on tag
*and* algorithm, and `RemoveTrustAnchor` is where a caller asks for that match by
hand. Matching on either half would retire one key by removing every anchor that
shares its algorithm — for a resolver holding the root's current and incoming
keys, the whole store.

**An RRSIG covers one RRset**, which RFC 4034 §3 means as one owner name and one
type together. Gathered by type alone, every record of that type in the message
joins the signed data and the signature fails over octets its signer never saw.
The consequence is not theoretical: an attacker who cannot forge a signature
would not need to, because adding one unsigned A record beside a signed one would
make the genuine answer fail to validate.

**And the root has no parent.** The walk asks each parent for the current zone's
DS, and above the root there is nobody to ask, so a chain that climbs all the way
up without meeting a configured anchor has ended and ended in failure. Read as
its own parent, the root does not send the walk into a loop — the depth limit
never comes into it. It asks the root for the root's own DS, gets no answer, and
reports the delegation unsigned, turning "this chain reaches no anchor I hold"
into "this zone is not signed". Three zones are needed to show it, because the
walk has to take the step twice.

**One more equivalent, and it is the line directly below the one just closed.**
`dotIndex < 0` answers `"."` for a zone of one label; `<=` would also answer it
when the first dot is at index 0. The string being tested is `Zone.TrimEnd('.')`,
and a name beginning with a dot has an empty leading label — which a
`DomainName` cannot hold and which trimming the other end cannot produce.

---

### The reasoning around a span, rather than the span itself

Two earlier rounds took the arithmetic of a single record: strictly above the
owner, strictly below the next, and the last record of a chain wrapping. What was
left is everything around it — which records may be put together into one proof,
and how many names a proof has to deny before it is one.

**Which records.** RFC 5155 §8.2: a validator "MUST ignore NSEC3 RRs with ...
different values" for hash algorithm, iterations or salt. A zone being re-signed
publishes two chains at once, and a record of the old one is hashed by a
different function — its spans are about a different space. The decoy that shows
this is the shape that matters: **its owner name is the hash of the queried name
under the reference record's salt**, so it looks like a match, while its own salt
field says it was computed under another. One decoy kills both halves of the
comparison, because it shares the algorithm and the iteration count and differs
only in the salt.

**And what counts as a record at all.** An NSEC3's owner name is the base32hex of
a hash (RFC 5155 §3); a record whose leftmost label is missing carries none.
`Base32HexDecode("")` answers with an empty array rather than refusing, so "no
hash" and "the empty hash" are one keystroke apart — and the empty hash is the
lowest value there is. A record reaching from it to the highest covers the whole
space: **one record proving the absence of every name in the zone.**

**How many names.** RFC 4035 §5.4 makes an NXDOMAIN proof two statements. The
first says the name is not in the zone; the second says no wildcard could have
synthesised it. A validator that stopped after the first would refuse answers the
zone is willing to give, and one that accepted any record at all as the second —
which is what inverting the wildcard match does — would prove NXDOMAIN from half
the evidence.

**The last one is the one worth having for its own sake.** The walk that looks
for the wildcard climbs from the queried name towards the root, and its bound is
`skip <= labels.Length`. Shortened to `<`, a **one-label query runs no iterations
at all** — and a one-label query is a top-level domain. The root zone's NXDOMAIN
is the most-answered negative response there is, and its wildcard is the root's
own `*.`, reached at the first step of the walk and only there. So the test for
that bound is not a boundary exercise; it is "a TLD that does not exist is denied
by the root", which any resolver does thousands of times a day.

**Three gaps here are equivalent, and all three arguments are one line.**

```csharp
if (Left[i] != Right[i])
    return Left[i] < Right[i] ? -1 : 1;
```

The value that separates `<` from `<=` is exactly the one the guard above
excludes — twice, once in the hash domain and once in the name domain, the same
two comparison helpers that have now produced a killed mutant and an equivalent
one apiece. The third is `nsecs.Length > 0`, which is reached only when there is
no NSEC3 either: widened, it hands `VerifyNSEC` an empty array, where the NODATA
loop has nothing to iterate and every `Any(...)` is false. It returns NotProven,
which is the answer the next line gives anyway.

---

### The zone where the records are not the zone's

Every test the suite had of the signer ran against a zone with no delegations in
it. `Every_Authoritative_Rrset_Is_Signed` says so in its own failure message
— "a zone with no delegations" — and that is exactly the shape in which the
question does not arise.

A delegation is the one place where the records present are not the zone's own
data. RFC 4035 §2.2 is explicit: an RRSIG **MUST NOT** be generated for a
delegation's NS RRset or for glue, because the NS RRset is authoritative in the
*child* and the glue is a copy of the child's addresses kept so the child can be
reached. The DS is the exception in the other direction — the parent's statement
about the child's key — and so is the NSEC or NSEC3 at the delegation point,
which is what proves what the parent does and does not delegate.

Four mutations sat on that one expression, and each of the four is one way for it
to be wrong: sign the child's NS RRset, sign the glue, stop signing the DS, stop
signing the denial record. **A signer with any of them produces a zone that looks
signed.** The one that stops signing the DS breaks every chain of trust through
the zone; the ones that sign the child's records make signatures the parent has
no right to make.

All four are asserted in one test, with a control, because separately each would
also pass against a signer that signed nothing at all.

**And the same story one level up, where a key gets its job.** The two DNSSEC key
roles are a convention built on one bit: RFC 4034 §2.1.1 puts the Zone Key flag
at bit 7 and RFC 3757's Secure Entry Point flag at bit 15, which on the wire
makes a zone-signing key 256 and a key-signing key 257. The consequence is RFC
4035 §5.2: a validator authenticates the DNSKEY RRset with the DS from the
parent, and the DS covers the key-signing key — so the DNSKEY RRset has to be
signed by *that* key or the chain does not close.

Every other test of the signer generated its key with `KeySigningKey: true` and
stopped there, so the bit's reading, its default, and the split it drives were
all unwatched. Four more mutations: invert the reading, default to "key-signing",
swap which key signs what, and drop the fallback for a zone keyed with only one
of the two roles. That last one is the sharpest — a zone with no key-signing key
is unusual and legal, and RFC 4035 §2.2's requirement that the apex DNSKEY RRset
be signed does not soften for it.

The flag test asserts the numbers 256 and 257 rather than the property alone,
because **a reading of the bit that is inverted in both directions at once is
self-consistent**: the key would report the role it was asked for while
publishing the other one to the internet.

**Three gaps in the signer are equivalent, and this time the argument is a
proof rather than a search.** The walk that enumerates empty non-terminals opens
with a guard:

```csharp
if (dot < 0 || dot + 1 >= name.Length)
    break;
```

and two lines below it are the ones the comment there calls "belt as well as
braces". The braces are what make the belt unobservable. `dot <= 0` differs only
for a name beginning with a dot, which a `DomainName` cannot hold and which
stripping a label cannot produce. The other two let the walk take one more step,
and that step either leaves the name unchanged (no dot in it) or empties it (the
dot is last) — after which `name == Apex`, or `name` not ending in `"." + Apex`,
breaks before `owners.Add` is reached. The set of empty non-terminals is the same
under all three readings, and all three were run to confirm it.

---

### The other column of the table

One line, and the suite had read half of RFC 8624 §3.1 to get there.

```csharp
// Unknown algorithm
_  => false
```

`SignatureAlgorithmMatrixTests` takes every algorithm that table asks a validator
to implement and drives it against a zone BIND signed with it. That is the
**DNSSEC Signing** column and the implemented half of **DNSSEC Validation**. The
same table has rows whose validation column reads **MUST NOT** — 1 (RSAMD5),
3 (DSA), 6 (DSA-NSEC3-SHA1) — and beyond the table are the numbers IANA has
assigned nothing to, including the two private-use ranges of RFC 4034 Appendix
A.1.

Nothing watched the arm that answers for all of them. Flipped to `true`, **the
attacker picks the number**: a signature under algorithm 100 is any octets at all,
and they verify.

The construction is the sharp one, because "returns false" is also what a broken
verifier returns. The key, the data and the signature are the same three in the
control and in the case, and the signature genuinely verifies under the number it
was made with. Only the number changes. RSAMD5 makes the point best: it carries
its key in the same RFC 3110 form as RSASHA256, so there is not even an encoding
to hide behind — the refusal is the number being forbidden and nothing else.

**Which verdict a forbidden algorithm earns is a question the RFCs leave open**,
and the test says so rather than settling it. Hermod answers Bogus, because
`ValidateRRSig` returns Bogus for "did not verify" and this arrives as a failure
to verify. There is a reading that says Insecure, and it is not a weak one: RFC
6840 §5.2 requires a DS of an unusable algorithm to be disregarded and the
delegation "treated as if it were unsigned", RFC 8624's own introduction says
"the effect of using an unknown DNSKEY algorithm is that the zone is treated as
insecure", and **Hermod already applies exactly that reasoning one layer down**,
in `HasUsableDelegationSigner`, with a comment about the day a child moves to an
algorithm this code has not learned yet being "precisely when the answer must not
be an outage".

Neither RFC states the rule for an RRSIG, so the assertion is deliberately loose
— not Secure, without naming which of the other three — and the reasoning is
written into the test rather than into a finding. A validator answering Bogus
where Insecure was meant takes a zone off the internet for its users; that is
worth recording, and it is not worth claiming as a deviation from a rule nobody
wrote.

---

### A step the suite never had to take

RFC 4035 §5.2 is a move repeated: the DS in the parent authenticates the child's
key, and the parent's key is authenticated the same way one level further up,
until a key is reached that the resolver was configured to believe.

**Every test in this suite anchored the fixture zone with its own DS**, which is
the shortest chain there is. The first check inside `WalkChainOfTrust` succeeds
and the step is never taken — so five mutations sat on the part that takes it,
and every test this suite has over the chain of trust walked past all five.

Anchoring one level *above* the fixture forces it. The child half stays genuine,
BIND's signature over BIND's zone, verified before the walk is reached; only a
parent zone above it is constructed, and the walk has to fetch the child's DS,
verify the child's KSK against it, cross into the parent, and choose which of the
parent's keys to carry up.

Three tests: the step taken once and anchored above, an unsigned parent, and a
parent publishing two keys. They pin **which signature the step reads** (the one
over the DNSKEY RRset, not whichever RRSIG the message happens to carry), **what
an unsigned parent means** — Insecure rather than Bogus, the same distinction
RFC 4035 §4.3 draws and the same reasoning the file already applies to a DS RRset
with no usable algorithm — and **which key the signature names**, by tag and
algorithm together.

**The third test was green and proved nothing, and only the mutation said so.**
The decoy was published without the SEP bit, on the reasoning that it needed only
the same algorithm to be picked by the wrong reading. It was picked — and then
one line below the lookup the walk falls back to "whichever published key is a
SEP of this algorithm", which is the ordinary way a zone's signing key is found
from its zone-signing one. The fallback handed the right key straight back, the
verdict never moved, and the test passed for a reason that had nothing to do with
what it claimed. Giving the decoy the bit as well closes that door, and the
mutation died.

That is the second time this block has produced the same lesson from the opposite
direction. In the key-identity round a second path was expected to rescue a wrong
choice and did not, because the decoys carried the right digest. Here a second
path was not expected to and did.

**One gap in the walk stays open, and it is deliberate:**

```csharp
for (var depth = 0; depth < 20; depth++)
```

`<` against `<=` differs only for a delegation chain of exactly twenty-one zones.
Such a chain is legal — RFC 1035 §2.3.4 caps a name at 255 octets, which leaves
room for far more than twenty-one labels — so the mutation is reachable, and the
two readings disagree about whether that chain validates or comes back
Indeterminate.

**They are both conformant, and the reason is a negative that had to be looked
for rather than assumed.** The obvious move was to call this the same case as
LOC's hemisphere boundary in the records block. It is not: that pair was
eventually *decided*, because §5 of RFC 1876 prints the reference implementation
and settles it, and the passage about it further down is kept as a warning
against exactly this judgement — the prose had been read and the appendix had
not.

So the appendix was looked for. RFC 9364 is the DNSSEC BCP, whose job is to
catalogue the whole series; it names no limit on the depth of a chain of trust,
on the number of DS-to-DNSKEY steps, or on validator work, and cites nothing
that does. A resolver that follows twenty is as correct as one that follows
twenty-one, and a test would pin a number Hermod is free to change. **If the
number is ever to be asserted, it should first become something a caller can
read** — the move the hold-down constant already made, which is why
`AddHoldDownTime` has a test and this does not.

The two `ConfigureAwait(false)` gaps beside it stay open for the reason given
elsewhere: not equivalent, but with no reading from a test host.

---

### The same four checks, written twice

RFC 4035 §5.4 is one sentence long where it matters: "security-aware resolvers MUST authenticate the NSEC RRsets". A denial of existence is two claims — the chain
says the name is absent, the signature says the zone is the one saying so — and
an unauthenticated proof is a proof an attacker can write.

`ValidateDenialAsync` therefore repeats, on the authority section, every check
`ValidateAsync` makes on the answer section: **the validity window, the key the
signature names, the signature itself, and the chain up to an anchor.** Four
rules, implemented a second time on their own lines. Six mutations sat on them
and the suite watched none.

Two of the four had already been answered on the other side of the house, and
their twins fell to the same two ideas:

- **The window** is the twin of the comparison in the answer path, and it wanted
  the same `Now` parameter that one did. With the seam already in place, the four
  ways to be wrong by one second are four assertions. It matters more here than on
  the answer side, not less: an expired denial is a replay of "no such name" from
  before the name existed, and it is the one replay that costs nothing to obtain
  — every resolver on the internet has been handed one.
- **The key lookup** is the twin of the one in the answer path, and it fell to
  the same relabelled key: the tag covers the DNSKEY's flags, so the same key
  material under a different SEP bit is the same key with a different tag. Publish
  only that, anchor it with its own DS, and a validator matching on algorithm
  alone verifies the NSEC chain and calls the denial Secure.

**The other two are a shape the answer path does not have**, and they are the
interesting half:

```csharp
if (sigResult   != DNSSECValidationResult.Secure) return sigResult;
...
if (chainResult != DNSSECValidationResult.Secure) return chainResult;
```

Inverting either turns "stop if this half failed" into "stop if this half
passed". Each then reports Secure the moment its own check succeeds, and the
rest of the method — including the part that asks whether the records prove
anything — never runs.

That is two separate fail-open attacks, and the tests are named after them rather
than after the lines. One offers a **signature that proves nothing**: a single
genuine NSEC from the fixture, with its genuine RRSIG, for a question it says
nothing about. Every cryptographic check passes and the answer is still a lie —
which is what replaying a real denial for a different name looks like. The other
offers a **proof nobody vouches for**: the whole chain, proving exactly what was
asked, under a trust anchor whose digest is not the key's. A well-formed proof
from an unanchored zone must not come back Secure, or anyone able to sign a zone
could deny any name in it.

Both inversions fall to both tests, which is the useful part of the count: the
two checks are independent, and the two failures are independent, and each test
catches whichever early return it reaches first.

---

### The set a resolver ends up believing in

RFC 5011 is how a resolver's trust anchors change when nobody touches its
configuration, and it has two halves that fail in opposite directions. §2.4.1: a
new key is admitted only after thirty days of continuous presence, so that
whoever can answer for a resolver for an afternoon cannot install one. §2.1: a
revoked key is dropped at once and never admitted again, so that a key known to
be compromised cannot be put back by republishing it without the bit.

`ProbeForTrustAnchorUpdatesAsync` had ten gaps in it, and nine are closed.
**Three were not about the
anchors at all — they were about the `Boolean` the probe returns.** A caller
writes its trust store out when it is told the set changed, so `modified = true`
turned off loses a rollover at the next restart, and `if (removed > 0)` widened
to `>= 0` has a file rewritten every time a stranger's revocation goes past.
Eight tests already stood here and not one of them looked at the return value.

Two more are the matching itself. The removal finds an anchor by tag **and**
algorithm:

```csharp
a => (a.KeyTag == liveKeyTag || a.KeyTag == keyTag) &&
      a.Algorithm == key.Algorithm
```

Turning that `&&` into `||` drops every anchor that merely shares the algorithm.
For a resolver holding the root's KSK and the one being rolled in beside it, that
is the whole store on one revocation. No test had a second anchor to lose, so a
bystander is all it took — and the bystander is the assertion, not the key that
was revoked.

**And then the pair that needed the pending set to be visible at all.** The
hold-down only applies to keys the resolver does not already trust, which it
decides with the same tag-and-algorithm match:

```csharp
var isExisting = trustAnchors.Any(a => a.KeyTag    == keyTag &&
                                       a.Algorithm == key.Algorithm);
```

Both mutations of that line are invisible in the answer. A resolver that failed
to recognise a key it already trusts returns "nothing changed" — which is what a
correct one returns — and leaves `TrustAnchors` exactly as long. The two readings
differ in one place only: whether a hold-down was started. That is a month away
in `TrustAnchors` and immediate in `PendingAnchors`, which Hermod exposes and
which the fixture that was already here was already using. Both tests assert on
it, and each kills a different half of the condition: the key that is already an
anchor pins the `==`, and a key sharing a tag under another algorithm pins the
`&&`.

The last one is the `catch` around the whole probe. The stub could model a
resolver that answers "I do not know" — `Unreachable` sets `IsValid` to false —
but that is caught one line earlier, by the guard that reads the response. It had
no way to model a transport that fails outright. One `Throws` flag, which returns
a faulted task instead of an answer, and the `catch` has a test: a probe that
learned nothing must report no change, or a caller persists a trust store built
from an answer that never arrived.

**The tenth gap needed a seam, and is the fourth place in this library to need
the same one.**

```csharp
if (Timestamp.Now - pending.FirstSeen >= AddHoldDownTime)
```

`FirstSeen` is a clock reading taken at one probe and `Timestamp.Now` is another
taken at the next, so the difference between them is the real time the two probes
took plus whatever the test travelled. Moving the clock forward by exactly thirty
days still leaves the milliseconds, and `>=` and `>` differ only at exact
equality. No amount of travelling gets a test onto that instant, because the
instant is defined by two readings the test does not make.

`TSIGSigner.Verify` takes `UInt64? Now`, `SIG0Signer.Verify` takes
`DateTimeOffset? Now`, and `ValidateAsync` gained one for the validity windows.
`ProbeForTrustAnchorUpdatesAsync` is the fourth, and **one reading now serves the
whole probe** — the hold-down that is being checked and the hold-down that starts
in the same pass were two separate readings of `Timestamp.Now` before, which is a
thirty-day interval measured from two different instants. A caller that names
neither cannot stand on the boundary; a caller that names one stands on it
exactly.

With that, the boundary is an ordinary test: seen at `t`, refused at
`t + 30 days - 1s`, admitted at `t + 30 days`. It moves no clock at all, so it
also leaves nothing behind for whatever runs next — which the two hold-down tests
beside it, which do travel, have to undo in a `finally`.

Nine of the probe's ten gaps are closed. The tenth is `ConfigureAwait(false)`,
which is not equivalent — it decides where a continuation resumes — but has no
reading from a test host, which has no synchronization context for the two
answers to differ about.

### Eight tests that were already there

`TrustAnchorRolloverTests` was not a new file. It had eight tests in it — the
hold-down constant, a new KSK entering the hold-down instead of becoming an
anchor, repeated sightings not shortening it, a pending key dropped when the zone
stops publishing it, a ZSK never becoming a candidate, an unreachable root
changing nothing, a revoked KSK removed, and a revoked key unable to come back —
and this round began by writing a new fixture over the top of it.

**Nothing downstream of a test file notices tests that stop existing.** The
replacement was green, the mutation run reported a clean baseline, and six gaps
fell exactly as predicted. The eight tests that went missing were not killing any
of the mutants this round was aimed at, so not one number moved in the direction
of the mistake. What caught it was reading `git diff --stat` before the commit
and seeing 419 changed lines in a file that was supposed to be new.

The round was redone from the file that was there. The six new tests are
additions to it, in its own vocabulary — which is how the pending set came to be
used above: the fixture had been reading it all along.

---

### The two ends of a span that proves nothing is there

An NSEC says "between my owner name and my next name there is nothing". Both of
those names exist — they are owner names in the chain — so the span is open at
both ends, and RFC 4034 §4.1.3 adds that the last record of a zone points back at
the apex, so that one record's span wraps around the end of the ordering.

Five mutations sat on those four lines. Four of them fell to five tests built
from NSEC records made by hand, because a signer will never produce the shapes
that matter: a query landing exactly on a boundary, a span running off the end of
the zone, and a chain of one record whose next name is its own owner.

- **The next name is not denied.** It is the next owner in the chain, and a span
  that reached it would be proof that a name the zone lists is missing — which is
  the proof an attacker wants for a name they removed.
- **A name past both ends is not denied.** Wanting only one of the two ends would
  let the first record of a zone deny everything after it.
- **The last record wraps**, and a name sorting after the zone's last name is
  denied by it. Treating that record like the others leaves a zone unable to deny
  anything past its end.
- **A chain of one record wraps onto itself.** Owner equal to next is still a
  wrap; reading equality as "no wrap" makes the span empty and denies nothing.

The fifth is the lower end, and it is genuinely unreachable. The two readings
differ only when the queried name equals the owner, and neither caller can put
that case in front of it: `VerifyNSEC`'s NODATA loop returns first whenever a
record owns the name, and for the wildcard the very next clause asks whether a
record owns it and answers the same way in the same iteration. The guard at the
*other* end of the same span has no such cover, which is why one of the pair was
killed by a test and the other written down.


### A key that verifies the signature and is not the one it named

RFC 4034 Appendix B computes the key tag by adding up the DNSKEY's RDATA, and
§5.1 says plainly that it "is not a unique identifier". So every lookup in a
validator matches on tag *and* algorithm, and RFC 4035 §5.3.1 makes it a MUST:
the RRSIG's algorithm and key tag "MUST match the owner name, algorithm, and key
tag for some DNSKEY RR in the zone's apex DNSKEY RRset".

Testing that needs a key which would verify the signature and is not the one the
signature named — otherwise "looked the key up properly" and "found something
that worked" cannot be told apart. **The tag covers the flags**, so the same key
material under a different SEP bit is the same key with a different tag. The zone
publishes only that, and a validator matching on algorithm alone finds it,
verifies, and reports Secure.

The trust anchors one level up work the same way, and the decoys there are the
part worth keeping: each carries the **right digest** for a key it does not name.
A wrongly chosen anchor would otherwise be caught by the digest check behind the
lookup, and the test would pass without saying anything about the lookup. With
the digest right, only the tag and the algorithm stand between the decoy and a
Secure verdict.

That is also where the reasoning went wrong on the way. Having written the decoys
for exactly that reason, I then talked myself out of expecting them to work — on
the grounds that the KSK path below would catch what the first loop missed. It
would have, for an anchor with the wrong digest. Five mutations fell where one was
predicted.

### The same five shapes, in the hash domain

The NSEC3 half of the same file is the same arithmetic written a second time,
against hashes instead of names, and it came out the same way: four killed and
one unreachable, the same four and the same one.

The chains are built by hand, which for NSEC3 means computing the hashes — RFC
5155 §5's H(name) with the suite's own SHA-1, so a record can be given a span
that ends exactly on the hash of the name being asked about. BIND produces no
such chain, which is why the fixture-based tests could not reach these.

**The unreachable one is unreachable for the same reason as its twin**, and that
is what makes the pair worth having: a name whose hash equals an owner *matches*
that record, and `VerifyNSEC3` looks for a match before it looks for a cover —
at the queried name and again at every ancestor on the way up. Nothing can be
handed to `FindCover` whose hash equals an owner in the set. The guard at the
other end of the span has no such cover, in both halves.

One kill was not predicted, and working out why is worth more than the kill.
`CompareHashes` walks to the length of the shorter hash and returns at the first
octet that differs. Moving the loop's bound by one reads past the end of the
array — but only when the walk gets that far, which means only when every octet
matched, which means only when the two hashes are *equal*.

There is exactly one place that compares a hash with itself: the chain of a
single record, whose next hashed owner name is its own owner. The test written
for the wrap detection is the only one in the suite that ever asks that question,
and it took this line down as a by-product.

### A test that proved the wrong thing

`ChainValidationTests` had `Expired_Signature_Is_Bogus` and
`Not_Yet_Valid_Signature_Is_Bogus`, both citing RFC 4034 §3.1.5, and the sweep
could turn the window check into one that never fires without either of them
noticing.

Both build their case by rewriting the RRSIG's inception and expiration:

```csharp
var expired = Rewindow(signature, Now - 7200, Now - 3600);
```

§3.1.8 puts the RRSIG RDATA into the signed data, so rewriting the window
breaks the signature as well. The record is then rejected for the other reason,
and a validator that had stopped looking at the clock entirely would still call
it Bogus. The test asserted the right verdict and demonstrated something
narrower than it claimed — that a tampered record does not verify.

The case that pins the check leaves the record exactly as BIND signed it and
moves the clock instead:

```csharp
var pastExpiry = TimeSpan.FromSeconds(signature.SignatureExpiration - Now) + TimeSpan.FromHours(1);
Timestamp.TravelForwardInTime(pastExpiry);
```

The signature still verifies — a signature does not know what time it is — and
only the window says the answer is stale. That is exactly what §3.1.5 is for: a
replayed answer from a zone that has since changed its mind carries perfectly
good cryptography.

### The four that need a seam Hermod has twice already

The same line has three mutations and only one of them fell. The other two, and
the two on its twin in the denial path, move the comparison by one second:

```csharp
if (now < rrsig.SignatureInception || now > rrsig.SignatureExpiration)
```

`now` comes from `Timestamp.Now` read inside `ValidateAsync`, so the second where
`now` equals the inception can only be hit by racing the clock — and a test that
is right 99 times in 100 is worse than no test.

**Hermod has already solved this twice in the same library.**
`TSIGSigner.Verify` takes `UInt64? Now = null` and `SIG0Signer.Verify` takes
`DateTimeOffset? Now = null`, both for exactly this check and exactly this
reason. The validator is the third of the three and the only one without it.


---

## The result: transaction security

Measured against Hermod **`53f20591`**, `libs/Hermod/Hermod/DNS/TSIG/**`, judged in
pass 1 by SecureTransports and in pass 2 by the remaining seven projects.

| | |
|---|---:|
| mutants | 94 |
| not viable (would not compile) | 5 |
| killed by SecureTransports | 26 |
| killed by another project | 21 |
| survived everywhere | 40 |
| refused by the harness | 2 |

**Every one of the 40 is a real gap.** That is the first thing this block said and
it is not how the other two went: the records sweep called 118 of its 370
survivors noise, and `core` called 71 of 203. Here the triage found none at all.
`DNS/TSIG` is almost pure logic — no `#region` names, no attributes, no parameter
defaults for the classifier to throw away — so the survivor count and the gap
count are the same number.

The second thing is that **a third of the pass-1 survivors were caught by somebody
else** (21 of 63), against `core`'s 60 of 265. The killers are spread across
Dnssec, ResourceRecords, WireFormat, Server and Client, which is what transaction
security looks like from outside: it is not a corner of the stack, it is a thing
every other part touches.

Where the 40 are:

| file | gaps | what it is |
|---|---:|---|
| `SIG0Signer.cs` | 18 | RFC 2931 — public-key transaction signatures |
| `TSIGSigner.cs` | 14 | RFC 8945 — shared-secret transaction signatures |
| `TKEYExchange.cs` | 5 | RFC 2930 — the Diffie-Hellman key exchange |
| `DNSTransactionSecurity.cs` | 2 | which of the two a message carries |
| `TSIGAlgorithms.cs` | 1 | the algorithm allow-list |

And they group into themes rather than scattering, which is what makes the block
worth taking as one piece:

- **Five copies of `Message.Length < 12`** — RFC 1035 §4.1.1's header — each one
  standing in front of a walk over octets a peer sent.
- **The two time windows**: RFC 2931 §3.1's inception and expiration, and RFC 8945
  §5.2.3's fudge. Both are the shape where one comparison decides whether a replay
  is accepted.
- **The `TryStrip*` guard chains**, where an `||` turned into an `&&` makes a
  message that failed one check pass anyway.
- **The two `Request.Length > 0` guards** — whether the request's MAC is prepended
  to the response's digest (RFC 8945 §5.4.1), which is what binds a response to
  its request.

The two the harness refused are one line carrying two mutations of the same
operator, which it cannot tell apart; they are recorded as SETUP-ERROR rather than
counted either way.





### Eighteen guards that cannot fire, and one that can

What was left of the `tsig` block after the tests was almost all one shape:

```csharp
if (!TryStripSIG0(SignedMessage, out var unsigned, out var sig) ||
    sig is null || unsigned is null)
```

Both strip functions set every output before their single `return true` and return
false on every other path, so a null output alongside a true result cannot happen
— which is exactly what the second and third terms test for. Whichever connective
is changed, the expression agrees with the original on both of the two cases that
can arrive. The same chain appears in both `Verify` overloads of each signer, in
`BuildErrorResponse`, in `CarriesBothTSIGAndSIG0` and in
`DNSTransactionSecurity`: thirteen mutants, one argument.

Two more arguments cover the remaining five:

- **`Message.Length < 12`**, three times. Twelve octets is a header and nothing
  else, so with ARCOUNT zero there are no records to walk and with ARCOUNT set the
  walk reads past the end and throws into the catch. Both readings answer false,
  and the suite now sends exactly that message and asserts it.
- **`offset < 0`**, twice. `FindLastRecordOffset` answers -1 or a position it took
  at the start of a record, and no record begins before octet twelve — so zero is
  not among its answers, and `<= 0` tests for a value that never arrives.

**The nineteenth was not one of them**, and separating it out is the point of
doing this by hand rather than by pattern:

```csharp
DomainName.ParseLenient(owner.Length == 0 ? "." : owner)
```

`DNSTools.ExtractName` ends on `String.IsNullOrEmpty(result) ? "." : result` and
never hands back an empty string, so the condition is dead and the expression
always yields `owner`. But the mutation inverts the condition rather than removing
it, and the inverted version always yields `"."` — which differs for any SIG whose
owner name is not the root. That is observable: `TryStripSIG0` hands the record
back and `SIG.DomainName` is public.

So it was left open rather than called equivalent, with the note that the ternary
should go. **That note got the RFC wrong**, and the correction is the reason this
was worth doing by hand twice. It said "RFC 2931 §3 puts the root there, so the
only input that tells the two apart is one the RFC does not describe". §3 does not
put the root there. It says:

> For all SIG(0) RRs, the owner name, class, TTL, and original TTL, are
> meaningless.

and then that the owner name **SHOULD** be root, "to conserve space". A SHOULD over
a field the same sentence calls meaningless is about as far from a requirement as
a specification goes — a peer may write a real name there, and a verifier that
refused it, or quietly replaced it, would be wrong about a message it has no
grounds to be wrong about.

That makes it a conformance question after all, and it is now answered by a test
rather than by an argument: a signed query whose SIG(0) owner is rewritten from
the root to a real name is still stripped, still carries that name back, and still
verifies — §3.1 signs the message *without* the SIG record, so the owner octets are
not in the digest and the rename cannot move the verdict. That test kills the
mutation.

The dead branch then went, after the behaviour it was standing in front of had
been pinned and not before. Its line is gone and nothing mutable is left on it,
which is the third state the ledger has: `superseded`.

**The `tsig` block is closed.** 94 mutants, 40 real gaps: 20 killed by a test, 19
unreachable and written down, 1 whose line a change removed.

### A silent ledger error, and the guard that now catches it

The first attempt at this round put a second `"DNS/TSIG/TSIGSigner.cs"` key into
the equivalence table. Python keeps the last of two identical keys and says
nothing, so the earlier entry — the skew expression from the windows round —
vanished, and the totals still added up: eighteen equivalents either way, because
seventeen had just been added.

What caught it was expecting a number. The round should have left one gap open and
left two.

`make_closed_folder.py` now refuses to write a ledger containing an entry that
matches no gap in the sweep's own output. That catches a line number that has
moved, a path spelled a shade differently, and a shadowed entry — all of which
otherwise produce a plausible total and a quietly missing row.

### Three refusals that look like one

`TKEYExchange` reads RFC 2539 §2's Diffie-Hellman fields: three values, each with
two octets of length in front of it. Its five gaps closed to four tests, and the
work was not writing the tests — it was working out which malformed RDATA reaches
which refusal, because the file already had tests for "truncated" and "well-known
group index" and neither touched the lines in question.

There are three ways the reader says no, and each needs its own shape:

- **No room for the length octets.** Reached only by RDATA of nought or one
  octets, or by a field that starts within one octet of the end. The existing
  truncation test cuts a value's *body* short, which is a different line.
- **A length with nothing behind it.** The prefix is present, it is the last
  thing in the RDATA, and it promises octets that are not there.
- **Lengths that do not add up**, which is the outer check and was already
  covered.

And the outer check is why two of those had survived a test that looked like it
should have caught them: when the inner reader is made to lie, `offset` stops
advancing, so `offset != RData.Length` usually notices and refuses anyway. The
only inputs where a lie gets through are the ones where the reader stops exactly
at the end of the data — which is what both new cases are built to do.

The fourth test is the opposite: **a length of zero is well formed.** §2 sets no
minimum, so a field that is present and empty is a field, and it is the single
input where the reader's two guards disagree about their jobs — there is room for
the length octets and no body to fit.

### The operand that runs out first in every real exchange

RFC 2930 §4.1 derives the keying material by XORing the DH value against two MD5
digests joined, which is always 32 octets. A DH value is not: the smallest modulus
RFC 2539 contemplates gives 128. So in every exchange that ever happens the
right-hand operand runs out first, and §4.1 says what then — the shorter is
left-justified, its missing tail treated as zero.

Every test in the file used a 17-octet secret, which is shorter than the digests,
so the branch that every real exchange takes was the one never taken. A 128-octet
secret makes the tail of the keying material the DH value unchanged, which is
checkable without recomputing anything.

`TKEYExchange` is closed: five gaps, five killed.

### The front door

`TryStripTSIG` and `TryStripSIG0` run on whatever a peer sent, before a key is
chosen and before a MAC is computed, and every verification path in the stack
begins by calling one of them. Ten of their gaps fell to seven tests that do
nothing but hand them messages which are not signed, in each of the ways a
message can fail to be.

Too short to hold RFC 1035 §4.1.1's header. A header whose ARCOUNT promises a
record that is not there. A real signature with its last octets taken away.
Octets after the last record, so the walk finishes somewhere other than where the
message does. An OPT at the end, which is a record but not a signature. And a SIG
whose Type Covered is not zero, which RFC 2931 §3 makes a signature over an RRset
rather than over this message.

Two of those came from getting it wrong first.

**The ARCOUNT that lies does not reach the guard it looks like it should.** A
twelve-octet header claiming one additional record sends `FindLastRecordOffset`
walking off the end, where `ExtractName` throws — so the exception handler catches
it and the `offset < 0` refusal three lines above is never reached. Reaching that
one needs a walk that *finishes* and finishes in the wrong place, which is what
trailing octets do. Two refusals that look like one, and only one message shape
reaches each.

**And a test whose name claimed more than it did.** It was called
`A_Sig_Over_An_Rrset_Is_Not_A_Transaction_Signature` and it never built a SIG over
an RRset — only unsigned messages, which the function refuses for a different
reason. Rewriting the Type Covered field of a real SIG(0) from 0 to A is what
makes the record still a signature, still last, and no longer about this message.

### The guards that are belt and braces

Most of what is left in this block is one shape repeated:

```csharp
if (!TryStripSIG0(SignedMessage, out var unsigned, out var sig) ||
    sig is null || unsigned is null)
```

`TryStripSIG0` never returns true with either output null, so the two null checks
cannot fire, and turning any one of those `||`s into an `&&` changes nothing a
caller can see. The same pattern appears in both `Verify` overloads of each
signer, in `CarriesBothTSIGAndSIG0`, and in `DNSTransactionSecurity` — which is
most of the twenty-three still open. They are worth writing down as what they are
rather than chased: defensive redundancy after a method whose contract already
rules the case out.

### Four windows, and the second that was never on either side of them

The first of the `tsig` block's forty, and every one of them was **already
tested**. That is what makes them worth writing down.

RFC 8945 §5.2.3 puts the server's time "outside the time interval specified by the
request (which is the Time Signed value plus/minus the Fudge value)" before it is
an error, so the fudge itself is the last second that is still inside. The suite
had a fudge test with three cases: 299 seconds, 301 seconds, and far in the past.
It steps over 300 without landing on it, and 300 is the only second where the
comparison can be wrong by one.

RFC 2931 §3.3 says a SIG(0)'s times "form a time bracket such that messages
outside that bracket can be ignored" — so the bracket's own edges are inside it.
The suite had a window test too, built from `now.AddHours(-2)` and
`now.AddHours(1)`. Hours either side of a boundary that is one second wide.

Both tests were right about what they asserted. Neither could see the line it was
aimed at.

The same shape a third time: the algorithm allow-list is four `||`s, and a chain
of ors goes wrong one link at a time. The suite asserted the mandatory
HMAC-SHA256 and a refused HMAC-MD5 — the two ends — and left SHA1, SHA384 and
SHA512 in the middle unwatched, where turning one `||` into an `&&` takes out two
of them at once.

### Two guards that look identical and are not

`RequestMAC.Length > 0` in `TSIGSigner` and `Request.Length > 0` in `SIG0Signer`
guard the same idea: fold the request in only when there is one. Mutating each to
`>= 0` changes one of them and not the other.

```csharp
// TSIG — the length goes in first, so an empty MAC writes 00 00
digestInput.WriteUInt16BE((UInt16) RequestMAC.Length);
digestInput.Write(RequestMAC, 0, RequestMAC.Length);

// SIG(0) — only the octets, so an empty request writes nothing at all
data.Write(Request, 0, Request.Length);
```

So a test that signs with an empty array and expects the same result as signing
without one kills the TSIG guard and cannot touch the SIG(0) one. Both assertions
are true and worth having; only one of them is evidence. This was predicted the
other way round before the run, and the run is what corrected it.

---

## The result: the record types

Measured against Hermod **`973fed31`**, `libs/Hermod/Hermod/DNS/ResourceRecords/**`,
judged by all seven conformance projects that need neither Docker nor WSL.

| | |
|---|---:|
| viable mutants | **605** |
| caught by the record tests | 179 |
| caught **only** by another project | 56 |
| caught by nothing | 370 |
| — of those, not really code | 118 |
| — of those, **real gaps** | **252** |

**Score as measured: 38.8 %. With the noise removed: 48.3 %.**

These count mutants. The table first counted file, line and operator, and gave
585, 171, 358 and 240 — see *One row per mutant*.

About half of the changes that can be made to Hermod's resource-record code go
unnoticed by every test in this repository.

---

## The result: the code every query passes through

Measured against Hermod **`e592b5e7`**, the files directly in
`libs/Hermod/Hermod/DNS/` — names, the message, the question, the zone file and
the shared reading helpers — judged by the same bench.

| | |
|---|---:|
| viable mutants | **375** |
| caught by the record tests | 110 |
| caught **only** by another project | 60 |
| caught by nothing | 203 |
| — of those, not really code | 71 |
| — of those, **real gaps** | **132** |
| not judged: three mutations of one operator on one line | 2 |

**Score as measured: 45.3 %. With the noise removed: 55.9 %.**

Slightly better than the record types, and the same order of magnitude: the code
every single query passes through is not better watched than the individual
record parsers. 103 of the 478 mutants did not compile, twice the record block's
share — a property of the code rather than of the tests, since `DomainName` and
`DNSPacket` hold more comparisons whose operands have only one legal shape.

The second pass earned its five hours here. Sixty of the 265 first-pass survivors
are caught by `WireFormat`, `Server`, `Client`, `SecureTransports`, `Edns` or
`Dnssec` — including 24 of `DNSPacket`'s 26, which is exactly right and would have
been reported as a gap by a one-project sweep.

Where the 132 were, and what became of each:

| file | gaps | mostly |
|---|---:|---|
| `DNSNamePattern.cs` | 21 | **closed** — 20 killed, 1 unreachable |
| `DNSInfo.cs` | 20 | **closed** — 19 killed, 1 a dead read |
| `DNSServiceName.cs` | 20 | **closed** — 18 killed, 2 equivalent |
| `DomainName.cs` | 19 | **closed** — 15 killed, 3 unreachable, 1 superseded by finding 57 |
| `DNSServiceInstanceName.cs` | 16 | **closed** — 15 killed, 1 unreachable |
| `DNSTools.cs` | 15 | **closed** — 11 killed, 4 unobservable |
| `DNSZoneFile.cs` | 11 | **closed** — 7 killed, 4 unreachable |
| `IDomainName.cs` | 2 | **closed** |
| `DNSQuestion.cs` | 5 | **closed** |
| `DNSPacket.cs` | 2 | **closed** |
| `DNSPadding.cs` | 1 | **closed** — unreachable |

`DNSInfo` was the one that read as a pattern rather than a list: twenty branches
and not one boundary or refusal. It decides which answer counts and what is
cached, and no test had taken both sides of any of those decisions.

The twenty split cleanly in two. RFC 1035 §4.1.1's header flags as the client
reads them — AA, RD and RA could each be inverted unnoticed, while TC, AD and CD
could not, because the truncation and DNSSEC rounds had already pinned those
three. A suite tests what it went looking for, and the sweep is what shows the
shape of that.

The other sixteen are `false` arguments in `TimedOut`, `Invalid` and `Failed` —
the flags of a result built when no response arrived at all. Each of them is a
claim about octets that never existed: a timeout reporting AA claims authority
for an answer nobody gave.

Nineteen fell. The twentieth is `var IS = (Byte2 & 128) == 128;` — the QR bit,
read into a local that nothing reads back. The identifier occurs twice in the
file and one of those is the licence header. Not checking it is conformant
besides: RFC 5452 §9.1 enumerates the six things a resolver MUST match a response
against — both addresses, the port, the ID, the name, the class and the type — and
QR is not among them. Finding 49 was about that list, which is why it was worth
looking up rather than assuming.






### The last eight, and what the block came to

A question is a name, a type and a class — RFC 1035 §4.1.2 — and `DNSQuestion`
had five gaps saying that all three of them are the question only if something
checks. Three were the `&&` chain in `Equals`, where turning any one link into an
`||` makes two questions that agree on one field agree altogether; RFC 5452 §9.1
is why that is not a tidiness point, since a resolver matches a response to its
query on the name, the class and the type. The other two were `CompareTo`'s
`if (c == 0)` pair, which is the rule that the name decides first and the class
last — visible only when the fields are made to disagree with one another, so each
case here has an earlier field saying one thing and a later field saying the
opposite.

`DNSPacket` had two, both in what a query means when it is not told: the short
`Query` overload sets RD (§4.1.1), and a query naming no type asks for ANY rather
than asking nothing. The mutant there turns `||` into `&&` and produces a message
with QDCOUNT 0, which is not a query.

`DNSPadding`'s one is real and cannot be observed, and the test that proves it was
already there. RFC 7830 §4's cap fires when the padded message would cross the
requestor's payload size; at the length where it lands exactly on it, both
readings answer the same, because `MaxLength - MeasuredLength` *is* `octets` when
the two are equal. `Block_Length_Arithmetic_A_Ceiling_On_The_Boundary_Does_Not_Bite`
pads 85 octets to 468 against a ceiling of 468 and still cannot tell them apart.

**The `core` block is closed.** 478 mutants, 205 survivors, 133 of them real gaps:
114 killed by a test, 18 shown unreachable or without observable effect, one line
replaced by a fix. Two blocks down — `records` and `core` — and five to go.

### The name with a rule about what a person may write in it

`DNSServiceInstanceName` is the fourth of Hermod's name types and the only one
whose rules are about a human-readable label. **No test in the suite had ever
named the type** — sixteen gaps, which is what a type with no tests looks like
from the outside.

RFC 6763 §4.1.1 is unusually easy to test against, because it states its one
restriction as an interval and an exception:

> MUST NOT contain ASCII control characters (byte values 0x00-0x1F and 0x7F)

An interval is the shape that gets implemented one character short at one end, so
both ends and the lone 0x7F are named separately — and the character just past the
interval, 0x20, is a space, which §4.1.1 explicitly allows. That gives the
boundary a side that must be refused and a side that must be accepted, which is
what makes it a boundary rather than a rule about control characters in general.

§4.1.1's other requirement is Net-Unicode: the name is stored as "canonical
precomposed UTF-8 ... (Unicode Normalization Form C)". `Cafe` + U+0301 and
`Café` are the same service, and a browser that composed its label differently
from the publisher would otherwise never find it.

Fifteen of the sixteen fell, and the sixteenth is a guard that is right to be
there and cannot fire: the refusal for a label `String.Normalize` cannot compose.
Every path into it runs `DNSServiceName`'s parser first, whose validator counts
the label's octets with a `UTF8Encoding` built to throw on invalid ones — and the
strings those two reject are the same strings, the unpaired surrogates. The
protected labels constructor would reach it, and nothing derives from this type.

The tests sit with the other name types rather than in the Multicast project,
because §4.1 is name syntax and not wire behaviour: the same instance name is used
over unicast DNS and over mDNS alike. RFC 6763's wire-facing halves — §6.1's
length limit and §6.4's key/value syntax — stay where the TXT record lives.

### The master file, and a test that passed twice without testing anything

`DNSZoneFile` reads RFC 1035 §5.1. Eleven gaps, ten tests, and the round is worth
recording for the middle of it rather than the end.

Seven fell: the two ways a `$ORIGIN` can be wrong, an owner name omitted on the
first line of a file where there is no previous record to take one from, a line
carrying nothing but a name, a line that is not a record at all, and both halves
of the escape state machine.

**The four that did not are one shape seen four times.** Every one of them is
`LogicalLines` asking whether something is empty at a point no empty thing can
reach: the initial value of `ownerOmitted`, which every path assigns before any
path reads; `line.Length > 0` before `line[0]`; `complete.Length > 0` before a
yield; and `joined.Length > 0` for the group a missing `)` left open. The
argument is the same each time and it is short: `depth` leaves zero only on a
line that has put a `(` into the builder, and the builder is cleared only where
`depth` is back to zero — so wherever these four are evaluated the builder is not
empty and the line is not blank. The guards are real; the cases they guard
against cannot arrive.

### The one that had to be written three times

`isEscaped = false` — the line that ends an escape after one character — survived
twice before a test caught it, and both failures are worth keeping.

**The first version asserted on the wrong property.** It fed the reader a line
whose comment should be stripped and checked that `TXT.Text` did not contain
"real comment". `Text` is the concatenation of the character-strings *without*
separators (RFC 7208 §3.3), so a swallowed comment arrives in it as
"andarealcomment" and the test found nothing and passed. It looked right. It
asserted nothing.

**The second version asserted on the right property and still could not see it.**
`Strings` does show the swallowed comment — except that the record parser strips
comments again downstream, so the record comes out identical either way. A
semicolon cannot distinguish this line at all, no matter what is asserted about
it.

**The third version uses the other character §5.1 gives a meaning to.**
Parentheses group data across a line boundary, and an escape that never ends
stops the reader counting them, so

```
esc  IN  TXT  has\;semi  (
     more
     )
```

is one record when the escape ends after one character and is cut off at the
first line when it does not. That one kills it.

Three versions, and the mutation run is what said so each time — which is the
whole point of running it against a test that has already gone green. A passing
test is evidence that the code does something; only a failing mutant is evidence
that the test would notice if it stopped.

### The helpers every message passes through

`DNSTools` is where Hermod meets octets somebody else wrote: reading a name and a
character-string off the wire, writing a name back, and finding where a message's
last record begins so a TSIG can be checked over everything in front of it. Its
boundaries are the ones that decide what a truncated or hostile message does, so
they are worth more than their count. Fifteen gaps, fifteen tests.

Eleven fell. **The four that did not are real mutations that no test can observe**,
and each for its own reason:

- `new UTF8Encoding(false, true)` — the first argument again, third file running.
  It decides what `GetPreamble()` returns and this encoding is only ever asked for
  `GetString`. The second argument is the one that matters, and a label whose
  octets are not UTF-8 now pins it.
- `Message.Length < 12` in `FindLastRecordOffset` (RFC 1035 §4.1.1's header). At
  exactly twelve both readings answer the same: with every count zero the walk
  ends where it started and returns -1, and with a count the message cannot keep,
  the walk runs off the end into an exception both callers catch. `TSIGSigner` and
  `SIG0Signer` check the length themselves before calling, so no caller can reach
  a difference.
- `while (total < buffer.Length)` — at equality the mutant asks for one more read
  of zero octets, which returns zero and breaks out on the next line. The same
  octets, one wasted call.
- `ConfigureAwait(false)` — a rule about library code, not about DNS, and a test
  host has no synchronization context for the two readings to differ about.

### A table that pointed at the wrong octet

The round's one real defect came out of asking a question that can be asked of any
serializer without knowing how it works: **a compression table is a promise about
where each name begins, so read the message at the offset and the name has to be
there.**

It was not. Writing `www.example.com.` through the text serializer left a table
saying `com` begins at octet 8, where the name actually begins at 12 — octet 8 is
the `m` of `example`, which as a length octet claims 109 more and runs off the end
of the message. An SOA left the same lie about its RNAME.

This is finding 9 exactly, in the copy of the code it was not fixed in: every
suffix measured from `CurrentOffset` rather than from where the label in front of
it ends, which is right for the first suffix and wrong for every one after. The
same line also identified a label by its text (`Array.IndexOf`), which finds the
wrong one in `example.com.example.com`.

**It is not a numbered finding, and the reason is worth writing down.** The entries
this table gets wrong are keyed without a trailing dot — `com`, because the text
comes from `EMail.ToString().Replace("@", ".")` — while `DomainName` and
`DNSServiceName` both look up keys that end in one, `com.`, case-folded. Two
disjoint key namespaces in one dictionary, so the wrong entries can only be read
by another text-path name whose whole text equals that suffix: a second SOA in the
same message whose RNAME is exactly `com`. Nothing produces that.

So the table was lying and the lie was unreachable, by an accident of spelling
rather than by design. It is fixed anyway, because "no caller does this today" is
an observation about callers and not about the code — which this plan already
learned once, from the parser that handled only A and OPT until a signed query
arrived (finding 16).

The same accident has a cost that is not a defect: an SOA's RNAME never compresses
against its own MNAME, because neither can find the other's keys. Unifying the
spelling would make messages smaller and is a deliberate change to what goes on
the wire, so it is reported here rather than made in passing.

### Two types for one name

`DomainName` and `DNSServiceName` were taken as one round rather than two,
because they are one subject written twice. The gaps stood almost line for line:
the null-receiver extension pair, the `offset <= 0x3FFF` compression guard, the
four ordering operators, the parse refusals. `IDomainName` carries that
extension pair a third time, so its two came along. Forty-one gaps, twenty-five
tests, and a test written for one type did keep killing mutants in the other —
which is what the shape of the list had predicted.

The split between the two types is real and worth stating, because it decides
what each of them is allowed to refuse. `DomainName` is host name syntax (RFC
1035 §2.3.1, RFC 1123 §2.1): letters, digits and hyphens, and nothing in a label
with a special meaning to escape. `DNSServiceName` is the presentation format of
§5.1, a strictly larger language, and it implements `\X` — `a\.b.example.` is two
labels there, `a.b` and `example`. That asymmetry had been sitting in PLAN.md as
an open question since the zone-file round; it is answered, and the answer is
that both types are right.

**What they disagreed about was length**, and that became
[finding 57](FINDINGS.md): `DomainName` counted characters where RFC 1035 §2.3.4
counts octets, in two guards neither of which saw the whole name, and accepted a
wildcard name of 256 wire octets. `DNSServiceName` had counted the wire form all
along. The line the sweep had measured no longer exists, so its verdict is
recorded as superseded — and the rule it carried was re-measured where the fix
put it and killed there.

Five mutations are real and no test can reach them, which is a different thing
from a gap:

- `new UTF8Encoding(false, true)` — the **first** argument decides only what
  `GetPreamble()` returns, and this encoding is only ever asked to count and
  write octets. The second argument is the one that matters, and an unpaired
  surrogate in a label now pins it.
- `Labels.Count == 0 || Labels.All(label => label.Length == 0)` in
  `DNSServiceName.Serialize` — the two readings differ only for a name that has
  labels and whose labels are all empty, and that name cannot be built: `All` is
  vacuously true over none, and every path into the type refuses an empty label.
  `DomainName` does reach that state, and its copy of the line was killed by the
  sweep.
- **Three in a row in `DomainName.TryParse`**: the label-length refusal, the
  hyphen check, and the hyphen check's own refusal. All three sit behind
  `DomainNameRegExpr`, whose label is at most 63 characters and must start and
  end with a letter or digit — so RFC 1035 §2.3.4's rule is enforced several
  lines earlier and these are the second guard on it. A condition that is never
  true reads the same as `&&` or `||`.

### A line that moved, and how it was followed

`DomainName.cs` had changed since the sweep measured it, so its line numbers had
moved — 380 of them. The verification did not assume an offset and did not trust
the old numbers: it read the file back out of git at the sweep's revision, lined
the two up with `difflib`, and mutated where the map said each line had gone,
with the anchor text checked on arrival as before. A line the fix replaced maps
to nothing and is reported as superseded rather than silently mutating whatever
now sits at that number.

### A rule the triage was missing

The first file taken up, `DNSNamePattern`, came back 20 killed of 22 — and one of
the two survivors was not a gap at all:

```csharp
public static Boolean IsNotNullOrEmpty([NotNullWhen(true)] this DNSNamePattern? X)
```

`[NotNullWhen(true)]` is compile-time and changing it changes nothing that runs.
The triage knew that and tested for it with `^\[`, which matches a line that
*begins* with an attribute — and this one begins with `public`. Five of the core
block's "real gaps" were that same extension method in five files. The rule now
searches the whole line, and the count moved from 137 to 132.

The records block is untouched by the change: none of its 252 had this shape,
which is why nobody noticed. And it was not found by reading the rule — it was
found by writing a test for the line and watching the mutation survive anyway.

### What the two numbers mean, and do not

The sweep is a **lower bound on the gap**. The operator catalogue is ten textual
rules — comparisons, boolean operators, boolean literals. It has no statement
deletion, no arithmetic, no LINQ or string operators. A richer tool would find
more.

It is also an **upper bound on the badness**. Some survivors are *equivalent
mutants*: `x > 0` → `x >= 0` where `x` is a length that cannot be negative is the
same program written twice. Those cannot be killed by any test, because there is
nothing to observe. Separating them needs a person, and that is the honest cost
of the technique rather than a defect in it.

The middle row is the one to keep in mind: **56 mutants were caught only because
a project other than the obvious one saw them.** A sweep judged by the record
tests alone would have reported 56 gaps that are not gaps. Scope the bench too
narrowly and the method manufactures work.

---

## The 252, by kind

The kinds matter more than the count, because they call for different tests.

### Rejection paths — 36

A parser told to *succeed* where it must refuse, and nothing notices. This is not
"a line is untested". It is **"this parser is never given input it has to
reject"** — which is where [findings 21 and 51](FINDINGS.md) lived.

The largest single group was APL: all nine of `APLItem.TryParse`'s refusals could
be turned into acceptance unnoticed. Those are now closed — fifteen malformed
items, both prefix limits from both sides, and the all-zero address. `TXT` and
`ADNSResourceRecord` still have theirs.

### Boundaries — 110

A comparison shifted by one. The test material exercises the middle of a range
and never its edge. Three of these are worth naming:

```
ADNSResourceRecord.cs:617   if (RData.Length > UInt16.MaxValue)          the RDLENGTH limit
ADNSResourceRecord.cs:832   if (unixTime < 0 || unixTime > UInt32.Max)   RRSIG times, both edges
TXT.cs:478                  if (byteCount > MaxCharacterStringLength)    the 255-octet limit
```

The first is the exact boundary that findings 2, 3 and 4 were about.

### Branches — 106

Conditions whose two sides are never both taken.

The full list, line by line, is `build/mutation/results/` — see below.

---

## Why not Stryker.NET

Stryker is the tool for this in .NET and it was tried first. Two obstacles, one
solved and one not:

1. **Solved.** Stryker's project analysis picked up the Visual Studio Build
   Tools' MSBuild, which has no `Microsoft.NET.Sdk`. Passing
   `--msbuild-path <dotnet sdk>/MSBuild.dll` fixes it.
2. **Not solved.** `NullReferenceException` inside Stryker's own mutation
   injector (`RoslynHelper.InjectMutation`), on a single file, at every mutation
   level, with the language version pinned — and in **4.16.0** as well as
   **5.0.0**, so not a regression in either but something about this codebase
   that the injector cannot place a mutation into.

The scripts here do the job instead, with a smaller catalogue. The one thing
they cannot do is Stryker's *mutation switching*: it compiles every mutant into
one assembly and selects at run time, while this rebuilds per mutant. Measured at
nine seconds a cycle, which is what makes 672 mutants a two-hour job rather than
a two-day one — and what makes re-running it a decision rather than a habit.

---

## How it runs

```
build/mutation/
  genmut.py       the catalogue: ten textual operators over a folder of C#
  sweep.py        pass 1 — mutate, build, run one test project, record
  sweep_wide.py   pass 2 — re-judge only the survivors against six more projects
  control.py      the self-test: does the bench notice a change it must notice
  report.py       the headline and the gap list, one row per mutant
  classify.py     the same triage, pinned to the revision the sweep measured
  make_closed.py  the ledger of what each round closed
  standing.py     how much is closed, derived from files rather than typed
                  (takes a block name; defaults to 'records')

  sweep_folder.py       the same sweep, pointed at any of the six blocks
  sweep_wide_folder.py  and its second pass, over the rest of the bench
  classify_folder.py    and its triage, pinned to the block's own revision
  merge_shards.py       puts a sweep split over worktrees (`--shard=i/n`)
                        together again

  results/records-bounds2.tsv   the sixth round re-run: every boundary it
                                claims, mutated again and judged
  results/records-branch2.tsv   the seventh, over the branches and the last
                                rejections, in three passes
  results/occurrences-verified.tsv  every occurrence a ledger covered unseen,
                                planted on its own
  results/        the raw verdicts, one row per mutant
```

`results/records-pass2.contaminated.tsv` is the run described below, before its
twenty spoiled verdicts were re-taken. It is kept rather than replaced, so the
correction can be checked instead of believed.

Each script finds the repository from its own location, so they run from
anywhere. Pass 1 first, then pass 2, then the report:

```bash
python build/mutation/sweep.py
```

```bash
python build/mutation/sweep_wide.py
```

```bash
python build/mutation/report.py
```

**Never run two of them at once, and never run one beside anything else that
builds.** They mutate files in place and restore them afterwards; a second
process building the same tree during that window gets a source file that belongs
to neither. That happened once here, and it cost twenty verdicts and an hour —
the run reported `BUILD-FAILED` for mutants that were perfectly viable, because
a *different* script had a broken file open at the time.

### The guards, and why each exists

Every one of these is here because its absence cost something, either in this
sweep or in an earlier hand-written one:

- **BASELINE.** Every project is run green before the first mutant. Without it,
  "no test failed" cannot be told from "no test ran". An earlier harness reported
  five mutants as surviving because its regex looked for per-test failure lines
  that `-v q` never prints.
- **The `/*MUTANT*/` marker, read back from disk.** Proof that the edit landed,
  not just that the write call returned.
- **The assembly timestamp.** `dotnet build` returning zero is not proof that the
  assembly the test host loads was rebuilt. Pass 2 omitted this check and had to
  have it supplied afterwards by `control.py`.
- **`control.py` itself.** A mutation that *must* be caught, sent through the
  same bench. It reports, per project, whether the assembly was refreshed and
  whether any test noticed. Run it after any change to the bench.

  Its own first attempt did not compile — `? 0 : 0` gives a conditional the
  natural type `int` where `UInt32` was needed — and the result was
  `build=False, refreshed=False, 0 failures` on all seven projects, which reads
  exactly like a broken bench. A control has to be verified before it is trusted,
  like anything else.

- **The project tree is not touched while a verification is running.** Not a
  guard but a rule the guards cannot cover: a sweep builds the whole solution for
  every mutant, and a test file added mid-run that does not compile produces a
  genuine `error CS` — which is exactly what the build guard reads as *the
  mutant's fault*. Every remaining line would be filed as not viable, and the one
  check able to notice would agree that it should be. This happened during the
  handler round; the file was pulled back out before the next build, and it did
  not in fact compile.

- **A patch applied to two files is two patches, and the one that was not run is
  not tested.** The occurrence index went into both sweepers at once. Pass 2 was
  exercised the same afternoon, re-measuring two refused lines, and worked. Pass 1
  was not run for another six commits — and died on its eighth mutant, because the
  counter had been named `counted`, which that loop already uses for what the test
  run answered. The seventh mutant was the first to reach a test; the eighth asked
  a tuple for `.get`.

  Nothing was measured wrongly, because nothing was measured: no pass 1 ran in
  between. But the harness's main entry point was broken for six commits while its
  other half was demonstrably fine, and reading the patch is what failed to notice.
  The self-test that settles it is not "does it start" — it is six mutants
  beginning at the mutant that crashed.

- **A verification leaves the last mutant in the build output.** Each mutant is
  restored in source, but the newest compiled assembly is the one built *with* it
  — nothing rebuilds afterwards. A suite run started straight after a sweep is
  therefore measuring a mutant, and the STALE-BINARY guard does not cover this: it
  watches the assembly within a run, not what is left lying about after one. It
  cost a diagnosis here. The last mutant of the pipeline round was the one turning
  a truncation bound from <= into <, a whole server suite was run against it, and
  the test that then failed was the very test written to catch that mutation —
  which reads exactly like a broken test. Rebuild before believing a suite run
  that follows a sweep.

### Four ways to mistake the machine for the code

The four guards above watch the code under test. The four below watch the
harness, and every one of them was added after it had already produced a wrong
number. They are one defect wearing four coats: **a statement the machine could
not make was recorded as a statement about the code.**

- **A mutant that never finishes is not a mutant that survives.**
  `subprocess.run(timeout=)` kills only the child, and `dotnet test` leaves a
  `testhost.exe` holding the inherited pipe, so the `communicate()` after the
  kill blocks for ever. One mutant in `DNSServer.cs` turned a thirty-minute
  bound into five and a half hours. The runner now kills the whole process tree,
  takes its bound from the measured baseline rather than a constant, and records
  `TIMED-OUT`, which is a verdict about neither the code nor the test.

- **A build that fails without a compiler error is not an unviable mutant.**
  `build().returncode != 0` was read as "the compiler rejected this mutation",
  and a locked output file reads identically. After one test run came back
  without a summary line, the server block's second pass wrote **179 consecutive
  lines** as "not a viable mutant" — every one of which had built in pass 1 and
  builds today. Both passes now look for `: error CS####` in the output and stop
  the run when there is none, because a sweep that cannot build produces
  something worse than nothing: plausible rows.

  What most likely locked it: MSBuild's reusable nodes. Fifteen of them were
  alive when the pass finished, started hours apart, each holding handles on
  assemblies it had written. Every build the sweep runs now passes
  `-nodeReuse:false`, which is not a speed setting.

- **A verdict the harness could not reach is not a non-entry.** The triage read
  only `SURVIVED-EVERYWHERE`, so every refusal and every timeout fell out of it
  silently, and a line the machine failed to measure looked exactly like a line
  the suite covers. Five such lines sat in four blocks reported closed. They are
  now `unmeasured-*` kinds, which count as neither gaps nor noise, and a block
  that carries one does not print "nothing is left".

- **A claim about one mutant is not a claim about its line.** `(file, line,
  operator)` never named a single mutant — a line can carry the same operator
  more than once — and neither the results file nor the ledger said so. Pass 2
  could not tell which occurrence had survived and refused; worse, ledger
  entries may be bare line numbers, so regenerating the closed files would have
  recorded three of the newly visible lines as *killed by rounds that never saw
  them*. The occurrence index is now written as a sixth column, and a line with
  no verdict is skipped before ledger matching.

  This is the one that matters most. The other three hide a question. This one
  manufactures an answer, in the file whose whole job is to record what was
  actually checked.

---

## Standing state

This section is the first measurement's. The block was measured a second time,
at `38f6a355`, and what `standing.py` prints now is that one: **none open** (*The
result: the resource records, measured again*). The first measurement's results
are in `build/mutation/results/records-973fed31/`.

They are a **snapshot pinned to Hermod `973fed31`**, not a live view. Line
numbers move; a re-run is the only way to refresh them.

Since the sweep, **194 of the 252 are closed** and **54 were declared equivalent
rather than chased**. **4 more are gone**: the lines their verdicts were measured
on were replaced by fixes, which is neither of the other two things.

That leaves **none**. Every mutant this sweep could not kill has since been
killed, shown unreachable, or had its line replaced.

That sentence was here before, and it was not true then. The ledger counted
lines where it should have counted mutants, and two mutants on the quote test of
SVCB's and HTTPS's parameter splitter were open under entries that claimed them.
Counting occurrences found them, and two tests closed them — see *One row per
mutant*.

Do not trust that sentence. Print it:

```bash
python build/mutation/standing.py
```

The count above was recomputed by hand four times and was wrong twice, both
times because the triage read a source tree that had moved under it while the
verdicts stayed pinned to the revision they were measured on. Two files now hold
what the source used to be asked for — `results/records-classified.tsv`, every
survivor classified against the revision the sweep measured, and `results/records-closed.tsv`,
every gap since closed or declared equivalent, keyed the same way. `standing.py`
reads those two and nothing else, so it cannot drift no matter how far the code
moves.

Each closure was verified by a mutation taken from this output rather than
invented, and **every round so far has caught something the tests alone did
not**. Three rounds caught a test that closed its gap only halfway:

- APL's four-octet item was read back through the text reader, while the line at
  issue lives in the wire reader.
- TXT's quoted-string reader was started in the escaped state by a mutation that
  survived every test, because the escape flag is first read *inside* a string
  and every test began its first string with an ordinary character. Only an empty
  first string reaches it.
- ADNSResourceRecord's "this line has no RDATA" was asserted by looking for the
  word `RDATA` in the refusal — which the *other* refusal, "Could not parse
  RDATA", contains as well. The assertion read as a test and was not one. Two
  mutations died once it named `Missing RDATA` instead, and a third died once the
  message for an unknown type token had to name the token.

That last one is the pattern worth keeping: the mutation run did not only find
the gap. It found the part of the patch that was decoration.

The sixth round caught a different shape of the same thing: a test written to
kill NSEC3's base32 encoder came back SURVIVED, and it was right to. Whenever a
five-bit group is emitted it is still the k-th group of the stream, and the
trailing partial group is written with an expression that coincides with the
loop's at exactly the offset in question — the same string either way. The claim
in the test's own comment was wrong, and the run said so before the commit did.

Two rounds found a defect instead of a half-patch — `DNSSRVEndpoint`, whose
`Equals` and `CompareTo` answered unconditionally, and finding 54, where a field
read short was completed with zeros. Both were found the same way: by a survivor
no test could kill, because no input could reach it.

An equivalent mutant is not a gap. Chasing one produces a test that pins an
implementation detail, so each is recorded with the reason it cannot be observed
instead: a comparison against a length that is by construction equal, a branch
whose condition the caller has already excluded, a second operand that is never
different from the first.

The sixth round is where that mattered most: of the seventy-four boundaries it
took up, thirty-eight turned out to be unreachable rather than untested. Ten are
the same guard in ten record types — an RDATA length of 65535, checked for by a
type whose RDATA is domain names, which RFC 1035 §2.3.4 stops at 255 — and the
evidence for that one is a test in the suite rather than a sentence here.

The last pair to fall was the pair that looked least decidable, and it is worth
keeping as a warning about this kind of judgement. LOC writes `N` for a latitude
of exactly 2^31 and `E` for a longitude of exactly 2^31, and RFC 1876 §2 says
only that values *above* 2^31 are north and east. Both spellings read back as the
same octets, so the round trip cannot prefer one. They were left open here on the
grounds that the RFC declines to choose.

It does not. §5 of the same RFC publishes the conversion, and `loc_ntoa` reads:

```c
if (latval < 0) { northsouth = 'S'; latval = -latval; }
else              northsouth = 'N';
```

Strictly below zero is `S`; everything else, zero included, is `N`. The reference
point is northern and eastern because the RFC's own code says so, and every
implementation derived from that code agrees. The prose had been read and the
appendix had not — which is the same mistake as stopping at the first `grep`
result, one document larger.

The record block set out to find where this suite believed it was looking and was
not, and it has been walked end to end. Nothing is left in it to map. Counting
occurrences brought two rows back, and two tests closed them — which is a
statement about one folder of seven, and the map above says which.

Four defects came out of that walk, and none of them by a test failing.
[Findings 54, 55 and 56](FINDINGS.md), and `DNSSRVEndpoint`'s `Equals` and
`CompareTo` — recorded in [PLAN.md](PLAN.md) rather than numbered, because they
break a .NET contract rather than an RFC. Each was found the same way: a
survivor that no test could kill, and the reason was not a gap in the tests but
that no input could reach it.
