# Conformance Findings — Hermod DNS

What this suite caught. One hundred and sixty-one RFC deviations in the Hermod DNS
stack, each with chapter and verse, the mechanism, the fix, and the test that now
pins it.

Every one of them is fixed and every one is defended by a test — so this reads
as a record, not a backlog. It stays because the tests do not explain
themselves: several of them look arbitrary until you know which bug they were
shaped to catch, and that reasoning lives here.

One section is **current documentation rather than record**:
[Interpretations](#interpretations), which holds the places where the RFCs are
honestly ambiguous and the suite had to choose a reading. Coverage boundaries —
what is queued, what is out of scope — are not here at all; they live in
[README § RFC coverage](README.md#rfc-coverage).

| # | Finding | Severity | RFC | Status |
|---|---------|----------|-----|--------|
| 1 | QNAME case not preserved | Low (SHOULD) | 1035 §2.3.3 | ✅ fixed |
| 2 | TXT/SPF: only the first character-string parsed | **High** | 1035 §3.3.14 | ✅ fixed |
| 3 | URI: target emitted as DNS labels | **High** | 7553 §4.5 | ✅ fixed |
| 4 | SVCB/HTTPS: RDATA parsing overruns RDLENGTH | **High** | 1035 §4.1.3, 9460 | ✅ fixed |
| 5 | Client aborts on the first non-matching UDP response | **High** | 5452 §4.2 | ✅ fixed |
| 6 | Server omits OPT; no BADVERS | Medium | 6891 §6.1.1, §6.1.3 | ✅ fixed |
| 7 | Server never truncates oversized UDP responses | **High** | 1035 §4.2.1 | ✅ fixed |
| 8 | Unparseable requests silently dropped | Low | 1035 §4.1.1 | ✅ fixed |
| 9 | Name compression: suffix table never matched | Medium | 1035 §4.1.4 | ✅ fixed |
| 10 | Wildcard-expanded RRsets fail DNSSEC validation | **High** | 4035 §5.3.2 | ✅ fixed |
| 11 | Wildcard owner names cannot be represented | Medium | 4592 §2.1.1 | ✅ fixed |
| 12 | Revoked KSK is not removed from the trust anchors | **High** | 5011 §2.1 | ✅ fixed |
| 13 | Server ignores the CNAME rule | **High** | 1034 §4.3.2 | ✅ fixed |
| 14 | NODATA answers are never served from the cache | Medium | 2308 §5 | ✅ fixed |
| 15 | Negative TTL ignores the SOA MINIMUM | Medium | 2308 §4 | ✅ fixed |
| 16 | Any request record other than A or OPT answered FORMERR | Medium | 3597 §2 | ✅ fixed |
| 17 | Aggressive NSEC caching: unreachable, unvalidated, and mis-ordered | **High** | 8198 §3, 4034 §6.1 | ✅ fixed |
| 18 | Negative answers carried no SOA, so none of them could be cached | **High** | 2308 §3 | ✅ fixed |
| 19 | The TCP fallback dropped the query's transaction signature | **High** | 8945 §5.3, 2931 §3.1 | ✅ fixed |
| 20 | A DS query at a zone cut was answered with a referral | Medium | 4035 §3.1.4.1 | ✅ fixed |
| 21 | An unknown RR type in a response cost every record behind it | **High** | 3597 §2 | ✅ fixed |
| 22 | Names in the RDATA of post-1035 types were compressed | Medium | 3597 §4 | ✅ fixed |
| 23 | A bare decimal in a zone-file line was read as a class, not a TTL | Medium | 3597 §5 | ✅ fixed |
| 24 | The resolver's DNAME substitution matched characters, not labels | **High** | 6672 §2.2, §2.3 | ✅ fixed |
| 25 | One spoofed response replaced the client's DNS Cookie for good | **High** | 7873 §5.3 | ✅ fixed |
| 26 | A delegation the validator cannot follow was reported forged | **High** | 6840 §5.2 | ✅ fixed |
| 27 | Malformed key material threw out of validation | Medium | 4035 §5.3.3, 4033 §5 | ✅ fixed |
| 28 | The LOC parser discarded the size and both precisions | Medium | 1876 §3 | ✅ fixed |
| 29 | An unknown LOC version was rendered as if it were version 0 | Low | 1876 §2 | ✅ fixed |
| 30 | A padded query was answered unpadded | Medium | 7830 §4 | ✅ fixed |
| 31 | The DoT client announced no EDNS(0), so nothing could be padded | Medium | 8467 §4.1, 7830 §4 | ✅ fixed |
| 32 | The DoH client did the same, on a transport RFC 8467 covers without naming | Medium | 8467 §1, §4.1, 8484 §9 | ✅ fixed |
| 33 | Every DoH query carried a random ID, so no two were the same request | Low | 8484 §4.1 | ✅ fixed |
| 34 | The same literal `0` a third time, on plain TCP, where it cost the DO bit | **High** | 3225 §3, 6891 §6.2.2 | ✅ fixed |
| 35 | A DoT connection the server asked the client to stop using stayed in use | Low (SHOULD) | 7828 §3.2.2 | ✅ fixed |
| 36 | The same rule, on the transport it had just become reachable on | Low (SHOULD) | 7828 §3, §3.2.2 | ✅ fixed |
| 37 | A session outlived every timeout a server advertised | Low (SHOULD) | 7828 §3.2.2, §3 | ✅ fixed |
| 38 | A TTL with the sign bit set became a cache entry that never expired | Medium | 2181 §8 | ✅ fixed |
| 39 | The reserved CLASS wore the name of a different one | Low | 6895 §3.2, 2136 §2.4 | ✅ fixed |
| 40 | The one flag a refusal kept echoing | Low | 1035 §4.1.1, 6895 §2 | ✅ fixed |
| 41 | An authoritative "does not exist" for names it serves no zone for | **High** | 1035 §4.1.1, 8020, 1034 §4.3.2 | ✅ fixed |
| 42 | Unique goodbye records lost the cache-flush bit | Low | 6762 §10.1, §10.2 | ✅ fixed |
| 43 | NSEC3: the next hashed owner name written and read as hex | Medium | 5155 §3.3 | ✅ fixed |
| 44 | Zone file: wildcard and underscore names judged by hostname rules | **High** | 2181 §11, 4592 §2.1.1, 8552 | ✅ fixed |
| 45 | Zone file: a relative name taken as complete, silently | **High** | 1035 §5.1 | ✅ fixed |
| 46 | KEY and SIG could be written but not read back | Low | 2535 §4.4, 3597 §5 | ✅ fixed |
| 47 | The AD and CD header bits were neither read nor written | **High** | 4035 §3.2, 6840 §5.7 | ✅ fixed |
| 48 | The JSON reader dropped records without a word | **High** | 2181 §11, 3597 §2 | ✅ fixed |
| 49 | A response was matched by its transaction ID and nothing else | **High** | 5452 §9.1, §3, 4343 | ✅ fixed |
| 50 | AAAA wrote an IPv6 literal in URI bracket syntax | **High** | 3596 §2.4, 5952 §4 | ✅ fixed |
| 51 | A relative wildcard owner name was refused, and took its zone file with it | **High** | 1035 §5.1, 4592 §2.1.1 | ✅ fixed |
| 52 | SRV: a weight of 0 was never chosen, and an unreachable priority hid the rest | Medium | 2782 | ✅ fixed |
| 53 | A late answer desynchronised the reused TCP/DoT stream for good | **High** | 7766 §7, 8945 §5.4 | ✅ fixed |
| 54 | A field shorter than it should be was completed with zeros | **High** | 1035 §4.1.3, 4255 §3.1.3 | ✅ fixed |
| 55 | A signature said which type it covered, in a spelling nothing else reads | Medium | 4034 §3.2, 3597 §5 | ✅ fixed |
| 56 | A backslash in a zone file arrived as a backslash | **High** | 1035 §5.1 | ✅ fixed |
| 57 | A wildcard name was measured two octets short | Low | 1035 §2.3.4, 4592 §2.1.1 | ✅ fixed |
| 58 | A BADTIME refusal carried neither a signature nor the time | **High** | 8945 §5.2.3, §5.3.2 | ✅ fixed |
| 59 | A name went undefended for the one second after it was announced | Medium | 6762 §6, §8.1 | ✅ fixed |
| 60 | A synthesized answer reported recursion that was never asked for | Low | 1035 §4.1.1 | ✅ fixed |
| 61 | Two aliases pointing at each other were chased for as long as the peer answered | Medium | 1034 §5.2.2, 1035 §7.1 | ✅ fixed |
| 62 | A client that could not ask anybody answered as an authority that said no | Low | 1035 §4.1.1, 2308 §2.1 | ✅ fixed |
| 63 | A DNSClient could not be told to stop asking for recursion | Medium | 1035 §4.1.1, 1034 §5.3.3 | ✅ fixed |
| 64 | A cached RRset lost its signature when another signed RRset arrived for the same name | **High** | 4035 §4.5 | ✅ fixed |
| 65 | A zone with two key-signing keys was followed through whichever was listed first | **High** | 4034 §2.1.1, 4035 §5.2 | ✅ fixed |
| 66 | A compact denial of existence was read as a server failure | **High** | 9824 §3.1, 4034 §4.1.1, 2181 §11 | ✅ fixed |
| 67 | A key published beside the one the DS named signed answers that validated Secure | **High** | 4035 §5.2, §5.3.1, §4.3 | ✅ fixed |
| 68 | A zone's signature was accepted for names outside the zone | **High** | 4035 §5.3.1 | ✅ fixed |
| 69 | A signature with nothing to cover made the rest of the answer Secure | **High** | 4035 §5.3 | ✅ fixed |
| 70 | A denial was read from NSEC records nobody signed | **High** | 4035 §5.4 | ✅ fixed |
| 71 | The trust anchor probe believed every root DNSKEY RRset it was given | **High** | 5011 §2, §2.1, §2.2 | ✅ fixed |
| 72 | An answer without signatures was judged by whether the question was given | **High** | 4035 §4.3, §5.2 | ✅ fixed |
| 73 | An empty DS answer made a signed zone Insecure | **High** | 4035 §5.2, 6840 §5.2 | ✅ fixed |
| 74 | A cached answer held every RRset cached under the name | Medium | 1035 §4.1 | ✅ fixed |
| 75 | A cached NODATA answer came back as whatever the name was cached with last | Medium | 2308 §5 | ✅ fixed |
| 76 | The root's own wildcard `*.` was not a name Hermod would parse | Low | 4592 §2.1.1, 5155 §7.2.2, §8.4 | ✅ fixed |
| 77 | The zone signer could not sign a root zone with NSEC3 | Low | 5155 §3, §7.1 | ✅ fixed |
| 78 | A retransmitted question kept asking for a unicast reply | Low (SHOULD NOT) | 6762 §5.4 | ✅ fixed |
| 79 | An unanswered query was repeated every half second | Medium | 6762 §5.2 | ✅ fixed |
| 80 | A browser's first query went out at once | Low (SHOULD) | 6762 §5.2 | ✅ fixed |
| 81 | A browser asked again what another host had just asked | Low (SHOULD) | 6762 §7.3 | ✅ fixed |
| 82 | A known answer was listed until its last second | Low (SHOULD NOT) | 6762 §7.1 | ✅ fixed |
| 83 | Every known answer went into one query, however large | Medium | 6762 §7.2, §17 | ✅ fixed |
| 84 | An empty TXT record was reported as a change to an instance that had none | Low | 6763 §6.1 | ✅ fixed |
| 85 | An instance with two SRV records was described by the last one heard | Low | 6763 §5 | ✅ fixed |
| 86 | The transport clients asked for two types in one query of two questions | Medium | 9619 §4 | ✅ fixed |
| 87 | A TCP or TLS client waited for each answer before sending its next query | Low | 7766 §6.2.1.1, 7858 §3.3 | ✅ fixed |
| 88 | An escape in a SvcParam value was read as the characters that wrote it | Medium | 9460 §2.1, 1035 §5.1 | ✅ fixed |
| 89 | A SvcParam value was kept as the text that wrote it, not in its key's wire format | High | 9460 §2.1, §7, §8 | ✅ fixed |
| 90 | Two of RFC 9460's failure vectors were read as records | Low | 9460 §2.1, §2.4.3, §8 | ✅ fixed |
| 91 | A connection that ended in the middle of an answer failed every query on it, and asked none again | Low (SHOULD) | 7766 §6.2.4 | ✅ fixed |
| 92 | A TIMEOUT 0 outlived the connection it arrived on | Medium | 7828 §3.1, §3.2.2, 7766 §5 | ✅ fixed |
| 93 | Two names that differed only in the case of a letter above ASCII were taken for one | Medium | 6762 §16, §8.2, §9, §10.2, 6763 §4.1.1 | ✅ fixed |
| 94 | A response heard before the first probe cost the name | Medium | 6762 §8.1, §8.2 | ✅ fixed |
| 95 | A record a browser kept alive was asked for once, at 80 % | Low (recommendation) | 6762 §5.2 | ✅ fixed |
| 96 | Records of another class answered lookups and made instances | Low | 1034 §3.7.1 | ✅ fixed |
| 97 | A browser took its own IPv6 query for another host's, and skipped every second query | Low (SHOULD) | 6762 §7.3, §5.2 | ✅ fixed |
| 98 | A TTL that a class had the number of was read as that class, and a list of mnemonics as one | Medium | 1035 §5.1, 3597 §5 | ✅ fixed |
| 99 | A URI record's target was read as an HTTP URL | Medium | 7553 §4.4, 3597 §3 | ✅ fixed |
| 100 | Unless every string on a TXT line was quoted, a character-string was read with its escapes and quotes in it | Medium | 1035 §5.1, 7208 §3.3 | ✅ fixed |
| 101 | A name below localhost, and localhost asked for another type, went to the configured server | Low (SHOULD) | 6761 §6.3 | ✅ fixed |
| 102 | An "invalid" name went to the configured server | Low (SHOULD) | 6761 §6.4 | ✅ fixed |
| 103 | The server refused localhost and "invalid" names, and served what a zone held at them | Low (SHOULD) | 6761 §6.3, §6.4 | ✅ fixed |
| 104 | A test name or a private-address reverse name the server served no zone for was refused | Low (SHOULD) | 6761 §6.1, §6.2 | ✅ fixed |
| 105 | A .onion name was resolved through the configured server | Medium | 7686 §2 | ✅ fixed |
| 106 | The server refused .onion names, and served what a zone held at them | Low | 7686 §2 | ✅ fixed |
| 107 | A link-local name went to the configured unicast server | Low (SHOULD) | 6762 §22.1 | ✅ fixed |
| 108 | The server refused link-local names, and served what a zone held at them | Low (SHOULD) | 6762 §22.1 | ✅ fixed |
| 109 | The reverse names of ipv4only.arpa went to the configured server | Low (SHOULD) | 8880 §7.2 | ✅ fixed |
| 110 | Names in the RDATA of the older types were signed and checked in the case they were written | **High** | 4034 §6.2, 3597 §7 | ✅ fixed |
| 111 | An RRset under a signature was ordered by the length of its records before their RDATA | **High** | 4034 §6.3 | ✅ fixed |
| 112 | A KX answer came without its exchangers' addresses | Low | 2230 §3.1 | ✅ fixed |
| 113 | A client dialled one of a server's addresses and gave up when it failed | **High** | 8305 §4, §5 | ✅ fixed |
| 114 | A push client read a PUSH longer than 16,382 octets | Low | 8765 §6.3.1 | ✅ fixed |
| 115 | A push client answered a SUBSCRIBE, UNSUBSCRIBE or RECONFIRM request from the server with DSOTYPENI | Low | 8765 §6.2, §6.4, §6.5, 8490 §5.4.1 | ✅ fixed |
| 116 | A DSO client sent no Keepalive while one of its own went unanswered | Low | 8490 §6.5.1, §7.1 | ✅ fixed |
| 117 | A push client sent other SUBSCRIBEs to a server inside the retry delay of a refused one | Low | 8765 §6.2.2 | ✅ fixed |
| 118 | The records of a push session that ended answered nothing, and were not served stale | Low | 8765 §6.3.1, 8767 §4 | ✅ fixed |
| 119 | A server never copied the DO bit into its response | Low | 3225 §3 | ✅ fixed |
| 120 | A forwarding server recursed for a query that did not ask for it | Medium | 1034 §4.3.1 | ✅ fixed |
| 121 | A forwarding server denied recursion in the answers from its own zone | Low | 1034 §4.3.1, 1035 §4.1.1 | ✅ fixed |
| 122 | A forwarding server answered a recursive query with a bare alias, or with a referral | **High** | 1034 §4.3.1 | ✅ fixed |
| 123 | A forwarding server handed signatures to a client that had not asked for them | Low | 3225 §3, 4035 §3.2.1 | ✅ fixed |
| 124 | A record from the cache was handed on with the TTL it had arrived with | Medium | 1035 §3.2.1, 2308 §5, §6 | ✅ fixed |
| 125 | A forwarding server left the DNS Cookie out of the answers it had from further up | Medium | 7873 §5.2.3, §5.2.5 | ✅ fixed |
| 126 | A channel that ended while a query waited for its window took every query on it into its deadline | Low (SHOULD) | 7766 §6.2.4 | ✅ fixed |
| 127 | A truncated answer was cached as if it were the whole RRset | Low (SHOULD) | 1035 §7.4, 2181 §9 | ✅ fixed |
| 128 | An address the zone had taken back was served stale once its server was down | Medium (MUST), only with `ServeStale` | 8767 §4 | ✅ fixed |
| 129 | Truncated answers, and records with a TTL of zero, were kept for serving stale | Low (SHOULD), only with `ServeStale` | 1035 §3.2.1, §7.4, 8767 §4 | ✅ fixed |
| 130 | An address the zone had taken back was still served stale where an alias led to it | Medium (MUST), only with `ServeStale` | 8767 §4, 2308 §2.1 | ✅ fixed |
| 131 | A stale address behind an alias passed for a fresh one, and its time started again | Low, only with `ServeStale` | 8767 §5 | ✅ fixed |
| 132 | A push client subscribed to a name again without cancelling the SUBSCRIBE it gave up on | Medium (MUST NOT) | 8765 §6.2.1, §6.4.1 | ✅ fixed |
| 133 | A PUSH that arrived between two push clients aborted the connection | Low (MUST) | 8765 §6 | ✅ fixed |
| 134 | A label that is not UTF-8 made a response unreadable, and a query for one went unanswered | Medium | 2181 §11, 1035 §5.1 | ✅ fixed |
| 135 | Names were compared by the case rules of Unicode | Low (MUST) | 4343 §3 | ✅ fixed |
| 136 | A dot within a label counted as the boundary of a zone | High (MUST) | 4035 §5.3.1, 1035 §5.1 | ✅ fixed |
| 137 | Signed records were Secure whatever name had been asked for | High (MUST) | 4035 §5.3.1, §5.4 | ✅ fixed |
| 138 | A wildcard answered for names that exist, and a denial did not have to rule one out | High (MUST) | 4035 §5.3.4, §5.4, 5155 §8.8 | ✅ fixed |
| 139 | The NSEC record of a zone cut denied what is in the child | Medium (MUST NOT) | 6840 §4.1, 6672 §5.3.4.1, 4035 §3.1.4.1 | ✅ fixed |
| 140 | The response to an alias had the RCODE, the SOA and the denial of none | Medium (MUST) | 6604 §3, 2308 §2.1, 4035 §3.1.3 | ✅ fixed |
| 141 | An alias went out without its signature, and one from a wildcard without its proof | Medium (MUST) | 4035 §3.1.1, §3.1.3.3 | ✅ fixed |
| 142 | NODATA for an empty non-terminal came without a proof | Medium (MUST) | 4035 §3.1.3.2, 4592 §2.1.3 | ✅ fixed |
| 143 | The SOA of a negative answer kept its own time to live | Low | 2308 §3, 4034 §3 | ✅ fixed |
| 144 | A zone cut within a zone cut, or below a DNAME, was the one referred to | Medium | 1034 §4.3.2, 6672 §2.4 | ✅ fixed |
| 145 | ANY with the DO bit had every signature twice | Low | 2181 §5 | ✅ fixed |
| 146 | A record was read past its RDLENGTH, and a number past the end of the message | High | 1035 §4.1.3, 4034 §4.1.2 | ✅ fixed |
| 147 | An SSHFP of a kind Hermod does not know cost the whole answer | Low | 4255 §3.1.1, §3.1.2 | ✅ fixed |
| 148 | The octets above 127 of a character-string were lost | Medium | 1035 §3.3, §5.1 | ✅ fixed |
| 149 | A zone file was not always read as RFC 1035 says | Medium | 1035 §5.1 | ✅ fixed |
| 150 | Presentation formats: mnemonics, ech, LOC and SOA | Low (MUST) | 4034 §2.2, App. A.1; 4398 §2.2; 9848 §3; 9460 §2.1; 1876 §3; 1035 §3.3.13 | ✅ fixed |
| 151 | The signer put names into the chain of denial that are not the zone's | Medium (MUST) | 6672 §2.4, 4034 §6.3, 9077 §3, 5155 §7.1 | ✅ fixed |
| 152 | A truncated response lost its OPT record when it had no answers | Low (MUST) | 6891 §7 | ✅ fixed |
| 153 | Requests that cannot be right were answered, and the FORMERR had no OPT record | Medium (MUST) | 9619 §4, 6891 §6.1.1, §7, 7873 §5.2.2 | ✅ fixed |
| 154 | A zone of class IN answered for the other classes, with authority | Medium | 1034 §3.7.1, §4.2 | ✅ fixed |
| 155 | A zone transfer was answered with "no such record" | Low | 5936 §2.2 | ✅ fixed |
| 156 | A chain of compression pointers ended the process | High | 1035 §4.1.4, §3.1 | ✅ fixed |
| 157 | A zone could deny the names of every other zone | High (MUST) | 4035 §5.4, 5155 §3, §8.3 | ✅ fixed |
| 158 | A record of a zone without a DS excused the forged one beside it | High (MUST) | 4035 §4.3, §5.2 | ✅ fixed |
| 159 | What an alias does not lead to was forgotten at once, or kept for too long | Medium (MUST NOT) | 2308 §1, §5, §8 | ✅ fixed |
| 160 | One signature that does not verify made an answer Bogus, whatever was beside it | Medium (SHOULD) | 6840 §5.4 | ✅ fixed |
| 161 | An NSEC3 record with unknown flags was believed, and one with an unknown hash hid the others | Low (MUST) | 5155 §8.1, §8.2 | ✅ fixed |

The Status column was uniform until finding 58, which is the first to land
**open** — documented here, with its test left red as the tracking signal that
[PLAN.md §9](PLAN.md) asks for. The test carries the `KnownIssue` category, which
is what tells a red suite apart from a red *new* suite, and which the mutation
sweep leaves out: a test that fails for a documented reason fails for the mutant
and the clean tree alike, so it can detect nothing while it is open.

Most of them were found *after* the first eight were fixed, by tests written to
deepen areas the suite had already reported green. That is the argument for the
queued list in the README: untested working code is where the next one will
be. Findings 21, 23, 25 and 27 make a sharper version of the same point — all
four sit in code that was already there and already believed to work. Findings
26 and 27 add another: both were found while implementing something else, by
a test written for a different purpose that happened to walk past them. So were
34 and 35, noticed while 30 to 32 were being fixed — and 34 is the sharpest
version of it yet, because two rounds had already edited the very line that
causes it, on two other transports, without either one looking at the third.

That first sentence used to carry a count, bumped by hand every time the list
grew — ten, eleven, twelve, fourteen, sixteen, seventeen — and then it stopped
being bumped and spent ten findings quietly wrong, through a documentation audit
that fixed four other stale counts and walked past this one. A number that has
to be maintained to stay true eventually will not be, so this sentence no longer
has one.

---

## A recurring theme: RDLENGTH is authoritative

Findings 2, 3 and 4 are the same mistake in three places. RFC 1035 §4.1.3 makes
RDLENGTH the definitive extent of a record's RDATA. Three parsers ignored it and
instead read until the *stream* ended, which works only when the record happens
to be last in the message — true in a unit test, false in real traffic, where an
OPT record almost always trails.

The symptom is not a mangled record. It is a mangled *message*: the over-reading
parser consumes the next record's bytes, and everything after it is lost. That
is why a live `cloudflare.com/HTTPS` query returned SERVFAIL rather than a
partly-wrong answer.

All three now derive their bounds from RDLENGTH, and the tests assert the
stream lands exactly on the RDATA end.

A fourth instance surfaced later, and it had never been reachable. Every record
type also carried a bare `X(Stream)` constructor that `DNSInfo`'s reflection
registry could not reach — it looks up `(DomainName, Stream)` and
`(DNSServiceName, Stream)`, and nothing else. Their shared base left RDLENGTH
unread and the subclasses disagreed about whose job that was: `TXT`, `DNSKEY`
and `SVCB` read it, `A`, `MX` and `SOA` did not, and would have taken the two
length octets for RDATA. Dead code deviates from nothing, so this gets no number
of its own — but it sat in all forty record files beside the correct
constructor, which is what the next record type would have been modelled on.
All forty are gone, and `RecordTypeRegistryTests` goes red if one comes back.

---

# The findings in detail

Ordered by how they were found rather than by number, so the ones that share a
root cause stay together.

## 1 — Query names were lowercased before reaching the wire

*RFC 1035 §2.3.3:* "When you receive a domain name or label, you should preserve
its case." *RFC 4343* then makes clear that preserving case must not make case
significant: the two names are still the same name.

`DomainName`, `DNSServiceName` and `DNSServiceInstanceName` all lowercased in
`TryParse`, so `MiXeD.CaSe.ExAmPlE` left as `mixed.case.example`. Harmless to
interoperability, but it makes dns-0x20 query randomization — a cheap anti-
spoofing measure that depends on the case surviving the round trip — impossible
to build on top of these types.

The reason this sat open is that it could not be fixed by deleting the
`ToLowerInvariant()` calls alone. Case was being normalized at the *front door*,
which silently papered over three things behind it:

- **`Equals` was `Ordinal` while `GetHashCode` was `OrdinalIgnoreCase`.** A
  broken contract, unreachable only because every instance was already
  lowercased. Preserving case makes it live immediately, and
  `InMemoryDNSZone` keys a `ConcurrentDictionary` on `DNSServiceName` — so a
  zone lookup would have started missing records that were definitely there.
- **`CompareTo` used `String.CompareTo`**, which is culture-sensitive.
- **`DNSCache.noDataCache`** is keyed by `"<name>|<type>"` with an ordinal
  comparer, so `EXAMPLE.com` and `example.com` would have become separate
  entries.

**Fix.** Parsing preserves case; `Equals`, `CompareTo` and the string operators
are all `OrdinalIgnoreCase`, matching the hash that was always there; the
negative cache uses a case-insensitive comparer. `DNSSECValidator` needed no
change — `SerializeCanonicalName` already lowercases explicitly, as RFC 4034
§6.2 requires for the canonical form.

Verified by `Case_Is_Preserved_On_The_Wire` (now byte-exact rather than
case-insensitive), `Names_Differing_Only_In_Case_Are_The_Same_Name`,
`Service_Names_Differing_Only_In_Case_Are_The_Same_Name`,
`Client_Puts_The_Query_Name_On_The_Wire_With_Its_Case`,
`Response_Echoing_A_Lowercased_Question_Is_Accepted` and
`Question_Case_Is_Echoed_Unchanged`. All five fail against the previous revision.

Note that the *answer's* owner name still comes back in the zone's spelling
rather than the query's. That is conformant — the case the zone data entered
with is what is preserved — and it coincides with the query's spelling once
`DNSServerOptions.UseCompression` is on, because the owner then becomes a
pointer at the QNAME.

## 9 — Name compression: the suffix table could never match

*RFC 1035 §4.1.4.*

Found while making compression case-insensitive for finding 1. Three separate
defects, which happened to cancel out:

1. **Suffix keys were stored without a trailing dot** (`example.com`) while every
   lookup used the full name *with* one (`www.example.com.`). No suffix entry
   could ever be hit, so suffix compression — the whole point of §4.1.4 — was
   dead code. Only exact repeats of a complete name compressed.
2. **The offsets were wrong anyway.** Every suffix was recorded at
   `CurrentOffset + 1 + labelLength`, measured from the start of the *name*
   rather than from a running position. That is correct for the first label and
   wrong for every one after it.
3. **`Array.IndexOf(labels, label)` resolved a repeated label to its first
   occurrence**, so in `a.b.a.example.` the suffix after the second `a` was
   computed as though it followed the first.

Fixing (1) alone would have activated (2) and (3) and started emitting pointers
into the middle of labels — corrupt messages, on the wire, for every name with a
shared suffix.

**Fix.** All three at once: a running offset advanced label by label, suffixes
built by position rather than by value, and keys case-folded so they match the
lookups. A 14-bit guard was added while there — RFC 1035 §4.1.4 gives a pointer
only 14 bits of offset, so a name at or beyond 16384 must not be recorded at
all, or the pointer silently truncates.

Verified by `Shared_Suffix_Is_Actually_Compressed` (asserts a pointer is
genuinely emitted, not merely that the message still decodes),
`Name_With_Repeated_Labels_Compresses_To_Correct_Offsets` and
`Mixed_Case_Name_Compresses_Against_Its_Lowercase_Twin` — plus the 38 WSL
interop tests, where dig, kdig, drill and BIND all still parse what Hermod
emits.

## 2 — TXT/SPF: only the first character-string was parsed

*RFC 1035 §3.3.14:* "TXT-DATA: One or more `<character-string>`s."
*RFC 7208 §3.3:* they are concatenated.

TXT's stream constructor called `ExtractCharacterString` once, so any TXT above
255 bytes was truncated on read — precisely the population (DKIM keys, long SPF
policies, DMARC) that exceeds 255 bytes. Serialization was already correct, so
Hermod could emit a record it could not read back.

`SPF` was worse: it decoded its text with `DNSTools.ExtractName`, the *domain
name* parser, so any `.` in a policy became a label boundary.

**Fix.** Added `DNSTools.ExtractCharacterStrings(Stream, RDLength)`, which reads
exactly RDLENGTH octets as a sequence of character-strings. `TXT` and `SPF` both
use it and concatenate the result.

Verified by `TXT_MultiString_Rdata_Is_Fully_Parsed`,
`TXT_MultiString_Parsing_Leaves_Stream_At_Rdata_End`, and — against real BIND
output — `Hermod_Handles_A_MultiString_Txt_From_Bind`.

## 3 — URI: target was emitted as DNS labels

*RFC 7553 §4.5:* the Target is "the remaining octets of the RDATA" — not a
domain name, not a character-string.

Both directions went through the domain-name codec, so
`https://www.example.com/path` was written as length-prefixed labels
(`0b https://www 07 example 08 com/path 00`). Every other implementation reads
garbage from that.

**Fix.** `SerializeRRData` now writes the target as raw ASCII octets after
Priority and Weight, and a new `ReadTarget` helper reads `RDLENGTH - 4` octets
back. Name compression is explicitly not applied.

Verified by `URI_Target_Is_The_Remaining_Rdata_Octets`.

## 4 — SVCB/HTTPS: SvcParam loop ran past its own RDATA

*RFC 1035 §4.1.3, RFC 9460 §2.2.*

Both records read RDLENGTH and then ignored it, looping `while (true)` over
SvcParams until the stream ended. With an OPT record trailing the answer — the
normal case — the OPT bytes were consumed as bogus SvcParams and the outer
record loop then threw, so the client surfaced SERVFAIL with zero answers for a
response `dig` renders without complaint.

**Fix.** One shared `SVCB.ParseSVCParameters(Stream, remainingRDataLength)`,
bounded by RDLENGTH and used by all four SVCB/HTTPS stream constructors. It
rejects a SvcParam that claims more bytes than remain, and trailing bytes after
the last param. The two constructors that never read RDLENGTH at all now do.

Verified by `Https_Record_Followed_By_Another_Record_Does_Not_Overrun` (offline)
and `Https_Svcb_Records_Resolve_In_The_Wild` (live against 1.1.1.1).

## 5 — A single spoofed datagram killed the pending query

*RFC 5452 §4.2:* a resolver "MUST ignore" responses that do not match the
outstanding query.

Hermod correctly *rejected* a response with a wrong transaction ID, but the
client did a single `ReceiveAsync`, so the first datagram to arrive ended the
query whether or not it was accepted. The genuine reply arriving microseconds
later was never read.

That inverts the requirement. Instead of shrugging off forged packets, any
off-path attacker who lands one datagram achieves a denial of service — cheaper
and more reliable than winning a cache-poisoning race.

**Fix.** `DNSUDPClient` now loops on receive, comparing the transaction ID in
the first two octets and discarding non-matching datagrams until a match arrives
or the existing timeout expires.

Verified by `Spoofed_Response_Does_Not_Kill_The_Pending_Query`.

## 6 — Server omitted OPT and never answered BADVERS

*RFC 6891 §6.1.1:* responders "MUST include an OPT record in their respective
responses." *§6.1.3:* an unsupported EDNS VERSION "MUST" be answered with BADVERS.

`AuthoritativeDNSRequestHandler` built every response with an empty additional
section, so a requestor could not tell whether the server spoke EDNS, could not
learn its payload size, and `dig +edns=1` got NOERROR where BADVERS was required.

**Fix.** Added `DNSResponseCodes.BadVersion = 16` and a `BuildResponseOPT`
helper that attaches an OPT to every response *when the query carried one*,
advertising the server's own payload size (default 1232, per DNS Flag Day 2020).
Options are deliberately not echoed — unknown options must be ignored (§6.1.2),
and reflecting them would make the server an amplifier.

Verified by `Response_To_Edns_Query_Contains_An_Opt_Record`,
`Unknown_Edns_Version_Yields_BADVERS`, and `Unknown_Edns_Options_Are_Not_Echoed`.

## 7 — Server never truncated oversized UDP responses

*RFC 1035 §4.2.1:* "Longer messages are truncated and the TC bit is set."
*RFC 6891 §6.2.5:* never exceed the requestor's advertised buffer.

A 600-byte TXT produced a **673-byte UDP response with TC=0**, both without EDNS
and with EDNS advertising 512. Such datagrams fragment or get dropped by
middleboxes, and because TC was clear the client was never told to retry over
TCP — the answer simply vanished.

**Fix.** `DNSServer.SerializeForUDP` computes the limit as 512 without EDNS, or
`min(advertised, MaxUDPResponseSize)` with it, then sheds answer records from the
end until the message fits and sets TC=1. The OPT record is retained so the
response stays EDNS-conformant.

Verified by `Large_Answer_Without_Edns_Is_Truncated_Or_Fits_512_Bytes` and
`Answer_Respects_The_Advertised_Edns_Payload_Size`.

## 8 — Unparseable requests were dropped instead of answered FORMERR

*RFC 1035 §4.1.1:* RCODE 1 means "the name server was unable to interpret the
query."

A request truncated mid-name produced no reply at all. A client cannot
distinguish "malformed request" from "server down", and retries blindly.

**Fix.** The UDP parse is now its own `try`; on failure the server builds a
minimal FORMERR from the first two octets and replies. Two guards keep this
safe: datagrams under 12 bytes are ignored, and anything with QR already set is
never answered, so two servers cannot ping-pong error replies.

Verified by `Truncated_Request_Does_Not_Break_The_Server`.

## 10 — Wildcard-expanded RRsets failed validation

*RFC 4035 §5.3.2:* if the RRSIG's Labels field is less than the number of labels
in the RRset's owner name, the RRset was synthesized from a wildcard, and the
validator must rebuild the signed data using `*.` followed by the rightmost
`Labels` labels — not the expanded name.

`BuildSignedData` always used `rr.DomainName.FullName`. For an answer at
`anything.wild.example.` covered by the signature over `*.wild.example.`, it
hashed a name no signer ever signed, and the result was **Bogus**.

Wildcards are not an edge case — they are how much of the DNS serves catch-all
subdomains, and a validating client would have rejected all of it. The failure
was fail-closed, so it denied rather than admitted, but it denied
correctly-signed data.

**Fix.** A `SignedOwnerName(OwnerName, Labels)` helper applies §5.3.2 and is used
for every RR's canonical owner name. Three cases are handled explicitly: the root
name (which splits into one empty label and must not be treated as a real one), a
wildcard directly at the root (`Labels = 0` → `*.`), and a Labels count that
*exceeds* the owner's — where the name is left alone so the signature check fails
on its own rather than having a name invented for it.

This needed no change to `DomainName`, because the canonical form is built from
strings by `SerializeCanonicalName`. Finding 11 therefore does not block it.

Verified by `Wildcard_Expanded_Rrset_Validates` against a signature made by
BIND's `dnssec-signzone`, with the non-wildcard path still covered by the ten
existing RSA and ECDSA RRSIG tests.

## 12 — A revoked KSK was never removed from the trust anchors

*RFC 5011 §2.1:* once a resolver sees a trust-anchor key republished with the
REVOKE bit set, it must stop treating that key as a trust anchor.

`ProbeForTrustAnchorUpdatesAsync` matched the revoked key against the stored
anchors by key tag. But the key tag is a checksum over the whole DNSKEY RDATA,
**including the Flags field** — so setting REVOKE changes it. The tag computed
from the revoked key could never equal the tag stored while the key was live, the
`RemoveAll` matched nothing, and the revocation was silently ignored.

This one failed *open*: a key the zone operator had explicitly announced as
compromised stayed trusted indefinitely — the exact scenario RFC 5011's
revocation mechanism exists to handle. It also broke the "never re-admit"
guard, which recorded the revoked key under its post-revocation identity and so
never recognized the key when it came back.

**Fix.** `ComputeKeyTag` gained a private overload taking the RDATA fields, so
the tag the key had *before* revocation can be computed. Revocation now matches
anchors on that tag (and the post-revocation one, harmlessly), and records both
identities in `revokedAnchors` so the key cannot start a fresh hold-down later.

*Since [finding 71](#71--the-trust-anchor-probe-believed-every-root-dnskey-rrset-it-was-given)*
the match is by digest, not by tag, and a revocation is processed only when the
revoked key signed the RRset itself. The fix above made the revocation reliable,
and so made a forged one reliable too.

Verified by `Revoked_Ksk_Is_Removed_From_The_Trust_Anchors`, which first asserts
the premise (`ComputeKeyTag(revoked) != ComputeKeyTag(live)`) so a future
regression cannot be mistaken for a test bug, and `Revoked_Key_Cannot_Come_Back`.

The rest of RFC 5011 was already correct: the 30-day hold-down, the refusal to
trust a key on first sight, and the continuity requirement all passed unchanged.

## 13 — The authoritative server ignored the CNAME rule

*RFC 1034 §4.3.2 step 3a:* when the queried node holds a CNAME and QTYPE is not
CNAME, the server copies the CNAME into the answer section and restarts the
query at the canonical name.

`AuthoritativeDNSRequestHandler` delegated to a zone lookup that matches on owner
**and** type, so an alias answered only a `QTYPE=CNAME` query. Asking for `A` at
a name that is a CNAME returned **NOERROR with an empty answer** — NODATA. A
resolver reads that as "this name exists and definitively has no A record" and
caches it.

Aliases therefore worked only for clients that already knew they were aliases,
which is none of them. This was the most user-visible of the findings: the zone
looks correct, `dig CNAME` confirms it, and every ordinary lookup returns nothing.

**Fix.** A `FollowCanonicalNames` step in the handler, applied on the NODATA
path. It is deliberately in the handler rather than in `InMemoryDNSZone`: the
rule is server behaviour and must hold for any `IDNSZoneStore`, and it needs only
the existing `Lookup` interface — one lookup for the CNAME, one to restart the
query at the target.

Details worth keeping:

- `QTYPE=CNAME` and `QTYPE=ANY` skip the restart. The store already answers both
  directly, and restarting would duplicate the record.
- The chase follows the whole chain while it stays in the zone, so
  `alias2 → alias → a` is answered in one round trip.
- It stops at the zone edge. When the canonical name is not held here, the CNAMEs
  gathered so far are returned and the resolver continues from them — what
  RFC 1034 expects of an authoritative server.
- Loops are caught by a visited set, not only by the depth limit. RFC 1034 §4.3.2
  warns the chain can loop; a two-element cycle would otherwise be walked sixteen
  times and each CNAME added to the answer on every pass.

Verified by `Query_For_A_At_An_Alias_Returns_The_Cname` (which now also asserts
the A record is appended, not just the CNAME),
`Unknown_Type_At_An_Alias_Still_Returns_The_Cname`,
`Chained_Alias_Resolves_Or_Refers` (both links plus the A record) and
`Cname_Loop_Does_Not_Hang_The_Server`, which serves a deliberately cyclic zone
and asserts each link appears exactly once.

RFC 2181 §10.1 was never violated — `Alias_Node_Carries_No_Data_Of_Its_Own`
passed throughout, and still does.

## 14 — NODATA answers were never served from the cache

*RFC 2308 §5:* negative answers, both NXDOMAIN and NODATA, are to be cached.

NXDOMAIN was cached correctly; NODATA was not, and two identical queries produced
two requests every time.

The cause was one condition in `DNSCache.Add`. An answer-less response was stored
only when its RCODE was `NameError` or `Refused`; a NODATA response — NOERROR
with an empty answer section — fell straight through to `return this` and was
never stored at all. Everything downstream was correct and unreachable:
`DNSClient` computed a TTL and called `AddNoData` per type, and the lookup path
checked `IsNoData`, but that check sits behind `TryGetDNSInfo`, which had nothing
to return.

**Fix.** `Add` now recognizes NODATA as negative, on one extra condition: the
response must carry an SOA in the authority section. That is what separates a
NODATA answer from a *referral*, which is also NOERROR with an empty answer
section but carries NS records instead. Caching a referral here would record
"this type does not exist" for a name whose data merely lives on another server.

Verified by `Repeated_Nodata_Query_Is_Served_From_The_Cache` and
`Referral_Is_Not_Cached_As_Nodata`, both counting datagrams that actually reached
the socket rather than asking the cache what it believes.

**The referral half came back once, on Hermod master only.** The guard sat in
`DNSCache.Add`, and `DNSClient` still called `AddNoData` for every NOERROR answer
without answers, referrals included. That entry was reachable only behind one
for the name, which `Add` never made of a response without an SOA. Hermod
b6f7ff63 (2026-11-18) let a NODATA kept on its own answer a query, and the
nightly's lane against Hermod master went red on `Referral_Is_Not_Cached_As_Nodata`
the same day: one request where two were due. f5f7640d moved the guard to where
the NODATA is kept — only an answer with an SOA in its authority section, as RFC
2308 §2.2 tells the two apart and §5 says "Negative responses without SOA records
SHOULD NOT be cached" — and `DNSClientNoDataCache_Tests.A_Referral_Is_Not_Kept_As_A_NODATA`
pins it in Hermod. The suite's pin never carried the regression.

## 15 — The negative TTL ignored the SOA MINIMUM

*RFC 2308 §4:* the TTL of a negative answer is the minimum of the SOA's **MINIMUM
field** and the SOA record's own TTL.

Also two problems, and the second made the first untestable.

Where the SOA was consulted, `DNSClient` and `DNSCache.Add` both read
`soa.TimeToLive` — the record's TTL — and never looked at the MINIMUM field that
RFC 2308 repurposed for exactly this. Understandable, since every *other* record's
lifetime does come from its TTL.

But the entry would not have expired even with the right number: `TryGetDNSInfo`
called `FilterExpiredRecords`, which returns a negative entry unconditionally
(there are no answer records whose TTLs it could filter) and never consulted the
entry's own `EndOfLife`. A negative entry was therefore returned until the
cleanup timer happened to sweep it, whatever lifetime it had been given.

**Fix.** A shared `DNSCache.ComputeNegativeCacheTTL(response)` applies §4 —
`min(MINIMUM, SOA TTL)`, falling back to the configured default when there is no
SOA — and is used by both the NXDOMAIN and NODATA paths. `TryGetDNSInfo` now
enforces the entry's expiry for entries with no answers.
(An entry with an alias in it has an answer, and was left out here: finding 159.)

Verified by `Negative_Answer_Expires_After_The_Soa_Minimum`, which sets MINIMUM
to 1 s and the SOA's own TTL to an hour, so reading the record TTL instead — the
original mistake — still fails the test.

## 11 — Wildcard owner names could not be represented

*RFC 4592 §2.1.1:* a wildcard domain name is one whose leftmost label is a single
asterisk. It is an ordinary label as far as the wire format is concerned.

`DomainName.Parse("*.wild.example")` threw: the regex requires a label to start
with a letter or digit. Wildcard owner names do reach clients — the NSEC and
RRSIG records that prove a wildcard match carry them — so a record a signer
legitimately produced could not be read back.

**Fix.** The asterisk is validated and stripped before the hostname regex runs,
in the two places that parse owner names read from the wire:
`DomainName.ParseLenient` (via a new `AllowWildcardLabel` flag alongside the
existing `AllowUnderscoreLabels`) and `DNSServiceName.Parse`, which is already
the owner-name parser — it exists to allow `_` labels.

Two deliberate limits:

- **`DomainName.Parse` still rejects it.** A wildcard is never a hostname, and
  leniency belongs only on the path that reads names off the wire. The test
  asserts the strict parser keeps refusing.
- **Only the leftmost position is accepted.** RFC 4592 §2.1.1 is specific that
  only a leading `*` makes a wildcard; an asterisk elsewhere is an ordinary
  label that happens to contain one. `a.*.example` and `*x.example` are legal on
  the wire but stay rejected, because neither is a wildcard and accepting them
  would quietly widen what this API produces.

Verified by `Wildcard_Owner_Names_Are_Representable`, four
`Wildcard_Label_Is_Only_Accepted_Leftmost` cases, and
`Wildcard_Owner_Name_Round_Trips_Through_The_Wire`, which checks the label goes
out as the single octet 0x2A and comes back through the suite's independent
reader unchanged.

With this the suite's fixture loader no longer needs its substitute-owner
workaround: wildcard records load from the zone file like any other, and
`SignedZoneFixture.WildcardSignature` has been deleted.


## 16 — An unknown RR type in a request was answered FORMERR

*RFC 3597 §2:* an implementation must be able to handle records of a type it
does not recognise, treating their RDATA as opaque.

`DNSPacket.ParseResourceRecords` dispatched on the record type with a `switch`
expression carrying arms for `A` and `OPT` and no default. Any other type threw
a `SwitchExpressionException`, the parse failed, and the server answered
FORMERR — the very path added for finding 8, now firing on messages that were
not malformed at all.

The question section was always readable; only a record in the additional
section was not. So a query carrying anything the build had no parser for — a
TSIG, a client-side cookie in record form, any type assigned after this build —
was refused rather than served, and RFC 1035 §4.1.1's "unable to interpret the
query" was reported for a query that was perfectly interpretable.

It had gone unnoticed because well-formed queries carry no records outside the
additional section, and the only additional record Hermod had ever been sent
was OPT. Wiring up TSIG is what produced the first request with something else
in it.

**Fix.** Unknown types are read by their outer shape rather than parsed: CLASS
and TTL are stepped over, RDLENGTH is read, and the stream advances past the
RDATA, which keeps it aligned for whatever follows. The two known types keep
their existing constructors.

Verified by `A_Server_Without_Keys_Ignores_Tsig_Entirely`, which sends a
TSIG-signed query to a server that has no TSIG keys configured and asserts it is
answered normally — the record is unknown to that server, and unknown is not
malformed.

*Superseded in part.* This fix stepped over the record and discarded it, which
finding 21 later showed to be only half of §2: "opaque" describes the RDATA, not
a licence to drop the record. The request parser now keeps what it steps over.

## 17 — Aggressive NSEC caching: unreachable, unvalidated, and mis-ordered

*RFC 8198 §3, RFC 4034 §6.1.*

RFC 8198 lets a resolver answer from a cached NSEC record: one record proves a
whole *range* of names absent, so any name inside that range can be denied
without asking again. Hermod had an implementation of this, and both the README
and PLAN listed it as "implemented, currently untested". Testing it turned up
four defects, and the order in which they hid each other is the interesting part.

**It never ran.** The block that cached NSEC records sat *after* an early
`break` for `NameError` — and NXDOMAIN is precisely the response that carries
denial records. The feature was dead code for its entire purpose. This was found
by mutation: removing the validation check below changed nothing, which it
should have, and that only makes sense if the code was unreachable.

**It validated nothing.** §3 permits aggressive use only for DNSSEC-validated
records, and that condition is the whole safety argument. Hermod cached NSEC
records out of any response at all. Had the code been reachable, an off-path
attacker who lands one forged NXDOMAIN carrying a wide NSEC range would have
suppressed every name in that range for the TTL — cheaper than cache poisoning,
because there is no race to win against a specific query. The two defects
cancelled out, which is luck rather than design: fixing the reachability alone
would have opened the hole.

**It compared names as strings.** The lookup's own comment cited RFC 4034 §6.1
canonical order; the code below it called `String.Compare(…, Ordinal)`. Those
are different orders — canonical compares labels from the rightmost, ordinal
walks characters left to right. The consequence is not a missed cache hit but a
wrong denial: with an NSEC spanning `b.example.` → `d.example.`, the name
`c.z.example.` looks like it falls inside, because `c` sits between `b` and `d`.
It does not; it lives under `z.example.`, outside the span entirely. A resolver
believing that returns NXDOMAIN for a name that may well exist.

**It guessed the zone.** Both the store and the lookup derived a zone by taking
the last three labels of the query name, with `// use last 2+ labels as
approximation` written next to it. That is right for `a.example.com` and wrong
wherever the zone cut sits elsewhere.

**Fix.** The caching moves ahead of the early returns, so it sees every
response. It is gated on `DNSSECStatus == Secure`; since `DNSClient` does not
validate inline, the path is now dormant — which is the correct state for a
feature whose precondition is unmet, and strictly better than an unauthenticated
denial cache. The range check uses `DenialOfExistenceValidator.CompareCanonical`,
the comparator finding 17's sibling work already needed, rather than a second
copy. The zone comes from the SOA in the authority section when storing, and the
lookup walks the query name's ancestors instead of guessing.

Verified by `Range_Is_Judged_In_Canonical_Order_Not_String_Order`,
`Deeper_Names_Inside_The_Gap_Are_Recognised`, `The_Last_Nsec_In_A_Zone_Wraps_Around`,
`The_Zone_Is_Not_Guessed_From_The_Shape_Of_The_Name` and
`An_Unvalidated_Nsec_Never_Reaches_The_Cache`. The last one needed its own
correction: its first version used a scripted responder whose authority section
carries only an SOA, so there was no NSEC to cache and the test passed with or
without the fix. It now builds the NXDOMAIN by hand with an NSEC in it, and
fails when the validation gate is removed.

This is the entry the queued list predicted. It sat under "implemented,
currently untested" for the whole life of the suite, and every one of the four
defects was reachable by reading the code — nobody had.


---

## 18 — Negative answers carried no SOA, so none of them could be cached

*RFC 2308 §3.*

> Name servers authoritative for a zone MUST include the SOA record of the zone
> in the authority section of the response when reporting an NXDOMAIN or
> indicating that no data of the requested type exists. This is required so that
> the response may be cached.

Hermod's authoritative server answered NXDOMAIN and NODATA correctly and sent
both with an empty authority section. The RCODE was right; the record that makes
it *usable* was missing.

The consequence is not a wrong answer, which is why it survives review easily —
it is that no resolver in the path can remember the answer. Every repetition of
a query for a name that does not exist goes back to the origin, and negative
traffic is not a rounding error: a typo in a mail server's configuration, a stale
CNAME target, or a probe for a name that never existed all repeat indefinitely.
RFC 2308 exists precisely because this was a real load problem in the 1990s, and
the SOA is how the responder tells the world how long it may stop asking.

It also removes the only handle the resolver has on *how long*: finding 15 fixed
Hermod's client to compute the negative TTL as `min(SOA.MINIMUM, SOA.TTL)`, and
that code had nothing to work with when Hermod itself was the server. The two
findings are the same requirement seen from the two ends of the wire, which is
why the client side passed its tests while the server side was silently
unhelpful.

**Fix.** `InMemoryDNSZone` now knows its own apex — the owner name of the SOA it
holds — and every NXDOMAIN and NODATA it returns cites that SOA. The zone gained
the rest of RFC 1034 §4.3.2 at the same time, since all of it turns on the same
question of what the zone actually contains: empty non-terminals (a name with
descendants but no records is NODATA, not NXDOMAIN), wildcard synthesis, and
delegations answered as referrals with AA clear.

Records the store happens to hold outside its apex — an `in-addr.arpa` name
alongside a forward zone, as the standard test fixture does — are still answered
by exact name and still get no SOA. That is deliberate: there is no zone to cite
for them, and inventing one would be worse than citing none.

Verified by `Negative_Answer_Cites_The_Zone_Apex_Soa`, and by the SOA assertions
in `Wildcard_Does_Not_Reach_Past_The_Closest_Encloser`,
`Wildcard_Does_Not_Apply_To_An_Empty_Non_Terminal` and
`Nodata_Carries_The_Soa_The_Nsec_And_Both_Signatures`.


---

## 19 — The TCP fallback dropped the query's transaction signature

*RFC 8945 §5.3, RFC 2931 §3.1.*

A truncated UDP answer sends the client back over TCP (RFC 7766 §5). Hermod's
fallback built that second query from the `DNSPacket` object and wrote it
straight to the socket — correctly framed, correctly addressed, and unsigned.
The TSIG key the caller configured was applied to the first attempt and to
nothing else.

**Nothing reports this.** A server serves unsigned requests: RFC 8945 §5.2 only
governs what to do with a signature that fails, and RFC 2931 §3.1 says servers
are "not required to check a request SIG(0)" at all. So the retry is answered
normally, the answer is returned, and the caller — who asked for an
authenticated exchange and got no error — has an unauthenticated one. There is
no failed assertion anywhere in the system to notice.

**And it is not a corner case.** Truncation is what happens when the answer is
large, and the answers that are large are exactly the interesting ones: a signed
zone's NXDOMAIN with three NSEC3 records and their RSA signatures runs past
1232 octets without effort — see
`Oversized_Signed_Answer_Truncates_And_Survives_Over_Tcp`, which was written the
same week for a different reason. So the mechanism reliably switched itself off
under precisely the conditions that make it worth having.

The response side had the mirror gap: the TCP reply was parsed without checking
any signature it carried, so even a server that did sign got no benefit.

This was found while wiring SIG(0) into the same client, which is the honest
version of events. The TSIG path had been in the suite for three rounds and
looked well covered — the tests drove UDP, where the code was right, and the
fallback was a different method nobody had a reason to look at.

**Fix.** Signing and verification move into `SignQuery` and
`TryAcceptSignedResponse`, and both transports call them — one implementation,
so the next transport to be added has to opt out rather than merely forget. The
TCP retry now carries the same signature the datagram did and checks the reply
the same way.

Verified by `The_Tcp_Retry_Carries_The_Same_Signature`, which reads the retry off
a scripted TCP listener and checks the signature with the platform's own RSA
over the data RFC 2931 §3.1 defines, rather than by handing it back to the code
that made it.


---

## 20 — A DS query at a zone cut was answered with a referral

*RFC 4035 §3.1.4.1.*

> The DS RRset and its associated RRSIG RRs are authoritative data in the parent
> zone.

Every other question about a delegated name belongs to the child, so a server
that finds a zone cut on the way to QNAME stops and refers. DS is the one
exception, and Hermod's zone did not make it: `FindDelegation` began its search
at QNAME itself, so `insecure.example. DS` matched the delegation and came back
as a referral — AA clear, NS records in the authority section, no SOA.

The consequence is that the chain of trust cannot be walked. A validator asks
the *parent* for the DS precisely because the DS is what says whether the child
is signed; being told "ask the child" sends it to the one party whose answer
cannot settle the question. Every delegation becomes a dead end, and it fails in
the direction that looks like an unsigned zone rather than like an error.

It surfaced from the opt-out work rather than from review: the RFC 5155 §7.2.7
test asks for the DS at a zone cut, because that is where an opt-out proof is
carried. The referral logic had been in the suite since the wildcard round and
looked well covered — every test that reached it queried for A.

**Fix.** The delegation search starts one label further down for QTYPE=DS. A
zone cut *above* QNAME still ends the search, even for a DS: that name really is
in the child's half of the tree.

Verified by `A_Ds_Query_At_A_Zone_Cut_Is_Answered_By_The_Parent`, and — since
the opt-out fixture makes it possible — by `delv`, which now validates the
insecure delegation's proof end to end.

## 21 — An unknown RR type in a response cost every record behind it

*RFC 3597 §2:* a record of a type the implementation does not recognise is
handled as opaque data.

Finding 16 fixed this on the request path. The response path had the same shape
and a worse ending. `DNSInfo.ReadResourceRecord` consumed the owner name and the
TYPE, looked the type up in the reflection registry, and on a miss logged a
debug line and returned `null` — *without reading CLASS, TTL, RDLENGTH or the
RDATA*.

The record was therefore not merely dropped. The reader was left standing inside
it, four fields from where the caller believed it was. `ReadResponse` then called
it again for the next record, which began reading an owner name out of this
record's CLASS field and a type out of its TTL. What happened after that depended
on the RDATA: usually an exception out of a name or a record constructor, which
propagated out of response parsing and lost the whole message; occasionally
something worse, a plausible-looking record assembled from another record's
bytes.

So the cost of one unrecognised type was not that type. It was every answer
behind it, including the ones the build understood perfectly well. Which types
those are is not exotic — IPSECKEY, DHCID, HIP and APL are all deployed, all
older than this code, and none of them has a parser here.

It survived because the suite had only ever put unknown types *last*: finding
16's regression test sends a TSIG-signed query, and a TSIG is the final record
in a message by definition. Nothing had asked what happens to the record after
one.

**Fix.** `UnknownRecord` — an ordinary `ADNSResourceRecord` holding the type code
and the RDATA octets, and nothing else. `ReadResourceRecord` builds one instead
of returning `null`, so the reader always ends where the next record begins, and
`DNSPacket.ParseResourceRecords` now keeps the records it steps over rather than
discarding them. The RDATA is never interpreted on the way in or out — including
when it *reads* as something, which the fixture zone tests with RDATA that is a
valid compression pointer to offset 12.

`UnknownRecord` is deliberately outside the reflection registry: the registry
maps one type code to one class, and this class answers for every code that has
none. `RecordTypeRegistryTests.The_Fallback_Is_Not_In_The_Index` measures that
exclusion rather than assuming it.

Two things fell out of the fix for free. Wildcard synthesis works for unknown
types, because `CloneWithOwner` goes through the wire and back through
`ReadResourceRecord` — it used to throw. And RFC 3597 §5's presentation format
became implementable: `\# <length> <hex>`, `TYPEnnn`, `CLASSnn`, both read and
written, including §5's last paragraph — a *known* type written generically is
re-read as that known type, not left opaque.

Verified by `An_Unknown_Type_Does_Not_Cost_The_Records_Behind_It`, which puts the
unknown record between two A records and asserts the second one is read from its
own bytes, by the `ServerUnknownTypeTests` fixture, and by
`Message_Parser_Keeps_A_Record_It_Cannot_Read` on the request path.

## 22 — Names in the RDATA of post-1035 types were compressed

*RFC 3597 §4*, which settles a term RFC 1123 left open:

> it is hereby specified that only the RR types defined in [RFC1035] are to be
> considered "well-known".

Only those types may carry a compression pointer inside their RDATA. Eleven of
Hermod's record types passed the caller's `UseCompression` flag straight through
to the name in their RDATA, and only five of them were entitled to: SRV, NSEC,
RRSIG, DNAME, NAPTR, AFSDB, RP, SVCB, HTTPS, TKEY and TSIG all postdate RFC 1035,
and four of them are told so by their own specifications — RFC 2782 for SRV,
RFC 4034 §3.1.7 for the RRSIG signer's name, §4.1.1 for NSEC's next domain name,
RFC 9460 §2.2 for SVCB and HTTPS.

The failure is the other half of finding 21. A receiver with no parser for a type
handles its RDATA as octets, which leaves it no way to find a pointer inside, let
alone expand one — and if it stores those octets and passes them on, the pointer
now indexes into a message that no longer exists. Nothing errors; the record
simply becomes wrong.

RRSIG is the case that would have fired in practice. The signer's name is the
zone apex, and the apex is already on the wire as the question name of nearly
every signed answer — so the pointer was always available and always taken.

**Severity is Medium and it is worth saying why.** Compression is off by default
(`DNSServerOptions.UseCompression = false`, and `DNSPacket.ToByteArray` passes
false), so no shipped configuration emitted these pointers. It is a MUST
violation waiting on one option, not a live one.

**Fix.** Those eleven serialize their embedded names uncompressed regardless of
the flag, each with its governing citation at the call site. The owner name is
untouched — RFC 3597 §4 keeps it "always eligible for compression".

Verified by `RdataCompressionTests`, which hand-builds RDATA for sixteen types,
checks the hand-built layout survives an uncompressed round trip *before*
judging compression — so a wrong layout fails as a wrong layout rather than as a
false pass — and asserts the five RFC 1035 types still compress, which is what
proves the other eleven assertions are measuring anything.

## 23 — A bare decimal in a zone-file line was read as a class, not a TTL

*RFC 3597 §5*, which gives the reason for the `TYPEnnn`/`CLASSnn` convention
rather than just the syntax:

> This convention allows types and classes to be distinguished from each other
> and from TTL values, allowing the "[\<TTL\>] [\<class\>] \<type\> \<RDATA\>" and
> "[\<class\>] [\<TTL\>] \<type\> \<RDATA\>" forms of RR to both be unambiguously
> parsed.

`TryParseDNSQueryClass` tried the mnemonics, and then fell back to accepting any
bare decimal as a numeric class. That is precisely the ambiguity the convention
exists to remove. `TryParseZoneFileString` tries class before TTL, so in

```
a.example. 3600 IN A 192.0.2.1
```

`3600` was taken as class 3600, `IN` then overwrote it, and the TTL field was
never filled — the record came out with whatever `DefaultTimeToLive` the caller
had passed, or zero. The record parsed, looked right, and had the wrong TTL. The
other ordering, `a.example. IN 3600 A …`, failed outright.

`TryParseDNSResourceRecordType` had had the `TYPEnnn` half of the convention all
along and no bare-decimal fallback, so the two halves disagreed with each other.

It had gone unnoticed because the suite's zone fixtures do not use this parser.
`SignedZoneFixture` reads BIND's output with a hand-written reader — "never test
Hermod with Hermod" — and the in-memory zones are built from constructors. The
only caller is `InMemoryDNSZone.Add(String)`.

**Fix.** The bare-decimal fallback is gone and `CLASSnn` replaces it, so a bare
decimal in the header is a TTL and nothing else. `ToZoneFileString` writes
`TYPEnnn` and `CLASSnn` for values with no mnemonic, which it previously rendered
as bare numbers that nothing could read back.

Verified by `A_Bare_Decimal_Is_A_Ttl_And_Not_A_Class`, which asserts both
orderings against a deliberately different `DefaultTimeToLive` so that a lost TTL
cannot coincide with the expected one.

## 24 — The resolver's DNAME substitution matched characters, not labels

*RFC 6672 §2.2*, whose whole definition is one sentence:

> A DNAME substitution is performed by replacing the suffix labels of the name
> being sought matching the owner name of the DNAME resource record with the
> string of labels in the RDATA field.

The word carrying the requirement is **labels**. `DNSClient` compared strings:

```csharp
var ownerSuffix = dname.DomainName.ToString();
if (currentName.EndsWith(ownerSuffix, StringComparison.OrdinalIgnoreCase))
{
    var prefix  = currentName[..^ownerSuffix.Length];
    cnameTarget = prefix + dname.Target.FullName;
}
```

A domain name is a sequence of labels that happens to be written with dots
between them, and the two readings disagree exactly where a shorter name is
spelled inside a longer one. Three consequences, all measured before the fix:

**A DNAME rewrote names it had no relationship with.** `notold.example.` ends
with the characters of `old.example.` and is not below it — the boundary falls
inside a label. The comparison matched, the prefix came out as `not`, and
concatenation produced `notnew.example.`: a name in a different zone, reached by
a redirection nobody authorized. A DNAME is published by whoever controls its
owner name, and this let that publisher redirect names outside their control.

**The one name §2.3 exempts was redirected most cleanly of all.** "The owner name
of a DNAME is not redirected itself" — but a suffix comparison matches the owner
against itself with an empty prefix, so `old.example.` became the bare target.

**An oversized substitution threw.** There was no 255-octet check, so a long
target and a long prefix produced a name `DNSServiceName.Parse` refuses, and the
`ArgumentException` came out of the query rather than an answer.

The severity is High for the first of the three. The second is a correctness bug
with a visible wrong answer; the first is a trust-boundary bug, and it fails in
the direction of following a redirection rather than refusing one.

**Fix.** `DNAME.TrySubstitute` — the substitution on labels, with the length
check, returning the two failures separately because they mean opposite things
to a server: a name the DNAME does not cover is answered as if the DNAME were
not there, while a name it covers but cannot build is YXDOMAIN with the DNAME as
proof (§2.2). Both the resolver and the authoritative side call it. That
sharing is the point rather than a tidiness: a second implementation of a
label-suffix rule is a second chance to write it as a string comparison.

Verified by `DNameSubstitutionTests` on the rule itself — `notold.example.` and
the DNAME owner both among the names it must decline — and by
`DNameFollowingTests`, which drives the resolver against a scripted server
sending a DNAME with no synthesized CNAME, so the client has to perform the
substitution, and asserts on the name it asks for next. Three of those five
tests fail against the previous revision.

**What was missing rather than wrong.** The authoritative server had no DNAME
handling at all — the record type parsed, served and round-tripped, and nothing
redirected. That is a gap and not a deviation, so it gets no number, but it is
where most of this round's work went: the substitution, the synthesized CNAME
(§3.1, with the DNAME's TTL rather than RFC 2672's zero), YXDOMAIN for a name
that will not fit, occlusion of anything below the owner (§2.4), and a bound on
chains for a DNAME pointing inside its own subtree. `delv` validates the result,
including the part a server cannot fake: the DNAME carries the zone's signature
and the CNAME beside it carries none, because the server invented it while
answering.

**One thing found in passing.** `DNSResponseCodes.Reserved` was declared as
`6 | 7 | 8 | 10 | 11 | 12 | 13 | 14 | 15` — a bitwise OR, which is 15, not the
set of reserved codes it reads as. Nothing referenced it, so nothing was broken;
it is noted because it stood exactly where YXDOMAIN (6) had to go. The RCODEs
RFC 2136 §2.2 defines now have their own names.

---

## 25 — One spoofed response replaced the client's DNS Cookie for good

*RFC 7873 §5.3*, one sentence:

> A DNS client where DNS Cookies are implemented and enabled examines the
> response for DNS Cookies and MUST discard the response if it contains an
> illegal COOKIE option length or an incorrect Client Cookie value.

`DNSClient` did no comparison at all. `ExtractAndStoreCookie` took the COOKIE
option out of the response and kept it:

```csharp
if (responseCookie?.HasServerCookie == true)
    cookieStore[ServerKey] = responseCookie;
```

Two things are wrong with that, and the second is much worse than the first.

**The response was not discarded.** A cookie exists to make one claim: the client
cookie is an unpredictable value that comes back only from someone who saw the
query. A response echoing a different one is, by construction, from someone who
did not — and it was accepted and served to the caller.

**And the stored cookie included the client half.** The next query to that server
therefore carried the client cookie *from the response*. So a single spoofed
packet did not merely get through: it replaced the client's own unpredictable
value with one the attacker had chosen, for as long as the entry lived. Every
later query then advertised a cookie the attacker knew, every later spoof could
echo it, and every one of those responses passed the check that was not being
made anyway. The mechanism disabled itself, permanently, from one packet — and
the more the client used it, the more thoroughly it was disabled.

Measured before the fix: with a scripted peer answering with the client cookie
`AA…` where `A9983FAE6841C902` had been sent, the response was accepted with
NOERROR and one answer, and the next query went out carrying `AAAAAAAAAAAAAAAA`.

**Fix.** The client cookie of a response is compared with the one that was sent,
and the response is dropped when they differ. Only the *server* half of the
returned cookie is stored, joined to the client cookie the client already had —
which makes the stored value right independently of the comparison above it. And
`EDNSCookieOption.Parse` now states RFC 7873 §5.2.2's rule in one place: 8 octets,
or 16 to 40, and nothing in between.

Verified by `A_Forged_Client_Cookie_Does_Not_Replace_The_Clients_Own`, which
asserts on the *second* query rather than the first, and by
`A_Response_Echoing_A_Foreign_Client_Cookie_Is_Discarded`.

**What was missing rather than wrong.** The server had no cookie support and the
client never acted on BADCOOKIE, so the protocol of RFC 7873 §5.2 existed
nowhere: Hermod could encode a cookie and remember one, which is the part that
costs nothing and buys nothing. A server that issues no cookie can never be
returned one, and a client that treats BADCOOKIE as an error can never talk to a
server that requires them. Both halves are implemented now, with the server
cookie bound to the client cookie, the client's address and a timestamp — the
three things that separate a proof of return-routability from a bearer token.


## 26 and 27 — the validator's two wrong answers

Both came out of the CDS work, both live in `DNSSECValidator`, and they are each
other's mirror image. RFC 4033 §5 gives a validator four things it may say, and
the whole value of the mechanism is in saying the right one: **Secure** is proof,
**Bogus** is an accusation, **Insecure** is "this zone is not signed", and
**Indeterminate** is "no trust anchor covers this". Confusing any two of them
turns a working name into an outage or an outage into a working name.

### 26 — A delegation the validator cannot follow was reported forged

*RFC 6840 §5.2:*

> when determining the security status of a zone, a validator disregards any
> authenticated DS records that specify unknown or unsupported DNSKEY
> algorithms. If none are left, the zone is treated as if it were unsigned.

— and the same section extends that to unsupported *digest* algorithms.

The chain walk went straight from "no DS verified" to Bogus:

```csharp
var dsVerified = dsRecords.Any(ds => VerifyDS(ksk, ds));

if (!dsVerified)
    return DNSSECValidationResult.Bogus;
```

Nothing anywhere asked whether the DS RRset was *followable* — `VerifyDS`
computes a digest and returns false for a type it cannot compute, and false is
indistinguishable from a mismatch by the time the caller sees it.

So a delegation using an algorithm or digest this build has not learned came back
Bogus, which is not "I cannot check this" but "this is forged" — and a resolver
that believes it answers SERVFAIL. The name stops resolving for every client
behind the validator, over a zone that is very likely perfectly fine and merely
newer than the code reading it. It is the failure that arrives on the day someone
else upgrades.

RFC 8078 §4 says the same thing about algorithm 0 in particular, which is where
this surfaced: the delete sentinel gives 0 a meaning in CDS, and "must treat it
as unknown. Accordingly, the zone is treated as unsigned".

**Fix.** `HasUsableDelegationSigner` asks the question §5.2 requires, and a DS
RRset with nothing usable left is treated exactly as no DS RRset at all —
Insecure. One followable record among unusable ones is still enough, because §5.2
says to *disregard* the others rather than fail on them; a validator that stopped
at the first unreadable DS would treat every zone mid-rollover as unsigned, which
is a downgrade and the worse of the two mistakes.

Verified by `A_Delegation_Whose_Ds_Nobody_Can_Follow_Is_Insecure` and its control
`A_Delegation_With_One_Usable_Ds_Among_Unusable_Ones_Still_Validates`, both
driving the real chain walk through the stub resolver.

### 27 — Malformed key material threw out of validation

`VerifyRSA` parsed an RFC 3110 key by indexing straight into it, and `VerifyECDSA`
handed a point to `ECDsa.Create` without checking it was on the curve. Both throw
on input that is merely wrong: a DNSKEY too short to hold its own exponent-length
octet, a length prefix running past the end of the key, a point that is not a
point. The two Edwards implementations already caught their exceptions and
returned false — so six algorithms behaved one way and two the other, which is
the shape of a bug nobody chose.

The call site catches everything and returns **Indeterminate**. That is the wrong
one of the four: RFC 4033 §5 defines Indeterminate as there being no trust anchor
covering this part of the tree, and a zone that claims to be signed and presents
an unusable key has not become a zone nobody has an opinion about. The right
answer is that this key does not verify this signature — which, with no other key
working, is Bogus (RFC 4035 §5.3.3).

Every one of those keys arrives over the wire, so their contents are whatever the
far side chose to send.

**Fix.** Both verifiers now fail rather than throw, matching what the Edwards
pair already did. Indeterminate is left to mean what RFC 4033 §5 says it means.

Verified by `Malformed_Key_Material_Fails_Rather_Than_Throws`, which puts seven
malformed keys through all eight algorithms and asserts on both halves: no
exception, and no acceptance.


## 28 and 29 — LOC, where every field means something else

RFC 1876 gives the LOC record seven fields, and six of them hold something
other than the measurement they stand for. Latitude and longitude are unsigned
with 2^31 for the origin, altitude is unsigned with 100 km subtracted, and size
and the two precisions are a mantissa and an exponent packed into one octet.
Every one of those conversions lived inside `ZoneFileRData` as a local variable,
which is why the coverage note had said "only the common shape is covered": the
only way to ask what any of it meant was to read a rendered string.

### 28 — The LOC parser discarded the size and both precisions

*RFC 1876 §3* gives defaults "if omitted" — size 1 m, horizontal precision
10000 m, vertical precision 10 m. `TryParseFromJSON` applied them whether or not
the fields were there, and said so:

```csharp
// Parsing the full presentation format is complex; create a minimal record
// preserving the version=0 and default precision values.
```

So a zone file line reading `42 21 54 N 71 6 18 W -24m 30m 40m 50m` loaded as
`-24m 1m 10000m 10m`. Three values written down by hand, replaced by defaults,
with nothing anywhere to say it had happened — and the record still parsed, still
served, still round-tripped, and still rendered as a perfectly ordinary location.

Defaults are for absent values. Substituting them for present ones is a way of
discarding data that looks like a specification.

The fields that vanished are the ones that say how much to trust the two that
survived: a zone claiming its coordinates are good to 40 m loaded as one claiming
10 km.

**Fix.** The three optional fields are read when present and defaulted only when
absent. They are positional, so giving two means the third defaults, which is
what `Omitted_Fields_Take_The_Defaults_Section_Three_Gives` pins across all four
combinations.

### 29 — An unknown LOC version was rendered as if it were version 0

*RFC 1876 §2:* "Implementations are required to check this field and make no
assumptions about the format of unrecognized versions."

Nothing checked it. A LOC with VERSION 1 — whose RDATA layout is by definition
unknown — was decoded as latitude, longitude, altitude and three scaled octets,
and came out as a coordinate that looks entirely ordinary and means nothing.

The same held one field down, for the scaled octets §2 leaves undefined: "Four-bit
values greater than 9 are undefined, as are values with a base of zero and a
non-zero exponent." `0xFF` rendered as 150000000000000 m — a sphere wider than
the solar system — and `0x05` rendered as 0 m, quietly agreeing with a sender who
meant something the RFC declines to define.

**Fix.** A LOC whose version is not 0, or whose scaled octets are not values §2
assigns a meaning to, is written in RFC 3597 §5's generic form. That is not an
invention: §5 gives this exact record as its example of why the generic form
exists — "an RR type where the text format varies depending on a version ... e.g.,
a LOC RR [RFC1876] with a VERSION other than 0". The two rounds meet here.

Severity is Low because nothing in the wild publishes a version other than 0 —
but that is also why it would have stayed wrong indefinitely.

**And the semantics came out of the formatter.** `SizeInCentimetres`,
`LatitudeInMilliArcSeconds`, `AltitudeInCentimetres` and the rest are properties
now, so the conversions can be asserted as numbers. That is what let the mutation
pass reach them: reversing the latitude offset, dropping the altitude reference
and ignoring the exponent are all caught, and none of the three would have
changed a rendered string in a way a reader would notice.


---

## 30 and 31 — padding, absent from both ends of the same connection

DoT encrypts the transport, which hides the name being asked for and leaves the
length of the message behind. A query is short and its length says a great deal
about it; that is the gap RFC 7830 exists to close, and RFC 8467 §4.1 names the
block lengths — 128 octets for queries, 468 for responses.

Hermod parsed the option and could compute a block-aligned length. Nothing
called it. The two findings below are what that came to on each side, and they
compound: the client's silence puts the server in the one case where padding is
*forbidden*, so even a correct responder would have had nothing to do.

### 30 — A padded query was answered unpadded

*RFC 7830 §4:* "Responders MUST pad DNS responses when the respective DNS query
included the 'Padding' option, unless doing so would violate the maximum UDP
payload size."

Measured over DoT, with the suite's own reader rather than Hermod's:

| | |
|---|---|
| query | 128 octets, Padding option present, payload size 4096 |
| response | 81 octets, OPT record present, **options: none** |

The exception clause does not apply: 468 octets sit far below the 4096 the
requestor advertised. The server saw the option, built an OPT record for the
reply, and left the padding out of it.

**Fix.** The response is padded at the point where it is serialized for a
length-prefixed stream, which TCP and DoT share. Padding depends on the finished
length, so it cannot be decided where the response OPT is built — that runs
before the answer is assembled and the length is not yet known. The message is
therefore serialized twice: a trial run carrying an empty Padding option, then
the real one. Measuring the trial rather than adding four for the option header
keeps the header inside the number the serializer produced.

The measurement is taken *after* signing. What an observer counts is the
finished message, TSIG or SIG(0) record included, so that is the length which
has to land on the boundary; padding underneath a signature of some other length
would leave the observable length as revealing as before. Both RFCs are silent
on the combination.

Severity is Medium: no answer was wrong and nothing failed to interoperate.
What was missing is the defence the peer asked for by name.

### 31 — The DoT client announced no EDNS(0), so nothing could be padded

*RFC 8467 §4.1:* "Clients SHOULD pad queries to the closest multiple of 128
octets", with the note that "the recommendation above only applies if the DNS
transport is encrypted".

The DoT client's queries were 29 octets and carried no OPT record at all — it
passed a literal `0` as the payload size, which is `DNSPacket.Query`'s switch for
leaving EDNS(0) out. Padding lives inside the OPT record, so there was nowhere
to put it.

That is the smaller half of the consequence. The larger one is on the other side
of the connection: *RFC 7830 §4:* "Responders MUST NOT pad DNS responses when the
respective DNS query did not indicate EDNS(0) support." Hermod's own client put
Hermod's own server in exactly the case where padding is prohibited, so the two
halves agreed with each other and neither was doing what the RFCs ask.

**Fix.** The client advertises a payload size — which is also the ceiling RFC
7830 §4 puts on the reply — and pads to 128 by default, through the same
two-pass measurement as the server. Both are properties rather than constants:
`UDPPayloadSize = 0` withdraws EDNS(0) and, necessarily, padding with it, and
`PaddingBlockSize = 0` keeps EDNS(0) while sending no padding.

Severity is Medium for the same reason as 30, with the addition that this one
also disabled the other end.

**The DoH client had the same shape** — the same literal `0`, the same silence
about EDNS(0). It is finding 32 below, and it was fixed a round later.

**What the mutation pass added here.** Setting the client's default block length
to 0 survived the first run: the test helper set the property on every client it
built, so no test ever exercised the default — the one line carrying RFC 8467's
SHOULD. The helper leaves it alone now unless a test is explicitly about
overriding it.

---

## 32 — The DoH client did the same, on a transport RFC 8467 covers without naming

`DNSHTTPSClient` passed the same literal `0` payload size as the DoT client, so
it announced no EDNS(0) and padded nothing. The defect is finding 31's; what is
worth recording separately is the reasoning that deferred it, because that
reasoning was wrong.

**The correction.** The previous round left DoH alone and said why: that RFC
8467 §4.1's block lengths are stated for DoT, so applying them to an HTTP
transport would be guessing. Reading the RFC does not support that. §1 scopes
the whole document, and it scopes it by property rather than by protocol:

*RFC 8467 §1:* "Padding DNS messages is useful only when transport is encrypted
using protocols such as DNS over Transport Layer Security [RFC7858], DNS over
Datagram Transport Layer Security [RFC8094], or **other encrypted DNS transports
specified in the future**."

DoH is one of those — published the same month as RFC 8467, and named nowhere in
it. The qualifier attached to §4.1's recommendation is the same property: "Note
that the recommendation above only applies if the DNS transport is encrypted."
So 128 octets is the block length here for exactly the reason it is on DoT, and
there was never a number to guess at.

RFC 8484 says so from its own side, in *§9:* "DoH servers can also add DNS
padding [RFC7830] if the DoH client requests it in the DNS query." Requesting it
is the client's part, and it is the only part Hermod has — there is no DoH
server here for the responder's MUST to bind.

**One rule genuinely does differ, and it is the ceiling.** *RFC 8484 §6:* "DoH
servers using this media type MUST ignore the value given for the EDNS UDP
payload size in DNS requests." On DoT that field caps how far the responder may
pad; on DoH a responder is required to disregard it. What the field does here is
force the OPT record into existence, which is where the Padding option lives —
so the client still sets it, and its value is inert by design rather than by
oversight.

**Fix.** `UDPPayloadSize` and `PaddingBlockSize` on `DNSHTTPSClient`, and the
same two-pass measurement as the other transports: serialize with an empty
Padding option, measure, compute, rebuild. Measured after signing, for the same
reason as before.

**Two things called padding meet on this transport, and only one of them is
this.** RFC 8467 pads the DNS message; RFC 4648 pads a base64 encoding out to a
multiple of four characters, and *RFC 8484 §4.1* forbids the second: "Padding
characters for base64url MUST NOT be included." The first makes the second
harder to get right rather than easier. A message padded to a multiple of 128
has length ≡ 2 (mod 3), which is precisely the class where base64 appends a
single `=` — so following §4.1's recommended block puts **every** GET request
into the encoding case that has to be trimmed, where before only some were.
Measured: 128 octets encode to 171 characters, not 172. There is a test for the
combination, because the two rounds meet here.

HTTP/2's own padding is a third thing again, at a layer this does not touch —
*RFC 8484 §4.1:* "DoH clients can use HTTP/2 padding and compression [RFC7540]
in the same way that other HTTP/2 clients use (or don't use) them."

**And the line had a third copy**, on plain TCP, which neither this round nor the
one before it looked at — because neither was looking for an OPT record. That is
[finding 34](#34--the-same-literal-0-a-third-time-on-plain-tcp-where-it-cost-the-do-bit).

---

## 33 — Every DoH query carried a random ID, so no two were the same request

*RFC 8484 §4.1:* "In order to maximize HTTP cache friendliness, DoH clients
using media formats that include the ID field from the DNS message header, such
as 'application/dns-message', SHOULD use a DNS ID of 0 in every DNS request.
HTTP correlates the request and response, thus eliminating the need for the ID
in a media type such as 'application/dns-message'. **The use of a varying DNS ID
can cause semantically equivalent DNS queries to be cached separately.**"

`DNSPacket.Query` picks its transaction ID at random, and the DoH client took it
as given. Every request for the same name was therefore a different request —
different two octets, different base64url, different URI. An HTTP cache matches
on the request, so nothing ever hit.

The suite had already noticed. A test named `Doh_Transaction_Id_Is_Reported`
measured the ID and ended in `Assert.Pass`, and PLAN.md carried the row as 📋
rather than ⬜ — a gap that had been looked at and left, which is a better state
to be in than not knowing, and a worse one than fixed. That test is gone: fixing
this replaced it with four that assert rather than report —
`Doh_Uses_A_Dns_Id_Of_Zero`, `Every_Doh_Request_Uses_The_Same_Id`,
`Equivalent_Queries_Produce_Byte_Identical_Requests` and
`A_Varying_Id_Can_Be_Restored`.

**Fix.** `ZeroTransactionId` on `DNSHTTPSClient`, on by default, applied through
a new `DNSPacket.WithTransactionId` — the same rebuild-rather-than-mutate shape
as `DNSPadding.WithPadding`.

**The ordering is the part that can go wrong quietly.** The ID is zeroed
*before* the query is signed. A TSIG or SIG(0) covers the message including the
header the ID sits in, so zeroing afterwards would put a query on the wire whose
own signature does not verify. There is a test that signs, checks the ID is 0,
and checks the MAC verifies, rather than leaving the order to a comment.

**What it does not give up.** A random ID is what RFC 5452 §9.2 asks of a
datagram transport, where it is one of the few things making an off-path spoof
hard. §4.1 states the reason it can be dropped here: HTTP correlates the request
and the response, so there is no second answer to tell apart from the first. The
client's own check that a response carries the query's ID stays in place — it
becomes "zero came back as zero", redundant rather than wrong, and it costs
nothing to keep. The behaviour is a property rather than a constant, because
§4.1 is a SHOULD and something upstream may want the randomness back.

**The test that matters is not the one about the ID.** Asserting the ID is 0
checks the mechanism. Asserting that two askings of the same question produce a
character-identical URI checks the property the mechanism exists to produce, and
it catches anything *else* that might vary between two equivalent queries —
which a look at the ID alone would not.

Severity is Low: nothing was incorrect, and no answer was wrong. What was lost
was every cache hit.

---

## 34 — The same literal `0` a third time, on plain TCP, where it cost the DO bit

*RFC 3225 §3:* "The mechanism chosen for the explicit notification of the ability
of the client to accept (if not understand) DNSSEC security RRs is using the most
significant bit of the Z field on the EDNS0 OPT header in the query."

*RFC 6891 §6.2.2:* "if DNSSEC or any future option using EDNS is required, no
fallback should be performed, as these options are only signaled through EDNS."

Findings 31 and 32 each removed a literal `0` payload size — from `DNSTLSClient`,
then from `DNSHTTPSClient` — and each was written up as a padding finding.
`DNSTCPClient` held the third copy of that line and neither round mentioned it,
because neither round was looking for an OPT record. Both were looking for
somewhere to put padding, and plain TCP is not encrypted, so RFC 8467 has nothing
to say about it and the file never came up.

Padding was never what the `0` withheld. `DNSPacket.Query` gates the *entire* OPT
record on `UDPPayloadSize > 0`, so what it withheld was the record — and with it
everything that can only travel inside one:

| | `DnssecOK` | caller's `EDNSOptions` | `DNSClient`'s Cookie / Client Subnet |
|---|---|---|---|
| `DNSUDPClient` (incl. its TCP retry) | on the wire | on the wire | on the wire |
| `DNSTLSClient` (since 31) | on the wire | on the wire | on the wire |
| `DNSHTTPSClient` (since 32) | on the wire | on the wire | on the wire |
| `DNSTCPClient` | **dropped** | **dropped** | **dropped** |

Those properties are not decoration. `DNSClient` assigns its own `DnssecOK` to
whichever transport client it selected, and pushes the DNS Cookie and the Client
Subnet option it manages into that client's `EDNSOptions`, immediately after
building its own query. A resolver configured for `DNSTransport.TCP` therefore
lost all three by routing decision alone — no caller had to do anything unusual,
and nothing anywhere reported it.

The DO bit is the part that does more than go missing. A query with the bit clear
is not a query that forgot to ask; it is a query that has said *do not send them*.
*RFC 3225 §3:* "The DO bit cleared (set to zero) indicates the resolver is
unprepared to handle DNSSEC security RRs and those RRs MUST NOT be returned in
the response (unless DNSSEC security RRs are explicitly queried for)." So the
failure was silent and correct-looking from both ends: the caller asked for
DNSSEC, the server obeyed a request never to send it, and the answer came back
unsigned with no error anywhere in it.

This is also what made `ServerKeepaliveTimeout` on `DNSTCPClient` unreachable
rather than merely unused. *RFC 7828 §3.3.2:* "A DNS server that receives a query
sent using TCP transport that includes an OPT RR (with or without the
edns-tcp-keepalive option) MAY include the edns-tcp-keepalive option in the
response to signal the expected idle timeout on a connection." The OPT RR, not
the option, is the server's licence — a client that asks for nothing can still be
told, but a client that sends no OPT record at all cannot.

**Fix.** The payload size `DNSTLSClient` and `DNSHTTPSClient` already carry — a
property rather than a constant, so `0` remains the caller's way to withdraw
EDNS(0) deliberately.

Padding is *not* added here, and the reason is the one finding 32 arrived at
rather than the one it discarded. RFC 8467 scopes itself by property, and this
transport does not have the property. *RFC 8467 §4.1:* "Note that the
recommendation above only applies if the DNS transport is encrypted." Plain TCP
is not, so there is nothing here for padding to hide — which is also why the same
correction that pulled DoH *into* RFC 8467's scope leaves plain TCP outside it.

Severity is **High**, above 31 and 32 despite the shared line. Those two cost a
defence the peer had asked for by name. This one silently converted "validate
this for me" into "do not send me anything to validate", and did it to a resolver
that had only chosen a transport.

Pinned by `A_TCP_Query_Carries_An_Opt_Record`, which sets `DnssecOK` and an EDNS
option on the transport client directly, and by
`A_Resolver_Routing_Over_TCP_Still_Asks_For_DNSSEC`, which comes in through
`DNSClient` instead so the finding cannot be answered with "no caller does that".
Both were red before the change and green after, and the DoH test beside them was
already green — finding 32 had reached that transport a round earlier.

---

## 35 — A DoT connection the server asked the client to stop using stayed in use

*RFC 7828 §3.2.2:* "A DNS client that receives a response that includes the
edns-tcp-keepalive option with a TIMEOUT value of 0 SHOULD send no more queries
on that connection and initiate closing the connection as soon as it has received
all outstanding responses."

A timeout of 0 is the one value that is an instruction rather than a duration.
*RFC 7828 §3.3.2:* "The DNS server SHOULD send an edns-tcp-keepalive option with
a timeout of 0 if it deems its local resources are too low to service more TCP
keepalive sessions or if it wants clients to close currently open connections."

`DNSTLSClient` holds one TLS session and reuses it across queries. It read the
option — finding 31 is why that is reachable at all — assigned
`ServerKeepaliveTimeout`, and then nothing anywhere in Hermod read the property
back. A zero arrived, was stored, and the next query went out on the same
connection. Measured as the handshake count a scripted DoT listener sees: one
handshake for two queries, where honouring the 0 costs a second.

**Fix.** Two lines where the option is already parsed: when the stored timeout is
zero, close the connection before returning the response. `CloseConnection()` is
inherited from `ATCPClient` and does the whole job, and queries on this client are
serialized by `tlsStreamLock`, so the response just read is the only outstanding
one — which is exactly the moment §3.2.2 names. Nothing else changes: every query
already begins by reconnecting when `IsConnected` is false, so the next one opens
a fresh TLS session on its own.

**The non-zero half of §3.2.2 is not this**, and is not fixed. The client
"SHOULD honour the timeout received in that response (overriding any previous
timeout) and initiate close of the connection before the timeout expires."
That needs an idle timer, which `DNSTLSClient` did not have — the session lived
until the client was disposed or the peer dropped it. It was parked as a coverage
boundary on the grounds that no test asserted it yet, which turned out to be a
description of the suite rather than of the code: once a test existed the
behaviour was a deviation, and it became [finding 37](#37--a-session-outlived-every-timeout-a-server-advertised).
The zero case was simply the crisp half — it needs no wall-clock wait to observe,
and it is the half where the server has actually said something.

Severity is **Low**, and the reason is not that it is a SHOULD. A caller could
have implemented this before the fix: both `ServerKeepaliveTimeout` and
`CloseConnection()` are public, so the capability was present and only the wiring
was missing. What made it worth fixing is that the client behaved worst exactly
when the server could least afford it — the 0 is sent under resource pressure,
and every client that ignores it keeps alive a session the server was trying to
shed.

Pinned by `A_DoT_Client_Stops_Using_A_Connection_The_Server_Asked_It_To_Close`,
which counts TLS handshakes rather than inspecting the client: two queries, and
the second one may not travel on the connection the server asked it to drop.

---

## 36 — The same rule, on the transport it had just become reachable on

*RFC 7828 §3:* "This specification does not distinguish between different types
of DNS client and server in the use of this option."

Finding 35 fixed the TIMEOUT 0 rule in `DNSTLSClient`. `DNSTCPClient` holds its
connection open the same way, parses the same option into the same property, and
did not get the same two lines — a zero arrived, was stored, and the next query
went out on the connection the server had asked to be rid of.

What makes this its own finding rather than an oversight worth a footnote is the
order the two rounds happened in. Plain TCP could not receive a keepalive option
at all until finding 34 gave it an OPT record, and finding 34 landed *in the same
sitting* as finding 35. So the transport became able to be told at the same
moment the rule for what to do when told was written — and the rule was written
on the other client. A test that had been impossible to write the day before was
merely not written.

**Fix.** Neither client carries the rule any more. Both hold a
`DNSKeepalivePolicy`, constructed with the stream lock that serializes their
queries and their own `CloseConnection`, and hand it every response. It is the
same code twice becoming the same code once — which is worth saying out loud
here, because findings 31, 32 and 34 are one literal `0` found three times in
three rounds, on the three clients that each kept their own copy of it. This file
has now watched the same shape play out twice in the same few hundred lines: the
duplicate is not the bug, but it is what turns one bug into three.

Severity is **Low**, for the reasons finding 35 gives, with the difference that
the capability was not merely present but already written and shipped a few
commits away.

Pinned by `A_TCP_Client_Stops_Using_A_Connection_The_Server_Asked_It_To_Close`,
the plain-TCP twin of finding 35's test, counting accepted connections where that
one counts TLS handshakes.

## 37 — A session outlived every timeout a server advertised

*RFC 7828 §3.2.2:* "A DNS client that receives a response using TCP transport
that includes the edns-tcp-keepalive option MAY keep the existing TCP session
open when it is idle. It SHOULD honour the timeout received in that response
(overriding any previous timeout) and initiate close of the connection before the
timeout expires."

This is the half of §3.2.2 that finding 35 named and left, and the reason it was
left is honest: it needs a clock, and a test for it looks at first like a test
that waits. Both connection-holding clients read the advertised timeout, stored
it, and then held the connection until the client was disposed or the peer gave
up on it. Every timeout a server ever sent was recorded and ignored.

The failure is quiet, and it is quiet in the direction that costs the *server*.
A resolver that advertises a 30-second idle timeout has told the client when it
intends to stop reserving the session; a client still using it at second 45 is
using something already counted as reclaimed, and finds out by having the
connection closed underneath a query. `DNSTLSClient` even has the retry that
hides it — an `IOException` reconnects and re-sends — so the cost shows up as an
occasional doubled round trip and never as an error.

**Fix.** `DNSKeepalivePolicy` restarts a timer at the end of every exchange, per
*RFC 7828 §3:* the idle timeout "should be reset when that condition is lifted,
i.e., when a client sends a message". A response that carries no option is not a
withdrawal, so the deadline in force stays in force and is simply re-armed.

The deadline is nine tenths of what the server advertised. §3.2.2 asks for the
close "before the timeout expires" and names no margin, and the margin has to be
a proportion rather than a span: TIMEOUT is a 16-bit count of 100 ms units, so a
server may legally advertise anything from 100 ms to a little under two hours,
and no fixed number of seconds is sensible at both ends.

The timer takes the client's stream lock with a zero wait before closing. A
deadline that lands mid-exchange finds the lock held, does nothing, and lets the
exchange re-arm it on the way out — where blocking on the lock instead would cut
off the query that proves the session is not idle.

Severity is **Low**: no answer is wrong either way, and the client recovers from
a connection the server reclaimed. What it cost is the cooperation the option
exists to arrange.

Pinned by four tests, and it takes all four.
`A_DoT_Session_Does_Not_Outlive_The_Timeout_The_Server_Advertised` and its
plain-TCP twin advertise 200 ms, stay silent for a second, and require a second
handshake. Those two say the session ends; they cannot say *when*, and a mutation
that closed at twice the advertised timeout left both of them green.
`A_Session_Is_Closed_Before_Its_Timeout_Expires` is the one that reads §3.2.2's
actual word: it advertises two seconds, watches `IsConnected`, and fails unless
the close lands inside them — 1828 ms, measured. And
`A_Session_Inside_Its_Timeout_Is_Reused` is what stops all of that from being
satisfied by closing after every exchange, which is the cheapest wrong fix and
the one *RFC 7858 §3.4* rules out by name: "In order to amortize TCP and TLS
connection setup costs, clients and servers SHOULD NOT immediately close a
connection after each response."

---

## 38 — A TTL with the sign bit set became a cache entry that never expired

*RFC 2181 §8:* "It is hereby specified that a TTL value is an unsigned number,
with a minimum value of 0, and a maximum value of 2147483647. That is, a maximum
of 2^31 - 1. When transmitted, this value shall be encoded in the less
significant 31 bits of the 32 bit TTL field, with the most significant, or sign,
bit set to zero. Implementations should treat TTL values received with the most
significant bit set as if the entire value received was zero."

Two rules in one paragraph, and Hermod missed both — in opposite directions.

**Receiving**, `ADNSResourceRecord`'s stream constructor read the four octets
straight into a `TimeSpan`. The line underneath it is the one that matters:
`EndOfLife = Timestamp.Now + TimeToLive`. A TTL of `0x80000001` therefore dated
the record's expiry 68 years out, and `0xFFFFFFFF` 136.

That is not a cosmetic over-read, because `EndOfLife` is exactly what
`DNSCache` expires on. The lookup path keeps `Where(rr => rr.EndOfLife > now)`,
and the sweep that clears the cache removes only entries whose `EndOfLife` has
already passed. A record admitted with the sign bit set is not merely long-lived;
it is unreachable by the eviction path for as long as the process runs. One
answer — from a misconfigured upstream, or from an attacker who won the race the
ID and port randomness of *RFC 5452 §9.2* is there to make hard — became
permanent.

**Transmitting**, both serializers capped the TTL with
`Math.Min(TimeToLive.TotalSeconds, UInt32.MaxValue)`. The intent is plainly
overflow protection, and the bound is one bit too generous: it permits exactly
the encoding §8 forbids. Anything above 2^31-1 seconds held in memory — from a
zone file, or from a caller who set a `TimeSpan` directly — went onto the wire
with the sign bit set.

**The trap, checked rather than assumed.** *RFC 6891 §6.1.3* reuses the same four
octets in an OPT record for something that is not a TTL at all: extended RCODE in
the high byte, then version, then flags. The sign bit there is RCODE bit 11, and
an extended RCODE of `0x80` — a combined RCODE of 2048, well inside the 12-bit
space — has it set. A clamp applied in the wrong place would silently erase it.
`OPT` turns out to read CLASS and TTL itself and to set `TimeToLive` to zero, so
the base constructor is never involved; the fix could go where it belongs.

**Fix.** `ReceivedTimeToLive` returns zero when the sign bit is set and the value
untouched otherwise, and the two serializers now cap at `MaximumTimeToLive`
(2147483647). The other freedom §8 grants in the next sentence — implementations
are "free to place an upper bound on any TTL received" — is a separate question
of policy and is deliberately not exercised.

Severity is **Medium**. No answer is wrong at the moment it arrives, and the
transmit half needs a TTL nobody authors by accident. What makes it more than
cosmetic is durability: the receive half turns a single bad answer into one that
outlives every mechanism meant to retire it.

**Why it stayed open, and what changed.** [README](README.md#rfc-coverage)
carried this as "receiver behavior is loosely specified — needs a defensible
reading", and the test printed the observed value while accepting either
outcome. The reading it was waiting for is that §8 says two different things and
only one of them is loose. The upper bound is genuinely a matter of taste and no
suite can judge it. The sign-bit sentence names exactly one value, zero, and the
lowercase "should" makes it a SHOULD-level finding — the same standing as
findings 35 through 37, which the suite already asserts.

Pinned by five tests, and the second one is what stops the cheapest wrong fix.
`Ttl_With_The_Sign_Bit_Set_Is_Read_As_Zero` walks four values from `0x80000000`
to `0xFFFFFFFF`; `Ttl_Below_The_Sign_Bit_Is_Read_Literally` walks five from zero
to `0x7FFFFFFF`, because "return zero always" satisfies the first table
completely. `A_Sign_Bit_Ttl_Does_Not_Become_An_Entry_That_Never_Expires` asserts
the consequence rather than the number, by looking at `EndOfLife`.
`Ttl_Is_Never_Transmitted_With_The_Sign_Bit_Set` reads the emitted field back
with RawDns and checks both that the bit is clear and that the value was capped
rather than wrapped. And
`An_Opt_Keeps_Its_Extended_Rcode_When_The_Ttl_Field_Has_The_Sign_Bit_Set` guards
the trap, so a later refactor that routes OPT through the base constructor fails
loudly instead of quietly losing an RCODE.

---

## 39 — The reserved CLASS wore the name of a different one

*RFC 6895 §3.2* is the CLASS registry. It puts QCLASS NONE at **254**, QCLASS *
at 255, and reserves **0**, which has no mnemonic at all.

`DNSQueryClasses` named 0 `NONE`. The doc comment on that line gave the game
away — "Pseudo class, used for DNS dynamic updates (RFC 2136)" describes QCLASS
NONE exactly, and *RFC 2136 §2.4* is where it is used to mean "no records of
this set". Only the number underneath it belonged to something else.

One wrong constant, two symptoms in opposite directions, both in the write half
of the presentation format:

| wire CLASS | Hermod wrote | RFC 6895 §3.2 + RFC 3597 §5 |
|---:|---|---|
| 0 | `NONE` | `CLASS0` — reserved, no mnemonic |
| 254 | `CLASS254` | `NONE` |

`ADNSResourceRecord.ClassName` asks `Enum.IsDefined`, so it faithfully reported
whatever the enum claimed: it invented a name for the reserved code point and
hid the real one behind RFC 3597 §5's generic form.

The second row is merely unidiomatic — `CLASS254` is a legal spelling of 254 and
every reader resolves it correctly. The first row is the one that leaves the
process: a zone file Hermod emitted for a class-0 record said `NONE`, and BIND,
Knot and anything else reading it get **254**. The record changes class on the
way across, silently, in the direction of a class that means something in a
dynamic update.

What kept it harmless so far is that nothing referred to it. The value had zero
uses in Hermod, and the zone-file *reader* is separately narrow — the `A` parser
accepts `IN` and rejects every other class with a typed exception, so the wrong
mnemonic never came back in. It was a loaded foot-gun rather than a wound, which
is also why it survived this long.

**Fix.** One line: `NONE` moved to 254, leaving 0 unnamed. Both symptoms are
downstream of the constant, so `Enum.IsDefined` now answers correctly in both
directions without `ClassName` being touched.

Severity is **Low**. No answer Hermod produces today is wrong, and reaching the
bug needs a caller who names the constant or a record that arrives in one of two
code points nothing sends.

**The rest of RFC 6895 was already right, and is now pinned.** The registries
are mostly a rule about what may *not* appear, so the round began by asking the
server for every interesting code point in both spaces. It answered all of them
correctly: TYPE 0, the meta-TYPEs, both obsolete mail QTYPEs and both transfer
QTYPEs each came back NOERROR with an empty answer section and the zone's SOA,
`*` was served with data records, and no response in the sweep ever carried a
Q/Meta code point as a record TYPE or CLASS. Those tests lock in behavior rather
than change it, which is worth saying plainly: only the CLASS constant moved.

Pinned by ten tests across two projects, twenty-eight cases in all. On the registry itself,
`Every_Mnemonic_Names_Its_Iana_Code_Point` checks each mnemonic against the
suite's own table rather than against the enum under test, and
`The_Class_Named_None_Is_254` and `Class_Zero_Is_Reserved_And_Carries_No_Mnemonic`
take the two rows above from the wire through `ClassName`.
`Registered_Classes_Render_As_Their_Mnemonics` and
`Unregistered_Classes_Render_Generically` are a pair on purpose: either alone is
satisfied by a `ClassName` that gives up and always answers one way, and the
mutation run confirmed it — dropping the `Enum.IsDefined` test in either
direction leaves exactly one of them green.

On the wire, `A_Qtype_Only_Code_Point_Is_Never_A_Record_Type` sweeps 251 through
255 and inspects every section,
`A_Query_For_A_Qtype_Only_Code_Point_Is_Answered_Without_Data` requires the SOA
that makes a NODATA answer meaningful, `An_Any_Query_Is_Answered_With_Data_Types`
stops the first one from being satisfied by a server that answers nothing at
all, `Type_Zero_Is_Never_Answered_With_Data` covers the code point §3.1 says must
never be allocated, and `A_Qclass_Only_Code_Point_Is_Never_A_Record_Class` does
the same for the class space.

A test whose job is to find nothing can pass by looking nowhere, so that one was
mutated too — putting SOA's code point into the forbidden list, which made
`A_Qtype_Only_Code_Point_Is_Never_A_Record_Type` fail. It reads the records.

---

## 40 — The one flag a refusal kept echoing

**The first finding this suite did not make.** It came from ISC's `genreport`,
the EDNS compliance battery behind dnsflagday, fired at Hermod from WSL — which
is the entire reason phase 7 exists. Every other entry here is Hermod measured
against *this* suite's reading of the RFCs. This one is Hermod measured against
somebody else's.

Of the roughly thirty probes in genreport's full grouping, one came back unhappy:

```
conformance.test. @… (ns1.conformance.test.): … opcodeflg=rd …
```

`opcodeflg` sends opcode 15 — unassigned — as a header-only request with every
flag bit set: AA, TC, RD, RA, AD, CD and Z. Measured directly, Hermod answered
NOTIMP, echoed the opcode, and cleared **every** one of those bits except RD.
The lone exception was deliberate: *RFC 1035 §4.1.1* says of RD that it "may be
set in a query and is copied into the response", and the copy was unconditional.

**The RFCs do not settle this, and it is worth being plain about that.** §4.1.1
attaches no opcode condition to the copy. *RFC 6895 §2* — the document that owns
the header — declines to help in either direction: the flags are "theoretically
meaningful only in queries or only in responses, depending on the bit", a
statement about direction and not about opcode, and it goes on to note that
implementations may copy query headers straight into responses. Read literally,
Hermod was right.

What decided it was everyone else. genreport's own source states the rule in a
comment — `/* RD is only defined for QUERY */` — and a survey with the same tool
found the field unanimous: ISC's own `ns1`, `ns2`, `ns3.isc.org` and
`ns.isc.afilias-nst.info` all pass the probe, so BIND clears the bit;
`nsp.dnsnode.net` fails it differently (`reset`); and every Cloudflare
nameserver tested simply drops the query. Not one echoed RD.

That last point is reproducible here rather than only observed in the wild:
BIND 9.20.26 serving the suite's own fixture zone in WSL, interrogated by the
same binary, returns `opcodeflg=ok` and an empty list under `-B`. Hermod now
matches it on every probe in the grouping.

The argument behind that consensus is the better reading. RD is defined as the
bit that "directs the name server to pursue the query recursively" — a property
of a QUERY. A response carrying NOTIMP has just said it did not understand the
request; echoing a bit whose meaning is owned by the opcode it refused claims
knowledge it does not have. And Hermod already agreed in practice, having
cleared the other six.

**Fix.** One clause where a refusal is built: RD is copied only when the opcode
is QUERY. All four refusal paths — BADVERS, NOTIMP, BADCOOKIE, FORMERR — share
that builder, and the three that keep opcode 0 are unaffected.

Severity is **Low**. Nothing is misanswered, and the bit reaches only a client
that sent an opcode no authoritative server implements.

**A guard that guarded nothing.** The pair here is
`A_Notimp_Response_Echoes_No_Flag_Of_The_Opcode_It_Rejected`, which asserts all
seven bits clear, and a counterpart that stops "never echo RD" from passing as
the fix. The counterpart was wrong on the first attempt: it sent an ordinary
query for a name that exists, which is answered on the success path and never
travels through the refusal builder at all. The mutation run caught it —
replacing the clause with a flat `false` left it green. It now asks for BADVERS
instead, by sending EDNS version 1, which is refused by *RFC 6891 §6.1.3* while
the opcode stays QUERY: the same builder, the same line, opcode 0. Both mutants
die now.

`The_Full_Battery_Diverges_Only_Where_It_Is_Known_To` kills the first mutant too,
which is the useful part: the external tool notices the regression on its own,
without being told what to look for.

---

## 41 — An authoritative "does not exist" for names it serves no zone for

The second finding from outside, and the second thing phase 7 caught that this
suite had not thought to ask. Zonemaster's report on the fixture zone
carried ten errors that are properties of a laboratory and one that is not:

```
ERROR   Nameserver ns1.conformance.test/… is a recursor.   [IS_A_RECURSOR]
```

The label is Zonemaster's inference rather than the defect. Measured directly,
Hermod does not recurse and does not offer to — `RecursionAvailable` is false
and RA stays clear. What it does is answer:

| query | RCODE | AA | authority |
|---|---|:--:|---|
| `a.conformance.test.` (served) | NOERROR | 1 | — |
| `nx.conformance.test.` (served, absent) | NXDOMAIN | 1 | SOA |
| `example.com.` | **NXDOMAIN** | **1** | **none** |
| `www.example.com.` | **NXDOMAIN** | **1** | **none** |
| `.` (the root) | **NXDOMAIN** | **1** | **none** |

For a name inside its zone the behaviour is exactly right, SOA and all. For a
name it serves no zone for, it claims authority — *RFC 1035 §4.1.1* defines AA
as denoting "that the responding name server is an authority for the domain name
in question section" — and then says the name does not exist. Zonemaster asks an
out-of-bailiwick name, sees an answer rather than a refusal, and concludes the
server answers for other people's names, which it does.

The consequence is worse than the label suggests. *RFC 8020* settles NXDOMAIN as
meaning there is nothing at that name **or beneath it**, and permits a resolver
to cache that for the whole subtree. An authoritative NXDOMAIN for
`example.com.` is therefore an assertion that example.com and everything under it
does not exist, offered with the authority bit set. The response also carries no
SOA, so it violates *RFC 2308 §3* as a negative answer besides — but that is the
lesser half.

The answer everything else gives is REFUSED. It is what BIND returns, and what
*RFC 1034 §4.3.2* leaves as the only honest outcome when step 2 finds no zone
whose apex is an ancestor of the name: there is nothing to search, so there is
nothing to report about.

**Fix.** The cause was a missing distinction rather than a wrong branch.
`DNSZoneLookupStatus` had `Found`, `NoData`, `NameError`, `Referral` and a DNAME
redirect, and no way to say "no zone here", so `InMemoryDNSZone` returned
`NameError` both for a name absent from its zone and for a name that was never
its business — and the handler mapped that one status to NXDOMAIN, rightly for
the first and not for the second. The zone already knew the difference: it tests
whether QNAME sits at or below its apex and, when it does not, used to fall
through to an exact-match search of its records. That branch now returns a new
`NotAuthoritative` status, which the handler answers REFUSED with AA clear —
but only when the store holds nothing for the name at all.

That last condition is not a nicety. `InMemoryDNSZone` is a record store with an
apex rather than a zone in the strict sense, and it will happily hold names
outside that apex; the fixtures depend on it, keeping a reverse-lookup PTR for
`42.2.0.192.in-addr.arpa.` beside a forward `conformance.test.`. Refusing every
out-of-apex name took that PTR away, and `dig` in WSL said so.

**And it very nearly broke DNAME.** The first attempt refused on the status
alone. That is wrong for a reason worth keeping: a DNAME rewrites the query into
another subtree, and the rewritten name is *supposed* to be out of bailiwick —
*RFC 6672 §2.2* has the synthesized CNAME returned and the resolver chase the
target from there. Refusing at that point turns a successful redirection into a
refusal of the question it just answered.
`A_Dname_Out_Of_The_Zone_Redirects_And_Stops` and
`A_Substitution_Of_Exactly_255_Octets_Still_Fits` both went red immediately, from
tests written for finding 24 and long before this one. REFUSED now applies only
when nothing was found at all, and the mutation that removes that condition is
killed by those same two tests.

Severity is **High**, on consequence rather than on how easily it is reached: a
resolver that ever asks this server about a name it does not serve is handed an
authoritative denial it may cache for an entire subtree.

Pinned by a pair. `A_Name_Outside_Every_Served_Zone_Is_Refused` walks
`example.com.`, `www.example.com.`, `com.` and the root, and checks the RCODE,
the AA bit, and that neither section carries anything.
`A_Name_Missing_Inside_A_Served_Zone_Is_Still_NXDOMAIN` is what stops "refuse
whatever was not found" from passing as the fix — inside the zone this server is
the authority, so an absent name is still an authoritative NXDOMAIN carrying the
SOA of *RFC 2308 §2.1*. Five mutants, all killed, and three of them by tests written for
something else entirely: one that refuses even a name the store holds is caught
by the `dig` PTR case, one that refuses on the status alone by the two DNAME
tests, and one that keeps AA set on the refusal by the AA assertion alone.

And the tag is gone from `ZonemasterUndelegatedTests`. Its recorded set is
asserted exactly, so the fix made that test fail until the entry was deleted —
which is the behaviour that list was built for.

---

## 42 — Unique goodbye records lost the cache-flush bit

The first independent mDNS wire test caught a disagreement with Hermod's own
new test suite. A withdrawn DNS-SD publication correctly emitted one unsolicited
response with TTL zero for its A, SRV, TXT and PTR records. It also deliberately
cleared the cache-flush bit on all four.

That is right only for the shared PTR. RFC 6762 §10.1 says a goodbye repeats the
same owner name, type, class and RDATA with TTL zero. Section 10.2 then supplies
the wire rule for unique RRsets: whenever a response contains members of a
unique RRset it MUST contain the whole set and set cache-flush on every member.
The section says those rules apply regardless of why the response was generated;
the only explicit exceptions are legacy unicast, query Known-Answer lists and
shared records.

The bug was a literal `false` in `SendGoodbyeAsync`. Announcements and answers
already called `MulticastDNS.IsUniqueRecordType`; goodbyes bypassed that shared
decision. The fix applies the same classification when wrapping TTL-zero
records. Consequently A, SRV and TXT goodbyes carry 0x8001 while PTR remains
class IN without the high bit.

Severity is **Low**. The TTL-zero record still identifies and expires the exact
cached RDATA, so ordinary withdrawal worked. The missing MUST-level marker
matters when a cache holds older inconsistent members of the unique RRset: the
goodbye did not state that the transmitted set was the complete truth.

Pinned independently by
`Withdrawal_Sends_Ttl_Zero_Without_Changing_Shared_And_Unique_Bits`, which
decodes Hermod's bytes with RawDns. Hermod's own
`Withdraw_SendsGoodbyeForAllRecords_StopsAnswering_AndIsIdempotent` and
`Update_RemovingAnRRSet_SendsGoodbyeForIt` now assert the corrected split too.

---

## 43 — A hash spelled in hex, beside a hash of the same name spelled in base32

Found while costing out a DNSSEC zone signer in C#, because writing an NSEC3
record out is the first thing such a signer would have to do.

RFC 5155 §3.3 fixes the presentation form of the RDATA field by field, and the
two variable-length fields are deliberately unalike: the salt is "a sequence of
case-insensitive hexadecimal digits", the Next Hashed Owner Name is "an unpadded sequence of case-insensitive base32 digits, without whitespace".
Hermod wrote both as hex and read both as hex.

The consequence is visible in a single line, without reference to the RFC:

```
0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example. 3600 IN NSEC3 1 1 12 aabbccdd 174eb2409fe28bcb4887a1836f957f0a8425e27b A
```

The owner name is the base32hex of a hash, 32 characters, produced correctly by
`Base32HexEncode`. The next hashed owner name is a hash of exactly the same kind
rendered 40 characters wide by `Convert.ToHexString`. Two spellings of one thing,
in one record, eight fields apart.

The reading half had the sharper edge. `ADNSResourceRecord` routes the zone-file
type NSEC3 through `NSEC3.TryParseFromJSON`, which decoded that field with
`Convert.FromHexString`. Base32hex uses G through V, so the decode threw, the
parser returned null, and `AddZoneFileString` raised *"Could not parse RDATA for
DNS resource record type 'NSEC3'!"*. Loading an NSEC3-signed zone from a zone
file was impossible — which is every zone `dnssec-signzone` produces with `-3`.

**Why it survived.** Nothing had cause to use that path. The signed fixtures are
read by this suite's own parser in `SignedZoneFixture`, which gets §3.3 right and
says so in a comment, and hands the records to `InMemoryDNSZone.Add` already
built. So the serving tests drive NSEC3 hard — opt-out, closest encloser, the lot
— and never once ask Hermod to read or write the presentation form. The wire
format was never in doubt either: `SerializeRRData` writes the hash as the octets
it already holds. The defect lived entirely in the two places where those octets
become text, and both of them were unreached.

Severity is **Medium**. No answer was ever wrong and no running server touches
it. But it seals the zone-file boundary in both directions — a signer's output
cannot be read in, Hermod's output cannot be read by anything else — and NSEC3
records arriving from a DNS JSON API are discarded for the same reason.

Pinned by `NSEC3_ZoneFile_Next_Hashed_Owner_Is_Base32Hex`, which renders a record
whose hash RFC 5155 Appendix A publishes, and
`NSEC3_ZoneFile_Line_From_A_Signer_Round_Trips`, which reads the appendix's own
record back and writes it out again. The hash reaches the first test through
`ComputeHash`, pinned against the appendix by `Nsec3HashTests`, rather than as a
literal — so the only thing that test is free to get wrong is the encoding. Both
mutations, the hex encoder and the hex decoder restored one at a time, are
caught, each by the test aimed at it and not by the other.

---

## 44 — Names a hostname may not have, in a place that is not a hostname

Found by the hunt finding 43 suggested: if the suite's own readers keep Hermod's
unexercised, then Hermod's reader is where to look. The first probe fed all 345
resource record lines of the signed fixtures through `ParseZoneFileString`. It
refused 49 of them — every line of `dname.dnssec.test`, which is the one fixture
zone with a wildcard in it.

**RFC 2181 §11 is the sentence this turns on.** "Any binary string whatever can be
used as the label of any resource record"; the familiar letter-digit-hyphen rule
restricts *hostnames*, and a resource record name is not one. RFC 4592 §2.1.1
makes the asterisk an ordinary label that acquires a meaning in the leftmost
position of an owner name, and RFC 8552 is built entirely on underscore names.
Hermod validated both by hostname syntax and refused them.

**What made it hard to see is that the error named the wrong half of the line.**

```
*.example.com. 3600 IN A 192.0.2.1
    → Could not parse RDATA for DNS resource record type 'A'!
```

The RDATA is `192.0.2.1`. `TryParseZoneFileString` parses the owner name twice —
once as a `DNSServiceName`, which accepts both forms, and once as a `DomainName`,
which did not — and the second result is taken with `out _`, the error thrown
away. A null `domainName` then skips the entire type dispatch below it, and the
line falls through to the two types that are keyed on `DNSServiceName` instead.

The message is now honest about which half it could not read — the owner-name
error is kept rather than discarded, and a name the parser still refuses (an
asterisk anywhere but leftmost, say) is reported as a name.

That misdirection produced the symptom that finally named the cause: **SRV and
URI parsed and nothing else did.** `_sip._tcp.example.com. IN SRV` was fine while
`_443._tcp.example.com. IN TLSA` was not — the same owner name, accepted or
refused according to which branch its record type lived in.

The same rule applies one field to the right, and thirteen types broke it: the
name inside the RDATA went through the strict parser too, so a CNAME to
`_dmarc.example.com.`, an MX to a wildcard, or an NSEC whose Next Domain Name is
the wildcard it walks past — which is exactly what BIND wrote in the fixture —
were all refused. `SIG` was already using `ParseLenient` for its signer name
while `RRSIG`, its modern twin, used the strict one: the right answer was in the
codebase, applied once.

Severity is **High**. Nothing on the wire was wrong — names arriving in a DNS
*response* were already read leniently — but a zone file is how a server is
loaded, and between wildcards, DMARC, DKIM and TLSA this is most of what an
operator writes. The suite's own DNSSEC fixtures could not be read by the stack
they were built for.

The fix gives `DomainName` a public `TryParseLenient` — `ParseLenient` existed but
only in the throwing form, which a parser cannot use for control flow — and
applies it to the owner name and to all thirteen RDATA names. The leniency is
exactly the two documented forms; an asterisk anywhere other than leftmost stays
rejected, as `TryParse` already commented.

Pinned by `A_Wildcard_Owner_Name_Is_Read`, `An_Underscore_Owner_Name_Is_Read`,
`Names_In_The_RDATA_Carry_The_Same_Labels` and
`A_Refused_Owner_Name_Is_Reported_As_One`, and by the sweep that found it,
`Every_Line_The_Reference_Signer_Wrote_Is_Readable`, which reads every line of
every signed fixture rather than a sample — 49 lines out of 345 were the whole of
one zone, and a sample would have had to be unlucky to hit them. Four mutations
are caught and each by only the tests aimed at it: the owner name back to strict
kills the two owner tests and the sweep; the NSEC name back to strict kills the
RDATA test and the sweep; dropping only the wildcard half of the leniency kills
the wildcard tests and leaves the underscore one green; restoring the
unconditional "could not parse RDATA" kills the diagnostic test alone.

Two further tests came out of the same hunt and found nothing, which is worth
recording. `Every_Record_Type_Survives_A_Presentation_Round_Trip` takes all 37
types through write-then-read; `Hermod_Renders_A_Record_The_Way_The_Reference_Signer_Did`
compares Hermod's rendering against BIND's own text for every line of the signed
fixtures, with the known divergences asserted as an exact set. The second is the
one that would have caught finding 43 the day it was written; the first would
not have, and the difference between them is why the comparison against somebody
else's output is the one worth having.

---

## 45 — A relative name taken as complete, which puts the whole zone at the root

The answer to "what else did we overlook", asked straight after finding 44 and
answered by the same reader. This one does not refuse anything. It succeeds.

```
ns1     IN  A   192.0.2.53     →  owner = ns1.
mx      IN  MX  10 mail1       →  owner = mx.    rdata = 10 mail1.
```

RFC 1035 §5.1: "Domain names that end in a dot are called absolute, and are taken
as complete. Domain names which do not end in a dot are called relative" —
relative to the current origin. Hermod took every name as complete, so `ns1`
became the top-level name `ns1.` rather than `ns1.example.com.`, and reported
success. Handed the reference zone file that BIND, Knot, CoreDNS and Unbound are
each given in the interop tests, it read 20 of 28 lines — every one of them with
the wrong name — and refused the other 8.

**This is the worse half of the pair.** Finding 44 refused lines loudly; a
refusal is a bug report. A zone that loads into the root and answers from there
is wrong everywhere and complains nowhere, and every test that then queries it
agrees with itself.

**Why there was nowhere to put the origin.** `ParseZoneFileString` reads a
*line*, and so did `AddZoneFileString`, which called it once per line. A line has
no origin: the origin is a property of the file, set by `$ORIGIN` or by whoever
loaded the zone — and none of `$ORIGIN`, `$TTL`, `@`, an owner name omitted by
starting the line with a blank, or the parentheses that every SOA in the world is
written with were understood at all. There was no file layer to hold any of it.

Underneath, fourteen record types each carried their own copy of the same
mistake, and it ran before an origin could ever have applied:

```csharp
if (!exchange.EndsWith('.')) exchange += ".";
```

`PTR` was the fifteenth and hid from the first sweep, because it builds a
`DNSServiceName` rather than a `DomainName`. The SOA's RNAME hid differently: it
becomes a mailbox, `hostmaster.example.com.` → `hostmaster@example.com`, so
written relatively it had no dot for the `@` to replace and the record was
refused — the one place this failed loudly, and only by accident.

**The fix is a file layer.** `DNSZoneFile` reads the master file format: the two
directives, `@`, the omitted owner, parentheses, and comments outside quoted
strings. `$INCLUDE` and `$GENERATE` are refused *by name* rather than skipped,
because a zone quietly missing what they stand for is worse than one that will
not load. `DomainName.ParseLenient(Text, Origin)` now decides whether a name is
complete, and the fifteen hand-made promotions are gone; the origin reaches the
RDATA through the type parsers that hold a name.

**And where there is no origin, it refuses.** That is the direct replacement for
what this finding was: a file that declares no `$ORIGIN` and is given none cannot
resolve `ns1`, and saying so is the only honest answer. A fully absolute file —
the flattened form every signer emits — still loads without one. The line-level
API keeps its context-free reading, now documented as such rather than assumed.
This mattered more than it looks: `AddZoneFile` was written to fall back to the
zone's own origin, and a zone learns its origin from its SOA, which is inside the
file being loaded. That fallback is empty exactly when the first record is read.

Severity is **High**, for the silence rather than the size.

Pinned by fifteen tests in `MasterFileFormatTests`, of which the one that would
have caught this on day one is `The_Reference_Zone_File_Loads_Whole`: it asserts
that no owner name in that file lands outside `interop.test`, and since every
owner in it is relative, taking them as complete puts every single one outside.
The rest pin the directives one at a time, and
`The_Reference_Zone_File_Loads_Into_A_Zone` closes the loop end to end. Five
mutations are caught: ignoring the origin kills eight of the fifteen; removing
the refusal kills only the test that asks for it; not inheriting an omitted owner
name, restoring one type's hand-made promotion, and no longer counting
parentheses each kill exactly what they should — the last of them taking both
reference-zone tests with it, since the SOA in that file is written across six
lines.

---

## 46 — Two types that could be written and not read

The smallest of the zone-file findings and the one with the tidiest shape. `KEY`
(RFC 2535 §3.1) and `SIG` (RFC 2535 §4.1, the record RFC 2931 signs transactions
with) each had a presentation writer and each had a working
`TryParseFromJSON` — and neither had an entry in the table that connects the two.
Hermod wrote a line for them that Hermod could not read.

Nothing noticed because nothing asked. It surfaced from the list of types in
`Every_Record_Type_Survives_A_Presentation_Round_Trip`, where the two had been
left out on the grounds that they did not parse; writing down *why* a type is
missing from a list is what turned an omission into a question.

Underneath the missing rows sat a second defect, in SIG alone. RFC 4034 §3.2
gives a signature time two presentation forms — `YYYYMMDDHHmmSS` in UTC, or an
unsigned decimal count of seconds — and RFC 2535 §4.4 says the same for SIG. SIG
read only the second:

```csharp
UInt32.Parse(parts[4]),   // 20261014083329 does not fit in a UInt32
```

Its own writer emits the first. So even with a row in the table, SIG could not
have read back the line it had just written; the parse threw and the record came
back as null. `RRSIG`, its modern twin and clearly the template it was written
from, had the correct reader all along — one file away, as a private copy.

The fix moves that reader onto `ADNSResourceRecord` as
`TryParseSignatureTime`, where both types share it and RRSIG's copy is deleted
rather than a third one written, and adds the two missing rows.

Severity is **Low**. Neither type is common in a zone file, the wire format was
never involved, and the failure was a refusal rather than a wrong answer. It is
here because of what it says about the shape of the other two: findings 44, 45
and this one are all the same absence — a presentation format that nothing ever
asked to make a round trip.

Pinned by `A_Signature_Time_Is_Read_In_Both_Published_Forms`, which reads both
forms for RRSIG and for SIG and asserts the same instant from each, and by the
round-trip sweep, which now covers all thirty-nine types rather than
thirty-seven. Three mutations are caught: taking KEY out of the table again kills
the sweep; narrowing SIG back to the integer form kills the sweep and the
signature-time test; narrowing RRSIG kills those two *and*
`Every_Line_The_Reference_Signer_Wrote_Is_Readable`, since every RRSIG in the
signed fixtures is written in the fourteen-digit form.

---

## 47 — The two bits DNSSEC added to the header, in a stack that has a validator

Found while asking whether the DoH JSON client reads the AD field. It does not,
and neither does anything else: RFC 4035 §3.2 put Authentic Data at 0x0020 and
Checking Disabled at 0x0010, and Hermod had no property for either, in
`DNSPacket` or in `DNSInfo`, and touched neither bit in any of the three places
that read or write the flag octet.

**AD is the whole of the validating-stub model.** A resolver that checked the
signatures says so with that bit, and RFC 6840 §5.7 says a stub may believe it
exactly when the path to the resolver is trusted — which is the case Hermod
builds for, with a DoT client, a DoH client and a padding implementation for
both. The verdict arrived on every one of them and was discarded in the header
reader. **CD** is the other direction: a resolver that validates for itself asks
its upstream not to bother, and Hermod, which carries a full validator, could not
say it.

The reading half also had a wrong line to go with the missing ones:

```csharp
var RA  = (Byte3 & 128) == 128;
var Z   = (Byte3 & 1);    //reserved, not used
```

The octet is `RA | Z | AD | CD | RCODE(4)`. Z is 0x40; `Byte3 & 1` is the low bit
of the RCODE. The comment was reassuring about a line that read something else
entirely, and it sat directly above the two bits nobody had noticed were absent.

**Two things in the repository already knew.** The suite's own reference reader
has modelled AD, CD and Z correctly from the beginning — and never once asserted
them against Hermod. And `HeaderTests` carried the sentence "every flag set *that
Hermod models*": an earlier round saw the gap and wrote around it rather than
through it. Nine hundred and fifty-one tests passed over both.

**The fix, and the second defect it turned up.** `DNSPacket` and `DNSInfo` each
gain the two properties; the parser, the serializer and `DNSInfo.ReadResponse`
handle them, the padding path carries them across the rewrite it does, and the
JSON client reads the `AD` and `CD` fields Google and Cloudflare publish, since a
JSON answer has no header to take them from.

Then the JSON test failed on a bit the wire tests were happy with. `Query<T>`
does not return what the transport parsed: it wraps it in a `DNSInfo<T>` that
copies the fields across one by one, and that copy dropped both bits. Every test
that used the untyped `Query` was blind to it. `A_Typed_Query_Keeps_Them_Too`
exists for that, and the mutation which makes the wrapper forget again kills only
it and the JSON test — the other four stay green, which is the measurement of how
much the guard was needed.

Severity is **High** for what is unavailable rather than what is wrong: no answer
was corrupted, but a client could not tell a validated answer from an
unvalidated one over any transport, which is the one question DNSSEC exists to
answer.

Reading is the conformance fix and it is complete. Writing is capability: nothing
now sets AD or CD by itself, because who should is policy — RFC 4035 §3.1.6 is
narrow about when an authoritative server may set AD, and §3.2.2's "SHOULD set
CD" belongs to a resolver deciding to validate for itself. The bits can be set;
choosing to is left to the caller.

Pinned by six tests: four over a scripted UDP peer that carry each bit alone and
both together, one over a scripted JSON endpoint, and one through `Query<T>`.
Three mutations are caught — swapping the two masks kills four of the six, the
wrapper forgetting them kills the two typed ones, and a serializer that stops
writing AD kills the write test in `HeaderTests`, which also gained the read and a
check that a set Z never reaches the RCODE.

---

## 48 — An answer short of a record, which reads as no answer at all

The last of the hunt, and the one with the worst failure shape. The DoH JSON
reader had a dispatch table of its own, forty entries long, reached only after a
strict `DomainName` parse. Everything outside it was dropped — not refused, not
logged, simply not added to the answer — and an answer short of a record is
indistinguishable from NODATA.

What that cost, measured against a scripted endpoint serving exactly what Google
and Cloudflare publish:

```
_dmarc.probe.example.          TXT    →  0 records
sel._domainkey.probe.example.  TXT    →  0 records
_443._tcp.probe.example.       TLSA   →  0 records
*.probe.example.               TXT    →  0 records
probe.example.  TYPE1234  \# 3 616263 →  0 records
```

DMARC, DKIM and DANE are most of what anyone asks this API for, and all of them
answered "no such data". `SRV` survived, because SRV is keyed on a
`DNSServiceName` and reached the second branch — the same tell as finding 44,
where the record type decided whether a name was acceptable.

The unknown type is finding 21 again, one transport out: RFC 3597 §2 makes an
unknown type opaque data rather than an error, and §5 gives it the `\#` form
this API returns. Hermod's zone-file reader has handled that form for a long
time; the JSON dispatch simply could not reach it.

A fourth loss sat a level up. `AdditionalRecords: []` was a literal: the reader
carried two of the four sections and handed back an empty list for the third,
which is where glue lives.

**The fix deletes the table.** The `data` field of this API *is* the presentation
form of the RDATA — a JSON record is a zone-file line with its fields handed over
separately — so the whole of `TryParseJSONResourceRecord` is now one call into
the zone-file reader:

```csharp
$"{name} {ttl} IN {ADNSResourceRecord.TypeName((DNSResourceRecordTypes) type)} {data}"
```

Which is why this finding costs 88 deleted lines against 54 added, most of the
54 being the comment explaining why the table is gone. Every type the zone-file
reader knows is now readable from JSON, the RFC 3597 generic form included,
names are read by the rule RFC 2181 §11 states rather than by hostname syntax,
and the two readers cannot drift apart again because there is only one.

Severity is **High**, for silence over an answer rather than a wrong answer.

Pinned by five tests over a scripted JSON endpoint, of which the one that keeps
the collapse honest is
`The_Json_Reader_Reads_What_The_Zone_File_Reader_Reads`: it sends ten types
through both readers and compares the RDATA octets, so the two staying
equivalent is asserted rather than assumed. Three mutations are caught, one per
mechanism, each by only the test aimed at it — a strict name gate, a guard that
drops unknown types, and the empty additional list.

## 49 — The other half of finding 5: one of the three checks that were this code's to make

Finding 5 is the oldest entry in this file that RFC 5452 put there, and it fixed
the *reaction*: a datagram that does not match the outstanding query is ignored,
and ignoring means keep waiting, not abort. What it never touched is the
*match*. Forty-four findings later, the match was still this:

> comparing the transaction ID in the first two octets

— which is the whole of finding 5's fix, quoted from finding 5.

RFC 5452 §9.1 lists six attributes and requires all of them, in the strongest
form the document has:

> "A resolver implementation MUST match responses to all of the following
> attributes of the query:
>
> o Source address against query destination address
> o Destination address against query source address
> o Destination port against query source port
> o Query ID
> o Query name
> o Query class and type
>
> A mismatch and the response MUST be considered invalid."

Three of those six are the socket's, not this code's. `DNSUDPClient` calls
`ConnectAsync` on its UDP socket, so the kernel delivers only datagrams from the
connected peer and the local port is fixed at connect time — the three address
and port items are matched before a datagram ever reaches the parser. Which
leaves exactly three for the resolver to make, and is why the count matters:
this is not one check missing out of six, it is **two of the three that were
ours**.

§3 states the same requirement from the other side — data is accepted "if and
only if" the question section of the reply is equivalent to that of a question
waiting for an answer — and §4.2 says outright that the question section is what
has to be verified.

Hermod matched the ID. The question section was read out of the wire and thrown
away, in a loop whose own header had been asking about itself since a cleanup in
May:

```csharp
//ToDo: Does this make sense?
#region Process Questions
```

The three parsed values went into locals that nothing read. And the comment the
UDP client carried over its ID check cited **§4.2** — the section about the
question section — as the authority for a check that never looked at one.

**What it cost.** Not entropy: a forger who can already guess sixteen bits of ID
and the source port can echo the question too, so this is not the bit of
hardening that stops a determined off-path attacker. It is the check that
catches everything cheaper than that — a blind forgery with whatever question
the forger happened to put in it, a delayed duplicate answering a query two
queries ago, a server answering something other than what it was asked. Against
a scripted server, all four of those were believed:

```
asked:  asked.example.        A  IN
served: elsewhere.example.    A  IN   →  6.6.6.6 accepted
served: asked.example.       MX  IN   →  6.6.6.6 accepted
served: asked.example.        A  CH   →  6.6.6.6 accepted
served: (no question at all)          →  6.6.6.6 accepted
```

The last line is the one to look at. An empty question section is the cheapest
forgery there is — it needs no knowledge of what was asked — and it was accepted
on every transport.

**The fix has one place to be.** Every transport in the stack funnels through
`DNSInfo.ReadResponse`, so the check sits there, comparing QDCOUNT against the
outstanding query and then each question against it. The new parameter is
**required rather than optional**: a defaulted one would have compiled on all
five call sites and left however many of them nobody remembered unchecked, which
is the failure mode findings 31, 32 and 34 were — the same omission on the
transport nobody looked at. A required parameter made the compiler name all
five.

Names are compared the way RFC 4343 requires, case-insensitively. A resolver
that folds the QNAME before answering is returning the same name, and most of
the deployed world does; a fix that compared octets here would be a new bug
wearing this one's clothes. `A_Lowercased_Question_Is_Still_The_Same_Question`
holds that door open, and the mutation to `StringComparison.Ordinal` is the one
that proves it is holding something.

**And the trap, which was sprung.** The first version of this fix *returned* the
rejection from `ReadResponse`. Every test went green on its first assertion —
the forgery was not believed — and the UDP client had quietly become finding 5
again: one forged datagram ended the query. What caught it is the second
assertion each test carries, that the genuine answer arriving behind the forgery
must still be delivered. **A check and the reaction to it have to be decided
together**, because rejecting and aborting look identical from the inside of the
rejecting code. On UDP the reaction is `continue`; on TCP, TLS and DoH there is
exactly one response per query and nothing further to wait for, so the invalid
result is returned — carrying `Invalid`'s empty record set, which is also why
the RFC 7828 keep-alive applied afterwards can read nothing out of a forgery.

Severity is **High**: a MUST on accepting responses, on every transport.

Pinned by five tests in `ResponseMatchingTests`, four of which send the forgery
*before* the genuine answer, so that passing means ignored rather than merely
not finished.

Six mutations, all caught, and they split five to one against the shape of the
fix. Five break the *check* — the name, the type, the class, the question count,
and the case-insensitive comparison — and each dies by the one test aimed at it
and no other. The sixth breaks nothing in the check at all: `return response;`
where the receive loop says `continue;`. It fails all four forgery tests, and it
fails them on their *second* assertion, the one saying the genuine answer must
still arrive. That mutation is the whole reason the forgery is sent first.

## 50 — An address written in the syntax of a URL, in a file that is not one

Found while adding APL, which needed IPv6 text of its own and so asked what the
stack already had. What it had was this, in `AAAA`:

```csharp
protected override String ZoneFileRData()
    => IPv6Address.ToString();
```

`IPv6Address.ToString()` is shaped for an HTTP authority, where an IPv6 literal
is bracketed (RFC 3986 §3.2.2). It special-cases two addresses and brackets
them:

```
::   →  [::]
::1  →  [::1]
```

Everything else comes out as eight zero-padded groups. Both halves went straight
into the RDATA of a zone file.

**The judge.** RFC 3596 §2.4: "The textual representation of the data portion of
the AAAA resource record used in a master database file is the textual
representation of an IPv6 address as defined in [RFC 3513]." A bracket is not
part of that representation — it belongs to URI syntax — so `[::1]` is not a
badly-formatted address, it is not an address. BIND agrees, and says so:

```
$ named-checkzone test. zone
dns_rdata_fromtext: zone:4: near '[::1]': bad IPv6 address
zone test/IN: loading from master file zone failed: bad IPv6 address
zone test/IN: not loaded due to errors.
```

An AAAA for localhost made the entire zone unloadable. Not the record — the
zone.

**Why nothing caught it.** `IPv6Address.Parse` accepts the brackets that
`ToString` writes. The round trip closes inside Hermod and breaks at the first
reader that is not Hermod, which is the one shape of defect a self-consistent
test can never see.

**And the part that is worth more than the bug.** The suite had already noticed.
`ZoneFilePresentationTests` carried a table of known rendering divergences from
BIND, and AAAA was in it:

```csharp
["AAAA"] = "IPv6 in the fully expanded form rather than RFC 5952 §4's canonical one"
```

That entry is true, and it describes the harmless half. Writing
`2001:0db8:0000:0000:0000:0000:0000:0001` where RFC 5952 §4.1 asks for
`2001:db8::1` is a SHOULD-level divergence — §4's opening sentence is "SHOULD be
followed by systems when generating an address to be represented as text", and
RFC 4291 form is legal input everywhere. The brackets are a different thing
entirely, and they are not in the note, because **the fixtures contain no `::1`**.
The corpus only ever showed the cosmetic half, so the cosmetic half is what got
written down and filed as acceptable.

The lesson is one level above the usual one. It is not only unexamined code that
hides defects; a divergence that *was* examined, named and accepted hides them
too, when the material it was measured against never contained the case that
matters. Finding 43 lived where nothing looked. This one lived inside something
that had been looked at and summarised in a single line.

**The fix** is one line, because the canonical formatter already existed by the
time this was confirmed — APL needed it first, and it was deliberately put in
`DNSTools` rather than inside APL so that this second caller would not become a
second implementation. Findings 46 and 48 were both exactly that.

```csharp
protected override String ZoneFileRData()
    => DNSTools.ToZoneFileText(IPv6Address);
```

`DNSTools.ToZoneFileText` is RFC 5952 §4 in full: §4.1 leading zeros suppressed,
§4.2.1 `::` used to its maximum capability, §4.2.2 never for a single zero group,
§4.2.3 longest run wins and leftmost on a tie, §4.3 lowercase.

Severity is **High**, for the brackets rather than for the canonical form: a zone
file another implementation refuses to load is a worse outcome than an ugly one.

Pinned by thirteen cases in `IPv6PresentationTests`, and every expected string in
them is BIND's own output for the same zone, taken from `named-checkzone -D`
rather than from what this suite believes RFC 5952 says. Five mutations, one per
subsection of §4 plus the original defect put back, all caught.

The table of known divergences is now **empty**, and that is the claim worth
making: there is no record type left that Hermod renders differently from the
reference signer.

## 51 — The one relative name that had to be a name before it was allowed to become one

Found by trying to write an ordinary zone file. This line:

```
*        IN A    192.0.2.99
```

is how every hand-written zone file in the world spells a wildcard, and Hermod
answered:

```
The owner name '*' is not one the 'A' zone-file parser accepts
```

BIND reads the same line, expands it against the origin and writes it back as
`*.example.com.` — so this is not a disagreement about the format, it is a
reader that could not read it.

**The mechanism is a question asked in the wrong order.** An owner name was
parsed twice: once as written, and again after being completed against the
origin. The second only happened if the first had succeeded.

```csharp
DNS.DomainName.TryParseLenient(ownerNameText, out var domainName, out var error);

if (Origin is not null)
{
    var absolute = DNS.DomainName.ParseLenient(ownerNameText, Origin).FullName;

    if (domainName is not null || ownerNameText == "@")
        domainName = DNS.DomainName.ParseLenient(absolute);
    …
}
```

So a relative name had to be a valid name *on its own* before it was allowed to
be completed into one. `ns1` is, and passes. `*` is not — a lone asterisk is a
wildcard label with nothing under it — and neither is `@`. The difference
between them is that `@` had been given a hand-written exception, right there in
the condition, and the wildcard had not. One name had been noticed; the other
was the same case and nobody connected them.

The fix judges the completed name, which is the only name that was ever going to
be used:

```csharp
if (DNS.DomainName.TryParseLenient(absolute, out var qualifiedName, out var qualifiedError))
{
    domainName      = qualifiedName;
    ownerNameError  = null;
}
else
    ownerNameError  = qualifiedError;
```

The `@` exception is gone with it, because `@` completes to the origin and the
origin parses. A special case that disappears when the general rule is stated
correctly is usually a sign the general rule was wrong, and it was.

**What it cost** is more than one record. A zone file is read as a unit, and
`DNSZoneFile.Parse` refuses the file when a line will not parse — correctly, since
a zone missing a record is worse than a zone that fails to load. So a single
wildcard line took the whole zone with it, and the symptom was not "bad
wildcard" but "this zone cannot be built at all".

Severity is **High**: a zone file most real zones contain could not be loaded.

**Why forty-four findings of zone-file work went past it.** Finding 44 is the
near miss. It made the wildcard acceptable to the name parser — `*.example.com.`
had been refused by hostname syntax, and 49 fixture lines proved it. Every one of
those 49 lines was **absolute**, because the fixtures are `named-compilezone`
output and that format writes every name in full. There is not one relative name
in the corpus, so there was never a relative wildcard in it either, and the half
of the wildcard problem that lives in the *relative* path was never reachable
from the material the suite measures against.

That is the third time in this session, and by now it is the pattern rather than
the coincidence: finding 50 hid inside a divergence that had been examined and
written down, because the fixtures had no `::1`; this one hid behind a finding
that had already been fixed, because the fixtures have no relative names. A
corpus is not a specification. What it does not contain, it cannot refute.

Pinned by `A_Relative_Wildcard_Is_Qualified_Like_Any_Other_Name` — the bare `*`,
a wildcard below a relative name, and an absolute wildcard still left alone —
and by `A_Whole_Zone_File_Keeps_Its_Wildcard`, which reads the line in the place
it actually occurs and asserts the *exact set* of owner names the file produces,
so a wildcard that silently lands somewhere else fails just as loudly as one that
disappears.

## 52 — A weight of zero meant never, and an unreachable priority meant nothing exists

Found beside a `//ToDo` that turned out to be the least interesting thing in the
file. The note asked whether an expired SRV cache entry should refresh itself
asynchronously — an ergonomics question with no RFC behind it. Three lines below
it sat `SelectEndpoint`, which implements an algorithm RFC 2782 writes out in
full, and got two thirds of it wrong.

**The weighted pick.** RFC 2782 is explicit about weight 0:

> "In the presence of records containing weights greater than 0, records with
> weight 0 should have a very small chance of being selected."

The small chance is not an accident of the arithmetic; the RFC engineers it, out
of three details that only work together:

> "Arrange all SRV RRs … in any order, except that all those with weight 0 are
> placed at the beginning of the list."
> "…choose a uniform random number between 0 and the sum computed (inclusive),
> and select the RR whose running sum value is the first … which is greater than
> or equal to the random number selected."

Weight-0 first, an *inclusive* draw, and *greater than or equal*. Only a draw of
exactly zero reaches a zero-weight record — one outcome in sum + 1.

The implementation had none of the three. It wrote the obvious weighted pick:

```csharp
var randomValue = Random.Shared.Next(0, totalWeight);   // exclusive

foreach (var candidate in candidates)
{
    if (randomValue < candidate.Weight)   // strictly less
        return candidate;
    randomValue -= candidate.Weight;
}
return candidates.Last();                 // "Fallback"
```

Nothing is ever less than zero, so a weight-0 target is skipped every time.
Measured over 20,000 draws against weights 0, 10 and 40:

```
zero    weight     0 ->      0 of 20000
ten     weight    10 ->   3932 of 20000
forty   weight    40 ->  16068 of 20000
```

Not rare. Never.

**And the case the RFC recommends.** "Domain administrators SHOULD use Weight 0
when there isn't any server selection to do" — so all-zero weights are the
normal way to publish equal targets. With every weight zero the sum is zero,
`Next(0, 0)` returns 0, no candidate satisfies `0 < 0`, and every single draw
falls through to `candidates.Last()`:

```
alpha   weight     0 ->      0 of 20000
beta    weight     0 ->      0 of 20000
gamma   weight     0 ->  20000 of 20000
```

Three equal targets doing the work of one. RFC 2782 permits "any order" here, so
this is not a MUST violation — it is the recommendation being emptied of its
purpose, which is why the fix shuffles rather than merely ordering.

**The third part is a MUST, and it is in the same sentence as the priority
rule.** RFC 2782: "A client MUST attempt to contact the target host with the
lowest-numbered priority **it can reach**". The code took the lowest priority
and returned null if none of its targets were healthy:

```csharp
var minPriority = endpoints.Min(e => e.Priority);
var candidates  = endpoints.Where(e => e.Priority == minPriority && e.IsHealthy).ToList();

if (candidates.Count == 0)
    return null;
```

A backup at priority 20 is exactly what a failed primary at priority 10 is for,
and the caller is never told it exists — it asked for a target and was told there
is none. The search now walks the priorities in order and stops at the first one
with something reachable.

**Also removed: `MarkUnhealthy`.** Its entire body was commented out, so the
method marked nothing, while `SelectEndpoint` filtered on `IsHealthy` as though
something could. A method that silently does nothing is worse than an absent
one: the filter beside it reads as working. The flag stays, because it is
reachable through the constructor and now decides when the priority walk moves
on.

Severity is **Medium**: two SHOULD-level deviations with real operational cost,
and one MUST that hides the rest of a target list. `DNSSRVManager` has no callers
in either repository, which lowers the urgency and changes nothing about the
reading.

Pinned by six tests in `SrvSelectionTests`. Six mutations, five caught, and the
sixth — the inclusive draw — is declared as expected to survive: it shifts a
weight-0 record from one chance in 51 to one in 50, and no honest bound
separates two per cent from noise. The line is right because the RFC says so,
and the script says out loud that it is carried by the specification rather than
by evidence.

The mutation that earned its keep is `do-not-put-weight-zero-first`, because it
survived the first run. The test asked only whether a weight-0 target was *ever*
chosen, and unsorted, it still lands first in a third of the shuffles and is
still reachable then — about 131 draws instead of 392. Three times too rare is
invisible to a test that asks whether something ever happens, so the bound is now
seven standard deviations around the expected count instead.

---

## 53 — A query that timed out was still answered, and that answer broke every query after it

The first fifty-two findings are each about one message: a record written
wrongly, a field read wrongly, an answer accepted that should not have been.
This one is about what the *connection* looks like afterwards, which is a
question none of them asked.

**The measurement.** A scripted TCP server answers the first query 1500 ms after
it was asked, by which time the client has given up on a 400 ms timeout. The
answer still goes out on the wire. Every later query on that reused connection,
measured against Hermod before the fix:

```
1. slow (times out)   IsValid=False  IsTimeout=True   answers=[]  runtime=400ms
2. fast               IsValid=False  IsTimeout=False  answers=[]  runtime=0ms
3. fast               IsValid=False  IsTimeout=False  answers=[]  runtime=0ms
4. fast               IsValid=False  IsTimeout=False  answers=[]  runtime=0ms
connections opened: 1   requests seen by the server: 4
```

Instantly, forever, on a connection that is alive — the server saw all four
queries and answered them. The 0 ms is the tell: a complete message was already
waiting, so nothing had to be waited for. The client was exactly one message
behind and stayed there.

That the connection is alive rather than dead is not an inference. With the
server made silent after the late answer, the second query still returns in 0 ms
— it consumed the stale message — and the third one, with nothing left in the
buffer, waits out its full 400 ms. A dead socket fails fast on both.

**What RFC 7766 §7 asks for.** The section is two sentences and Hermod
implemented the second one only:

> "Stub and recursive resolvers MUST be able to process responses that arrive in
> a different order than that in which the requests were sent, regardless of the
> transport protocol in use."

> "Since pipelined responses can arrive out of order, clients MUST match
> responses to outstanding queries on the same TCP connection using the Message
> ID. If the response contains a question section, the client MUST match the
> QNAME, QCLASS, and QTYPE fields."

The matching rule is finding 49, done. The first MUST is this one: the reader
read *one* message, and when it did not match it gave up and left the stream
where it stood. The UDP client got `continue` in finding 49 — ignore it, the
real answer may still be coming. TCP and DoT got `return`. Same finding, three
transports, one of them left with half the fix.

**What it was before finding 49, measured rather than argued.** With the ID and
question checks disabled — the state of the code before that fix — the same
scenario gives:

```
2. fast    IsValid=True   answers=[192.0.2.1]   <- asked for fast.example
3. fast    IsValid=True   answers=[192.0.2.2]
4. fast    IsValid=True   answers=[192.0.2.2]
```

Query 2 is handed the address of `slow.example` and believes it: cache poisoning
over TCP, with no race to win, caused by a server that was merely slow. Rows 3
and 4 are the part that was not predicted — they return the *right* value while
still being one message behind, because consecutive identical queries mask the
shift. So finding 49 did not only reduce the severity here; it converted a silent
wrong answer into a loud failure, which is why what remained could be found at
all.

**The half no matching rule can repair.** When the timeout falls between the
two-octet length prefix and the end of the body, the frame boundary is gone, and
every later read starts mid-message. Measured, with the answer dribbled out in
3-octet chunks:

```
2. fast    IsValid=False  IsTimeout=True   runtime=2000ms
3. fast    IsValid=False  IsTimeout=True   runtime=2000ms
connections opened: 1
```

Worse than the 0 ms failure, because each query now burns its whole timeout. No
amount of matching fixes this — there is nothing to match, only bytes at an
unknown offset. The only correct move is to stop using the connection, so a read
abandoned after the prefix has been consumed now takes the connection with it,
and the next query pays one round trip for a fresh one. A read abandoned *before*
the prefix has consumed nothing, leaves the framing intact, and keeps the
connection — the distinction is the whole design, and a mutation that drops the
connection in both cases is caught by the test that asserts the reuse.

**And one more message that used to end the wait.** On DoT a response that fails
transaction-signature verification was answered with a failure. RFC 8945 §5.4
asks for the opposite, and in so many words:

> "the client SHOULD log an error and continue to wait for a signed response
> until the request times out"

Ending the request on the forgery hands whoever sent it the power to deny an
answer that was still coming — and on a reused stream the "forgery" is very
often the honest answer to a query that already timed out, whose MAC folds in a
different request's. This is the same reaction rule as the rest of the finding,
arrived at from a different specification.

Severity is **High**. One answer slower than the timeout — from an honest server
having a bad minute, no attacker anywhere — permanently disables a reused TCP or
DoT connection, and nothing closes it or notices. DoH is unaffected: each query
there has its own HTTP response, and the framing is not shared.

Pinned by six tests: five in `OutOfOrderResponseTests` and one in `DotTests`,
plus `Dot_Client_Discards_A_Reply_Signed_With_The_Wrong_Secret`, which had
asserted that the forgery was not returned and now also asserts that the request
ran to its timeout instead of ending on it. Six mutations, six killed, every
prediction exact. Two of them are the kind worth writing down: one drops the
connection whenever a read is abandoned, not only when the framing is lost — too
broad rather than wrong, and caught only because a test asserts the connection
count rather than just the answer; the other is RFC 8945 §5.4's, which nothing
would have caught an hour earlier, because the test it kills did not exist until
reading the section made it necessary.

---

## 54 — A field shorter than it should be was completed with zeros

`DNSTools.ExtractByteArray` is how nearly every record type reads a run of
octets out of a message: a fixed-width field, an RDLENGTH-bounded remainder, a
digest. Twenty-six files call it. It read like this:

```csharp
var ByteArray = new Byte[LengthOfSegment];
DNSStream.Read(ByteArray, 0, (Int32) LengthOfSegment);
return ByteArray;
```

The array is allocated at the length the caller asked for, one `Read` is issued,
its return value is dropped, and the array is handed back whole. Whatever the
stream did not supply stays zero — and the caller cannot tell an octet that
arrived as zero from one that never arrived at all.

**What that does to a truncated record.** An SSHFP whose RDATA carries two
octets of fingerprint where RFC 4255 §3.1.3 requires twenty:

```
probe.example. 3600 IN SSHFP \# 4 0101aabb

  fingerprint length: 20
  fingerprint:        AABB000000000000000000000000000000000000
```

The record is accepted. The two octets that arrived are followed by eighteen the
wire never carried, and the result is published as a key fingerprint — one that
cannot match anything, and that no operator would ever recognise as truncated.
RFC 1035 §4.1.3 makes RDLENGTH the authority on how much RDATA there is; reading
past what it delivered and filling the difference is the same family as findings
2, 3 and 4, from the other direction.

**And it made the check that should have caught it unreachable.** SSHFP
validates the pair:

```csharp
if (FingerprintType == SSHFP_FingerprintType.SHA1 && Fingerprint.Length != 20)
    throw new ArgumentException(...);
```

That can never fire, because `Fingerprint.Length` is whatever the caller asked
for. The mutation sweep reported both of SSHFP's length checks as survivors —
no test could kill them — and the reason was not a gap in the tests. It was that
no input existed which could reach them. A guard satisfied by its own padding is
a guard in name only, and this is what that looks like from the outside.

**The second fault in the same line.** `Stream.Read` is permitted to return
fewer octets than asked for even when more are coming, which is what the
CA2022 analyser warns about. On a network stream a record can therefore be
corrupted *and* the stream left in the middle of it — the same shape as finding
53, one layer further in.

**The fix reads in a loop and returns what arrived.**

```csharp
while (total < buffer.Length)
{
    var read = DNSStream.Read(buffer, total, buffer.Length - total);
    if (read == 0) break;
    total += read;
}

return total == buffer.Length ? buffer : buffer[..total];
```

Returning the short array rather than throwing is the conservative half, and it
is deliberate: throwing would cost every record behind this one, which is
finding 21. Handing back what actually arrived lets each type decide — those
with a fixed field width now refuse the record, those that guard on a minimum
length degrade the way they were written to.

Severity is **High**. It fabricates record content out of nothing, silently, in
the one helper that twenty-six record types share; and it disabled at least one
validation that was written correctly and could never run.

Found by the mutation sweep, though not in the way the sweep intended: the two
SSHFP checks were on the survivor list, a test was written to kill them, and the
test failed because the record it expected to be refused was accepted instead.
Pinned by `RecordBranchTests`, and by seventeen mutations of which the first is
this padding restored.

---

## 55 — A signature said which type it covered, in a spelling nothing else reads

RFC 4034 §3.2 is one sentence and leaves nothing open:

> The Type Covered field is represented as an RR type mnemonic. When the
> mnemonic is not known, the TYPE representation as described in [RFC3597],
> Section 5, MUST be used.

RRSIG wrote the field like this:

```csharp
return $"{TypeCovered} {Algorithm} {Labels} {OriginalTTL} ...";
```

`TypeCovered` is an enum. For a value with a name, `ToString()` gives the
mnemonic. For a value without one it gives the number — so an RRSIG over a type
this build has no name for came out as

```
probe.example. 3600 IN RRSIG 65280 8 2 3600 20301231235959 20200101000000 12345 example. AQID
```

where every other implementation writes `TYPE65280`. A zone file Hermod
produced was one `named-checkzone` would refuse, and the field it refuses is the
one that says what the signature is for.

**The rule was already in the file.** `ADNSResourceRecord.TypeName` is exactly
RFC 3597 §5 — mnemonic, else `TYPE` and the decimal — and the record header two
lines above used it, and the type bit map used it. The Type Covered field did
not.

**Why nothing noticed.** The reader is lenient in precisely the shape the writer
was wrong: `TryParseTypeCovered` accepts a bare decimal as its last resort. So
the record round-tripped through Hermod perfectly, over a line no other reader
would take. That is the same trap as finding 54 — a check its own surroundings
satisfy — and it is what a round trip cannot see by construction: both halves
have to be wrong the same way for the trip to close, and then it closes.

**SIG had the same fault and its mirror image.** RFC 2535 §7.2 gives SIG the
presentation format RRSIG later inherited, and SIG's parser knew mnemonics and
the single word `TYPE0`:

```csharp
if (!Enum.TryParse<DNSResourceRecordTypes>(parts[0], true, out var typeCovered) &&
    !(parts[0] == "0" || parts[0].Equals("TYPE0", StringComparison.OrdinalIgnoreCase)))
    return null;
```

`TYPE0` is one of the RFC 3597 §5 spellings. Every other one — `TYPE65280`,
`TYPE1`, `type1` — was refused outright: a SIG over an unknown type could not be
read at all. So the two types disagreed with each other *and* with the RFC, in
opposite directions, which is what two copies of one rule do.

**The fix is one writer and one reader.** Both now write `TypeName(TypeCovered)`,
and SIG parses through the reader RRSIG already had, which knows both spellings
and both cases. SIG(0)'s `TYPE0` falls out of the general rule — type 0 has no
mnemonic — rather than out of a case of its own.

Severity is **Medium**. It corrupts no data and drops no record; what it does is
write a zone file that a conformant reader rejects, in the field that identifies
what a signature protects. For SIG the reading half is worse: a record it could
not parse was a record it returned as nothing.

Found while closing the branch gaps from the mutation sweep, and by the sweep in
a roundabout way: `TryParseTypeCovered`'s bare-decimal branch was on the survivor
list, which is how the leniency came to be read closely enough to ask what it
was there for. Pinned by `TypeMnemonicTests`.

---

## 56 — A backslash in a zone file arrived as a backslash

RFC 1035 §5.1 gives a master file two escape forms and says what each one means:

> `\X` where X is any character other than a digit (0-9), is used to quote that
> character so that its special meaning does not apply. For example, "\\." can be
> used to place a dot character in a label.

> `\DDD` where each D is a digit is the octet corresponding to the decimal
> number described by DDD. The resulting octet is assumed to be text and is not
> checked for special meaning.

Both are syntax. Neither survives into the data. A TXT record written

```
probe.example. 3600 IN TXT "say \"hi\" now"
```

carries twelve octets: `say "hi" now`. Hermod read fourteen — `say \"hi\" now`,
with both backslashes — and `"a\098c"` came back as the six characters `a\098c`
where the zone says three: `abc`.

**The reader that knew this was not the one being called.** TXT has a
quoted-string reader which handles `\X` correctly, and it was reached like this:

```csharp
if (TryParseQuotedStrings(Data, out var quotedStrings) && quotedStrings.Count > 1)
    return new TXT(Name, DNSQueryClasses.IN, TimeToLive, quotedStrings);

return new TXT(Name, DNSQueryClasses.IN, TimeToLive, Data.Trim('"'));
```

Two or more character-strings went to the reader. **One** went to
`Data.Trim('"')` — the quotes taken off the ends and everything between them
kept as it lay. And one is the common case: an SPF policy, a DKIM key, a DMARC
record and a DNS-SD key/value set are each a single quoted string. The path that
knew the rule was the path almost nothing took.

`\DDD` was not implemented at all, in either path.

**What that costs.** The octets go on the wire. A DKIM public key quoted in a
zone file arrives with backslashes in it and verifies against nothing; an SPF
record containing `\;` carries a character the policy does not have. RFC 6763
§6.4 reads DNS-SD key/value pairs out of the same strings, so a value containing
an escaped `=` is split in the wrong place. And because Hermod's *writer*
escapes on the way out, its own round trip closed: it read `\"` as two
characters and wrote them back as `\\\"`, which reads back as the same two. Self
-consistent, and not what the zone said.

**The fix uses the escape-aware reader whenever the text is quoted**, not only
when there are two strings, and that reader now implements both forms — three
digits taken as one octet, anything else as the character it quotes. Unquoted
text is left alone: RFC 1035 §5.1 makes an unquoted character-string one that
cannot contain a blank, so there is nothing to unescape and nothing to split.

One limit is worth stating rather than hiding: this type stores text, so a
`\DDD` above 127 becomes a code point and is written back as two UTF-8 octets
rather than the one the zone named. That is the representation's bound, not this
fix's — and it is now the only case of it left.

Finding 148 removed that bound: an octet that is no UTF-8 has a character of its own in the text.

Severity is **High**. It changes record content, silently, on the most widely
deployed record type there is, for every zone file that uses an escape.

Found while closing the branch gaps from the mutation sweep: the lexer's escape
flag was on the survivor list, and a test written to ask what it did showed the
escapes still sitting in the record. Pinned by `ZoneFileLexerTests`.

---

## 57 — A wildcard name was measured two octets short

RFC 1035 §2.3.4 sets the limit in one line:

> names           255 octets or less

Octets, and §3.1 says which ones:

> Each label is represented as a one octet length field followed by that number
> of octets. Since every domain name ends with the null label of the root, a
> domain name is terminated by a length byte of zero.

So a name's length is each label plus a length octet for it, plus one for the
root — not the characters of the text it happened to be written as.

`DomainName.TryParse` measured the text. It did so in two places, and neither of
them was the wire form:

```csharp
if (Text.Length > 255)
```

and, in the syntax regex a few lines further down,

```
^(?=.{1,254}$)
```

For a name written out to the root those two counts differ by exactly one. Each
label's separating dot stands in for that label's length octet; the octet the
text has no character for is the root's zero. So the regex's 254 is the right
number and the explicit check is one too loose — and harmless, because the regex
is the stricter of the two and refuses first.

**Except that the regex is not shown the whole name.** An RFC 4592 wildcard is
validated with its asterisk taken off, so the hostname syntax below it does not
have to be written a third time:

```csharp
if (AllowWildcardLabel && textToValidate.StartsWith("*."))
    textToValidate = textToValidate[2..];
```

Which means that for exactly the names `TryParseLenient` exists to accept, the
stricter check counts two octets too few, and the only check still looking at the
whole text is the one that is one too many. Three octets of slack, of which one
crosses the limit:

```
*.aaa…(63).bbb…(63).ccc…(63).ddd…(60).
```

255 characters, which the explicit check waves through; 253 once the asterisk is
gone, which the regex waves through; **256 octets on the wire**. Hermod accepted
it as a name.

**The same library already had the rule right.** `DNSServiceName` counts the wire
form and nothing else:

```csharp
var wireLength = 1;
foreach (var label in Labels)
{
    ...
    wireLength += 1 + labelLength;
}

if (wireLength > 255)
```

Two types, one sentence of one RFC, two answers. That asymmetry is what makes
this a defect rather than a reading: the same text was a name to one of Hermod's
parsers and not a name to the other, and a caller's choice between them decided
which.

**What it costs.** A name over §2.3.4's limit cannot be carried in a DNS message,
and this one is produced rather than read — `Serialize` writes its 256 octets out
without complaint, because the length was the parser's to enforce and the parser
let it in. A peer that enforces the limit answers FORMERR. The reach is narrow:
the lenient parser, a wildcard owner name, and a length of exactly 256. Severity
is **Low** — it manufactures a name one octet too long; it does not misread one
that was right.

**The fix measures the wire form** at the check that sees the whole name, and
says why next to it — including why the regex's own lookahead cannot be leaned on
for the wildcard case. The error message changed with it: it said "255
characters" and meant octets.

Found by the mutation sweep of the core block. The length comparison was one of
the ninety-one open gaps, and the test written to pin it — a name of exactly 255
octets accepted, one of 256 refused — asked the same question of a wildcard as a
matter of course. Pinned by `NameSyntaxAndLimitTests`.

---

---

## 58 — A BADTIME refusal carried neither a signature nor the time

RFC 8945 §5.2.3 gives a server two obligations in one breath. The first:

> A response indicating a BADTIME error MUST be signed by the same key as the
> request.

and the second, in the same section: the Other Data field carries the server's
current time as an unsigned 48-bit integer, with Other Len set to 6.

Both exist for one purpose. A sender whose clock has drifted cannot tell a wrong
clock from a wrong key, and cannot correct either without being told which. The
*signed* BADTIME says "your message authenticated; only your clock is off", and
the time in Other Data is the value needed to try again.

§5.3.2 draws the opposite line for the other failures:

> When a server detects an error relating to the key or MAC in the incoming
> request, the server SHOULD send back an unsigned error message (MAC Size == 0
> and empty MAC). It MUST NOT send back a signed error message.

So the two kinds of refusal are required to differ. Hermod's differ only in the
error code: `TSIGSigner.BuildErrorResponse` builds every one of them the same
way.

```csharp
var record = BuildTSIGRecord(errorKey,
                             tsig.TimeSigned,
                             tsig.Fudge,
                             MAC:         [],
                             OriginalID:  tsig.OriginalID,
                             Error:       Error,
                             OtherData:   []);
```

`MAC: []` and `OtherData: []` are unconditional. The key the caller takes care to
supply —

```csharp
ErrorResponse = TSIGSigner.BuildErrorResponse(
                    Buffer,
                    result.Error,
                    result.Error == TSIGSigner.BADTIME ? key : null
                );
```

— reaches only as far as `errorKey`, which gives the record its owner name and
algorithm. It never signs anything. And when it is null, the fallback builds an
equivalent key out of the request's own TSIG, so both branches of that
conditional emit identical bytes.

**That is how this was found.** A mutation turning the `==` into `!=` survived
the entire suite, which is exactly what a value that reaches nothing observable
must do. The line looked like a careful distinction and was a comment.

Two consequences, and the second is the worse one.

A client with a skewed clock is told BADTIME and is not told the time, so the
resynchronisation §5.2.3 describes cannot happen — the sender has no way to
learn the offset and will fail the same way on every retry.

And because the refusal is unsigned, anyone who can send a packet can forge it.
An off-path attacker who knows or guesses that an exchange is in flight can
answer BADTIME and have it abandoned, without holding the key. Refusing a signed
exchange on the say-so of an unauthenticated packet is the class of attack TSIG
exists to close.

**Repro**: `TsigServerTests.A_Badtime_Refusal_Is_Signed_And_A_Badsig_One_Is_Not`
— the same test asserts the other half, that BADSIG stays unsigned, which Hermod
already does correctly.

**The fix uses the key it was already handed.** For BADTIME `BuildErrorResponse`
writes the server's current time into Other Data as six octets — Other Len follows
from the length — and computes the MAC with the machinery `Sign` already had: the
request's own MAC folded in per §4.3.1, over the reply while ARCOUNT still excludes
the TSIG record, with the client's Time Signed and the client's Fudge. Every other
error keeps its empty MAC, which §5.3.2 requires. A BADTIME with no key to sign with
falls back to the unsigned form rather than claiming a signature it does not have.

The test grew with the fix, because the assertion that was there would have passed
on a forgery. `MacSize > 0` says only that octets are present, and a signature over
the wrong bytes or with the wrong key leaves the sender exactly where an unsigned
refusal does. So the MAC is now recomputed in the test from §4.3's digest input,
assembled from the specification, and the Other Data is compared against this
process's own clock — which is what makes the skew measurable rather than a
placeholder of the right length.

---

## 59 — A name went undefended for the one second after it was announced

RFC 6762 §6 rate-limits multicast, and writes its exception into the middle of
the sentence:

> To protect the network against excessive packet flooding due to software bugs
> or malicious attack, a Multicast DNS responder MUST NOT (except in the one
> special case of answering probe queries) multicast a record on a given
> interface until at least one second has elapsed since the last time that
> record was multicast on that particular interface.

§8.1 says why the parenthesis is there. It is not an afterthought; the whole
probing design is built around it:

> Because of the mDNS multicast rate-limiting rules, the probes SHOULD be sent
> as "QU" questions with the unicast-response bit set, to allow a defending host
> to respond immediately via unicast, instead of potentially having to wait
> before replying via multicast.

and

> it is important that when a device receives a probe query for a name that it
> is currently using, it SHOULD generate its response to defend that name
> immediately and send it as quickly as possible.

So there are two ways a defence escapes the one-second wait: the prober sets QU
and gets a unicast answer, or the prober does not and the responder multicasts
anyway under the exemption. Hermod has the first and not the second.

`SendResponseAsync` applies the limit to every response that is not unicast:

```csharp
if (!Unicast)
{

    var now = TimeProvider.GetUtcNow();

    lock (stateLock)
    {

        answers = [.. answers.Where(record => !lastMulticast.TryGetValue(record.RecordKey(), out var last) ||
                                              now - last >= Options.MinRecordMulticastInterval)];

        if (answers.Count == 0)
            return;
```

Whether the query was a probe is known one frame up — `HandleQueryAsync` tests
exactly that before anything else:

```csharp
if (Query.Authorities.Count > 0)
    await HandleProbeAsync(Query, Datagram, CancellationToken).ConfigureAwait(false);
```

and does not pass it on. `SendResponseAsync` has no way to apply an exemption it
is never told about, so the filter empties the answer list and the early `return`
makes the responder silent rather than late.

The window is not hypothetical, and it is not small. `AnnounceAsync` stamps every
record it sends:

```csharp
foreach (var record in Records)
    lastMulticast[record.RecordKey()] = now;
```

Publishing announces, so a freshly published name is unanswerable by multicast
for the next second — and the second after a host announces itself is precisely
when a neighbour that just woke on the same link is probing.

**Why the existing tests do not see it.** Hermod's own prober always sets the
unicast bit:

```csharp
new MulticastDNSQuestion(name, DNSResourceRecordTypes.Any, UnicastResponseRequested: true)
```

which takes the `!Unicast` branch out of the path. Hermod against Hermod never
reaches the case. §8.1 makes QU a SHOULD, so a conforming implementation on the
other side of the link is free to omit it, and then this is the path.

**That is how this was found.** Not from a surviving mutant — the block has never
been measured. From reading §6 with the parenthesis taken seriously, asking what
in the code implements it, and finding that the answer was nothing.

The consequence is the failure mode probing exists to prevent: the prober sees no
conflicting response, concludes the name is free, and takes a name that is in
use. Both hosts then answer for it. Being stricter than a MUST NOT permits is
what causes it, which is why the exception was written into the rule rather than
left to judgement.

**Repro**:
`MulticastResponderConformanceTests.A_Probe_Without_The_Unicast_Bit_Is_Still_Defended`.
Its control, `A_Probe_With_The_Unicast_Bit_Is_Defended_By_Unicast`, passes — the
defence works; only the exemption is missing.

**The fix hands down what `HandleQueryAsync` already knew.** Whether the query
carried authorities is now a named local, used twice — for the tie-break it was
already used for, and by `SendResponseAsync`, which skips the `lastMulticast` filter
for those responses exactly as §6 words it. The stamping stays on both paths, so an
ordinary answer for the same record is rate-limited afterwards as before: the
exemption is for the defence, not for the record.

---

## 60 — A synthesized answer reported recursion that was never asked for

Three places in `DNSClient` return a `DNSInfo` without any server having
answered: when no DNS servers are configured, when a cached NSEC already proves
the name absent (RFC 8198), and when every server query threw. Each builds the
object by hand, and each writes the same literal:

```csharp
QueryId:                0,
IsAuthoritativeAnswer:  false,
IsTruncated:            false,
RecursionDesired:       true,
RecursionAvailable:     false,
```

Five of those six are right, and two of them are right for a reason RFC 1035
§4.1.1 states. AA "specifies that the responding name server is an authority for
the domain name in question section"; RA "denotes whether recursive query
support is available in the name server". No name server responded, so there is
nothing to be an authority and nothing to offer recursion, and `false` is the
only honest value for either.

The sixth is a literal where a variable belongs. §4.1.1 on RD: "this bit may be
set in a query and is copied into the response." Hermod's own field is named
`RecursionRequested`, which says the same thing in different words — it records
what the caller asked for. The caller's value is a parameter of the very method
these sites sit in:

```csharp
public async Task<DNSInfo> Query(DNSServiceName                       DNSServiceName,
                                 IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                 TimeSpan?                            Timeout             = null,
                                 Boolean?                             RecursionDesired    = true,
```

and forty lines further down the same method uses it properly, for the query
that does go out:

```csharp
this.RecursionDesired ?? RecursionDesired ?? true,
```

So a caller that asks with recursion switched off and gets one of these three
answers is told that recursion was requested. The client is misreporting its own
input, about the one thing in the whole exchange it knows for certain.

**That is how this was found.** Not from a failure — nothing fails. The three
sites carry eighteen mutants between them, one per field, and the sweep reported
every one of them as surviving. Eighteen values that no test reads is the same
observation as "nobody has ever looked at what these answers say", and looking
is what turned one of the eighteen up.

The consequence is small and entirely in the caller's hands: nothing about
resolution changes, and no packet is different. What changes is what a caller
reconstructing the exchange is told — a log line, a diagnostic, a test that
asserts the resolver did what it was told. Recorded as Low for that reason, and
recorded at all because a field named after a request that does not reflect the
request is wrong in the plainest possible way, and because it cost a literal to
write and costs a parameter name to fix.

**It is not three sites but five.** `DNSUDPClient` has two of its own — an empty
query name, and a socket whose address family the host refuses — and they do the
same thing with the same field. One writes `RecursionDesired: true`, the other
writes `RecursionDesired: false`, so the two synthesized answers of a single file
disagree with each other about what the caller asked for. Neither consults the
parameter either. That the literals differ at all is the clearest sign available
that no value was ever chosen: one of them is wrong for every call, and there is
no call for which both are right.

The five other fields at the UDP sites are closed by
`UdpDatagramAcceptanceTests`, which asserts them and leaves this one alone
precisely because asserting it would be asserting the defect.

**Repro**:
`SynthesizedAnswerTests.A_Synthesized_Answer_Reports_The_Recursion_That_Was_Asked_For`
— the same fixture's other two tests assert the five fields that are right, at
the two sites in `DNSClient` a black-box test can reach.

**The fix resolves the value once per call** and shares it between the answers
these methods build and the query that goes out, so the two cannot disagree about
what was requested. All five sites take it; none holds a literal. Nothing on the
wire changes.

`UdpDatagramAcceptanceTests` had asserted the five fields at the UDP site and left
this one alone, "precisely because asserting it would be asserting the defect". It
asserts it now, both ways round, which is what makes the line a measurement rather
than a constant.

**Correction.** This entry said two of the five could not be reached from here at
all — one needing every server query to throw rather than time out, the other the
host to refuse the socket's address family. The first of those is reachable, and
the way in was in `DNSServerConfig`'s own doc comment all along: a server may be
named without an address, "what a DNS-over-HTTPS or DNS-over-TLS endpoint is before
its socket connects", and `AddressOf` raises for one rather than returning null. A
client configured with such a server reaches the site on its first query, which is
how the five other fields there came to be asserted. What had been tried until then
was a refused port and a silent one, and both of those return a `DNSInfo` instead of
raising — so "cannot be reached" was a report on two attempts rather than on the
code.

---

## 61 — Two aliases pointing at each other were chased for as long as the peer answered

RFC 1034 §5.2.2 asks for the opposite in one sentence: "Alias loops and aliases
which point to non-existent names should be caught and an error condition passed
back to the client." RFC 1035 §7.1 says why it is not merely tidiness — "The
amount of work which a resolver will do in response to a client request must be
limited to guard against errors in the database, such as circular CNAME
references, and operational problems" — and names this exact database error as
the reason the limit has to exist.

`DNSClient` has both of the mechanisms that would do it. A set of names already
visited:

```csharp
var visited = new HashSet<String>(StringComparer.OrdinalIgnoreCase) {
                  currentName
              };
…
if (cnameTarget is null || !visited.Add(cnameTarget))
    break;   // No CNAME/DNAME or loop detected
```

and a hop counter with a limit of eight:

```csharp
for (var hop = 0; hop < MaxCNAMEFollows; hop++)
```

Neither bounds the chase, for the same reason: the next hop is not taken by the
loop, it is taken by calling `Query` again.

```csharp
var followUpResponse = await Query(
                                 DNSServiceName.Parse(cnameTarget),
                                 resourceRecordTypes,
                                 …
```

That call is a whole query, cache lookup and server race included, and it does
its own chasing. So `visited` is created afresh at every hop and never holds more
than two names, and `hop` is the counter of one call's own loop rather than of the
descent — each call takes one hop and hands the rest to the next. `a` aliased to
itself is still caught, because that is the one loop a two-name memory can see.
`a` to `b` to `a` is not.

**What it costs.** Every hop is a datagram to the configured server, and the
descent ends when the peer stops answering rather than when the resolver decides
it has done enough. A zone with a cycle in it therefore turns one question into
as many queries as the server is willing to answer, and the caller's `Query` does
not return while that goes on. The cache does not help: the cycle's answers are
cached under their own names, but a cached CNAME does not satisfy a query for A,
so every hop goes to the network anyway. A misconfiguration reaches this state by
accident; a hostile zone reaches it on purpose, and the client it is aimed at is
the one that pays.

**How it was found.** `MaxCNAMEFollows` came up as a mutation: `hop <
MaxCNAMEFollows` against `hop <=`, surviving, and the question was which chain
would make the eighth hop differ from the ninth. The answer is that no chain
does, because the loop never gets that far — and the reason it never gets that
far is this. The mutant is unreachable and the line it is on is the evidence for
the defect.

**Repro**: `CnameChaseAndRetryTests.An_Alias_Loop_Is_Caught_Rather_Than_Chased`.
Two names alias each other; the scripted peer answers twelve questions and then
falls silent so that a client which keeps chasing ends the test rather than hanging
it. The count of questions asked is the measurement, and before the fix it was
**fourteen** — the twelve the peer was willing to answer, plus the two that met
silence. The descent ended because the peer stopped, which is the finding stated as
a number: nothing in the resolver decided it had done enough. It is two now.

**The fix carries both into the recursion.** The public `Query` became a forwarder
that starts a chain; the body moved to a private overload that takes the chain's
state — the names already asked about, and how much of the budget is left — and the
chase passes both to the next hop. `MaxCNAMEFollows` now means what its name says,
counted across the descent rather than within one call, which is the counter RFC
1035 §7.1 describes. A two-name cycle costs two queries instead of as many as the
peer will answer.

What the chase returns when it stops is unchanged: the merged response built from
the chain so far. Only the stopping is fixed.

**And the mutant is reachable again.** `DNSClient.cs:917` was recorded equivalent
because no chain could make the counter bind. That reason is gone with the defect,
which is the shape worth noticing: an unreachable mutant was the evidence, and
fixing what made it unreachable is what turns it back into a test.

---

## 62 — A client that could not ask anybody answered as an authority that said no

Three places in `DNSClient` return a `DNSInfo` nobody sent, and all three write
the same response code:

```csharp
ResponseCode:           DNSResponseCodes.NameError,
…
IsValid:                true,
```

For one of the three that is correct: a cached NSEC, validated, proves the name
absent, and RFC 8198 exists so that the proof may be used instead of a question.
The other two are a client saying it could not ask.

RFC 1035 §4.1.1 defines the code it uses for that:

> Name Error - Meaningful only for responses from an authoritative name server,
> this code signifies that the domain name referenced in the query does not exist.

Both halves fail here. No name server responded at all — the same object says so,
with AA clear — and the domain name's existence was never established either way.
The code next door is the one for exactly this situation: "Server failure - The
name server was unable to process this query due to a problem with the name
server."

Hermod agrees with itself about this everywhere else. `DNSInfo.Invalid`, which the
same file reaches for when a response may not be used, is built as
`DNSResponseCodes.ServerFailure` with `IsValid` false; `DNSInfo.Failed` and
`DNSInfo.TimedOut` exist beside it. A transport that cannot connect, or that runs
out of time, returns one of those. Only the two synthesis sites in `DNSClient`
answer a failure with a denial.

**What it costs.** `IsValid: true` is the field the transports test to decide
whether to keep waiting — `if (!response.IsValid)` appears in the UDP, TCP and
TLS clients and four times in `DNSSECValidator` — so an answer marked valid is an
answer the rest of the library stops questioning. Together with `NameError` it
tells a caller two things that are both wrong in the same direction: the name does
not exist, and you may rely on that. A caller doing negative caching of its own
caches the nonexistence of a name it was never able to look up. Hermod's own
cache would: `DNSCache` keeps `NameError` entries as negative entries, and only
the fact that these two sites never reach `AddToCache` keeps it out of the cache
today.

**Reached how.** The site behind "every server query threw" was described in
finding 60 as unreachable from a black-box test, because a transport that refuses
or times out returns a `DNSInfo` rather than raising. There is a way in:
`DNSServerConfig` may name a server without an address —

> This is what a DNS-over-HTTPS or DNS-over-TLS endpoint is before its socket
> connects, and what it stays if the connection never succeeds.

— and `AddressOf` raises for one of those rather than returning null. A client
configured with such a server reaches the third synthesis site on the first
query, which is how the five other fields at that site came to be asserted.

**Recorded without a red test, on purpose.** Three assertions in
`SynthesizedAnswerTests` pinned the present behaviour, deliberately and with their
reasons written down: the name error at the server-less site, and `IsValid: true` in
the shape shared by all three. Whether a resolver API's result type should carry
SERVFAIL for "I could not ask" or a denial with a flag beside it is a decision about
Hermod's vocabulary rather than about the wire, and flipping those three assertions
was part of making that decision rather than part of reporting it. Low, for the same
reason finding 60 is low: no packet changes, and what changes is what a caller is
told about an exchange that did not happen.

**It was four sites, not two.** Looked at across the whole client folder before
anything was changed, Hermod already disagreed with itself. `DNSHTTPSClient` answers
a failure with `ServerFailure` and `IsValid: false`, and is the model.
`DNSUDPClient`'s refused-socket site had the code right and `IsValid` wrong. Three
sites answered a failure with a denial: the two named above and `DNSUDPClient`'s
empty-name site, which is the same defect one file over — the same way finding 60
turned out to be five sites rather than three.

**The fix is `ServerFailure` with `IsValid: false`** at every site that could not
ask, and nothing at all at the NSEC site, which proved absence and is entitled to
deny. The shared test helper is now told which of the two kinds of non-answer it is
looking at, and owns the response code as well, so the two fields cannot drift apart
— they are the same statement made twice.

---

## 63 — A `DNSClient` could not be told to stop asking for recursion

RFC 1035 §4.1.1 on RD: "this bit may be set in a query and is copied into the
response." Which of two kinds of resolver is asking is the whole content of the
bit. A stub sets it, because it has no delegation chain to walk and needs the
server to walk it. Something walking the chain itself — the algorithm of RFC 1034
§5.3.3, a resolver following referrals from the root downwards — must leave it
clear, or a recursive server will answer out of its own cache instead of
referring it to the next zone.

`DNSClient` offers three ways to say so, and none of them reaches the wire.

```csharp
public Boolean?  RecursionDesired  { get; set; }          // client-wide
…
public async Task<DNSInfo> Query(…,
                                 Boolean?  RecursionDesired = true,   // per query
                                 …)
…
var dnsQuery = DNSPacket.Query(
                   DNSServiceName,
                   UDPPayloadSize,
                   this.RecursionDesired ?? RecursionDesired ?? true,  // resolved here
```

That value is carried to `QueryDNSServerAsync` and handed on:

```csharp
response = await transportClient.Query(
                     DNSQuery.Questions.First().DomainName,
                     DNSQuery.Questions.Select(q => q.QueryType),
                     Timeout,
                     DNSQuery.RecursionDesired,
```

and the transport client resolves the same question a second time, from its own
field:

```csharp
// DNSUDPClient, and the same three lines in DNSTCPClient, DNSTLSClient, DNSHTTPSClient
this.RecursionDesired  = RecursionDesired ?? true;      // in the constructor
…
this.RecursionDesired ?? RecursionDesired ?? true,      // when the query is built
```

`GetOrCreateTransportClient` builds those clients without a `RecursionDesired`
argument, so the constructor's `?? true` makes the field non-null on every one of
them, and a non-null field takes precedence over the value that was passed. The
argument is therefore dead on arrival, on every transport. RD is 1 on every query
a `DNSClient` sends, whatever the caller asked for.

**Measured, in both directions.** A default client asks for recursion, which is
right. A client whose `RecursionDesired` is set to `false` asks for it anyway, and
so does one told `RecursionDesired: false` on the call itself.

**How it was found.** Not by a failing test — by a test that passed and should not
have. `Recursion_Unmentioned_Everywhere_Is_Still_Asked_For` asserted that RD
reaches the wire when all three defaults are left to speak, and it was green. The
three mutants underneath it — the two parameter defaults and the `?? true` behind
them — were then re-measured against it and all three survived. A test that cannot
be killed is not evidence, and the only reading that fits a green test with three
live mutants under it is that the value it was watching never arrives anywhere. So
the test has been withdrawn rather than kept: it asserted a true fact for a reason
that had nothing to do with the code it appeared to be about.

**What it costs.** Nothing for a stub, which is what `DNSClient` is used as
everywhere in this repository, and that is why it has gone unnoticed. It costs
everything for the one use the setting exists for: an iterative resolver built on
this class silently becomes a recursive one, asking a caching server to do the walk
it meant to do itself, and getting that server's cached view instead of the
authoritative chain. The setting is public, documented — "Whether to set the
Recursion Desired flag in the DNS query" — and inert.

**Repro**:
`ClientDefaultsTests.A_Client_Told_Not_To_Ask_For_Recursion_Does_Not_Ask`, red on
purpose. Three queries: one default and two told not to. The first assertion is the
control and passes.

**The fix needed both halves.** The resolution order became
`RecursionDesired ?? this.RecursionDesired ?? true`, which is what every doc comment
in the family already described — "If not specified, the client's default
RecursionDesired setting will be used" — and the parameter's own default became
`null` across all sixty-four declarations. Swapping the order alone fixes nothing:
with the default at `true` the argument is never absent and the field is never
consulted. No existing caller changes behaviour, because one that omits the argument
used to get `true` and now gets the field, which is `true` unless somebody set it.

**A second test had been passing for the wrong reason.**
`FramedTransportQueryTests.The_Recursion_Bit_Says_What_The_Client_Was_Built_With`
went red on the fix, correctly: its helper specified the call value while the test
asserted the constructor's, and only the wrong precedence made the two agree. The
helper now says nothing at the call, which is what the test was asking. Two green
tests turned out to rest on this one defect, and neither was found by failing.

**It is the same shape as the equivalences it explains.** Three of
`DNSClient.cs`'s rows — 466, 495 and 695 — are recorded as equivalent, and this is
the reason: the value they decide is discarded downstream, so no test can tell the
readings apart. When this is fixed those three become reachable, and the test above
turns green and starts closing them.

---

## 64 — A cached RRset lost its signature when another signed RRset arrived for the same name

RFC 4035 §4.5 on what a security-aware resolver keeps:

> A security-aware resolver SHOULD cache each response as a single atomic entry
> containing the entire answer, including the named RRset and any associated
> DNSSEC RRs.

The signature is part of the answer. An RRset served from the cache without it is,
to a validator, an RRset that was never signed.

`DNSCache` is keyed by owner name alone, and a second response for a name is merged
into what the cache already holds for it, type by type:

```csharp
var newAnswerTypes = DNSInformation.Answers.
                         Select(rr => rr.Type).
                         ToHashSet();

var mergedAnswers  = existingEntry.DNSInfo.Answers.
                         Where (rr => !newAnswerTypes.Contains(rr.Type)).
                         Concat(DNSInformation.Answers).
```

An RRSIG's type is RRSIG, whatever it covers. So of two signed RRsets at one name,
only the one that arrived last keeps a signature: its RRSIG makes "RRSIG" one of the
new types, and every older RRSIG at the name is dropped to make room for it.

**Where two signed RRsets share a name.** At every zone apex a validator asks for,
on every chain walk: the zone's DNSKEY RRset, signed by the zone, and the DS RRset
the parent serves under the same name. `WalkChainOfTrust` fetches the DS of a zone
and then the DNSKEY of its parent, so after one walk the cache holds, for `de.`, the
DNSKEY RRset (from the step out of `sys4.de.`) and the DS RRset with its signature
(from the step out of `de.`) — and no signature over the DNSKEY RRset. The next walk
through `de.` reads the cached DNSKEY RRset, finds nothing covering it, and takes
the branch pinned by
`ChainWalkTests.A_Parent_That_Does_Not_Sign_Its_DNSKEY_RRset_Is_Insecure`.

**How it was found.** Not by this suite: by a live probe of the DANE resolver the
SMTP suite builds on Hermod (SMTPConformanceTests, FINDINGS.md § DANE, N-1), against
1.1.1.1 on 2026-10-04 with `DnssecOK` and `WithRootTrustAnchor`. The TLSA RRset of
`_25._tcp.mail.sys4.de` validated **Secure** with `UseQueryCache: false` and
**Insecure** with the default cache, as soon as anything else under `sys4.de` had
been validated first; `mx01.posteo.de` behaved the same.

**What it costs.** For DANE an Insecure TLSA RRset is not an error but an
instruction. RFC 7672 §2.2: for an "insecure" TLSA RRset "a connection to the MTA
SHOULD be made using (pre-DANE) opportunistic TLS; this includes using cleartext
delivery when the remote SMTP server does not appear to support TLS." A domain that
published TLSA records to prevent exactly that downgrade gets it anyway — not from
an attacker but from the resolver's own cache, and only from the second delivery
on.

**Repro**:
`SignatureCachingTests.A_Cached_RRset_Keeps_Its_Signature_When_Another_Signed_RRset_Arrives_For_The_Same_Name`,
red until the fix. A scripted server answers DNSKEY and DS for `example.`, each with
its RRSIG; the client asks DNSKEY, DS, DNSKEY. Three controls pass — both RRsets
arrived signed, and the third question never reached the server. The last DNSKEY
answer, served from the cache, carried no RRSIG.

**The fix**: file an RRSIG under the type it covers (RFC 4034 §3.1.1) when
merging, so a signature is replaced together with its RRset and with nothing else.
Merged as [Vanaheimr/Hermod#139](https://github.com/Vanaheimr/Hermod/pull/139)
(`dns/cache-keeps-signatures`), with regression tests in `DNSCache_Tests` that fail
without it.

**What that does not change.** The cache stays keyed by name rather than by the
`<QNAME, QTYPE, QCLASS>` triple §4.5 recommends, so a cached answer still carries
whatever other types are cached at its name. That is untidy rather than wrong — the
validator selects by type — and a change of its own.

---

## 65 — A zone with two key-signing keys was followed through whichever was listed first

The chain walk has to decide which of a zone's keys the DS in the parent (or a
configured anchor) is about. `WalkChainOfTrust` decides by flag:

```csharp
// A KSK has bit 8 (Secure Entry Point) set: Flags & 0x0001 == 1
var ksk = currentDNSKeys.FirstOrDefault(
              key => (key.Flags & 0x0001) == 1 &&
                     key.Algorithm == currentKey.Algorithm
          );
…
var dsVerified = dsRecords.Any(ds => VerifyDS(ksk, ds));
```

The first published key with the SEP bit is "the" key-signing key, and the DS is
checked against that one key. RFC 4034 §2.1.1 rules the flag out for exactly this:

> This flag is only intended to be a hint to zone signing or debugging software as
> to the intended use of this DNSKEY record; validators MUST NOT alter their
> behavior during the signature validation process in any way based on the setting
> of this bit.

RFC 4035 §5.2 says which key the DS has to match: "The Algorithm and Key Tag in the
DS RR match the Algorithm field and the key tag of a DNSKEY RR in the child zone's
apex DNSKEY RRset" — any of them, chosen by tag, algorithm and digest.

A zone publishes two SEP keys for as long as a KSK rollover lasts. Whenever the
standby key is listed first, the DS does not match it and the walk answers
**Bogus** — for every name under the zone, for the length of the rollover.

**Measured, live.** `org.` is in that state today: keys 725 and 26974, both flagged
257, the DNSKEY RRset signed by 26974 and the root's DS naming 26974. `ValidateAsync`
returned Bogus for the A records of `isc.org`, `www.isc.org` and `www.ietf.org`,
while 1.1.1.1 set AD on all three; `.de`, `.nl`, `.cz` and `.com`, one KSK each,
validated Secure. The probe that reported it (SMTPConformanceTests § DANE, N-2)
suspected RSA/SHA-256 or NSEC3 at the TLD — the two things `.org` visibly does
differently. Neither is involved: `.de` signs with RSA/SHA-256 too, and a positive
answer never touches NSEC3.

**Why the suite did not see it.**
`ChainWalkTests.The_Key_Carried_Up_Is_The_One_The_Signature_Names` builds two SEP
keys in one zone and calls the flag lookup "the ordinary way a zone's signing key is
found from its zone-signing one". It stays green because its anchor sits at that
very zone, and the anchor is compared with the key the parent's signature names
before the flag is ever consulted. One zone further down the comparison is with the
DS, and the DS meets only the flag's choice.

**What it costs.** Bogus is the verdict that takes a name off the internet for a
validating client. For DANE it is worse than for a browser: RFC 7672 §2.1.2 makes a
Bogus MX or TLSA lookup a reason to delay delivery, so every domain under `.org`
that publishes DANE records received no mail from a Hermod MTA that did
DANE.

**Repro**:
`ChainWalkTests.A_Zone_With_Two_Key_Signing_Keys_Is_Followed_Through_The_One_Its_DS_Names`,
red until the fix. The fixture zone under a constructed `test.` that lists a standby SEP
key before the active one, under a constructed root that is the anchor. The
`DelegationSignerFor` helper learned to digest the root's empty owner name for it.

**The fix**: check the anchors and the DS against every key of the zone's
DNSKEY RRset, matched by key tag, algorithm and digest, and drop the flag from the
decision. Merged as [Vanaheimr/Hermod#140](https://github.com/Vanaheimr/Hermod/pull/140)
(`dns/ksk-without-sep`), with a regression test that signs three zones for real.

**What that does not change, and should come next.** The walk looks for the RRSIG
over a parent's DNSKEY RRset and reads the key tag it names; it does not verify it.
It does not look at the signature over the signer zone's own DNSKEY RRset at all,
and the DS RRset's signature is not checked either. So the key that signed an
answer is never tied to the key the DS matches — RFC 4035 §5.2's third condition,
"the corresponding private key has signed the child zone's apex DNSKEY RRset, and
the resulting RRSIG RR authenticates the child zone's apex DNSKEY RRset". The
summary of `ChainWalkTests` records the omission as a design decision of the tests;
it is a gap in the validator, and a finding of its own: finding 67.

---

## 66 — A compact denial of existence was read as a server failure

An online signer cannot precompute the NSEC chain of a zone it signs on the fly, so
it answers every denial with an NSEC made up for the query. RFC 9824 §3.1
standardises the form Cloudflare has served for years:

> The Next Domain Name field SHOULD be set to the immediate lexicographic successor
> of the QNAME. This is accomplished by adding a leading label with a single null
> (zero-value) octet.

```
a.example.com. 300 IN NSEC \000.a.example.com. RRSIG NSEC NXNAME
```

The NSEC reader parses that field as a hostname:

```csharp
this.NextDomainName = DNS.DomainName.Parse(
                         DNSTools.ExtractName(Stream)
                     );
```

`\000.mail.ietf.org.` does not match the hostname pattern, `Parse` throws, the
exception leaves the reflection-invoked constructor and takes `ReadResourceRecord`
and the response reader with it, and the transport hands back what it hands back for
any unreadable datagram: `ServerFailure`, `IsValid: false`, no records at all.

RFC 4034 §4.1.1 makes the field a position in the canonical order of the zone, not
a hostname, and RFC 2181 §11 says what a label may be: "any binary string whatever
can be used as the label of any resource record" — and, two sentences on,
"Implementations of the DNS protocols must not place any restrictions on the labels
that can be used." A label of one zero octet is the smallest there is, which is why
RFC 9824 chose it: `\000.qname` is the first name after `qname`.

**Measured, live.** `Query(mail.ietf.org, A)` with `DnssecOK` against 1.1.1.1
returned ServerFailure while `Resolve-DnsName -DnssecOk` showed NOERROR with SOA,
NSEC and two RRSIGs. A name that does not exist at all — `no-such-name.ietf.org`,
type bitmap RRSIG NSEC NXNAME — the same. Every negative answer from every zone
signed this way, which is every zone Cloudflare signs, arrives as a resolver failure
as soon as the client asks for DNSSEC records.

**What it costs.** A DANE client asks for TLSA records at every MX host, and most
hosts publish none: the answer is exactly this kind of NODATA. RFC 7672 §2.1.2: "If
any DNS queries used to locate TLSA records fail (due to "bogus" or "indeterminate"
records, timeouts, malformed replies, SERVFAIL responses, etc.), then the SMTP
client MUST treat that server as unreachable and MUST NOT deliver the message via
that server." Every MX host without TLSA records under a Cloudflare-signed zone was
unreachable to a Hermod MTA that did DANE.

**Repro**: `CompactDenialTests.A_Compact_Denial_Is_A_Negative_Answer_Not_A_Server_Failure`,
red until the fix, in two cases: the NODATA for `mail.ietf.org` and the NXNAME answer
for `no-such-name.ietf.org`, both replayed byte for byte from what 1.1.1.1 sent on
2026-10-04, re-addressed to the query's ID and question. Nothing is validated, so
the expiry of the recorded signatures does not matter.

**The fix**: read the next domain name with a parser that enforces the length
limits and nothing else. Merged as
[Vanaheimr/Hermod#141](https://github.com/Vanaheimr/Hermod/pull/141)
(`dns/compact-denial`) as an internal `DomainName.FromWire`. Its regression tests
also check the other half: the zero octet goes back on the wire as the one-octet
label it was, and ietf.org.'s real signature over the recorded NSEC verifies. With
the fix, both answers above validate Secure as authenticated denials.

**Where else the same parser sits.** CNAME, DNAME, SRV, AFSDB, RP, the RRSIG signer
name, TKEY and TSIG read their RDATA names with the same hostname rules. Most of
those names are hostnames in practice, and widening them is a decision of its own,
so it is recorded here rather than folded into this finding.

That is done with finding 134: every name in RDATA is read and written with any label in it.

---

## 67 — A key published beside the one the DS named signed answers that validated Secure

A DS names one key of the child zone, and a trust anchor names one key of its zone.
Every other key — the zone-signing key that signs the answers above all — is
trusted only because it stands in the zone's apex DNSKEY RRset, and that RRset only
because the named key signed it. RFC 4035 §5.2 lists the three conditions under
which a DS authenticates the child's key set, and two of them are signatures:

> The DS RR has been authenticated using some DNSKEY RR in the parent's apex DNSKEY
> RRset (see Section 5.3).

> The matching DNSKEY RR in the child zone has the Zone Flag bit set, the
> corresponding private key has signed the child zone's apex DNSKEY RRset, and the
> resulting RRSIG RR authenticates the child zone's apex DNSKEY RRset.

The parent's own key set is authenticated the same way, one step further up.
`WalkChainOfTrust` checks the condition between the two signatures — the DS digest
— against every key of the RRset, and none of the signatures:

```csharp
var dsVerified = dsRecords.Any(ds => currentDNSKeys.Any(key => ComputeKeyTag(key) == ds.KeyTag    &&
                                                               key.Algorithm       == ds.Algorithm &&
                                                               VerifyDS(key, ds)));
…
// Find the DNSKEY that signed the parent DNSKEY RRSet
parentSigningKey = parentDnskeys.FirstOrDefault(
                      key => ComputeKeyTag(key) == parentRrsig.KeyTag &&
                             key.Algorithm      == parentRrsig.Algorithm);
```

The RRSIG over the signer zone's own key set is never looked at. The one over the
parent's key set is looked for and its key tag read. The one over the DS RRset is
not looked at either. Anchors are compared with the keys the same way, signer or
not.

**The attack.** An attacker on the path answers the DNSKEY query for a zone with a
zone-signing key of their own beside the zone's genuine key-signing key — which is
public, the zone publishes it — and the question itself with records signed by
their key. The DS names the genuine key, the genuine key is in the set, the answer's
signature verifies under the attacker's key: Secure. No key material of the victim
is needed, and nothing has to be forged above the zone. The same works one step up
(a key slipped into the parent's set signs a DS for a child that is the attacker's
from top to bottom) and at the DS itself (a DS naming the attacker's key, which no
signature was asked to cover). Carried all the way up, nothing above the answer has
to be genuine at all: made-up keys for every zone below the anchor, unsigned DS
records naming them, an RRSIG of zero octets with the right key tag over each key
set. Against the real root even the top needs no forgery — the root's DNSKEY
response is public, signature and all, and is replayed as it is.

**How it was found.** By reading the walk while fixing finding 65, whose entry
named it as the next thing to do — twice over, the same afternoon: the tracker here
and a Hermod pull request that fixed it were written in parallel, and the pull
request was merged first. The live probes behind 64 to 66 could not have seen it:
they validate genuine answers, and a validator that checks too little agrees with
one that checks enough on every genuine answer there is.

**Why the suite did not see it.** For the same reason, and because the suite had
made the omission part of its scaffolding. The summary of `ChainWalkTests` said so
outright — the parent's RRSIG "is never verified by the walk and is not made to
verify here", and "building a signature that verifies would assert nothing the next
DS check does not already assert" — and filled every signature above the fixture
with `0x5A` octets. Below it, the stubs of `ChainValidationTests`,
`DenialOfExistenceTests`, `DenialSignatureTests` and `KeyIdentityTests` answered the
fixture's DNSKEY query with the keys and without the RRSIG BIND had made over them.
They worked because the validator never asked for it, and so they could never have
noticed that it did not. And `A_Parent_That_Does_Not_Sign_Its_DNSKEY_RRset_Is_Insecure`
pinned one face of the gap as a rule: an anchored parent's key set arriving without
its signature was Insecure, "not caught lying". RFC 4035 §4.3 keeps Insecure for "an
RRset for which the resolver knows that it has no chain of signed DNSKEY and DS RRs
from any trusted starting point"; under an anchor the resolver knows the opposite,
and the answer is Bogus — "an RRset for which the resolver believes that it ought to
be able to establish a chain of trust but for which it is unable to do so". Stripping
a signature is the cheapest thing on the path.

**What it costs.** For a browser, a forged address. For a DANE client, a forged
certificate binding. RFC 7672 §2.2: with "a 'secure' TLSA RRset with at least one
usable record", "any connection to the MTA MUST employ TLS encryption and MUST
authenticate the SMTP server" against those records, and §3.1.1 on DANE-EE(3): "The
server MUST be considered authenticated even if none of the names in the certificate
match the client's reference identity for the server." A TLSA RRset signed by a key
the attacker made is a certificate the attacker holds, accepted as the receiving
domain's.

**Repro**:
`KeySetAuthenticationTests.A_Forged_Zone_Signing_Key_Beside_The_Genuine_Key_Signing_Key_Is_Bogus`,
red until the fix, in two cases. The fixture zone's DNSKEY RRset is served as a
zone-signing key generated in the test beside BIND's genuine key-signing key, with
BIND's signature over the genuine set replayed and one by the forged key over the
forged set; the answer is `a.dnssec.test` with an address the zone never published,
signed by the forged key. Once with the zone's own DS as the anchor, once with the
anchor at a root two delegations up and `test.` between them, every RRset above the
fixture signed for real. The genuine zone through the same scaffolding is the
control, Secure in both. The forgery was Secure in both.

Two tests in `ChainWalkTests` carried `KnownIssue` with it, because each asserts the
other half of the same rule one step up and was red for the same reason:
`A_Parent_That_Does_Not_Sign_Its_DNSKEY_RRset_Is_Bogus`, the test above turned the
right way round, and the second assertion of
`The_Anchor_Has_To_Name_The_Key_That_Signed_The_Key_Set`, which anchors on a key the
parent publishes and never signed its key set with.

The tracker breaks the signature over a key set and leaves every DS signed; two
more links got tests of their own with findings 68 to 70, each in an otherwise
genuine chain under an anchored parent, each with that chain signed throughout as
its control. `ChainWalkTests.A_DS_RRset_Nobody_Signed_Is_Not_The_Parents_Word`
serves the fixture's DS without a signature;
`ChainWalkTests.A_Forged_Signature_Over_The_Parents_Key_Set_Is_Bogus` serves the
parent's key set with an RRSIG that names the parent's key and carries 64 octets of
filler — the branch where the walk read the tag and stopped, as distinct from the
missing RRSIG `A_Parent_That_Does_Not_Sign_Its_DNSKEY_RRset_Is_Bogus` covers. Both
were Secure at 8dc9663a.

**The fix**: verify every signature the walk relies on. A zone's DNSKEY RRset is
accepted only if one of its RRSIGs verifies under a key of the set that a usable DS
or, at the top, a trust anchor names — the key with the Zone Key flag, every RRSIG's
validity window checked against the one `Now` the answer was checked against; a DS
RRset only if an RRSIG over it verifies under a key of the parent's DNSKEY RRset, the
parent being that RRSIG's signer and strictly above the child. Merged as
[Vanaheimr/Hermod#148](https://github.com/Vanaheimr/Hermod/pull/148)
(`dns/authenticate-dnskey-and-ds`), with 22 tests in
`DNSSECValidatorChainAuthentication_Tests` on three zones signed for real, 17 of
which fail without it. The same pull request closes three neighbours of this
finding that the tracker does not cover: an RRSIG whose signer is not a zone at or
above the owner (RFC 4035 §5.3.1 — an A record for `www.bank.` signed under a
validly anchored `evil.` was Secure, measured here before the merge), an RRSIG with
nothing to cover beside a forged RRset, and denial proofs read from NSEC records
whose signatures were never checked. Each is a finding of its own: 68, 69 and 70.

The tracker and the two tests beside it were red at 8dc9663a and are green from
12baa4e6 on, where the DNSSEC project passes whole (331 ✅ · 0 ❌ · 4 skips). Live
against 1.1.1.1 with `WithRootTrustAnchor` on 2026-10-04, at the merge, nothing
moves: `isc.org`, `www.isc.org`, `www.ietf.org`, `sys4.de`, `www.nic.cz`,
`www.nlnetlabs.nl`, `cloudflare.com` and `example.com`, the TLSA RRsets of
`mail.sys4.de` and `mx01.posteo.de` and the compact denials for `mail.ietf.org` and
`no-such-name.ietf.org` validate Secure, `www.dnssec-failed.org` Bogus.

**What it takes from the root anchor.** The root's key set, too, now has to be
signed by the anchored key rather than merely contain it. The root signs its DNSKEY
RRset with KSK-2024 alone from 2026-10-11, and `WithRootTrustAnchor` held only
KSK-2017 until [Vanaheimr/Hermod#142](https://github.com/Vanaheimr/Hermod/pull/142)
added the other. Before the fix that would have gone unnoticed for as long as
KSK-2017 stayed published; after it, it would not have. #142 was merged first.

**The stubs.** The suite's tests now serve what a resolver serves.
`SignedZoneFixture.KeySetAnswer` is the fixture's DNSKEY answer with its RRSIG, and
the stubs use it; the zones above the fixture in `ChainWalkTests` and
`ChainValidationTests` are generated and signed. Two tests had to change shape rather
than gain a signature: `KeyIdentityTests.A_Signature_Is_Not_Validated_By_A_Key_It_Did_Not_Name`
and `DenialSignatureTests.A_Denial_Is_Not_Validated_By_A_Key_It_Did_Not_Name` publish
a relabelled key that BIND's key-signing key cannot sign, and with the fix an
unsigned key set is refused on its own — the tests would have passed whatever the key
lookup did. Their key sets are now signed by a key-signing key of the test's and
another algorithm, so the lookup is again the only thing a verdict can turn on.

**What it does not change, and should come next.** Two ways to Insecure, both
measured against the fix with zones signed for real:

- *An absent DS is not proven absent.* A DS query answered with an empty NOERROR
  still ends the walk as Insecure, where RFC 4035 §5.2 expects "a signed NSEC RRset
  proving that no DS RRset exists". A forged zone whose DS query the attacker
  answers empty reads **Insecure** — for DANE, the downgrade to opportunistic TLS of
  finding 64, now by choice of the attacker. #148 names this gap itself.
- *An unusable DS is believed on the parent's word, before the parent is.* RFC 6840
  §5.2 disregards "authenticated DS records" with an algorithm nobody can follow.
  The fix checks the signature over such a DS RRset, and then answers Insecure at
  once — without authenticating the parent's key set the signature was checked
  under. A DS RRset naming algorithm 253, signed under a key set of `test.` that
  the root's DS for `test.` does not name, reads **Insecure** at the merge. Going
  on up before answering — Insecure only where the chain would otherwise have
  ended Secure — makes it Bogus. It is the same downgrade as the one above, and
  only worth closing together with it.

---

## 68 — A zone's signature was accepted for names outside the zone

RFC 4035 §5.3.1, the first condition on an RRSIG:

> The RRSIG RR and the RRset MUST have the same owner name and the same class.

and the second:

> The RRSIG RR's Signer's Name field MUST be the name of the zone that contains
> the RRset.

`ValidateAsync` fetches the DNSKEY RRset of whatever zone the Signer's Name field
names, verifies the RRSIG with it and walks up from that zone. It never compares the
signer with the owner. The chain walk authenticates the signer's keys — not the
signer's authority over the name.

**What that allows.** Whoever holds the key of any properly delegated, properly
signed zone — `attacker.example.`, bought for the purpose — signs an A record for
`www.bank.example.` with it, under their own signer name. The signature verifies,
the chain from `attacker.example.` to the root is genuine, and the answer is
**Secure**. Unlike finding 67 this needs no forgery anywhere: every signature in it
is real.

A validator cannot tell where the zone cuts are from an RRSIG alone, but it can
refuse a signer that is neither the owner nor one of its ancestors, and that is all
it takes.

**Repro**: `ChainValidationTests.A_Zone_Cannot_Sign_For_A_Name_Outside_It`, red
until the fix. One zone, `attacker.test.`, its key generated in the test and its key
set signed with it, and an anchor over that key. The control — the
same key signing `www.attacker.test.` — is Secure; `www.bank.example.` was Secure as
well.

**The fix**: Bogus when the signer does not enclose the owner, for answers and
for the NSEC and NSEC3 records of a denial. Part of
[Vanaheimr/Hermod#148](https://github.com/Vanaheimr/Hermod/pull/148).

---

## 69 — A signature with nothing to cover made the rest of the answer Secure

`ValidateAsync` goes through the RRSIGs of the answer, finds for each the RRset it
covers, and verifies it:

```csharp
var rrSet = answerRecords
                .Where(rr => rr.Type == rrsig.TypeCovered &&
                             rr.DomainName.FullName.Equals(rrsig.DomainName.FullName, …))
                …;

if (rrSet.Count == 0)
    continue;
```

and returns Secure when the loop is done. Nothing checks that the loop covered the
answer. An RRSIG whose RRset is absent is skipped, and the records nobody signed are
reported Secure together with the ones somebody did.

**What that allows.** A forged A record, and beside it any genuine RRSIG of the zone
over an RRset the answer does not hold — replayed, which costs nothing: **Secure**.
And one signed RRset makes every unsigned RRset beside it Secure.

`A_Signature_Covers_One_Rrset_And_Not_Every_Record_Of_Its_Type` stood next to the
second half without seeing it. It asks whether an unsigned record beside a signed
RRset makes the answer Bogus — it must not — and set the other question aside: "the
validator checks the signatures it is given rather than demanding one per record,
and that is a separate question from this one". It is this one.

**What the verdict should be.** Not Secure, and not Bogus either: a signed CNAME into
an unsigned zone legitimately brings the target's records unsigned, and whether an
unsigned RRset's zone is signed is the question an answer without any RRSIG raises
too — which `Answer_Without_Any_Rrsig_Is_Insecure` answers Insecure. The one
unsigned RRset a fully signed answer holds is the CNAME synthesized from a DNAME
(RFC 6672 §5.3.1), and that one is covered by the DNAME's signature when it follows
from it.

**Repro**: `ChainValidationTests.A_Signature_With_Nothing_To_Cover_Vouches_For_Nothing`,
red until the fix. A forged A record for `www.dnssec.test.` and BIND's signature over
the A RRset of `a.dnssec.test.`. It was Secure.

**The fix**: an answer is Secure only when every RRset in it is covered by a
verified signature, or is a CNAME that follows from a verified DNAME; otherwise
Insecure. Part of [Vanaheimr/Hermod#148](https://github.com/Vanaheimr/Hermod/pull/148).

**Corrected by finding 72.** "Not Bogus either" was right about a CNAME into a zone
that is proven unsigned, and wrong here: the forged record lies in `dnssec.test`,
the zone the anchor names, and nothing on the way proves a delegation. RFC 4035 §4.3
calls that missing data, and Bogus. The tracker asserts Bogus now; the reading above
is kept because it is the one the suite held, and finding 72 is where it was shown
wrong.

---

## 70 — A denial was read from NSEC records nobody signed

RFC 4035 §5.4: "security-aware resolvers MUST authenticate the NSEC RRsets that
comprise the non-existence proof" — the ones the proof rests on, not some others
beside them. `ValidateDenialAsync` verifies each NSEC or NSEC3 RRset that has an RRSIG,
and then gives the whole authority section to the proof:

```csharp
return DenialOfExistenceValidator.Verify(QName, QType, authorities) switch { … };
```

An NSEC without an RRSIG is never checked, and still counts.

**What that allows.** One genuine signed NSEC of the zone, replayed from anywhere in
it, satisfies the signature half. A second NSEC, unsigned and made up, satisfies the
proof half. A NODATA for a record that exists, or an NXDOMAIN for a name that does:
**Secure**. The comment above the check says what it was meant to do — "the records
are authentic. Now: do they prove the claim?" — and the records it then reads are
not the ones it authenticated.

**Repro**: `DenialSignatureTests.An_Unsigned_NSEC_Beside_A_Signed_One_Proves_Nothing`,
red until the fix. BIND's NSEC at `mx.dnssec.test.` with its signature, and an unsigned
NSEC at `a.dnssec.test.` whose bitmap — written out octet by octet — leaves out A.
The question is the A record of `a.dnssec.test.`, which exists. It was Secure.

**The fix**: read the proof only from the RRsets whose signatures verified.
Part of [Vanaheimr/Hermod#148](https://github.com/Vanaheimr/Hermod/pull/148).

---

## 71 — The trust anchor probe believed every root DNSKEY RRset it was given

RFC 5011 builds automated trust anchor updates on one condition. A new SEP key is
added to the trust anchors "when that RRSet is validated by an existing trust
anchor" (§2), and the add hold-down starts when the resolver "sees a new SEP key in
a validated trust point DNSKEY RRSet" (§2.2). §2.1 asks the same of a revocation,
from the other side:

> A key is considered revoked when the resolver sees the key in a self-signed RRSet
> and the key has the REVOKE bit (see Section 7 below) set to '1'.

That is the revoked key's own signature, which only the holder of its private key
can make. In §2.1's example, "the attacker could revoke B because it has knowledge
of B's private key, but could not revoke A."

`ProbeForTrustAnchorUpdatesAsync` said in its summary that it fetched the root
DNSKEY RRset and "validates it against the existing trust anchors". It read the
answer's keys and nothing else:

```csharp
var dnskeys  = response.Answers.OfType<DNSKEY>().ToList();
…
if (isRevoked && isSEP)   { /* remove the anchor */ }
if (isSEP)                { /* start the hold-down, or end it */ }
```

No RRSIG was read, let alone verified.

**What that allows.** Three things, each by answering the probe's one query:

- **Plant an anchor.** Serve the root's keys and one of your own, unsigned, for thirty
  days. The probe promotes your key to a trust anchor, every chain walk ends at it
  from then on, and every name is yours to sign. The hold-down was meant to slow
  down an attacker holding a compromised key. Here it was the only defence against
  an attacker holding no key at all.
- **Remove an anchor.** Answer once with the anchor's public key and the REVOKE bit
  set. The anchor is gone for good, because `revokedAnchors` never lets the key
  back, and with it every Secure answer: a walk that meets no anchor ends Bogus.
  Finding 12 made this one reliable. Before it, the revocation never matched
  anything, the forged one included.
- **Stall a rollover.** Answer with a set that leaves the pending key out. The
  continuity rule drops its hold-down. Done once a month, no new root key is ever
  accepted. §2.2 resets the timer only when the set is seen "without the new key
  but validly signed".

**How it was found.** By reading it: the summary promised a validation the body
did not contain. Finding 67 had just shown the chain walk looking at signatures
without checking them. The probe is the other place where a DNSKEY RRset decides
what is trusted, and it did not even look.

**Why the suite did not see it.** It was written into the suite, as in finding 67.
`TrustAnchorRolloverTests` built its keys from 64 repeated bytes, gave its anchors
a zero digest, and served every DNSKEY RRset without an RRSIG, under the comment
"The bytes need not be a real key: nothing here verifies a signature". Every test
asked what the probe did with an answer. None asked whether it should have believed
the answer. Against the fix, nine of them failed. Three more still passed, but only
because the probe now believed nothing in them, so there was nothing left to test.
They were moved onto signed sets first: generated keys, real DS anchors, and every
set signed by an anchor, with revocations also signed by the revoked key under its
revoked key tag. They stay green against the probe before the fix and after it.

**Repro**: eight tests at the end of `TrustAnchorRolloverTests`, red until the fix:

- **No hold-down** for an unsigned set (`An_Unsigned_Key_Set_Starts_No_Hold_Down`),
  a forged RRSIG (`A_Forged_Signature_Starts_No_Hold_Down`), or a set signed only by
  the newcomer (`A_Set_Signed_Only_By_The_Newcomer_Starts_No_Hold_Down`).
- **No interrupted hold-down** from a set nobody signed
  (`An_Unauthenticated_Set_Does_Not_Interrupt_A_Hold_Down`).
- **No revocation** from an unsigned set (`A_Revocation_In_An_Unsigned_Set_Is_Ignored`),
  or from a set an anchor signed but the revoked key did not
  (`A_Revocation_The_Revoked_Key_Did_Not_Sign_Is_Ignored`).
- **No removed namesake**: a stranger's genuine, self-signed revocation removes no
  anchor that only shares its tag
  (`A_Revocation_Removes_No_Anchor_That_Merely_Shares_Its_Tag`).
- **Nothing else on a revocation's word**: a revocation the revoked key signed alone
  takes effect, and the other key beside it starts no hold-down
  (`A_Self_Signed_Revocation_Vouches_For_Nothing_Else`).

They carried `KnownIssue` until the fix was pinned. They were red at 12baa4e6 and
are green from b64479e9 on, where the DNSSEC project passes whole (343 ✅ · 0 ❌ · 4
skips).

**The fix**:

- **Authenticate first.** The RRset, owner `.`, has to carry an RRSIG by the root
  that is valid at the probe's `Now` and verifies with a key an anchor names, by
  tag, algorithm and digest. It is the same check finding 67's walk makes at an
  anchor.
- **Revocation needs the revoked key's own signature.** That signature alone carries
  the revocation of a key that is an anchor here. §2.1 asks for nothing more:
  "revocation is immediate and permanent upon receipt of a valid revocation". It
  carries nothing else in the set, because a revoked key may be used for nothing
  "except to validate the RRSIG it signed over the DNSKEY RRSet specifically for the
  purpose of validating the revocation".
- **An unauthenticated set changes nothing.** No hold-down starts, ends, or is reset.
- **Anchors are matched to keys by digest instead of by tag.** RFC 4034 Appendix B:
  "the key tag is not a unique identifier". Otherwise a stranger's self-signed
  revocation removes every anchor that shares its tag.

Merged as [Vanaheimr/Hermod#150](https://github.com/Vanaheimr/Hermod/pull/150)
(`dns/trust-anchor-probe-authenticates`).

**What that does not change.** §2.2 also has the resolver remember "all the keys
that validated the RRSet", and stop the acceptance process if all of them are
revoked before the timer expires. The probe records when it first saw a key, not
who vouched for it. A newcomer whose only sponsor is revoked during its hold-down is
still admitted when the hold-down runs out.

---

## 72 — An answer without signatures was judged by whether the question was given

RFC 4035 §4.3 separates the two verdicts an unsigned RRset can earn by what the
resolver knows. Insecure is "an RRset for which the resolver knows that it has no
chain of signed DNSKEY and DS RRs from any trusted starting point to the RRset";
Bogus is one "for which the resolver believes that it ought to be able to establish
a chain of trust but for which it is unable to do so", among other reasons "due to
missing data that the relevant DNSSEC RRs indicate should be present". What the
resolver knows comes from §5.2: a delegation is unsigned when "the validator
authenticates an NSEC RRset that proves that no DS RRset is present for this zone".

`ValidateAsync` decided an answer without any RRSIG from the anchors alone, and
from whether the caller had passed the question:

```csharp
if (Question is not null &&
    CoveredByATrustAnchor(Question.Value.QName))
    return DNSSECValidationResult.Bogus;

return DNSSECValidationResult.Insecure;
```

Neither branch looked for the proof, and the two of them were wrong in opposite
directions:

- **Without a question, every unsigned answer was Insecure** — including one
  stripped of its RRSIGs inside a zone the resolver holds an anchor for. Removing
  the signatures from an answer was a downgrade anybody on the path could perform.
  `A_Signature_With_Nothing_To_Cover_Vouches_For_Nothing` (finding 69) is the same
  case with a replayed signature beside the forged record.
- **With a question, every unsigned answer under an anchor was Bogus** — including
  one from a zone below a delegation the parent proves unsigned. Under the root's
  anchor that is every unsigned zone on the internet.

**What it costs.** For DANE the first is the attack: `DaneResolver` validates TLSA
answers that hold records without a question, and RFC 7672 §2.2 answers an insecure
TLSA lookup with opportunistic TLS — the TLSA records of a signed zone, signatures
removed, were simply ignored. The second fails every lookup of an unsigned name a
validating caller makes with the question in hand.

**How it was found.** Twice. Vanaheimr/Hermod#155 found and fixed it on 2026-10-04,
and the suite did not notice either the defect or the fix: on 2026-10-06 the nightly
`against-hermod-master` lane went red on two tests that had pinned the old verdict
as correct.

**Why the suite did not see it.** It asserted it. `Answer_Without_Any_Rrsig_Is_Insecure`
said an answer without signatures "is not a failure — it is an ordinary answer from
an unsigned zone. Reporting Bogus here would break the entire unsigned internet" —
under an anchor over the fixture zone's own key, where the answer is from a signed
zone. Finding 69's test reasoned the same way. Neither ever proved a delegation
unsigned, because the stub resolver could not carry an authority section: its
summary said that an empty NOERROR "is exactly how a validator learns that a zone
publishes no DS".

**Repro**, red until the fix:

- `ChainValidationTests.Answer_Without_Any_Rrsig_Is_Insecure`, which keeps its name
  because finding 69 cites it and now asserts Bogus: the fixture's A RRset without
  its RRSIG, under the fixture's anchor. It was Insecure.
- `…An_Unsigned_Answer_Inside_An_Anchored_Zone_Is_Bogus_Either_Way`: a zone made in
  the test, anchored, and an unsigned A RRset inside it — Bogus with the question
  and without it. Without it, it was Insecure.
- `…An_Unsigned_Answer_Below_A_Proven_Unsigned_Delegation_Is_Insecure`: the same
  zone delegates `u.p.test.` and proves with its signed NSEC that the delegation has
  no DS; an unsigned A RRset below it is Insecure with the question and without it.
  With it, it was Bogus.
- `…A_Signature_With_Nothing_To_Cover_Vouches_For_Nothing`, finding 69's tracker,
  now asserting Bogus. It was Insecure.

**The fix**: look for the proof. From the closest anchor down, one label at a
time, each name's DS answer is read with the keys of the zone the name lies in; a
signed DS leads into a signed zone, a signed NSEC or NSEC3 proving a delegation
without DS ends the walk Insecure, a name that is no zone cut sends it one label
further, and anything else is Bogus. Outside every anchor an unsigned answer stays
Insecure. Merged as [Vanaheimr/Hermod#155](https://github.com/Vanaheimr/Hermod/pull/155).

---

## 73 — An empty DS answer made a signed zone Insecure

The same §5.2 from the other end of the chain. A validator walking up from a signed
answer asks the parent for the DS RRset of the signer's zone, and an answer without
one ended the walk:

```csharp
if (dsRecords.Count == 0)
    return DNSSECValidationResult.Insecure;
```

No proof was asked for. The parent's signed NSEC or NSEC3 records that §5.2
requires — "a signed NSEC RRset proving that no DS RRset exists for the delegated
name", which "a security-aware resolver MUST use the parent NSEC RR" to read — were
never looked at, and an empty NOERROR without them was taken for a zone that had
chosen to be unsigned.

A second way led to the same verdict. RFC 6840 §5.2 lets a validator disregard
"authenticated DS records" whose algorithm it cannot use, and treat the zone as
unsigned when none are left. The DS signature was checked — against the parent
DNSKEY RRset the response offered, which nothing had authenticated yet. A made-up
key for the parent, signing itself and a DS with algorithm 0: Insecure.

**What it costs.** The same downgrade as finding 72, one query earlier: whoever can
answer the DS query for a signed zone under an anchor makes all of it Insecure, and
for DANE takes its TLSA records out of play.

**How it was found.** By Vanaheimr/Hermod#156, on 2026-10-04, which also named the
second path. The suite had no test that could have failed on it; see finding 72 on
the stub resolver.

**Repro**, red until the fix:

- `ChainValidationTests.A_Missing_Ds_Is_No_Proof_Of_An_Unsigned_Delegation`: an
  anchored parent `test.` above the fixture zone and three answers to the DS query —
  the parent's signed DS (Secure), an empty answer with the parent's signed NSEC
  proving no DS (Insecure), and an empty answer with nothing (Bogus). The last was
  Insecure.
- `…An_Unfollowable_Ds_Counts_Only_Once_The_Parents_Keys_Are_Authenticated`: the
  anchor is the parent's genuine key, the parent key set offered is a forged key's,
  and the DS it signs has algorithm 0. It was Insecure.

**The fix**: an empty DS answer counts only with an authenticated denial in its
authority section — NSEC or NSEC3 of one zone strictly above the child, verified
with that zone's authenticated keys, showing the delegation with NS set, SOA clear
and no DS, or an opt-out span — and the walk then continues to authenticate the
parent's keys up to the anchor before it answers Insecure. RFC 6840 §5.2's branch
waits for the same authentication. Merged as
[Vanaheimr/Hermod#156](https://github.com/Vanaheimr/Hermod/pull/156).

---

## 74 — A cached answer held every RRset cached under the name

RFC 1035 §4.1 gives the answer section of a message one content: "RRs answering the
question". `DNSClient` keeps one cache entry per name, merging every answer fetched
for it, and a cache hit returned the entry whole:

```csharp
var resourceRecords = cachedResults.Answers.
                          Where(resourceRecord => resourceRecordTypes.Contains(resourceRecord.Type) && …).
                          ToArray();

if (resourceRecords.Length != 0)
    return cachedResults;
```

The records of the asked type decided *whether* the cache answered; what it answered
with was everything cached under the name.

**What it costs.** Hermod#154 measured it live: `ietf.org A`, validated, then asked
again, came back as `A, A, RRSIG(A), DNSKEY, DNSKEY, RRSIG(DNSKEY), DS, RRSIG(DS)` —
the validator's own lookups mixed into the answer — and did not validate Secure a
second time. Any caller reading the answer section by position, or counting it,
read someone else's data.

**How it was found.** By Vanaheimr/Hermod#154, on 2026-10-04.

**Why the suite did not see it.** Every cache test here establishes *that* a repeated
query is served from the cache, by counting requests at the socket. None asked what
the served answer holds.

**Repro**: `CachedAnswerTests.A_Cached_Answer_Holds_Only_The_Type_Asked_For`, red
until the fix: a name with an A and a TXT RRset, asked for in that order, and the A
query again from the cache. It held the TXT record too.

**The fix**: the cache keeps, per RRset type, the response that carried it, and a hit
is served from that response, cut down to the RRset asked for with its RRSIGs and the
CNAME chain leading to it. Merged as
[Vanaheimr/Hermod#154](https://github.com/Vanaheimr/Hermod/pull/154).

---

## 75 — A cached NODATA answer came back as whatever the name was cached with last

RFC 2308 §5: a NODATA answer "should be cached such that it can be retrieved and
returned in response to another query for the same <QNAME, QTYPE, QCLASS>", and the
records of its authority section with it — the NXT record, NSEC today, "MUST be
stored such that it can be be located and returned with SOA record in the authority
section, as should any SIG records".

The NODATA cache remembered only *that* a name had no data of a type. A hit returned
the cache entry of the name:

```csharp
if (resourceRecordTypes.All(type => DNSCache.IsNoData(DNSServiceName, type)))
    return cachedResults;
```

— which is the last answer cached for that name, of whatever type. The SOA and any
signed NSEC proof were gone, and in their place stood another type's records.

**What it costs.** The tracker below asks for the A RRset of a name that has none,
then for its AAAA RRset, then for the A RRset again: the cached answer to the A query
held the AAAA record, and no SOA. For DNSSEC the authority section is the proof: a
validator that asks a zone's DNSKEY and then its DS reads the denial of an unsigned
delegation from the DS answer, and from the second lookup on it read the DNSKEY
answer instead — a proven insecure zone turned Bogus once the cache was warm.

**How it was found.** By Vanaheimr/Hermod#156, on 2026-10-04, while it was making
finding 73's proof something the validator reads.

**Why the suite did not see it.** As for finding 74. `NegativeCachingTests` counted
the requests of a repeated NODATA query and checked the response code; no test asked
for another type of the same name in between.

**Repro**: `CachedAnswerTests.A_Cached_Nodata_Answer_Keeps_Its_Authority_Section`,
red until the fix. The repeated A query came back with the AAAA record in its answer
section and an empty authority section.

**The fix**: the NODATA response is kept with the cache entry and returned on a hit.
Merged as part of [Vanaheimr/Hermod#156](https://github.com/Vanaheimr/Hermod/pull/156).

---

## 76 — The root's own wildcard `*.` was not a name Hermod would parse

*RFC 5155 §8.4:* a validator "MUST verify that there is a closest encloser proof
for QNAME present in the response and that there is an NSEC3 RR that covers the
wildcard at the closest encloser (i.e., the name formed by prepending the asterisk
label to the closest encloser)". §7.2.2 asks the server for the same record. When
the closest encloser is the root, that name is `*.`, and RFC 4592 §2.1.1 defines
a wildcard domain name by its leftmost label alone.

`DomainName.ParseLenient("*.")` threw. The fix for finding 11 strips a leading
asterisk label before the hostname rules run, and lets the root through without
them:

```csharp
if (AllowWildcardLabel && textToValidate.StartsWith("*."))
    textToValidate = textToValidate[2..];

if (textToValidate != ".")
```

For `*.` the strip leaves the empty string rather than the root's `.`, and the
empty string fails the hostname rules.

**What it costs.** Both sides of an NSEC3 name error at the root build that name
and parse it:

- the validator, in `DenialOfExistenceValidator.VerifyNSEC3`, which throws.
  `ValidateAsync` catches it and answers Indeterminate — for an NXDOMAIN whose
  proof is complete;
- the server, in `ZoneDenialOfExistence`, which catches the refusal on purpose.
  Its comment names the case — "`*.` under a root zone is the one that occurs in
  practice. Same conclusion: no proof rather than a wrong one" — and the name
  error goes out without the NSEC3 that covers the wildcard. The rest of the
  proof is sent, so it is not "no proof": it is one record short of §8.4's, and
  a validator has to call it Bogus. Only where a single record happens to cover
  the wildcard as well does nothing go missing.

Only a root zone signed with NSEC3 reaches either. The root is signed with NSEC,
so no resolver meets this on the internet today; a test bed or a private root
signed with NSEC3 does. An opt-out proof at the root is not affected: it returns
before the wildcard is looked for.

**How it was found.** By the mutation round that closed the second measurement of
the DNSSEC block, on 2026-10-28. `DenialOfExistence.cs:300`, `skip <=
labels.Length`, decides whether the root is tried as a closest encloser, and the
test written to make that boundary matter for a name error was the first to put a
root closest encloser in front of `VerifyNSEC3` at all.

**Why the suite did not see it.** Finding 11's tests parse `*.wild.dnssec.test`.
The NSEC denial of a TLD, `A_Top_Level_Domain_That_Does_Not_Exist_Is_Denied_By_The_Root`,
builds its wildcard as a string, and so does `VerifyNSEC`. Every NSEC3 test had
its closest encloser below the root.

**Repro**: `WildcardSignatureTests.The_Roots_Own_Wildcard_Is_A_Name`, the parse
itself; `Nsec3DelegationProofTests.A_Top_Level_Domain_That_Does_Not_Exist_Is_Denied_By_An_Nsec3_Root`,
the validator; `RootZoneDenialTests.A_Top_Level_Domain_That_Does_Not_Exist_Is_Denied_With_The_Roots_Wildcard`,
the server, with a root zone written out by hand whose two NSEC3 records split the
ring so that the wildcard's cover is a record of its own. All three were red at
`bbbf88b6` and pass from `925c80d5` on.

**The fix**: what the strip leaves of `*.` is the root, `.`, and the hostname
rules are not asked about it. The server's catch stays, for names the parser
still refuses, and its comment no longer names `*.`. Merged as
[Vanaheimr/Hermod#162](https://github.com/Vanaheimr/Hermod/pull/162), with
`RootZoneNSEC3_Tests` on Hermod's side.

---

## 77 — The zone signer could not sign a root zone with NSEC3

*RFC 5155 §3:* "The owner name for the NSEC3 RR is the base32 encoding of the
hashed owner name prepended as a single label to the name of the zone." For the
root zone that is the hash and the root's dot.

`DNSSECZoneSigner` writes the owner name as the hash, a dot and the apex:

```csharp
DomainName.ParseLenient($"{NSEC3.Base32HexEncode(hash)}.{Apex}")
```

and keeps the apex with its trailing dot, `example.` — so for the root the owner
came out as `<hash>..`, which is not a name, and signing threw. The walk that
collects the empty non-terminals §7.1 gives NSEC3 records of their own has the
same shape: it keeps a name only if it ends in `"." + Apex`, which for the root is
two dots, so a root zone would have been signed without them.

**What it costs.** `InMemoryDNSZone.Sign` and `DNSSECZoneSigner.Sign` refuse a root
zone the moment NSEC3 is asked for. NSEC signs it. As with finding 76, no root on
the internet is signed this way.

**How it was found.** With finding 76, by the server's side of it: the first
attempt at a tracker signed a root zone in process, and the signer failed before
the server was asked anything.

**Why the suite did not see it.** Every zone the suite signs with NSEC3 has a name
below the root.

**Repro**: `ZoneSignerTests.A_Root_Zone_Signed_With_Nsec3_Keeps_Its_Chain_One_Label_Below_The_Root`,
which also asks for the empty non-terminal `tld.` of a root zone holding
`host.tld.`, and `RuntimeSigningTests.An_Nsec3_Signed_Root_Zone_Denies_A_Top_Level_Domain`,
which signs a root zone and asks it for `zz.` — findings 76 and 77 end to end. Both
were red at `bbbf88b6` and pass from `925c80d5` on.

**The fix**: the hash is prepended to the apex without its leading dot, so the
root contributes nothing after the separator the signer writes itself, and the
empty non-terminal walk asks for names ending in `.` at the root and in `"." +
Apex` everywhere else. Merged with finding 76 as
[Vanaheimr/Hermod#162](https://github.com/Vanaheimr/Hermod/pull/162).

---

## Findings 78 to 85: the querier side of Multicast DNS

Eight findings from one afternoon, and one reason for all of them. Until
2026-10-29 every test in the Multicast project was about the responder: none of
the thirty-one built a `MulticastDNSClient` or a `MulticastDNSBrowser`, and the
first mutation sweep of the block, measured that day, killed none of the client's
107 mutants and none of the browser's 85. The tests written in answer,
`MulticastQuerierConformanceTests` and `MulticastBrowserConformanceTests`, put the
suite on the link as the other host: it builds every answer the client hears with
`RawDnsWriter` and reads every query it sends with `RawDnsReader`. Fifty-seven of
their sixty-six cases passed at once. The other nine are these eight findings.

---

## 78 — A retransmitted question kept asking for a unicast reply

*RFC 6762 §5.4:* "When a question is retransmitted (as described in Section 5.2),
the unicast-response bit SHOULD NOT be set in subsequent retransmissions of that
question. Subsequent retransmissions SHOULD be usual "QM" questions."

`MulticastDNSClient.Query` builds its questions once, with the unicast-response
bit taken from the `RequestUnicastResponses` option, and sends that same array
every time it retransmits. A lookup left unanswered for three and a half seconds
went out eight times, every time as a QU question.

**What it costs.** The point of reverting to QM is that the answer is multicast and
every cache on the link sees it (§5.4, Appendix D). Every retransmission asks
again for an answer only this host will see.

**Repro**: `MulticastQuerierConformanceTests.Only_The_First_Transmission_Of_A_Question_Asks_For_A_Unicast_Reply`.
Red at `925c80d5`, passes from `b514b630` on.

**The fix**: the retransmissions are built from the same types without the bit.
Setting it on the *first* question is not part of this finding — see
[Interpretations](#interpretations). Merged as [Vanaheimr/Hermod#169](https://github.com/Vanaheimr/Hermod/pull/169).

---

## 79 — An unanswered query was repeated every half second

*RFC 6762 §5.2:* "when retransmitting Multicast DNS queries to implement this kind
of continuous monitoring, the interval between the first two queries MUST be at
least one second, the intervals between successive queries MUST increase by at
least a factor of two".

`MulticastDNSClientOptions.RetransmissionInterval` defaults to 500 ms, and the
query loop waits that long between every two transmissions. The tracker saw eight
queries in three and a half seconds, 500 ms apart each time; the RFC allows three.

**Whether §5.2 applies.** The sentence stands in the section on continuous
querying, and a lookup that ends with its first answer is not obviously that. It is
nonetheless the only place the RFC says how to retransmit, and §5.4 refers back to
it for exactly that — "When a question is retransmitted (as described in Section
5.2)". §5.2 names "looking up the IPv4 and IPv6 addresses of another host" as one
of its operations. And the one-shot querier of §5.1, which it does not govern, is
the simple resolver whose queries "MUST NOT be sent using UDP source port 5353" —
Hermod's client sends from 5353 and is therefore the other kind.

**What it costs.** Eight queries where three would do, for every name nobody
answers, on a link where every host hears every one of them.

**Repro**: `MulticastQuerierConformanceTests.Retransmissions_Start_A_Second_Apart_And_At_Least_Double`.
Red at `925c80d5`, passes from `b514b630` on.

**The fix**: `RetransmissionInterval` defaults to 1 s and names the first
interval; it doubles after every retransmission. A wait the deadline cuts short
now ends the query rather than sending one more packet at the deadline — with the
doubling in place, that packet would have come sooner than §5.2 allows. Merged as
[Vanaheimr/Hermod#169](https://github.com/Vanaheimr/Hermod/pull/169).

---

## 80 — A browser's first query went out at once

*RFC 6762 §5.2:* "a Multicast DNS querier SHOULD also delay the first query of the
series by a randomly chosen amount in the range 20-120 ms."

`MulticastDNSBrowser`'s query loop sends before it first waits. The tracker
measured the first query 0.1 ms after `BrowseAsync` was called.

**What it costs.** The RFC gives the reason itself: "To avoid accidental
synchronization when, for some reason, multiple clients begin querying at exactly
the same moment" — a link coming up, a shared trigger. Without it they all ask at once, and keep doing so in
step, since the intervals that follow are the same for everyone.

**Repro**: `MulticastBrowserConformanceTests.The_First_Browse_Query_Waits_Twenty_To_A_Hundred_And_Twenty_Milliseconds`.
Red at `925c80d5`, passes from `b514b630` on.

**The fix**: the query loop waits a random 20-120 ms before its first query
(`MinInitialBrowseDelay`, `MaxInitialBrowseDelay`). Merged as [Vanaheimr/Hermod#169](https://github.com/Vanaheimr/Hermod/pull/169).

---

## 81 — A browser asked again what another host had just asked

*RFC 6762 §7.3:* "If a host is planning to transmit (or retransmit) a query, and it
sees another host on the network send a query containing the same "QM" question,
and the Known-Answer Section of that query does not contain any records that this
host would not also put in its own Known-Answer Section, then this host SHOULD
treat its own query as having been sent."

The client cannot do this: `OnDatagramReceivedAsync` drops every message that is
not a response before looking at it, so another host's query never reaches the
client or its browsers. The tracker lets the other host ask the browser's own
question, with the same empty known-answer list, half a second before the browser's
second query is due; the browser sends it anyway.

**What it costs.** One query per querier instead of one per link, for every
question several hosts are watching — which on a link of browsing laptops is most
of them.

**Repro**: `MulticastBrowserConformanceTests.A_Question_Another_Host_Just_Asked_Is_Not_Asked_Again`.
Red at `925c80d5`, passes from `b514b630` on.

**The fix**: multicast queries from other hosts on the link now reach the
browsers instead of being dropped, and a browser that sees its own QM question asked
with no known answer it would not list itself treats its next query as sent. A
truncated query does not count: the rest of its known answers is still on the way.
Merged as [Vanaheimr/Hermod#169](https://github.com/Vanaheimr/Hermod/pull/169).

---

## 82 — A known answer was listed until its last second

*RFC 6762 §7.1:* "a Multicast DNS querier SHOULD NOT include records in the
Known-Answer list whose remaining TTL is less than half of their original TTL.
Doing so would simply consume space in the message without achieving the goal of
suppressing responses and would, therefore, be a pointless waste of network
capacity."

`MulticastDNSBrowser.QueryNowAsync` lists every cached pointer with more than one
second to live, and `MulticastDNSClient.KnownAnswers` does the same. A responder
answers anyway when the listed TTL is below half the true one (§7.1 makes that a
MUST), so the record costs room in the query and suppresses nothing.

**Repro**: `MulticastBrowserConformanceTests.A_Pointer_Below_Half_Its_Ttl_Is_No_Known_Answer`,
with sixty of a hundred seconds left (listed, as it should be) and then forty.
Red at `925c80d5`, passes from `b514b630` on.

**The fix**: `MulticastDNSCacheEntry.IsKnownAnswerAt` is the half-TTL rule, the
original TTL being the time from reception to expiry, and both the client and the
browser list known answers through it. Merged as [Vanaheimr/Hermod#169](https://github.com/Vanaheimr/Hermod/pull/169).

---

## 83 — Every known answer went into one query, however large

*RFC 6762 §7.2:* a querier with too many known answers for one packet "should issue
a Multicast DNS query containing a question and as many Known-Answer records as
will fit. It MUST then set the TC (Truncated) bit in the header before sending the
query. It MUST immediately follow the packet with another query packet containing
no questions and as many more Known-Answer records as will fit." *§17:* a packet
larger than the interface MTU "MUST NOT contain more than one resource record", and
"Even when fragmentation is used, a Multicast DNS packet, including IP and UDP
headers, MUST NOT exceed 9000 bytes."

`MulticastDNSClient.SendQueryAsync` serializes all questions and all known answers
into a single message and never sets TC; nothing in the client or the browser
splits a query. A browser that knew 250 instances sent one query of 23,785 bytes.

**What it costs.** More than the waste. A datagram that size is fragmented on any
real link, and a receiver that reads into 9000 bytes never sees it whole —
Hermod's own `UDPMulticastDNSTransport` drops it with `SocketError.MessageSize`.
The query is then answered by nobody: the browser that knows the most services is
the one that stops hearing about new ones. Hermod's responder knows what a TC
query is — its 400-500 ms deferral is configured and tested — but its client never
sends one.

**Repro**: `MulticastBrowserConformanceTests.Known_Answers_That_Do_Not_Fit_One_Packet_Continue_In_Truncated_Packets`,
which measures "will fit" against an Ethernet MTU less the IPv4 and UDP headers,
1472 bytes — the size Hermod's responder already keeps its answers to. Red at
`925c80d5`, passes from `b514b630` on.

**The fix**: `SendQueryAsync` packs the questions and as many known answers as fit
into `MaxQuerySize` (1472 bytes by default) and continues in packets without
questions, every one but the last with the TC bit set. A known answer too large for
a packet goes alone, as §17 allows. Merged as [Vanaheimr/Hermod#169](https://github.com/Vanaheimr/Hermod/pull/169).

---

## 84 — An empty TXT record was reported as a change to an instance that had none

*RFC 6763 §6.1:* "DNS-SD clients MUST treat the following as equivalent": a TXT
record containing a single zero byte, an empty (zero-length) TXT record, and "No
TXT record."

A browser reports an instance as soon as host and port are known, without a TXT
record, which is right. When the TXT record then turns out to be the empty string,
`MulticastDNSBrowser.Apply` compares it with nothing, finds a difference, and
raises `OnInstanceUpdated` — for a change between two states the client is required
to treat as one. Both the single empty string and the zero-length record do it.

**What it costs.** A spurious update, and an instance whose `TXT` property is
`null` in one moment and an empty record the next. An application that told the
two apart would be doing what §6.1 forbids, and this is what invites it.

**Repro**: `MulticastBrowserConformanceTests.An_Empty_Txt_Record_Is_No_Change_To_An_Instance_That_Had_None`,
both cases. Red at `925c80d5`, pass from `b514b630` on. A zero-length TXT
record does not cost the instance anything else (`A_Zero_Length_Txt_Record_Does_Not_Cost_Its_Instance`
passes).

**The fix**: a TXT record holding nothing or a single empty string counts as the
same as none. One that arrives for an instance without a TXT record is kept, and
raises no event. Merged as [Vanaheimr/Hermod#169](https://github.com/Vanaheimr/Hermod/pull/169).

---

## 85 — An instance with two SRV records was described by the last one heard

*RFC 6763 §5:* "In the event that more than one SRV is returned, clients MUST
correctly interpret the priority and weight fields -- i.e., lower-numbered priority
servers should be used in preference to higher-numbered priority servers".

`MulticastDNSServiceInstance` has one host, one port, one priority and one weight,
and `MulticastDNSBrowser.Apply` overwrites them with every SRV record that arrives.
Two SRV records in one response leave the instance describing whichever came
second. With the preferred record first, the browser reports the fallback.

**What it costs.** An application connects where the service asked not to be
reached first. RFC 6763 calls a second SRV record unusual, and it is — but the
priority field exists for that case, and in that case the browser reads it
backwards half the time.

**Repro**: `MulticastBrowserConformanceTests.The_Preferred_Srv_Record_Describes_The_Instance`,
in both orders; the "preferred record last" case passes by the luck of the order and
is kept as the half that shows it. Red at `925c80d5`, passes from `b514b630` on.

**The fix**: the instance takes the cached SRV record with the lowest priority,
and of several with that priority the one heard last — so a changed port or host
still takes effect at once. When the record in use expires, the next preferred one
takes its place. Merged as [Vanaheimr/Hermod#169](https://github.com/Vanaheimr/Hermod/pull/169).

---

## 86 — The transport clients asked for two types in one query of two questions

*RFC 9619 §4*, which updates RFC 1035: "A DNS message with OPCODE = 0 MUST NOT
include a QDCOUNT parameter whose value is greater than 1. It follows that the
Question section of a DNS message with OPCODE = 0 MUST NOT contain more than one
question." And for the receiving end, in the same section: "A DNS message with
OPCODE = 0 and QDCOUNT > 1 MUST be treated as an incorrectly formatted message.
The value of the RCODE parameter in the response message MUST be set to 1
(FORMERR)."

`IDNSClient.Query` takes a list of types, and the four transport clients — UDP,
TCP, TLS and DoH in RFC 8484's own format — hand that list to `DNSPacket.Query`,
which makes one question of each type. Two types are one message with QDCOUNT 2.
The UDP client retransmits that same message when it is not answered, so an
unanswered lookup for A and AAAA put two such datagrams on the wire.

`DNSClient` is not affected: it asks one type per query and merges the answers,
which is what `MultiTypeQueryTests` pins. Neither is the JSON mode of
`DNSHTTPSClient`, whose API has no way to ask two types at once and which fans out
for that reason. The four affected clients are public classes of their own,
implementing the same interface with the same signature.

**What it costs.** A server following RFC 9619 answers FORMERR, so a caller asking
a transport client directly for two types gets no answer for either. And a server
that answers anyway cannot answer meaningfully, which is the reason §1 gives for the
rule: response fields "such as AA and RCODE have no defined meaning when the message
contains multiple queries as there is no way to signal which question those
parameters relate to." A name error for one type and an answer for the other have
one RCODE between them.

**How it was found.** Reading `DNSPacket.Query(..., [.. resourceRecordTypes])` while
sorting the client block's open mutation rows on 2026-10-29. No mutant pointed at
it: the multi-type path of the transport clients had no test at all.

**Repro**: `OneQuestionPerQueryTests`, one case per transport, each asking for A
and AAAA and counting the questions in every message that arrives. Red at
`b514b630`, passes from `f3c0517c` on.

**The fix**: the four transport clients ask each type with a query of its own, all
at once, and merge the answers as `DNSClient` does. The merge moved out of
`DNSClient` into one place both use, and `DNSClient`'s comment, which had cited
RFC 1035 §4.1.2 as allowing several questions, cites RFC 9619. Three suite tests
had pinned the old behaviour as the rule. `Json_Mode_Asks_For_Each_Type_Separately_And_Binary_Mode_Does_Not`
expected RFC 8484's format to ask once, and is now `Both_Modes_Ask_For_Each_Type_Separately`.
The two `Each_Question_Carries_Its_Name_In_Full` tests, for UDP and for TCP and
TLS, checked name compression between two questions of one query, a message
that may no longer be sent; they are withdrawn.
Merged as [Vanaheimr/Hermod#180](https://github.com/Vanaheimr/Hermod/pull/180).

---

## 87 — A TCP or TLS client waited for each answer before sending its next query

*RFC 7766 §6.2.1.1*: "In order to achieve performance on par with UDP, DNS
clients SHOULD pipeline their queries. When a DNS client sends multiple queries
to a server, it SHOULD NOT wait for an outstanding reply before sending the next
query." *RFC 7858 §3.3* says it again for a TLS session and cites that paragraph:
"In order to minimize latency, clients SHOULD pipeline multiple queries over a TLS
session."

`DNSTCPClient` and `DNSTLSClient` hold one lock from writing a query to reading
its answer. A connection carries one query at a time, and a second query waits
for the first answer before it is written. Since finding 86, a query for two
types is two queries, and the transport clients start both at once; over UDP
both are on the wire together, over TCP and TLS the second follows the first
answer.

**What it costs.** One round trip per query, in sequence, where UDP pays one in
total. And the second query's deadline runs from the moment it was asked, so a
server that takes most of the timeout over the first answer leaves the second
too little time of its own, though the server could have answered both.

**How it was found.** Fixing finding 86 on 2026-10-29. A TCP test for two types
had relied on a silent server to see both queries, and saw only one: the second
was never written while the first was unanswered.

**Repro**: `QueryPipeliningTests`. Its server reads every query the moment it
arrives, on every connection, and holds all answers until it has seen two or a
second has passed. Two trackers, TCP and DoT, each ask for A and AAAA and check
that the second query was on the wire before the first answer. Red at
`4f116936`, they pass from `cbdd1bb1` on. Two controls write two framed queries
back to back over raw TCP and over TLS, and pass: the server can tell a client
that pipelines from one that waits.

**The fix**: `DNSStreamPipeline`, shared by `DNSTCPClient` and `DNSTLSClient`,
keeps the queries outstanding on a connection. A client holds its stream lock
only to connect and to write one query, and registers the query before it writes
it, so an answer that arrives at once already has somewhere to go. Whichever
waiting query gets the read turn reads one message and hands it to the query it
answers, which may be another one: by ID, and on DoT by that query's TSIG check
as well. A message that answers none is skipped, as RFC 7766 §7 has it. No reader
runs that nobody waits on, so dispose has nothing to stop. Connections are
counted, so a query still reading an old one never takes a new one for its own or
closes it, and a connection that breaks under a query still gives it one more try
on a new one. RFC 7828 §3.2.2 came along: a TIMEOUT of 0 that arrives with other
queries outstanding closes the connection once they are answered, and the idle
timer closes only a connection with nothing outstanding.
Merged as [Vanaheimr/Hermod#192](https://github.com/Vanaheimr/Hermod/pull/192).

---

## 88 — An escape in a SvcParam value was read as the characters that wrote it

*RFC 9460 §2.1*: "The SvcParamValue is parsed using the character-string
decoding algorithm (Appendix A), producing a value." For a key written as
keyNNNNN, "the decoded value SHALL be used as its wire-format encoding".
Appendix A names the algorithm as the one in RFC 1035 §5.1, where `\X` "is used
to quote that character so that its special meaning does not apply", and `\DDD`
"is the octet corresponding to the decimal number described by DDD".

`SVCB.TryParseFromJSON` and `HTTPS.TryParseFromJSON`, which the zone-file reader
calls for both types, take a value as it is written. They trim its quotes and
keep everything between them, backslashes included. So `key65280="a\"b"` holds
the four octets `a\"b` where it holds three, and `\034` is four octets rather
than one quote.

It is finding 56 again, in a second reader. That fix taught TXT's quoted-string
reader both forms of escape; the SVCB and HTTPS readers never used it and do not
decode anything.

**What it costs.** Hermod's writer does its half: it quotes a value and writes
`"`, `\` and every octet outside 0x20–0x7E as `\DDD`, which
`A_SvcParam_Value_Escapes_Exactly_What_Is_Not_Printable` pins. So a record that
Hermod writes into a zone file comes back with a different value when Hermod
reads the file: nine octets became twenty-seven in the round-trip tracker. Any
SvcParam that needs an escape — a quote, a backslash, a control or non-ASCII
octet — changes on its way through a zone file, and the RDATA on the wire with
it.

**How it was found.** Closing the two `records` mutants of the parameter
splitter's quote test on 2026-10-30 (MUTATION.md, *One row per mutant*). The
tests written for them could only ask which parameters a value with an escaped
quote produced, not what the value held, because the value still had its
backslash in it.

**Repro**: `SvcParamValueDecodingTests`, each case for SVCB and for HTTPS: an
escaped quote inside a quoted value, decimal escapes at both ends of the range
and for the backslash, and Hermod's own round trip. Six trackers, red at
`4f116936`, pass from `cbdd1bb1` on. Two controls, values with nothing to
decode, pass.

**The fix**: SVCB and HTTPS share one presentation reader and writer,
`SVCParameterPresentation`, where each had its own copy. The reader takes each
value as RFC 9460 Appendix A's character-string, quoted or contiguous, and
decodes both of RFC 1035 §5.1's escapes before it does anything else with it. A
decimal escape must have three digits and name an octet, 255 at most; a value
that ends in a backslash, or an unquoted one with a bare quote in it, is refused
rather than guessed at. Together with finding 89, merged as
[Vanaheimr/Hermod#191](https://github.com/Vanaheimr/Hermod/pull/191).

---

## 89 — A SvcParam value was kept as the text that wrote it, not in its key's wire format

*RFC 9460 §2.1*: "The SvcParamValue is parsed using the character-string
decoding algorithm (Appendix A), producing a value. The value is then validated
and converted into wire format in a manner specific to each key." §7 gives the
formats. For "port": "The wire format of the SvcParamValue is the corresponding
2-octet numeric value in network byte order." For "alpn": "The wire-format value
for "alpn" consists of at least one alpn-id prefixed by its length as a single
octet". For the address hints: "a sequence of IP addresses in network byte
order". And for "mandatory" (§8): "In wire format, the keys are represented by
their numeric values in network byte order, concatenated in strictly increasing
numeric order."

Hermod's SVCB and HTTPS readers keep every value as the ASCII of its text.
`port=443` goes on the wire as the three octets `443` rather than the two of
0x01BB; `alpn=h2,h3` as the five octets `h2,h3` rather than the six of
`\002h2\002h3`; an address hint as its dotted text. The writer does the converse:
a port read off the wire as 0x0035 is written `port="\0005"` rather than
`port=53`, and `alpn` as its length octets escaped.

**What it costs.** Every SVCB or HTTPS record Hermod reads from a zone file, or
from the "data" field of a DNS JSON answer, which goes through the same reader,
carries values in the wrong format when it is served or cached: a port of three
octets is malformed for any client that reads it. And every such record Hermod
reads off the wire and writes into a zone file is written in a form that any
other implementation reads as different octets. Hermod's own round trip held,
because the reader and the writer made the same mistake, and so did every test
until now: they compared Hermod's text with Hermod's text, or counted
parameters.

**How it was found.** Writing finding 88's trackers on 2026-10-30. The reader
that kept the backslashes kept everything else as text as well, and a port's
format is the first thing §7 has to say.

**Repro**: `SvcParamTestVectorTests`, RFC 9460 Appendix D.2's nine ServiceMode
vectors, each for SVCB and for HTTPS and in both directions: the presentation
form must read as the wire format the RFC prints beside it, and the wire format
must be written in the key's own presentation and read back unchanged. Of the 34
cases, 26 are trackers, red at `4f116936` and passing from `cbdd1bb1` on.
Figure 6, a decimal escape, is finding 88's, and Figure 10's two spellings of an
escaped comma need both fixes. Figures 3 and 5, which need neither, pass.

**The fix**: the reader of finding 88 converts each decoded value into its key's
wire format, as §7 and §8 give them. `mandatory` becomes the numbers of the keys
it lists, sorted, and may list neither itself nor a key twice. `alpn` is split as
Appendix A.1's value list, where `\,` is a comma inside an alpn-id, and each id
goes out behind its length. `no-default-alpn` takes no value. `port` is two
octets, and the address hints are addresses of their own family in network byte
order. A key written as keyNNNNN stays opaque whatever its number, because §2.1
says the decoded value "SHALL be used as its wire-format encoding" for that form;
that is how §7.1.1 can offer `key1=\002h2` for an alpn-id the list cannot carry.
The writer gives each key its own presentation, `port=53` and `alpn="h2,h3-19"`,
and falls back to keyNNNNN with the octets escaped where they are not a valid
value of their key, so nothing is lost either way. Merged as
[Vanaheimr/Hermod#191](https://github.com/Vanaheimr/Hermod/pull/191).

---

## 90 — Two of RFC 9460's failure vectors were read as records

*RFC 9460 §2.1*: "Each SvcParamKey SHALL appear at most once in the SvcParams",
and in presentation format "keys MUST NOT be repeated". *§8*, of "mandatory":
"For self-consistency (Section 2.4.3), listed keys MUST also appear in the
SvcParams." *§2.4.3*: "Clients MUST reject any RR whose recognized SvcParams are
not self-consistent and MAY reject the entire RRset. To help zone operators
avoid this condition, zone-file implementations SHOULD enforce self-consistency
as well." Appendix D.3 turns both into test vectors, "not compliant with this
document": `key123=abc key123=def` (Figure 11) and `mandatory=key123` with no
key123 beside it (Figure 14).

Hermod's SVCB and HTTPS readers took both. Since finding 89 they checked every
value against its key's format, and they refused the other four figures of D.3,
each of which is one value its key cannot take. Figures 11 and 14 are not about
one value. They are about the SvcParams together, and the reader converted each
SvcParam on its own and appended it to a list: nothing looked at what was
already in it. §7.1.1's own self-consistency rule went the same way: "When
"no-default-alpn" is specified in an RR, "alpn" must also be specified", and
`no-default-alpn` alone was read.

**What it costs.** A key written twice goes on the wire as two SvcParams with
one key, side by side. §2.2 tells every client to "consider an RR malformed" if
its "SvcParamKeys are not in strictly increasing numeric order", and then "the
client MUST reject the entire RRset and fall back to non-SVCB connection
establishment". So one duplicated key in one record of a zone file switches off
every SVCB or HTTPS record of that name for every client that follows the RFC,
and the server that loaded the file gave no sign of it. A mandatory key the
record does not hold costs the record rather than the RRset, by §2.4.3. Both are
the mistake §2.4.3 asks zone-file implementations to catch, because the zone
operator is the only party who can still correct it.

**How it was found.** Reading `SVCParameterPresentation.Read` during the mutation
sweep of Hermod#191 on 2026-11-02, to classify its survivors (MUTATION.md, *The
result: the SvcParam presentation, measured again*). A mutant can only alter a
check that exists, so no survivor points at this one. What showed it was the
absence of a check for anything spanning two SvcParams, next to a check for
everything inside one.

**Repro**: `SvcParamFailureVectorTests`, all six figures of Appendix D.3, each
for SVCB and for HTTPS. Figures 11 and 14 are trackers, red at `cbdd1bb1` and
passing from `f11dad26` on; the other four were refused all along and pass, and a control reads Figures 14 and 16 written
compliantly. `A_No_Default_Alpn_Without_Alpn_Is_Refused` tracks §7.1.1's rule.
Six tracker cases in all.

**The fix**: `SVCParameterPresentation.Read` looks at the SvcParams together
once each has been read. A key written twice is refused whichever form names it,
since `alpn` and `key1` are one key. In ServiceMode a key that `mandatory` lists
and the record does not hold is refused too, read from the wire format so that
`key0=` is held to it as well, and so is `no-default-alpn` without `alpn`.
AliasMode is exempt from those two: §2.4.2 has "recipients MUST ignore any
SvcParams that are present" there, and "Zone-file parsers MAY emit a warning",
which is not a refusal. `SvcParamOpaqueFormTests` gave its three malformed
`mandatory` values the keys they list, so what they ask about is still the
writer's fallback and not self-consistency. Merged as
[Vanaheimr/Hermod#209](https://github.com/Vanaheimr/Hermod/pull/209).

---

## 91 — A connection that ended in the middle of an answer failed every query on it, and asked none again

*RFC 7766 §6.2.4*: "DNS clients SHOULD retry unanswered queries if the connection
closes before receiving all outstanding responses. No specific retry algorithm is
specified in this document."

Both stream clients did retry, once and on a new connection, when a connection
broke under a query: a reset, a write that fails, a stream that ends where the
next message's length should be. `DNSStreamPipeline.ReadOneAsync` ended such a
connection as `Broken`, and the client asked again. The one place it did not was
a stream that ends inside a message: the length has been read, part of the body
has arrived, and then a read returns 0. That branch ended the connection as
`Failed`, and the client handed `Failed` to its callers as it was. The comment
just above the loop said the opposite: "The connection goes instead, and every query
still on it may be asked again on a new one." A reset at the same point, an
`IOException`, was asked again. Only the orderly close was not.

The branch was older than the pipeline. At `4f116936` both clients already
returned `Failed` for a read of 0 inside a body. What finding 87 changed was how
many queries it ended. `End(Connection, Failed)` ended every query outstanding on
the connection: the one whose answer was cut off, and every one pipelined beside
it, whose answers had not begun.

**What it costs.** A server that closes in the middle of an answer, because it
is restarting or shedding load, or because a middlebox gave up on the flow, turns
into a failure for every query on that connection. A new connection would have
answered them. Most of the cost falls on queries that had received nothing at
all, which are §6.2.4's "unanswered queries" in the plainest sense. The client
gives up on them because of an answer that was not theirs.

**How it was found.** Reading `DNSStreamPipeline.ReadOneAsync` during the
mutation sweep of Hermod#192 on 2026-11-02, to classify the survivors of the
streams slice (MUTATION.md, *The result: the stream clients, measured*). The
comment and the branch under it disagree, and the trackers settled which of the
two the code does.

**Repro**: `ConnectionTeardownTests`. Its server tells its connections apart.
Here it sends the length of an answer and half of its octets, and closes.
`A_Query_Whose_Answer_Was_Cut_Off_Is_Asked_Again_On_A_New_One` asks one query.
`A_Pipelined_Query_Is_Asked_Again_When_Another_Answer_Is_Cut_Off` pipelines a
second query beside it, and that one receives nothing. Each runs over TCP and
over DoT: four tracker cases, red at `cbdd1bb1` and passing from `f11dad26` on.
The controls beside them pass. They cover a connection closed or reset between
queries, and a server that ends
every connection it is given, which gets the query and one retry and no more.
*RFC 7858 §7*: "To minimize state on DNS servers and connection startup time,
clients SHOULD minimize the creation of new TCP connections."

**The fix**: a read of 0 inside a message ends the connection as `Broken`, as a
reset at the same point does, and every query on it gets the one retry a reset
gives it. Hermod's own `DNSTCPTeardown_Tests` pins the single query over TCP.
Merged as
[Vanaheimr/Hermod#210](https://github.com/Vanaheimr/Hermod/pull/210).

---

## 92 — A TIMEOUT 0 outlived the connection it arrived on

*RFC 7828 §3.1*: TIMEOUT is "an idle timeout value for the TCP connection".
*§3.3.2*: "Servers MUST specify the TIMEOUT value that is currently associated
with the TCP session." *§3.2.2*: "A DNS client that receives a response that
includes the edns-tcp-keepalive option with a TIMEOUT value of 0 SHOULD send no
more queries on that connection and initiate closing the connection as soon as it
has received all outstanding responses." And for the connection that comes after
it, *RFC 7766 §5*: "If the resolver already has an open TCP connection to the
server, it SHOULD reuse this connection."

Each stream client had one `DNSKeepalivePolicy` for its whole life, and the
policy kept the last timeout a server advertised in `ServerTimeout`. Finding 37
made a response without the option re-arm the timeout in force rather than
withdraw it. That is right for the connection that advertised the timeout, but
nothing reset the timeout when that connection went. After a TIMEOUT 0, every
later response without the option applied the 0 again, to whichever connection
the client held by then. A new connection that never mentioned keepalive was
closed after its first answer, and so was the one after it. The client opened
one connection per query, with a TCP handshake each and on DoT a TLS handshake
each. That lasted for the life of the client, or until a response named a
timeout other than 0. This half predated the pipeline: at `4f116936` there was
already one policy per client, and it already kept the 0.

Since finding 87 the close could also land on a connection that was still being
opened. A TIMEOUT 0 with other queries outstanding made the next query wait for
them under the stream lock, close the connection, and open a new one. The answer
to the last outstanding query was read on the old connection and went through
`ApplyAsync`, which still found the 0 in force. It then closed "the" connection
without taking the lock. By then that was the new connection, often in the
middle of being opened, and the query that opened it failed without being
written. Over TCP that happened in every run of the tracker below. Over DoT it
happened less often, because the TLS handshake usually outlasted the close. Before the pipeline,
`ApplyAsync` ran under the lock and could only reach the connection its own
answer came on.

**What it costs.** A TIMEOUT 0 is RFC 7828 §3.3.2's way for a server to say its
resources are low. A server that sends it once has no reason to send it again on
a connection it accepts later. From that one response on, the client stops
reusing connections, against RFC 7766 §5 and, on DoT, against RFC 7858 §7's
"clients SHOULD minimize the creation of new TCP connections". That is the
opposite of what a server short of resources asked for. A query asked while the
0 drains can also fail outright, against a server that would have answered it.

**How it was found.** Running the streams slice's new tests over and over before
the replay, on 2026-11-02. A test that asked a third query while a TIMEOUT 0
drained passed on its first run and then failed over TCP on every run after it:
the third query never reached the server. With the client's log attached, two
closes showed up, the waiting query's and the answer's. Whether the second one
came before or after the reconnect decided which way the run went.

**Repro**: `PipelinedKeepaliveTests`.
`A_Connection_That_Never_Sent_Timeout_Zero_Is_Not_Closed_For_The_One_That_Did`
asks three queries one after another. The first connection answers with TIMEOUT
0 and the second without the option, and the client opens three connections
where two would do. That result is deterministic.
`A_Query_Asked_While_A_Timeout_Zero_Drains_Is_Answered_On_The_Next_Connection` is
the pipelined case. Either the query asked meanwhile failed, or it was answered
and the query after it went out on a third connection; the tracker was red in
both cases. Each runs over TCP and over DoT: four tracker cases, red at
`cbdd1bb1` and passing from `f11dad26` on, ten runs in a row.
`After_Timeout_Zero_No_Query_Goes_Out_On_The_Connection_And_Its_Outstanding_Answer_Is_Waited_For`
pins the part of §3.2.2 that worked, and passes.

**The fix**: `DNSKeepalivePolicy` knows which connection it speaks for. The
client tells it when it counts a new connection, and what the server said about
the last one is forgotten. A response read on a connection that has been
replaced is ignored, and the idle timer remembers the connection it was armed
for. A TIMEOUT of 0 marks its connection. The answer that brings it closes the
connection itself only if nothing is outstanding and it gets the stream lock
without waiting; otherwise the next query finds the mark, waits for the
outstanding answers under the lock, and closes it. The policy closes nothing
without the lock any more, so its close can no longer land in the middle of a
connect. The drain moved out of both clients into the policy, whose remarks say
why it is shared: it had been written into each client before. Hermod's own
`DNSTCPKeepalive_Tests` pin both halves over TCP. Merged as
[Vanaheimr/Hermod#211](https://github.com/Vanaheimr/Hermod/pull/211).

**What that does not change.** One close still runs without the lock: the
reader's, when a read fails. `DNSStreamPipeline.ReadOneAsync` hands
`CloseConnectionOf` the number of the connection it was reading, and the client
closes its connection if that number is still the current one. The check and
the close are two steps. After a reset the next query does not wait for the
reader: it finds the connection gone, counts a new one and opens it under the
lock. A reader held up between its check and its close then closes the new
connection instead of its own. Nothing between the two steps yields, so only a
preemption at exactly that point opens the window, and no test can ask for it
from outside. A pause of 500 ms planted there by hand showed the cost, over TCP
and over DoT, three runs of three each. The second query's answer was lost with
its connection, and the query was asked again on a third one. With the second
handshake held open in the certificate validator, the close landed in the
middle of the connect: nothing reached the server on the second connection, and
both queries were asked on a third. Without the pause every run used two
connections. Read from the code, not run: over TCP, a close that lands while
the connect itself is still pending fails the query outright, because the
client ignores the failed connect and reads the field the close emptied. A FIN
in place of the reset does not open the window: the old connection still looks
connected, the next query is written on it, and the reader's close ends it with
the rest. This has no number and no tracker, because a tracker has to fail at
the pin and this one would fail only with the pause planted.

From `0f595ac4` on, [Vanaheimr/Hermod#219](https://github.com/Vanaheimr/Hermod/pull/219)
closes the window. Each client keeps the connection it last opened as one
object, written under the lock once the connection is made: its number and its
TcpClient, and on DoT its TLS stream. A close by number closes that number's own
TcpClient, and empties the field only if the field still holds it. `StreamOf`
hands out that number's own stream. With the same pause planted after the
TcpClient is picked, every run used two connections, over TCP and over DoT,
with the held handshake and with the FIN.

---

## 93 — Two names that differed only in the case of a letter above ASCII were taken for one

*RFC 6762 §16:* "The simple rules for case-insensitivity in Unicast DNS [RFC1034]
[RFC1035] also apply in Multicast DNS; that is to say, in name comparisons, the
lowercase letters "a" to "z" (0x61 to 0x7A) match their uppercase equivalents "A"
to "Z" (0x41 to 0x5A)." And then: "No other automatic equivalences should be
assumed. In particular, all UTF-8 multibyte characters (codes 0x80 and higher) are
compared by simple binary comparison of the raw byte values." *RFC 6763 §4.1.1*
gives an instance name "arbitrary Net-Unicode text", accented characters named
among what it may hold.

`DNSServiceName` keeps the rule: its `Equals` and `GetHashCode` fold `A` to `Z`
and nothing else, with §16 cited beside them. The multicast code mostly compared
names its own way, with `ToLowerInvariant` and `StringComparison.OrdinalIgnoreCase`.
Both fold every letter Unicode gives a case, `É` to `é` among them, and even
KELVIN SIGN to an ASCII `k`. They keyed the client's cache and the responder's
conflict check by RRset (`MulticastDNSRecordExtensions.RRSetKey`), the browser's
instances (`MulticastDNSBrowser.Key`), and the names a probing responder compared
with a rival's probe or a response. Wherever one of those met
`DNSServiceName.Equals`, the two disagreed about a name with a letter above ASCII
in it.

**What it cost.** Each tracker pairs `Café` with `CafÉ`, which differ in one
letter's case, `C3 A9` against `C3 89`:

- A browser heard both services and reported one. The second one's records
  landed on the first one's instance, where they described nothing: the instance
  took its SRV record from the cache by its own name, and `Apply`, which compared
  by `DNSServiceName` again, found a TXT record for another name and dropped it.
- An announcement for `CafÉ._qtest._tcp.local.` with the cache-flush bit set
  expired the TXT record of `Café._qtest._tcp.local.` a second later. One host's
  announcement deleted another host's data.
- A responder that held `Café.local.` read another host's address for
  `CafÉ.local.` as a §9 conflict, and gave up its name.
- A responder still probing `Café.local.` lost the §8.2 tie-break to a rival
  probing `CafÉ.local.` with later data, and gave up its name too.

Each of them treated as one name what §16 says are two. Two of them cost a host
its name, which it then had to probe for again under another.

Read from the code and not run: a publication holding two unique names that
differed this way probed only one of them (`DistinctBy` on the lowercased name),
and the additional records of an answer and the browser's addresses for a host
matched names with `OrdinalIgnoreCase` too.

**How it was found.** By the second mutation sweep of the multicast block, at
`0f595ac4` (MUTATION.md, *The result: multicast after findings 78 to 85*).
`MulticastDNSBrowser.cs:965`, `Apply`'s `return false` for a record that matches
none of its cases, survived as `true`. Every caller hands `Apply` records it chose
by the instance key, and each of `Apply`'s cases compares the same name again, so
the row is reachable only where the two comparisons disagree. They disagree on a
letter above ASCII, and reading the rest of the block for the same pattern found
the other three.

**Repro**: four trackers, red at `0f595ac4` and passing from `c5b4ce08` on. Each
passes beside a control for the case §16 does fold, an ASCII letter:

- `MulticastBrowserConformanceTests.Instance_Names_That_Differ_Above_Ascii_Are_Two_Instances`,
  whose control is `Instance_Names_Match_Without_Regard_To_Case`;
- `MulticastQuerierConformanceTests.Cache_Flush_Reaches_Only_What_Section_16_Calls_The_Same_Name`;
- `MulticastConflictConformanceTests.A_Rival_Probe_Takes_Only_What_Section_16_Calls_The_Same_Name`;
- `MulticastConflictConformanceTests.A_Response_Conflicts_Only_With_What_Section_16_Calls_The_Same_Name`.

The suite's `RawDnsWriter.Name` used to write labels in ASCII, which turns `É`
into `?`. It writes UTF-8 now, which for every name it wrote before is the same
octets.

**The fix**: every name comparison in `DNS/Multicast` folds the way
`DNSServiceName.Equals` does. `RecordKey`, `RRSetKey`, the browser's `Key` and
`SameName`, the responder's `SameName` and `MulticastDNS.IsLocalName` fold with
`DNSServiceName.ASCIICaseFold`. The responder groups its names for the probe and
the conflict checks by `DNSServiceName` itself, and tells a publication's names
apart by `DNSServiceName.Equals`, so both of two names that differ above ASCII are
probed. `IsLocalName` changed nothing observable, since no letter of its suffixes
has a non-ASCII capital that `ToLowerInvariant` folds onto it, but no comparison in
the block folds beyond ASCII any more. Hermod's own `Keys_FoldOnlyAsciiLetters`
pins the keys to `IsSameRRSet`: `CAFé` is `Café`, `CafÉ` is not, and KELVIN SIGN
is no `k`. Merged as
[Vanaheimr/Hermod#228](https://github.com/Vanaheimr/Hermod/pull/228).

---

## 94 — A response heard before the first probe cost the name

*RFC 6762 §8.1:* "During probing, from the time the first probe packet is sent until
250 ms after the third probe, if any conflicting Multicast DNS response is received,
then the probing host MUST defer to the existing host". And of the time before that:
"Apparently conflicting Multicast DNS responses received *before* the first probe
packet is sent MUST be silently ignored (see discussion of stale probe packets in
Section 8.2, "Simultaneous Probe Tiebreaking", below)." §8.2 explains why a packet
may be stale: it may have been sent "moments ago by this host itself, before some
configuration change", and been "echoed back after a short delay by some Ethernet
switches and some 802.11 base stations".

Hermod's responder enters the state `Probing` before the random delay §8.1 puts
ahead of the first probe, 0 to 250 ms, and sets the publication's `ProbeStarted`
when it sends that probe. Its response handler took a probing publication whose
first probe was out through §8.1's check: any record at the name, of any type, is a
conflict. One whose first probe was not out yet fell through to the check §9 makes
once probing is over: a record of the same name, type and class with other rdata
is a conflict. So in the delay before the first probe, another address for the name
cost the responder the name.

**What it cost.** The publication ended in `Conflict` without one probe on the
wire. A response the probes would have shown to be stale — an old announcement of
this host's, echoed back, or one from a host that has since left the link — took
the name before anyone had been asked whether it was in use.

**How it was found.** By the tests for the responder's open mutation rows
(MUTATION.md, *The responder's thirty-seven*). Lines 598 and 599 set
`ProbeStarted`, and the test written to reach them is §8.1's: from the first probe
on, a record of any type at the name is a conflict, and before it a record of
another type is not. A third case, another address before the first probe, was
red.

**Repro**: `MulticastConflictConformanceTests.A_Response_Heard_While_Probing_Counts_From_The_First_Probe_On`,
the case "Before the first probe, another address for the name is ignored", red at
`c5b4ce08` and passing from `cdc03cc6` on. At `c5b4ce08` it ended in `Conflict` where
§8.1 asks for `Published`. It runs on the test's clock
with the delay before the first probe fixed at 100 ms, and hears the response inside
it. Its two other cases pass: a record of another type before the first probe is
ignored, and one after it is a conflict.

**The fix**: the response handler skips a probing publication whose first probe is
not out yet, so nothing heard before that probe is a conflict. Hermod's own
`Probing_IgnoresResponsesBeforeTheFirstProbe` had heard only a record of another
type; it has a second case now, another address for the name, which ends in
`Conflict` without the fix. Merged as [Vanaheimr/Hermod#229](https://github.com/Vanaheimr/Hermod/pull/229).

---

## 95 — A record a browser kept alive was asked for once, at 80 %

*RFC 6762 §5.2:* "The querier should plan to issue a query at 80% of the record
lifetime, and then if no answer is received, at 85%, 90%, and 95%. If an answer is
received, then the remaining TTL is reset to the value given in the answer, and this
process repeats for as long as the Multicast DNS querier has an ongoing interest in
the record. If no answer is received after four queries, the record is deleted when
it reaches 100% of its lifetime." And: "a random variation of 2% of the record TTL
should be added, so that queries are scheduled to be performed at 80-82%, 85-87%,
90-92%, and then 95-97% of the TTL." The section introduces it with "This document
recommends the following specific strategy."

Hermod's browser looks after its instances on a tick, once a second. On the first
tick after 80 % of a pointer's lifetime it marked the instance as asked about and sent
the query; the mark went only when the pointer was heard again. So an unanswered
query at 80 % was the only one: none followed at 85, 90 or 95 %. And the 80 % had no
random variation, so every browser on the link that heard the same announcement asked
within the same second.

**What it cost.** With four queries a record outlives three lost packets; with one, it
outlived none. A multicast query or its answer lost on the link, and a service that
was still there was removed from the browser when its pointer reached 100 %. It came
back with the next browse query, and those are spaced up to an hour apart (§5.2). And
the browsers that asked together are §5.2's reason for the variation: their queries
arrived together, and so did the answers.

**How it was found.** By the tests for the browser's open mutation rows (MUTATION.md,
*The client's twenty-nine and the browser's twenty-eight*). Line 741 set the mark,
and the test written to reach it asks whether the query at 80 % is sent again on every
tick. It was not; but neither was one sent at 85 %.

**Repro**: `MulticastBrowserConformanceTests.An_Unanswered_Query_At_Eighty_Percent_Is_Followed_By_Three_More`,
red at `cdc03cc6` and passing from `3050ab75` on. At `cdc03cc6` a pointer of 100 seconds,
never answered again, drew one browse query by 83 seconds and still one by 88, 93 and
98, where §5.2 plans four. The clock is the test's, and each moment lies past the end
of its window of 2 %.

**The fix**: an instance counts the queries sent in its pointer's lifetime, up to
four, and asks at 80 % and then 5, 10 and 15 % of the lifetime later, each time with a
random variation of up to 2 % drawn anew. Hearing the pointer again starts the count
over. Hermod's own `Refresh_AsksAgainAtEightyFiveNinetyAndNinetyFivePercent_WhileUnanswered`
looks for each query past the end of its window, and for no fifth. Merged as
[Vanaheimr/Hermod#230](https://github.com/Vanaheimr/Hermod/pull/230).

---

## 96 — Records of another class answered lookups and made instances

*RFC 1034 §3.7.1:* "A standard query specifies a target domain name (QNAME), query
type (QTYPE), and query class (QCLASS) and asks for RRs which match." Of the class
field: "<any class> matches just that class (e.g., IN, CH)." The questions of a
lookup by Hermod's Multicast DNS client are of class IN, and so is a browser's
question for its service type.

The client took a record as the answer to a waiting lookup when its name and type
matched, and answered a lookup from its cache by name and type as well. Neither
looked at the class. So an address of class CH for the name was the answer to a
lookup of class IN, when it arrived while the lookup waited and when it was in the
cache, and an NSEC record of class CH ended a lookup as a denial.
`MulticastDNSQuestion.Matches`, which does compare classes, was not what the client
asked. The browser took the records the client heard in the same way, by name and
type: a service announced in class CH, its pointer, SRV record and address, became
an instance and was reported.

**What it cost.** Records of another class, CH or HS, which name other namespaces
than the Internet's, were handed to the caller as hosts and services on the link. A
host that multicast records of another class, by mistake or on purpose, supplied
answers to lookups and browsers that had asked for something else.

**How it was found.** By the tests for the message's open mutation rows (MUTATION.md,
*The message's twenty-seven and the helpers' thirty-three*). `MulticastDNSMessage.cs:88`
is the class comparison in `MulticastDNSQuestion.Matches`, and the test first written
for it went through the client. It failed: the client never calls that method, and its
own match had let the address of class CH through.

**Repro**: `MulticastQuerierConformanceTests.An_Address_Of_Another_Class_Does_Not_Answer_A_Lookup`,
both cases red at `3050ab75` and passing from `a12603df` on: an address of class CH, heard
while a lookup of class IN waited or cached before it, came back as the lookup's
answer. And `MulticastBrowserConformanceTests.A_Service_Announced_In_Another_Class_Is_No_Instance`,
red at `3050ab75` and passing from `a12603df` on: the service announced in class CH was an
instance, and was reported.

**The fix**: the client takes records of class IN only: as a waiting lookup's
answers, denials and additional records, as the cache's answers and the records it
relates to them, and as the known answers a query lists. The browser ignores records
of another class as they are heard and as they expire, and reads the cache through
one filter for class IN. Hermod's own `Query_TakesOnlyRecordsOfClassIN` and
`Browser_TakesOnlyRecordsOfClassIN` hear records of class CH before a lookup, while one
waits and as a browser listens. Merged as [`a12603df`](https://github.com/Vanaheimr/Hermod/commit/a12603df615248c8e1e13a72e99e1960bd77f1d8), a fast-forward of Hermod's master.

---

## 97 — A browser took its own IPv6 query for another host's, and skipped every second query

*RFC 6762 §7.3:* "If a host is planning to transmit (or retransmit) a query, and it
sees another host on the network send a query containing the same "QM" question, and
the Known-Answer Section of that query does not contain any records that this host
would not also put in its own Known-Answer Section, then this host SHOULD treat its
own query as having been sent."

A host hears its own multicasts: Hermod's UDP transport turns multicast loopback on,
so that a responder and a client of one host hear each other. The client therefore
handed a multicast query to its browsers only when the query's source was not among
the transport's `LocalAddresses`. The UDP transport lists there the addresses of the
interfaces it uses, but not their IPv6 link-local addresses: `IncludeLinkLocalIPv6`
is off by default, because a link-local address is of little use to a caller without
its scope. A query to FF02::FB leaves from the interface's link-local address,
though. So the IPv6 copy of each of the host's own browse queries came back from an
address the list did not hold, and the browser took it for another host's query. It
treated its next query as sent, and did not send it.

**What it cost.** On every host with IPv6 on its interfaces, a browser sent every
second query of §5.2's series: at 0, 3, 15, 63 seconds, where §5.2's intervals of
"at least one second" doubling give 0, 1, 3, 7, 15, 31, 63. A service the browser had
not yet heard of, because it started later or its announcements were lost, was found
that much later. Over IPv4 the copy came back from an address the list holds, so a
host without IPv6 was not affected.

**How it was found.** By the tests for the UDP transport's open mutation rows
(MUTATION.md, *The transport's sixty*). Rows 72 and 206 decide which addresses
`LocalAddresses` lists, and inside Hermod the client's check for its own queries is the
one place that reads the list. A browser on the host's own sockets showed what the
check misses.

**Repro**: `MulticastSocketConformanceTests.A_Browser_Does_Not_Take_Its_Own_Query_For_Another_Hosts`,
red at `a12603df` and passing from `d906af2d` on. The series is shortened to 200 ms,
doubling, and over IPv4 the browser asked at 0 and 600 ms only, where 0, 200, 600 and
1400 ms were due. With `IncludeLinkLocalIPv6` set on the transport the same test
passed. It is in the `Multicast` category: it needs an interface that is up, can
multicast, and carries an IPv4 address and an IPv6 link-local address.

**The fix**: the transport says which addresses are the host's own, and the client
asks it rather than the list. `IMulticastDNSTransport.IsOwnAddress` asks
`LocalAddresses` by default, as before; the UDP transport answers it with every
address of the interfaces it uses, link-local ones included, and with the configured
local addresses. `LocalAddresses` is unchanged: it is what a caller may advertise.
Hermod's own `Browser_DoesNotTakeItsOwnIPv6QueryForAnotherHosts` browses over the
host's sockets and counts four queries where the old check let two through. Merged as
[`d906af2d`](https://github.com/Vanaheimr/Hermod/commit/d906af2d08c4660dc5dcf4b9d15fc23ffee9d675), a fast-forward of Hermod's master.

---

## 98 — A TTL that a class had the number of was read as that class, and a list of mnemonics as one

*RFC 1035 §5.1* writes a record as `[<TTL>] [<class>] <type> <RDATA>` or
`[<class>] [<TTL>] <type> <RDATA>`, and says: "Class and type use the standard
mnemonics, TTL is a decimal integer." *RFC 3597 §5* adds `CLASSnn` and `TYPEnnn`
for the values that have no mnemonic, and gives the reason:

> This convention allows types and classes to be distinguished from each other
> and from TTL values, allowing the "[\<TTL\>] [\<class\>] \<type\> \<RDATA\>" and
> "[\<class\>] [\<TTL\>] \<type\> \<RDATA\>" forms of [RFC1035] to both be
> unambiguously parsed.

Hermod's zone-file reader read a class, and a type, with .NET's `Enum.TryParse`
and then asked `Enum.IsDefined`:

```csharp
if (Enum.TryParse(Text, true, out Class) &&
    Enum.IsDefined(Class))
```

`Enum.TryParse` takes more than names. It takes a decimal, and it takes a
comma-separated list of names, whose values it combines with a bitwise OR.
`IsDefined` then asks only whether the result has a name.

- **A TTL that a class had the number of was read as that class.** The header
  tries the class before the TTL. In `x.example. 1 IN A 192.0.2.1` the 1 was IN,
  `IN` set it again, and the TTL was never filled: the record came out with the
  caller's default, or with zero. In `x.example. 3 A 192.0.2.1` the 3 was CH, and
  the record was in class CH. The same went for 2 (CS), 4 (HS), 254 (NONE) and
  255 (ANY). That was finding 23 again. Its fix removed the class reader's own
  fallback to a bare decimal, and its test used 3600, which no class has.
  `Enum.TryParse` had a fallback of its own, for the six that have names.
- **A list of mnemonics was read as one.** `A,MX` is 1 | 15, which is MX, and
  `IN,CH` is 1 | 3, which is CH, so a header with either read as a record of
  that type or class. The same reader decided an RRSIG's and a SIG's Type
  Covered, and a signature read from `RRSIG A,MX …` claimed to cover MX. The
  type bit map's reader did the same, and an NSEC read from `… NSEC
  next.example. A,MX` asserted that an MX exists. `TypeMnemonicTests` already
  asked the bit map about `A,NS`, and passed, because 1 | 2 is 3, which is MD,
  and Hermod has no name for MD.

BIND 9.20's `named-compilezone` reads the 3 and the 255 as TTLs, and refuses
`A,MX` and `IN,CH` as "unknown RR type".

**What it cost.** A zone that gave a record a TTL of one second, as a record
meant to change quickly may have, published it with the zone's default or with
zero. A TTL of three in front of a record with no class moved the record into
class CH, where no query of class IN finds it. A comma between two mnemonics,
which is a typo, became a record of a type nobody wrote, and under an NSEC a
denial that asserted a type.

**How it was found.** By the records block's second mutation sweep (MUTATION.md,
*The result: the resource records, measured again*). `ADNSResourceRecord.cs:690`
and `RRSIG.cs:291`, each `&&` read as `||`, survived. They differ from the
original only for a token that `Enum.TryParse` reads as a value no type has.
Asking which tokens those are turned up the ones it reads as values that do.

**Repro**: `MnemonicSyntaxTests`, twelve cases, red at `38f6a355` and passing
from `cf1e9954` on: six TTLs, each in three header orders; `A,MX`, `IN,CH` and
`In,Ch` in a header; `A,MX` as an RRSIG's and a SIG's Type Covered; and `A,MX`
in an NSEC's bit map.

**The fix**: a mnemonic is looked up by its name, with the case of its letters
ignored, and the four readers of a class or a type use the lookup:
`TryParseMnemonic` in `ADNSResourceRecord`, for the header's class and type, a
type bit map, and an RRSIG's or SIG's Type Covered. `CLASSnn` and `TYPEnnn` are
read as before. Hermod's own `Mnemonic_Tests` read the six TTLs in all three
orders and refuse the lists. Merged as
[`cf1e9954`](https://github.com/Vanaheimr/Hermod/commit/cf1e9954dd9f8e053c1b57d706c7d47e30fd32ef),
a fast-forward of Hermod's master, with findings 99 and 100.

Severity was **Medium**, as finding 23's was. A valid line read with the wrong
TTL, or in the wrong class, and nothing said so.

---

## 99 — A URI record's target was read as an HTTP URL

*RFC 7553 §4.4*: "This field holds the URI of the target, enclosed in
double-quote characters ('"'), where the URI is as specified in RFC 3986".
*§4.5* carries it on the wire as "the URI as a sequence of octets". And *RFC 3597
§3*: "servers MUST also exactly preserve the RDATA of RRs of known type, except
for changes due to compression or decompression where allowed by section 4 of
this memo."

Hermod's `URI` held its target as a `URL`, the type of its HTTP layer, and both
of its readers went through `URL.Parse`. That parser has two habits that serve
an HTTP client and were wrong here:

- **A text without `://` was given a scheme.** It runs
  `Text = $"https://{Text}"` first. A URI of RFC 3986 needs no `//`, and four of
  §1.1.2's eight examples have none. `mailto:John.Doe@example.com` came out as
  `https://mailto:John.Doe@example.com`, a different URI in different octets.
  A target with no scheme, which is no URI, came out as one: `example.com/x` as
  `https://example.com/x`, and a target of one octet, `a`, as `https://a`.
- **What it then could not take apart as scheme, host and path was refused.**
  `tel:+1-816-555-1212`, `news:comp.infosystems.www.servers.unix` and
  `urn:oasis:names:specification:docbook:dtd:xml:4.1.2` were each refused, in
  the presentation form and off the wire.

BIND 9.20 reads all of these and writes them back as they were, including the
two that are not URIs. RFC 7553's two MUSTs on the target are both about
emptiness, §4.4's "MUST NOT be an empty URI" and §4.5's length "greater than
zero", and that is what BIND enforces.

**What it cost.** A URI record exists to publish a URI of any scheme, and the
RFC's own wording (§4.4: "Resolution of the URI is according to the definitions
for the Scheme of the URI") assumes the scheme survives. A resolver built on
Hermod handed a client a mailto: it had rewritten into an https:, and dropped
the records whose scheme it could not fit into a URL. A server built on it
served RDATA that was not what its zone held, which RFC 3597 §3 forbids in so
many words, and an RRSIG over the original octets no longer verified over what
it served.

**How it was found.** By the records block's second mutation sweep. `URI.cs:199`,
`RDLength < 5` read as `<= 5`, survived: it refuses a target of one octet, and
the original read one. Reading what the original made of it gave `https://a`.

**Repro**: `UriTargetTests`, six cases red at `38f6a355` and passing from
`cf1e9954` on: the four examples of RFC 3986 §1.1.2 without `//`, a target with
no scheme, and a target of one octet. Each is read in the presentation form or
in the generic form, and its presentation and its octets are compared with what
was written. The other four examples and RFC 7553 §5.1's own passed throughout,
and are the control.

**The fix**: `URI.Target` is the text the record carries, read off the wire as
its octets and written back as them. The reader checks what RFC 7553 asks of
it, that the target is not empty and has at least one octet, and nothing more.
The constructor and `CacheURI` take a string, and keep their `URL` overloads.
Hermod's own `URI_Tests` carry RFC 3986's examples both ways and refuse an empty
target. Merged as
[`cf1e9954`](https://github.com/Vanaheimr/Hermod/commit/cf1e9954dd9f8e053c1b57d706c7d47e30fd32ef),
with findings 98 and 100.

Severity was **Medium**. It changed record content silently, which made finding
56 High, but on a type far fewer zones carry than TXT.

---

## 100 — Unless every string on a TXT line was quoted, a character-string was read with its escapes and quotes in it

*RFC 1035 §5.1*:

> \<character-string\> is expressed in one or two ways: as a contiguous set of
> characters without interior spaces, or as a string beginning with a " and
> ending with a ".

TXT's RDATA is "One or more \<character-string\>s" (§3.3.14), and a line may
write each of them either way. The same section gives the whole file two
escapes:

> `\X` where X is any character other than a digit (0-9), is used to quote that
> character so that its special meaning does not apply.

> `\DDD` where each D is a digit is the octet corresponding to the decimal
> number described by DDD.

So a backslash and a digit are three digits or nothing §5.1 defines, `\256` is
no octet, a backslash at the end of a string quotes nothing, and a quoted string
ends in a quote.

Finding 56 gave TXT a reader that knows the escapes, but only for quoted
strings, and only when every string on the line was one. The TXT reader did not
take its refusal for an answer:

```csharp
if (TryParseQuotedStrings(Data, out var quotedStrings))
    return new TXT(Name, DNSQueryClasses.IN, TimeToLive, quotedStrings);

return new TXT(Name, DNSQueryClasses.IN, TimeToLive, Data.Trim('"'));
```

The second line was meant for unquoted text, which the comment above it took to
be a single character-string with nothing to unescape. It is neither. It trimmed
the outer quotes and kept the rest as it lay, and everything the quoted reader
did not take reached it:
- **Strings without quotes.** `a b` is two character-strings, and Hermod read
  one, `a b`. `a\;b` is the three octets `a;b`, and Hermod kept the backslash,
  which was finding 56 again on the one path that finding left. So was
  `a\032b`.
- **A line that mixes the two.** `"a" b` is the strings `a` and `b`, and Hermod
  read one, `a" b`. `a "b c"` came out as `a "b c`.
- **A quoted string the quoted reader refused.** `"a\256b"` came out as the six
  characters `a\256b`, backslash and all, and a string whose closing quote was
  missing or quoted was taken as it stood. The quoted reader also took `\1`
  before a non-digit for `\X`, quoting the digit, so `"a\1x"` came out as `a1x`.

SPF's record type carries the same RDATA, and Hermod holds it as the one text
*RFC 7208 §3.3* makes of several strings: they "MUST be treated as if those
strings are concatenated together without adding spaces". SPF had no quoted
reader at all. It took the quotes off both ends and kept the rest:
`"v=spf1 a\;b -all"` kept the backslash, `"a\"b"` kept it in front of the
quote, and `"v=spf1 " "-all"` came out as `v=spf1 " "-all`.

BIND 9.20 reads every valid line here as the strings above, and refuses every
invalid one: `\256`, a backslash and one or two digits as "syntax error", a
backslash at the end as "unexpected end of input", and a string that never ends
as "unbalanced quotes".

**Two of the suite's own tests had pinned the wrong reading.** In
`MasterFileSyntaxTests`, `A_Semicolon_Behind_A_Backslash_Is_Not_A_Comment`
expected `v=DKIM1\; k=rsa` to be the one string `v=DKIM1\; k=rsa`, and
`An_Escape_Quotes_One_Character_And_Not_The_Rest_Of_The_Line` expected
`has\;semi ( more )` to be `has\;semi more`. Both were written for what the
master file's lexer does with an escape, and both asserted what the record
reader then made of the RDATA, which was this finding. BIND reads the lines as
`"v=DKIM1;" "k=rsa"` and `"has;semi" "more"`, and the tests now say so.

**What it cost.** A TXT written without quotes, or with some, was published
with other strings than the zone held: other boundaries, or a backslash and the
digits of an escape where the author meant one octet. RFC 6763 §6.3 encodes each
DNS-SD key/value pair "as its own constituent string", so two pairs written
`a=1 b=2` became one pair whose value had a blank in it. An SPF record written
with an escape, or as two strings, was published as a policy with characters the
policy did not have. A malformed line was read as something, where every other
implementation refuses the zone and says on which line.

**How it was found.** By the records block's second mutation sweep (MUTATION.md,
*The result: the resource records, measured again*). Four rows of the quoted
reader survived, `TXT.cs:564`, `:575`, `:588` and `:589`, and each of them is a
refusal: the reader saying no in another way, or saying yes with nothing to
show. A refusal that is overruled one line later cannot be told from another
refusal. Asking what overruled it turned up the path, and what else took it.

**Repro**: sixteen cases in `ZoneFileLexerTests`, red at `38f6a355` and passing
from `cf1e9954` on: `A_Character_String_The_Reader_Cannot_Finish_Is_Refused`,
seven lines BIND refuses; `Every_Character_String_Is_Read_Whichever_Way_It_Is_Written`,
five lines with a string written without quotes; and
`An_Spf_Record_Reads_Its_Character_Strings_As_Txt_Does`, four SPF lines.

**The fix**: one reader for every character-string, quoted or not, with both
escapes in both, `TXT.TryParseCharacterStrings`. A string without quotes ends
at a blank or at a quote, as in BIND, and whatever the reader refuses is
refused. TXT and SPF read zone-file RDATA through it, and SPF joins what it
reads. One path keeps the other reading on purpose. The JSON APIs write a TXT's
`data` two ways: Cloudflare in the presentation format, Google as the bare text,
the strings joined with nothing quoted (`"data":"v=spf1 a mx -all"`). Hermod's
DoH client writes Google's text down as one text before the zone-file reader
sees it, and `TryParseFromJSON` takes data that starts with a quote and reads to
the end as the presentation format, anything else as the text.
`TxtRejectionTests` asked that path about `"a" x "b"` and `"a" "b" x` and
expected one text each. They are the presentation format, three strings each,
and the test now says that too. Hermod's own `CharacterString_Tests` cover both
forms, the refusals, SPF and Google's text, and its live
`GoogleHTTPS_JSON_Tests` read charging.cloud's TXT as before. Merged as
[`cf1e9954`](https://github.com/Vanaheimr/Hermod/commit/cf1e9954dd9f8e053c1b57d706c7d47e30fd32ef),
with findings 98 and 99.

Severity was **Medium**. It changed what a valid line said, on the most widely
deployed record type there is, but only for lines written in the less common of
their two forms; and SPF's own type is one RFC 7208 has retired.

---

## 101 — A name below localhost, and localhost asked for another type, went to the configured server

*RFC 6761 §6.3* makes "localhost." special "and any names falling within
".localhost."". Item 3:

> Name resolution APIs and libraries SHOULD recognize localhost names as special
> and SHOULD always return the IP loopback address for address queries and
> negative responses for all other query types. Name resolution APIs SHOULD NOT
> send queries for localhost names to their configured caching DNS server(s).

Hermod's `DNSClient` kept this rule with one cache entry. `DNSCache` is created
holding an A and an AAAA for `localhost.`, and a query for `localhost.` found
them before anything was sent (`CacheBoundaryTests`,
`Localhost_Is_Answered_Without_Asking_Anyone`). Whatever the entry did not cover
went to the configured server, and what the server answered was the answer:

- **A name below localhost.** `www.localhost.` had no entry, and its A and AAAA
  queries were sent.
- **Another type.** The entry holds two RRsets, and since finding 74 the cache
  hands out the RRset asked for. An MX or a TXT query for `localhost.` found
  none, and was sent.
- **Localhost itself, without the entry.** A client made with
  `UseQueryCache: false` never looked, and a query with `ForceUpdate: true`
  looked past it. `SetDNSServers` empties the cache, so that nothing the old
  servers said outlives them, and the entry went with it: from then on that
  client sent `localhost.` too.
- **`NameResolution`**, which Hermod's other clients resolve through, took
  `localhost` as the loopback addresses before it asked anybody, by comparing the
  text. `localhost.` with the root's dot and `www.localhost` were host names to
  it. Without a DNS client it refused them, and with one it handed them over.

**What it cost.** Item 1 tells users that they "may assume that IPv4 and IPv6
address queries for localhost names will always resolve to the respective IP
loopback address". Through Hermod a configured server decided it: an
application that connected to `app.localhost` to reach its own machine
connected to whatever address that server returned. And every such name was
sent off the host, which item 3 asks a library not to do.

**How it was found.** While the client block was being measured a third time,
at `cf1e9954`. `NameResolution.cs` is new in the block, from
`8ba53f6e`, and no suite test reached it. Asking what it should answer for a
host turned up RFC 6761. The suite's one test of the rule asked the cache about
the one name the cache holds.

**Repro**: twelve cases in `SpecialUseNameTests`, red at `cf1e9954` and passing
from `56f2c957` on:
`A_Name_Below_Localhost_Is_The_Loopback_Address_And_Is_Not_Sent`, three names;
`Another_Type_Of_A_Localhost_Name_Is_A_Negative_Answer_And_Is_Not_Sent`, three;
`Localhost_Is_The_Loopback_Address_Without_The_Cached_Entry`, three clients; and
`NameResolution_Resolves_A_Localhost_Name_Without_Asking`, three hosts. Their
server answers every name with an address from the documentation ranges, and
each test ends with a name that is not special, which the same server answers.
`Localhost_In_Another_Case_Is_The_Same_Name` passed before the fix as well: the
cache finds its entry under `LocalHost.`, and the fix had to compare the same
way.

**The fix**: `SpecialUseNames`, one place that knows both names. It recognizes
them by the last label, comparing only A to Z without case (RFC 4343 §3), and
makes the answer: for a localhost name the loopback addresses for A and AAAA,
both of them for ANY, and NODATA for any other type. The answer is
authoritative, as the cache's entry for `localhost.` is, because it comes from
the specification. `DNSClient.Query` asks it before the cache and before the list
of servers, since none is needed. `NameResolution` takes every localhost name as
the loopback addresses itself, with a DNS client or without one, because the
client it is given may be a transport that carries every query to its server.
Hermod's own `SpecialUseNames_Tests` ask a `DNSClient` that has no server and no
cache. Merged as
[`56f2c957`](https://github.com/Vanaheimr/Hermod/commit/56f2c957f43469b54b57c014559cef7de74a6617),
with finding 102.

Severity was **Low (SHOULD)**.

---

## 102 — An "invalid" name went to the configured server

*RFC 6761 §6.4* makes "invalid." special, and every name below it. Item 3:

> Name resolution APIs and libraries SHOULD recognize "invalid" names as special
> and SHOULD always return immediate negative responses. Name resolution APIs
> SHOULD NOT send queries for "invalid" names to their configured caching DNS
> server(s).

Item 1 tells users that they "MAY assume that queries for "invalid" names will
always return NXDOMAIN responses", and item 4 has caching servers answer them
with NXDOMAIN.

Neither `DNSClient` nor `NameResolution` had anything for these names.
`host.invalid.` was sent like any other name, an address the server returned for
it was the answer, and `NameResolution` connected to it.

**What it cost.** A name below `.invalid` is what a program uses when it needs
a name that resolves nowhere. Through Hermod it resolved to whatever the
configured server said, and every lookup was sent off the host.

**How it was found.** With finding 101.

**Repro**: seven cases in `SpecialUseNameTests`, red at `cf1e9954` and passing
from `56f2c957` on: `An_Invalid_Name_Is_NXDOMAIN_And_Is_Not_Sent`, four names
and types, and `NameResolution_Refuses_An_Invalid_Name_Without_Asking`, three
hosts.

**The fix**: `SpecialUseNames` answers an "invalid" name with an authoritative
NXDOMAIN for every type, and `DNSClient.Query` asks it before anything else.
`NameResolution` refuses such a name with its `NameResolutionException` before
any DNS client is asked. Hermod's own `NameResolutionTests` had counted on the
old behaviour: they sent each client to a name below `.invalid` and asserted
that the stand-in DNS client was asked for it. They use `.test` now, which RFC
6761 §6.2 has a resolver send to its server like any other name, and so does the
SSH transport's test of the same kind. Merged as
[`56f2c957`](https://github.com/Vanaheimr/Hermod/commit/56f2c957f43469b54b57c014559cef7de74a6617),
with finding 101.

Severity was **Low (SHOULD)**.

---

## 103 — The server refused localhost and "invalid" names, and served what a zone held at them

Items 1 to 3 of each section of *RFC 6761 §6* are addressed to users,
applications and resolvers; findings 101 and 102 were Hermod's client. Items 4
and 5 are addressed to servers. *§6.3* item 5:

> Authoritative DNS servers SHOULD recognize localhost names as special and
> handle them as described above for caching DNS servers.

What item 4 describes is that caching DNS servers "SHOULD, for all such address
queries, generate an immediate positive response giving the IP loopback address,
and for all other query types, generate an immediate negative response". *§6.4*
item 5 says the same of "invalid" names, and item 4 has those answered with
"immediate NXDOMAIN responses for all such queries". Item 6 of both sections
tells operators that the answers are "defined by protocol specification" and
"cannot be modified by local configuration".

`AuthoritativeDNSRequestHandler` had nothing for either kind. It asked its zone
store, and the store knew these names only as names it held records at:

- **No record at the name.** The name was outside every zone served, and since
  finding 41 such a name is refused. `localhost.` and `www.localhost.` were
  REFUSED for A and AAAA, and so were an MX query for `localhost.` and every
  name below `.invalid`.
- **A record at the name.** The store served it. A zone holding an A of
  `192.0.2.97` at `localhost.` answered that address, and an A at
  `host.invalid.` made the name exist.

**What it cost.** Little where resolvers find the server by delegation: none of
them has a reason to ask it about localhost. It cost where a client is pointed
at the server directly, as a test network or a small installation does. That
client got REFUSED where RFC 6761 promises the loopback address or NXDOMAIN,
and one that takes REFUSED as "ask the next server" carried the name on, which
is the load item 4 is there to avoid. And a record at `localhost.` decided where
every program that asked this server connected when it meant its own machine.

**How it was found.** After findings 101 and 102, which took item 3 of §6.3 and
§6.4. The server items of the same sections were the next question, and the
suite had asked the server about no special-use name.

**Repro**: sixteen cases in `SpecialUseNameServerTests`, red at `56f2c957` and
passing from `c2f4bdde` on: `A_Localhost_Name_Is_The_Loopback_Address`, five
names and types;
`Another_Type_Of_A_Localhost_Name_Is_NoData`, four;
`An_Invalid_Name_Is_NXDOMAIN`, four;
`A_Configured_Record_Does_Not_Change_A_Localhost_Name`, two, against a second
server whose zone holds records at `localhost.`, `www.localhost.` and
`host.invalid.`; and `A_Configured_Record_Does_Not_Make_An_Invalid_Name_Exist`,
against the same server. Of the two negative answers, a localhost name asked
for another type is held to NODATA: the name has its addresses, and NXDOMAIN
would deny them. Every negative answer has to cite an SOA at or above the name,
as every other negative answer of this server does (*RFC 2308 §3*).

**The fix**: `SpecialUseZones` answers a localhost or an "invalid" name before
the zone is asked: the loopback address for A, `::1` for AAAA, both for ANY,
NODATA for any other type, and NXDOMAIN for an "invalid" name. An alias the zone
holds at a localhost name is not followed. Each negative answer cites the SOA
that *RFC 6303 §3* gives the empty zone a resolver serves for such a domain,
`@ 10800 IN SOA @ nobody.invalid. 1 3600 1200 604800 10800`, and the loopback
addresses carry the same 10800 seconds. A question in a class other than IN and
ANY is still the zone's. Merged as
[`c2f4bdde`](https://github.com/Vanaheimr/Hermod/commit/c2f4bddee7cf4471b636034e567dac8b46cb4703),
with finding 104.

Severity was **Low (SHOULD)**.

---

## 104 — A test name or a private-address reverse name the server served no zone for was refused

*RFC 6761 §6.2* item 5:

> Authoritative DNS servers SHOULD recognize test names as special and SHOULD,
> by default, generate immediate negative responses for all such queries,
> unless explicitly configured by the administrator to give positive answers
> for test names.

*§6.1* item 5 says the same of the private-address reverse-mapping names:
`10.in-addr.arpa.`, `16.172.in-addr.arpa.` to `31.172.in-addr.arpa.` and
`168.192.in-addr.arpa.`, "and any names falling within those domains".

A name the server serves is the configuration item 5 leaves room for, and
Hermod answered it as served: `conformance.test.`, the suite's own zone, is a
test name. Every other such name was outside every zone, and Hermod refused it,
as it has refused `example.com.` since finding 41. RFC 6761 wants a negative
answer for it.

Which negative answer is left open, but not entirely. After an NXDOMAIN, *RFC
8020 §2* has a resolver consider "all names and resource record sets (RRsets) at
or below that node" unreachable. A server that serves `conformance.test.`
cannot answer `test.` with NXDOMAIN, only with NODATA, and one that holds a PTR
at `5.1.168.192.in-addr.arpa.` answers `1.168.192.in-addr.arpa.` with NODATA
too.

**What it cost.** As with finding 103: little where resolvers find the server
by delegation, and a REFUSED that sent the name on where a client asked the
server directly.

**How it was found.** With finding 103.

**Repro**: thirteen cases in `SpecialUseNameServerTests`, red at `56f2c957` and
passing from `c2f4bdde` on:
`A_Test_Name_No_Zone_Is_Served_For_Is_A_Negative_Answer`, three names;
`A_Test_Name_Above_A_Served_Zone_Is_NoData`;
`A_Private_Address_Reverse_Name_No_Zone_Is_Served_For_Is_A_Negative_Answer`,
seven names; and `A_Private_Address_Reverse_Name_Above_A_Served_Name_Is_NoData`,
two. Each negative answer has to cite an SOA at or above the name. Two guards
pass and stay outside `KnownIssue`. `A_Served_Private_Address_Reverse_Name_Is_Answered`
asks for the PTR the server holds. `A_Name_Beside_The_Special_Ones_Is_Refused`
holds fifteen names at REFUSED: example names, of which §6.5 item 5 says
"Authoritative DNS servers SHOULD NOT recognize example names as special", and
names that only look special, such as `15.172.in-addr.arpa.`,
`016.172.in-addr.arpa.` and `mylocalhost.`.

**The fix**: where the zone store is not authoritative for a test name or a
private-address reverse name, `SpecialUseZones` gives the negative answer in
place of REFUSED, with the domain's RFC 6303 SOA: NXDOMAIN, or NODATA when the
store holds a name below the one asked. `InMemoryDNSZone` tells that through the
new `DNSZoneLookupResult.HoldsNamesBelow`, from an index of every name it holds
records at and every name above one. A label is the octet only as *RFC 1035
§3.5* writes it, "with leading zeros omitted", so `016.172.in-addr.arpa.` is no
private-address name. Merged as
[`c2f4bdde`](https://github.com/Vanaheimr/Hermod/commit/c2f4bddee7cf4471b636034e567dac8b46cb4703),
with finding 103.

Severity was **Low (SHOULD)**.

---

## 105 — A .onion name was resolved through the configured server

*RFC 7686* registered ".onion" as a special-use name after RFC 6761, for the
services of the Tor network, which "instead of using the DNS infrastructure"
are reached by names that "functionally correspond to the identity of a given
service" (§1). *§2* item 3 asks more than RFC 6761 asks of any of its own names:

> Name Resolution APIs and Libraries: Resolvers MUST either respond to requests
> for .onion names by resolving them according to [tor-rendezvous] or by
> responding with NXDOMAIN [RFC1035].

And item 2: "Applications that do not implement the Tor protocol SHOULD generate
an error upon the use of .onion and SHOULD NOT perform a DNS lookup."

Hermod speaks no Tor, so NXDOMAIN is the one answer item 3 leaves it. Neither
`DNSClient` nor `NameResolution` knew the name. `hiddenservice.onion.` was sent
to the configured server like any other name, and whatever the server answered
was the answer: the trackers' server answers with an address from the
documentation ranges, and `NameResolution` handed it to the HTTP, SSH or TCP
client that asked.

**What it cost.** A .onion name authenticates the service it names, because it
is derived from the service's key. Resolved through DNS, it was whatever the
server that answered said, and the connection went there — to a host that has
no claim to the name, with nothing to tell the caller. And the name of the
hidden service the program meant to reach went to that server.

**How it was found.** After findings 101 to 104, by going through the rest of
IANA's special-use registry. `.alt` (RFC 9476 §3.2) and `home.arpa.` (RFC 8375
§4) ask a resolver library to treat their names like any other, and Hermod
does; .onion asks the opposite, with a MUST.

**Repro**: seven cases in `SpecialUseNameTests`, red at `c2f4bdde` and passing
from `6ff76e99` on: `An_Onion_Name_Is_NXDOMAIN`, four names and types, and
`NameResolution_Refuses_An_Onion_Name_Without_Asking`, three hosts. The first
asserts only the answer, which is what item 3 prescribes; whether `DNSClient`
asks first is left open. The second asserts that no DNS client is asked: item 2
is addressed to applications, and the lookups of Hermod's are `NameResolution`'s.

**The fix**: `SpecialUseNames.IsOnion` recognizes "onion." and every name below
it by the last label, as it recognizes "invalid.", and `TryAnswer` answers both
with NXDOMAIN, so `DNSClient.Query` asks no server for either.
`NameResolution` refuses a .onion name with its `NameResolutionException`
before any DNS client is asked. Merged as
[`6ff76e99`](https://github.com/Vanaheimr/Hermod/commit/6ff76e99ba807daa48996c405dd8073074230a0f),
with finding 106.

Severity was **Medium**: a MUST, and an answer from a server stood in for the
name's own authentication.

---

## 106 — The server refused .onion names, and served what a zone held at them

*RFC 7686 §2* item 5:

> Authoritative DNS Servers: Authoritative servers MUST respond to queries for
> .onion with NXDOMAIN.

Item 6: "Operators MUST NOT configure an authoritative DNS server to answer
queries for .onion."

`AuthoritativeDNSRequestHandler` has answered "invalid" names with NXDOMAIN
since finding 103, whatever the zone holds, and answered .onion names not at
all. One the zone held nothing at was outside every zone and refused; one it
held a record at was served. The trackers' second server holds an A of
`192.0.2.99` at `host.onion.` and answered with it.

**What it cost.** Little, as with finding 103: a resolver asks this server about
a .onion name only when a client is pointed at it directly. Then REFUSED sent
the name on, and a configured record answered it: a configuration item 6
forbids, and item 5 answers NXDOMAIN regardless.

**How it was found.** With finding 105.

**Repro**: five cases in `SpecialUseNameServerTests`, red at `c2f4bdde` and
passing from `6ff76e99` on: `An_Onion_Name_Is_NXDOMAIN`, four names and types,
and
`A_Configured_Record_Does_Not_Make_An_Onion_Name_Exist`. Each NXDOMAIN has to
cite an SOA at or above the name (*RFC 2308 §3*), as the server's other negative
answers do. Three guards join `A_Name_Beside_The_Special_Ones_Is_Refused` and
pass: `onions.`, `onion.example.com.`, and `name.alt.`, since *RFC 9476 §3.2*
item 5 says "Authoritative DNS servers SHOULD NOT recognize names in the .alt
pseudo-TLD as special".

**The fix**: `SpecialUseZones` answers a .onion name with NXDOMAIN before the
zone is asked, as it answers an "invalid" one, citing an SOA at `onion.` in the
form *RFC 6303 §3* gives the empty zones of special-use domains. Merged as
[`6ff76e99`](https://github.com/Vanaheimr/Hermod/commit/6ff76e99ba807daa48996c405dd8073074230a0f),
with finding 105.

Severity was **Low**: a MUST, but one that mattered only where a client asked
this server directly or an operator configured what item 6 forbids.

---

## 107 — A link-local name went to the configured unicast server

*RFC 6762 §22.1* registered the names of Multicast DNS as special-use names:
".local.", and the link-local reverse domains "254.169.in-addr.arpa." and
"8.e.f.ip6.arpa." to "b.e.f.ip6.arpa.", with every name below them. Item 3:

> Name resolution APIs and libraries SHOULD recognize these names as special
> and SHOULD NOT send queries for these names to their configured (unicast)
> caching DNS server(s).

The reason it gives is the load "caused by queries for which those name servers
do not have useful non-negative answers to give". *§3* has every query for a
.local name go to the Multicast DNS address, and adds: "Implementers MAY choose
to look up such names concurrently via other mechanisms (e.g., Unicast DNS)".

Hermod's `HybridDNSClient` does the first: it hands link-local names to a
`MulticastDNSClient` and everything else to a unicast client. `DNSClient` itself
speaks unicast only, and it sent `printer.local.`, `_ipp._tcp.local.` and
`4.3.254.169.in-addr.arpa.` to its configured servers like any other name, and
returned what they said.

**What it cost.** Every lookup of a printer or a service on the link went to
the configured resolver and on to the root, which item 3 is there to spare. And
where a unicast server answered a .local name, its answer stood in for the
device on the link that owns the name.

Some networks do serve ".local" by unicast DNS — Active Directory domains named
that way are the common case — and *Appendix G* has the RFC "recommend against
using ".local" as a private Unicast DNS top-level domain". The fix therefore
came with an option that sends link-local names to the servers again, off by
default.

**How it was found.** With findings 105 and 106, going through IANA's
special-use registry, in which RFC 6762 has six entries.

**Repro**: seven cases in `SpecialUseNameTests`, red at `6ff76e99` and passing
from `850cab3d` on: `A_Link_Local_Name_Is_Not_Sent_To_A_Unicast_Server`, the
three kinds of
domain in both cases. Item 3 says what is not to be sent and not what the
answer is, so the tests assert that the server got nothing and that no records
came back. `A_Name_Beside_The_Link_Local_Ones_Is_Sent` holds eight names that
only look link-local at being sent, `1.1254.169.in-addr.arpa.` and
`18.e.f.ip6.arpa.` among them: the domains are matched label by label.
`A_Link_Local_Name_Is_Sent_When_The_Client_Is_Told_To` pins the option.

**The fix**: `SpecialUseNames.IsLinkLocal` recognizes the six domains label by
label, and `TryAnswer` answers a link-local name NXDOMAIN, as item 4 has a
caching server do, so `DNSClient` sends none to its servers.
`DNSClient.SendLinkLocalNamesToServers`, off by default, sends them again.
`HybridDNSClient` resolves them with Multicast DNS, as before. Merged as
[`850cab3d`](https://github.com/Vanaheimr/Hermod/commit/850cab3dc499065f70b7e57b11158ec3eb818fc8),
with finding 108.

That fix answered the names before the cache, and went one step past item 3,
which keeps them off the servers and not out of the client's own cache. Records
an application put there with `CacheA` and `CacheSRV`, as into a hosts file,
were no longer found, and Hermod's own `DNSSRV_Tests_01`, which caches SRV and A
records for `*.example.local`, turned red. Since
[`f5866619`](https://github.com/Vanaheimr/Hermod/commit/f5866619004a720fc02a598fb4a076514f9cf949)
the NXDOMAIN comes after the cache, right before a query would be sent. The
trackers, whose names the cache does not hold, pass as before.

Severity was **Low (SHOULD)**.

---

## 108 — The server refused link-local names, and served what a zone held at them

*RFC 6762 §22.1* item 5:

> Authoritative DNS servers SHOULD NOT by default be configurable to answer
> queries for these names, and, like caching DNS servers, SHOULD generate
> immediate NXDOMAIN responses for all such queries they may receive. DNS
> server software MAY provide a configuration option to override this default,
> for testing purposes or other specialized uses.

`AuthoritativeDNSRequestHandler` answered them like any name: refused where the
zone held nothing, and served where it did. The trackers' second server holds
an A of `192.0.2.100` at `printer.local.` and answered with it.

**What it cost.** Little where resolvers find the server by delegation; where a
client asked it directly, REFUSED sent the name on, and a .local record in a
zone answered in the name of a device on the link.

One thing is outside item 5: `DNSServer` joins the Multicast DNS group
224.0.0.251 by default, on port 6363, and answers what arrives there from the
same zone. A
query for a .local name that arrives by multicast is what such names are for.
The trackers ask over unicast UDP, and the fix left the multicast listener's
answers as they were.

**How it was found.** With finding 107.

**Repro**: seven cases in `SpecialUseNameServerTests`, red at `6ff76e99` and
passing from `850cab3d` on: `A_Link_Local_Name_Is_NXDOMAIN`, six names of the
three kinds of domain, and
`A_Configured_Link_Local_Name_Is_Not_Served_By_Default`. Each NXDOMAIN has to
cite an SOA at or above the name (*RFC 2308 §3*). Six guards join
`A_Name_Beside_The_Special_Ones_Is_Refused` and pass, and
`A_Configured_Link_Local_Name_Is_Served_When_The_Server_Is_Told_To` pins the
option, on a third server whose fixture sets it.

**The fix**: `SpecialUseZones` answers a link-local name asked by unicast with
NXDOMAIN before the zone is asked, citing an SOA at its link-local domain. The
handler option `ServeLinkLocalNames`, off by default, is the one item 5 allows,
and answers them from the zone. `DNSServer` marks what arrives on its multicast
listener with `DNSPacket.ReceivedViaMulticast`, and the handler answers
link-local names from the zone for it either way. Merged as
[`850cab3d`](https://github.com/Vanaheimr/Hermod/commit/850cab3dc499065f70b7e57b11158ec3eb818fc8),
with finding 107.

Severity was **Low (SHOULD)**.

---

## 109 — The reverse names of ipv4only.arpa went to the configured server

*RFC 8880 §7.2* makes the reverse names of the two addresses of
"ipv4only.arpa", 192.0.0.170 and 192.0.0.171, special — and special "only to
resolver APIs and libraries". Item 3:

> Name resolution APIs and libraries SHOULD recognize these two reverse mapping
> names as special and generate the required responses locally. For the names
> '170.0.0.192.in-addr.arpa' and '171.0.0.192.in-addr.arpa', PTR queries yield
> the result 'ipv4only.arpa'; all other query types yield a negative ("no error
> no answer") response. For all subdomains of these two reverse mapping
> domains, all queries yield an NXDOMAIN response.

The reason it gives is the load on "the authoritative 'in-addr.arpa' name
servers". Recursive resolvers SHOULD NOT treat the names specially (item 4),
and authoritative server software "need not" (item 5), so the server is not
asked about here.

`DNSClient` sent `170.0.0.192.in-addr.arpa.` to its server like any other
reverse name and returned what the server said: the trackers' server answers a
PTR query with an empty NOERROR, and an A query with an address.

**What it cost.** Little: the RFC itself calls the names "rarely used". A query
for one went to the configured resolver and on to the in-addr.arpa servers, and
the answer was whatever they held rather than the one the specification fixes.

**How it was found.** The last of IANA's special-use registry, after findings
105 to 108. RFC 9462's "resolver.arpa" names a feature, Discovery of Designated
Resolvers, which Hermod does not implement, and asks nothing of an
authoritative server (§8.2 item 5).

**Repro**: six cases in `SpecialUseNameTests`, red at `f5866619` and passing
from `88540b71` on:
`An_Ipv4only_Reverse_Name_Points_To_Ipv4only_Arpa`, both names;
`Another_Type_Of_An_Ipv4only_Reverse_Name_Is_NoData`, two; and
`A_Name_Below_An_Ipv4only_Reverse_Name_Is_NXDOMAIN`, two. Each asserts that
nothing was sent. `A_Name_Beside_The_Ipv4only_Reverse_Names_Is_Sent` holds six
names at being sent, among them `1170.0.0.192.in-addr.arpa.` and
`ipv4only.arpa.` itself.

**The fix**: `SpecialUseNames.IsIPv4OnlyReverse` recognizes the two names and
the names below them, octet by octet as *RFC 1035 §3.5* writes them, and
`TryAnswer` gives the answers item 3 fixes — a PTR to `ipv4only.arpa.` for PTR
and ANY, NODATA for any other type, NXDOMAIN below — so `DNSClient` sends none
of them. Merged as
[`88540b71`](https://github.com/Vanaheimr/Hermod/commit/88540b714fa71a66e099a00d172ec2ecf269aa5f).

Severity was **Low (SHOULD)**.

---

## 110 — Names in the RDATA of the older types were signed and checked in the case they were written

*RFC 4034 §6.2* defines the canonical form a signature is taken over. Item 3:

> if the type of the RR is NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR, HINFO,
> MINFO, MX, HINFO, RP, AFSDB, RT, SIG, PX, NXT, NAPTR, KX, SRV, DNAME, A6,
> RRSIG, or NSEC, all uppercase US-ASCII letters in the DNS names contained
> within the RDATA are replaced by the corresponding lowercase US-ASCII letters;

*RFC 6840 §5.1* takes two types off that list: NSEC, whose names are not
lowercased, and HINFO, since "HINFO records contain no domain names". And
*RFC 3597 §7* closes it:

> This document specifies that for all other RR types (whether treated as
> unknown types or treated as known types according to an RR type definition
> RFC more recent than RFC 3597), the canonical form is such that no downcasing
> of embedded domain names takes place

`DNSSECCanonical.SignedData` builds the signed data for the validator and the
signer alike, and it took each record's RDATA as the record serialized it. Since
finding 1, a name keeps the case it was written or received in. So an MX whose
exchanger was written `Mail.Example.com.` was hashed as `Mail.Example.com.`, where
BIND hashes `mail.example.com.` — and the same held for every type on the list.

**What it cost.** Both directions of DNSSEC, for every zone with a capital
letter in a name inside RDATA, which a hand-written zone may well have and which
nothing on the way changes: a server answers with the case it stored. The
validator called such an answer Bogus — an MX, CNAME, SRV, NS or SOA RRset that
BIND signed correctly failed to verify, and a validating resolver built on
Hermod answered SERVFAIL for it. The signer, `DNSSECZoneSigner` and with it
`InMemoryDNSZone.Sign`, signed the same RRsets over octets no other validator
hashes, so every validating resolver called them forged.

**How it was found.** By the record types the README had queued. KX (RFC 2230)
is on item 3's list, and LP (RFC 6742) and HIP (RFC 8005) came after RFC 3597, so
the rule is something a new type has to be told — and the test written to tell
it found that none of the types on the list had been. Every DNSSEC fixture of the
suite wrote its names in lowercase, where lowercasing changes nothing, so neither
the validator's tests against BIND's signatures nor `dnssec-verify` judging
Hermod's could show it.

**Repro**: `rdatacase.dnssec.test`, a fixture zone BIND signed, whose RDATA names
are written in mixed case. Ten cases in `RdataNameCaseTests`, red at `ae460483`
and passing from `951d3775` on:
`A_Name_In_The_Rdata_Of_A_Type_On_The_List_Is_Signed_In_Lowercase` for NS,
CNAME, PTR, MX, RP, AFSDB, NAPTR, KX, SRV and DNAME, each a signature of BIND's
that Hermod called Bogus. `A_Name_In_The_Rdata_Of_A_Later_Type_Is_Signed_As_Written`
holds LP and HIP at Secure — the half a fix for the first could break — and
`An_Answer_Without_Names_In_Its_Rdata_Validates` is the control. The other
direction is `Bind_Verifies_Names_In_Rdata_Signed_In_Their_Canonical_Case`
(WSL): `dnssec-verify` refused a zone Hermod signed and named its eleven RRsets
whose names should have been lowercased — SOA, NS, SRV, AFSDB, CNAME, KX, MX,
NAPTR, PTR, DNAME, RP — and neither the LP nor the HIP.

**The fix**: `DNSSECCanonical.CanonicalRData` puts each record's RDATA into the
canonical form before `SignedData` hashes it, for the validator and the signer
alike. It works on the type code and the octets rather than on a record class,
because RFC 3597 §7 applies to the old types whether or not a build has a parser
for them: the list is closed, so each of its types is written out with its
layout — one name (NS, MD, MF, CNAME, MB, MG, MR, PTR, DNAME, NXT), two (SOA,
MINFO, RP), a 16-bit field and a name (MX, AFSDB, RT, KX), PX's preference and
two names, SRV's three numbers and its target, NAPTR's two numbers and three
character-strings and its replacement, SIG's and RRSIG's eighteen octets and
the signer, A6's prefix name behind the suffix its length leaves — and only the
letters A to Z inside those names are changed. NSEC and HINFO stay off it (RFC
6840 §5.1), and every other type keeps its RDATA as it is. Merged as
[`951d3775`](https://github.com/Vanaheimr/Hermod/commit/951d37755cb41912ed34cf16fc008c57248a369f).

`CanonicalRDataTests` drives every layout with hand-built RDATA whose numbers,
strings and signatures are octets in the range of capital letters — a
preference of `MA`, a port of `EF`, NAPTR flags of `U` — which have to come out
unchanged while the names come out lowercased.

Severity was **High**.

---

## 111 — An RRset under a signature was ordered by the length of its records before their RDATA

*RFC 4034 §6.3*:

> For the purposes of DNS security, RRs with the same owner name, class, and type
> are sorted by treating the RDATA portion of the canonical form of each RR as a
> left-justified unsigned octet sequence in which the absence of an octet sorts
> before a zero octet.

`DNSSECCanonical.SignedData` sorted the canonical records whole, on the reasoning
its comment gave — "after the identical prefix above" sorting the records means
sorting their RDATA. The prefix is not identical: RDLENGTH stands in front of the
RDATA, so a shorter record came first whatever its octets said. For an MX RRset
of `x.y.example.` and `aa.example.` the RFC puts `x.y` first, because its first
label is one octet long and `aa` is two; Hermod put `aa` first, because its
record is the shorter.

**What it cost.** The same two directions as finding 110, for every RRset of
records whose lengths sort one way and whose octets the other — an NS RRset of
two providers' name servers, `ns.provider.example.` beside `dns1.p.net.`, is
enough. The validator called BIND's signature over it Bogus, and the signer
signed it over octets no validator puts together.

**How it was found.** By finding 110's fixture, before its fix: the second name
server of `rdatacase.dnssec.test`'s apex NS RRset, `NS2.Example.`, was shorter
than the first, and the NS case stayed red with the case of its names fixed.
In the other fixtures the two orders agree for every RRset of more than one
record: three A records of equal length, and DNSKEY RRsets whose zone signing
key sorts first either way — its flags, 256, come before the key signing key's
257, and it is never the longer of the two.
The fixture now separates the two: its apex NS names are of equal length, and
`order` holds the two MX records above, both in lowercase.

**Repro**: two cases in `RrsetOrderTests`, red at `ae460483` and passing from
`5bcd11a7` on:
`Bind_Ordered_The_Rrset_By_Its_Rdata`, BIND's signature over `order` called
Bogus, and `The_Signed_Data_Puts_The_Shorter_Record_Second_When_Its_Octets_Say_So`,
which reads the order off the signed data for both orders the RRset can be handed
in. `The_Two_Orders_Disagree_For_This_Rrset` is the guard that makes either of
them mean something. Under WSL, `Bind_Verifies_An_Rrset_Whose_Rdata_Lengths_Sort_Against_Its_Octets`:
`dnssec-verify` refused the zone Hermod signed, naming `order` and nothing else.

**The fix**: `SignedData` keeps each record's canonical RDATA beside the record,
sorts by the RDATA alone with §6.3's comparison — the absence of an octet before
a zero octet — and writes the records out whole in that order. Merged as
[`5bcd11a7`](https://github.com/Vanaheimr/Hermod/commit/5bcd11a7071dfde312955d7ba440f2583c2c3511).

Severity was **High**.

---

## 112 — A KX answer came without its exchangers' addresses

*RFC 2230 §3.1*:

> KX records MUST cause type A additional section processing for the host
> specified by EXCHANGER. In the event that the host processing the DNS
> transaction supports IPv6, KX records MUST also cause type AAAA additional
> section processing.

Additional section processing is *RFC 1034 §4.3.2*'s step 6: "Using local data
only, attempt to add other RRs which may be useful to the additional section of
the query." Hermod's authoritative server added records to the additional
section in one case, the glue of a referral. An answer got none, so a KX answer
went out without the A and AAAA records of its exchanger, also when the zone
held them.

Nor could its UDP serializer have carried them safely. A response too large for
the datagram lost answer records from the end and was marked TC, whatever had
made it too large — and *RFC 2181 §9* says of exactly that case:

> The TC bit should not be set merely because some extra information could have
> been included, but there was insufficient room. This includes the results of
> additional section processing. In such cases the entire RRSet that will not
> fit in the response should be omitted, and the reply sent as is, with the TC
> bit clear.

**What it cost.** A round trip: a client about to start a key exchange with the
exchanger asked for its address separately. KX is rare, and RFC 2230 §4 has a
client ignore every KX that is not signed, so the cost lands on few clients.

**How it was found.** By the KX record type, taken up from the README's queue:
RFC 2230 makes the processing a MUST, where RFC 1035 §3.3.9 only says an MX
"cause[s] type A additional section processing" and RFC 2782 has a client of
SRV look the addresses up when they are missing. Hermod does none for MX, NS or
SRV either; that is queued in the README rather than numbered, since nothing
there is a MUST.

**Repro**: four cases in `ServerAdditionalSectionTests`, red at `5bcd11a7` and
passing from `e219c371` on:
`A_Kx_Answer_Carries_The_Exchangers_A_And_AAAA`,
`An_Exchanger_With_Only_An_A_Brings_Only_The_A`,
`Every_Exchanger_Of_The_Rrset_Is_Processed`, and
`With_The_DO_Bit_The_Addresses_Come_With_Their_Signatures` (*RFC 4035 §3.1.1*:
"When placing a signed RRset in the Additional section, the name server MUST
also place its RRSIG RRs in the Additional section"). Three guards pass beside
them: an exchanger outside the zone and one without addresses add nothing, and
`Addresses_That_Do_Not_Fit_Are_Left_Out_And_TC_Stays_Clear` holds §9 — three KX
records that fit 512 octets, with six addresses that do not fit beside them. A
fix that added the addresses and left the serializer as it was fails it: a
planted mutant set TC and cut the answer.

**The fix**: `AuthoritativeDNSRequestHandler` looks up the A and AAAA records of
every exchanger a KX answer names, in the zones the server holds, and adds what
it finds — with the RRSIGs under DO, never an RRset the response already has,
and nothing for a referral. `DNSMessagePipeline.SerializeDatagramResponse`
leaves out an authoritative answer's additional RRsets from the last, each with
its RRSIGs, before it touches an answer, and sends what fits with TC clear; a
referral, whose additional section is its glue, keeps the old rule. Merged as
[`e219c371`](https://github.com/Vanaheimr/Hermod/commit/e219c371279c5370264b54f2f30a434faea8c07f).

Severity was **Low**.

---

## 113 — A client dialled one of a server's addresses and gave up when it failed

*RFC 8305 §4*:

> First, the client MUST sort the addresses received up to this point using
> Destination Address Selection ([RFC6724], Section 6).

> Next, the client SHOULD modify the ordered list to interleave address
> families.

*§5*:

> In order to avoid unreasonable network load, connection attempts SHOULD NOT
> be made simultaneously. Instead, one connection attempt to a single address
> is started first, followed by the others in the list, one at a time.
> Starting a new connection attempt does not affect previous attempts, as
> multiple connection attempts may occur in parallel.

Hermod's TCP client, under DoH, DoT, DNS over TCP and every HTTP client alike,
connected to one address. The preference picked it: for `PreferIPv6`, the
default, an IPv6 address whenever the server had one. When that connect failed,
so did the connection, and the addresses of the other family were never tried.
RFC 6724's first rule of destination selection, "Avoid unusable destinations",
is the one that would have put them first.

**What it cost.** A host without an IPv6 route could not reach a dual-stack server
at all. That is every GitHub runner, and many containers and corporate networks.
DoH to dns.google and to cloudflare-dns.com failed there in a few milliseconds
with "Network is unreachable", and the DoH client reported it as SERVFAIL.

**How it was found.** By the nightly. Its public-resolver step reports and does
not fail, and its four DoH tests had been red on both runners, Windows and
Debian, since at least 2026-11-06. On this machine, which has IPv6, they pass. In
WSL, which has no IPv6 route, they fail as on the runners, and pass there with
`PreferIPv4` set. Hermod's own test fixtures had met the same wall:
`ATCPClient` carries the comment that the DoH fixtures "stayed flaky after being
set to IPv4Only", and `EncryptedClientConstructionTests` here sets `PreferIPv4`
on its port-only DoH client because "the constructor dials [::1] unless told
otherwise".

**Repro**: five cases in `ConnectionAttemptTests`, red at `f5f7640d` and passing
from `b59bb613` on. A peer
listens on one loopback alone, the same port on the other one refuses, and the
test checks that refusal itself before it asks. By address, over TCP to both
loopbacks (`IPvXAddress.Localhost`): `PreferIPv6` going on to 127.0.0.1, no
preference at all going on to 127.0.0.1, and `PreferIPv4` going on to ::1. By
name, through a scripted resolver that gives `dual.attempts.test` A 127.0.0.1
and AAAA ::1: a DoH client and a DoT client, each going on to 127.0.0.1. Four
guards pass beside them. With both loopbacks open, the preferred family is
dialled and the other one never is; a fix that raced both at once, against §5's
"SHOULD NOT be made simultaneously", would fail them. And `IPv4Only` and
`IPv6Only` never dial the family they rule out, even when theirs is refused,
with a client of the other "only" reaching the same peer as the control.

What the offline cases cannot show is the Connection Attempt Delay: the next
attempt started while the first one still hangs. A loopback refuses at once and
never hangs, so that part of §5 is queued in the README. Hermod's own
`IPVersionPreferenceTests` covers it, with 2001:db8::1 as the first address and
a ConnectTimeout of 10 s. On a host that routes the address, its SYN goes
unanswered: without the fix the connect took the whole 10 s, and with it the
client was through on 127.0.0.1 after the delay.

**The fix**: `ATCPClient` puts the resolved addresses in order: the preferred
family first, the families interleaved, and in no particular order within a
family, as the pick at random was before. It then tries them one at a time. The
next attempt starts as soon as the last one has failed, or after the Connection
Attempt Delay of 250 ms (§5's recommendation, kept between 10 ms and 2 s) beside
it. The first attempt that gets through is the connection, and the others are
cancelled. `IPv4Only` and `IPv6Only` try their own family alone. A close during
the connect still ends it as one: the newest attempt's socket is the one
`Close()` finds, and each attempt takes that place from the one before it only
if it is still there. Merged as
[`cc67b89e`](https://github.com/Vanaheimr/Hermod/commit/cc67b89e) and
[`76642b20`](https://github.com/Vanaheimr/Hermod/commit/76642b20), on Hermod
master from
[`b59bb613`](https://github.com/Vanaheimr/Hermod/commit/b59bb613) on. With it the
nightly's four DoH tests pass in WSL, which has no IPv6 route, as on the runners.

Severity was **High**.

---

## 114 — A push client read a PUSH longer than 16,382 octets

*RFC 8765 §6.3.1*:

> Servers MUST NOT generate PUSH messages larger than this.

> If a client receives a PUSH message with a DNS message length larger than
> 16,382 bytes, this is a fatal error and the client MUST forcibly abort the
> connection immediately.

"This" is a DNS message of 16,382 octets, counted from the start of the DSO
header; with the two octets of the length prefix the frame is 16,384. Hermod's
`DNSPushClient` checked a PUSH for everything else §6.3.1 makes fatal: no change
at all, a collective removal with RDATA, an add or a removal of type or class
ANY. It did not check the length. A PUSH of 16,383 octets was read like any
other, and the session went on.

**What it costs.** Little in itself: a frame can never be longer than 65,537
octets, and the client reads it whole either way. The limit is what lets a
client size its buffer, and a server that breaks it is a server to stop
talking to; Hermod's kept talking.

**Repro**: `DnsPushClientTests.A_Fatal_Push_Aborts(a message of 16,383
octets, §6.3.1)`, red at `de849a23`: one change whose RDATA makes the message
16,383 octets, which the test asserts before it sends it. The client answers
nothing and does not end the connection. Beside it, `A_Push_Of_16382_Octets_Is_Read`
passes: one octet less, and an A record behind it that the client adds.

**The fix**: `DNSPushClient.MaximumPushMessageLength` is 16,382, and a PUSH
longer than that is the fatal error §6.3.1 makes it: the connection is
forcibly aborted and the subscription waits for its next attempt. Hermod's
`DNSPushClient_Tests` gets the case of 16,383 octets beside its other fatal
PUSHes, red without the check. A comment beside the TTLs from 0x80000000 on had
quoted §6.3.1 for "MUST be silently ignored", which the RFC does not say; it
says now that the RFC gives those TTLs no meaning and names no error for them.
Merged as [`1cbbfbc2`](https://github.com/Vanaheimr/Hermod/commit/1cbbfbc2),
on Hermod master from there on.

Severity is **Low**.

---

## 115 — A push client answered a SUBSCRIBE, UNSUBSCRIBE or RECONFIRM request from the server with DSOTYPENI

*RFC 8765 §6.2*:

> A server MUST NOT send a SUBSCRIBE request over an existing session from a
> client. If a server does send a SUBSCRIBE request over a DSO session
> initiated by a client, this is a fatal error and the client MUST forcibly
> abort the connection immediately.

*§6.4*, and *§6.5* in the same words for RECONFIRM:

> If a server does send an UNSUBSCRIBE message over a DSO session initiated by
> a client, or an UNSUBSCRIBE message is sent with the QR bit set indicating
> that it is a response, this is a fatal error and the receiver MUST forcibly
> abort the connection immediately.

UNSUBSCRIBE and RECONFIRM are unidirectional besides, and *RFC 8490 §5.4.1*
says of one sent with a nonzero MESSAGE ID:

> A responder that receives either such malformed message MUST treat it as a
> fatal error and forcibly abort the connection immediately.

`DNSStreamDSO` answers a request from the server whose Primary TLV it does not
know with DSOTYPENI (RFC 8490 §5.4.5), and goes on. For a PUSH sent as a
request it made an exception where the session carries DNS Push — it knows
the TLV there, and aborts. SUBSCRIBE, UNSUBSCRIBE and RECONFIRM got no such
exception: from a server they were taken for unknown TLVs, answered DSOTYPENI,
and the session went on. As unidirectional messages from the server, UNSUBSCRIBE
and RECONFIRM already end the session, because the push client accepts no
unidirectional message but a PUSH.

**What it costs.** A server that sends what only a client may send is broken,
and RFC 8765 has the client stop at once rather than talk to it. Hermod's push
client kept the session and answered.

**Repro**: three cases of `DnsPushClientTests.A_Fatal_Push_Aborts`, red at
`de849a23`: a SUBSCRIBE request from the server, an UNSUBSCRIBE request and a
RECONFIRM request. Each gets a DSOTYPENI response with its MESSAGE ID, and no
RST. Beside them, an UNSUBSCRIBE and a RECONFIRM sent unidirectionally, and a
PUSH sent as a request, pass: the client aborts.

The DSO client without DNS Push is not in question. A client that does not
implement RFC 8765 does not know these TLVs, and DSOTYPENI is its right answer
(RFC 8490 §5.4.5); `DsoClientTests.An_Unknown_Request_From_The_Server_Is_Answered_DSOTYPENI`
holds it to that.

**The fix**: where the session carries DNS Push, `DNSStreamDSO` takes a
SUBSCRIBE, UNSUBSCRIBE or RECONFIRM request from the server for the fatal error
it is, as it did a PUSH sent as a request. Elsewhere the three are still
unknown TLVs, answered DSOTYPENI. Hermod's `DNSPushClient_Tests` gets the three
requests beside its other fatal messages, each red without the change, and the
suite's `DsoClientTests` holds the DSO client without DNS Push to its
DSOTYPENI. Merged as
[`1cbbfbc2`](https://github.com/Vanaheimr/Hermod/commit/1cbbfbc2), on Hermod
master from there on.

Severity is **Low**.

---

## 116 — A DSO client sent no Keepalive while one of its own went unanswered

*RFC 8490 §6.5.1*:

> If, at any time during the life of the DSO Session, the keepalive
> interval value (i.e., 15 seconds by default) elapses without any DNS
> messages being sent or received on a DSO Session, the client MUST
> take action to keep the DSO Session alive by sending a DSO Keepalive
> message (Section 7.1).

*§7.1*, of the KEEPALIVE INTERVAL:

> This is the interval at which a client MUST generate DSO keepalive
> traffic to maintain connection state.

A Keepalive that went out is a DNS message sent, so the next interval runs from
it. When that interval passes in silence too, the sentence asks for another
Keepalive. Nothing in RFC 8490 has the client wait for the answer to the first
one, and §6.1 has an initiator that has several messages to send not wait for
each response before the next.

`DNSStreamDSO`'s timer scheduled a Keepalive only while none of its own was
outstanding. When one went unanswered on an established session, no further
Keepalive went out, then or later, and the session stayed as it was. §5.1.1's
abort after 30 seconds covers only the Keepalive that establishes a session.

**What it cost.** A session that carried nothing but Keepalives, a DNS Push
subscription waiting for changes being the usual one, went silent on the
client's side after a single unanswered Keepalive. A server that counts the
silence aborts it after twice the keepalive interval (§6.5.1), and a NAT
gateway on the path forgets it. The client learned of neither until the next
message failed.

**How it was found.** By the mutation re-measure of the DSO slice at
`1cbbfbc2`. The mutant that dropped the condition — a Keepalive while one was
outstanding — survived, and it was the one that did what §6.5.1 says.

**Repro**: `DsoClientTests.A_Keepalive_Left_Unanswered_Is_Followed_By_The_Next_One`,
red at `1cbbfbc2` and passing from `fd6bc3c1` on. A session with an infinite inactivity timeout and a
keepalive interval of ten seconds, the shortest a server may grant. Its first
Keepalive comes after the interval, and the server does not answer it. The
test waits 16 seconds for the second and gets nothing. Beside it,
`A_Quiet_Session_Gets_A_Keepalive_At_Its_Keepalive_Interval` passes: the first
Keepalive is not in question.

**The fix**: `DNSStreamDSO` lets the keepalive interval run from the last
message alone, an outstanding Keepalive of its own included. It counts a
Keepalive as sent from the moment it commits to it, not only once the write
returns. Otherwise a reschedule in between, a query ending or a response
arriving, would find the Keepalive still due and send a second one at once. If
the write fails, the time goes back, unless another message moved it
meanwhile. Hermod's `TheTimers_FollowRFC8490` had held the old rule, and holds
the new one now. `AKeepaliveLeftUnanswered_IsFollowedByTheNextOne`, with an
interval of 600 ms, is new; with the old rule planted back it is red. Merged as
[`fd6bc3c1`](https://github.com/Vanaheimr/Hermod/commit/fd6bc3c1), on Hermod
master from there on.

Severity was **Low**.

---

## 117 — A push client sent other SUBSCRIBEs to a server inside the retry delay of a refused one

*RFC 8765 §6.2.2*, of a SUBSCRIBE response with a nonzero RCODE:

> In any case, the client shouldn't retry the subscription to this
> server right away.

and, after the delay it recommends for each RCODE:

> For RCODE = 9 (NOTAUTH), the time delay applies to requests for other
> names falling within the same zone.  Requests for names falling
> within other zones are not subject to the delay.  For all other
> RCODEs, the time delay applies to all subsequent requests to this
> server.

For NOTIMP and DSOTYPENI the delay "SHOULD be one hour", and the recommended
values "apply both to the default values a server should place in the Retry
Delay Additional TLV and the default values a client should assume if the
server provides no Retry Delay Additional TLV".

RFC 8490 §7.2.2 has the delay of a Response Additional TLV apply "only to the
failed operation, not to the DSO Session as a whole". RFC 8765 says which
operations those are for a SUBSCRIBE: every later one to that server, except
after NOTAUTH, where only the names of the same zone wait.

`DNSPushClient` held back only the subscription that was refused. It set that
subscription's own retry time and nothing else; the session-wide times it
checks come from a Retry Delay operation or a failed Keepalive, not from the
answer to a SUBSCRIBE. A subscription to another name, asked for a moment
later, went out at once. `DNSPushWatcher` keeps its delays per watch, and lets
go of the push client after a refusal, so a new watch asked the same server
again too.

**What it costs.** A name server with DSO but without DNS Push gets a SUBSCRIBE
for every name a station watches, and again for every new watch. The white
paper's station subscribes to up to sixteen names at once (section 6.1). A
server that sheds load with SERVFAIL and a Retry Delay gets the next
subscription right away, which is the case §6.2.2 asks the client to avoid.

**How it was found.** By the conformance cases for subscriptions at a client's
own name servers (RFC 8765 §6.1; white paper "DNS Push for OCPP", decision
Q3), which Hermod built after the mutation sweep at `1cbbfbc2`.

**Repro**, all red at `fd6bc3c1` and passing from `258364b4` on:
- `DnsPushClientTests.An_Error_Holds_Back_The_Subscriptions_To_Other_Names`,
  twice. A SUBSCRIBE is answered SERVFAIL with a Retry Delay of two seconds, or
  DSOTYPENI without one. The SUBSCRIBE for another name went out within
  milliseconds.
- `DnsPushAtTheNameServersTests.A_Name_Server_Without_DSO_Is_Not_Asked_Again_For_Another_Name`,
  for NOTIMP and DSOTYPENI, over DNS over TLS on the watcher.
- `DnsPushAtTheNameServersTests.An_Error_Holds_Back_Every_Subscription_To_That_Server_For_Its_Retry_Delay`:
  SERVFAIL with three seconds, and the second name's SUBSCRIBE after 0.0 s.

The trackers first used REFUSED where they now use SERVFAIL. The fix keeps
REFUSED to its own name (see [Interpretations](#interpretations)), and
`A_Refused_Name_Does_Not_Hold_Back_Another_Name` pins that.

NOTAUTH is left out. A subscription at a client's own name server has no zone
the client knows, and the zone is what decides whether NOTAUTH's delay applies.

**The fix**: the DSO channel keeps a `DNSSubscribeHold`, one per server. It
outlives the connection and every push client that subscribes there. An error
to a SUBSCRIBE holds back every further SUBSCRIBE for its delay: the server's
Retry Delay, or the default for the RCODE. An attempt inside that delay waits,
and carries the RCODE that holds it, so the watcher tells it as its PushStatus:
NotSupported after DSOTYPENI. NOTAUTH and REFUSED hold back only their own
subscription. Hermod's `ARefusal_HoldsBackTheSubscriptionsToOtherNames`, for
SERVFAIL and DSOTYPENI, is new; with the hold check taken out, both cases are
red. Merged as
[`258364b4`](https://github.com/Vanaheimr/Hermod/commit/258364b4), on Hermod master
from there on.

Severity was **Low**.

---

## 118 — The records of a push session that ended answered nothing, and were not served stale

*RFC 8765 §6.3.1*, of the records a subscription brought:

> Once the subscription is canceled (by the client, or by the server, or
> as a result of the DSO session being closed), record aging resumes.

The records are aged, not dropped: they live for their TTL from then on. *RFC
8767 §4* serves a record past its TTL "when a recursive resolver is unable to
refresh" it, with a TTL of 30 seconds. The white paper "DNS Push for OCPP"
asks both of a station, criterion T8 of its chapter 11: "The session ends and
does not come back" - "The records live for their TTL from the end of the
session, then ServeStale."

`DNSPushWatcher` let the records of a watch age once its session was gone, and
told their expiry, but answered its DNS client from them only while they were
pushed. Once the session had ended, a query for the name went to the name
servers; where none answered, the client had no answer. Nor could it serve
one stale: what it keeps for serving stale are the answers it got from a name
server, and pushed records never were one.

**What it costs.** A station whose push server goes away, at a time its name
servers do not answer either, loses the address of its CSMS at once, instead of
after the TTL and the stale period the white paper gives it to ride out the
outage. RFC 8767 exists for that outage; with a push it did not help.

**How it was found.** By step 6 of the white paper's work plan (section 10.3):
its chapter 11, criterion by criterion, against the suite (PLAN.md §4.10).

**Repro**, both red at `258364b4` and passing from `dfb82d52` on:
- `DnsPushWithoutTheServerTests.Once_The_Session_Is_Gone_The_Pushed_Records_Answer_For_Their_TTL`:
  a client subscribed through Hermod's push server to a name whose A record
  lives three seconds; the push server stops, the resolver falls silent, and
  the watch notices. Asked within the three seconds, the client timed out.
- `DnsPushWithoutTheServerTests.After_Their_TTL_The_Records_Of_A_Session_That_Is_Gone_Are_Served_Stale`:
  the same, asked four seconds later. The control, a name the client asked the
  resolver for before, was served stale; the pushed name was not.

**The fix**: a watch remembers where its records were pushed from. When the
session is gone and nobody answers for them, they begin to age: until their TTL
ran out they answer the DNS client, with what is left of it, and they are handed
to the client for serving stale after that. A new answer or a new PUSH ends the
aging; a client that wants DNSSEC records is still not answered from them (T9).
Hermod's `ALostSession_WithNobodyToAsk_AnswersTheDNSClient_ForTheirTTL_AndThenStale`
is new, and red without the change. Merged as
[`dfb82d52`](https://github.com/Vanaheimr/Hermod/commit/dfb82d52), on Hermod master
from there on.

Severity was **Low**.

---

## 119 — A server never copied the DO bit into its response

*RFC 3225 §3:*

> The DO bit of the query MUST be copied in the response.

Hermod wrote the OPT record of a response with the flags `0`, whatever the
query's said. It did so in each of the three places that build one: the
authoritative handler, the forwarding handler, and `DNSBatchResponder` for the
errors it answers itself. The authoritative server acts on the bit, and sends
RRSIG and NSEC records for it; it only does not say so.

**What it costs.** Little. A client that looks at the bit to learn whether the
server understood it is told that it did not, beside the signatures it asked
for.

**How it was found.** By looking for the DNS code no mutation sweep had measured.
`ForwardingDNSRequestHandler` and `DNSBatchResponder` were in no block, and no
test of this suite named either. Findings 119 to 124 come from reading the first
against RFC 1034 §4.3.1. BIND 9.20, set up as a forwarder with a zone of its own,
was asked the same questions and does what 119 to 122 and 124 ask for; 123 was
not asked of it.

**Repro**, all red at `e54f66fb` and passing from `b63844fa` on:
- `ServerForwardingTests.The_DO_Bit_Of_The_Query_Is_Copied_Into_The_Response`,
  for a name in the zone, a name that is not, and one from further up. The same
  queries without DO are the control.
- `ServerForwardingTests.The_DO_Bit_Of_A_Query_In_A_Batch_Is_Copied_Into_Its_Answer`,
  for a question that is answered and one that is refused.

**The fix**: the OPT record of a request says what flags its response carries: the DO
bit as it came, every other one zero (RFC 6891 §6.1.4). All three places ask it.
Merged as
[`b63844fa`](https://github.com/Vanaheimr/Hermod/commit/b63844fa), on Hermod master
from there on.

Severity was **Low**.

---

## 120 — A forwarding server recursed for a query that did not ask for it

*RFC 1034 §4.3.1:*

> Note that the name server should never perform recursive
> service unless asked via RD, since this interferes with trouble shooting
> of name servers and their databases.

`ForwardingDNSRequestHandler` asked the resolver further up for every query its
own zone refused, and always with RD set. What the client had said was copied
into the response and read nowhere else.

**What it costs.** `dig +norecurse` shows what a server holds itself. Asked of
this one, it showed what the resolver further up holds.

**Repro**, red at `e54f66fb` and passing from `b63844fa` on:
`ServerForwardingTests.A_Query_That_Does_Not_Desire_Recursion_Is_Not_Asked_Further_Up`.
The scripted resolver is asked, and its answer comes back with RD clear. The same
query with RD is the control.

**The fix**: without RD only the local zones are asked. What they do not hold is
REFUSED, with the extended error "Not Authoritative" that RFC 8914 §4.21 has for
"a resolver that receives a query with the RD bit clear". A client that relied on
an answer without setting RD no longer gets one. In
[`b63844fa`](https://github.com/Vanaheimr/Hermod/commit/b63844fa), on Hermod master
from there on.

Severity was **Medium**.

---

## 121 — A forwarding server denied recursion in the answers from its own zone

*RFC 1034 §4.3.1:*

> The recursion available, or RA bit, is set or cleared by a
> name server in all responses.  The bit is true if the name
> server is willing to provide recursive service for the client,
> regardless of whether the client requested recursive service.

A server with a zone of its own and a resolver further up answers from the zone
through the authoritative handler, and hands that answer on as it is. The
authoritative handler clears RA unless its constructor is told otherwise
(`RecursionAvailable`), because by itself it does not recurse. So one server said
RA in one response and not in the next. An application can set the option by
hand; nothing says that it has to, and the forwarding handler, which knows, does
not correct it.

**What it costs.** "Clients [...] should depend upon receiving it only from
servers which have previously sent an RA" (the same section). A client that asked
this server for its own names first learns that it does not recurse.

**Repro**, red at `e54f66fb` and passing from `b63844fa` on:
`ServerForwardingTests.An_Answer_From_The_Own_Zone_Says_That_Recursion_Is_Available`,
with RD and without.

**The fix**: the forwarding handler sets RA in what it hands on from its local handler,
whatever that one says. In
[`b63844fa`](https://github.com/Vanaheimr/Hermod/commit/b63844fa), on Hermod master
from there on.

Severity was **Low**.

---

## 122 — A forwarding server answered a recursive query with a bare alias, or with a referral

*RFC 1034 §4.3.1*, of recursive mode:

> in this mode the name server acts in the role of a resolver and
> returns either an error or the answer, but never referrals.

and, of what the answer is:

> The answer to the query, possibly preface by one or more CNAME
> RRs that specify aliases encountered on the way to an answer.

Whatever the server's own zone did not refuse was final. An alias in the zone
that leads out of it is not refused: the authoritative handler returns the CNAME
and stops at the edge of the zone, which is right for an authoritative server. A
delegation is not refused either, and comes back as NS records. The forwarding
handler passed both on, although the client had asked for recursion and the
resolver further up could have finished either.

**What it costs.** A stub resolver "lacks the ability to use anything other than
a direct answer to the question", as the section puts it. With
`csms IN CNAME www.outside.example.` in the zone of a local controller, no
station that asks it finds the address, while `www.outside.example.` asked for
by its own name is answered.

**Repro**, both red at `e54f66fb` and passing from `b63844fa` on:
- `ServerForwardingTests.An_Alias_In_The_Own_Zone_Is_Followed_Out_Of_It`: the
  response holds the CNAME alone, and the resolver further up is never asked.
- `ServerForwardingTests.A_Query_That_Desires_Recursion_Gets_No_Referral`: NOERROR,
  no answer, and the NS records of the cut.

The same two queries without RD are the controls: the CNAME and the referral are
right there.

**The fix**: with RD, the name an alias leads to is asked for in turn, first in the local
zones and then further up, and the answer follows the CNAME records. A name of
the own zone is never asked for further up: an alias to one that is missing is
NXDOMAIN, with the CNAME and the zone's SOA. A referral is not handed back; the
name is asked for further up. Hermod's
`Follows_An_Alias_Of_Its_Own_Zone` and `A_Delegated_Name_Is_Asked_For_Further_Up`
pin those, and `Aliases_In_A_Circle_Come_To_An_End` that a loop does. In
[`b63844fa`](https://github.com/Vanaheimr/Hermod/commit/b63844fa), on Hermod master
from there on.

Severity was **High**.

---

## 123 — A forwarding server handed signatures to a client that had not asked for them

*RFC 3225 §3:*

> The DO bit cleared
> (set to zero) indicates the resolver is unprepared to handle DNSSEC
> security RRs and those RRs MUST NOT be returned in the response
> (unless DNSSEC security RRs are explicitly queried for).

*RFC 4035 §3.2.1* says it of a recursive server: "If the DO bit in an initiating
query is not set, the name server side MUST strip any authenticating DNSSEC RRs
from the response".

Whether Hermod's DNS client asks for signatures is its own setting
(`DnssecOK`), and does not depend on who asked the server. With it on, the RRSIG
records of the answer were handed to every client.

**What it costs.** Larger responses, and more of them truncated, for clients
that cannot use what they are sent.

**Repro**, red at `e54f66fb` and passing from `b63844fa` on:
`ServerForwardingTests.A_Client_That_Did_Not_Ask_For_Signatures_Gets_None(False)`.
With DO, the control, the RRSIG is there.

**The fix**: without DO, the DNSSEC records are taken out before the answer is handed on,
unless the client asked for them by their type, or by ANY. In
[`b63844fa`](https://github.com/Vanaheimr/Hermod/commit/b63844fa), on Hermod master
from there on.

Severity was **Low**.

---

## 124 — A record from the cache was handed on with the TTL it had arrived with

*RFC 1035 §3.2.1*, of the TTL:

> the time interval
> that the resource record may be cached before the source
> of the information should again be consulted.

*RFC 2308 §6*, of a negative answer from the cache:

> it MUST add the cached SOA record to the authority section
> of the response with the TTL decremented by the amount of time it was
> stored in the cache.

and §5 says that this TTL "decrements in a similar manner to a normal cached
answer".

Hermod's DNS cache returns the records it was given. Each knows when it ends
(`EndOfLife`), and the cache lets go of it then, so the client itself was never
wrong. But its `TimeToLive` stays what it was on arrival, and that is what goes on
the wire when the forwarding handler hands the record on.

**What it costs.** A client that asks one second before the record ends is told
to keep it for the whole TTL again, so an address can outlive its TTL by nearly
as much again at each forwarder on the way. RFC 2308 §5 warns of what follows for
a negative answer: it "could then live forever circulating between the servers
involved".

**Repro**, both red at `e54f66fb` and passing from `b63844fa` on, with a TTL of
300 seconds that is still 300 two and a half seconds later:
- `ServerForwardingTests.A_Cached_Answer_Is_Handed_On_With_The_Time_It_Has_Left`
- `ServerForwardingTests.A_Cached_Negative_Answer_Is_Handed_On_With_The_Time_It_Has_Left`

Each asserts that the resolver further up was asked once, so that the second
answer can only be the cache's.

**The fix**: the forwarding handler hands a record on with what is left until its
`EndOfLife`. The SOA record of a negative answer has no more than its MINIMUM
field, which is as long as the lack of a record may be cached (RFC 2308 §5). In
[`b63844fa`](https://github.com/Vanaheimr/Hermod/commit/b63844fa), on Hermod master
from there on.

Severity was **Medium**.

---

## 125 — A forwarding server left the DNS Cookie out of the answers it had from further up

*RFC 7873 §5.2.3*, of a server with DNS Cookies enabled that answers a query with
a client cookie:

> it SHALL generate
> its own COOKIE option containing both the Client Cookie copied from
> the request and a Server Cookie it has generated, and it will add
> this COOKIE option to the response's OPT record.

§5.2.5 says the same of a query that brings a valid server cookie.

Hermod's cookies are the business of the `AuthoritativeDNSRequestHandler`, which
has the secret. A `ForwardingDNSRequestHandler` with such a handler for its own
zone builds the OPT record of a forwarded answer itself, and took over the local
handler's options only where an alias of the zone had led further. The answers for
every other name came without: those from further up, those below a delegation, and
the refusal of a query without RD.

**What it costs.** The client got a cookie for the names of the zone and none for
the others, from one address. *RFC 7873 §5.3* tells it what to do then:

> If the client is expecting the response to
> contain a COOKIE option and it is missing, the response MUST be
> discarded.

A client that follows this, and has learned from the first answer that the server
does cookies, gets no foreign name resolved any more. Only a server with a cookie
secret is concerned, and that is off by default.

It is older than the fix of findings 119 to 124: before that, no answer from
further up had a cookie, and since then only those behind an alias of the zone
have. The mutation sweep over that fix led here. A mutant that always took over the local handler's options survived, and
the reason it was no worse than the original was that it was better.

**Repro**, three cases red at `b63844fa` and passing from `e5a50491` on:
- `ServerForwardingTests.A_Query_With_A_Cookie_Is_Answered_With_One`, for a name
  from further up, for one below a cut, and for a foreign one without RD. The
  names of the zone, and the alias, are its controls.

**The fix**: every answer of the forwarding handler begins with what the local
handler said, and takes over the options of its OPT record, but for an extended
error: that is about the local answer, a refusal mostly, and not about the one
that came from further up. Without a local handler there is no cookie secret, and
no cookie. In
[`e5a50491`](https://github.com/Vanaheimr/Hermod/commit/e5a50491), on Hermod master
from there on. Hermod's `Hands_Back_The_Cookie_Of_The_Local_Handler` asks the same
of a SERVFAIL.

Severity was **Medium**.

---

## 126 — A channel that ended while a query waited for its window took every query on it into its deadline

*RFC 7766 §6.2.4:*

> DNS clients SHOULD retry unanswered queries if the
> connection closes before receiving all outstanding responses.

Over SSH it is the channel that closes, and the white paper says it of the
channel (section 3.3). An SSH channel has a window: *RFC 4254 §5.2*, "how many
bytes the other party can send before it must wait for the window to be adjusted".
A server that stops reading lets it run out, and the next query waits in the middle
of its write.

When the server ended the channel then, nobody told that write. Hermod's
`SshMuxChannel` woke a waiting writer when the window grew and when the connection
failed, and not when the channel closed. The write waited until the query's
deadline, and it held the lock that every query needs to get a channel. The other
queries of the channel were told that it had ended, and could not be asked again
for want of that lock.

**What it costs.** Every query on the channel, and every one asked after them,
fails at its deadline instead of being answered on the next channel. It needs a
window that is full, which is 2 MiB of queries at a server of Hermod's: a server
that is stuck, and then ended. The same end by a reset of the connection was
answered as it should be, but for the rare case below.

The first mutation sweep over `DNSSSHClient` led here. Nothing asked for the
retry after a write that fails, and the way to make one fail is a full window.

**Repro**, one case red at `e5a50491` and passing from `4cd6bd84` on:
- `DnsOverSshTests.Queries_That_Filled_The_Window_Of_A_Channel_That_Ended_Are_Asked_Again`,
  where the channel ends. The case where its connection is reset is the control.

**The fix**: a channel that closes wakes the writer that waits for its window, as
the failure of the connection did. The writer finds the channel closed, its write
fails, and the queries are asked again on the next channel. In
[`4cd6bd84`](https://github.com/Vanaheimr/Hermod/commit/4cd6bd84), on Hermod master
from there on. Hermod's `AChannelClosed_ReleasesAWriterWaitingForTheWindow` asks the
same of the channel itself, closed by either side.

**What that did not change.** The reset, which is the control, failed one of its 35
queries in CI, and 4 times in 450 on a busy machine. The multiplexer failed the
channels of a connection that went, and only then said that the connection had ended.
A query that woke up in between took the connection for one that lasts, opened its
second channel there and failed. Only a thread stopped between two statements gets
that far, so it has no number and no test here. With 50 ms planted between the two, none
of the 35 was answered, and all are since
[`a53dab34`](https://github.com/Vanaheimr/Hermod/commit/a53dab34), which marks the connection as ended first. Hermod's
`AConnectionThatEnds_HasEnded_BeforeItsChannelsAreTold` watches the order.

Severity was **Low**.

---

## 127 — A truncated answer was cached as if it were the whole RRset

*RFC 1035 §7.4*, of what should not be cached:

> When several RRs of the same type are available for a
> particular owner name, the resolver should either cache them
> all or none at all.  When a response is truncated, and a
> resolver doesn't know whether it has a complete set, it should
> not cache a possibly partial set of RRs.

And *RFC 2181 §9*: "When a DNS client receives a reply with TC set, it should ignore
that response, and query again, using a mechanism, such as a TCP connection, that
will permit larger replies."

Over UDP Hermod does the second, and so the first never showed. Every other
transport hands a response with TC on to the caller, marked as truncated, which is
right: there is no larger mechanism to fall back to. But `DNSClient` cached it on
the way, and neither it nor `DNSCache` looked at TC. For the TTL of the records that
arrived, every further query for the name was answered with the part.

**What it costs.** The records that did not fit were out of reach for as long as the
part was cached: addresses, or the one TLSA record that matches. A caller that saw
TC and asked again, with a larger size, was given the same part from the cache. Over
TCP, DoT, DoH and SSH a truncated answer is rare. Over OCPP it is what the protocol
does with an answer larger than the 4096 octets a query offers (white paper "DNS
over OCPP", section 3.2: "asked again with a larger size if the sender needs the
rest").

The first tests for `DNSDelegatedClient` led here, the client whose answers are
truncated in the ordinary course of things.

**Repro**, two cases red at `4cd6bd84` and passing from `80173a87` on; a complete answer, cached and asked for once,
is the control of each:
- `DelegatedClientTests.A_Truncated_Answer_Through_A_Delegate_Is_Not_Cached`
- `DelegatedClientTests.A_Truncated_Answer_Over_Tcp_Is_Not_Cached`

**The fix**: `DNSCache` adds no truncated response, and `DNSClient` does not
remember one without an answer as a NODATA. What the cache held before stays. In
[`80173a87`](https://github.com/Vanaheimr/Hermod/commit/80173a87), on Hermod master from
there on. Hermod's `Caches_No_Truncated_Answer` and
`Keeps_No_Truncated_Answer_As_A_NODATA` ask for the two halves apart.

Severity was **Low**.

---

## 128 — An address the zone had taken back was served stale once its server was down

*RFC 8767 §4*:

> Answers from authoritative servers that have a DNS response code of
> either 0 (NoError) or 3 (NXDomain) and the Authoritative Answer (AA)
> bit set MUST be considered to have refreshed the data at the
> resolver.

With `DNSClient.ServeStale` set, Hermod keeps the last good answer to every query
beside its cache, and hands it out when no name server answers. Only another answer
with records in it took its place. An NXDOMAIN did not, and neither did a NODATA:
once those had expired from the cache themselves and the server was down, the client
went back to the address from before.

**What it cost.** A name that was deleted came back, with the address it had, for as
long as `ServeStale` allowed. A zone deletes a name because the address belongs to
somebody else by now, or because nobody is to go there any more. §6 of the RFC looks
at the case and leaves no doubt: an NXDOMAIN "might well be an error", but "there is no
effective way to distinguish operator intent for legitimate cases versus error cases".
`ServeStale` is off by default.

An NXDOMAIN is for the name, whatever type was asked for (*RFC 2308 §5*), so one that
answered a query for AAAA takes the A record back as well.

**Repro**, three cases of `ServeStaleTests.What_The_Server_Took_Back_Is_Not_Served` red
at `80173a87` and passing from `3cccbb05` on: NXDOMAIN, NODATA, and NXDOMAIN to another type. The control is a
SERVFAIL in the same place, which "SHOULD be considered a failure to refresh the data
and therefore leave any previous state intact", and does.

**The fix**: an NXDOMAIN takes back the answers kept for every type of the name, a NODATA
the one for its type, and a SERVFAIL still none. A DNS Push subscription that lost every
record before its session ended does the same, which no test here asks for and Hermod's
`WhatThePushTookBack_IsNotServedStale_AfterALostSession` does. In
[`3cccbb05`](https://github.com/Vanaheimr/Hermod/commit/3cccbb05), on Hermod master from
there on.

Severity was **Medium** where stale answers are served at all.

---

## 129 — Truncated answers, and records with a TTL of zero, were kept for serving stale

The two things a cache should not hold. *RFC 1035 §7.4*: "When a response is truncated,
and a resolver doesn't know whether it has a complete set, it should not cache a possibly
partial set of RRs." *RFC 1035 §3.2.1*, which *RFC 8767 §4* repeats where it amends the
definition of the TTL: "Zero values are interpreted to mean that the RR can only be used
for the transaction in progress, and should not be cached."

Hermod's cache holds neither, the first since finding 127. What it keeps for serving
stale it keeps beside the cache, and there it looked at neither TC nor a TTL of zero. A
part of a set even took the place of the whole set that was kept before it.

**What it cost.** While the server was down, the client was given a part of the
addresses, or a record its owner had said was good for one use. The stale answer to a
truncated one still said that it was truncated.

**Repro**, three cases red at `80173a87` and passing from `3cccbb05` on:
- `ServeStaleTests.A_Truncated_Answer_Is_Not_Kept`, after a whole answer and without one
- `ServeStaleTests.An_Answer_With_A_Time_To_Live_Of_Zero_Is_Not_Kept`

**The fix**: neither is kept. A truncated answer leaves what was kept before it, one with
a TTL of zero replaces it. In the same
[`3cccbb05`](https://github.com/Vanaheimr/Hermod/commit/3cccbb05).

Severity was **Low**.

---

## 130 — An address the zone had taken back was still served stale where an alias led to it

What finding 128 left. The same sentence of *RFC 8767 §4*: an answer with NoError or
NXDomain and the AA bit "MUST be considered to have refreshed the data at the resolver".

What `DNSClient.ServeStale` kept were whole answers, each under the name and type that was
asked for. An answer through an alias holds data of two names, the alias and the name it
leads to, and Hermod kept, replaced and forgot it as if it were the alias's alone. *RFC
2308 §2.1* has the example: a query for an alias is answered NXDOMAIN, and "the NXDOMAIN
refers to" the last name of the chain.

**What it cost.** As with finding 128, a client went back to an address its owner took
back, for as long as `ServeStale` allowed. It took a name that is reached through an alias
and by itself, or an alias that is led elsewhere: for a host moved to another provider,
while the new one's name server could not be reached, it was the old address.

**Repro**, four cases red at `3cccbb05` and passing from `b25cdb3c` on:
- `ServeStaleTests.What_An_Answer_Through_An_Alias_Says_Of_Its_Target_Counts`: the alias is
  answered with NXDOMAIN, or with another address, and the name behind it still has the old one
- `ServeStaleTests.An_Address_Kept_Behind_An_Alias_Goes_When`: the name behind the alias
  is gone, or the alias leads elsewhere, and the alias still gives the old address

**The fix**: Hermod keeps RRsets, each once and under its own name, and puts an answer
together when it serves one, following the aliases as its cache does. Every answer of a name
server refreshes the names on its way from the one that was asked for to the last. In
[`b25cdb3c`](https://github.com/Vanaheimr/Hermod/commit/b25cdb3c), on Hermod master from there on.

Severity was **Medium** where stale answers are served at all.

---

## 131 — A stale address behind an alias passed for a fresh one, and its time started again

*RFC 8767 §5*, on the maximum stale timer: "It defines the length of time after a record
expires that it should be retained in the cache."

Many servers answer a query for an alias with the CNAME record alone, and Hermod asks for
the rest. Where nobody answers that second question it takes the stale address, and puts
the two together into one answer. On the way the answer lost its mark: `DNSInfo.IsStale`
was false. So the client took it for a good one, cached it, and kept it for serving stale
with a new expiry.

**What it cost.** An address was served stale for up to twice as long as `ServeStale`
says, and once more for every further alias in the chain. Whoever asked was not told that
it was stale. That violates no RFC, but Hermod's own forwarder goes by it when it adds the
Extended DNS Error "Stale Answer" to what it hands on.

**Repro**, two cases red at `3cccbb05` and passing from `b25cdb3c` on:
- `ServeStaleTests.Serving_A_Stale_Address_Behind_An_Alias_Does_Not_Keep_It_Longer`, with the
  name behind the alias as its control: asked for by itself, its time is over
- `ServeStaleTests.A_Stale_Address_Behind_An_Alias_Is_Told_To_Be_Stale`

**The fix**: an answer with a stale part is a stale answer, and neither cached nor kept. In
the same [`b25cdb3c`](https://github.com/Vanaheimr/Hermod/commit/b25cdb3c).

Severity was **Low**.

---

## 132 — A push client subscribed to a name again without cancelling the SUBSCRIBE it gave up on

*RFC 8765 §6.2.1*: "A client MUST NOT send a SUBSCRIBE message that duplicates the name, type
and class of an existing active subscription on that DSO session." A server that receives one
MUST abort the connection.

A subscription can be given up on while its SUBSCRIBE is unanswered. *§6.4.1* has the message
for that: "It is allowable for the client to issue an UNSUBSCRIBE message for a previous
SUBSCRIBE request for which the client has not yet received a SUBSCRIBE response."

`DNSPushClient` sent none. It waited for the answer and cancelled then, or, where the push
client itself was gone, not at all. Whoever subscribed to the name in the meantime, on the
same connection, sent the server a duplicate of a subscription it had accepted.

**What it cost.** The connection, and with it every other subscription and query on it.

**How it was found.** In Hermod, by a test of its LocalController that failed about once in
ten runs. The suite had `A_Subscribe_Cancelled_In_Flight_Is_Unsubscribed_When_Accepted`, which
answers the SUBSCRIBE before it looks for the UNSUBSCRIBE, and so passes.

**Repro**, three cases red at `b25cdb3c` and passing at `d3f0f0a6`:
- `DnsPushClientTests.A_Name_Given_Up_On_In_Flight_Is_Unsubscribed_Before_It_Is_Subscribed_Again`,
  by the same push client and by the next one
- `DnsPushOverADelegateClientTests`, the case of the same name, in a session OCPP carries

**The fix**: a SUBSCRIBE that is given up on is unsubscribed at once, and ending a
subscription waits until that message is out, so that the next SUBSCRIBE comes after it. In a
carried session a SUBSCRIBE that is still queued does not go out at all. In
[`879cdd87`](https://github.com/Vanaheimr/Hermod/commit/879cdd87), on Hermod master from there on.

Severity was **Medium**.

---

## 133 — A PUSH that arrived between two push clients aborted the connection

*RFC 8765 §6*: "a client MUST be prepared to receive (and silently ignore) Push Notifications
for subscriptions it has previously removed, since there is no way to prevent the situation
where a Push Notification is in flight".

It is `DNSPushClient` that ignores them. When it is let go of, its DNS client and the session
stay, and until the next push client came nobody was there to do so. A PUSH in that time was
taken for a message of an unknown kind: over TCP the client reset the connection, and in a
session OCPP carries it ended the session.

**What it cost.** The connection with the queries on it, and the session the next push client
would have used. The time in which it could happen was short.

**How it was found.** In Hermod, with finding 132. The suite's
`A_Push_After_Unsubscribe_Is_Ignored` keeps the push client, and so passes.

**Repro**, two cases red at `b25cdb3c` and passing at `d3f0f0a6`:
- `DnsPushClientTests.A_Push_After_The_Push_Client_Is_Gone_Is_Ignored`: a reset
- `DnsPushOverADelegateClientTests`, the case of the same name: the PUSH is refused

**The fix**: on a session a SUBSCRIBE was sent on, a PUSH that no push client takes is
ignored. In the same [`879cdd87`](https://github.com/Vanaheimr/Hermod/commit/879cdd87).

Severity was **Low**.

---

## 134 — A label that is not UTF-8 made a response unreadable, and a query for one went unanswered

*RFC 2181 §11*: "any binary string whatever can be used as the label of any resource record."

Hermod holds a name as text and decoded every label as strict UTF-8. An octet that is none threw,
and the exception ended the reading of the whole message: an MX with such a target cost the client
every record of the answer, and a server said FORMERR to a query for such a name.

An octet that is not part of valid UTF-8 is now kept as it is, and written `\DDD` like any other
that has no character. That is what the withdrawn interpretation below had taken for impossible.

**Repro**:
- `AnyLabelInAResponseTests`
- `WireHelperBoundaryTests.A_Label_That_Is_Not_Valid_Utf8_Is_Kept_As_It_Came`
- `DnsPushServerTests.A_Subscribe_For_A_Label_That_Is_Not_UTF8_Is_Accepted`
- `ZoneWalkTests`, the fixture with any label
- `ZoneFileOctetTests.A_Name_In_RDATA_Survives_Its_Own_Text`

**The fix** is in [`cfcb2c3c`](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c).

Severity was **Medium**.

---

## 135 — Names were compared by the case rules of Unicode

*RFC 4343 §3* has an octet "in the inclusive range from 0x41 to 0x5A, the uppercase ASCII letters"
match its lowercase counterpart, and no other octet match anything but itself.

`OrdinalIgnoreCase` also folds ä and Ä, which are different octets in a label and so different
names. A zone answered a query for one with the records of the other, and the cache kept them under
one name.

**Repro**:
- `WireHelperBoundaryTests.Only_The_Letters_Of_ASCII_Compare_Without_Regard_To_Case`

**The fix** is in [`cfcb2c3c`](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c).

Severity was **Low (MUST)**.

---

## 136 — A dot within a label counted as the boundary of a zone

*RFC 1035 §5.1*: "\." can be used to place a dot character in a label. So `a\.bank.` is one label
in the root, and no name of the zone `bank.`.

Hermod asked whether the text of the one name ends with the text of the other. The validator took
`bank.` for a zone that may sign for `a\.bank.` (§5.3.1 wants the signer to be "the zone that
contains the RRset"), a zone answered for such names with authority, and the signer left them out
of the chain when the label ended like a delegation.

**Repro**:
- `AnswerToTheQuestionTests.A_Zone_Cannot_Sign_For_A_Name_That_Only_Looks_Like_Its_Own`
- `ZoneSignerTests.A_Dot_Within_A_Label_Does_Not_Put_A_Name_Below_A_Delegation`
- `WireHelperBoundaryTests.A_Name_That_Only_Ends_Like_Another_Is_Not_Below_It`
- `ZoneWalkTests.A_Dot_In_A_Label_Ends_No_Label`

**The fix** is in [`51606459`](https://github.com/Vanaheimr/Hermod/commit/51606459).

Severity was **High (MUST)**.

---

## 137 — Signed records were Secure whatever name had been asked for

The validator verified every RRset of a response and did not ask what it had to do with the
question. Three responses, all of genuine records, were Secure:

- the TLSA record of `_25._tcp.mail.mallory.` for a question about `_25._tcp.mail.bank.`;
- an alias and the address of a name it does not lead to;
- an alias alone, its end taken away, with nothing to say that there is none.

**What it cost.** DNSSEC is what DANE stands on (RFC 7672). Whoever has a signed zone of their own
and can answer for the resolver could put their certificate association in the place of another's,
and the caller was told that it is Secure. The cache kept records of other names the same way, so
it did not even take a validator.

Now the answer is what the chain of aliases from the question leads to, and the rest is not.

**Repro**:
- `AnswerToTheQuestionTests`
- `AnswerRelevanceTests`

**The fix** is in [`51606459`](https://github.com/Vanaheimr/Hermod/commit/51606459).

Severity was **High (MUST)**.

---

## 138 — A wildcard answered for names that exist, and a denial did not have to rule one out

*RFC 5155 §8.8*: "Validators MUST verify that there is an NSEC3 RR that covers the "next closer"
name to QNAME present in the response." RFC 4035 §5.3.4 has the same for NSEC.

The signature of a wildcard goes out with every answer made from it, and holds for any name below
the closest encloser. Without the proof, `www.example.` could be given the address of `*.example.`.
The reverse was open as well: an NXDOMAIN for a name that a wildcard has data for, and one proven
by the NSEC of a wildcard under an expanded name.

The opt-out case stays as it was: a span with the flag covers, and the answer is Secure.

The cache has to hand out the proof with the answer, and forgets both when one of them expires
(*RFC 4035 §4.5*). It had kept the answer without.

**Repro**:
- `WildcardAnswerProofTests`
- `AliasNegativeCacheTests.A_Wildcard_Answer_Is_Forgotten_With_Its_Proof`
- `WildcardSignatureTests.An_Asterisk_Elsewhere_Is_A_Label_Like_Any_Other`

**The fix** is in [`51606459`](https://github.com/Vanaheimr/Hermod/commit/51606459).

Severity was **High (MUST)**.

---

## 139 — The NSEC record of a zone cut denied what is in the child

*RFC 6840 §4.1* calls an "ancestor delegation" record one with "the NS bit set" and "the Start of
Authority (SOA) bit clear", and allows nobody to take it for a denial of anything at or below the
cut but a DS. The parent does not know what the child has.

Hermod did, for the data at the cut and for the names below it, and below a DNAME. And at the apex
of a zone it took the zone's own NSEC record as proof that the parent has no DS, which makes a
signed zone an unsigned one.

**Repro**:
- `DenialScopeTests`

**The fix** is in [`51606459`](https://github.com/Vanaheimr/Hermod/commit/51606459).

Severity was **Medium (MUST NOT)**.

---

## 140 — The response to an alias had the RCODE, the SOA and the denial of none

*RFC 6604 §3*: "The RCODE in the ultimate DNS response MUST BE set based on the final query cycle
leading to that response."

The server followed an alias within its zones and added what it found. When it found nothing, it
said NOERROR with the alias alone: no NXDOMAIN, no SOA to keep the answer by, and no proof for a
validator. An alias across a zone cut came without the referral.

**Repro**:
- `ZoneWalkTests.An_Alias_To_A_Name_That_Is_Not_There_Is_An_NXDOMAIN`
- `ZoneWalkTests.An_Alias_Across_A_Zone_Cut_Comes_With_The_Referral`
- `AnswersOfASignedZoneTests.An_Alias_To_Nothing_Ends_In_A_Proven_NXDOMAIN`
- `AnswersOfASignedZoneTests.An_Alias_To_A_Name_Without_The_Type_Ends_In_A_Proven_NODATA`

**The fix** is in [`afd8c1cf`](https://github.com/Vanaheimr/Hermod/commit/afd8c1cf).

Severity was **Medium (MUST)**.

---

## 141 — An alias went out without its signature, and one from a wildcard without its proof

*RFC 4035 §3.1.1*: "When placing a signed RRset in the Answer section, the name server MUST also
place its RRSIG RRs in the Answer section."

It did so for the type that was asked for, and not for a CNAME on the way to it. To everybody who
validates, a signed zone with an alias in it was Bogus at the alias.

**Repro**:
- `AnswersOfASignedZoneTests.An_Alias_Travels_With_Its_Signature`
- `AnswersOfASignedZoneTests.An_Alias_From_A_Wildcard_Proves_That_The_Name_Is_Not_There`
- `AnswersOfASignedZoneTests.An_Alias_From_A_Wildcard_To_A_Name_Without_The_Type_Proves_Both`

**The fix** is in [`afd8c1cf`](https://github.com/Vanaheimr/Hermod/commit/afd8c1cf).

Severity was **Medium (MUST)**.

---

## 142 — NODATA for an empty non-terminal came without a proof

A name with nothing at it and something below exists (RFC 4592 §2.2.2), and has no NSEC record of
its own. The proof is the one that covers it. The server looked for one that matches, found none
and sent the SOA alone: Bogus for a validator.

**Repro**:
- `AnswersOfASignedZoneTests.An_Empty_Non_Terminal_Is_Proven_By_The_NSEC_That_Covers_It`
- `ZoneWalkTests.A_Wildcard_With_Names_Only_Below_It_Has_No_Data`

**The fix** is in [`afd8c1cf`](https://github.com/Vanaheimr/Hermod/commit/afd8c1cf).

Severity was **Medium (MUST)**.

---

## 143 — The SOA of a negative answer kept its own time to live

*RFC 2308 §3*: "The TTL of this record is set from the minimum of the MINIMUM field of the SOA
record and the TTL of the SOA itself, and indicates how long a resolver may cache the negative
answer."

It went out as it is in the zone. A resolver that goes by the record's TTL alone kept a denial for
an hour that the zone limits to five minutes.

**Repro**:
- `AnswersOfASignedZoneTests.The_SOA_Of_A_Negative_Answer_Has_The_Smaller_Time_To_Live`

**The fix** is in [`afd8c1cf`](https://github.com/Vanaheimr/Hermod/commit/afd8c1cf).

Severity was **Low**.

---

## 144 — A zone cut within a zone cut, or below a DNAME, was the one referred to

RFC 1034 §4.3.2 walks down from the apex: "If a match would take us out of the authoritative data,
we have a referral", and the first cut ends the walk. Hermod began at the name and walked up, so
that NS records left below a delegation, or below a DNAME, were a referral of their own. They are
not this zone's to speak for.

**Repro**:
- `ZoneWalkTests.The_Topmost_Zone_Cut_Is_The_Referral`
- `ZoneWalkTests.A_Zone_Cut_Below_A_DNAME_Is_Not_Reached`

**The fix** is in [`afd8c1cf`](https://github.com/Vanaheimr/Hermod/commit/afd8c1cf).

Severity was **Medium**.

---

## 145 — ANY with the DO bit had every signature twice

The signatures are records at the name, so ANY finds them. They were added once more for the DO
bit.

**Repro**:
- `AnswersOfASignedZoneTests.No_Record_Is_Sent_Twice_For_ANY`

**The fix** is in [`afd8c1cf`](https://github.com/Vanaheimr/Hermod/commit/afd8c1cf).

Severity was **Low**.

---

## 146 — A record was read past its RDLENGTH, and a number past the end of the message

*RFC 1035 §4.1.3*: RDLENGTH is "an unsigned 16 bit integer that specifies the length in octets of
the RDATA field."

Hermod read the fields of a type and went on wherever they ended. An A record with more than four
octets left the rest to be read as the next record, so the client reported 192.0.2.66, which is in
no record of the message. Past the end of the message, `ReadByte()` returns -1, and `& 0xFF` made
255 of it: an SOA that was cut off had a MINIMUM of 511.

Such a record is refused now, with the message it is in. So are type bit maps that do not add up
(RFC 4034 §4.1.2), and records of `\#` in a zone file whose RDATA is no RDATA of the type.

**Repro**:
- `RecordBoundaryTests`
- `GenericRdataTests`

**The fix** is in [`cfcb2c3c`](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c).

Severity was **High**.

---

## 147 — An SSHFP of a kind Hermod does not know cost the whole answer

Algorithms and fingerprint types are registries that grew three times since RFC 4255. A host that
published one more than Hermod knows had published none: the constructor threw, and the known
fingerprints went with the rest of the response. They are kept now, and match nothing.

**Repro**:
- `RecordBoundaryTests.A_Fingerprint_Nobody_Here_Can_Check_Does_Not_Cost_The_Others`

**The fix** is in [`cfcb2c3c`](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c).

Severity was **Low**.

---

## 148 — The octets above 127 of a character-string were lost

*RFC 1035 §3.3*: "<character-string> is treated as binary information".

Finding 56 had done so for TXT on the wire. In a zone file `\255` became a question mark, in TXT,
SPF, HINFO, CAA, NAPTR and URI, and HINFO and NAPTR could not be written down with a quotation mark
in them. A string longer than 255 octets was taken from a file. A CAA
tag with other characters than letters and digits (RFC 8659 §4.1) is kept when it arrives, and written
in the generic form of RFC 3597: as text it would read as something else.

**Repro**:
- `ZoneFileOctetTests.A_Character_String_Is_The_Octets_It_Denotes`
- `ZoneFileOctetTests.What_Has_No_Character_Is_Written_As_Its_Number`
- `ZoneFileOctetTests.A_String_Has_255_Octets_At_Most`
- `GenericRdataTests.A_CAA_Record_With_An_Unusual_Tag_Is_Written_As_Its_Octets`

**The fix** is in [`cfcb2c3c`](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c).

Severity was **Medium**.

---

## 149 — A zone file was not always read as RFC 1035 says

Found by giving the same files to `named-compilezone`:

- a relative `$ORIGIN` was taken for a complete name;
- a line without a TTL or a class did not have those "last stated" when they stood in the other
  order;
- an omitted owner was the new origin, not the last owner, behind an `$ORIGIN`;
- blanks within quotation marks were folded;
- a number with fewer than three digits behind a backslash, or above 255, was no error in a name;
- a quotation mark or a parenthesis that is never closed went unnoticed, and the records behind it
  with it.

**Repro**:
- `ZoneFileOctetTests.A_Zone_File_Means`
- `ZoneFileOctetTests.An_Octet_Has_Three_Digits`
- `ZoneFileOctetTests.A_File_Whose_Quotes_Or_Parentheses_Do_Not_Match_Is_Refused`
- `MasterFileSyntaxTests`, ZoneFileLexerTests: the class without a type

**The fix** is in [`cfcb2c3c`](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c).

Severity was **Medium**.

---

## 150 — Presentation formats: mnemonics, ech, LOC and SOA

*RFC 4034 §2.2*: "The Algorithm field MUST be represented either as an unsigned decimal integer or
as an algorithm mnemonic as specified in Appendix A.1." Only the integer was read, in DS, CDS,
DNSKEY, CDNSKEY, RRSIG and CERT, and so for the type of a CERT.

*RFC 9848 §3*: "In presentation format, the value is the ECHConfigList in Base 64 encoding". Hermod
took the text for the octets.

And: a SvcParamKey that is no key was dropped instead of refused; a LOC was written with the decimal
comma of a German system, which nobody reads; the SERIAL and the timers of an SOA above 2^31 could
not be written down.

**Repro**:
- `ZoneFileOctetTests.A_Mnemonic_Stands_For_Its_Number`
- `ZoneFileOctetTests.The_Value_Of_Ech_Is_Base64_In_A_Zone_File`
- `ZoneFileOctetTests.A_Record_With_An_Unknown_SvcParamKey_Is_Refused`
- `ZoneFileOctetTests.A_LOC_Is_Written_With_A_Point_In_Every_Culture`
- `GenericRdataTests.The_Largest_Timers_Of_An_SOA_Are_Written_Down`

**The fix** is in [`cfcb2c3c`](https://github.com/Vanaheimr/Hermod/commit/cfcb2c3c).

Severity was **Low (MUST)**.

---

## 151 — The signer put names into the chain of denial that are not the zone's

Hermod signed 117 zones, and BIND's `dnssec-verify` refused some of them:

- names below a DNAME had NSEC records, as if they could be reached;
- a record that is in the zone twice was signed twice over, where RFC 4034 §6.3 has all but one
  removed;
- NSEC and NSEC3 had the MINIMUM of the SOA as their TTL where the SOA's own is smaller (RFC 9077
  §3: "the lesser of the MINIMUM field of the SOA record and the TTL of the SOA itself");
- with opt-out, the empty non-terminals above a delegation that was left out stayed in.

Now `dnssec-verify` and `ldns-verify-zone` accept all of them, and the chain is the one
`dnssec-signzone` makes.

**Repro**:
- `ZoneSignerTests`
- `BindVerifiesHermodSignaturesTests.Bind_Verifies_A_Zone_With_The_Shapes_That_Hide_Names` (category WSL)

**The fix** is in [`51606459`](https://github.com/Vanaheimr/Hermod/commit/51606459).

Severity was **Medium (MUST)**.

---

## 152 — A truncated response lost its OPT record when it had no answers

*RFC 6891 §7*: the OPT record has to be there "when a truncated response (using the DNS header's TC
bit) is returned."

It was kept as long as there were answer records to leave out. A referral or a denial that did not
fit came without it: to the client, a server that does not know EDNS.

**Repro**:
- `TruncationBoundaryTests.A_Referral_That_Does_Not_Fit_Still_Carries_Its_Opt`

**The fix** is in [`afd8c1cf`](https://github.com/Vanaheimr/Hermod/commit/afd8c1cf).

Severity was **Low (MUST)**.

---

## 153 — Requests that cannot be right were answered, and the FORMERR had no OPT record

*RFC 9619 §4*: "A DNS message with OPCODE = 0 and QDCOUNT > 1 MUST be treated as an incorrectly
formatted message." Hermod answered all of the questions in one.

*RFC 6891 §6.1.1*: "If a query message with more than one OPT RR is received, a FORMERR (RCODE=1)
MUST be returned." It took the first. §7 wants the same for an OPT record "that is badly formatted",
and for the response to have an OPT record. Options that do not add up were skipped, and the
FORMERR for a cookie of an illegal length was a bare header, which says that there is no EDNS here.

Multicast DNS keeps its several questions (RFC 6762 §5.3).

**Repro**:
- `QueryFormatTests.A_Query_With_Two_Questions_Is_A_Format_Error`
- `QueryFormatTests.An_OPT_Record_That_Cannot_Be_Processed_Is_A_Format_Error`
- `QueryFormatTests.A_Cookie_Of_A_Length_There_Is_Not_Is_An_Error_Within_EDNS`
- `QueryFormatTests.What_Cannot_Be_Read_Is_Answered_As_Far_As_It_Can`

**The fix** is in [`afd8c1cf`](https://github.com/Vanaheimr/Hermod/commit/afd8c1cf).

Severity was **Medium (MUST)**.

---

## 154 — A zone of class IN answered for the other classes, with authority

*RFC 1034 §4.2*: "The domain database is partitioned in two ways: by class, and by "cuts" made in
the name space between nodes."

A query of class CH for a name in a zone of class IN was NOERROR without a record and with AA: an
authoritative statement about a database this server does not have. It is REFUSED now. And for class
*, "responses to QCLASS=* queries can never be authoritative" (§3.7.1); AA was set.

**Repro**:
- `QueryFormatTests.A_Zone_Has_Nothing_To_Say_About_Another_Class`

**The fix** is in [`afd8c1cf`](https://github.com/Vanaheimr/Hermod/commit/afd8c1cf).

Severity was **Medium**.

---

## 155 — A zone transfer was answered with "no such record"

AXFR and IXFR were taken for types no name has any records of: NOERROR, no answer, AA. Hermod does
not transfer zones, and now says so with REFUSED, as `DNSBatchResponder` did already.

**Repro**:
- `QueryFormatTests.Asking_For_A_Whole_Zone_Is_Not_Answered_With_Nothing`

**The fix** is in [`afd8c1cf`](https://github.com/Vanaheimr/Hermod/commit/afd8c1cf).

Severity was **Low**.

---

## 156 — A chain of compression pointers ended the process

`DNSTools.ExtractName` followed a compression pointer by calling itself, and its only bound was that
no offset came twice. One message has room for 8,000 pointers, each to the one before it. At about
2,500 the stack is full, and .NET ends the process: nothing catches a stack overflow.

**What it cost.** One UDP datagram of 16 KB from anybody took the
server down with everything else in its process. The client reads responses with the same method.

A name has room for 127 labels (*RFC 1035 §3.1*), and a name that was compressed has a label for
each pointer. More than 127 pointers are an error now, and it is a loop that follows them.

The same method could not read a name that ends with a pointer to the root, which §4.1.4 allows.

The suite asks with 300 pointers. The old reader survives those, and gives a name.

**Repro**:
- `CompressionTests.A_Long_Chain_Of_Pointers_Is_No_Name`
- `CompressionTests.A_Name_May_End_With_A_Pointer_To_The_Root`

**The fix** is in [`f1c02b2c`](https://github.com/Vanaheimr/Hermod/commit/f1c02b2c).

Severity was **High**.

---

## 157 — A zone could deny the names of every other zone

The NSEC and NSEC3 records of a denial were verified, and the proof read from them. Nobody asked
whether the name that was asked for is in the zone they come from.

- The last NSEC of a zone names the apex as its next name, and so covers every name behind it in the
  canonical order, and every name before the apex. Those of all other domains are among them.
- An NSEC3 has the hash in its first label (*RFC 5155 §3*), and only that was looked at. The owner of
  any signed zone can publish one with the hash of any name there is.

**What it cost.** Whoever is on the path could take the TLSA record of any domain away with a record
copied from another one: the absence was Secure, and DANE falls back to no DANE (RFC 7672).

A denial is now read from one zone at a time, and only from zones the name is in.

**Repro**:
- `AnswerToTheQuestionTests.A_Zone_Denies_Only_The_Names_Within_It`

**The fix** is in [`c40e0c4a`](https://github.com/Vanaheimr/Hermod/commit/c40e0c4a).

Severity was **High (MUST)**.

---

## 158 — A record of a zone without a DS excused the forged one beside it

A zone that is signed and has no DS record in its parent is Insecure, and so are its records. The
validator returned that verdict for the whole response as soon as it met one of them, and did not look
at the rest. An alias without a signature, in a signed zone, is Bogus by itself. With one record of
such a zone behind it, it was Insecure, which is what every caller takes for an ordinary answer.

Now every RRset gets its verdict, and the response is Insecure only if all others verify or are proven
to be unsigned as well.

**Repro**:
- `AnswerToTheQuestionTests.A_Signed_Record_Without_A_DS_Does_Not_Excuse_The_Others`

**The fix** is in [`c40e0c4a`](https://github.com/Vanaheimr/Hermod/commit/c40e0c4a).

Severity was **High (MUST)**.

---

## 159 — What an alias does not lead to was forgotten at once, or kept for too long

*RFC 2308 §5*: a time to live that reached zero "indicates the cached negative answer MUST NOT be used
again". *§8*: "if a resolver caches anything it must also cache negative answers."

Three things about one case, an alias with nothing at its end:

- No record of the type there: the answer was not cached, and every query went to the servers again. An
  alias of a content network without an AAAA record is the everyday example.
- No such name there: the answer was cached, and had no end. The entry has an answer record, the alias,
  and only entries without one were asked for their age. It went with the next sweep of the cache.
- And it was given to a question for the CNAME record of the alias too. NXDOMAIN is about "the data
  field of the last CNAME" (§1). The alias is there.

**Repro**:
- `AliasNegativeCacheTests`
- `AnswersOfASignedZoneTests.What_Was_Asked_Before_Is_Still_Proven`

**The fix** is in [`ec1e88e0`](https://github.com/Vanaheimr/Hermod/commit/ec1e88e0).

Severity was **Medium (MUST NOT)**.

---

## 160 — One signature that does not verify made an answer Bogus, whatever was beside it

*RFC 6840 §5.4*: "a resolver SHOULD accept any valid RRSIG as sufficient, and only determine that an
RRset is Bogus if all RRSIGs fail validation."

The validator wanted every signature in order. An expired one that nobody had removed, or one of the
new key while the cache still had the old DNSKEY records, made a zone unreachable that has a valid
signature beside it. So did any RRSIG record that somebody added. The signatures over the DNSKEY and
DS records, and over the proof that a zone is unsigned, were read as the RFC says all along.

To try every signature with every key of its tag is what made "KeyTrap" (CVE-2023-50387) possible, so
there is an end to it now: 8 signatures for an RRset, and 4 keys for a signature. RFC 4035 §5.3.1 says
"MUST try each matching DNSKEY RR"; no zone that wants to be resolved has five keys with one tag.

Beside it, and without a number, as RFC 9276 §3.2 leaves it to the validator: an NSEC3 record may ask for
65,535 hash iterations, for each ancestor of a name. One response took three seconds. Above 100 the
answer is now Insecure, once the signature is verified.

**Repro**:
- `AnswerToTheQuestionTests.One_Valid_Signature_Is_Enough`
- `AnswerToTheQuestionTests.A_Hash_That_Is_Repeated_Too_Often_Proves_Nothing`
- `AnswerToTheQuestionTests.A_Denial_Does_Not_Keep_A_Validator_Busy`

**The fix** is in [`001aaf65`](https://github.com/Vanaheimr/Hermod/commit/001aaf65).

Severity was **Medium (SHOULD)**.

---

## 161 — An NSEC3 record with unknown flags was believed, and one with an unknown hash hid the others

*RFC 5155 §8.1*: "A validator MUST ignore NSEC3 RRs with unknown hash types." *§8.2*: "A validator MUST
ignore NSEC3 RRs with a Flag fields value other than zero or one."

Of the flags only the lowest was looked at, so a span with a flag of a later RFC was a denial like any
other. And the first record decided about the hash: with an unknown one there, those behind it were
not read, and a denial that was complete without it was Bogus. Found by reading §8 beside the code.

**Repro**:
- `AnswerToTheQuestionTests.An_NSEC3_That_Is_Not_Understood_Is_Ignored`

**The fix** is in [`001aaf65`](https://github.com/Vanaheimr/Hermod/commit/001aaf65).

Severity was **Low (MUST)**.

---

## Interpretations

Current, not historical. Places where the RFC genuinely permits both readings,
so there is nothing to fix and nothing to close — the suite asserts the dominant
implementation behavior and records the choice here. Anything added to this list
stays on it, including an entry that turns out to be wrong: one is struck through
below rather than deleted, because a withdrawn interpretation is evidence about
how the reading was reached and deleting it would leave the same mistake
available to be made again.

~~A label whose octets are not UTF-8. RFC 2181 §11 permits any binary string
as a label; Hermod holds a name as text and decodes labels as strict UTF-8, so
such a label cannot be represented and `DNSTools.ExtractName` refuses the name.
The alternative is not accepting it — the representation cannot hold it either
way — but decoding leniently, which puts U+FFFD where the octets were. Two labels
that differ on the wire would then be one name, and the record would look valid
and be a different record; finding 54 was that shape. The refusal is the
representation's limit rather than a rule of the DNS, so what the suite pins is
the refusal and not the limit (`A_Label_That_Is_Not_Valid_Utf8_Is_Refused`).~~
**Withdrawn** with finding 134. The representation can hold them: an octet that is not part of
valid UTF-8 has a character of its own there, and `\DDD` in the text.

**A transport client is not a name resolution API.** RFC 6761 §6.3 and §6.4 ask
"name resolution APIs and libraries" to answer localhost names and "invalid"
names themselves. `DNSUDPClient`, `DNSTCPClient`, `DNSTLSClient` and
`DNSHTTPSClient` implement `IDNSClient` too, but each is made for one server and
carries a query to it, as dig does when it is asked about localhost. The library
that chooses the servers and keeps the cache is `DNSClient`, and the API Hermod's
other clients resolve host names through is `NameResolution`. The trackers of
findings 101 and 102 ask those two. They hand `NameResolution` a transport
client, so that what `NameResolution` recognizes, it recognizes itself. A
transport client that sends `localhost.` to its server is not asserted against.

**A link-local name is the DNS client's to resolve.** RFC 6762 §3 sends every
query for a .local name to the Multicast DNS address, and §22.1 item 3 asks
name resolution libraries not to send these names to their unicast servers.
`DNSClient` is a unicast library and has no multicast to send them to; the
trackers of finding 107 ask it only not to send them to its servers. Hermod's
answer to §3 is `HybridDNSClient`, which hands link-local names to Multicast
DNS. `NameResolution` therefore leaves a link-local name to the DNS client it
is given, unlike an "invalid" or a .onion name: that client may be the one that
can resolve it.

**A REFUSED holds back one name, not the server.** RFC 8765 §6.2.2 has the
retry delay of every SUBSCRIBE error but NOTAUTH apply "to all subsequent
requests to this server", and lists REFUSED for "policy or security reasons".
The white paper "DNS Push for OCPP" uses REFUSED one name at a time: a name the
login may not resolve, and one beyond `maxSubscriptions` (section 5.2, T11 and
T12). The station's other names are to be subscribed all the same. Held back
server-wide, a single name a station may not have would stop every other
subscription for the server's delay, five minutes by default. Hermod's fix for
finding 117 therefore keeps REFUSED to its own subscription, as it does NOTAUTH.
Achim Friedland decided this on 2026-12-12. The suite pins it in
`A_Refused_Name_Does_Not_Hold_Back_Another_Name`. Finding 117's trackers use
SERVFAIL and DSOTYPENI, where §6.2.2 applies as it reads.

**Forward compression pointers.** RFC 1035 §4.1.4 defines a pointer as referring
to "a prior occurrence of the same name". Hermod accepts forward pointers; the
suite's strict reference reader rejects them. Leniency on receive is a
defensible robustness choice and violates no MUST, so this is documented rather
than failed (`Forward_Pointers_Are_Not_Prior_Locations`).

**~~IPv6 addresses are written in the fully expanded form.~~ Withdrawn — see
finding 50.** This entry used to read:

> `IPv6Address.ToString()` renders `2001:db8::13` as
> `2001:0db8:0000:0000:0000:0000:0000:0013` … RFC 3596 §2.4 defines AAAA
> presentation by reference to the IPv6 text representation, which permits every
> form RFC 4291 §2.2 allows, **so the record is correct**; RFC 5952 §4 later
> named one canonical *output* form … so the suite records it and compares
> addresses as addresses rather than overturning it.

Every sentence of that is true of the address it looked at, and the conclusion
was still wrong, because the same code path also returned `[::1]` and `[::]` —
bracketed, which is URI authority syntax and not an RFC 4291 form at all. BIND
refuses to load a zone containing one. The entry was written from the fixtures,
the fixtures have no `::1`, and so the half that made zones unloadable was never
in view. It is kept here rather than deleted because how it was reasoned is worth
more than what it concluded: an interpretation is only ever as wide as the cases
that were in front of it.

The prediction it ended on held exactly.
`Hermod_Renders_A_Record_The_Way_The_Reference_Signer_Did` did say so — the
moment AAAA stopped diverging, the exact-set assertion failed with *"the set of
types Hermod renders differently from BIND has changed: Missing: AAAA"*. A
divergence that disappears fails just as loudly as one that appears, which is the
only reason a table of accepted divergences is safe to keep at all. That table is
now empty.

**Compression is off by default.** `DNSServerOptions.UseCompression` defaults to
false. Compression is optional (RFC 1035 §4.1.4), so this is a size/CPU trade-off
rather than a conformance question — but it is the reason answer owner names come
back in the zone's capitalization rather than the query's.

**What a server answers a failed SIG(0).** RFC 2931 names no RCODE. §3.1 only
says servers are "not required to check a request SIG(0)" outside privileged
operations, and having decided to check, the specification offers nothing about
what to say when the check fails. Hermod answers NOTAUTH (9), which is what
RFC 8945 §5.2 prescribes for the same situation under TSIG and what BIND sends;
the refusal is unsigned, because a sender whose key was just rejected cannot
tell our signature from anyone else's. The tests assert this reading rather than
a requirement, and it is the one thing here another implementation could
reasonably differ on.

**RFC 8080 §6's examples carry a labels field their own owner name does not
justify.** The published RRSIG lines read `RRSIG MX 3 3600 …`, which is one field
short of the presentation format — the algorithm is missing and the 3 is the
labels. RFC 4034 §3.1.3 counts the labels of the owner name without the root,
making `example.com.` two; the signatures only reproduce with three. Since the
labels octet is inside the signed data, there is no reading under which both the
counting rule and the published signature can hold.

The suite reproduces the examples as they are rather than as they should be, and
says so at the call site. What the vectors are there to measure is the EdDSA
construction — PureEdDSA rather than the pre-hashed variant, an empty Ed448
context, the right canonical form underneath — and for that purpose the field
values only have to match whatever produced the signature. A test that "corrected"
the labels to 2 would be a different test, and a failing one.

**The case of the hexadecimal digits in a generic RDATA.** RFC 3597 §5 asks for
"words of hexadecimal data encoding the actual RDATA field" and says nothing
about case. Its own examples use both: `abcd ef 01 23 45` in one, `0A000001` in
another. BIND writes upper, Hermod writes lower, and there is no reading under
which either is wrong.

It is recorded here rather than folded away because of what finding 50 was. That
divergence was also written down as harmless, and was harmless in exactly the
half the corpus could show. So the exception made for this one is deliberately
narrow: `Bind_And_Hermod_Read_The_Same_Records` folds case only for RDATA that
actually begins with the `\#` token, and compares every other field exactly —
base-64 key material included, where case is content rather than spelling. A
change that made Hermod write something other than a case variant of the same
octets still fails.

The reason to be confident this one really is cosmetic, where finding 50's was
not: the generic *text* form never enters a signature. DNSSEC signs wire octets
(RFC 4034 §3.1.8.1), so no canonical form depends on how the hex was spelled,
and every reader of a zone file accepts both. There is no second half hiding
behind this one.

**A message carrying both a TSIG and a SIG(0).** RFC 2931 §3.2 forbids the
combination — "either a single TSIG or one SIG(0) but not both" — and again
names no RCODE. Hermod answers FORMERR (1), reading it as a malformed message
rather than an unauthenticated one; NOTAUTH would be defensible too. What is
*not* defensible is serving it, which is why this is asserted at all: a server
that checks only the outermost record lets a sender attach a valid signature of
the kind that is checked and a decorative one of the kind that is not.

**The first question of a lookup asks for a unicast reply.** RFC 6762 §5.4 wants
the unicast-response bit on the questions a host sends "immediately on wake from
sleep or interface activation", and says questions created afterwards "SHOULD NOT
have the unicast-response bit set on the first question of the series". Hermod's
client sets it on every lookup's first question by default (`RequestUnicastResponses`),
so that an answer a responder multicast less than a second ago — and may not
multicast again yet (§6) — still reaches it at once. That is a reason, and a SHOULD
NOT is precisely the requirement that admits one, so the suite asserts only that
the first question carries the bit and records the choice here. Repeating the bit
on retransmissions has no such reason and is finding 78.

**A character past ASCII in a SvcParam value.** RFC 9460 Appendix A describes zone
files as "representing arbitrary octet sequences in basic ASCII text", and its ABNF
ends `non-special` at 0x7E: a character past 0x7F is outside the syntax, and every
octet above 0x7E has `\DDD` for it. A reader that is handed octets can refuse such
a character or pass it through. Hermod's SvcParam reader is handed text instead,
a zone file already decoded or the "data" string of a DNS JSON answer, so it has
to decide which octets a character stands for, and it takes the character's UTF-8
encoding: what a reader of the file's own octets sees when the file is UTF-8.
Refusing it would be just as defensible. One octet per character would not be,
because it has no octet for U+0100 and above. The suite pins the edge rather
than the choice: U+007F is one octet and U+0080 the first that is two
(`A_Character_Past_Ascii_Is_Its_Utf8_Octets_From_The_First_One_On`), which is
what the mutation sweep of Hermod#191 found unasked.

## Where the coverage ends

Capabilities Hermod does not claim are **not** findings, and they are no longer
listed here — keeping a second copy of the coverage boundary only guaranteed the
two would drift apart. One source now:
[README § RFC coverage](README.md#rfc-coverage), which says for each gap what is
missing and what is blocking it.
