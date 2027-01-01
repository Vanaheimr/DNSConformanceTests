# Hermod DNS Conformance & Interoperability Test Suite — Plan

Goal: an independent .NET 11 test solution that measures **Vanaheimr Hermod**'s DNS
client and server implementation against the DNS RFCs, and validates it against
real-world implementations (BIND, Knot, ldns, public resolvers).

The suite lives *outside* the Hermod repository (Hermod, Styx and their siblings
MetrologicalCBOR.NET and TOTP.NET are consumed as git submodules under `libs/`) so it can evolve independently, act as an
unbiased referee, and be run against any Hermod revision.

---

## 1. Guiding principles

1. **Never test Hermod with Hermod.** Every conformance assertion is checked
   against an *independent reference*: a minimal hand-written wire codec
   (`RawDns` in `DNSConformance.Core`), byte vectors taken from RFC examples,
   fixtures produced by BIND's signing tools, or the behavior of well-known
   implementations (dig/kdig/delv/drill, public resolvers).
2. **Conformance failures are results, not test bugs.** When Hermod deviates
   from an RFC "MUST", the test stays red and the deviation is recorded in
   `FINDINGS.md` with RFC chapter & verse. The suite is the report.
3. **Offline by default, graceful everywhere.** Tests that need the network,
   WSL, or Docker are tagged with NUnit categories and skip with a clear
   message (`Assert.Ignore`) when the prerequisite is missing.
4. **Every test names its law.** Tests carry `[Property("RFC", "…")]` and a
   comment quoting the requirement they encode, so a failure directly cites
   the specification.

---

## 2. What Hermod implements (inventory from code review)

| Area | Implementation |
|------|----------------|
| Message model | `DNSPacket` (+`DNSResponse`), `DNSQuestion`, `DNSInfo` (client view), `DomainName`/`DNSServiceName` (63-byte label / 255-byte name limits) |
| Wire codec | `DNSPacket.Serialize/ToByteArray` (optional name compression), `DNSPacket.Parse` (server-side request parsing), `DNSInfo.ReadResponse` (client-side, reflection-based RR registry), `DNSTools` (names, compression pointers with loop detection, character-strings) |
| Resource records | ~45 types: A, AAAA, NS, CNAME, DNAME, SOA, PTR, MX, TXT, SPF, HINFO, RP, AFSDB, LOC, SRV, NAPTR, URI, CAA, EUI48/64, TLSA, SMIMEA, CERT, SSHFP, OPENPGPKEY, DS, DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, CDS, CDNSKEY, CSYNC, ZONEMD, SVCB, HTTPS, OPT, TSIG, TKEY, KEY — each with wire parse/serialize, zone-file presentation (`ToZoneFileString`, `ParseZoneFileString`), and DoH-JSON parsing |
| EDNS0 | OPT pseudo-RR (payload size, ext-RCODE, version, DO bit), typed options: Client Subnet (7871), Cookie (7873), TCP Keepalive (7828), Padding (7830), Extended DNS Errors (8914); extended-RCODE combining on receive |
| Client transports | `DNSUDPClient` (with TCP fallback on TC), `DNSTCPClient`, `DNSTLSClient` (DoT, custom cert validation), `DNSHTTPSClient` (DoH: GET base64url, POST binary, Google/Cloudflare JSON; plain-HTTP test modes), `DNSSSHClient` (DNS over SSH: the subsystem `dns@open.charging.cloud` on a session channel, on an SSH connection of its own or one it is handed; a server of a mixed `DNSClient` through `DNSServerConfig.OverSSH`) |
| Client orchestration | `DNSClient`: multi-server race, SERVFAIL retry, pooling, positive cache, NODATA negative cache (2308), aggressive NSEC cache (8198), CNAME/DNAME chasing with loop detection (6672), auto DNS Cookies, auto Client Subnet, DNSSEC validation hook |
| Server | `DNSServer`: UDP unicast + multicast, TCP, **TLS (DoT server)**, **HTTPS (DoH server, RFC 8484)**; `AuthoritativeDNSRequestHandler` + `InMemoryDNSZone` (`Add/Set/Remove/AddZoneFileString`); opcode≠0 → NOTIMP, zero questions → FORMERR, NXDOMAIN vs NODATA. Every transport shares one `DNSMessagePipeline` — signature verification, padding and serialization have a single implementation, so a transport decides how a message arrives and never what a valid signature is |
| DoH server | `DNSOverHTTPSServer` (HTTP/1.1) and `DNSOverHTTP2Server` (HTTP/2, the version §5.2 recommends), standalone or as `DNSServer` listeners, both rendering one `DNSOverHTTPSResource`: GET `?dns=` base64url and POST `application/dns-message` on `/dns-query`; any valid DNS response (NXDOMAIN, SERVFAIL) carried by 200 (§4.2.1), 404/405/406/415/400 for requests that never became a DNS question, `cache-control: max-age` from the smallest Answer TTL or the SOA MINIMUM (§5.1), and the requestor's EDNS(0) payload size ignored as §6 requires — so it caps neither the answer nor its padding |
| Zone file | `DNSZoneFile` reads the RFC 1035 §5.1 master file format and `InMemoryDNSZone.AddZoneFile` loads one; a relative name is completed against the current origin, and refused when there is none rather than taken as complete |
| Zone | `InMemoryDNSZone` is a zone once it holds an SOA: apex-aware, RFC 1034 §4.3.2 lookup with delegations as referrals, empty non-terminals, RFC 4592 wildcard synthesis, SOA cited on every negative answer (2308 §3). Given a pre-signed zone it also serves it — RRSIGs and NSEC/NSEC3 proofs selected per RFC 4035 §3.1 and RFC 5155 §7, gated on the DO bit. `ZoneDenialOfExistence` selects a proof, never invents one — inventing is `DNSSECZoneSigner`'s job. `Sign` is the other direction: the zone hands itself to that signer in process, and what comes back is indistinguishable from an offline signer's output, so everything downstream is unchanged. It also reports the two states an outside judge cannot see — `SignaturesAreStale` when records have moved on from the signatures covering them, and `SignaturesExpireAt` for the failure that arrives with nobody doing anything — and `Resign` / `ResignIfDue` act on both. Caller-driven on purpose: a timer inside a zone would need disposing, would fire on a thread nobody owns, and would make every test of it wait for the wall clock |
| DNSSEC | `DNSSECValidator`: `ValidateRRSig` (RFC 4034 §3), `VerifyDS` (§5, SHA-1/256/384), `ComputeKeyTag` (App. B), chain-of-trust walk, IANA root trust anchor (KeyTag 20326), RFC 5011 rollover with hold-down. `DNSSECSigning` is the other direction — signatures and public-key encodings for algorithms 8, 10, 13, 14, 15 and 16 |
| Signing | `DNSSECZoneSigner` signs a zone: RRSIGs over every authoritative RRset (RFC 4035 §2.2, so not a delegation's NS RRset nor its glue), an NSEC chain (§2.3) or an NSEC3 one (RFC 5155 §7.1) with empty non-terminals and opt-out, DNSKEYs signed by the key signing keys and the rest by the zone signing keys. `DNSSECSigningKey` holds both halves of a key and computes the DS a parent would publish. Judged by BIND's `dnssec-verify` on the zone file and, since the zone can sign itself at runtime, by `delv` on the answers a live server gives from it — which is the harder of the two, because a zone file has no labels field and no opt-out flag to get wrong. Never used to make the suite's own fixtures |
| Transaction security | `TSIGSigner` (RFC 8945, shared secret) and `SIG0Signer` (RFC 2931, public key) over wire bytes, both wired into `DNSServer` (UDP and TCP listeners, `TSIGKeys` / `SIG0Keys` / `SIG0ResponseKey`) and `DNSUDPClient` (query *and* TCP retry); `TKEYExchange` for the Diffie-Hellman mode of RFC 2930 |
| Not present | zone transfer (AXFR/IXFR), dynamic update (RFC 2136) |

### Deviations found, and their fate

Every deviation the suite has confirmed is fixed in Hermod. They are not restated
here, and neither is how many there are — [FINDINGS.md](FINDINGS.md) is the
single record, with chapter and verse, the mechanism, the change, and the test
that pins each one, and its first line keeps the count. This paragraph used to
keep it too, and still said fifty-seven when that line said a hundred and twelve. The
summary table at the top of that file is the fastest way in.

**The escape asymmetry is answered.** This plan used to record that RFC 1035 §5.1's
own example of an escape is `\.` placing a dot inside a label, while `DomainName`
refuses a name written that way and `DNSServiceName` carries `EscapeLabel` and
`IsEscaped` helpers of its own. The asymmetry is the design, and it is the right
one: `DomainName` is host name syntax (RFC 1035 §2.3.1, RFC 1123 §2.1), where a
label is letters, digits and hyphens and no character in it has a special meaning
to escape. `DNSServiceName` is the presentation format of §5.1, a strictly larger
language, and it implements `\X`: `a\.b.example.` parses there into the two labels
`a.b` and `example` and is written back out escaped. Pinned by
`NameSyntaxAndLimitTests`, which now asserts both halves. The round did find
something in the same place — the other question those two types answer
differently, which is how long a name may be — and that became finding 57.

One edge is noted and not claimed: `DNSZoneFile` reads `$ORIGIN` with
`DomainName.TryParseLenient`, so an origin whose name needs an escape would be
refused although §5.1 permits one there. Unverified, and rare enough that it is
recorded rather than chased.

Still open from that round: `URL.Parse("x")` answers `https://x`, inventing a
scheme where RFC 3986 has no relative URIs; that is a question for `URL` rather
than for a record type, and it reaches DNS only through a URI record's target.

One review suspicion did *not* survive contact with a test: the compression-offset
bookkeeping produces messages that decode correctly under the suite's strict
reader, including multi-record shared-suffix cases
(`Compressed_Response_With_Many_Shared_Suffix_Names_Stays_Valid`).

A second one was dismissed too early, and is worth keeping as a caution. This
plan used to record that `DNSPacket.Parse` handling only A and OPT in request
sections "turned out not to matter for well-formed queries, whose question
section carries no RRs". The reasoning was sound and the conclusion was wrong:
a *query* carries no records, but a signed one does, and the first TSIG request
Hermod ever received made the parser throw and the server answer FORMERR. It
became finding 16. The lesson is not that the review was careless — it is that
"no caller does this today" is an observation about callers, not about the code.

---

## 3. Test taxonomy — four layers

### Layer 1 — Protocol conformance (offline, pure)
Byte-level checks of encoding/decoding against RFC wire formats using the
independent `RawDns` codec and RFC-published vectors. No sockets.

### Layer 2 — Behavioral conformance (offline, loopback sockets)
Hermod client ⇄ scripted fake servers (raw UDP/TCP/TLS/HTTP listeners that
replay hand-crafted bytes, and a scripted subsystem behind an SSH listener),
and raw socket clients ⇄ real Hermod `DNSServer`.
Verifies protocol *behavior*: retries, TCP fallback, framing, RCODEs,
truncation, EDNS negotiation, robustness against malformed input.

### Layer 3 — Interoperability (WSL / network)
* GNU/Linux tools (dig, kdig, delv, drill — installed in WSL Debian) querying
  the Hermod server running on Windows.
* BIND `named` (WSL) serving fixture zones — Hermod client queries it.
* Public resolvers (Cloudflare, Google, Quad9) over Do53/DoT/DoH, DNSSEC
  domains with known validity (signed / deliberately broken).
* BIND `dnssec-signzone`-produced signed zones as DNSSEC fixtures; `delv`
  validating Hermod-served signed data against a fixture trust anchor.

### Layer 4 — External conformance suites (optional, documented)
* ISC **DNS Compliance Testing** (`genreport`) against the Hermod server —
  the EDNS compliance battery behind dnsflagday. Set up: build it once with
  `interop/genreport/build-genreport.sh`, which also carries the one workaround
  it needs (its `configure` finds `<resolv.h>` but does not add `-lresolv`, so
  the link fails on symbols glibc does export). `GenreportComplianceTests`
  drives it and asserts its verdict; the tests skip when the binary is absent.
  No BIND development package is required — the README asks for libresolv, not
  for libdns/libisc.
* **Zonemaster** in undelegated mode against a Hermod-served zone. Set up, in
  `ZonemasterUndelegatedTests`. Two pieces of plumbing carry it: the checker
  speaks only to port 53 and offers no way to change that, so a socat pair
  bridges the WSL VM's own address on 53 to the ephemeral port the fixture
  bound on the Windows side — port 53 is free there, WSL's own resolver holding
  it only on the gateway address — and the container runs with `--network host`
  to reach that bridge. The relay has to be held by a process this side owns:
  a socat backgrounded inside one `Wsl.Run` is reaped when that `wsl.exe`
  returns, which looks exactly like a firewall problem one call later.
  Start the daemon with `wsl -u root -e /usr/sbin/dockerd`, or make it survive
  a restart with `[boot] systemd=true` in `/etc/wsl.conf` plus `wsl --shutdown`;
  the tests skip with that instruction when it is not running.

---

## 4. RFC coverage matrix

Focus column = what the suite asserts. Status legend:

| | meaning |
|---|---|
| ✅ | implemented **and** verified by a passing test |
| ❌ | implemented and tested — **test fails**: a confirmed Hermod deviation, see [FINDINGS.md](FINDINGS.md) |
| 🟡 | partially covered — the basics are tested, edge cases are not yet |
| ⬜ | planned, not implemented yet |
| 📋 | tested, but reported as an observation rather than asserted (SHOULD-level or genuinely ambiguous) |

Counts as of the full 2026-11-13 Windows run, on .NET 11 at Hermod 3ec1d3ae:
**2360 tests, 2356 ✅, 0 ❌, 4 skipped**. All twelve test projects and every category ran, including the public
resolvers, WSL tools, Docker servers and native multicast DNS-SD. The four skips
are RSA public-key exponent cases that Windows CNG cannot import; the Linux CI
leg covers them. Every deviation the suite has found is fixed; see
[FINDINGS.md](FINDINGS.md).

### 4.1 Core message & wire format (`DNSConformance.WireFormat.Tests`)

| RFC | Topic | Focus | Status |
|-----|-------|-------|:--:|
| 1035 §4.1.1 | Header layout | golden bytes: ID, QR, Opcode, AA, TC, RD, RA, Z, RCODE bit positions; section counts | ✅ |
| 1035 §4.1.2 | Question | QNAME/QTYPE/QCLASS encoding, round-trip | ✅ |
| 1035 §3.1 | Name encoding | root name, single/max label (63), max name (255), rejection of oversize | ✅ |
| 1035 §4.1.4 | Compression | decode pointer chains (incl. RFC's F.ISI.ARPA example layout), pointer loops rejected, forward pointers, encode-side pointer correctness (decode with RawDns) | ✅ |
| 1035 §2.3.3 | Case | original case preserved byte-exactly on the wire | ✅ |
| 4343 | Case-insensitive identity | names differing only in case are equal, hash alike and order alike | ✅ |
| 2181 §11, 4343 §3 | Any label | octets that are not UTF-8 are kept and written `\DDD`; only ASCII letters have a case; a dot within a label is no boundary (findings 134, 135 and 136) | ✅ |
| 1035 §4.1.4, §3.1 | How far a name is followed | 127 pointers and 255 octets at most, and a pointer to the root at the end (finding 156) | ✅ |
| 1035 §4.1.4 | Compression (encode) | shared suffixes actually emit pointers; repeated labels resolve correctly; mixed case compresses against its lowercase twin | ✅ |
| 2181 §8 | TTLs | TTL is 31-bit ✅; a received TTL with the sign bit set reads as zero, every value below it is taken literally, a TTL held in memory is capped rather than wrapped on the way out, and OPT keeps the extended RCODE that lives in the same four octets ✅ (finding 38) | ✅ |
| 3597 §2 | Unknown RR types | an unknown type is kept as opaque data in requests ✅ (findings 16, 21) and in responses, without costing the records behind it ✅ (finding 21) | ✅ |
| 3597 §4 | RDATA compression | the eleven post-1035 types no longer compress the names in their RDATA ✅ (finding 22), nor do KX, HIP and LP, whose own RFCs forbid it too; the five RFC 1035 types still do | ✅ |
| 3597 §5 | Presentation format | `\#` generic RDATA both ways, `TYPEnnn`/`CLASSnn`, a bare decimal is a TTL ✅ (finding 23), a known type written generically re-reads as that type | ✅ |
| 1035 §5.1, 3597 §5, 4034 §3.2, §4.2 | What a mnemonic is | a decimal is a TTL also where a class has its number, and a comma-separated list of mnemonics is no class, no type, no Type Covered and no type in a bit map ✅ (finding 98) | ✅ |
| 3123 §4 | APL wire form | family, prefix, and the negation flag in the top bit of the length octet — plus the MUST only octets can show: no trailing zero octets in the AFDPART, since `10.0.0.0/16` and `10/16` print identically | ✅ |
| 4025 §2.3 | IPSECKEY gateway | four shapes chosen by the octet before them; type 3's length is written nowhere, so the boundary between gateway and public key is found by walking labels — read off the wire for every type, not only through the presentation format | ✅ |
| 2782 | SRV selection | priority walked in order rather than stopping at the lowest, weight-0 targets reachable but rare, equal weights spread ✅ (finding 52) | ✅ |
| 2782, 4343 | SRV endpoints as values | `DNSSRVEndpoint` declares `IEquatable` and `IComparable` and honoured neither: `Equals` returned false unconditionally — `x.Equals(x)` included — while `CompareTo` returned zero unconditionally, so every endpoint was unequal to every other *and* sorted equal to it. `GetHashCode` was built properly from all seven fields, which is what made it quietly wrong: two identical endpoints shared a bucket and then disagreed about being the same one, so `Contains`, `Distinct` and `HashSet` all lost. Now ordered by priority and then weight — the order RFC 2782 walks — with target and port breaking ties, and the target compared case-insensitively per RFC 4343 with the hash folding the same way | ✅ |
| 3597 §2, 4025 §2, 4701 §3.1, 8914 §2 | The shortest RDATA a record can have | a record of a known type arriving shorter than its own fixed fields is still a record, and reading it as zeros is what keeps the stream where the next one begins (finding 21). IPSECKEY with nought, one and two octets of its three; DHCID at exactly its three-octet header, with the fields present and the digest empty, and below it with the fields reporting themselves absent rather than guessing zeros; an Extended DNS Error of exactly its two-octet info code, whose EXTRA-TEXT is absent and not empty | ✅ |
| 9460 §2.1 | A quoted SvcParam value keeps its spaces | §2.1 separates SvcParams on whitespace and lets a value be quoted, which means a quoted value may contain the whitespace that otherwise separates them. `alpn="h2 h3" port=8080` is two parameters and not four, runs of spaces are one separator, and the rule holds for HTTPS as well as SVCB — they carry a copy of the splitter each, which is how findings 31, 32 and 34 happened |
| 4255 §3.1.3, 6594 §3 | An SSHFP fingerprint is as long as its type says | SHA-1 is twenty octets and SHA-256 is thirty-two, counted in octets rather than hex characters, and a record whose fingerprint is shorter is refused ✅ (finding 54) — it used to be accepted with the difference filled in as zeros, which also made this very check unreachable. A valid fingerprint of either type in RFC 3597 §5's generic form is the same record |
| 4025 §2.5 | An IPSECKEY gateway is what its type says | the gateway type octet decides the field's meaning and the length decides nothing: a name of four octets stays a name, a name of sixteen stays a name, and `2.97.98.0` — whose octets are `02 61 62 00`, a perfectly good encoding of `ab.` — stays an address |
| 1876 §3 | LOC's hemispheres, in either case | the letter both sets the sign and advances the cursor, which are two conditions over the same four spellings; a zone file may use either case, and reading `s` as northern puts the location on the wrong side of the equator without failing anything |
| 1035 §2.3.3 | Mnemonics are read in either case | "no significance should be attached to the case" — for the class, for the type, and for the type a RRSIG says it covers, which a second reader parses. The header tries class, TTL and type against the same token, so a case-sensitive attempt at any of them is a record type it will never reach |
| 1035 §4.1.3 | The largest RDATA that can be written down | RDLENGTH is sixteen bits, so 65535 octets of RDATA are exactly expressible and 65536 are not. Twenty-two record types carry a copy of that guard and not one of them had been reached from either side: twelve are driven to the octet here — TXT and SPF counted in character-strings, where the last text that fits is 65279 octets in 256 chunks rather than 65535; URI, whose target carries no length prefix; RRSIG, SIG, TSIG, TKEY, NSEC, SVCB and HTTPS; the RFC 3597 §5 generic form through the reader; and the constructor that refuses it outright. The other ten can never fire, and §2.3.4 is why: their RDATA is one or two domain names plus fixed octets, and a name stops at 255 | ✅ |
| 1876 §2, §3 | A LOC that stops early, and the smallest size it can state | §3's presentation form is brackets inside brackets — minutes, seconds, hemisphere, altitude and three precisions all optional — so every bracket is a comparison against how many tokens actually arrived, and reading one token past the end turns the record into "not a LOC" rather than into a crash. Three lines that stop at three different brackets. And §2's size octet: zero centimetres is a size and not an absent field, and nine centimetres is base nine with power zero — one reduction further writes 1e1, which is ten | ✅ |
| 9460 §2.1, §2.2, §7.1 | What a SvcParam looks like with nothing to say | `SvcParam = SvcParamKey ["=" SvcParamValue]` puts the `=` inside the optional group, so `no-default-alpn` — whose value §7.1 says MUST be empty — is written as the key alone. On the wire the same parameter is the last four octets of the RDATA, which is the least a parameter loop may still enter. And the escaping: §2.1 writes a value as an RFC 1035 §5.1 character-string, printable being 0x20 through 0x7E with both ends inside — and each end is its own comparison | ✅ |
| 9460 §2.1, §7, Appendix A | Each SvcParamKey up to its edges | RFC 9460's own vectors pin the middle of every key, and the mutation sweep of finding 89's fix found that was all they pinned. Now each key one step inside its rule and one outside: an alpn-id of 255 octets and of 256, ports 0 and 65535 and 65536 and `+80`, a hint of the other family or with a zone index, a backslash in a list that escapes neither a comma nor a backslash, a decimal escape of two digits and a blank, a key on its own at the end of the line. And the writer handed octets its keys cannot hold — a `mandatory` out of order, an alpn-id of no octets, a port of three — which it has to write as `keyNNNNN` and read back unchanged | ✅ |
| 9460 §2.1, §2.4.3, §8, Appendix D.3 | The failure vectors | all six of D.3's figures for SVCB and HTTPS. The four that are one value its key cannot take are refused, and so are a key written twice, a `mandatory` naming a key the record lacks, and `no-default-alpn` without `alpn` ✅ (finding 90) | ✅ |
| 5155 §3.3 | An absent salt, and a hash that fills its digits exactly | "represented as '-' (without the quotes) when the Salt Length field has a value of 0" — an empty hex string in its place moves every field behind it one token to the left. And the next hashed owner name as base32hex, pinned against a value computed outside Hermod; that half closes nothing, and says so, because the encoder's inner loop turns out to give the same string read either way | ✅ |
| 1035 §5.1 | A line that has to read back | the type is the one field §5.1 puts no brackets around, so a header that runs out of tokens before reaching it is missing a type and has to say so rather than read one token further. And two records that write six tokens and wanted seven: TSIG (RFC 8945 §4.2) and TKEY (RFC 2930 §2) each refused the presentation form they had just produced | ✅ |
| 7553 §4.4, §4.5 | A URI record with no URI in it | two MUSTs on the same octet: §4.4 says the Target "MUST NOT be an empty URI" and §4.5 that "The length of the Target field MUST be greater than zero". Priority and Weight take four octets, so an RDLENGTH of exactly four is the one length this type may never have. It was refused already — by a URL parser one line below that happens not to accept an empty string, which is a guard standing on an accident rather than on the rule; the rule is now where the octets are counted | ✅ |
| 7553 §4.4, 3597 §3, 3986 §1.1.2 | A URI record's target | any URI of RFC 3986 is a target, with or without `//`, and the target is carried as the octets that were written: no scheme added, none refused ✅ (finding 99) | ✅ |
| 7871 §6 | An option that carries no address | a source prefix of zero bits truncates the address to nothing, which §7.1.2 uses to say "do not scope this query": four octets, and a whole option rather than a short one | ✅ |
| 4025 §2.5 | A gateway name that runs off the end | §2.5 makes gateway type 3 a wire-encoded domain name and §2.4 forbids compressing it, so the only thing that ends it is a root label. A record that stops before one arrives is malformed, and RFC 3597 §2 still wants the reader past it: the walk has to end at the last octet rather than one after it | ✅ |
| 1035 §5.1 | What a backslash means | the master file gives two escape forms and both of them are syntax: `\X` quotes the character so its special meaning does not apply, and `\DDD` is the octet that decimal number names. Neither survives into the record ✅ (finding 56) — a single quoted character-string, which is every SPF, DKIM and DMARC record there is, used to take a path that kept them. And the lexer's side of the same rule: an escaped quote does not end a string, so the blanks behind it are data. `\X` quotes one character even when two digits follow it, and `\255` is the largest octet |
| 1035 §5.1, §3.3.14, 7208 §3.3 | Every character-string, quoted or not | a TXT line's strings are read whichever way each is written, with §5.1's escapes in both; a line mixing the two is several strings; SPF reads them as TXT does and joins them; `\256`, a backslash before one or two digits, a backslash at the end and a string with no closing quote are refused ✅ (finding 100). A JSON API's bare TXT text, Google's form, stays one text | ✅ |
| 1035 §5.1 | Where a line is allowed to run out | three tokens cannot be a resource record whatever they are, and a header that reaches four without a type is missing a type — two refusals with two messages, and naming which is which is the point. An assertion that looks for the word "type" cannot tell them apart, which is how this test read when the sixth round wrote it |
| 3597 §5, 4034 §3.2 | How a type is written when nobody has a name for it | "When the mnemonic is not known, the TYPE representation ... MUST be used" ✅ (finding 55). RRSIG wrote a bare decimal and read one back, so its round trip closed over a line no other implementation takes; SIG wrote the same and could read only `TYPE0` of all the RFC 3597 §5 spellings. One writer and one reader now, and both of them case-insensitive per §2.3.3 |
| 1035 §3.4.1, 3596 §2.2 | An address is as wide as its type says | thirty-two bits and a hundred and twenty-eight, counted at the number and on both sides of it, through the array reader and the stream reader alike. A guard that has only ever seen the right answer is indistinguishable from one that accepts anything |
| 7871 §6, 7873 §5.2 | An option whose width its own field decides | the ECS family decides how wide the address is, and reading a four-octet prefix as the start of a sixteen-octet one puts the client in a different internet; a server cookie is eight to thirty-two octets, and a bound that fires on one side only lets the other through |
| 2782 | The two labels in front of a name, as a value | `_Service._Proto.Name` is two labels and both identify the service: `_sip._tcp` and `_sip._udp` are two record sets. An equality that needs only one of them to agree makes them one, an ordering that consults the second when the first has answered sorts by the wrong one, and an emptiness test asked of nothing has to answer rather than throw |
| 1035 §4.1.4, 3597 §4 | Where a name may not become a pointer | §4.1.4 measures a pointer from the start of the message, so RDATA lifted out of one carries no pointers — not when an owner name is rewritten, and not when RDATA is handed to another reader. And §4.2's own rule: RP is RFC 1183, so neither of its names may be compressed even when the message has already written that very name |
| 7477 §2.1 | A CSYNC that names no types | the SOA serial and the flags are the record; §2.1.3's type bit map is a list of what to process, and a list of none is a record with nothing to do rather than a field missing |
| 1876 §2, §3 | A size that says nothing, and a token that is not a hemisphere | a size that will not parse and a size below zero are both outside what two four-bit unsigned integers can hold, so the RFC's default stands for either. And §3 names exactly four spellings for the longitude hemisphere: a token that is none of them is still the altitude's, and a reader that steps over it anyway shifts every field behind it |
| dns-json | The least a JSON `data` field can say | SVCB and HTTPS need a priority and a target, NSEC a next name, LOC four words — one word fewer is not a record, one word more is the optional part beginning, and a comparison shifted one step loses exactly that part without failing. The path finding 48 lived in | ✅ |
| 4025 §2.4, §2.5 | IPSECKEY name and key | the gateway name uncompressed (RFC 3597 §4), and a record with algorithm 0 and no key — legal by §2.5, and refused by BIND in both the presentation and the generic form | ✅ |
| 3123 §5 | APL presentation | the text form both ways, negation included; an address family the RFC gives no syntax for falls back to the RFC 3597 §5 generic form rather than invented syntax; an empty prefix list is legal and reads back as one | ✅ |
| 3123 §5, §5.1, §5.2 | APL: what the format refuses, and what it must not | fifteen items that are not §5 syntax — no address family, an unparseable one, one past sixteen bits, no prefix, a prefix past an octet, an address that does not parse under the family it claims, and a family §4 gives no AFDPART — each refused with nothing left behind for the caller. And the other direction, which no rejection test can see: §5.1's `0..32` and §5.2's `0..128` asserted from *both* sides, so a /32 and a /128 host route stay legal. Found by a mutation sweep, which reported all nine of `TryParse`'s refusals as changeable to acceptance unnoticed | ✅ |
| 4701 §3.1, §3.5 | DHCID | the identifier type code, digest type code and digest; the presentation form as base-64 of the whole block rather than of the digest alone, against all three of the RFC's own examples; a record of exactly its header has its two type codes and an empty digest, in base-64 as in the generic form | ✅ |
| 3596 §2.4, 5952 §4 | AAAA presentation | IPv6 address text, not URI authority text — no brackets ✅ (finding 50) — and the canonical form of each §4 subsection, every expectation taken from `named-checkzone -D` | ✅ |
| 1035 §5.1, 4592 §2.1.1 | Relative wildcard | `*` as a relative owner name is completed against the origin like any other — the completed name is what has to be valid, not the fragment on the line ✅ (finding 51) |  ✅ |
| 1035 §5.1 | Two readers, one file | `named-checkzone -D` flattens a hand-written zone and Hermod's reading is compared to it record for record, as an exact set both ways — the corpus holds the directives, relative names, unit TTLs, wildcards and IPv6 forms a generated zone cannot, which is where findings 50 and 51 hid | ✅ |
| 4035 §2 | Runtime signing | `InMemoryDNSZone.Sign` signs the zone in process; `delv` validates what a live Hermod then serves, in NSEC and NSEC3 — answer, wildcard, NODATA and DNSKEY | ✅ |
| 4035 §2 | Re-signing | signing twice replaces the previous signer output rather than accumulating it, so the zone does not grow and no key is published twice | ✅ |
| 4035 §2 | Staleness and expiry | a record added after signing is reported stale rather than served as a silently broken chain, and the expiration the zone reports is the one in its RRSIGs | ✅ |
| 3597 §6 | Equality | unknown RDATA compared as octets, case sensitively | ✅ |
| 6895 §3.1, §3.2 | IANA registries | the TYPE and CLASS spaces are partitioned, not flat. Server side: no response carries a QTYPE-only code point as a record TYPE or CLASS, TYPE 0 and both obsolete mail QTYPEs are answered NODATA with the SOA, and `*` is still served with data types — the counterpart that stops "answer nothing" from passing. Registry side: every mnemonic checked against the suite's own table, and both halves of the mnemonic/generic split asserted ✅ (finding 39) | ✅ |
| — | Robustness | empty/short/garbage messages, absurd section counts: typed failure, never a hang | ✅ |

### 4.2 Resource records (`DNSConformance.ResourceRecords.Tests`)

Per type: (a) wire round-trip through Hermod, (b) decode of a RawDns-built
golden RDATA, (c) re-encode equality, (d) zone-file presentation parse/print
round-trip where supported.

| RFC | Types | Notable edge cases | Status |
|-----|-------|--------------------|:--:|
| 1035 | A, NS, CNAME, SOA, PTR, MX, HINFO | SOA 32-bit serial/timers; MX preference; two-name and character-string RDATA | ✅ |
| 1035 §3.3.14 | TXT | multi-character-string RDATA (> 255 B), concatenated per RFC 7208 §3.3 | ✅ |
| 1035 §3.3.14, 6763 §6.1 | TXT: the 255-octet limit, both sides | a character-string of exactly 255 octets is legal and 256 is not, and the count is of UTF-8 octets rather than characters — 128 two-octet characters are 256 octets and must be refused | ✅ |
| 6763 §6.4 | TXT: what a DNS-SD key is, and what a string means | keys are "printable US-ASCII values (0x20-0x7E), excluding '='" — both ends of that interval accepted, control characters, 0x7F, non-ASCII and '=' refused. A string with no '=' is a boolean attribute with a null value; `k=` is a key set to nothing, which is not the same thing; the split is at the *first* '=' so a base64 value keeps its padding; strings beginning with '=' and empty strings are silently ignored; and of a repeated key only the first occurrence counts, case-insensitively | ✅ |
| 1035 §3.3.14 | TXT: several quoted strings, or one text | the JSON `data` field is read as a list of character-strings only when it is one: an escaped quote belongs to the string it is inside, and a word outside the quotes, an unterminated string, or no quotes at all make it a single text rather than a parse failure. An empty quoted string is still a string — §6.1's "0-255 bytes" includes zero | ✅ |
| 3596 | AAAA | full/compressed IPv6 forms | ✅ |
| 1183 | RP, AFSDB | two-name RDATA | ✅ |
| 2230 | KX | a preference and an exchanger whose case is kept, read and written as BIND writes them, sixteen bits to the preference and nothing after the name; never compressed (§3.1), although MX, whose shape it has, may be. RDATA that is no KX — a pointer, a name cut short or followed by an octet — is kept as the octets that arrived and shown in the generic form, and the record behind it is still read | ✅ |
| 1876 §2 | LOC | the scaled octet over all 256 values, the lat/lon 2^31 offset, the altitude reference at both extremes | ✅ |
| 1876 §2 | LOC version | an unrecognised version, or an undefined scaled octet, is written generically per RFC 3597 §5 ✅ (finding 29) | ✅ |
| 1035 §5.1 | Master file format | `$ORIGIN`, `$TTL`, `@`, omitted owner names, parenthesised records, comments; relative names completed against the origin in the owner and in the RDATA, and refused when there is no origin ✅ (finding 45); the reference interop zone loads whole and into a zone | ✅ |
| 1035 §5.1, 3597 §5, 4034 §3.2 | What the zone-file reader refuses | a line short of name, class, type and RDATA; an owner name with a label past §2.3.4's 63 octets; a header with no type in it; a type with nothing behind it; a token that is neither a mnemonic nor `TYPEnnn`. A TTL the 32-bit field cannot hold, in every spelling — a bare number past it, units multiplying past it, a digit run no integer type can hold, a number with no unit and a unit with no number. A generic form whose length is not a decimal integer, is past `RDLENGTH`, or disagrees with the octets given. A signature time that is not a time, or outside the seconds since 1970 that §3.2's field counts. And the refusal *names the part that is missing*, which is the difference between a reader that helps and one that only says no | ✅ |
| 1035 §4.1.3, 3597 §5, 4034 §4.1.2 | Where RDATA ends | a type refuses an octet more or less than its fields have, on the wire and behind `\#`, and a type bit map that does not add up (finding 146) | ✅ |
| 1035 §3.3, §5.1 | The octets of a character-string | `\DDD` above 127 in the six types that hold one, and back; a CAA tag of letters and digits (finding 148) | ✅ |
| 1035 §5.1 | A zone file, read as `named-compilezone` reads it | relative `$ORIGIN`, the last stated owner, TTL and class, blanks within quotation marks, and quotation marks and parentheses that do not match (finding 149) | ✅ |
| 4034 App. A.1, 4398 §2.2, 9848 §3, 9460 §2.1, 1876 §3 | Presentation formats | the mnemonics of algorithms and certificate types, `ech` in Base64, an unknown SvcParamKey refused, a LOC in every culture, an SOA above 2^31 (finding 150) | ✅ |
| 4034 §4.1.2, 4035 §5.4 | A type bit map's three ways of saying no | `TypeBitMapContains` is what authenticated denial of existence turns on, and had no direct test at all. A bit that is set is the only yes; a type past the end of its window's bitmap is absent rather than an error; a type whose window is not in the map is absent; and a map whose declared bitmap length runs past the record asserts nothing — the same shape as finding 4, where a length was believed over the octets actually present | ✅ |
| 6891 §6.1.1 | Record interface | `IDNSResourceRecord` writes both forms, wire and master file, so the zone-file reader's result needs no cast; OPT refuses with the section that says why | ✅ |
| 1035 §3.2.4, §5.1 | Class and TTL | the class is read from the line rather than assumed IN — `CH` and the `CLASS3` form — and a TTL may be written with BIND's units in a record, in `$TTL` and in the SOA intervals | ✅ |
| 1876 §3 | LOC master file | size and both precisions survive a zone-file line ✅ (finding 28); the defaults apply only to omitted fields | ✅ |
| 2782 | SRV | priority/weight/port/target; no RDATA compression on emit | ✅ |
| 3403 | NAPTR | flags/service/regexp character-strings | ✅ |
| 4034 | DNSKEY, RRSIG, DS, NSEC | type bitmap windows (RFC 4034 §4.3 worked example, wire + zone-file), RRSIG field layout, DS digest lengths | ✅ |
| 5155 | NSEC3, NSEC3PARAM | salt, flags, iterations, next-hashed-owner; §3.3 presentation form in both directions ✅ (finding 43) | ✅ |
| 4255 | SSHFP | algorithm/fingerprint-type matrix | ✅ |
| 4398 | CERT | type/keytag/algorithm | ✅ |
| 6698/8162 | TLSA, SMIMEA | usage/selector/matching-type, underscored owner names | ✅ |
| 6742 | NID, L32, L64, LP | NID and L64 as four groups of the AAAA syntax and never "::" (§2.1.2, §2.3.2), written as BIND writes them, lowercase and without leading zeros; L32 as a dotted quad with no leading zero, which is how Erratum 3413 corrected the RFC's own examples and what BIND insists on; LP's FQDN uncompressed (§2.4.1.2) and never its own owner, in any case; ten, six and ten octets, and RDATA of any other length kept as it arrived | ✅ |
| 7043 | EUI48, EUI64 | fixed-width RDATA | ✅ |
| 7208 | SPF | as TXT-shaped record | ✅ |
| 7344 §3 | CDS, CDNSKEY | mirror the parent DS/DNSKEY formats | ✅ |
| 8078 §4 | delete sentinel | `CDS 0 0 0 0` and `CDNSKEY 0 3 0 0` built, recognised only in the mandated form, refused as a near miss, and only as an RRset of exactly one record | ✅ |
| 7344 §4.1 | parent acceptance | apex, signed by a key in *both* the current DNSKEY and DS RRsets, must not break the delegation — each refusal told apart from the others | ✅ |
| 6840 §5.2 | unfollowable delegations | a DS RRset with no usable algorithm or digest leaves the zone unsigned rather than forged ✅ (finding 26); one usable record among unusable ones still validates | ✅ |
| 4035 §5.3.3 | malformed keys | seven malformed key shapes through all eight algorithms: refused, never thrown ✅ (finding 27) | ✅ |
| 7477 | CSYNC | SOA-serial + flags + type bitmap | ✅ |
| 7553 | URI | target is raw remaining octets, **not** a domain name | ✅ |
| 7929 | OPENPGPKEY | binary blob | ✅ |
| 8005 | HIP | §5's three boundaries: the HIT and the key where their lengths put them, and the rendezvous servers to the last octet of the RDATA, uncompressed (§5.6); all three examples of §7, the HIT read in either case and written in capitals as BIND writes it, and a key split by whitespace read as a key and a server, as §6 says. A HIT or a key of length zero is not a HIP (§5), nor are lengths that run past the RDATA | ✅ |
| 8005 §5, §5.1, §5.3, §5.6, §6; 2230 §3.1; 6742 §2.4.1; 1035 §2.3.4, §3.2.1 | HIP, KX and LP at the ends of their fields: a HIT and a key as long as their length fields can say, RDATA of 65535 octets, no rendezvous server, the root as a name, and a name of 255 octets next to one of 256 | ✅ |
| 8659 | CAA | critical flag bit, length-prefixed tag, unprefixed value | ✅ |
| 8976 | ZONEMD | serial/scheme/hash | ✅ |
| 9460 | SVCB, HTTPS | alias mode, service mode + SvcParams, round-trip, RDLENGTH-bounded parsing | ✅ |
| 6672 §2.2 | DNAME | RDATA shape ✅; the substitution on labels, so a name that merely ends with the owner's spelling is not redirected ✅ (finding 24); the 255-octet limit told apart from "does not apply" ✅ | ✅ |
| 6891 | OPT | see EDNS project | ✅ |
| 8945 | TSIG | record shape ✅, signing and verification ✅, and both ends wired: the server verifies signed queries and signs replies, the client signs and checks (UDP/TCP) | ✅ |
| 2535 §3, 3445 | KEY | wire round-trip, protocol fixed at 3, the use bits, "no key information" distinguished from a restricted key; presentation round-trip ✅ (finding 46) | ✅ |
| 2535 §4.4, 4034 §3.2 | Signature times | a signature time in both published presentation forms, for SIG as well as RRSIG ✅ (finding 46); the epoch and the last second 32 bits can count are read, and one second outside either end is refused | ✅ |
| 2539 | Diffie-Hellman in KEY | length-prefixed prime/generator/public value; well-known-group indices refused rather than read as a prime | ✅ |
| 2930 §4.1 | TKEY, Diffie-Hellman mode | the §4.1 keying material, checked against the formula applied by hand; the derived secret used as a real TSIG key | ✅ |
| 2930 §4.2 | TKEY, GSS-API mode | needs a Kerberos/SPNEGO stack | ⬜ |
| 2535 §4, 2931 | SIG, SIG(0) | record shape ✅, signing and verification ✅, and both ends wired: the server verifies signed queries and refuses what does not verify, the client signs over UDP and TCP | ✅ |

### 4.3 EDNS0 (`DNSConformance.Edns.Tests`)

| RFC | Focus | Status |
|-----|-------|:--:|
| 6891 §6.1 | OPT wire form: root owner, CLASS=payload size, TTL=extRCODE/version/flags, DO bit 0x8000 (golden bytes) | ✅ |
| 6891 §6.1.3 | extended RCODE combining (upper 8 bits from OPT) | ✅ |
| 6891 §6.1.1 | exactly one OPT, in the additional section; payload size 0 disables EDNS | ✅ |
| 6891 §6.1.2 | unknown option codes preserved as generic options; malformed option lengths survived | ✅ |
| 7871 | Client Subnet: family, prefix lengths, address truncated to the prefix | ✅ |
| 7873 §4 | Cookie option: 8-byte initial client cookie; the legal option lengths of §5.2.2 asserted on their own, not only through the FORMERR they cause | ✅ |
| 7873 §4.1 | client cookie derived from the client address, the server address and a client secret — stable per server, different per server, and not a value that survives a change of address | ✅ |
| 7873 §5.3 | client: a response echoing a client cookie that was never sent is discarded, only the server half is stored ✅ (finding 25), BADCOOKIE retried once with the supplied cookie, a cookieless response still accepted | ✅ |
| 9018 §4 | server cookie: SipHash-2-4 over §4.4's exact input, all four Appendix A vectors reproduced byte for byte in both directions, a 128-bit key required, and §4.3's window compared with RFC 1982 serial arithmetic | ✅ |
| 7873 §5.2 | server: a server cookie bound to the client cookie, the client's address and a timestamp; BADCOOKIE with a fresh cookie when it is missing or wrong; FORMERR for illegal lengths; unchanged behaviour without a cookie or without a secret | ✅ |
| 7830 §3 | Padding option: code 12, OPTION-LENGTH is the octet count, all-zero outbound, any value accepted inbound, at most one per OPT meta-RR | ✅ |
| 8914 | Extended DNS Error: info-code + extra-text | ✅ |
| 7828 | TCP Keepalive: zero-length in queries, 2-byte 100 ms units in responses, malformed lengths rejected — the option's *encoding*. Whether one ever reaches the wire, and what a client does with it, is a transport question and lives in §4.6 | ✅ |
| 8467 §4.1 | the block lengths themselves — 128 and 468 — and the arithmetic that reaches them; the *policies* that apply them are with the transport that carries them, in §4.6 | ✅ |

### 4.4 Client behavior (`DNSConformance.Client.Tests`) — vs. scripted servers

| RFC | Requirement under test | Status |
|-----|------------------------|:--:|
| 1035 §4.1.2 | query construction: QDCOUNT=1, QR=0, RD set, correct QTYPE/QCLASS | ✅ |
| 5452 §9.2 | transaction IDs vary and span the 16-bit space | ✅ |
| 5452 §4.1 | a response with a non-matching ID is never accepted as the answer | ✅ |
| 5452 §4.2 | …and the query keeps waiting for the genuine response instead of aborting | ✅ |
| 5452 §9.1 | the response's question is the one that was asked — name, class and type — checked where every transport passes through, not per client | ✅ |
| 5452 §3 | a reply with no question section is equivalent to no outstanding question, so it is never the answer — the cheapest forgery, since it needs no knowledge of what was asked | ✅ |
| 4343 | …and the names are compared case-insensitively, so a server that folds the QNAME has still answered | ✅ |
| 6891 §6.2.3 | client advertises EDNS0 with a payload size ≥ 512 | ✅ |
| 7766 §5 | TC=1 over UDP → retry over TCP, full answer surfaced | ✅ |
| 7766 §8 | TCP 2-byte length framing; reassembly of split prefix / dribbled bytes | ✅ |
| 7766 §6.2.1 | multiple queries on one TCP connection; recovery when the server closes | ✅ |
| 7766 §7 | a response that does not match is skipped, not returned: a late answer to a timed-out query leaves the reused connection usable, a stale one never reaches the caller, a message too short for a header is consumed rather than stranded, and a read abandoned mid-message drops the connection | ✅ |
| 7766 §6.2.4, 7858 §7 | a connection that ends under a query: closed or reset between queries, the query is asked once more on a new connection, and a server that ends every connection it is given gets the query and one retry, not a client that opens connections until the deadline. A connection that ends *inside* an answer is asked again the same way — the query cut off and every one pipelined beside it, whose answers never began ✅ (finding 91) | ✅ |
| 7766 §7 | an answer that arrives out of order reaches its caller when it arrives: three queries pipelined, the third answered first, and it returns while the other two are still held | ✅ |
| 7828 §3.2.2, §3.1 | TIMEOUT 0 with an answer still outstanding: nothing more goes out on that connection, and the outstanding answer is waited for. And the 0 is about the connection it arrived on — a later connection that never sent the option is reused, and a query asked while the 0 drains is answered on the next connection, which the query after it shares ✅ (finding 92). The DoT client built from a URL keeps an advertised idle timeout like the one built from an address | ✅ |
| lifecycle | a disposed TCP, DoT or DoH client refuses the next query with `ObjectDisposedException` and sends nothing | ✅ |
| lifecycle | a TCP or DoT client whose connection was refused connects again for the next query, rather than holding on to the socket that never connected | ✅ |
| 1035 §4.2.1 | UDP timeout respected; silence never hangs the caller | ✅ |
| 1035 §3.2.1 | a record stops being served when its own TTL is over, while a longer-lived record cached beside it at the same name goes on being served — the entry has a lifetime and so does every record in it, and only the second is the one the TTL is about | ✅ |
| consistency | one event, four transports: a query that runs out of its own time reports `IsTimeout` over UDP, TCP, DoT and DoH alike. DoH used to call its own deadline a plain failure, because the HTTP layer turned the cancellation into a statusless response before the timeout path could see it — no wire rule, but it decides whether a caller retries a slow resolver or writes it off as broken | ✅ |
| consistency | the TCP retry of a truncated UDP answer is the same query: when it runs out of the query's time, that is a timeout too | ✅ |
| consistency | a query whose time runs out before its connection is up reports the same timeout: over TCP, DoT, DoH and SSH to a server whose queue of connections is full, and over the last three to one that says nothing in the handshake. TCP and DoT called it a plain failure until 90e26c8a, because the connect makes one failed result of everything that ends it | ✅ |
| consistency | a response refused for its transaction id, its question or its cookie reports the timeout its query had and the time it ran, as every other failure does — over DoH and on the UDP client's TCP retry, where the refusal reaches the caller | ✅ |
| robustness | garbage responses produce a result object, not an unhandled exception | ✅ |
| 2308 §2.1/§2.2 | NXDOMAIN vs NODATA reported distinctly; per-(name,type) keying | ✅ |
| 1034 §3.6.2, 4035 §3.1.1, §4.5, 6672 §3.1, §5.3.1 | a cached answer holds the RRset asked for with the RRSIGs that cover it, and the CNAME or DNAME chain that leads to it with each link's signature; a DNAME beside the chain is left out, and an expired link or a loop is a miss | ✅ |
| 8305 §3 | the addresses to connect to: the other family's answer within the Resolution Delay is taken, one past it is not waited for, and a negative answer first does not end the wait | ✅ |
| 8305 §4, §5 | the connection to them: an address that refuses is followed by one of the other family, over TCP, DoT and DoH, by address and by name, whichever family is preferred; with both open the preferred family is dialled and the other never is; `IPv4Only` and `IPv6Only` never dial the family they rule out (finding 113) | ✅ |
| 6761 §6.3, §6.4 | special-use names: every name below localhost is the loopback address, and a localhost name asked for another type a negative answer, with the cache or without it (finding 101); every "invalid" name is NXDOMAIN (finding 102). None of them is sent, by `DNSClient` or by `NameResolution` ✅ (findings 101, 102) | ✅ |
| 7686 §2 | .onion names: NXDOMAIN from `DNSClient`, whatever the server answers, and `NameResolution` refuses them without asking a DNS client (finding 105) | ✅ |
| 6762 §22.1 | the link-local names of Multicast DNS — `.local.`, `254.169.in-addr.arpa.`, `8.e.f.ip6.arpa.` to `b.e.f.ip6.arpa.` — are not sent to a unicast server unless the client is told to, and the names beside them, label by label, are (finding 107) | ✅ |
| 8880 §7.2 | the reverse names of ipv4only.arpa are answered without asking: PTR `ipv4only.arpa.`, NODATA for another type, NXDOMAIN below them (finding 109) | ✅ |
| configuration | a server listed twice is one server, and two that differ in transport, port, address or name are two; a client given servers asks only those, also when both searches are handed null; closing a pooled connection says whether there was one | ✅ |
| 2308 §5 | NXDOMAIN served from the negative cache | ✅ |
| 2308 §5 | NODATA served from the negative cache; a referral is not mistaken for one | ✅ |
| 1035 §4.1.3; 4255 §3.1 | a response is read as far as its records say and no further: what is left of an RDATA is no record, a number cut off is none (finding 146); an SSHFP of an unknown kind is kept beside the others (finding 147) | ✅ |
| 2181 §11 | a response with any label in it is read, and an alias to one followed (finding 134) | ✅ |
| 2308 §1, §5, §8 | an alias to nothing: asked about once, forgotten with the alias or the SOA, and no answer about the alias itself (finding 159); what the cache hands out of a signed zone is still Secure | ✅ |
| 1034 §3.6.2, 4035 §5.4 | records of a name that was not asked for and no alias leads to are neither handed on nor kept (finding 137) | ✅ |
| 2308 §4 | negative TTL is min(SOA MINIMUM, SOA TTL), and the entry actually expires | ✅ |
| 6672 §2.2 | the resolver performs the substitution itself when a server sends a DNAME without the synthesized CNAME, and declines the names it does not cover ✅ (finding 24); loop protection | ✅ |
| 2931 §3.1 | the client signs its query, and signs the TCP retry too — finding 19 was that the retry went out unsigned and nothing reported it | ✅ |
| 2931 §3.2 | a response signature that does not verify is discarded; one that cannot be checked is ignored without error | ✅ |
| 8945, 2931 (transports) | both mechanisms over DoT and DoH: the message read back out of the TLS framing and out of a `?dns=` parameter, signature present, last, and verifying; an unconfigured client signs nothing | ✅ |
| DNS over SSH §3.1, §3.2, 4254 §6.5, 7766 §8 | `DNSSSHClient` against a scripted subsystem `dns@open.charging.cloud` (white paper "DNS over SSH"): the client writes first and the channel begins with the length of its query — appendix A.1 octet for octet behind the ID, asked for under the name of A.4 — and length and message go to the channel in one write, which the server sees as reads that are each one query whole | ✅ |
| DNS over SSH §3.3 (T2), 7766 §6.2.1.1, §7, 7858 §3.3 | three queries outstanding at once on one channel, answered third, first, second, each handed to its own caller; a message with the ID of one query and the question of another answers neither; a message with an ID nobody waits for is skipped for the answer behind it, and with nothing behind it the query runs out of time | ✅ |
| DNS over SSH §3.2 (T3), 7766 §8 | SSH packets do not delimit messages: an answer of 60,000 octets written 997 at a time, its length an octet at a time, arrives whole, and so do two answers when one channel write holds the end of the first and the start of the second | ✅ |
| DNS over SSH §3.3, §3.5 (T19), 7766 §6.2.4, 4254 §6.10 | a channel ends, the connection stays: after the server ended the idle channel — exit-status 0, EOF, CLOSE — the next query opens a new channel on the same SSH connection, one TCP connection and one login in all; a query in flight when its channel ends, with exit-status 0 or 1, or whose answer was cut off in its middle, is asked again once on a new channel of that connection; and a server that ends every channel gets the query twice, not a client that dials again | ✅ |
| DNS over SSH §3.4, 7828 §3.2.2 | the idle timeout a server advertises is the channel's: the client ends the channel before it expires and keeps the SSH connection, on which the next query opens a new one | ✅ |
| DNS over SSH §3.4 (T22), 8467 §4.1, 7830 §3 | queries are padded to the closest multiple of 128 octets — 128, 128 and 256 for three names — by one Padding option of zero octets, and the same queries from a client told not to pad are the control | ✅ |
| DNS over SSH §3.1 (T11), 4254 §6.5 | a refused subsystem is a failure and not a timeout, `LastConnectionError` says it was the refusal, it is asked for once per query, and not an octet of a query is sent — the server's count of the connection, the login and the request being the control. The connection stays for the next attempt. A served subsystem that does not answer is the timeout, and leaves no connection error | ✅ |
| DNS over SSH §4.1 (T5) | a host key that is not the pinned one: no login attempt, no channel, no query — with the TCP connection the relay counted, and a second client that pins the right key and is answered, as the controls | ✅ |
| DNS over SSH §3.5, §6.3 (T12) | a connection the client was handed is not closed when the client is disposed of, and carries a second client's channel afterwards under the one login; a connection the client dialled itself is closed with it | ✅ |
| DNS over SSH §7.1, §4.1 | a server over SSH among the servers of a `DNSClient`: it answers beside a UDP server that does not, the UDP server answers beside it when it does not, and a server named with the transport SSH and no word on how its connection is had is refused by the constructor and by `SetDNSServers`, which leaves the servers as they were | ✅ |
| DNS over SSH §3.5, 7766 §7 | a length of 0, or a message too short for a header, in front of an answer does not desynchronise the channel: it is consumed, the answer behind it is read and the channel kept, as `DNSTCPClient` is held to. §3.5's "protocol errors end the channel" is read as the server's rule — see the test for the reading | 📋 |
| DNS over SSH §3.3–§3.6 | the stream rows above, asked of `DNSSSHClient` in the same tests with a channel where they say connection: a channel closed, reset with its connection or cut off under a query (7766 §6.2.4), TIMEOUT 0 with an answer outstanding and what follows it (7828 §3.2.2, §3.1), the answer sent first handed over first (7766 §7), a refused connect that is not held on to, disposal twice and a query after it, a query disposed of in flight, the one deadline of a two-type query, a failure's runtime, a timeout that says so, the recursion bit, the types sent, and a bare header that is no answer | ✅ |
| DNS over SSH §3.3, 7766 §6.2.4, 4254 §5.2 | 35 queries that fill the window of a channel, whose end finds one of them half written, are all asked again on a second channel (finding 126) | ✅ |
| 8490 §6.6.1, 8765 §6.5, 4254 §5.2 | a RECONFIRM waits behind the queries that fill the window of its channel, and a Retry Delay ends the session meanwhile: it is not sent, and `ReconfirmAsync` says so | ✅ |
| DNS over SSH §3.3, 7766 §6.2.4 | the same when the connection is reset, and no third time when the second is reset too; a channel that ended while idle costs the next query none of its two tries; a connection that takes no more sessions is asked for a channel once | ✅ |
| 8490 §6.4.1, §6.6.1, §7.1.2 over SSH | a DSO session is the channel's: no edns-tcp-keepalive option goes out on that channel any more and one does on the next, an idle session ends its channel, and so does a Retry Delay, also while a query waits for the window; the SSH connection stays | ✅ |
| DNS over OCPP §3.5 (T1, T2) | `DNSDelegatedClient` against a carrier the test plays: the example of the white paper "DNS over OCPP" goes out octet for octet as printed there, two queries in one batch, and its two answers are read as the paper describes them | ✅ |
| DNS over OCPP §3.2 (T16), 9619 §4, 8484 §4.1, 6891 §6.1.2, 8467 §4.1 | what a query says: one question, DNS ID 0, RD, 4096 octets on offer, or what the client was set to (RD, DO, an option, a size, no OPT record at all); padded to the closest multiple of 128 octets, a query of exactly 128 and one of 129 among them | ✅ |
| DNS over OCPP §3.2, §3.4, §5.4, §6.1 | what a batch is: one outstanding at a time, what is asked meanwhile together in the next, at most sixteen queries and in their order, only those asked for the same context (`via`), and none that nobody waits for any more | ✅ |
| DNS over OCPP §3.3 (T3) | what an answer is: matched by its position, a refusal said of its own query only; one that is missing, null, empty, garbage, cut off or to another question costs its own query and no other | ✅ |
| DNS over OCPP §3.3, §3.4 | a batch that fails, fails all its queries, and the next is sent; every query keeps its own deadline and the batch is given the longest, a second at least; a carrier that never answers holds up the next batch no longer than its time; a client that is closed fails what waits at once | ✅ |
| DNS over OCPP §5.4 | a context of the caller that cannot be compared: the queries asked for it fail at once, and the next query is sent and answered | ✅ |
| consistency | a query without a time limit waits for its answer through a delegate as well, alone and beside a query that has a limit; cancelled, it holds up no other. Hermod gave it a second, or the time of the query beside it, until eb5302de: an infinite timeout is minus one millisecond, and the batch is given the longest. No finding, as no RFC gives a client's query a time | ✅ |
| 1035 §7.4, 2181 §9 | a truncated answer is told to be truncated and is not cached, through a delegate and over TCP: the next query is asked again and gets the whole set (finding 127) | ✅ |
| 8767 §4, §5 | serving stale: an expired answer is served while the server is down, answers SERVFAIL or REFUSED, with a TTL of 30 seconds and told to be stale; the server is asked first every time, and its next answer is the one that counts and the one kept; nothing beyond `ServeStale`, and nothing at all by default; a SERVFAIL leaves what is kept | ✅ |
| 8767 §4, 2308 §5 | an NXDOMAIN or a NODATA refreshes the data: the address from before is not served when the server is down afterwards, nor after an NXDOMAIN to another type (finding 128) | ✅ |
| 1035 §3.2.1, §7.4, 8767 §4 | what may not be cached is not kept for serving stale either: a truncated answer, and one with a TTL of zero (finding 129) | ✅ |
| 8767 §4, 2308 §2.1, §2.2, 6604 §3 | what counts as refreshed is what an answer says of every name in it: NXDOMAIN and another address through an alias, the name behind a kept alias gone, an alias led elsewhere (finding 130) | ✅ |
| 8767 §5 | a stale address behind an alias that is still answered is told to be stale, and is not kept longer for having been served (finding 131) | ✅ |
| 8767 §4, 1034 §3.6.2, 2308 §5 | what an answer or a denial takes back and what it leaves: a name that becomes an alias, or stops being one, has nothing left of what it was; one type denied or changed leaves the other; `ANY` with an answer or a denial counts for every type; a TTL of zero replaces what was kept | ✅ |
| 8767 §4, §5, 6672 §3 | a stale answer through a chain of CNAMEs or a DNAME has every record of the fresh one; every record has its own maximum stale time, and an alias alone does not stand in for the address behind it | ✅ |
| 4035 §4.5, §3.2.3 | a stale answer has the signatures of the fresh one, and claims no AD bit the server did not set | ✅ |
| 8767 §4, 2308 §2.2 | a NODATA takes the address back from a resolver with the SOA and from the zone's server without one; a referral, FORMERR and NOTIMP do not; a client told to use no cache serves nothing stale | ✅ |
| 2308 §5, §6; 6762 §22.1 | a NODATA the cache holds for a name it has nothing else of is the answer, with the response it came in; every type asked for has to be known to have none; without a name server it answers for a link-local name too | ✅ |
| 8767 §4, 8765 §6.3.1 | DNS Push and serving stale: a record pushed away does not come back once the session is gone, and what the name server said after the session is served stale, not what was pushed before | ✅ |
| 8490 §5.1, §5.4, §5.4.1, §7.1 | DNS Stateful Operations on `DNSTCPClient`, against a server the test plays message by message (`ScriptedDsoServer`): the Keepalive that establishes a session has QR and Z zero, a nonzero MESSAGE ID, the four counts zero, and one Keepalive TLV with the timeouts asked for; the client keeps the timeouts the server grants, not those it asked for | ✅ |
| 8490 §5.1.1, §5.4.5 | NOTIMP: plain DNS goes on on that connection, and no further DSO message goes out on it or on another; an unknown Additional TLV in the response is ignored | ✅ |
| 8490 §5.3.1, §5.4.2, §5.4.5, §5.5.2, §6.5.2, §7.1, §7.1.2 | the fatal errors are a TCP RST with nothing sent before it: a keepalive interval below ten seconds (ten seconds itself the control), a Keepalive response without its TLV, a Keepalive request from the server, a response with MESSAGE ID zero or to no request, an unknown unidirectional message, an edns-tcp-keepalive option from the server on a session | ✅ |
| 8490 §5.4.5, §5.5, §7.1, §7.1.1 | what the server may send: an unknown request is answered DSOTYPENI with its MESSAGE ID and no copy of the TLV; a unidirectional Keepalive is not answered and its timeouts are in force | ✅ |
| 8490 §7.1.2 | no edns-tcp-keepalive option on a connection once the session is asked for — the same query sent with it on that connection before as the control | ✅ |
| 8490 §6.6.1, §6.6.3, §7.2.1 | a Retry Delay is not answered, the connection is closed with a FIN, and no connection is made before the delay is over; after it, one is | ✅ |
| 8490 §6.4.1, §6.5.1 | an idle session is closed with a FIN at an inactivity timeout of one second, well before the server may count the client delinquent; a quiet session gets a Keepalive request at a keepalive interval of ten seconds, and goes on after its answer | ✅ |
| 8490 §5.3, §5.5.2, §6.4.1, §6.6.1, §7.1.2 over TLS | `DNSTLSClient` ends its sessions in code of its own: a fatal error is a TCP RST beneath the TLS, a Retry Delay and an idle session are closed gracefully, and the edns-tcp-keepalive option is left out on a session and nowhere else | ✅ |
| 8490 §5.1.1, §5.3, §6.2, §6.3; 7766 §8; 7828 §3.2.2 | what else a session's connection carries: an answer nobody waits for, one that cannot be read and a message shorter than a header leave it standing, and so does an idle timeout from before it; a connection closed while a query reads it ends it; a server that takes no connection has said nothing about DSO | ✅ |
| 8490 §6.5.1, §7.1 | a Keepalive left unanswered is followed by the next one a keepalive interval later, with a MESSAGE ID of its own, and the session goes on when both are answered out of order (finding 116) | ✅ |
| 8490 §5.1.1, §5.4, §6.3, §6.4.1, §6.5.1, §7.1, §7.1.1; 7828 §3.2.2 | the session's timers: a server that never answers the Keepalive is aborted after 30 s, and one that drops the connection is marked as not supporting DSO; two callers at once share one Keepalive and its outcome; a query on a session defers the Keepalive and keeps the session active while it is outstanding; Keepalives from the server and a Keepalive exchange do not keep a session active, an unknown request does; the timeouts in the response to a later Keepalive are kept, and one that has already elapsed closes the session at once; a request with nonzero counts gets FORMERR and the session goes on; after NOTIMP an edns-tcp-keepalive of zero closes the connection | ✅ |
| 8765 §6.2, §6.2.1, §6.2.2 | DNS Push on `DNSPushClient` over `DNSTCPClient`, against `ScriptedDsoServer`: the SUBSCRIBE has a nonzero MESSAGE ID, the counts zero and exactly one NAME, TYPE and CLASS; two subscriptions have two MESSAGE IDs, and a duplicate in other letters is refused before it is sent; a SUBSCRIBE TLV in the response is ignored; a refusal with a Retry Delay Additional TLV of two seconds is asked again after two seconds and not before, on the session that stayed | ✅ |
| 8765 §6.2.2 | a SUBSCRIBE answered SERVFAIL with a Retry Delay of two seconds, or DSOTYPENI without one, holds back the SUBSCRIBE for another name too (finding 117); a REFUSED holds back its own name alone, and another name is subscribed inside its delay (white paper §5.2; FINDINGS.md, Interpretations) | ✅ |
| 8765 §6, §6.3, §6.3.1 | a PUSH with its second owner name a pointer into the message adds both records; removals one by one and collective, of a type and of class ANY, take records away; changes for another name or another type are ignored and the rest applied, a CNAME matching any type; a PUSH for a subscription just ended is ignored while the other one goes on; a PUSH of 16,382 octets is read | ✅ |
| 8765 §6.4.1, §6.5.1 | an UNSUBSCRIBE is unidirectional and carries the SUBSCRIBE's MESSAGE ID; a RECONFIRM is unidirectional and names one record, NAME, TYPE, CLASS and RDATA with no RDLEN | ✅ |
| 8765 §6, §6.2.1, §6.4.1 | what a push client that is gone leaves behind, over TCP and in a carried session: a SUBSCRIBE given up on before its answer is unsubscribed before the name is subscribed again, by the same push client or the next one (finding 132); a PUSH that arrives between two push clients is ignored, and the next one subscribes on the same session (finding 133) | ✅ |
| 8765 §6.2, §6.3, §6.3.1, §6.4, §6.5 | the fatal errors are an RST with nothing sent before it: a PUSH without changes, a collective removal with RDATA, an add of type ANY, a removal of class ANY, a PUSH with a MESSAGE ID, an UNSUBSCRIBE or a RECONFIRM from the server; a PUSH of 16,383 octets ✅ (finding 114); a SUBSCRIBE, UNSUBSCRIBE or RECONFIRM request from the server ✅ (finding 115) | ✅ |
| 8765 §6.1 steps 1–4 | discovery of the zone on `DNSPushDiscovery`, against a scripted resolver: an SOA query for the name itself; an SOA in the answer, or in the authority section of a NODATA or NXDOMAIN response, names the zone; without one the name loses a label at a time down to two labels, the TLD not asked; the search stops at the first SOA; an SOA that does not enclose the name is not its zone; the answers are kept for their TTL and asked for again after it | ✅ |
| 8765 §6.1 steps 5–7, RFC 2782 | the SRV query is for `_dns-push-tls._tcp.<zone>`, and its target and port are used; lower priorities come first; among equal priorities the weight is the chance to come first, by RFC 2782's own algorithm, weight 0 with a small chance; a target of the root means no push server | ✅ |
| 8765 §6.1 step 7 | `DNSPushWatcher` over TLS against Hermod's server: a server that cannot be reached, has no address or refuses the subscription is followed by the next; each subscription repeats the discovery, and two on one server share one connection | ✅ |
| 8765 §6.8 | without a push server the records are polled, the next query no sooner than two seconds after their TTL, and the push servers are looked for again before it | ✅ |
| 8490 §6.3; 8765 §6.2, §6.3.1 | `DNSPushClient`'s long-lived operations: a subscription keeps its session active until it is unsubscribed, a refused one does not, and one awaiting its response keeps it active without holding back the Keepalive; a RECONFIRM resets the inactivity timer and is not sent without a session; a SUBSCRIBE cancelled in flight is unsubscribed when it is accepted; a lost session is subscribed again after the initial backoff, which doubles when the retry is lost too; a collective removal of one type leaves the others; a TTL of no meaning is ignored; records age out by their TTL once the session is gone; five more PUSH messages that cannot be read end the session | ✅ |
| 8765 §6.3.1, §6.7, §6.8 | `DNSPushWatcher`: queries for a pushed name are answered from the push, and neither an alias nor a name without records is; a poll asks the resolver and not the client's cache, keeps only the watched name, class and type and a CNAME, takes a stale answer for none and reports only real changes; a server that can be reached again takes over, and the polled records stay until its first PUSH; ending one of two watches keeps the session for the other | ✅ |
| 8765 §6.2.1, §6.3.1, §6.4.1; DNS Push for OCPP §4.3 | DNS Push in a DSO session another protocol carries (OCPP's SubscribeDNS and PushDNS), on `DNSPushClient` over `DNSDelegatedDSO`, the test playing the carrier: the SUBSCRIBE goes out alone, without a Keepalive, as §6.2.1 lays it out; what is handed in as PushDNS adds and removes records; twenty subscriptions go out in batches of one to sixteen, one batch at a time, each with a MESSAGE ID of its own; an UNSUBSCRIBE is unidirectional, names its SUBSCRIBE and is content with an empty answer | ✅ |
| 8490 §5.1.1, §6.2, §6.6.1, §7.2.1; 8765 §6.3.1; DNS Push for OCPP §4.3 | the carried session's ends: a carrier that knows no SubscribeDNS is a server without DSO, asked nothing more on that connection; a Retry Delay handed in ends the session, and nothing goes out before its three seconds are over, the SUBSCRIBE after them; a PUSH with a MESSAGE ID is refused and the server, which the carrier cannot abort, is told by an UNSUBSCRIBE; the connection's end ends the subscriptions and its return subscribes again at once, not after a backoff of five minutes; records age from the connection's end, not while subscribed; seventeen quiet seconds send no Keepalive | ✅ |
| DNS Push for OCPP §4.3 | the carried session without its connection: neither connected nor established, no SUBSCRIBE however often the backoff passes, and one at once when the connection is back; a PushDNS handed in for the session that is gone reaches no subscription and is no fatal error; a SUBSCRIBE queued behind the outstanding batch does not go out once the connection is gone, and its subscription does not wait for it; a carrier that knows no SubscribeDNS answers the SUBSCRIBE DSOTYPENI | ✅ |
| 8765 §6.1, §6.2.1, §6.2.2, §6.3; DNS Push for OCPP §3.3, §4.1, §4.2, §7.1, Q3 | DNS Push at the client's own name servers, on `DNSPushWatcher` over DNS over TLS and over SSH, the test playing the name server: the SUBSCRIBE goes out on the connection the queries go out on, its records and changes arrive, and a query for the name is answered from them without going out; NOTIMP and DSOTYPENI are told as NotSupported, REFUSED and NOTAUTH as Refused, SERVFAIL and FORMERR as RetryLater, and the name is asked for each time; a refusal leaves the other subscription at that server, on its connection; where the connection for queries answers NOTIMP or DSOTYPENI the push port is dialled and takes the subscription, and a REFUSED or SERVFAIL does not dial it; `SubscribeAt` and `SubscribeAtNameServers` keep DSO from a name server; the first name server that accepts has the subscription, and a later one hears nothing of it | ✅ |
| 8765 §6.2.2 | after NOTIMP or DSOTYPENI, and inside a SERVFAIL's Retry Delay, a name server gets no SUBSCRIBE for another name (finding 117) | ✅ |
| 8765 §6.3; DNS Push for OCPP §6.3 | a session that is reset is subscribed again on a new connection, and the first PUSH of the new subscription brings the change | ✅ |
| 8490 §6.6.1, §7.2.1; DNS Push for OCPP §6.1 | a Retry Delay from the first name server takes the subscription to the second, and the first hears no DSO within the delay; no finding, as no RFC asks for the move (Hermod waited the delay out at the first until 7ae7d113) | ✅ |
| 8490 §6.6.1, §7.2.1; DNS Push for OCPP §6.3 | a Retry Delay from the only name server is waited out there: the SUBSCRIBE comes again when the delay is over, not before, and not at the next query a TTL later. Hermod's watcher could wake a millisecond before the DSO channel's delay ended; its attempt was kept back, and the SUBSCRIBE waited for the next query. No finding, as RFC 8490 is kept; Hermod a69263c9 wakes again when the delay is over | ✅ |
| 8490 §6.6.1; 8765 §6.1; DNS Push for OCPP §6.3, Q3 | a Retry Delay that ends the session on the port of DNS Push is waited out, and the SUBSCRIBE comes again on the push port when it is over | ✅ |
| 8765 §6.1; 8490 §5.3, §6.6.1 | two watches share the connection to the push port; a connection the client lets go of takes the subscription to the next one; a name first watched within a Retry Delay is subscribed when it is over; a delegate that carries DSO is subscribed through, and one that does not is polled | ✅ |
| 7873 §4.1 | the client cookie for a server known by its name alone: a delegate, and an SSH connection that is handed over | ✅ |
| 8765 §6.1, §6.2.2, §6.8; DNS Push for OCPP §6.3, Q3 | a push port that turns the SUBSCRIBE down with a SERVFAIL and a Retry Delay is asked again when the delay is over. Hermod asked the push port only in the turn of the connection for queries, which the DSOTYPENI holds back for an hour, and no SUBSCRIBE reached the push port within it. No finding, as RFC 8765 has a DSOTYPENI's delay apply to the whole server; the white paper dials the push port for want of DSO on that connection. Hermod 281ff456 asks the push port by holds of its own | ✅ |

### 4.5 Server behavior (`DNSConformance.Server.Tests`) — raw sockets vs. `DNSServer`

| RFC | Requirement under test | Status |
|-----|------------------------|:--:|
| 1035 §4.1.1 | response: QR=1, ID echoed, question echoed, AA set, Z zero, no trailing bytes | ✅ |
| 1035 §2.3.3 | mixed-case QNAME still matches (case-insensitive lookup) | ✅ |
| 1035 §4.1.1 | RCODEs: NOERROR, NXDOMAIN, NOTIMP for an unsupported opcode | ✅ |
| 2308 §2.2 | known name + missing type → NODATA (NOERROR, empty answer) | ✅ |
| 1035 §3.3.9/2782 | multi-record answers, MX and SRV RDATA well-formed on the wire | ✅ |
| 7766 §6.2.1 | several queries on one TCP connection; partial message survived | ✅ |
| 3597 §2/§3 | an unassigned TYPE is stored, answered, told apart from the other types at the same name, synthesized from a wildcard, and served with its RDATA untouched — including RDATA that reads as a compression pointer | ✅ |
| 6672 §2.2/§3.1 | a name below a DNAME is redirected, the DNAME and a synthesized CNAME carrying the DNAME's TTL go into the answer, and the query restarts at the rewritten name | ✅ |
| 6672 §2.2 | an oversized substitution is YXDOMAIN with the DNAME as proof, and the 255-octet boundary is pinned from both sides | ✅ |
| 6672 §2.3 | the DNAME owner is not redirected: its own data answers, a DNAME query returns the record, a missing type is NODATA | ✅ |
| 6672 §2.4 | a record below the owner is occluded rather than served | ✅ |
| 6672 §3.1 | signed zone: the DNAME travels with the zone's RRSIG, the synthesized CNAME with none — confirmed by `delv` | ✅ |
| robustness | garbage, absurd counts, pointer loops: server stays healthy | ✅ |
| 7858 | DoT server: TLS 1.2/1.3, framing, multiple queries per session | ✅ |
| 1035 §4.2.1 | >512 B UDP answer without EDNS → TC=1 + truncation | ✅ |
| 2230 §3.1, 2181 §9 | a KX answer carries the A and AAAA records of every exchanger the zone holds addresses for, with their RRSIGs under DO (RFC 4035 §3.1.1); an exchanger outside the zone or without addresses adds nothing; and addresses that do not fit a datagram are left out whole with TC clear, the answer complete (finding 112) | ✅ |
| 6891 §6.2.5 | answer respects the advertised EDNS payload size | ✅ |
| 6891 §6.1.1 | OPT record present in responses to EDNS queries | ✅ |
| 6891 §6.1.3 | EDNS version > 0 → BADVERS | ✅ |
| 1035 §4.1.1 | unparseable request → FORMERR rather than silence | ✅ |
| 2181 §10.1 | no non-CNAME data is owned by an alias | ✅ |
| 1034 §4.3.2 | a CNAME answers queries of every type at that name; chains are followed within the zone and cycles terminate | ✅ |
| 4592 §3.3.1 | wildcard matching: synthesis at the closest encloser only, beaten by an exact match, blocked by an empty non-terminal, covering more than one label, NODATA for a type the wildcard lacks — and the answer carrying the queried name | ✅ |
| 4592 §2.2.2 | an empty non-terminal exists: NODATA rather than NXDOMAIN, and no wildcard applies to it | ✅ |
| 1034 §4.3.2 | a zone cut ends the search: NS records in the authority section, in-subtree glue in the additional section, AA clear — while the apex's own NS records are not a delegation | ✅ |
| 2308 §3 | every NXDOMAIN and NODATA cites the zone's SOA, so the answer can be cached | ✅ |
| 6604 §3, 2308 §2.1 | behind an alias, the RCODE, the SOA and the referral are those of its end (finding 140) | ✅ |
| 1034 §4.3.2, 6672 §2.4 | the topmost cut is the referral, and there is none below a DNAME (finding 144) | ✅ |
| 6891 §7 | a truncated referral keeps its OPT record (finding 152) | ✅ |
| 9619 §4; 6891 §6.1.1, §7; 7873 §5.2.2 | FORMERR for two questions, two OPT records and one that is malformed, with an OPT record in it (finding 153) | ✅ |
| 1034 §3.7.1, §4.2; 5936 §2.2 | another class is REFUSED and class * is not authoritative (finding 154); AXFR and IXFR are REFUSED (finding 155) | ✅ |
| 6761 §6.1–§6.5 | special-use names: every localhost name is the loopback address and NODATA for another type, every "invalid" name NXDOMAIN, also with records configured at them (finding 103); a test name or a private-address reverse name no zone is served for gets a negative answer, NODATA above a name that is served (finding 104); each with an SOA. Served names are answered, and example names and the names beside the special ones are still refused | ✅ |
| 7686 §2, 9476 §3.2 | every .onion name is NXDOMAIN, also with a record configured at it, and with an SOA (finding 106); a .alt name is not special and is still refused | ✅ |
| 6762 §22.1 | every link-local name is NXDOMAIN by default, also with a record configured at it, and with an SOA (finding 108); a server told to serves them from its zone | ✅ |
| 2931 §3.1 | SIG(0): a signed query verified before it is served, a bad one refused NOTAUTH, an unsigned one still served, over UDP and TCP alike | ✅ |
| 2931 §3.2 | a signed query ignored without error when no key is configured; a message carrying both a TSIG and a SIG(0) refused | ✅ |
| 8490 §5.1, §5.4, §5.4.1, §7.1 | DNS Stateful Operations, in octets the suite builds and reads (`RawDsoMessage`, `RawStreamConnection`): a Keepalive request is answered with QR one, OPCODE 6, its MESSAGE ID, NOERROR, Z and the four counts zero, and exactly one Keepalive TLV, first, whose keepalive interval is ten seconds at least (§6.5.2). The session still answers ordinary queries, and Z bits set in a request are ignored and sent back as zero | ✅ |
| 8490 §5.1.1, §5 | a server without DSO answers NOTIMP and goes on answering queries on that connection; a Keepalive over UDP establishes nothing | ✅ |
| 8490 §5.4, §5.4.5, §7.3 | the errors that are answered: any of the four counts not zero is FORMERR; an unrecognized Primary TLV is DSOTYPENI with its MESSAGE ID and without a copy of the TLV; an unrecognized Additional TLV is ignored; padding in a request, of octets that are not zero, means padding in its response | ✅ |
| 8490 §5.3, §5.4.5, §5.4.6, §5.5.2, §7.1, §7.2.1 | the fatal errors are a TCP RST with nothing answered before it, as §5.3 defines "forcibly abort": an unrecognized Primary TLV in a unidirectional message, a Keepalive with MESSAGE ID zero, a Retry Delay from a client as a request or unidirectional, a response with MESSAGE ID zero or to no request, and an edns-tcp-keepalive option on a session — the same query answered on a connection without a session as the control | ✅ |
| 8490 §6.4.1 | a client that stays past an inactivity timeout of one second is forcibly aborted, after five seconds, the greater of five seconds and twice the timeout | ✅ |
| 8490 §6.6.1, §6.6.1.1, §7.2.1 | a server that stops sends a Retry Delay, unidirectional with MESSAGE ID zero and the configured delay, and answers no request that arrives after it | ✅ |
| 8490 §5.3.1, §6.3, §6.4.1, §6.4.2, §6.5.2, §7.3 | a request that cannot be read is aborted, one case for each way of being unreadable; an inactivity timeout of zero is granted as zero; Keepalives alone do not keep a session active, and any other DSO message does; a subscribed session that sends nothing is aborted after twice its keepalive interval; an established session is not held to the read timeout of a plain stream; padding in a request means padding in its response, a padding TLV of no octets as well | ✅ |
| 5936 §2.2; 8945 §5.3, §5.3.1 | a response of several messages leaves in order, each in a frame of its own, signed over the one before it where the query was signed, and unsigned where it was not | ✅ |
| 7766 §6.2.2; 7873 §5.2.1; 8490 §6.5.2 | the listeners: a dual-mode socket the server is handed shows every client by its own address, TLS on the wildcard answers on both families, a limit of streams turns the next one away, and a DSO timer that cannot be is refused at the start | ✅ |
| 1035 §4.1.1, §4.2.2; 7766 §5; 8765 §5; 4254 §6.10 | a stream the caller hands over, and a channel of SSH: a length no message has is passed over as on TCP, or ends the channel where that is asked for, and not the connection; DNS Push is served on a stream that is said to be secure, and on no other; a request handler is told what a request came over | ✅ |
| 2181 §9, 6891 §6.2.3 | an additional RRset that does not fit is left out whole, and a response exactly as long as the client takes is sent | ✅ |
| 8765 §6.3, 1034 §4.3.5 | a zone tells who follows it: signing it is one change, and a follower may not change it; a zone that is not loaded is a SERVFAIL | ✅ |
| 8765 §6.2.1, §6.2.2, §6.3, §6.3.1 | DNS Push Notifications over TLS, judged by what a PUSH does to a client's copy of the answer set, so that a removal may be one record at a time or collective: a SUBSCRIBE is answered NOERROR with its MESSAGE ID, the counts zero and no SUBSCRIBE TLV, and followed by a PUSH of the records there are — MESSAGE ID zero, at least one change, names compressed against the message as §6.3.1 recommends, no type or class ANY in an add or a single removal, no more than 16,382 octets; records added or removed later are pushed | ✅ |
| 8765 §6.2.1, §6.2.2 | a name without records is subscribed, not NXDOMAIN, and pushed when it gets one; a subscription of type ANY gets every type's changes; a name outside the zone is NOTAUTH | ✅ |
| 8765 §5, §7 | no subscription over plain TCP — the same SUBSCRIBE to a server told to allow it as the control | ✅ |
| 8765 §6.4, §6.4.1 | an UNSUBSCRIBE is not answered and ends the pushes, not the session — a change pushed before it as the control; one that matches no subscription is ignored, and the subscription that is active stays so | ✅ |
| 8765 §6.2, §6.2.1, §6.3, §6.4, §6.5, 8490 §5.4.1 | the fatal errors are an RST with nothing before it: a duplicate SUBSCRIBE in other letters, an UNSUBSCRIBE with a MESSAGE ID, a SUBSCRIBE, UNSUBSCRIBE or RECONFIRM with QR set, a PUSH from the client | ✅ |
| 8490 §6.2, 8765 §6.2.1 | an active subscription is an active operation: a session with an inactivity timeout of one second is not ended seven seconds after the subscription | ✅ |
| 8765 §6.2.1, §6.3.1, §6.4.1, §6.5.1; 4035 §2.6 | a SUBSCRIBE that cannot be read is FORMERR and a RECONFIRM that cannot be read is aborted; a label of 63 octets is subscribed; a CNAME belongs to a subscription of any type, class ANY gets the records of the name, and a DS at a delegation is the parent's; a PUSH of exactly 16,382 octets is sent, and a record too large for any PUSH makes no empty one; owner names in a PUSH are compressed; the initial PUSH counts against the changes that may wait; after its last UNSUBSCRIBE a session can be inactive again | ✅ |
| 8765 §6.2.2, §6.3, §6.3.1, §6.4.1; DNS Push for OCPP §4.3, §5.2 | DNS Push in a DSO session another protocol carries, on `DNSServer.OpenDelegatedDSOSession`, the test playing the station: a SUBSCRIBE in a SubscribeDNS is answered NOERROR without a Keepalive before it, and the records and every change are pushed through PushDNS; a batch of two SUBSCRIBEs, an UNSUBSCRIBE and a RECONFIRM has two answers, in the SUBSCRIBEs' order, and the cancelled subscription is pushed nothing; a name the client may not resolve is REFUSED with no section and no OPT, the SUBSCRIBE beside it served; twenty first PUSHes held behind one PushDNS go out sixteen at most, one batch at a time | ✅ |
| 8765 §6.2.1; 8490 §6.2, §6.6.1, §7.2.1; DNS Push for OCPP §4.3 | the carried session's ends: a PushDNS that does not arrive ends the session, its subscriptions with it, and the next SUBSCRIBE begins a new one pushed everything that matches now; a duplicate SUBSCRIBE in other letters, and a Retry Delay from the client, end the session, which the server cannot abort, and the client is told with a Retry Delay, after which nothing more of that session comes; a server that stops tells its carried session with a Retry Delay of NOERROR; the end of the carrying connection ends every subscription; seventeen quiet seconds end nothing | ✅ |
| 1034 §4.3.1 | a server that forwards, with a zone of its own (`ForwardingDNSRequestHandler`), between raw sockets on both sides: a query with RD is answered from further up, with RA and without AA; without RD an alias leads no further than the zone and a cut is a referral | ✅ |
| 1034 §4.3.1 | without RD the resolver further up is not asked (finding 120); RA is set in the answers from the own zone too (121); with RD an alias is followed out of the zone, and a cut is no referral (122) | ✅ |
| 3225 §3, 4035 §3.2.1 | the DO bit is copied into the response, from the zone, from further up, in an NXDOMAIN and in the answers of a `DNSBatchResponder` (finding 119); a client that did not set it gets no RRSIG (123) | ✅ |
| 1035 §3.2.1, 2308 §6 | an answer from the cache is handed on with the TTL it has left, and so is the SOA of a negative one (finding 124) | ✅ |
| 7873 §5.2.3, §5.2.5 | a server that forwards answers a query with a cookie with one, whoever knew the answer: from the zone, from further up, below a cut, and in a refusal (finding 125) | ✅ |
| 1034 §3.6.2, §4.3.2 | a server that forwards: what the zone answers - a record, the lack of one or of the name, an alias asked for by its type - is not asked further up; a chain of twenty aliases is followed to its end, and a circle of twenty comes to one; an answer with NS records beside it is no referral | ✅ |
| 1035 §4.1.1 | a server that only forwards, without a zone of its own, never sets AA, and RA always | ✅ |
| 2308 §3 | the SOA of a negative answer from further up is handed on for no longer than its MINIMUM; an SOA asked for by its type keeps its TTL | ✅ |
| 1035 §4.1.1, 6891 §7, 8467 §4.1, 9619 §4 | `DNSBatchResponder`, queries that came as messages of another protocol: each has its answer in its place, whatever happens to the others; what is no query is FORMERR, down to no octet at all; the header of an error; padding within the payload size, at every edge; no OPT record for a query without one | ✅ |

### 4.6 Secure transports (`DNSConformance.SecureTransports.Tests`)

| RFC | Focus | Status |
|-----|-------|:--:|
| 7858 §3.3 | DoT client: RFC 7766 framing over TLS | ✅ |
| 7858 §3.4 | TLS session reuse: 3 queries → 1 handshake | ✅ |
| 8310 §8.1 | a rejecting certificate validator means no query is sent at all | ✅ |
| 7858 §3.3 | DoT **server**: raw-TLS probe answers correctly, multiple queries per session | ✅ |
| 7858 §3, 8446 §4.4.2 | the client certificate in a server's configuration is shown to that server, and refused where there is no TLS or the chain is empty | ✅ |
| 8484 §6 | a request handler of the DoH server is told that a request came over HTTP | ✅ |
| 8484 §4.1 | DoH **server**: GET and POST both implemented, and unpadded base64url decoded at every length ≡ 0, 1, 2 (mod 3) — two thirds of all queries arrive short of a base64 quantum | ✅ |
| 8484 §4.2, §7.1 | DoH server: `application/dns-message` on the way back, and *without* a charset — §7.1 registers no parameters and the payload is binary | ✅ |
| 8484 §4.2.1 | DoH server: NXDOMAIN and NODATA are answers and travel with 200; a 4xx carries no reply to the question it refused; 415 for a body announced as something else, 406 for an Accept that rules the media type out — and `*/*`, `application/*` or no Accept at all rule out nothing | ✅ |
| 9110 §10.2.1 | DoH server: a 405 names the methods it does serve | ✅ |
| 8484 §4.1, 9113 §8.1 | DoH server: a POST with no body is refused with 400, and so is a POST with no content at all, which HTTP/2 sends as a single HEADERS frame and which reaches the resource as no body rather than an empty one | ✅ |
| lifecycle | a disposed DoH/2 server no longer listens on the port it reported. No RFC asks it; the guard that keeps `DisposeAsync` from running twice decides whether it runs at all | ✅ |
| 8484 §5.1 | DoH server: an explicit freshness lifetime on every answer, ≤ the smallest Answer TTL (and equal to it, the RECOMMENDED value), and for a denial ≤ the SOA MINIMUM rather than the SOA's own TTL | ✅ |
| 8484 §6 | DoH server: the advertised EDNS(0) payload size is ignored — it neither truncates an answer that exceeds it nor shortens the padding to it | ✅ |
| 7830 §4, 8467 §4.1 | DoH server: pads a padded query's response to the first 468-octet boundary that holds it, pads nothing when the query announced no EDNS(0) | ✅ |
| 8945 §5.3 | DoH server: a TSIG-signed query is verified and the reply signed and bound to it; an unsigned query is still served | ✅ |
| 8484 §5 | DoH server over TLS, as a listener of a real `DNSServer` — the deployed shape | ✅ |
| 8484 §5.2 | …and every row above asserted twice, once per HTTP version. §5.2 recommends HTTP/2 without touching a requirement of §4, so the question worth asking is not whether h2 works but whether it still obeys everything HTTP/1.1 obeys. The probe pins the version with `RequestVersionExact`, so a listener that fell back would fail rather than pass as its sibling | ✅ |
| 9113 §3.2, 8484 §5.2 | one port serving both: the listener advertises `h2` and `http/1.1`, ALPN picks, and each client is served whichever it brought — with the answer byte-identical either way, since the negotiation chooses the framing and RFC 8484 §4 is about the message | ✅ |
| 8484 §4.1 | DoH GET: `?dns=` base64url **without padding**, no `+`/`/`/`%` | ✅ |
| 8484 §4.1 | DoH GET: `accept: application/dns-message` | ✅ |
| 8484 §4.1 | DoH POST: `content-type: application/dns-message`, body = raw message | ✅ |
| 8484 §4.1 | the encoded payload is a valid DNS query with no trailing bytes | ✅ |
| 8484 §4.2.1 | HTTP error status never reaches the wire parser | ✅ |
| 8484 §4.1 | DoH ID is 0 in *every* request, and the property that is for: two askings of the same question produce a character-identical URI, which is what an HTTP cache can hit. Settled before signing, since a TSIG covers the header the ID sits in. Restorable, because §4.1 is a SHOULD and something upstream may still want RFC 5452 §9.2's randomness | ✅ |
| 7830 §4 | responder MUST pad when the query carried the option, MUST NOT when it announced no EDNS(0), and the requestor's payload size caps the result | ✅ |
| 8467 §4.1 | client pads queries to 128, responder pads to 468, each at the first boundary that holds the message | ✅ |
| 8467 §1, 8484 §9 | padding on DoH: §1 scopes the document to encrypted transports rather than to named protocols, so the 128-octet query block applies; the client requests padding and, since `DNSOverHTTPSServer`, the other half answers it | ✅ |
| 8484 §6 | the payload-size ceiling does *not* apply on DoH — a responder MUST ignore the advertised size, so the field only forces the OPT record the option lives in | ✅ |
| 8484 §4.1 + 8467 §4.1 | the two paddings do not collide: a message on a 128-octet block is ≡ 2 (mod 3), the one class where base64url would append `=`, and it still must not | ✅ |
| 7828 §3.3.2 | keepalive on the wire: §3.3.2 makes an OPT RR in the query — not the keepalive option — the server's licence to volunteer a timeout, so the OPT record is measured per client transport. DoT and plain TCP send one and read an unsolicited timeout back; the UDP client's TCP retry sends one and ignores what comes back, which §3.2.2 permits; plain TCP sent none until finding 34, so `ServerKeepaliveTimeout` could never be written there ✅ | ✅ |
| 3225 §3, 6891 §6.2.2 | the DO bit is signalled only through the OPT record, so `DnssecOK` on the plain-TCP client — and on a `DNSClient` routed over it — asked for the opposite of what it means ✅ (finding 34) | ✅ |
| 7828 §3.2.2 | a response with TIMEOUT 0 ends the session rather than being stored and ignored — on DoT ✅ (finding 35) and on plain TCP ✅ (finding 36), counted in handshakes and accepted connections | ✅ |
| 7828 §3.2.2, §3 | an advertised idle timeout is honoured: the session ends *before* it expires rather than eventually, the deadline is re-armed after every exchange, and a session well inside its timeout is still reused ✅ (finding 37) | ✅ |
| JSON APIs | Google/Cloudflare `application/dns-json` (covered live against Cloudflare) | 🟡 |
| DNS over SSH | the third encrypted transport: SSH in place of TLS, a channel in place of the TLS session, the host key pin in place of the certificate. Only the client is measured so far, and all of it is the client's, so its rows are §4.4's — padding to 128 octets (8467 §4.1) among them — and its tests live in `DNSConformance.Client.Tests`. The subsystem a `DNSServer` serves is not yet under test | 🟡 |

DoH client tests run against a scripted in-process HTTP listener speaking
RFC 8484 (both directions verified with RawDns). DoH *server* tests run the
other way round, through `RawDoHProbe`: .NET's own HTTP stack, the suite's own
base64url — spelled out rather than borrowed, since it is half of what a
GET-mode server is judged on — and RawDns on the way back. The endpoint runs in
cleartext for the same reason the scripted one does, with one test over TLS
through a real `DNSServer` for the deployed shape. DoT tests use Hermod's own
DoT server where a real peer is needed, plus a scripted TLS listener for
byte-level assertions — but conformance judgments always come from the RawDns
side of the connection. DNS over SSH tests run against `ScriptedSshServer`:
Hermod's `SshServer` underneath, because there is no other SSH implementation
to run in-process, and the suite's own script in the subsystem — never
`DNSServer.ServeSSHSubsystemAsync` — so the framing is read and written by the
suite and every message is RawDns's. A relay in front of it counts the TCP
connections and can end one, which is what tells "the channel ended" from "the
connection ended". Whether the client's SSH is anybody's but Hermod's is
answered in §4.9, against OpenSSH.

### 4.7 DNSSEC (`DNSConformance.Dnssec.Tests`)

| RFC | Focus | Status |
|-----|-------|:--:|
| 4034 App. B | key tag algorithm on **both** published IANA root KSKs (20326, 38696) | ✅ |
| 4034 §5.1.4 | DS digest reproduces IANA's published root anchor; tampered digest and unknown digest type rejected | ✅ |
| 4034 App. B | key tag survives a wire round-trip unchanged | ✅ |
| 4034 §5.1.4 | DS of the BIND-signed fixture zone matches `dnssec-dsfromkey` | ✅ |
| 4034 §3.1.8 | RRSIG validation of BIND-signed RRsets: SOA, NS, A, AAAA, MX, TXT | ✅ |
| 4035 §5.3 | DNSKEY RRset validates under the KSK (the DS→DNSKEY chain link) | ✅ |
| 4035 §5.3.3 | tampered RDATA and verification under an unrelated key are rejected | ✅ |
| 4034 §6.3 | canonical ordering applied by the validator (reversed RRset still validates) | ✅ |
| 4034 §6.3 | the order is the RDATA's alone, not the record's: an RRset whose records sort one way by their octets and the other by their length — `x.y.example.` and `aa.example.` — verifies under BIND's signature, and `dnssec-verify` accepts it signed by Hermod (finding 111) | ✅ |
| 4034 §6.2, 3597 §7 | names inside RDATA in the canonical form: lowercased for the types on RFC 3597 §7's list and for no others. BIND's signatures over `rdatacase.dnssec.test`, whose RDATA names are in mixed case, verify for NS, CNAME, PTR, MX, RP, AFSDB, NAPTR, KX, SRV and DNAME, and for LP and HIP signed as written; and `dnssec-verify` accepts a zone Hermod signed with such names (finding 110) | ✅ |
| 4034 §6.2, 3597 §7, 2874 §3.1 | canonical RDATA at its ends: an A6 with a prefix of 0 bits and of 128, RDATA that ends too early, and octets behind the last name that would pass for another | ✅ |
| 4034 §3.1.8 | a **live** cloudflare.com SOA RRSIG validates end-to-end (Online) | ✅ |
| 4034 §5.1 | **every algorithm the validator claims** — 5, 7, 10, 13, 14, 15, 16 — each against a zone BIND signed with it: key shape, A/AAAA/TXT/SOA/NS RRSIGs, DS digest, tampered RDATA and wrong-key rejection | ✅ |
| 6605 | ECDSA P-256 (13) and P-384 (14): fixed-width r\|\|s, 64/96-octet keys | ✅ |
| 8080 | Ed25519 (15) and Ed448 (16): raw 32/57-octet keys, verified via BouncyCastle | ✅ |
| 8080 §6 | signing: all four published examples reproduced byte for byte, public keys derived from the private half, fixed lengths, wrong-length and wrong-shape keys refused | ✅ |
| 4034 §2, §2.1.1; 6605 §4, §6; 8080 §6; 3110 §2 | a stored signing key: the private keys of RFC 6605 and 8080 load as the keys their published DS name, an RSA key as its exponent and modulus; an exported key loads as the same one; another curve, or an algorithm that signs nothing, is refused | ✅ |
| 8080 + 2931 | SIG(0) signed and verified with every algorithm RFC 8624 §3.1 allows a signer to choose — 8, 10, 13, 14, 15, 16 — over a socket, each with a wrong-key control | ✅ |
| 8624 | RSA/SHA-1 (5, 7) still validates — deprecated for signing, not for verifying | ✅ |
| dns-json (Google/Cloudflare) | the JSON answer is read by the zone-file reader, since its `data` field is the presentation form of the RDATA: underscore and wildcard names, unknown types as RFC 3597 §5 opaque data, and all four sections ✅ (finding 48); ten types compared against the zone-file reader octet for octet | ✅ |
| 4035 §3.2, 6840 §5.7 | the AD and CD header bits: read and written on every transport, carried through the typed `DNSInfo<T>` wrapper, and taken from the JSON API's named fields where there is no header ✅ (finding 47) | ✅ |
| 4035 §4.3 | Secure / Insecure / Bogus / Indeterminate classification via `ValidateAsync` | ✅ |
| 4034 §3.1.5 | expired and not-yet-valid signatures are Bogus | ✅ |
| 5011 §2.3/§2.4.1 | 30-day hold-down; no trust on first sight; continuity required; ZSKs ignored | ✅ |
| 4034 §3.1.3 | RRSIG Labels excludes the leading asterisk | ✅ |
| 4035 §5.3.2 | wildcard-expanded RRsets validate against the wildcard signature | ✅ |
| 5011 §2.1 | a revoked KSK is dropped from the anchors and cannot come back | ✅ |
| 4592 §2.1.1 | wildcard owner names round-trip; the `*` label is accepted leftmost only, and never by the strict hostname parser | ✅ |
| 2181 §11, 4592 §2.1.1, 8552 | the zone-file boundary: a wildcard or underscore owner name, and the same labels in the RDATA of all thirteen types that hold a name, read rather than refused ✅ (finding 44); every line of every signed fixture read; every type through a presentation round trip; Hermod's rendering compared against BIND's own text, known divergences as an exact set | ✅ |
| 5155 App. A | NSEC3 hash vectors: all twelve hashed owner names, salt per iteration, canonical-wire input, Base32hex | ✅ |
| 5155 §8, 4035 §5.4 | authenticated denial of existence: match/cover, closest encloser, opt-out, wildcard NODATA, and canonical ordering against the §6.1 list | ✅ |
| 5155 §6, §7.2.7 | opt-out, against a zone BIND signed with `-A`: the flag on every NSEC3, no NSEC3 for the insecure delegation, and a referral whose covering record carries the flag; a name inside an opted-out span is covered but not proven | ✅ |
| 4035 §3.1.4.1 | a DS query at a zone cut is answered by the parent rather than referred | ✅ |
| 4035 §5.3.1; 4034 §2.1.1, §2.1.2 | a signature counts only with a zone key of protocol 3 that has its algorithm and its tag, over an answer and over the keys | ✅ |
| 4035 §3.1, 5155 §7 | the *serving* side, against the BIND-signed fixture zones: RRSIGs with the answer and denial records with the "no", both gated on the DO bit; NSEC and NSEC3 NXDOMAIN and NODATA proofs; a wildcard answer keeping its RRSIG's `labels` field and carrying the proof the queried name was absent; no spare NSEC3s | ✅ |
| 4035 §3.1.1, §3.1.3 | the serving side behind an alias, from a wildcard, and at an empty non-terminal, each with its signature and its proof (findings 140, 141 and 142); the time to live of the SOA in a denial (finding 143); ANY with DO has no record twice (finding 145) | ✅ |
| 4035 §5.3.1, §5.4 | the validator asks what a signed record has to do with the question: another name, a cut alias chain, a label with a dot in it (findings 136 and 137) | ✅ |
| 4035 §5.3.4, 5155 §8.8 | a wildcard answer needs its proof, and a denial has to rule one out: BIND's own zones, and attacks with genuine records (finding 138) | ✅ |
| 4035 §4.3, §5.4; 5155 §3 | a denial counts for the names of its own zone, with NSEC and NSEC3 (finding 157), and a record of a zone without a DS for itself and not for the others (finding 158) | ✅ |
| 6840 §5.4, 9276 §3.2 | one valid signature is enough, whatever is beside it, and a denial with too many hash iterations is Insecure and costs nothing (finding 160) | ✅ |
| 5155 §8.1, §8.2 | an NSEC3 record with an unknown hash or an unknown flag is ignored, and the others are read (finding 161) | ✅ |
| 6840 §4.1, 6672 §5.3.4.1, 4035 §3.1.4.1 | what the NSEC records of a cut, a DNAME and an apex do not deny (finding 139) | ✅ |
| 6672 §2.4, 4034 §6.3, 9077 §3, 5155 §7.1 | the signer: which names and records are in the chain, and for how long; the same zones to BIND's `dnssec-verify` in category WSL (finding 151) | ✅ |
| 8945 | TSIG: MAC over the §4.3.3 variables, CLASS/TTL/placement, BADSIG vs BADKEY vs BADTIME, fudge window, rewritten ID, request-bound responses | ✅ |
| 8945 §5.2.1, §5.2.2, §5.3.2 | a BADSIG or BADKEY refusal is unsigned even when the signer is handed the key; with the same key, a BADTIME one is signed (§5.2.3) | ✅ |
| 8945 §5.3.1, §5.2.1, §5.2.3 | a response of several messages: the digest by hand, from the MAC before, the message and the timers; a chain checked link by link, and broken by a message without a TSIG, another key, a changed octet, a time that goes back, or a time outside the fudge | ✅ |
| 2931 | SIG(0): the §3 record shape, the §3.1 signed data for both the request and the transaction form, ARCOUNT taken before the record was appended, tampering and foreign keys and the validity window all rejected | ✅ |
| 3110 §2, 6605 §4 | public key encodings: RSA's length-prefixed exponent then modulus — **both** forms, the one octet for 1..255 and the zero octet plus two-octet length beyond, with 255 itself pinned as the last short one; no leading zero octet in either field; ECDSA's bare curve point with no 0x04 marker | ✅ |

### 4.8 Multicast DNS (`DNSConformance.Multicast.Tests`) — 225 ✅

| Focus | Status |
|-------|:--:|
| RFC 6762 probing and announcing: three probes, two announcements, ID/AA/RD/QU and authority-section shape | ✅ |
| RFC 6762 unique cache-flush versus shared PTR semantics, including TTL-zero goodbyes and legacy unicast | ✅ |
| RFC 6763 PTR browse answer with SRV, TXT and address additionals | ✅ |
| RFC 6762 §16's case rule: "a" to "z" match "A" to "Z", and a letter above ASCII matches only its own octets. The browser keeps two instances apart that differ in the case of an É, a cache-flush for one leaves the other's records alone, and a responder loses its name neither to a §8.2 rival nor to a §9 response for the other. Each beside the ASCII case, which is one name (finding 93) | ✅ |
| RFC 6762 §8.1's probing window: a response heard before the first probe is silently ignored, and from the first probe on a record of any type at the name is a conflict (finding 94) | ✅ |
| RFC 6762 §5.2's cache maintenance: a record kept alive is asked for at 80, 85, 90 and 95 % of its lifetime, each with a random variation of 2 %, and after the fourth query there is no fifth (finding 95) | ✅ |
| RFC 1034 §3.7.1's class match: a lookup of class IN is answered by records of class IN alone, from the link and from the cache, and a browser's instances are made of them alone, and lose nothing when a record of another class expires (finding 96). An NSEC record denies for its own name and class only (RFC 6762 §6.1), and a pointer from the cache comes with RFC 6763 §12.1's records and no others | ✅ |
| RFC 6762 over the host's own sockets (category `Multicast`): both groups heard on every interface that is up (§3), two implementations on one port (§15.1), a transport of one address family (§20), §11's on-link test for multicast and unicast, from off the link too with WSL as a second host, a response on the interface its query came in on alone (§14, §6.2), and legacy unicast over UDP (§6.7) | ✅ |
| RFC 6762 §7.3's other host: a host's own queries, heard back over IPv4 and over IPv6, never stand in for its next one (finding 97) | ✅ |
| Verdict comes from the independent RawDns decoder, not Hermod's mDNS parser | ✅ |

### 4.9 Interop projects

**`DNSInterop.PublicResolvers.Tests`** (category `Online`) — 23 ✅

| Focus | Status |
|-------|:--:|
| Do53 UDP against Cloudflare, Google, Quad9 | ✅ |
| Do53 TCP against Cloudflare, Google | ✅ |
| DoT (853) against Cloudflare, Google | ✅ |
| DoH POST/GET against Cloudflare, POST against Google | ✅ |
| DoH JSON (`application/dns-json`) against Cloudflare | ✅ |
| MX, AAAA, CAA resolve in the wild | ✅ |
| HTTPS/SVCB resolves in the wild | ✅ |
| root DNSKEY: large answer completed (no truncation surfaced) | ✅ |
| NXDOMAIN reported as NXDOMAIN; CNAME chain followed | ✅ |
| live root DNSKEY contains the IANA KSK; live RRSIG validates | ✅ |
| deliberately bogus zone (dnssec-failed.org) does not resolve | ✅ |

**`DNSInterop.LinuxTools.Tests`** (category `WSL`) — 62 ✅
Hermod's `DNSServer` bound to all interfaces, interrogated from WSL:

| Focus | Status |
|-------|:--:|
| `dig`: A record, NOERROR + qr/aa flags, no structural warnings | ✅ |
| `dig`: NXDOMAIN; AAAA, MX, TXT, SRV, CNAME, PTR, CAA, NS | ✅ |
| `dig +tcp`, `+noedns`, `+edns=0`, `+edns=1` (BADVERS probe) | ✅ |
| `kdig`: UDP, TCP, and **DoT (`+tls`)** against Hermod's TLS listener | ✅ |
| `drill`: A, AAAA, MX, SRV, SOA — a third parser lineage | ✅ |
| dig, kdig and drill agree on a multi-record answer set | ✅ |
| all of the above still pass after the case-preservation and compression changes | ✅ |
| `delv` fully validates a Hermod-served signed answer, a wildcard answer, an NSEC NXDOMAIN, an NSEC NODATA, an NSEC3 closest-encloser proof, and the DNSKEY RRset — the last only reachable over the TCP retry | ✅ |
| …and refuses the identical answer under a trust anchor with the right name and the wrong key: the control that makes "fully validated" mean something | ✅ |
| ISC **`genreport`** — the dnsflagday EDNS battery, and the only verdict here the suite does not reach itself. Its EDNS grouping must report no failure at all, and its full grouping is asserted against an *exact* set of known divergences, so a probe that starts passing fails the test just as loudly as one that starts failing. UDP and TCP share a port for the run, or its `tcp` and `ednstcp` probes would time out and blame the server for the harness ✅ (finding 40) | ✅ |

**`DNSInterop.ExternalServers.Tests`** (categories `WSL` and `Docker`) — 50 ✅
BIND `named` in WSL serving the fixture zone; Hermod is the client:

| Focus | Status |
|-------|:--:|
| A, multi-A (BIND emits compression), AAAA, MX, TXT, SRV, SOA, CAA, TLSA | ✅ |
| CNAME chase against BIND | ✅ |
| NXDOMAIN from BIND; TCP transport | ✅ |
| multi-character-string TXT served by BIND | ✅ |
| **Zonemaster** undelegated against the fixture zone: its ERROR tags asserted as an exact set, so a tag that vanishes fails the test as loudly as a new one. Ten are properties of a laboratory — private and documentation addresses, one name server where registries want two, glue that is the bridge rather than what the zone publishes — and the eleventh was finding 41, whose fix emptied it out of the list ✅ |  ✅ |
| **DNS over SSH against OpenSSH**: `sshd` in WSL with a `Subsystem dns@open.charging.cloud` line that runs `socat` to the BIND above, a throwaway host key and user key — appendix B of the white paper, and nothing of Hermod's on the server side. `DNSSSHClient` gets the same answer as over TCP from the same BIND (T1), has six queries of five kinds on one channel at once and each answered with its own (T2), takes `sshd`'s refusal of a subsystem it was not configured with for the refusal it is (T11), and does not sign in under a host key that is not the pinned one, by `sshd`'s own log (T5) | ✅ |
| **Knot, CoreDNS and Unbound** serving BIND's own interop zone, byte for byte, with Hermod as the client against each: A, an RRset of three, AAAA, MX in preference order, TXT, SRV, SOA, CAA, NXDOMAIN, and the same record again over TCP. The point is not that Hermod can read Knot — it is that four encoders putting the same zone file on the wire agree, which is what separates a property of the protocol from a habit of BIND's ✅ | ✅ |
| **DNS Push against Apple's Discovery Proxy**: mDNSResponder's `dnssd-proxy` (RFC 8766) in WSL, serving what `mdnsd` sees on the link as `service.home.arpa.` and pushing its changes over TLS; Hermod's `DNSPushClient` subscribes. A service type's instances, a service registered and withdrawn by `dns-sd` pushed and pushed away, an instance's SRV, an UNSUBSCRIBE and the next subscription on the same session. Built by `interop/mdnsresponder/build-mdnsresponder.sh`, with one patch to the proxy's TLS reading (README, *Preparing WSL*) | ✅ |

**`DNSInterop.Multicast.Tests`** (category `Multicast`) — 2 ✅

| Focus | Status |
|-------|:--:|
| Native `dns-sd` browser discovers a Hermod service publication | ✅ |
| Hermod's browser resolves a service registered by native `dns-sd`, including SRV and TXT | ✅ |

### 4.10 DNS Push for OCPP, chapter 11 (T1-T18)

The test criteria of the white paper "DNS Push Notifications for OCPP" (SecureDNS/DNS-Push.md,
chapter 11), step 6 of its work plan: where each is judged. A criterion that is a station's or a
node's - what it does with a push, rather than what DNS does - is judged in the repository of that
station or node, end to end, and named here; the suite holds what of it is DNS.

| # | Criterion | Judged by | |
|---|---|---|---|
| T1 | SUBSCRIBE over SSH, `NOERROR`, a first PUSH, `PushStatus` `Subscribed` | `DnsPushAtTheNameServersTests` (over DoT and SSH: the SUBSCRIBE on the connection of the queries, what the name server answered as the push status); `DnsPushServerTests.A_Subscribe_Is_Answered_And_Followed_By_The_Records_There_Are`; against Apple's Discovery Proxy, `DnssdProxyPushInteropTests` (WSL); the node's `PushStatus` in WWCP_Node's `DNSSubscriptionTests` | ✅ |
| T2 | a change reaches the client within a second | `DnsPushServerTests.A_Record_Added_Later_Is_Pushed`, `Records_Removed_Later_Are_Pushed_As_Removals` (within three seconds, the suite's bound for a loopback answer); `DnsPushClientTests.Changes_Reach_The_Handlers_And_A_New_TTL_Is_A_Change`; a service registered and withdrawn by Multicast DNS, pushed by Apple's Discovery Proxy: `DnssdProxyPushInteropTests.A_Service_That_Appears_On_The_Link_Is_Pushed_And_One_That_Goes_Is_Pushed_Away` (WSL) | ✅ |
| T3 | the target is removed: the station moves within `PushMoveSpread` | the station's: ChargingStation `DNSPushMoveEndToEndTests` and `DNSPushMoveOverSSHEndToEndTests` | ✅ outside |
| T4 | 1000 stations spread their moves over `PushMoveSpread`, none before the push | the node's: WWCP_Node `DNSMoveSpreadTests.AThousandConnections_LeaveARemovedTarget_SpreadOverTheMoveSpread_AndNoneBeforeThePush` (`852c47a`; a thousand connections dialled to a name whose target is pushed away, on a clock of the test's own: no move before the push, each tenth of the 600 s spread between 50 and 150 of them, none past it); the setting in `DNSSubscriptionTests`, `DNSChangeSettingsTests` | ✅ outside |
| T5 | a name server without DSO: `NOTIMP`/`DSOTYPENI`, `NotSupported`, resolved by TTL | `DnsPushAtTheNameServersTests.What_The_Name_Server_Answered_Is_Its_Push_Status`; `DnsPushOverADelegateClientTests.A_Carrier_That_Knows_No_SubscribeDNS_Is_A_Server_Without_DSO`; `DnsPushDiscoveryTests` (§6.8 polling) | ✅ |
| T6 | no PUSH over a session whose server failed authentication | `DnsPushServerChoiceTests`: a certificate turned down by the validator or by the machine, a host key that is not the one the SSHFP records name - not a message reaches the server | ✅ |
| T7 | the session comes back: its first PUSH brings the change | `DnsPushAtTheNameServersTests.A_Session_That_Is_Reset_Comes_Back_And_Its_First_Push_Brings_The_Change`; `DnsPushClientTests.A_Lost_Session_Is_Subscribed_Again_After_The_Initial_Backoff` | ✅ |
| T8 | the session does not come back: the records live for their TTL, then served stale | `DnsPushClientTests.Records_Age_Out_By_Their_TTL_Once_The_Session_Is_Gone` (the push client); `DnsPushWithoutTheServerTests` (the DNS client: answered for their TTL, then stale, a record the resolver answered as the control) | ✅ (finding 118, fixed in `dfb82d52`) |
| T9 | a validating client: a pushed record without a signature is not used | `DnsPushValidatingClientTests`: a client asking with DO is answered by its name server, and a pushed change drops its cached answer; one that does not validate is answered from the push | ✅ |
| T10 | 100 subscribers at a push proxy whose upstream does not push: one query per TTL, a change to all 100 | `DnsPushProxyAndLimitsTests.A_Hundred_Subscribers_Of_A_Name_Upstream_Are_One_Query_Per_TTL_And_All_Get_Its_Change`; beside it, of section 5.3: the TTL counted down for a later station, nothing pushed while the upstream is unreachable, and the watch upstream when stations leave and come back (7 cases); of section 5.2: type ANY `REFUSED` outside the zone; of section 5.4: every subscription and its end told | ✅ |
| T11 | a name the login may not resolve: `REFUSED` without an extended error; `DNSPushRefused` once | `DnsPushOverADelegateServerTests.A_Subscribe_The_Client_May_Not_Resolve_Is_REFUSED_And_The_Others_Are_Served` (no OPT); the security event in WWCP_Node's `DNSSubscriptionTests.ANameOutsideTheZone_IsRefused_AndToldOnce` | ✅ |
| T12 | beyond `maxSubscriptions`: `REFUSED` for the rest, the others stay | `DnsPushProxyAndLimitsTests`: beyond the limit with a Retry Delay and no OPT, the others pushed on; per session for a client the transport does not know, per login over all its sessions, a place freed by an UNSUBSCRIBE | ✅ |
| T13 | `SubscribeDNS`/`PushDNS` over OCPP 2.1 | `DnsPushOverADelegateClientTests`, `DnsPushOverADelegateServerTests` (the DSO session another protocol carries); end to end ChargingStation `DNSPushOverOCPPEndToEndTests` | ✅ |
| T14 | as T13 over OCPP 1.6 as `DataTransfer` | the carrier is the station's: ChargingStation `DNSPushOverOCPPEndToEndTests` | ✅ outside |
| T15 | a server under load: Retry Delay, asked again after it, resolved by TTL meanwhile | `DnsPushWithoutTheServerTests.A_Retry_Delay_Under_Load_Is_Waited_Out_And_The_Records_Are_Resolved_By_Their_TTL_Meanwhile`; `DnsPushClientTests.A_Refusal_Waits_Out_Its_Retry_Delay_On_A_Session_That_Stays`. A server's Retry Delay: beyond the limit (T12) and when it stops (`DnsPushOverADelegateServerTests.A_Server_That_Stops_Tells_Its_Carried_Sessions_With_A_Retry_Delay`); Hermod measures no load of its own | ✅ |
| T16 | `_dns-push-ssh._tcp`: the SRV target over SSH, the host key by the validated SSHFP record, the zone's login | `DnsPushServerChoiceTests.A_Zone_Publishing_Dns_Push_Ssh_Is_Subscribed_To_Over_Ssh_At_Its_Srv_Target` (the SSHFP validation is the caller's, `SSHOptionsAsync`) | ✅ |
| T17 | an SSHFP record that does not validate: the target not used, asked about again | `DnsPushServerChoiceTests.An_Ssh_Target_Whose_Sshfp_Records_Do_Not_Validate_Is_Not_Dialled_And_Asked_About_Again_Later` | ✅ |
| T18 | both services, SSH with the better priority, `["tls", "ssh"]`: TLS first | `DnsPushServerChoiceTests.Of_Both_Services_The_Tls_Targets_Are_Tried_First_Whatever_The_Srv_Priorities`, `Of_Both_Services_The_Ssh_Targets_Are_Tried_When_No_Tls_Target_Accepts` | ✅ |

---

## 5. Solution layout

```
DNSConformanceTests/
├── DNSConformanceTests.slnx
├── PLAN.md                  ← this file
├── FINDINGS.md              ← conformance deviations discovered by the suite
├── README.md                ← how to run
├── build/
│   └── CommonTestSettings.props
├── libs/                    ← git submodules (existing)
│   ├── Hermod/
│   ├── MetrologicalCBOR.NET/            ← Styx expects it beside itself
│   ├── Styx/
│   └── TOTP.NET/                        ← Hermod expects it beside itself
├── src/
│   └── DNSConformance.Core/             ← shared infrastructure (NOT tests)
│       ├── RawDns/                      ← independent reference codec
│       │   ├── RawDnsWriter.cs          ← builder for messages/names/RRs
│       │   ├── RawDnsReader.cs          ← independent parser
│       │   └── RawDnsMessage.cs         ← plain DTOs
│       ├── Scripted/
│       │   ├── ScriptedUdpServer.cs     ← canned/computed UDP responder
│       │   ├── ScriptedTcpServer.cs     ← framing-aware TCP responder
│       │   ├── ScriptedTlsServer.cs     ← DoT-speaking TLS responder
│       │   ├── ScriptedSshServer.cs     ← DNS-over-SSH subsystem responder behind Hermod's SshServer
│       │   └── ScriptedDoHServer.cs     ← RFC 8484 HttpListener responder
│       ├── Fixtures/
│       │   ├── HermodServerFixture.cs   ← DNSServer on ephemeral ports
│       │   ├── HermodDoHFixture.cs      ← RFC 8484 endpoint: HTTP/1.1 or h2, cleartext or TLS
│       │   ├── TestCertificate.cs       ← self-signed cert factory
│       │   ├── OpenSshDnsFixture.cs     ← sshd + socat in front of BIND, in WSL (white paper appendix B)
│       │   └── ZoneFixtures.cs          ← fixture zone loading
│       ├── RawDoHProbe.cs               ← independent RFC 8484 client (own base64url, pinned version)
│       ├── Wsl.cs                       ← WSL bridge (run tool, host IP discovery)
│       ├── TestEnvironment.cs           ← capability probing (network/WSL/docker)
│       └── TestCategories.cs            ← Online / WSL / Docker / Multicast / Slow / KnownIssue
├── conformance/
│   ├── Directory.Build.props            ← imports build/CommonTestSettings.props
│   ├── DNSConformance.WireFormat.Tests/
│   ├── DNSConformance.ResourceRecords.Tests/
│   ├── DNSConformance.Edns.Tests/
│   ├── DNSConformance.Multicast.Tests/
│   ├── DNSConformance.Client.Tests/
│   ├── DNSConformance.Server.Tests/
│   ├── DNSConformance.SecureTransports.Tests/
│   └── DNSConformance.Dnssec.Tests/
├── interop/
│   ├── Directory.Build.props
│   ├── DNSInterop.PublicResolvers.Tests/
│   ├── DNSInterop.LinuxTools.Tests/
│   ├── DNSInterop.Multicast.Tests/
│   └── DNSInterop.ExternalServers.Tests/
└── fixtures/
    ├── zones/
    │   ├── conformance.test.zone        ← every supported RR type
    │   ├── signed/                      ← BIND-signed zone + keys + DS (committed)
    │   └── resign.sh                    ← regenerate via WSL dnssec-signzone (30-day signatures)
    ├── bind/                            ← named.conf for the WSL BIND instance
    └── docker/                          ← compose for Knot/Unbound/CoreDNS (optional)
```

**The signed fixtures are a deadline, not an asset.** `dnssec-signzone` gives
them thirty days, after which every DNSSEC chain verdict turns Bogus at once —
correctly, which is what makes it confusing. Both CI workflows sign before
testing, so neither ever reads the committed set; `FixtureFreshnessTests` is
what catches it on a developer checkout, naming the expiry date and the script
rather than letting twenty tests blame the validator. It also watches the other
bound of RFC 4034 §3.1.5, since a signature made on a clock that ran ahead fails
the same way from the other side.

No `Directory.Build.props` at the repository root — a root-level file would
leak into the submodule builds. Shared settings live in
`build/CommonTestSettings.props`, imported by per-folder props.

## 6. Infrastructure design

* **RawDns codec** — a deliberately small, well-commented encoder/decoder
  written straight from RFC 1035 (+3596/4034/6891 where needed). It favors
  strictness and reports offsets on error. It is the measuring stick; if a
  RawDns bug is ever found, fix it and re-run — never adjust it to match Hermod.
* **Scripted servers** — accept a delegate `byte[] → byte[]?` so a test can
  return canned bytes, computed responses, garbage, partial writes (TCP), or
  nothing (timeout tests). They record every request for later assertions.
* **HermodServerFixture** — wraps `DNSServer` + `AuthoritativeDNSRequestHandler`
  with the standard fixture zone on 127.0.0.1 ephemeral ports (UDP/TCP/TLS),
  and on `0.0.0.0` when WSL tools must reach it.
* **WSL bridge** — `wsl.exe -e …` wrapper; discovers the Windows host IP as
  seen from WSL (default-route gateway, `/etc/resolv.conf`, or 127.0.0.1 under
  mirrored networking); probes tool availability once per run.
* **Categories & skipping** — `[Category(TestCategories.Online/WSL/Docker/Multicast/Slow)]`;
  `TestEnvironment` probes once and `Assert.Ignore`s with instructions.
* **Timeouts** — every socket test carries an explicit short timeout; suite
  target: offline projects < 60 s total.

## 7. Phases

| Phase | Content | State |
|------:|---------|-------|
| 0 | Exploration of Hermod's DNS stack; environment probing; WSL tool installation | ✅ done |
| 1 | This plan; solution scaffold; `DNSConformance.Core` (RawDns, scripted servers, fixtures) | ✅ done |
| 2 | Layer-1/2 conformance projects (wire format, RRs, EDNS, client, server) | ✅ done |
| 3 | Secure transports + DNSSEC projects incl. BIND-signed fixtures | ✅ done |
| 4 | Interop projects (public resolvers, WSL tools, BIND) | ✅ done |
| 5 | Run everything runnable here; triage red tests → [FINDINGS.md](FINDINGS.md) | ✅ done |
| 6 | Deepen 🟡/⬜ areas: wildcard signatures, chain classification, RFC 5011, ECDSA, keepalive/padding, negative caching, CNAME semantics, NSEC3 hashing and proofs, TSIG end to end | ✅ done — padding closed on both encrypted transports (findings 30, 31, 32), and keepalive closed as a transport question rather than an encoding one (findings 34–37) |
| 7 | External suites, both integrated and both of which found something. ISC `genreport` ✅ — its full grouping reports no failure, after finding 40 closed the one it did. Zonemaster undelegated ✅ — run in a container against a socat bridge, since it speaks only to port 53; its ERROR tags are asserted as an exact set, now ten and all properties of a laboratory — the eleventh was finding 41 | ✅ done |
| 8 | CI: GitHub Actions — `ci.yml` gates every push on the offline suite, Windows and Debian 13, after a `sign-fixtures` job hands both legs signatures valid at that moment, so the gate never reddens on a lapsed fixture; `nightly.yml` adds interop, live resolvers, fixture re-signing, both external suites, a second job that tests against Hermod **master** rather than the pinned gitlink, and a job that builds Apple's mDNSResponder for DNS Push against its Discovery Proxy. genreport is built from source on the Linux leg; Zonemaster needs a job outside the Debian container, since it ships as a container itself | ✅ done |
| 9 | Signing, the direction the stack never had: `DNSSECZoneSigner` plus `DNSSECSigningKey`, judged by BIND's `dnssec-verify` across every algorithm RFC 8624 §3.1 permits a signer to choose, and by `dnssec-dsfromkey` for the DS. Then the same signer at runtime — `InMemoryDNSZone.Sign`, with `delv` validating what a live server answers from a zone it signed itself, which is the only judge that sees the fields existing solely in a response | ✅ done |

## 8. Running the suite

```powershell
# everything that runs without network/WSL:
dotnet test DNSConformanceTests.slnx --filter "TestCategory!=Online&TestCategory!=WSL&TestCategory!=Docker&TestCategory!=Multicast"

# include live-network interop:
dotnet test interop/DNSInterop.PublicResolvers.Tests

# GNU/Linux tool interop (needs WSL + bind9-dnsutils/knot-dnsutils/ldnsutils):
dotnet test interop/DNSInterop.LinuxTools.Tests

# Multicast DNS over the host's sockets, and native mDNS/DNS-SD interop (needs multicast; the interop also dns-sd):
dotnet test DNSConformanceTests.slnx --filter "TestCategory=Multicast"

# single area:
dotnet test conformance/DNSConformance.Dnssec.Tests
```

WSL preparation (already done on this machine):

```bash
wsl -u root -e sh -c 'apt-get update && apt-get install -y bind9-dnsutils knot-dnsutils ldnsutils bind9 bind9utils'
```

## 9. Findings protocol

A red conformance test is triaged into exactly one bucket:

1. **Suite defect** — RawDns or the test misreads the RFC → fix the suite.
2. **Hermod deviation** — documented in `FINDINGS.md` (RFC quote, observed
   behavior, repro test name, suggested fix), test stays red as the tracking
   signal, tagged `KnownIssue`. CI's offline runs leave that category out, so a
   red there is a new one. The pin that brings the fix takes the tag off.
3. **Ambiguity** — RFC language genuinely unclear → documented in FINDINGS.md
   under "Interpretations", test asserts the dominant implementation behavior
   (verified via dig/BIND).
