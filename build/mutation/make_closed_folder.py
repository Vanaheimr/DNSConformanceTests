# -*- coding: utf-8 -*-
"""Write down which of a block's gaps are closed, so its standing count is
derived instead of typed.

Same job as `make_closed.py` does for the records block, and the same three
states:

  killed      a mutation taken from this sweep's output now fails a test
  equivalent  the mutation is real and the program is the same either way
  superseded  the line the verdict belongs to no longer exists, because a fix
              replaced it

    python build/mutation/make_closed_folder.py core

Line numbers are the sweep's own — for the core block, Hermod `38f6a355`.
"""

import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from sweep_folder import BLOCKS


# ---------------------------------------------------------------------- core
#
# Keyed to Hermod 38f6a355, the revision the second sweep of this block
# measured. The first sweep measured e592b5e7, and its files are in
# results/core-e592b5e7/. Its ledger - 114 rows killed in seven rounds, 18
# equivalent, one superseded - is in this file's history, as of c5d8a39.
#
# None of the killed rows is carried over, and none needs to be: a gap a test
# closed is killed by that test in the new sweep and never reaches the
# classification, and all 114 were - eight in pass 1, 106 in pass 2. The
# superseded row is gone with its line: finding 57 replaced the length check,
# and the comparison it wrote in its place is killed in pass 1. Six commits
# changed the block since: finding 57 (3c24141d), the compression table
# (53f20591), an NSEC's next name read from the wire (9f797748), the root's
# wildcard "*." (925c80d5, finding 76), and the timeout and runtime a failed or
# refused query reports (05855f8c, 38f6a355). Their three new mutants are all
# killed.
#
# The equivalents were read again against 38f6a355 rather than moved with their
# numbers, and so was the code they lean on. All eighteen stand; four of them
# moved, the three in DomainName.cs by 48 lines and the one in DNSInfo.cs by
# two. DNSZoneFile.cs:275 was recorded killed once, "Multicast: 1 of 220", by a
# project that cannot reach the zone-file reader - only InMemoryDNSZone's
# AddZoneFile calls it, and only the Dnssec and ResourceRecords tests call that.
# Measured again on its own, nothing fails.

CORE_KILLED = {}

CORE_EQUIVALENT = {

    "DNS/Helpers/DNSPadding.cs": {

        152:
            "RFC 7830 §4's cap, at the length where the padded message lands exactly on it. "
            "Both readings answer the same there: if MeasuredLength + octets equals MaxLength "
            "then MaxLength - MeasuredLength is octets, so the branch the mutant takes "
            "recomputes the number the original kept. The boundary is exercised — "
            "Block_Length_Arithmetic_A_Ceiling_On_The_Boundary_Does_Not_Bite pads 85 octets to "
            "468 against a ceiling of 468 — and it still cannot tell them apart",

    },

    "DNS/DNSServiceInstanceName.cs": {

        213:
            "the refusal for a label String.Normalize cannot compose. It is unreachable: every "
            "path into TryNormalizeLabels runs DNSServiceName.TryParse or .Parse first, whose "
            "TryValidateLabels counts the label's octets with a UTF8Encoding built to throw on "
            "invalid ones — and the strings the two reject are the same strings, the unpaired "
            "surrogates. The protected labels constructor would reach it, and nothing derives "
            "from this type. The guard is right to be there and no test can make it fire",

    },

    # All four are LogicalLines asking about a line that is empty at a point no
    # empty line can reach. depth only leaves zero on a line that has put a '('
    # into the builder, and the builder is only cleared where depth is back to
    # zero — so wherever these four are evaluated, the builder is non-empty and
    # the line is not blank.
    "DNS/DNSZoneFile.cs": {

        270: "depth == 0 && joined.Length == 0 && line.Trim().Length == 0, the early "
             "continue for a blank line - in two of its three readings. The line below it, "
             "if (complete.Length > 0) yield return ..., already refuses to emit an empty "
             "record, so the continue is a shortcut and not a guard: a blank line that "
             "falls past it is appended, produces an empty complete, and is dropped there "
             "instead. The only state it skips setting is ownerOmitted and startedAt, and "
             "the next line that actually starts a record sets both again, because joined "
             "is empty by then. The third reading, which skips NON-blank lines, is the one "
             "that fails a test",

        259:
            "the initial value of ownerOmitted. Every line that is not skipped passes through "
            "the branch that assigns it, and both yields are downstream of that branch, so "
            "nothing ever reads the initializer",

        275:
            "line.Length > 0 before looking at line[0]. A line that is empty after the comment "
            "is stripped is skipped several lines earlier unless the parenthesis depth is "
            "non-zero, and depth is non-zero only when the builder already holds something — "
            "which is the other branch. The guard is real and the case it guards cannot arrive",

        289:
            "complete.Length > 0 before yielding a joined line. Reaching it means at least one "
            "non-empty append, so the condition is true either way",

        294:
            "joined.Length > 0 for the group a missing ')' left open. When the builder is empty "
            "the mutant yields one more logical line, which is the empty string; the caller "
            "splits it into no tokens and moves on. No record, no error, no difference",

    },

    "DNS/Helpers/DNSTools.cs": {

        (33, "false-to-true"):
            "the first argument of UTF8Encoding decides what GetPreamble() returns, and this "
            "encoding is only ever asked for GetString. The same pair as DNSServiceName.cs:181, "
            "and the same half of it matters: the second argument is what refuses a label whose "
            "octets are not UTF-8, and a test now pins that",

        96:
            "FindLastRecordOffset refusing a message shorter than RFC 1035 §4.1.1's twelve-octet "
            "header. At exactly twelve both readings answer the same: with every count zero the "
            "walk ends where it started and returns -1, and with a count the message cannot keep "
            "the walk runs off the end, which both callers catch. TSIGSigner and SIG0Signer each "
            "check the length themselves before calling, so no caller can reach a difference",

        151:
            "the loop that reads an exact number of octets. At total == buffer.Length the mutant "
            "asks for one more read of zero octets, which returns zero and breaks out of the "
            "loop on the next line — the same octets, one wasted call",

        # A ConfigureAwait entry stood here, and another in the core table. Both had
        # worked out on their own that a test host has no synchronization context
        # for the two readings to differ about, one block at a time and years
        # apart in reading order. The triage now names the whole class - see
        # host-only in classify_folder.py - so the individual arguments are gone
        # and the general one is written once.

    },

    "DNS/DNSServiceName.cs": {

        (181, "false-to-true"):
            "the first argument of UTF8Encoding is encoderShouldEmitUTF8Identifier, which decides "
            "what GetPreamble() returns and nothing else. This encoding is only ever asked for "
            "GetByteCount and GetBytes, and neither of them emits a preamble, so both readings "
            "count and write the same octets. The second argument is the one that matters here, "
            "and a label holding an unpaired surrogate now pins it",

        397:
            "Labels.Count == 0 || Labels.All(label => label.Length == 0) — the two readings can "
            "only differ for a name that has labels and whose labels are all empty, because All "
            "is vacuously true over none. No such DNSServiceName can be built: TryParseLabels "
            "answers '.' with an empty list and refuses an empty label anywhere else, and "
            "TryValidateLabels refuses one on the FromLabels path too. DomainName reaches that "
            "state and its copy of the line was killed by the sweep; this one cannot",

    },

    "DNS/DomainName.cs": {

        510:
            "the label-length refusal cannot be reached. Every label is matched by a regex "
            "first - DomainNameRegExpr, or DomainNameWithUnderscoresRegExpr where underscores "
            "are allowed - and in both a label is one character that is not a hyphen, followed "
            "by at most 61 that may be and a closing one that is not: 63 characters at the "
            "outside, so a label of 64 is refused as a format error several lines earlier. "
            "Only two names skip the regex, the root and, since finding 76, the root's "
            "wildcard '*.', and their labels are the empty one and the asterisk. RFC 1035 "
            "§2.3.4's rule is enforced; this is the second guard on it",

        513:
            "the hyphen check cannot be reached either, and for the same reason: both regexes "
            "require a character other than a hyphen at both ends of every label, so no label "
            "arriving here starts or ends with one. Whether the condition is || or && makes no "
            "difference to a condition that is never true",

        516:
            "the refusal belonging to that unreachable hyphen check",

    },

    "DNS/DNSInfo.cs": {
        321: "the QR bit is read into a local that nothing reads back — it appears twice in the "
             "file, one of them in the licence header — so both readings assign a value nobody "
             "observes. Not checking it is conformant besides: RFC 5452 §9.1 enumerates what a "
             "resolver MUST match a response against, and the six are the addresses, the port, "
             "the ID, the name, the class and the type. QR is not among them",
    },

    "DNS/DNSNamePattern.cs": {
        347: "the left-most label of a parsed host name cannot be empty — DomainName refuses an "
             "empty label before Matches is ever reached — so this guard has nothing to guard "
             "against. The comment above it says as much: \"the check costs nothing and this is "
             "the wrong place to find out\"",
    },

}

CORE_SUPERSEDED = {}


# ---------------------------------------------------------------------- tsig
#
# Keyed to Hermod 38f6a355, the revision the second sweep of this block
# measured. The first sweep measured 53f20591, and its files are in
# results/tsig-53f20591/. Its ledger - 20 rows killed in three rounds, 19
# equivalent, one superseded - is in this file's history, as of 445b179.
#
# None of the killed rows is carried over, and none needs to be: a gap a test
# closed is killed by that test in the new sweep and never reaches the
# classification, and all twenty were. The superseded row is gone with its
# line. Two commits changed the folder since: the dead owner-name ternary in
# TryStripSIG0 went (cc8323d5), and BuildErrorResponse signs a BADTIME refusal
# and writes the server's clock into it (7d86efd6, finding 58).
#
# The equivalents were read again against 38f6a355 rather than moved with their
# numbers, and so was the code outside the folder they lean on. TryStripTSIG
# and TryStripSIG0 still set both outputs before their single 'return true',
# and DNSTools, whose FindLastRecordOffset and ExtractName the length and
# offset arguments rest on, has not changed since 53f20591. All nineteen
# stand. Six of them moved: five in TSIGSigner.cs, by what finding 58 added
# to BuildErrorResponse in front of them, and one in SIG0Signer.cs, by the five
# lines of comment written above the line the ternary was on.

TSIG_KILLED = {

    # RFC 8945 section 5.2.1 and 5.2.2: a BADKEY and a BADSIG response "MUST be
    # unsigned as specified in Section 5.3.2", and section 5.2.3: a BADTIME one
    # "MUST be signed by the same key as the request". BuildErrorResponse
    # decides between them with Error == BADTIME && Key is not null. Hermod's
    # server hands it the key for BADTIME and for nothing else, so there the
    # two terms never disagree and either connective gives the same refusal.
    # The method is public, and its own documentation leaves the key out only
    # "when the failure was that no such key exists" - which a MAC that does not
    # verify under a key this party holds is not. Handed the key with BADSIG or
    # BADKEY, the || reading signs the refusal.
    "badtime-alone-is-signed": {
        "DNS/TSIG/TSIGSigner.cs": {(310, "logical-and-to-or")},
    },

}

TSIG_EQUIVALENT = {

    # The guard chains. Both strip functions set every out parameter before their
    # single 'return true' and return false on every other path, so a null output
    # alongside a true result cannot occur — which is what the second and third
    # terms of each chain test for. Whichever of the connectives is changed, the
    # expression agrees with the original on both of the two cases that can
    # actually arrive. Defensive redundancy, not a gap.
    "DNS/TSIG/DNSTransactionSecurity.cs": {
        165: "TryStripTSIG(...) && withoutTSIG is not null — the second term cannot be false "
             "when the first is true",
        192: "TryStripSIG0(...) && withoutSIG0 is not null — the same, for the other kind",
    },

    "DNS/TSIG/TSIGSigner.cs": {

        177: "now > tsig.TimeSigned, choosing which way round to subtract for the skew. At "
             "equality both readings give zero, because that is the one value where the two "
             "subtractions agree — and away from equality the condition already decides the "
             "same way",
        148: "the !TryStripTSIG(...) term of Verify's chain. With || turned into && the "
             "expression is (!Try && tsig is null) || unsigned is null, which answers as the "
             "original does for both reachable cases: a failed strip leaves both outputs null "
             "and a successful one leaves neither",
        149: "the 'tsig is null' term of the same chain, with the same argument",
        212: "the same chain again in BuildErrorResponse's sibling",
        278: "SignedRequest.Length < 12 in BuildErrorResponse. At exactly twelve octets the "
             "mutant returns null at once and the original walks one step further into "
             "TryStripTSIG, which refuses a twelve-octet message for its own reasons and "
             "returns null too",
        284: "the !TryStripTSIG(...) term of BuildErrorResponse's chain",
        285: "the 'unsigned is null' term of it",
        448: "SignedMessage.Length < 12 in TryStripTSIG. Twelve octets is a header and nothing "
             "else: with ARCOUNT zero the walk has no records to find and with ARCOUNT set the "
             "walk reads past the end and throws into the catch. Both readings answer false",
        464: "offset < 0 after FindLastRecordOffset. That method returns -1 or a position it "
             "took at the start of a record, and the first record cannot begin before octet "
             "twelve — so zero is not among its answers and <= 0 tests for a value that never "
             "arrives",

    },

    "DNS/TSIG/SIG0Signer.cs": {

        241: "the !TryStripSIG0(...) term of the multi-key Verify's chain",
        306: "TryStripSIG0(...) && withoutSIG0 is not null in CarriesBothTSIGAndSIG0",
        309: "TryStripTSIG(...) && withoutTSIG is not null in the same method",
        335: "the !TryStripSIG0(...) term of the single-key Verify's chain",
        336: "the 'sig is null' term of it",
        433: "SignedMessage.Length < 12 in TryStripSIG0 — the same argument as TSIGSigner:448",
        446: "offset < 0 in TryStripSIG0 — the same argument as TSIGSigner:464",

        532: "Request.Length > 0 before folding the request into the signed data. SIG(0) "
             "writes the request's octets and nothing else, so an empty request writes "
             "nothing under either reading. TSIGSigner's counterpart at line 390 looks "
             "identical and is not: it writes a two-octet length first, so an empty MAC puts "
             "00 00 into the digest that a peer would not have. The same guard, one of them "
             "load-bearing and one not — which is why 390 was killed by a test and this was "
             "predicted to be and was not",
    },

}

TSIG_SUPERSEDED = {}


# -------------------------------------------------------------------- dnssec
#
# Keyed to Hermod 38f6a355, the revision the third sweep of this block
# measured. The first sweep measured 53f20591 and the second bbbf88b6; their
# files are in results/dnssec-53f20591/ and results/dnssec-bbbf88b6/. The second
# ledger - 34 rows killed in rounds, 12 equivalent, one left open - is in this
# file's history, as of 7c18a49.
#
# None of the killed rows is carried over, and none needs to be: a gap a test
# closed is killed by that test in the new sweep and never reaches the
# classification, and all 34 were, in pass 1. One commit changed the folder
# since: 925c80d5, findings 76 and 77, which let the signer sign a root zone
# with NSEC3. Its one new mutant is killed.
#
# The equivalents were read again against 38f6a355 rather than moved with their
# numbers, and so was the code they lean on. All twelve stand - nine argued by
# the first sweep, and 1178, 1422 and 370 by the second's last round. One moved:
# the signer's belt, by five lines, and its argument is worded anew for the
# suffix finding 77 gave it. DenialOfExistence.cs:370 was recorded killed once, "Client:
# 1 of 262", where the argument below says nothing can tell the readings apart.
# Measured again on its own, nothing fails.
#
# The depth limit, DNSSECValidator.cs:1101, stays open, as MUTATION.md explains.

DNSSEC_KILLED = {}

DNSSEC_EQUIVALENT = {

    "DNS/DNSSEC/DNSSECValidator.cs": {

        2152: "dotIndex < 0 in GetParentZone, which answers '.' for a zone of one label. "
              "Its one caller left is the chain walk, and it asks whether the answer is "
              "null and nothing else - while both readings return a name, '.' or what "
              "follows the first dot, for every input that gets past the line above. The "
              "first sweep's argument, that Zone.TrimEnd('.') cannot begin with a dot "
              "because a DomainName cannot hold an empty leading label, still holds and is "
              "no longer needed",

        (1178, "logical-or-to-and"):
              "proof != Insecure || provenBy is null, after ProveNoDelegationSigner - which "
              "says one thing twice. Every one of its returns pairs Insecure with the parent "
              "whose keys signed the proof, and every other verdict with null, so the two "
              "operands are true together and false together, and where two operands always "
              "agree, or and and cannot differ. The other mutation of the line, != read as "
              "==, returns Insecure before the parent's keys are authenticated, and a test "
              "kills it",

        (1422, "greater-to-ge"):
              "rrSet.Count > 0 in DenialSignedBy. Read as >= 0 it is always true, and it "
              "differs only for an RRSIG over an NSEC or NSEC3 the authority section does not "
              "hold: the mutation then asks whether that signature verifies over an empty set. "
              "Whatever the answer, verified.AddRange adds the empty set, which is nothing, and "
              "asking has no side effect - ValidateRRSig catches everything, and VerifiedByOneOf "
              "only computes. The list the proof is read from is the same. The && beside it, "
              "read as ||, adds every RRset unverified, and a test kills that",

    },

    "DNS/DNSSEC/DNSSECZoneSigner.cs": {

        386: "the belt in front of the empty-non-terminal walk, whose every escape the "
             "braces below it already catch. All three mutations of it were run and all "
             "three survived, and the argument is that they must. dot <= 0 differs only "
             "for a name that begins with a dot and goes on after it, which a DomainName "
             "cannot hold and which stripping a label cannot produce; the root's own "
             "name, the dot alone, is the apex of a root zone, which the walk skips, and "
             "the other half of the condition breaks on it anywhere else. The other two "
             "let the walk take one more step, and that step either leaves the name "
             "unchanged (no dot) or empties it (the dot is last). After it, name == Apex "
             "and a name that does not end in insideTheZone break before owners.Add is "
             "reached: insideTheZone is a dot and the apex, or since finding 77 the dot "
             "alone for the root, and neither a name without a dot nor the empty name "
             "ends in either. The set of empty non-terminals is the same under all three "
             "readings",

    },

    "DNS/DNSSEC/DenialOfExistence.cs": {

        97:  "nsecs.Length > 0 before handing the records to VerifyNSEC. The line is only "
             "reached when there is no NSEC3 either, so the mutation calls VerifyNSEC with "
             "an empty array - where the NODATA loop has nothing to iterate and every "
             "Records.Any(...) is false, the empty-non-terminal clause included, so it "
             "returns NotProven. That is the same answer as the line below, which is what "
             "runs otherwise, and it is the same for the two callers Verify has gained",

        506: "Left[i] < Right[i] ? -1 : 1, which sits inside if (Left[i] != Right[i]). The "
             "two readings differ only when the two octets are equal, and the guard one "
             "line above is exactly the statement that they are not. The same shape as 573 "
             "below, in the hash domain instead of the name domain",

        573: "comparison < 0 ? -1 : 1, inside if (comparison != 0). The same argument as "
             "506: the value that separates < from <= is the one the guard above excludes",

        450: "CompareHashes(hash, owner) > 0 in FindCover, the lower end of an NSEC3's span - and "
             "the same argument as 525 below, which is the point of listing both. A name whose "
             "hash equals an owner matches that record, and VerifyNSEC3 looks for a match before "
             "it looks for a cover, at the queried name and again at every ancestor on the way "
             "up. Nothing can be handed to FindCover whose hash equals an owner in the set, and "
             "the code added since the first sweep calls FindMatch but never FindCover",

        525: "CompareCanonical(Name, owner) > 0 in Covers, the lower end of an NSEC's span. "
             "The two readings differ only when the name equals the owner, and no caller "
             "can put that case in front of it. For the queried name, VerifyNSEC's NODATA loop "
             "returns before Covers is reached whenever any record owns it - and the "
             "empty-non-terminal clause added since the first sweep comes after that loop too. "
             "For the wildcard, the very next clause asks whether a record owns that name and "
             "answers the same way in the same iteration, so the || is true either way. The "
             "guard at the other end of the span has no such cover, and a test kills it",

        370: "queryName.Length > 0 in front of the empty-non-terminal clause. The two readings "
             "differ only for the root, whose queryName is empty, and there the clause asks "
             "whether a next name ends in '.' followed by nothing - in a dot. Every next name "
             "is compared after TrimEnd('.'), which leaves no trailing dot to find, so the "
             "clause is false for the root whether the guard lets it run or not. The guard "
             "spares the work and decides nothing",

    },

}

DNSSEC_SUPERSEDED = {}





# ---------------------------------------------------------------------------
#  server
# ---------------------------------------------------------------------------

# Keyed to Hermod 38f6a355, the revision the second sweep of this block
# measured. The first sweep measured cc8323d5, and its files are in
# results/server-cc8323d5/. Its ledger - 19 rows killed in six rounds, 34
# equivalent - is in this file's history, as of 8c1939e.
#
# None of the killed rows is carried over, and none needs to be: a gap a test
# closed is killed by that test in the new sweep and never reaches the
# classification. Three commits changed the folder since: CA2007's
# ConfigureAwait(false) on every await (360c8e28), timers that stop when a
# server is disposed (3f5d5961), and the fix for finding 76 (925c80d5), which
# changed a comment here and the parser elsewhere.
#
# The equivalents were read again against 38f6a355 rather than moved with their
# numbers, including the code outside the folder their arguments lean on:
# TSIGSigner changed for finding 58 and TryStripTSIG in it did not; AHTTPPDU's
# body reader changed and still answers [] where there is no body stream or a
# Content-Length of zero; HTTPMethod gained a method and TryParse did not
# change. Thirty-two stand. One expired as its entry said it would: the BADTIME
# conditional, DNSMessagePipeline 374, which the test for finding 58 now kills.
# One is new, DNSMessagePipeline 490. And one was wrong from the start -
# DNSOverHTTPSResource 312, whose argument said the HTTP layer never hands a
# null body. HTTP/1.1 never does. A POST that HTTP/2 ends with its HEADERS
# frame arrives with a null one, and there the two readings answer 400 and
# 500. It is below with the test that kills it.

SERVER_KILLED = {

    # RFC 8484 section 4.1 puts a POST's query in its body, and RFC 9113 section
    # 8.1 makes the DATA frames of an HTTP/2 message "zero or more": a POST
    # without content is one HEADERS frame that ends the stream (section 8.8.1),
    # and the HTTP/2 listener hands the resource no body rather than an empty one.
    # The first sweep's ledger called this connective equivalent because HTTP/1.1
    # never hands a null, and the empty-body test sends an empty DATA frame. With
    # no content at all, the original answers 400 and the mutant reads the length
    # of a null, which the DoH/2 handler's catch turns into a 500.
    "a-post-without-content": {
        "DNS/Server/DNSOverHTTPSResource.cs": {(312, "logical-or-to-and")},
    },

    # No RFC: what DisposeAsync (3f5d5961) does with the listener. Its guard
    # against a second call, read the wrong way round, returns at once from the
    # first, so nothing is stopped and the port the server reported stays open.
    # The test connects before and after, so the open port is shown to be the
    # server's before the test asks it to be gone.
    "a-disposed-doh2-server": {
        "DNS/Server/DNSOverHTTP2Server.cs": {407},
    },

}


SERVER_EQUIVALENT = {

    "DNS/Server/ZoneDenialOfExistence.cs": {

        # The two branches compute the same value.
        447: "Left[i] < Right[i] ? -1 : 1, under an if that has already established "
             "Left[i] != Right[i]. Less-than and less-or-equal cannot disagree where "
             "equality is excluded",
        567: "Skip >= Labels.Length ? \".\" : String.Join('.', Labels.Skip(Skip)) + \".\". "
             "At equality the other branch joins nothing and appends the dot, which is "
             "the same dot the first branch returns",

        # Guards against a state no caller produces. Every call of CoveringNSEC and
        # CoveringNSEC3 passes a name that does not exist in the zone - that is what
        # the callers are for - so a name equal to an owner or to a next name never
        # arrives, and the strictness of the comparison is never consulted. RFC 4034
        # section 4.1.3 wants it strict: a name equal to an owner is matched rather
        # than covered, and proving it absent would be proving a lie. The guard is
        # right and unreachable, which is the same category as the eighteen in the
        # tsig block.
        306: "above = CompareCanonical(Name, owner) > 0, where Name is a name the zone "
             "does not hold and owner is one it does",
        307: "below = CompareCanonical(Name, next) < 0 - next is the next existing name, "
             "so the same argument",
        369: "the NSEC3 twin of 306, over hashes",
        370: "the NSEC3 twin of 307",

        333: "Name is null || nsec3Parameters is null in MatchingNSEC3. Its three callers "
             "pass a name they have already checked, and with no parameters HashOf returns "
             "null on the next line anyway",
        352: "the same guard in CoveringNSEC3. Name can be null here - NextCloser returns "
             "null when QNAME is the encloser - but HashOf answers null for that too",
        426: "label is null || label.Length == 0 in OwnerHashOf. Split always yields at "
             "least one element, so FirstOrDefault over it is never null and only the "
             "length test can fire",
        530: "qnameLabels.Length <= encloserLabels.Length in NextCloser. The closest "
             "provable encloser is an ancestor of QNAME and never QNAME itself, because "
             "a name with a matching NSEC3 is a name that exists",

        # The mutation removes a path whose answer another path supplies.
        468: "the bound of ClosestEncloser's walk. Stopping one candidate short loses "
             "exactly the apex, and the return below the loop is the apex",
        371: "the NSEC3 wrap, and NOT for the reason its NSEC twin at 311 dies. The two "
             "readings differ only when owner and next are the same hash, which needs a "
             "chain of one record - and every NSEC3 proof that asks for a covering record "
             "has already asked for a matching one, which in such a zone is that same "
             "record. Collect drops the duplicate, so the response is identical whichever "
             "way the comparison reads. The NSEC branch has no matching call to fall back "
             "on, which is why the same mutation is a gap there and not here",

    },

    "DNS/Server/InMemoryDNSZone.cs": {

        489: "signingKeys is null || !SignaturesExpireAt.HasValue. The two are assigned "
             "once each, six lines apart in Sign and with no path between them that can "
             "fail, so they are null together and set together - and where the two "
             "operands always agree, or and and cannot",
        894: "return Records.Length > 0 in TryGetRecords. Add never creates an empty "
             "list, and Remove drops the key as soon as its list empties, so a "
             "TryGetValue that succeeded has found records",

    },

    "DNS/Server/AuthoritativeDNSRequestHandler.cs": {

        188: "the return false of HasValidServerCookie when no cookie secret is set. Its "
             "one caller opens with DNSCookieSecret is not null, so the method never runs "
             "in the state this line answers for",
        237: "the CNAME-and-ANY guard of FollowCanonicalNames, which is called only where "
             "the store answered NoData - and a node holding a CNAME answers Found to a "
             "query for CNAME or for ANY. The guard is right, says why in its own comment, "
             "and cannot be reached",

    },

    "DNS/Server/DNSMessagePipeline.cs": {

        # The guard chains, as in the tsig block - checked again for these call
        # sites rather than carried over. TryStripTSIG and TryStripSIG0 each have
        # exactly one `return true`, with every out parameter set above it, and
        # return false with the message output null on every other path. So a null
        # output beside a true result cannot arise, which is what the second and
        # third terms of each chain test for, and the expression agrees with the
        # original on both of the two cases that can actually happen.
        349: "!TryStripTSIG(...) || unsigned is null - the second term cannot be true "
             "when the first is false",
        350: "unsigned is null || tsig is null, the same chain one term along",
        418: "!TryStripSIG0(...) || unsigned is null - the same, for the other kind",
        (419, "logical-or-to-and", 0):
             "unsigned is null || sig is null, that chain one term along. The second || "
             "on the line is the type-covered test, and a test kills it",

        471: "the twelve-octet floor of BuildNotAuthorizedResponse. It answers a request "
             "whose signature did not verify, so the request carried a TSIG or a SIG(0) "
             "and is an order of magnitude longer than the header it is measured against",

        490: "end < 0 ? null : response[..end], under FindEndOfQuestions, which sets the "
             "stream to offset 12 before it reads a question and returns either its "
             "position or -1. Zero is not among its answers, so < 0 and <= 0 agree on "
             "every one. The first sweep recorded this line killed by Dnssec, one test "
             "of 326, in a pass-2 row that had come back BUILD-FAILED and was measured "
             "again by hand; nothing in the line or in the function below it has changed "
             "since, and the second sweep finds no project that fails. The kill was the "
             "re-measurement's noise",

    },

    "DNS/Server/DNSOverHTTPSResource.cs": {

        556: "soa.Minimum < soa.TimeToLive ? soa.Minimum : soa.TimeToLive. Where the two are "
             "equal the branches return the same number, which is the only case the "
             "comparison could be changed about",

    },

    "DNS/Server/DNSOverHTTPSServer.cs": {

        313: "Request.HTTPMethod == POST, guarding the body read. The comment above it warns "
             "that asking a GET for its body would wait for octets never promised - and the "
             "constructor call below asks every request for Request.HTTPBody whatever its "
             "method, whose getter runs the same reader and keeps what it read. The guard "
             "chooses only whether the read happens here, asynchronously, or there, "
             "synchronously, and either way it happens once and for every method",

    },

    "DNS/Server/DNSServer.cs": {

        1062: "length > sharedBuffer.Length, guarding the framed TCP read. The buffer comes "
              "from ArrayPool.Shared.Rent(UInt16.MaxValue), which allocates at least that "
              "much and in practice the next power of two, while length is a UInt16 and "
              "cannot exceed 65535. The comparison is never true, and the mutant is true "
              "only where the buffer is exactly 65535 - a size the shared pool's buckets do "
              "not produce. A guard that cannot fire either way",

        428:  "listener.Client.DualMode = false on the UDP side. Its own comment says why: "
              "with the IPv4 listener actually bound, IPv4 datagrams go to the IPv4 socket "
              "and the flag is never consulted. It states the intent and guards the degraded "
              "case where the second bind is removed",
        719:  "the same flag on the TCP side, for the same reason",

        378:  "bound.Count < endPoints.Count && !portChosenBySystem, which guards a "
              "logger.LogWarning and nothing else. Both mutations of the line change which "
              "runs are logged about, and nothing that reaches a socket",

    },

    "DNS/Server/DNSCookies.cs": {

        160: "ClientCookie.Length != 8 || ServerCookie[0] != Version, the second connective "
             "of the validator's guard chain. The version octet is inside the eight octets "
             "the keyed hash is computed over, so a cookie whose version is wrong has a MAC "
             "that cannot match - the explicit check decides nothing the comparison below "
             "does not decide again, and nobody without the secret can make the two disagree",

    },

    "DNS/Server/DNSOverHTTP2Server.cs": {

        495: "IsHEAD: false on the 'not an HTTP method this server knows' reply. HTTPMethod."
             "TryParse returns null only for a name that violates RFC 9110 section 9.1's "
             "token syntax - an unknown but well-formed name becomes a new HTTPMethod - and "
             "a :method pseudo-header that breaks the token rules is refused by the client "
             "stack before it reaches a socket",
        502: "target.IndexOf('?') is var mark && mark >= 0. The two readings differ only for "
             "a :path that begins with the question mark, and HTTP/2 origin-form requires it "
             "to begin with a slash",
        563: "IsHEAD: false on the 500. Reaching it needs the handler to throw, which a "
             "well-formed request cannot arrange from outside",

    },

}


SERVER_SUPERSEDED = {}



# ---------------------------------------------------------------------------
#  client
# ---------------------------------------------------------------------------

# Keyed to Hermod cf1e9954, the revision the third sweep of this block measured,
# without the four files the `streams` slice measures on its own (DNSTCPClient,
# DNSTLSClient, DNSStreamPipeline, DNSKeepalivePolicy). The second sweep measured
# d906af2d, and its files are in results/client-d906af2d/. Its ledger - the race
# below, 36 mutants killed by one round of tests, and 47 equivalent - is in this
# file's history, as of 951714d. The first sweep measured cc8323d5 over the whole
# folder, and its files are in results/client-cc8323d5/; its ledger is in this
# file's history as of 011e346.
#
# Four Hermod commits changed four of the block's files between the two. 9cc63f9c
# and 38f6a355 gave the UDP client's TCP retry the caller's token and the query's
# stopwatch, and DNSInfo.Invalid the times its caller has. 8ba53f6e brought
# NameResolution.cs, and cf1e9954 DoH's reading of Google's bare TXT text.
#
# None of the second sweep's kills is carried over, and none needs to be: all 36
# die in pass 1 here, and no other mutant changed its verdict. The equivalents
# were read again against cf1e9954. Five of the UDP client's moved fifteen lines
# down, with the retry's new parameter and its comment, and say so below.

CLIENT_KILLED = {

    # Killed by not terminating, as at cc8323d5, where the line was 870. `while
    # (allDNSServerRequests.Count > 0)` against `>= 0` leaves the loop calling
    # Task.WhenAny on an empty list, which throws into the generic catch above it
    # and goes round again for ever. Every test that queries through DNSClient
    # hangs, so pass 1 stopped the judge after 623 s, and pass 2's seven projects
    # never build a DNSClient that races two servers.
    "a-race-that-does-not-end": {
        "DNS/Client/DNSClient.cs": {982},
    },

    # DoH's reading of Google's bare TXT text, new in cf1e9954. Google writes the
    # data of a TXT or an SPF as its character-strings joined with nothing,
    # unquoted and unescaped, and the client quotes it before the zone-file reader
    # sees it. With && no type is both, the text stays bare, and the reader splits
    # it at every blank and takes a semicolon for a comment.
    # JsonAnswerTests.Google_Writes_A_Txt_Bare_And_It_Is_Read_As_One_Text fails, the
    # only one of the six JsonAnswerTests that does; pass 1 had the rest of the
    # Client project miss it. Planted at 88540b71, where DNSHTTPSClient.cs is as it
    # was at cf1e9954. The line's == dies in pass 1.
    "googles-bare-txt": {
        "DNS/Client/DNSHTTPSClient.cs": {(1705, "logical-or-to-and")},
    },

}


CLIENT_EQUIVALENT = {

    # Fourteen rows of DNSCache are one argument and an arithmetic identity. The
    # argument: each of the thirteen compares a stored moment against a clock read
    # at the moment of comparison, and each mutant moves the comparison across the
    # single point where the two are equal. That point is not hard to reach, it is
    # not reachable. Every stored moment here is `Timestamp.Now + TTL` evaluated
    # when the thing was stored - an entry's EndOfLife (DNSCache 238, 248, 362), a
    # record's (ADNSResourceRecord 152 and 193), a NODATA entry's (772), an NSEC
    # range's expiry (860) - and every `now` is `Timestamp.Now` read later, when it
    # is looked at. For the two to be equal the later reading would have to land on
    # the tick of the earlier one plus the TTL, a hundred nanoseconds wide, and
    # nothing a test can do arranges that. A zero TTL comes closest and still
    # misses: the stored moment is the construction instant, already behind any
    # later reading, so both readings of the comparison agree that it has passed.
    #
    # Nine are the first sweep's nine, one of which - 975's clock half, then 777 - it
    # had filed under the kill of the same line. Three are new in TryGetAnswer, and
    # one is 869's clock half, which the first sweep had filed the same way.
    # CacheBoundaryTests asserts what both readings produce on both sides of each
    # comparison, which is the most a black-box test can say here.
    "DNS/Client/Cache/DNSCache.cs": {

        483: "dnsCacheEntry.EndOfLife <= Timestamp.Now, the negative entry's own lifetime",
        573: "rr.EndOfLife <= now in TryGetAnswer, an RRset with an expired member",
        587: "rr.EndOfLife > now in TryGetAnswer, the authority section beside it",
        630: "rr.EndOfLife <= now in TryGetAnswer, an expired link in the alias chain",
        679: "rr.EndOfLife > now, filtering the answer section on read",
        683: "rr.EndOfLife > now, and the authority section beside it",
        812: "entry.EndOfLife > Timestamp.Now in TryGetNoData",
        (869, "le-to-less"):
             "e.Expiry <= now, an NSEC range that has run out when a new one for the "
             "zone arrives. The line's other mutant, || to &&, is killed",
        927: "expiry <= now, skipping an NSEC range that has run out",
        (975, "less-to-less-or-equal"):
             "entry.Value.EndOfLife < now, the first half of the sweep's condition. The "
             "line's other mutant, && to ||, is killed",
        976: "rr.EndOfLife <= now, the second half of the sweep's condition",
        990: "entry.Value.EndOfLife < now, the NODATA entries the sweep removes",
        1001: "e.Expiry < now, the NSEC ranges it removes",

        745: "soa.Minimum < soa.TimeToLive ? soa.Minimum : soa.TimeToLive, which is a "
             "minimum written as a conditional. RFC 2308 section 5 asks for exactly that: "
             "the negative answer's TTL 'is taken from the minimum of the SOA.MINIMUM "
             "field and SOA's TTL'. The mutant moves the comparison to "
             "<=, which changes only the case where the two fields are equal - and there "
             "both arms return the same value. A boundary on which the two programs "
             "compute the same number. CacheBoundaryTests checks the rule from both sides",

    },

    # The first sweep's five, each read again at its new line. Four are conditions
    # decided twice or values nobody reads; the fifth is a flag guarding a body
    # that is idempotent without it.
    "DNS/Client/DNSClient.cs": {

        456: "DomainName.IsNullOrEmpty() || DNSInformation is null, the guard on AddToCache. "
             "The four call sites (908, 937, 952, 1145) were read again: the name is either "
             "the query name, which the guard at the top of Query has already proved "
             "non-empty, or a parsed record's owner name, which is never null and is '.' at "
             "its shortest; and the response is non-null at each site by the condition that "
             "leads there. Both operands are false wherever this runs, so || and && do the "
             "same nothing",

        801: "EDNSOptions.Count > 0 ? EDNSOptions : null, building the query DNSClient hands "
             "on. [] and null make the same OPT record - OPT's constructor does `Options ?? "
             "[]` (OPT.cs 183), and the record exists because UDPPayloadSize > 0 "
             "(DNSPacket 381), not because the list is non-null. Beyond that this query's "
             "options never reach the wire: QueryDNSServerAsync assigns effectiveQuery "
             "(1468), rebuilds it with the per-server cookie (1494) and never reads it "
             "again, and the transport takes the options from its own EDNSOptions",

        876: "nsecRecords.Count > 0, feeding the RFC 8198 denial cache. The block is guarded "
             "by firstResponse?.DNSSECStatus == DNSSECValidationResult.Secure, and "
             "DNSSECStatus is assigned nowhere in Hermod/DNS - it is a settable property the "
             "caller fills in after the fact, and the object read here was created inside "
             "this call. The comment above it says so: the path 'stays dormant. It is meant "
             "to'. Dead by design, so the mutant cannot be reached",

        1559: "the `false` handed to transportClient.Query as its ForceUpdate. Grepped across "
              "the client folder at d906af2d: DNSClient.cs:682 is the only line that reads "
              "ForceUpdate. The transports declare the parameter and forward it, and none "
              "of them acts on it - they have no cache to bypass",

        1832: "disposedValue = true, the flag that makes Dispose idempotent. The body it "
              "guards already is: DNSCache.Dispose() is `cleanUpTimer.Dispose()` and a "
              "Timer tolerates being disposed twice, and transportClients is cleared on the "
              "first pass, so the second finds nothing. A second Dispose with the flag never "
              "set does the same nothing the flag prevents",

    },

    "DNS/Client/DNSUDPClient.cs": {

        429: "received < 2 || ((data[0] << 8) | data[1]) != dnsQuery.TransactionId, the "
             "RFC 5452 section 4.2 pre-filter on an incoming datagram. Both of its mutants "
             "survive, and for one reason: the transaction id is checked twice and both "
             "checks react the same way. Whatever gets past this guard reaches "
             "DNSInfo.ReadResponse, which compares the id again and returns Invalid when it "
             "differs, and the caller answers `if (!response.IsValid) continue;` (476) - the "
             "`continue` this guard would have taken. || to && makes the pre-filter a no-op "
             "for any datagram of two octets or more, and < to <= moves only where a "
             "two-octet datagram is dropped. Neither changes what the client does or how "
             "long it waits. UdpDatagramAcceptanceTests asserts what both produce",

        244: "ForceUpdate = false, a parameter default nothing reads - see DNSClient 1559",
        264: "ForceUpdate = false, a parameter default - see DNSClient 1559",

        336: "EDNSOptions.Count > 0 ? EDNSOptions : null - [] and null make the same OPT "
             "record, see DNSClient 801. Here the query does reach the wire, and the octets "
             "are the same: an empty option list adds nothing to the RDLENGTH and writes "
             "nothing",

        # First recorded killed, at cc8323d5 as line 317: two types at one name made two
        # questions, and the second name was a candidate for a pointer. Since finding 86
        # every query carries one question, so nothing is left to point at.
        360: "Serialize(ms, UseCompression: false) for the UDP query. Since finding 86 a "
             "query carries exactly one question (the guard at 314 sends several types as "
             "several queries), and the only other name in it is the OPT record's owner, "
             "the root, which DNSServiceName.Serialize writes as a single zero octet before "
             "it ever looks at the offsets. With one name there is nothing a pointer could "
             "point at, so true and false write the same octets. A TSIG or SIG(0) record is "
             "appended after serialisation, by TransactionSecurity.SignQuery, and does not "
             "see the flag",
        717: "Serialize(ms, UseCompression: false) for the TCP retry - the same query, see 360",

        714: "new NetworkStream(socket, ownsSocket: false) in the TCP retry. With true the "
             "stream closes the socket when its `using` ends, at the end of the try block; "
             "the finally right after it (901) disposes the socket anyway, and Socket.Dispose "
             "is idempotent. The socket is closed a moment earlier, by the same call",

        709: "remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero, what is left of the "
             "query's deadline when the TCP retry starts, new in 38f6a355. The mutant moves "
             "the comparison to >=, which changes only the case where nothing is left - and "
             "there both arms are TimeSpan.Zero. The same number either way",

        1344: "disposedValue = true. The flag guards one call, lifetime.Cancel(), which is "
              "idempotent on a source that is never disposed - and `lifetime` is not. A "
              "second Dispose with the flag never set cancels a cancelled source again",
        1354: "Dispose(Disposing: true) from Dispose(). The parameter is read nowhere in "
              "Dispose(Boolean); true and false run the same body",
        1360: "Dispose(Disposing: true) from DisposeAsync() - see 1354",

    },

    "DNS/Client/DNSHTTPSClient.cs": {

        875: "ForceUpdate = false, a parameter default - see DNSClient 1559",
        894: "ForceUpdate = false, a parameter default - see DNSClient 1559",
        918: "ForceUpdate = false, a parameter default - see DNSClient 1559",
        936: "ForceUpdate = false, a parameter default - see DNSClient 1559",

        998: "EDNSOptions.Count > 0 ? EDNSOptions : null - see DNSUDPClient 336, the same "
             "line in the same shape",

        # The two `true`s handed to AHTTPClient's constructor after the buffer size, in
        # each of the three constructors, are ConsumeRequestChunkedTEImmediately and
        # ConsumeResponseChunkedTEImmediately (AHTTPClient 228, 229).
        377: "true as ConsumeRequestChunkedTEImmediately. AHTTPClient puts it on the request "
             "builder (298) and so on every request this client sends - and the only reader "
             "of a PDU's flag in the client is AHTTPClient 1346, which reads it on the "
             "*response*. On a request it is copied (HTTPRequest 1765) and never acted on: "
             "it decides how an incoming chunked body is read, and the client does not read "
             "its own request",
        502: "true as ConsumeRequestChunkedTEImmediately - see 377",
        625: "true as ConsumeRequestChunkedTEImmediately - see 377",

        378: "true as ConsumeResponseChunkedTEImmediately, the client's default. It is read "
             "where SendRequest is handed null for its own parameter (AHTTPClient 886 and "
             "917), and the DoH client never hands it null: both of its sends pass `true` "
             "explicitly (1121, 1141). On a DNS query the default is not consulted",
        503: "true as ConsumeResponseChunkedTEImmediately - see 378",
        626: "true as ConsumeResponseChunkedTEImmediately - see 378",

        # The object TryParseJSONResponse builds for an empty body, written into its out
        # parameter just before it returns false. The only caller (1213) takes the
        # object only when the method returns true; on false it runs on into the binary
        # path, where an empty body is shorter than twelve octets and DNSInfo.Failed is
        # what returns. Each of these mutants changes a field of an object nobody reads.
        # The `return false` itself, 1584, is not here: with true the object is returned,
        # and a test can tell.
        1570: "IsAuthoritativeAnswer: false in an object the caller discards - see the comment above",
        1571: "IsTruncated: false in an object the caller discards",
        1572: "RecursionDesired: true in an object the caller discards",
        1573: "RecursionAvailable: false in an object the caller discards",
        1578: "IsValid: false in an object the caller discards",
        1579: "IsTimeout: false in an object the caller discards",

    },

}


# The first sweep's forty-one were rows whose lines fixes had moved or removed. At
# d906af2d each such rule was measured again where its fix put it, so there is
# nothing to supersede yet.
CLIENT_SUPERSEDED = {}


# ---------------------------------------------------------------------------
#  multicast
# ---------------------------------------------------------------------------

# Line numbers are the sweep's own: Hermod 281ff456, the suite's pin, the third
# measurement of the block. Pass 1 was judged by the Multicast project's 203 tests
# over the in-memory link, pass 2 by all 220 of its tests, the host's sockets
# among them, and the seven other projects. The sweeps before measured 925c80d5
# and 0f595ac4, and their files are in results/multicast-925c80d5/ and
# results/multicast-0f595ac4/. The ledger of the second, 141 rows killed in six
# rounds and 41 equivalent, is in this file's history, as of 84010cd.
#
# None of the 141 is carried over but three. 134 die in this sweep, 99 in pass 1
# and 35, the transport's, in pass 2, and four are gone with their lines. The
# other three need a source off the link: "a-second-host", below.
#
# The equivalents were read again against 281ff456 rather than moved with their
# numbers. All 41 stand, one of them for another reason than before: finding 95's
# fix turned the comparison behind MulticastDNSBrowser.cs:765 round.

MULTICAST_KILLED = {

    # What the fixes of findings 95 and 96 brought and no test looked at. RFC 1034
    # §3.7.1, a class "matches just that class": an NSEC record of another class, or
    # of another name, denies nothing (946); what the cache lists beside a pointer
    # is RFC 6763 §12.1's records of class IN and nothing else at those names (1073,
    # 1101); an address of class CH that expires costs an instance nothing (640).
    # And RFC 6762 §5.2's four queries are not followed by a fifth (764).
    #
    # Each was planted on its own at 281ff456, and each failed the case written for
    # it and nothing else.
    "the-class-and-the-fifth-query": {
        "DNS/Multicast/MulticastDNSClient.cs": {
            (946, "logical-and-to-or"), (1073, "logical-and-to-or"), (1101, "logical-and-to-or"),
        },
        "DNS/Multicast/MulticastDNSBrowser.cs": {
            (640, "logical-or-to-and"), (764, "less-to-less-or-equal"),
        },
    },

    # Three of the transport's rows need a source off the link, which one host
    # cannot send from. The WSL virtual machine is a second host behind a switch of its
    # own, and its root writes any source address into a packet through a raw socket.
    # From 198.51.100.7, on no subnet of any interface: a multicast is on the link
    # regardless of its source (625 sends it through the subnet check), and a unicast
    # is not (636 says yes to the other family's subnets, 648 to a differing octet).
    #
    # These three are carried over, not measured here. The two tests were skipped in
    # this sweep, because the Windows firewall let nothing from WSL reach a test host
    # it had no rule for. Each mutant was planted on its own at d906af2d under the
    # socket class's seventeen cases, and each failed one of the two. The transport
    # has changed since in the name of its address type alone, and the tests have
    # changed in that and in how the sender is started.
    "a-second-host": {
        "DNS/Multicast/UDPMulticastDNSTransport.cs": {
            625, 636, 648,
        },
    },

}

MULTICAST_EQUIVALENT = {

    "DNS/Multicast/MulticastDNSMessage.cs": {

        39: "UnicastResponseRequested = false on the record's primary constructor. Every "
            "caller passes it: the parser from the QU bit it read, the constructor at line 70 "
            "from its own parameter, and the suite's two direct callers go through that one. "
            "The default the browser's questions go out on is line 70's, and the querier "
            "tests kill it there",

        (412, "false-to-true"): "new MemoryStream(buffer, false) in TryParse, writable with "
            "true. Nothing writes to the stream: DNSTools.ExtractName and "
            "DNSInfo.ReadResourceRecord only read names and records off it, and the class "
            "bits are cleared in the buffer through its span, not through the stream",

        (615, "false-to-true"): "question.Name.Serialize(stream, offset, false, null) in "
            "Serialize, compressing with true. Serialize then makes a dictionary of its own "
            "(Offsets ??= []) for each question, and compresses a name only where the whole "
            "name is in it already; one name never finds itself there before it is written, "
            "so each question is written in full, as the original writes it",

    },

    "DNS/Multicast/MulticastDNSClient.cs": {

        (172, "greater-to-ge"): "ExpiresAt > Now ? ExpiresAt - Now : TimeSpan.Zero in "
            "RemainingTimeToLive, with >=. They differ where ExpiresAt equals Now, and the "
            "mutant's ExpiresAt - Now is then TimeSpan.Zero, the original's answer",

        (184, "greater-to-ge"): "remaining > TimeSpan.Zero in IsKnownAnswerAt, with >=. "
            "RemainingTimeToLive is never negative, so the mutant's conjunct is always true. "
            "The original's is true for every entry that gets here: each caller reads the "
            "clock and then takes its entries from CachedRecords, which reads it again and "
            "keeps only those with ExpiresAt after that second reading. That is the client's "
            "KnownAnswers at 1053 and the browser's QueryNowAsync and ObserveQuery, which "
            "read it at 386 and 440. An entry with no time left at the first reading would "
            "need a clock that ran backward between two readings of one synchronous call",

        538: "remaining < interval ? remaining : interval, with <=. The two differ only where "
             "remaining and interval are equal, and then both pick the same TimeSpan; the "
             "comparison at 566 sees the same wait. The line it replaced, 490 at 925c80d5, "
             "was the same and was left open there",

        (552, "greater-to-ge"): "grace > Options.ResponseGracePeriod before a lookup's grace "
            "period, with >=. They differ where the two are equal, and the mutant then sets "
            "grace to the value it already has",

        (634, "le-to-less"): "question.ExpiresAt <= now as SendQueryAsync prunes the recent "
            "unicast questions, with <. The mutant keeps a question that expires at that very "
            "moment. Nothing reads the list but IsExpectedUnicastResponse, which prunes it "
            "again with <= at its own reading of the clock, no earlier than this one, before "
            "it looks; the catch at 647 removes only the call's own registrations",

        (677, "true-to-false"): "the `true` SizeOf hands Query as Truncated, while it measures "
            "how long a packet would be. Serialize turns Truncated into one bit of the header's "
            "third octet (MulticastDNSMessage.cs:596) and into nothing else: the header is "
            "twelve octets either way, and the sections are written alike. The packets that "
            "go out are built at 708, with a TC bit of their own",

        (697, "greater-to-ge"): "SizeOf(current) > Options.MaxQuerySize, with >=. A known answer "
            "that fills a packet to the octet is closed into a group of its own at once, where "
            "the original keeps it as the open group. Nothing can join it: every record adds "
            "octets, so the next one overflows that group at 684, and the original closes it "
            "there, as it was; if none follows, 705 closes it. The groups come out the same. "
            "The method run over abstract sizes, every list of up to five known answers drawn "
            "from nine sizes under three limits and three question sizes, 597,870 cases, gave "
            "no difference here. It gave one for each of the five other mutants on 677 to 705: "
            "677's ==, 684, both of 689 and 705",

        (911, "greater-to-ge"): "entry.ExpiresAt > now + 1 s in §10.2's flush, with >=. They "
            "differ where an entry expires exactly one second from now, and the mutant then "
            "sets its expiry to that same time",

        (920, "greater-to-ge"): "existing.ExpiresAt > now + GoodbyeDelay in §10.1's goodbye, "
            "with >=. They differ where the record expires exactly then, and the mutant sets "
            "that same time",

    },

    "DNS/Multicast/MulticastDNSBrowser.cs": {

        (94, "logical-and-to-or"): "HostName is not null && Port.HasValue in IsResolved, with "
            "||. Both are set in one place, Apply's SRV case at 951 and 952, and always "
            "together; nothing unsets either. So they are null together or set together, "
            "and && and || agree",

        (509, "greater-to-ge"): "interval > MaxBrowseInterval as the browse interval doubles, "
            "with >=. They differ where the two are equal, and the mutant then sets the "
            "interval to the value it has",

        (594, "logical-and-to-or", 1): "changed && SRV && HostName is not null before the "
            "cached addresses of the instance's host are applied, with the second && made ||: "
            "(changed && SRV) || HostName is not null. The mutant applies them also when an "
            "unchanged SRV record or a TXT record arrives for an instance with a host, and "
            "discards what Apply returns, as the original does. Every cached address of the "
            "host is among the instance's by then: an address that arrives is applied to every "
            "instance on its host (610), a host is given its cached addresses the moment an SRV "
            "record names it (595, 674, and ApplyCached at 867), and an address leaves the "
            "instance only as it leaves the cache (688, 702). Apply adds nothing",

        (765, "greater-to-ge"): "lifetime > TimeSpan.Zero before §5.2's queries at 80 to 95 %, "
            "with >=. They differ where the lifetime is zero, and the comparison after it is "
            "then true: nothing has elapsed of nothing. But no entry of lifetime zero gets "
            "there. The pointers come from CachedRecords, which keeps an entry only if it "
            "expires after its own reading of the clock, and it was received no later than "
            "that. A record of TTL zero is a goodbye and is not cached at all. At 0f595ac4 "
            "the comparison was remaining < 0 and answered the mutant itself (738 there)",

        461: "maxDelay > minDelay ? minDelay + a random share of the difference : minDelay, "
             "with >=. They differ where the two are equal, and the share is then of a zero "
             "difference, FromTicks((Int64) (x * 0)): minDelay either way. The draw the mutant "
             "adds comes from Random.Shared, which is not seeded, so nothing that draws after "
             "it can tell",

        465: "if (delay > TimeSpan.Zero) around the first query's delay, with >=. They differ "
             "at a delay of zero, which the mutant awaits. Task.Delay(TimeSpan, TimeProvider, "
             "CancellationToken) answers a cancelled token with a cancelled task and a delay "
             "of zero with a completed one, and creates no timer for either. The first ends "
             "the loop at the catch's return, where the original ends it at the while's test "
             "of the same token. The second goes on at once, as the original does",

        (995, "false-to-true"): "Apply's return false for a record none of its cases match, "
            "with true, since finding 93's fix (c5b4ce08). Every caller that reads the result "
            "hands Apply records chosen by the comparison its case then makes again: an SRV or "
            "TXT record by the instance key at 583, the preferred SRV record from the cache by "
            "the instance's name at 589 and 672, an address by SameName at 611. The key and "
            "SameName fold as DNSServiceName.Equals does now, so each record meets its case. "
            "The callers that hand it anything else, ApplyCached at 862 and 865 and the address "
            "loops at 595 and 877, discard the result. At 0f595ac4 the key folded É to é, and "
            "two instance names that differ in its case reached the line; the planted mutant "
            "survives the Multicast project's 117 tests at c5b4ce08",

    },

    "DNS/Multicast/MulticastDNSResponder.cs": {

        (750, "greater-to-ge"): "if (goodbyeRecords.Length > 0) before an update's goodbye, with "
            ">=. With nothing to say goodbye to, the mutant calls SendGoodbyeAsync with an empty "
            "list, and Split yields no packet for it: the loop has nothing to run over, and the "
            "last yield asks packetAnswers.Count > 0 || packetAdditionals.Count > 0, which two "
            "empty lists answer with no. Nothing awaits on the way, so no cancellation can tell "
            "either",

        (988, "less-to-less-or-equal"): "ours.CompareLexicographically(theirs) < 0 in §8.2's tie-break, "
            "with <=. They differ where the two sets compare equal: as many records, and pairwise "
            "the same class, type and rdata. Both sets are of one name, the group's, so each of "
            "theirs is then identical to one of ours, and the check just above it has already "
            "gone on to the next name for exactly that case",

        (1177, "greater-to-ge"): "Record.TimeToLive > ttlOverride.Value, the legacy unicast cap "
            "of §6.7, with >=. They differ where a record's TTL equals the cap, ten seconds, and "
            "then the override the mutant sets is the TTL the record has. The wire carries the "
            "same ten either way",

        1390: "packetAnswers.Count > 0 || packetAdditionals.Count > 0, Split's last yield, with "
              ">= in either place. The mutant yields where both lists are empty, and they are "
              "empty there only when Split was handed two empty lists. No caller hands it any: "
              "PublishAsync and UpdateAsync refuse a publication without records, the query path "
              "returns before it when it has no answers and again when the rate limit leaves "
              "none, and an update's goodbye is sent only when it has records (750)",

        1516: "if (Max <= Min) return Min in RandomDelay, with <. They differ where the two are "
              "equal, and the mutant then returns Min plus a random share of a zero difference: "
              "Min either way. The draw comes from Random.Shared, which is not seeded",

    },

    "DNS/Multicast/MulticastDNSTypeBitmap.cs": {

        (65, "greater-to-ge"): "length > 0 && bitmap[length - 1] == 0 as Encode trims a "
            "window, with >=. A window is made only for a type in it, so its bitmap holds a "
            "set bit, and the loop stops at that bit before length reaches zero, where the "
            "mutant would read bitmap[-1]",

        (97, "le-to-less"): "offset + 2 <= TypeBitMaps.Length in Decode, with <. They differ "
            "where exactly two octets are left. The original reads them as a window and a "
            "length and stops at the next test, since no bitmap follows: a length of zero "
            "breaks, and any other runs past the end. The mutant stops before. Neither adds "
            "a type",

        (110, "less-to-less-or-equal"): "bit < 8 in Decode, with <=. The ninth pass tests "
            "0x80 >> 8, which is zero, and adds nothing",

    },

    "DNS/Multicast/MulticastDNSRecordExtensions.cs": {

        (67, "le-to-less"): "offset <= wire.Length in RData, with <. They differ where the "
            "RDATA is empty, and wire.AsMemory(offset) is then the empty memory the mutant "
            "returns",

    },

    "DNS/Multicast/UDPMulticastDNSTransport.cs": {

        222: "SetSocketOption(IP, PacketInformation, true) on the IPv4 socket, with false. "
             "Socket.ReceiveMessageFromAsync turns the option on itself before it receives: "
             "planted, the transport still reported the interface and the group as the "
             "destination of every multicast, and both come from the packet information",

        266: "SetSocketOption(IPv6, PacketInformation, true) on the IPv6 socket, with false. "
             "The same as line 222, for IPv6",

        271: "info.IPv6Addresses.Count > 0 && info.IPv6Index.HasValue, choosing the "
             "interfaces to join FF02::FB on: with || and with >= 0. SelectInterfaces asks "
             "for an interface's IPv6 index only when it has IPv6 addresses (line 583), so "
             "HasValue implies the count, and the count without the index would need "
             "GetIPv6Properties to fail for an interface that has IPv6 addresses",

        (400, "logical-or-to-and"): "info.Index == InterfaceIndex.Value || in SendAsync's "
             "filter, with &&, which binds before the || around it: (Index == X && "
             "IPv4Index == X) || IPv6Index == X. Index is IPv4Index where there is one and "
             "IPv6Index where not, so Index == X makes one of the two sides true, and either "
             "side makes the original true",

        (401, "logical-or-to-and"): "info.IPv4Index == InterfaceIndex.Value || in SendAsync's "
             "filter, with &&: Index == X || (IPv4Index == X && IPv6Index == X). It differs "
             "only for an interface whose IPv4 index is not its IPv6 index, and the "
             "operating systems .NET runs on give an interface one index for both",

        (421, "greater-to-ge"): "info.IPv6Addresses.Count > 0 before multicasting over IPv6 "
             "on an interface, with >= 0. The index that follows it has a value only where "
             "the count is above zero, as at line 271",

        580: "ipv4Addresses.Count > 0 before asking for the IPv4 index, with >= 0. An "
             "interface without IPv4 addresses then gets an IPv4 index, which is its IPv6 "
             "index, and nothing uses it: there are no IPv4 addresses to join or send "
             "from, and its subnets, all IPv6, never match an IPv4 source",

        583: "ipv6Addresses.Count > 0 before asking for the IPv6 index, with >= 0. The same "
             "as line 580, for an interface without IPv6 addresses",

        (643, "logical-or-to-and"): "PrefixLength < 0 || PrefixLength > length in bits, "
             "with &&, which is never true. The guard is for prefix lengths outside the "
             "address, and no interface reports one",

        (643, "less-to-less-or-equal"): "PrefixLength < 0, with <= 0. It differs for a "
             "prefix of length zero, which no interface address has",

        644: "return false for a prefix length outside the address, with true. No "
             "interface reports one, as at line 643",

    },

}

MULTICAST_SUPERSEDED = {}


# The 'svcparam' slice: SVCB.cs, HTTPS.cs and SVCParameterPresentation.cs swept
# a third time at 4edc4c98, the tree Hermod's master has as f11dad26, after
# Vanaheimr/Hermod#209 taught the reader to refuse a key written twice and a
# ServiceMode record that is not self-consistent (finding 90). Line numbers are
# that revision's. The sweep before, at cbdd1bb1, kept its files in
# results/svcparam-cbdd1bb1/ and its ledger in this file's history. The tests its
# round wrote were in place for this sweep's pass 1, and what they killed then
# they killed again.
#
# 16 survived pass 1 and every project of pass 2, and 4 of them are not code.
# Three more never finished, the same three as at cbdd1bb1 (MUTATION.md, "Three
# that never come back"). Of the 12 real gaps, nine are the equivalents found at
# cbdd1bb1 on their new lines, one is the port's leading zeros the RFC leaves
# open, and two are new: the ServiceMode argument #209 added. One test, in
# SvcParamFailureVectorTests; the replay that planted the 19 again under it is
# results/svcparam-replay.tsv.

SVCPARAM_KILLED = {

    "aliasmode": {

        # RFC 9460 §2.4.2: an AliasMode record's SvcParams are ignored, so the
        # self-consistency checks of §2.4.3 are ServiceMode's alone - but a key
        # is still written once (§2.1). With priority >= 0 the reader holds
        # AliasMode to ServiceMode's rules. SvcParamFailureVectorTests.
        "DNS/ResourceRecords/SVCB.cs":  {299},
        "DNS/ResourceRecords/HTTPS.cs": {209},

    },

}

SVCPARAM_EQUIVALENT = {

    "DNS/ResourceRecords/SVCParameterPresentation.cs": {

        164: "keyName.Length > 3 in the test for the unknown-key form. A name of three "
             "characters reaches the line only if TryParseKey knows it, and the one it knows "
             "is \"ech\", which does not start with \"key\"; \"key\" itself has no number and "
             "was passed over above. So the next clause is false either way",

        243: "Position >= Text.Length inside a quoted value, which is a quote that is never "
             "closed. The mutant reads one character past the end instead, and the "
             "IndexOutOfRangeException ends the read where the FormatException did: "
             "SVCB.TryParseFromJSON and HTTPS.TryParseFromJSON catch every exception, and "
             "the zone-file reader reaches them through those. The record is refused either "
             "way and the error it reports is the same",

        299: "Position + 1 >= Text.Length, a backslash at the end of the text. As at 243: "
             "the mutant indexes past the end, and the exception it throws is caught where "
             "the FormatException was",

        (307, "ge-to-greater"): "Position + 3 >= Text.Length, a decimal escape cut short by "
            "the end of the text. As at 243: the mutant indexes past the end, and the "
            "exception it throws is caught where the FormatException was",

        (307, "logical-or-to-and"): "the first || of the three-digit test. The mutant drops "
            "the check of the second digit wherever the third is in reach, and the next "
            "statement is Int32.Parse over all three - which throws a FormatException of its "
            "own for a digit, a non-digit and a digit, since the first and the last are "
            "checked. The blank after two digits, which Int32.Parse would forgive, is the "
            "third character's case and line 309's",

        (510, "ge-to-greater"): "i + 1 >= Value.Length, a backslash at the end of a list. "
            "As at 243: the mutant indexes past the end, and the exception it throws is "
            "caught where the FormatException was",

        498: "!HasValue || Value.Length == 0 in ValueList. The mutant lets an \"=\" with "
             "nothing after it through, and the loop below then finds no item at all and "
             "throws at its own end: \"the list has an empty item\". The same refusal from "
             "a line further down",

    },

    "DNS/ResourceRecords/SVCB.cs": {

        376: "Value.Length > 0 in ToString(), which is the debugging text and not the "
             "presentation format. The mutant calls EscapeValue on an empty value, which "
             "returns an empty string - what the other branch wrote",

    },

    "DNS/ResourceRecords/HTTPS.cs": {

        286: "Value.Length > 0 in ToString() - see SVCB.cs 376",

    },

}

SVCPARAM_SUPERSEDED = {}


# The 'streams' slice: DNSTCPClient.cs, DNSTLSClient.cs, DNSStreamPipeline.cs and
# DNSKeepalivePolicy.cs swept a third time at 0f595ac4, after Vanaheimr/Hermod#219
# had a stream reader close its own connection rather than the one in the field.
# Line numbers are that revision's. The two sweeps before kept their files in
# results/streams-cbdd1bb1/ and results/streams-4edc4c98/ and their ledgers in
# this file's history. The client block's own ledger is keyed to d906af2d, where
# these four files are as they were at 0f595ac4, and leaves them to this one.
#
# No round of tests: every real gap pass 2 left is equivalent, or reachable only
# through a race, or open because the RFCs are (MUTATION.md, "The result: the
# stream clients after #219").

STREAMS_KILLED = {}

STREAMS_EQUIVALENT = {

    "DNS/Client/DNSTLSClient.cs": {

        436: "ForceUpdate = false, a parameter default nothing reads. The DomainName overload "
             "forwards it to the DNSServiceName overload, and that one to its own recursion "
             "for more than one type, and nowhere else. The client ledger's DNSClient 1467 "
             "grepped the folder for a reader at cc8323d5 and found one, in DNSClient itself; "
             "the pipeline left that as it was",
        456: "ForceUpdate = false - see DNSTLSClient 436",

        497: "EDNSOptions.Count > 0 ? EDNSOptions : null, with >= in its place: the empty list "
             "goes where null went, and OPT's constructor does `this.Options = Options ?? []`, "
             "so the record is the same object state before anything is written. The client "
             "ledger's DNSTLSClient 434 is the same line at cc8323d5",

        815: "the `false` handed to Serialize as UseCompression. Since finding 86 a query "
             "carries one question, so its name is the first in the message and has nothing "
             "behind it to point to. The only other name is the OPT record's owner, the root, "
             "which OPT.Serialize writes as a single zero octet without asking. A TSIG or "
             "SIG(0) record is appended to the octets afterwards. There is nothing for "
             "compression to find",

        (898, "logical-or-to-and"): "StreamOf's `Connection != Volatile.Read(ref connection) || "
            "current is null || current.Number != Connection`, with either || made &&. "
            "`A && B || C` hands a query its connection's stream after the counter has moved "
            "past that connection, while it is still the one recorded as opened: between a "
            "reconnect's count and its record, or after a connect that failed. A connect is "
            "counted only when the field holds no TcpClient or one that is not connected, "
            "ReconnectAsync starts by closing what the field holds, and the field is emptied "
            "only by a close of the TcpClient in it. A close under the stream lock is over "
            "before the count, which needs the lock; the reader's runs without it but holding "
            "the read turn, and StreamOf is called only under that turn. So that connection's "
            "TcpClient is closed or not connected, Connected is false, and StreamOf returns "
            "null as the original does. `A || B && C` hands a query of the current number "
            "the recorded connection's stream even when the record is another number's, and "
            "a query registers on a number only after that number's connect has recorded it. "
            "Both throw where the original returns null when the record is empty and the "
            "number is current. Nothing reads with such a number: here a failed connect "
            "returns before its query registers, and in DNSTCPClient GetStream() throws first, "
            "on a TcpClient that is disposed or null",

    },

    "DNS/Client/DNSTCPClient.cs": {

        248: "ForceUpdate = false - see DNSTLSClient 436",
        268: "ForceUpdate = false - see DNSTLSClient 436",
        309: "EDNSOptions.Count > 0 ? EDNSOptions : null - see DNSTLSClient 497",
        320: "the `false` handed to Serialize as UseCompression - see DNSTLSClient 815",

        (621, "logical-or-to-and"): "StreamOf's guard - see DNSTLSClient 898",

    },

    "DNS/Client/DNSKeepalivePolicy.cs": {

        140: "IsIdle ?? (() => true), the default for a caller that passes no idleness test. "
             "Every constructor of both callers passes one, () => pipeline.Outstanding == 0: "
             "DNSTCPClient 235, DNSTLSClient 330 and 419, and nothing else constructs the "
             "policy",

    },

    "DNS/Client/DNSStreamPipeline.cs": {

        184: "if (pending.Count == 0) drained = new ..., the start of a busy period. With != "
             "the first Register of a period leaves the completed TaskCompletionSource of the "
             "last one in place, and every later Register of the period puts a fresh one "
             "there. Drained is waited on by a query that finds its connection marked by a "
             "TIMEOUT 0. If nothing is outstanding then, the original's signal is complete "
             "too. If something is, it was outstanding beside the answer that carried the 0, "
             "so the period has had two registrations and the fresh one is in place. Nothing "
             "registers while it is waited on: the waiter holds the stream lock, and Register "
             "happens only under it",

        (236, "greater-to-ge"): "ended.Count >= 0 && pending.Count == 0 adds one case, End "
            "ending nothing with nothing pending. drained is complete then: only a Register "
            "that finds nothing pending replaces it with an incomplete one, and every way back "
            "to nothing pending completes it. TrySetResult on it does nothing",

        (282, "logical-and-to-or"): "first == Exchange.Outcome.Task && !turn.IsCompleted, "
            "with || in its place. The two disagree only when the answer has arrived and the "
            "turn has been granted too. The original then takes the turn, finds the outcome "
            "complete, releases the turn and returns it; the mutant hands the granted turn to "
            "the continuation, which releases it because it ran to completion, and returns "
            "the outcome. One release of one turn either way, and the same answer",

        (420, "logical-and-to-or"): "exchange.Connection == Connection && exchange.TransactionId "
            "== transactionId, with || in its place: the message is offered to more "
            "candidates. One with another transaction ID refuses it at the first line of "
            "DNSInfo.ReadResponse, and a DoT candidate whose TSIG does not verify returns null "
            "rather than throwing, so neither is failed by it. One on another connection with "
            "the same ID is the same query asked again only after the old exchange was "
            "withdrawn, or two queries whose random IDs and questions coincide - and then the "
            "answer is an answer to the question either one asked",

    },

}

STREAMS_SUPERSEDED = {}


# The 'presentation' slice: ADNSResourceRecord.cs, RRSIG.cs, SPF.cs, TXT.cs and
# URI.cs swept at cf1e9954, the revision that fixed findings 98 to 100 with a
# mnemonic looked up by its name, URI's target as text, and one reader for
# every character-string. The records block was measured at 38f6a355, before
# any of it existed, and its ledger is make_closed.py's. Line numbers are
# cf1e9954's.
#
# 190 mutants. 42 left pass 1 without a kill: 35 survived and 7 never finished.
# Pass 2 killed two of the seven, and two more never finished there either.
# The other three survived the seven other projects, which says nothing about
# the judge, and were planted again by hand. They and the two never come back
# (MUTATION.md, "Five that never come back"), so the classification has 5 rows
# without a verdict and 18 real gaps. Of the 18, thirteen are the records
# block's equivalents on their new lines, and five are new code that one round
# of tests kills.

PRESENTATION_KILLED = {

    # Google's JSON API hands over a TXT's text bare, and a text that starts
    # with a quote and does not read as character-strings to the end is that
    # text (TXT.IsPresentationFormat). The reader's refusals are what tell the
    # two apart, and every refusal the suite asked for came from a zone file,
    # whose TryParseZoneFile turns an exception into the same null. Through
    # TryParseFromJSON the mutants lose the record: 716 and 735's >= throw
    # IndexOutOfRangeException for a backslash at the end and for two digits
    # at the end, and 682 says it read a bad escape and hands back no strings,
    # which the constructor refuses. TxtRejectionTests,
    # A_Data_Field_That_Is_Not_A_List_Of_Quoted_Strings_Is_One_Text.
    "google-text-the-reader-cannot-finish": {
        "DNS/ResourceRecords/TXT.cs": {(682, "false-to-true"), (716, "ge-to-greater"),
                                       (735, "ge-to-greater")},
    },

    # RFC 1035 section 5.1's \DDD has three digits, and the guard checks the two
    # after the first. The suite's "\1x" has both wrong and its "\12" has the
    # closing quote third, which the outer mutant takes into the escape and
    # then refuses the line for the string that never ends. "\1 2" has only the
    # second wrong and "\12 b" only the third. BIND 9.20 refuses both as
    # "syntax error". ZoneFileLexerTests,
    # A_Character_String_The_Reader_Cannot_Finish_Is_Refused.
    "both-characters-after-the-first-digit": {
        "DNS/ResourceRecords/TXT.cs": {(735, "logical-or-to-and"), (736, "logical-or-to-and")},
    },

}

PRESENTATION_EQUIVALENT = {

    # The records block's equivalents at 38f6a355, read again against cf1e9954.
    # The mnemonic lookup put 41 lines in front of the last six; the code they
    # sit in, and what their arguments lean on, did not change.
    "DNS/ResourceRecords/ADNSResourceRecord.cs": {

        (244, "false-to-true"): "Record is null in InTheClassTheLineStated. Both call sites "
            "ask whether the record is null before calling, so the null check inside is one "
            "the caller has already made",

        (567, "false-to-true"): "UseCompression in RDataOf. Serialize is called with no offset "
            "table, and DomainName.Serialize starts a fresh empty one per name, so nothing is "
            "ever in it to point at",

        (572, "less-to-less-or-equal"): "the owner name of a record RDataOf has just serialized "
            "always ends in a root label, so the walk cannot reach the end of the buffer",

        (622, "false-to-true"): "UseCompression in ReadBackFromWire. The name is the first thing "
            "written into a fresh stream with an empty table",

        (1130, "false-to-true"): "the class check after the RDATA. InTheClassTheLineStated "
            "reads a record in another class back through the wire form with the stated "
            "class, and TKEY and TSIG are built in it, so a record reaching this line is "
            "already in the class the line stated",

        (1203, "le-to-less"): "TypeBitMapContains. A window header at the very end of the "
            "buffer carries no bitmap, so entering it and skipping it both end in false",

        (1247, "less-to-less-or-equal"): "DecodeTypeBitMaps. Entering the loop at the end of "
            "the bitmap breaks at the window-header check two lines below",

        (1250, "greater-to-ge"): "DecodeTypeBitMaps. A window header with nothing behind it "
            "adds no types whether the loop leaves here or at the bitmap-length check",

        (1263, "less-to-less-or-equal"): "DecodeTypeBitMaps. 0x80 >> 8 is zero, so the ninth "
            "pass masks nothing and adds nothing",

        (1428, "false-to-true"): "UseCompression in the owner rewrite: the new owner goes "
            "first, into an empty stream with an empty table",

    },

    "DNS/ResourceRecords/TXT.cs": {

        (530, "greater-to-ge"): "SplitText's last string. An empty text returns before the "
            "loop, and every other text leaves its last rune in the builder, so the builder "
            "is never empty here",

        (586, "less-to-less-or-equal"): "ParseKeyValues. equals is 0 only when the text starts "
            "with '=', which the loop skipped five lines earlier",

        (587, "less-to-less-or-equal"): "the same: position zero is unreachable here",

    },

}

PRESENTATION_SUPERSEDED = {}


# The 'specialuse-client' slice: SpecialUseNames.cs, NameResolution.cs and
# DNSClient.cs swept at 3ec1d3ae on .NET 11, after Hermod's fixes for findings
# 101 to 109 (56f2c957 to 88540b71) gave the client the special-use names of
# RFC 6761, 7686, 6762 section 22.1 and 8880 section 7.2. The client block was
# measured at cf1e9954, before any of it existed. Line numbers are 3ec1d3ae's;
# the three files did not change between 88540b71 and there.
#
# 229 mutants, 40 not viable. 132 die in pass 1 and 12 more in pass 2, one of
# them planted by hand (SpecialUseNames 225); 45 survive everywhere. One
# crashes the test host in pass 1 and is killed by SecureTransports in pass 2
# (DNSClient 690), and one does not end (the race below). Pass 2 called
# NameResolution 85 killed by Multicast; planted by hand twice it survives,
# and the file as measured is beside the corrected one. A first pass 1 at 88540b71 on .NET 10, before NameResolutionTests
# existed, is in results/specialuse-client-88540b71/: 121 killed and 66
# survived there, and the eleven rows that changed are the nine NameResolution
# lines those tests kill and two boundaries of the link-local reverse domains.
#
# DNSClient's equivalents are the client block's, read again there against
# 88540b71 and found unchanged; each entry below is that block's text on its
# new line, and the line numbers inside the texts are cf1e9954's.

SPECIALUSE_CLIENT_KILLED = {

    # The client block's race, on its new line (982 at cf1e9954). Pass 1 stopped
    # the judge after 687 s.
    "a-race-that-does-not-end": {
        "DNS/Client/DNSClient.cs": {1032},
    },

    # What the sweep left of SpecialUseNames itself. The predicate for the
    # reverse names of ipv4only.arpa has no caller in Hermod, and neither has
    # the overload of TryAnswer that takes no opinion on link-local names -
    # DNSClient hands its own option to the other - so only asking them says
    # what they answer. And the header bits of an answer made here: valid, no
    # timeout, authoritative, not truncated, no recursion offered. Each of the
    # seven was planted again and fails the test written for it:
    # SpecialUseNames_Knows_The_Ipv4only_Reverse_Names (132),
    # SpecialUseNames_Answers_A_Link_Local_Name_Unless_Told_Not_To (364) and
    # An_Answer_Made_Here_Says_That_Nothing_Was_Sent (469 to 478).
    "special-use-names-asked-directly": {
        "DNS/Client/SpecialUseNames.cs": {132, 364, 469, 470, 472, 477, 478},
    },

    # "localhost6", which NameResolution takes for ::1 as many a hosts file does.
    # No RFC, and no name below "localhost.", so nothing else in TryLiteral
    # catches it: with the branch's `return true` read as false it is a host
    # name that needs a DNS client. Localhost6_Is_The_IPv6_Loopback_Address_
    # Without_A_DNS_Client fails on the mutant planted again.
    "localhost6": {
        "DNS/Client/NameResolution.cs": {97},
    },

}

SPECIALUSE_CLIENT_EQUIVALENT = {

    "DNS/Client/DNSClient.cs": {
        468:  CLIENT_EQUIVALENT["DNS/Client/DNSClient.cs"][456],
        851:  CLIENT_EQUIVALENT["DNS/Client/DNSClient.cs"][801],
        926:  CLIENT_EQUIVALENT["DNS/Client/DNSClient.cs"][876],
        1609: CLIENT_EQUIVALENT["DNS/Client/DNSClient.cs"][1559],
        1882: CLIENT_EQUIVALENT["DNS/Client/DNSClient.cs"][1832],
    },

}

SPECIALUSE_CLIENT_SUPERSEDED = {}


# The 'specialuse-server' slice: SpecialUseZones.cs, AuthoritativeDNSRequestHandler.cs,
# InMemoryDNSZone.cs, IDNSZoneStore.cs and DNSServer.cs swept at 3ec1d3ae on
# .NET 11. The server block was measured at 38f6a355, before the special-use
# zones (findings 103 to 108) and the KX additional section processing of
# finding 112 existed. Line numbers are 3ec1d3ae's.
#
# 276 mutants, 43 not viable. 98 die in pass 1 and 19 more in pass 2; 112
# survive everywhere, and four never finish in either pass. Three of the four
# - DNSServer 374, 427 and 722 - make every bind throw, and were killed at
# 38f6a355 by ServerWildcardTests run on its own. Planted again the same way
# here, each fails all twelve after 127 s, and pass 1's file says so; the
# file as measured is beside it. The fourth, 297, starts the bind loop with
# its retry flag set and did not finish at 38f6a355 either.
#
# Of the 37 real gaps, nine are the server block's equivalents on their new
# lines, and each entry below is that block's text. Three are new code that
# is the same either way, and one is new code a test now kills. The rest are
# gaps the server block left open and are open here as well - the bind retry,
# the multicast listener's socket options, the store's Remove, the signature
# refresh - and two of the KX additional section processing, which MUTATION.md
# names.

SPECIALUSE_SERVER_KILLED = {

    # RFC 6762 section 22.1, item 5, is about the unicast queries a server
    # receives; a .local name asked on its multicast listener is answered from
    # the zone. `dnsRequest.ReceivedViaMulticast = true` read as false has that
    # listener answer NXDOMAIN like the unicast one. No test asked the multicast
    # listener anything. A_Link_Local_Name_Asked_On_The_Multicast_Listener_Is_
    # Answered_From_The_Zone asks both listeners of one server, the unicast one
    # as the control.
    "the-multicast-listener": {
        "DNS/Server/DNSServer.cs": {634},
    },

}

SPECIALUSE_SERVER_EQUIVALENT = {

    "DNS/Server/AuthoritativeDNSRequestHandler.cs": {

        205: SERVER_EQUIVALENT["DNS/Server/AuthoritativeDNSRequestHandler.cs"][188],
        254: SERVER_EQUIVALENT["DNS/Server/AuthoritativeDNSRequestHandler.cs"][237],

        528: "specialUse = true after NegativeUnlessServed replaced a NotAuthoritative "
             "answer. The flag is read once, at 609, where it keeps FollowCanonicalNames "
             "from running on a NoData answer. Run anyway, that method asks the store for "
             "a CNAME at the same name - the name the store has just called "
             "NotAuthoritative, which it calls any type at a name outside its zones - and "
             "returns at the first lookup that is not Found. Nothing is added either way",

    },

    "DNS/Server/IDNSZoneStore.cs": {

        138: "HoldsNamesBelow = false, the default of NotAuthoritative's parameter. The "
             "method has one caller in Hermod, InMemoryDNSZone 559, and it names the "
             "argument. A default nothing takes",

    },

    "DNS/Server/InMemoryDNSZone.cs": {

        495: SERVER_EQUIVALENT["DNS/Server/InMemoryDNSZone.cs"][489],
        903: SERVER_EQUIVALENT["DNS/Server/InMemoryDNSZone.cs"][894],

        1130: "skip <= labels.Length, building the set of every owner name and everything "
              "above it. The last round adds the root, and without it the set says of the "
              "root alone that nothing is held below it. The set is read at 559 for a name "
              "outside every zone, and the handler reads the answer in NegativeUnlessServed, "
              "which returns null before looking at it unless the name is a test name or a "
              "private-address reverse name. The root is neither",

    },

    "DNS/Server/DNSServer.cs": {
        378:  SERVER_EQUIVALENT["DNS/Server/DNSServer.cs"][378],
        428:  SERVER_EQUIVALENT["DNS/Server/DNSServer.cs"][428],
        723:  "tcpListener.Server.DualMode = false on the TCP side, for the reason 428 "
              "gives for the UDP side",
        1066: SERVER_EQUIVALENT["DNS/Server/DNSServer.cs"][1062],
    },

}

SPECIALUSE_SERVER_SUPERSEDED = {}


# ------------------------------------------------------------------ dso-wire
#
# DNS Stateful Operations (RFC 8490) and DNS Push Notifications (RFC 8765)
# came to Hermod after every block had been measured. Three slices measure
# them at 1cbbfbc2, after findings 114 and 115, on .NET 11: 'dso-wire' the
# folder DNS/DSO, the messages and TLVs on the wire, with the Server project
# as judge; 'dso-server' the server's stream and push sessions; 'dso-client'
# the client's DSO session, push client, discovery and watcher. Line numbers
# are 1cbbfbc2's.
#
# 102 mutants, 16 not viable. 38 die in pass 1 and 9 more in pass 2; 39
# survive everywhere, seven of them noise. The tests written for the 32 real
# gaps were replayed against them with the Server project
# (results/dso-wire-replay.tsv, the 16 rows that are noise or were killed
# elsewhere seeded): 23 fail, and the 9 that survive are below as equivalent.

DSO_WIRE_KILLED = {

    # DSOMessage.TryParse and DSOTLV's readers: a TLV header cut short, a
    # DSO-LENGTH past the end of the message, a Keepalive TLV of seven octets, a
    # Retry Delay TLV of three, and no TLV at all. RFC 8490 section 5.3.1 calls
    # each a fatal error; only a request whose counts are not zero is answered,
    # with FORMERR (section 5.4), which is what 129 decides.
    # A_Request_That_Cannot_Be_Read_Aborts, one case each.
    "requests-that-cannot-be-read": {
        "DNS/DSO/DSOMessage.cs": {129, 439, 442, 453, 459, 470},
        "DNS/DSO/DSOTLV.cs":     {126, 138, 161},
    },

    # Zero is a value, not a missing one: an inactivity timeout of zero
    # (section 6.4.2: "or even zero") and a Retry Delay of zero (section 7.2
    # gives no lower bound). An_Inactivity_Timeout_Of_Zero_Is_Granted_As_Zero
    # and A_Server_That_Stops_Sends_A_Retry_Delay_And_Then_Ignores_Requests(none).
    "zero-is-a-value": {
        "DNS/DSO/DSOTLV.cs": {327, 443},
    },

    # The data of a SUBSCRIBE and of a RECONFIRM: a name cut short, a label and
    # nothing after it, a name of 256 octets, a label of 63 octets (RFC 1035
    # section 2.3.4), a label that is not UTF-8, a compression pointer, and the
    # octets after the class. A_Subscribe_That_Cannot_Be_Read_Is_FORMERR,
    # A_Name_With_A_Label_Of_63_Octets_Is_Subscribed,
    # A_Reconfirm_That_Cannot_Be_Read_Aborts and
    # A_Reconfirm_Is_Not_Answered_And_The_Session_Goes_On.
    "subscribe-and-reconfirm-data": {
        "DNS/DSO/DSOPushTLVs.cs": {107, 110, 316, 317, 319, 329,
                                   (397, "logical-or-to-and"), (397, "ge-to-greater", 0),
                                   398, 407, 408, 426},
    },

}

DSO_WIRE_EQUIVALENT = {

    "DNS/DSO/DSOTLV.cs": {

        89:  "Data.Length >= UInt16.MaxValue, refusing DSO-DATA of exactly 65 535 octets. "
             "A TLV that long does not fit in a DSO message, whose own length is at most "
             "65 535 octets with a header of twelve and a TLV header of four in front, so "
             "nothing reads or builds one",

        375: "Milliseconds != Infinity in Show, the text ToString gives a Keepalive TLV for "
             "the log. Nothing reads it back",

    },

    "DNS/DSO/DSOMessage.cs": {

        344: "measuredLength >= UInt16.MaxValue in WithPadding, for a message of exactly "
             "65 531 octets before its padding TLV. Neither side builds a DSO message that "
             "long: the largest is a PUSH, which RFC 8765 section 6.3.1 caps at 16 382",

        393: "TryParse's return false for a message shorter than its header. Every caller "
             "asks DSOMessage.IsDSO first, which reads the OPCODE from the fourth octet "
             "and calls anything shorter not DSO, so the branch is not reached",

        403: "TryParse's return false for an OPCODE other than 6, behind the same IsDSO "
             "that every caller asks first",

        520: "Message.Length >= UInt16.MaxValue in Checked, for a message of exactly "
             "65 535 octets, which 344's reason says nothing builds",

        539: "ResponseCode >= 0x0F refused as well as above it. RCODE 15 is unassigned, "
             "and nothing in Hermod builds a DSO message with it",

    },

    "DNS/DSO/DSOPushTLVs.cs": {

        365: "UseCompression: true when the name of a SUBSCRIBE or RECONFIRM is written. "
             "The Offsets passed in are empty and the name is the first thing written to "
             "its own stream, so there is nothing earlier to point to and the octets are "
             "the same",

        (397, "ge-to-greater", 1): "offset > 255, letting the root label sit at offset "
             "255: a name of 256 octets. DNSServiceName.TryParse refuses it after the "
             "loop, so TryReadName returns false either way - "
             "A_Subscribe_That_Cannot_Be_Read_Is_FORMERR(a name of 256 octets) passes "
             "on the mutant",

    },

}

DSO_WIRE_SUPERSEDED = {}


# ---------------------------------------------------------------- dso-server
#
# DNSStreamSession.cs, DNSPushSession.cs and DNSDelegatedDSOSession.cs in
# DNS/Server, with the Server project as judge, measured again at 258364b4
# (the sweep at 1cbbfbc2 is kept in results/dso-server-1cbbfbc2/). Pass 1
# asked DsoServerTests, DnsPushServerTests and DnsPushOverADelegateServerTests.
#
# 170 mutants, 26 not viable. 66 die in pass 1. Pass 2 asks the whole Server
# project about the 78 survivors and kills none: its one kill,
# DNSDelegatedDSOSession 210, was a Client test lost to the machine's load and
# is corrected to survived, the measured file beside it. Of the 78, 44 are
# host-only and one noise. The 33 real gaps were replayed against the classes
# that had grown since, DnsPushOverADelegateServerTests and
# DnsPushProxyAndLimitsTests (results/dso-server-replay.tsv): 7 fail, each
# planted again by hand and the failing test named in its row. 11 are
# equivalent, carried from 1cbbfbc2 where the line is the same; their reasons
# keep that revision's line numbers in parentheses. Two more were planted by
# hand on 281ff456, where DNSStreamSession 798 is line 813: the-type-any and
# the-end-that-is-told. Open are 13:
#
#   DNSDelegatedDSOSession  94, 95, 96   the Duplex's CanRead, CanSeek, CanWrite,
#                                        which no reader of the carried session
#                                        is known to ask - not yet shown
#   DNSDelegatedDSOSession  391, 430     current == Served, a session replaced
#                                        while its end is handled
#   DNSDelegatedDSOSession  467, 618     Closed and disposed flags, which only a
#                                        second close or a dispose racing it sees
#   DNSPushSession          343          Ended = true, which only a dispose
#                                        racing a zone change sees
#   DNSPushSession          397          the early queue, which fills only while
#                                        a write is blocked
#   DNSStreamSession        217          TCPReadTimeout > 0, an option no RFC
#                                        gives a meaning
#   DNSStreamSession        236          busy = true while a message is handled,
#                                        with no seam
#   DNSStreamSession        344          !Established || Busy, with no seam either
#   DNSStreamSession        936 (||)     the RetryDelaySent half of the guard

DSO_SERVER_KILLED = {

    # DNS Push over a delegate, server side (DnsPushOverADelegateServerTests): a message
    # that is no DSO request is not carried, a request without a TLV is the server's to
    # answer, a server that stops tells its carried sessions with a Retry Delay, and a
    # PUSH is tried as often as PushAttempts says.
    "the-carrier-on-the-server": {
        "DNS/Server/DNSDelegatedDSOSession.cs": {(210, 'logical-or-to-and', 0), (210, 'logical-or-to-and', 1), (210, 'logical-or-to-and', 2), (210, 'less-to-less-or-equal'), (386, 'true-to-false'), (531, 'less-to-less-or-equal')},
    },

    # The push proxy (DnsPushProxyAndLimitsTests, the parallel session's): a hundred
    # subscribers of a name upstream are one query per TTL, and all get its change.
    "the-proxy": {
        "DNS/Server/DNSStreamSession.cs": {(798, 'equality-to-inequality')},
    },

    # Type_ANY_Outside_The_Zone_Is_REFUSED_And_Not_Followed_Upstream: with the
    # mutant the proxy takes the SUBSCRIBE for every type of a name upstream.
    "the-type-any": {
        "DNS/Server/DNSStreamSession.cs": {(798, 'logical-or-to-and')},
    },

    # Every_Subscription_And_Its_End_Is_Told_With_The_Login_The_Name_And_The_Type:
    # a subscription that never counts as opened ends without a word.
    "the-end-that-is-told": {
        "DNS/Server/DNSPushSession.cs": {(291, 'true-to-false')},
    },

}

DSO_SERVER_EQUIVALENT = {

    "DNS/Server/DNSPushSession.cs": {

        (299, 'greater-to-ge'): "Zone.Records.Count >= 0, queueing the initial batch of a "
                                "name without records as well. The batch carries no "
                                "change, and PushMessages makes no PUSH of no change "
                                "(541)",

        (328, 'false-to-true'): "End's return false read as true for a MESSAGE ID that is "
                                "no subscription. Its one caller, the session's "
                                "UNSUBSCRIBE, then recounts its long-lived operations, "
                                "which an UNSUBSCRIBE of nothing did not change",

        (432, 'true-to-false'): "signalled = false, so every Enqueue releases the writer "
                                "instead of the first since it last ran. The writer "
                                "drains the whole queue at each wake, and the extra wakes "
                                "find it empty",

        (494, 'true-to-false'): "A removal remembered as (false, identity), the key of an "
                                "addition. It only differs when one revision both removes "
                                "and adds the same identity, and the zone never reports "
                                "that: DNSZoneRecordIdentity leaves the TTL out, and a "
                                "changed TTL comes as an addition alone",

        (498, 'false-to-true'): "An addition remembered as (true, identity), the key of a "
                                "removal: 449 the other way round",

        (674, 'true-to-false'): "ended = false in DisposeAsync. Every subscription is "
                                "ended right after, and the writer's sends were cancelled "
                                "with the session before, so what a zone change could "
                                "still queue in between is never written",

    },

    "DNS/Server/DNSStreamSession.cs": {

        (358, 'less-to-less-or-equal'): "at <= deadline.At, the keepalive deadline taken "
                                        "on a tie with the inactivity one. Same instant, "
                                        "same abort; only the reason in the log differs",

        (423, 'less-to-less-or-equal'): "Environment.TickCount64 <= deadline.At: the "
                                        "abort comes one tick later",

        (734, 'logical-or-to-and'): "push is null && pushSource is null. The constructor "
                                    "sets push exactly when pushSource is not null, so "
                                    "the two are null together or not at all",

        (769, 'equality-to-inequality'): "subscribe.Class != ANY ? IN : Class, the class "
                                         "of the zone lookup a SUBSCRIBE makes: IN for "
                                         "every class but ANY, and ANY for ANY. The store "
                                         "reads the class only where it picks the "
                                         "records, Found against NoData "
                                         "(InMemoryDNSZone.SelectByType), and the handler "
                                         "reads nothing of the answer but "
                                         "NotAuthoritative and Referral, which come from "
                                         "the zones and the delegations alone",

        (936, 'logical-or-to-and', 0): "!IsEstablished && RetryDelaySent || Ended, which "
                                       "for an established session drops only the "
                                       "RetryDelaySent guard. SendRetryDelayAsync has one "
                                       "caller, EndDSOSessionsAsync, which passes the "
                                       "established sessions once each when the server "
                                       "stops",

    },

}

DSO_SERVER_SUPERSEDED = {}


# ---------------------------------------------------------------- push-proxy
#
# DNSPushProxy.cs and DNSPushClients.cs in DNS/Server, with the Server project
# as judge, measured at a69263c9. Pass 1 asked DnsPushProxyAndLimitsTests, with
# the five cases written for the slice before it ran.
#
# 41 mutants, 11 not viable. 15 die in pass 1. Pass 2 asks the whole Server
# project about the 15 survivors and kills none. Ten are host-only. Three of the
# five real gaps are killed by two cases written for them, each planted by hand
# on 281ff456, whose DNSPushProxy.cs is a69263c9's: 3 of 3 runs fail with the
# mutant and 3 of 3 pass without. Two are equivalent. Open is none.

PUSH_PROXY_KILLED = {

    # A_Station_That_Comes_While_The_Last_Watch_Is_Ending_Is_Pushed_The_Records:
    # the end of one watch takes the entry of the next one with it, and the third
    # watch collides with the second.
    "the-watch-that-is-ending": {
        "DNS/Server/DNSPushProxy.cs": {(661, 'logical-and-to-or'), (661, 'equality-to-inequality')},
    },

    # A_Linger_Set_To_Zero_Ends_No_Later_Watch_When_The_Old_One_Is_Over: a watch
    # ended at once is ended again when its old linger is over, and takes the entry
    # of the watch that followed it.
    "the-linger-that-changed": {
        "DNS/Server/DNSPushProxy.cs": {(622, 'logical-and-to-or')},
    },

}

PUSH_PROXY_EQUIVALENT = {

    "DNS/Server/DNSPushClients.cs": {

        (175, 'le-to-less'): "The last subscription of a login leaves a count of 0 in the "
                             "table instead of no entry. TryReserve and CountOf read a "
                             "missing entry as 0, so both answer the same.",

    },

    "DNS/Server/DNSPushProxy.cs": {

        (557, 'greater-to-ge'): "A linger of zero goes through LingerAsync, whose "
                                "Task.Delay(TimeSpan.Zero) is complete when it returns, and "
                                "ends the watch by the same End, a task later.",

    },

}

PUSH_PROXY_SUPERSEDED = {}


# ---------------------------------------------------------------- forwarding
#
# ForwardingDNSRequestHandler.cs and DNSBatchResponder.cs in DNS/Server, with
# the Server project as judge, measured a second time at e5a50491, after 36
# cases and the fix of finding 125. The first measurement, at b63844fa, asked
# one class and left 34 of 69 viable mutants alive; it is kept in
# results/forwarding-b63844fa/.
#
# 81 mutants, 13 not viable. 61 die in pass 1. Pass 2 asks the whole Server
# project about the seven survivors and kills none. Four are host-only, two of
# the three real gaps are equivalent, and one is open:
#
#   ForwardingDNSRequestHandler 254   MaxAliases, the rounds an alias is followed
#                                     for: 16 or 15 is a number Hermod chose, and
#                                     RFC 1034 names none. That a chain of twenty
#                                     is followed and a circle of twenty ends is
#                                     pinned

FORWARDING_KILLED = {}

FORWARDING_EQUIVALENT = {

    "DNS/Server/ForwardingDNSRequestHandler.cs": {

        (379, "equality-to-inequality", 1): "OpenAlias's `record.Type == Question.QueryType && "
             "record.DomainName == name`, with != for the name. It is asked only about the "
             "local handler's answer, where a record of the type asked for stands at the end "
             "of the aliases. A name with the record itself gives null from the lack of an "
             "alias instead, an alias with the record at its end gives it a name earlier, and "
             "an alias that leads out of the zone has no such record at any name - but for its "
             "own RRSIG, where that is asked for, and then it is null both ways. Only a local "
             "handler that adds a record nobody asked for would tell the two apart",

        438: "soa.Minimum < soa.TimeToLive ? Minimum : TimeToLive, with <=: where the two are "
             "equal, either one is the same number",

    },

}

FORWARDING_SUPERSEDED = {}


# ---------------------------------------------------------------- ssh-client
#
# DNSSSHClient.cs in DNS/Client, with the Client project as judge, measured at
# b63844fa. The file is the same at 4cd6bd84. Pass 1 asked the twelve classes
# that build such a client, with the nine cases written for the slice (the
# tracker of finding 126 left out, which was red there).
#
# 109 mutants, 20 not viable. 34 die in pass 1. Pass 2 asks the whole Client
# project about the other 55 and kills one, by a stack overflow: 639 sends a
# query for one type through OneQuestionPerQuery, which asks it again, as
# DNSTCPClient 287 does. It recorded three more kills, each "1 of 577": 615, a
# #region name, 1221, a ConfigureAwait, and 1328. Planted again they pass, 1328
# four times, and are corrected to survived, the measured file beside them. Of
# the 54 survivors 31 are host-only and two are #region names.
# Of the 21 real gaps two are killed by tests written for them, 16 are
# equivalent, and three are open:
#
#   DNSSSHClient 1149 (&& x2)   StreamOf for the channel in the field's place when
#                               the field is empty. A query comes to it so only
#                               between its write and its first look at the
#                               pipeline, while another query closes the channel
#   DNSSSHClient 1328           an idle session kept because something began on
#                               it, between its timer and the stream lock

SSH_CLIENT_KILLED = {

    # A_Connection_That_Takes_No_More_Sessions_Is_Asked_For_A_Channel_Once: the
    # connection lasts, and the client asks it for the channel it was refused a
    # second time.
    "a-connection-that-lasts-is-asked-once": {
        "DNS/Client/DNSSSHClient.cs": {(959, "logical-and-to-or")},
    },

    # A_Reconfirm_Whose_Session_Ended_While_It_Waited_Is_Not_Sent_And_Not_Said_To_Be:
    # nothing was written, and the caller is told that it was.
    "nothing-written-is-not-sent": {
        "DNS/Client/DNSSSHClient.cs": {(1274, "false-to-true")},
    },

}

SSH_CLIENT_EQUIVALENT = {

    "DNS/Client/DNSSSHClient.cs": {

        (97, "greater-to-ge"): "`read == 0 && Buffer.Length > 0`, with >=: a read into no room "
             "would count as the end. ReadUInt16BEAsync asks for two octets or one, and the "
             "pipeline's loop for a body runs only while octets are missing, so nobody reads "
             "into no room",

        98:  "`ended = true`, the note that the end was read, for whoever reads on. Nobody "
             "does: at a read of 0 ReadUInt16BEAsync throws and the body's loop returns, and "
             "both close the channel and end its queries before the turn to read is passed on. "
             "The next StreamOf for that channel is null",

        126: "CanRead => true. The pipeline and the client call ReadAsync and WriteAsync, and "
             "nothing asks the stream what it can",
        127: "CanWrite => true - see 126",
        128: "CanSeek => false - see 126",

        601: "ForceUpdate = false, a parameter default nothing reads - see DNSTLSClient 436",
        621: "ForceUpdate = false - see DNSTLSClient 436",

        661: "`carriesEDNSKeepalive && dso.SuppressesEDNSKeepalive(...)`, with ||. Without the "
             "option there is nothing to leave out, and the array without it is the same "
             "array. With it the guess is only the first one: under the stream lock it is "
             "compared with what the channel asks for, and the query prepared again where they "
             "differ, before a single octet is written",

        680: "options.Length > 0 ? options : null, with >=: the empty array goes where null "
             "went - see DNSTLSClient 497",

        1059: "the `false` handed to Serialize as UseCompression - see DNSTLSClient 815",

        1263: "`current is null || current.Number != ...`, with &&: a DSO message for a channel "
              "that is gone throws a NullReferenceException where the original returns null. "
              "The four callers that open no channel take both the same way: the Keepalive and "
              "the response catch everything, SendUnidirectionalAsync catches it and says not "
              "sent, and RequestAsync hands it to DNSPushClient, whose catch fails the attempt "
              "with the same arguments as null does. What differs is a line in the log",

        1264: "`current.Number != Volatile.Read(ref connection) || current.Channel.Closed...`, "
              "with &&. The number is the counter's whenever the field holds a channel, because "
              "the field is emptied before the counter moves. So the mutant writes to a channel "
              "that is closed, SendDataAsync throws the SshChannelClosedException the channel "
              "keeps from before Closed completes, ChannelStream makes an IOException of it, "
              "and the catch below returns the same null. A session made for that message is "
              "discarded by EstablishAsync, with the ConnectionFailed that null gives too",
        1265: "`current.Channel.Closed.IsCompleted || current.Ssh.Closed.IsCompleted`, with "
              "&&: a write to a channel that is over with or without its connection - see 1264",

        1324: "`current is null || current.Number != Connection`, with &&, in the close of a "
              "channel that is gone already. An empty field throws, and after a Retry Delay the "
              "caller's catch aborts the same channel, which is gone. For an idle session the "
              "caller's catch reads it as not closed and arms the timer again, 1325's case. "
              "With another channel in the field StillWanted decides, and CloseConnectionOf "
              "leaves that channel alone",
        1325: "`return true` for a channel that is gone already. After a Retry Delay the caller "
              "aborts instead, and there is nothing to abort. For an idle session the timer is "
              "armed again instead of the session being ended there; the session's own reader "
              "finds no stream for its channel and ends it by the same Stop",
        1332: "`return true` after the close. After a Retry Delay the caller aborts what is "
              "closed. For an idle session StillWanted has taken the session out of its field "
              "already, and what is left out is Stop: it answers the requests that wait, and an "
              "idle session has none; it disposes of a timer whose next tick finds another "
              "session or none; and it raises SessionEnded, whose only listener, DNSPushClient, "
              "looks for the subscriptions on that session, and an idle one has none",

    },

}

SSH_CLIENT_SUPERSEDED = {}


# ---------------------------------------------------------------- delegated-client
#
# DNSDelegatedClient.cs, the client that asks a name server through another
# protocol, in batches. Measured once, at 4cd6bd84.

DELEGATED_CLIENT_KILLED = {}

DELEGATED_CLIENT_EQUIVALENT = {

    "DNS/Client/DNSDelegatedClient.cs": {

        263: "ForceUpdate = false, a parameter default nothing reads - see DNSTLSClient 436",
        283: "ForceUpdate = false - see DNSTLSClient 436",

        308: "EDNSOptions.Count > 0 ? EDNSOptions : null, with >=: the empty list goes where "
             "null went - see DNSTLSClient 497",

        386: "`BatchDelay > TimeSpan.Zero`, with >=: a delay of zero is waited for, and "
             "Task.Delay of zero is over before it is awaited. Where the client was closed "
             "meanwhile it is cancelled instead, the catch below takes it, and what waits "
             "fails as it does when the loop is not entered",

        425: "`e is OperationCanceledException || disposed`, with &&: which of two catches "
             "takes the exception, and the code behind both is the same. The first is silent "
             "and the second writes an error to the log",

        462: "`timeout < TimeSpan.FromSeconds(1)`, with <=: a timeout of one second is set to "
             "one second",

        583: "the `false` handed to Serialize as UseCompression - see DNSTLSClient 815",

    },

}

DELEGATED_CLIENT_SUPERSEDED = {}


# ---------------------------------------------------------------- serve-stale
#
# DNSStaleRRsets.cs, what the client keeps for serving stale, and the lines of
# DNSClient.cs that refresh it and ask it. Measured once, at b25cdb3c (as e7834284,
# before it was rebased: the DNS sources are the same).

SERVE_STALE_KILLED = {

    # The cases written after pass 1, asked in a replay: a mutant fails at least one of
    # them, and the replay's baseline passes them all. The two at DNSClient 1675 and
    # DNSStaleRRsets 355 came last, with the client that uses no cache.
    "the-second-look": {
        "DNS/Client/Cache/DNSStaleRRsets.cs": {(121, 'greater-to-ge'), (248, 'logical-or-to-and'), (248, 'equality-to-inequality'), (252, 'true-to-false'), (278, 'false-to-true'), (290, 'equality-to-inequality'), (348, 'inequality-to-equality'), (355, 'le-to-less'), (398, 'equality-to-inequality'), (414, 'equality-to-inequality'), (475, 'false-to-true'), (508, 'equality-to-inequality'), (524, 'false-to-true'), (535, 'equality-to-inequality'), (535, 'true-to-false')},
        "DNS/Client/DNSClient.cs": {(1425, 'false-to-true'), (1675, 'greater-to-ge')},
    },

}

SERVE_STALE_EQUIVALENT = {

    "DNS/Client/Cache/DNSStaleRRsets.cs": {

        284: "a CNAME's target that is no name: it was read off the wire as one, and a name "
             "written out by Hermod reads back",

        (434, 'less-to-less-or-equal'): "`Expired + MaxStale < Now`, with <=: one tick",

        459: "`Expired + MaxStale >= Now`, with >: one tick",

        (481, 'less-to-less-or-equal'): "`dot < Length - 1`, with <=: what is above the last "
                                        "dot is the empty text, which TryParse refuses",

        (481, 'ge-to-greater'): "`dot >= 0`, with >: a name begins with a dot only where it is "
                                "the root, and there the other operand is false",

        486: "`Redirected && Target is not null`, with ||: TrySubstitute gives a target exactly "
             "when it says Redirected",

        532: "the `false` handed on as IsTimeout: AsStale, which every answer goes through on "
             "its way out, sets it to false itself",

    },

    "DNS/Client/DNSClient.cs": {

        1691: "`!IsValid || IsTimeout`, with &&: every response the clients make up for want of "
              "one is a SERVFAIL as well, and the operand after these asks for that",

    },

}

SERVE_STALE_SUPERSEDED = {}


# ---------------------------------------------------------------- dso-client
#
# DNSStreamDSO.cs, DSOEstablishment.cs, DNSPushClient.cs, DNSPushDiscovery.cs,
# DNSPushWatcher.cs, DNSDelegatedDSO.cs and DNSSubscribeHold.cs in DNS/Client,
# with the Client project as judge, measured again at 258364b4 (the sweep at
# 1cbbfbc2 is kept in results/dso-client-1cbbfbc2/). Pass 1 asked DsoClientTests,
# DnsPushClientTests, DnsPushDiscoveryTests, DnsPushOverADelegateClientTests and
# DnsPushAtTheNameServersTests. Pass 2 asked the whole Client project about every
# survivor, and the Server and SecureTransports projects about DNSStreamDSO and
# DSOEstablishment.
#
# 620 mutants, 105 not viable. 283 die in pass 1, and two never finish there.
# Pass 2 recorded ten kills, each "1 of 538". Planted again by hand, nine pass
# the whole Client project and are corrected to survived, the measured file
# beside them; DNSPushClient 857 fails
# A_Session_Lost_During_A_Retry_Doubles_The_Backoff with its class 3 of 3 times
# and is killed. Of the 231 left, 89 are host-only, six noise and two
# timed out, DNSPushWatcher 931 and 1120, which hang the
# test host when planted by hand too. The 134 real gaps were replayed against the classes
# that had grown since (results/dso-client-replay.tsv), each file with its own:
# 25 failed. Planted again by hand, 20 fail one named test each, and five pass:
# each had run with DnsPushAtTheNameServersTests, whose two Retry Delay cases
# flaked then (#141), and is corrected to survived. 59 are equivalent, 48 of
# them carried from 1cbbfbc2 where the line is the same; their reasons keep that
# revision's line numbers in parentheses. Open were 56. Since then the cases of
# the carrier's ends (DnsPushOverADelegateClientTests) kill six of them, each
# planted by hand and failing one named test, and two of the eight DNSDelegatedDSO
# candidates turned out equivalent. DNSPushWatcher 1034 is killed by the two cases
# of the push port, once Hermod 281ff456 asks the push port by holds of its own.
# Open are 47:
#
#   DNSStreamDSO   508, 715       a write that throws after its message was built
#   DNSStreamDSO   595, 601, 702, 708, 1491, 1698, 1704, 1816, 1822
#                                 a session whose connection was replaced, or a
#                                 cancel, between the callback and the write
#   DNSStreamDSO   1760, 1765 (||), 1766, 1799
#                                 CloseIdle against activity in the same instant
#   DNSStreamDSO   1723           LastMessage restored after a write that did not
#                                 go out, on a session that is dead either way
#   DNSStreamDSO   533 (&&)       a joiner that wakes after its session ended
#   DNSStreamDSO   740 (||)       EndLongLived with no session, or another one
#   DNSPushClient  662, 790, 1071 the attempt's windows, races all
#   DNSPushDiscovery 144, 145     a SOA query that times out or is stale ends the
#                                 zone search: Hermod's documented choice, which
#                                 RFC 8765 section 6.1 does not decide
#   DNSDelegatedDSO 460, 487, 488 an end between the waiter's result and the lock
#   DNSDelegatedDSO 566, 625, 755 what is dropped or ended on dispose
#   DNSDelegatedDSO 719 (|| x2)   MESSAGE IDs, which differ only once 65,535 have
#                                 wrapped onto one still in use
#   DNSPushWatcher 1073 (==), 1526, 1531, 1534, 1558 (&&, ==), 1559, 1562, 1570,
#                  1574, 1575     DANE for a discovered push server
#   DNSPushWatcher 1149, 1265     catch filters: a cancellation not of the
#                                 watch's own token
#   DNSPushWatcher 1158           a SUBSCRIBE that throws, told as taken
#   DNSPushWatcher 1963, 1966     the AA and RA bits of the answer made from
#                                 pushed records, which no RFC sets

DSO_CLIENT_KILLED = {

    # DNS Push at the client's own name servers (DnsPushAtTheNameServersTests, #139 and #140):
    # a refused name subscribed again after its Retry Delay, a name server no longer to
    # take subscriptions let go of, SubscribeOnlyAt, the push port dialled where the
    # connection for queries takes no DSO, a later name server not asked, a subscription
    # turned down when it comes again moved on, a PUSH that empties the watch, and what
    # was polled is no push answer before the first PUSH.
    "the-name-servers": {
        "DNS/Client/DNSPushWatcher.cs": {(864, 'false-to-true'), (870, 'logical-or-to-and'), (896, 'logical-and-to-or'), (1002, 'false-to-true'), (1007, 'logical-and-to-or'), (1022, 'true-to-false'), (1047, 'true-to-false'), (1055, 'logical-or-to-and'), (1177, 'true-to-false'), (1827, 'equality-to-inequality'), (1829, 'inequality-to-equality'), (1937, 'logical-or-to-and')},
    },

    # DNS Push over a delegate, client side (DnsPushOverADelegateClientTests, #140): an
    # unreadable message, and a unidirectional message with an unrecognized Primary TLV,
    # handed in through the carrier end the session, and the server is told of the
    # subscriptions it had accepted (RFC 8490 sections 5.3.1 and 5.4.5).
    "the-carrier-on-the-client": {
        "DNS/Client/DNSDelegatedDSO.cs": {(311, 'true-to-false'), (312, 'false-to-true'), (358, 'true-to-false'), (359, 'false-to-true'), (463, 'logical-and-to-or')},
    },

    # The carrier's ends (DnsPushOverADelegateClientTests): without its connection the
    # carried session is neither connected nor established, sends no SUBSCRIBE however
    # often the backoff passes, and takes a PushDNS for the session that is gone as no
    # fatal error (275, 300, 542, Without_The_Connection_Nothing_Goes_Out_However_Often_
    # The_Backoff_Passes); a SUBSCRIBE queued behind the outstanding batch does not go out
    # once the connection is gone, and its subscription does not wait for it (548, 549,
    # A_Request_Queued_Behind_A_Batch_Does_Not_Go_Out_Once_The_Connection_Is_Gone); a
    # carrier that knows no SubscribeDNS answers the SUBSCRIBE DSOTYPENI (654,
    # A_Carrier_That_Knows_No_SubscribeDNS_Is_A_Server_Without_DSO).
    "the-carriers-ends": {
        "DNS/Client/DNSDelegatedDSO.cs": {(275, 'false-to-true'), (300, 'true-to-false'), (542, 'false-to-true'), (548, 'equality-to-inequality'), (549, 'equality-to-inequality'), (654, 'inequality-to-equality')},
    },

    # The push port's own holds (DnsPushAtTheNameServersTests): a Retry Delay that ends
    # the session there, and a SERVFAIL with one, hold the push port, and the SUBSCRIBE
    # comes again there when the delay is over (A_Retry_Delay_On_The_Push_Port_Is_Waited_
    # Out_There and A_Push_Port_That_Turns_The_Subscription_Down_Is_Asked_Again_After_Its_
    # Retry_Delay, measured on Hermod 281ff456; 258364b4 reached the guard by no case).
    "the-push-ports-holds": {
        "DNS/Client/DNSPushWatcher.cs": {(1034, 'logical-and-to-or')},
    },

    # The inactivity timer of a client's DSO session (DsoClientTests, #140): it runs from
    # the answer, not from the query, and a PUSH after the UNSUBSCRIBE resets it
    # (RFC 8490 sections 6.2 and 6.4.1).
    "what-keeps-a-session-active": {
        "DNS/Client/DNSStreamDSO.cs": {(882, 'true-to-false'), (1123, 'true-to-false')},
    },

}

DSO_CLIENT_EQUIVALENT = {

    "DNS/Client/DNSDelegatedDSO.cs": {

        (450, 'true-to-false'): "Unsubscribe: false at a response timeout: the timeout "
                                "starts only once the batch is sent, and the pump "
                                "completes that batch's waiters in the same turn, so it "
                                "fires only if the pump stalls between the two - a race "
                                "without a seam. A carrier that never returns leaves the "
                                "batch unsent, and its own timeout (OCPP's CALL) is the "
                                "one that applies",

        (674, 'inequality-to-equality'): "The requests of a batch that failed are not taken "
                                         "out of the waiting list here: each sees its "
                                         "Sent false first, takes itself out and returns "
                                         "no response, so nothing waits either way",

        (277, 'false-to-true'): "End(null, Unsubscribe: true) at Disconnected: connected "
                                "is set false first, and End sends its UNSUBSCRIBEs only "
                                "while connected, so nothing goes out either way",

        (384, 'greater-to-ge'): "retryNotBefore >= now, DNSStreamDSO.cs:422's tick for "
                                "the carried session",

        (387, 'greater-to-ge'): "notSupportedUntil >= now, DNSStreamDSO.cs:425's tick for "
                                "the carried session",

        (731, 'greater-to-ge'): "tick >= TickCount64: a delay that ends on this very tick "
                                "is still running for it",

    },

    "DNS/Client/DNSPushClient.cs": {

        (543, 'true-to-false'): "SingleReader = false: the dispatcher is the channel's "
                                "only reader, and the flag is a hint for its "
                                "implementation",

        (891, 'greater-to-ge'): "A server's delay >= the backoff: on a tie the wait is "
                                "the same",

        (896, 'greater-to-ge'): "notBefore - now >= wait: on a tie the same value is "
                                "assigned",

        (913, 'greater-to-ge'): "A >= B in Later: on a tie the same instant",

        (1006, 'logical-or-to-and'): "It lets through only subscriptions that are "
                                     "Subscribing with no connection yet: attempts "
                                     "waiting on a session still being established, which "
                                     "get the same wait from their own failed "
                                     "establishment - the not-supported mark was set "
                                     "before Stop",

        (1150, 'greater-to-ge', 0): "Added.Count >= 0: a subscription is in the change "
                                    "list only after a change was added to one of its two "
                                    "lists, so the guard is true either way",

        (1150, 'greater-to-ge', 1): "Removed.Count >= 0, for the same reason",

        (1195, 'less-to-less-or-equal'): "Wire.Length <= 16: a PUSH of sixteen octets has "
                                         "a TLV of length 0, which is refused as a PUSH "
                                         "without any change in the original as well",

        (1198, 'false-to-true'): "return true for a message shorter than its header and "
                                 "TLV header. DSOMessage.TryParse has refused that "
                                 "already: only a parsed PUSH comes here",

        (1214, 'false-to-true'): "return true for a TLV that runs past the message, which "
                                 "TryParse refuses before",

        (1223, 'false-to-true'): "The MemoryStream's publiclyVisible and writable flags. "
                                 "No reader on this path asks for its buffer or writes to "
                                 "it",

        (1223, 'true-to-false'): "The MemoryStream's publiclyVisible and writable flags. "
                                 "No reader on this path asks for its buffer or writes to "
                                 "it",

        (1303, 'false-to-true'): "The flags of 1184 on the second MemoryStream",

        (1303, 'true-to-false'): "The flags of 1184 on the second MemoryStream",

        (1361, 'le-to-less'): "expires < now instead of <=: a record whose TTL ends on "
                              "this tick goes at the maintainer's next pass, a tick "
                              "later, with the same report",

        (1367, 'less-to-less-or-equal'): "On a tie the same tick is chosen",

        (1411, 'less-to-less-or-equal'): "On a tie the same tick is chosen",

        (1417, 'le-to-less'): "A retry due on this very tick is taken at the next pass, a "
                              "tick later",

        (1424, 'less-to-less-or-equal'): "On a tie the same tick is chosen",

        (1468, 'greater-to-ge'): "retryAtTick >= now: the subscription that is due on "
                                 "this very tick is set to now either way",

        (1468, 'logical-and-to-or'): "retryAtTick counts only while Waiting, and Wait() "
                                     "sets it afresh each time, so a subscription in "
                                     "another state has none left to compare",

    },

    "DNS/Client/DNSPushDiscovery.cs": {

        (245, 'less-to-less-or-equal'): "index <= left.Count in the weighted pick of RFC "
                                        "2782: pick is never more than the total, and "
                                        "running reaches the total at the last record, so "
                                        "the loop breaks before index reaches the count",

    },

    "DNS/Client/DNSPushWatcher.cs": {

        (435, 'le-to-less'): "A record that expires on the very tick of the poll",

        (896, 'greater-to-ge'): "due >= 0: one tick",

        (1034, 'less-to-less-or-equal'): "TickCount64 <= pushNotBefore: the push port "
                                         "held back for the millisecond its delay ends on",

        (1073, 'greater-to-ge'): "SecureSRV asked for with no servers at all: it finds "
                                 "none to vouch for, and none are tried either way",

        (1085, 'less-to-less-or-equal'): "TickCount64 <= notBefore: a discovered push "
                                         "server held back for the millisecond its delay "
                                         "ends on",

        (1294, 'less-to-less-or-equal'): "At equality both sides give MaximumPollInterval",

        (1842, 'less-to-less-or-equal'): "Zero either way",

    },

    "DNS/Client/DNSStreamDSO.cs": {

        (422, 'greater-to-ge'): "retryNotBefore >= now: a Retry Delay that ends on this "
                                "very tick still bars the session for that one tick",

        (425, 'greater-to-ge'): "notSupportedUntil >= now, 416's tick for the "
                                "not-supported mark",

        (614, 'true-to-false'): "Touch(Activity: false) after a request was written. The "
                                "request is pending until its response, which keeps the "
                                "session busy and touches it with activity; LastMessage "
                                "is set either way",

        (651, 'equality-to-inequality'): "No Reschedule in Withdraw. Withdraw follows a "
                                         "write that failed, which it does only when the "
                                         "connection is gone, and its reader then ends "
                                         "the session",

        (740, 'logical-or-to-and', 1): "session.Connection != Connection && LongLived == "
                                       "0: it differs only for a call on the session's "
                                       "own connection with LongLived at zero, and "
                                       "EndLongLived is called only after a SUBSCRIBE "
                                       "that was counted",

        (769, 'greater-to-ge'): "retryNotBefore >= TickCount64 in Bars, 416's tick once "
                                "more",

        (810, 'true-to-false'): "Touch(Activity: false) when a query is sent. The query "
                                "keeps the session busy until its answer, which touches "
                                "it with activity, or until it gives up; and the check "
                                "timer, armed from the send, finds the close due at the "
                                "same firing either way",

        (890, 'true-to-false'): "return false after a DSO message was handled, offering "
                                "it to the queries as well. The only DSO messages whose "
                                "MESSAGE ID a query could have are a server's requests, "
                                "QR=0, and no query accepts a message with QR=0",

        (957, 'logical-and-to-or'): "MessageId == EstablishingId || State == "
                                    "Establishing. While the session is Establishing the "
                                    "establishing Keepalive is the only request pending, "
                                    "and once it is Established that ID is no longer "
                                    "pending",

        (1222, 'false-to-true'): "Acceptable's return false read as true after Fatal. "
                                 "Fatal has ended the session, and Apply and "
                                 "HandleResponse stop at session != Session",

        (1388, 'greater-to-ge'): "delay >= NotSupportedPeriod: on a tie both choices are "
                                 "the same period",

        (1459, 'true-to-false'): "Ended = false, so a second Stop would raise "
                                 "SessionEnded again. Every path into Stop sets session "
                                 "to null first under the lock, so Stop runs once per "
                                 "session",

        (1514, 'true-to-false'): "ended = false before the read loop, so a reader that "
                                 "throws does not end the session. ReadWhileAsync throws "
                                 "only when the lifetime is cancelled, in Dispose, which "
                                 "ends the session itself",

        (1565, 'less-to-less-or-equal'): "now <= EstablishDeadline: NoResponse one tick "
                                         "later",

        (1583, 'greater-to-ge'): "At >= now: a due action waits one more tick",

        (1583, 'logical-or-to-and'): "At > now && Action == Check, which acts on any "
                                     "action that is not yet due. Every Arm is computed "
                                     "from Next() at the time, and the timer does not "
                                     "fire before its due time, so an action reaches "
                                     "OnTimer only once it is due",

        (1675, 'logical-or-to-and'): "session != Session && State != Established in "
                                     "SendKeepaliveAsync. A timer of a session that is no "
                                     "longer current goes on to the write, whose callback "
                                     "returns null for it",

        (1726, 'equality-to-inequality'): "No rearm after a Keepalive that could not be "
                                          "written. The write fails only when the "
                                          "connection is gone, and its reader ends the "
                                          "session",

        (1765, 'greater-to-ge'): "At >= now in the close's predicate: one tick",

        (1780, 'false-to-true'): "closed = true when CloseGracefullyOf throws. It throws "
                                 "only after the client is disposed, when the stream lock "
                                 "is",

        (1787, 'equality-to-inequality'): "session != Session after a close. The "
                                          "predicate has set session to null already, so "
                                          "both read nothing",

        (1868, 'less-to-less-or-equal'): "at <= next.At: on a tie the keepalive is chosen "
                                         "over the close or the check due at the same "
                                         "instant. A close that is due rearms the timer "
                                         "and is taken at the next firing, a check finds "
                                         "the same keepalive due",

        (2000, 'greater-to-ge'): "left >= 0 in ToDateTime: on the tick the mark ends it "
                                 "reports that tick instead of none",

        (2022, 'true-to-false'): "disposed = false in Dispose. DNSTCPClient keeps its own "
                                 "disposed flag and checks it before every call into its "
                                 "DSO half",

    },

    "DNS/Client/DNSSubscribeHold.cs": {

        (61, 'greater-to-ge'): "left >= 0: a hold that ends on this very tick still holds "
                               "for that one millisecond, the tie DNSStreamDSO.cs:422 has "
                               "for the Retry Delay",

        (90, 'greater-to-ge'): "tick >= until: a second refusal whose delay ends on the "
                               "same tick replaces the first one's RCODE. Both end then, "
                               "and the RCODE that holds is one of the two that did",

    },

}

DSO_CLIENT_SUPERSEDED = {}


# ---------------------------------------------------------------------------
# The lines changed since each file's last sweep, measured at b25cdb3c: the
# blocks "tsig-changes", "dnssec-changes", "records-changes", "server-changes" and
# "client-changes", one per judge. The killed ones were planted again by hand, each
# with the tests written after pass 2, and fail the one meant for them.
# ---------------------------------------------------------------------------

TSIG_CHANGES_KILLED = {}

TSIG_CHANGES_EQUIVALENT = {

    "DNS/TSIG/TSIGSigner.cs": {

        (196, 'logical-or-to-and'): "!TryStripTSIG(...) && tsig is null. TryStripTSIG "
                                    "sets both of its results exactly when it returns "
                                    "true, so the three operands are never different",

        (197, 'logical-or-to-and'): "tsig is null && unsigned is null: as line 196, one "
                                    "is null exactly when the other is",

        (223, 'greater-to-ge'): "now >= TimeSigned: only the case of equal times "
                                "changes sides, and there the difference is zero "
                                "either way",

    },

}

TSIG_CHANGES_SUPERSEDED = {}


DNSSEC_CHANGES_KILLED = {

    "round 1": {
        "DNS/DNSSEC/DNSSECCanonical.cs": [(241, 'greater-to-ge', 1)],
    },

}

DNSSEC_CHANGES_EQUIVALENT = {}

DNSSEC_CHANGES_SUPERSEDED = {}


UNCOMPRESSED = ("true for UseCompression, with null for the offsets. DomainName.Serialize "
                "begins an empty table then, so the only name that could be pointed at is "
                "the one being written: nothing is compressed")

RECORDS_CHANGES_KILLED = {

    "round 1": {
        "DNS/Helpers/DNSTools.cs": [753],
    },

}

RECORDS_CHANGES_EQUIVALENT = {

    "DNS/Helpers/DNSTools.cs": {

        (744, 'greater-to-ge'): "index + length >= RData.Length: a label that ends where "
                                "the RDATA does is refused at once, instead of in the "
                                "next turn of the loop for want of a root label",

        (765, 'false-to-true'): "The catch behind DomainName.FromWire. The walk above has "
                                "refused every name the reader could throw at: pointers, "
                                "reserved label types, labels that run past the end, names "
                                "over 255 octets",

    },

    "DNS/ResourceRecords/HIP.cs": {

        (212, 'less-to-less-or-equal'): "Length <= 4: four octets are the fixed header "
                                        "alone. Its HIT and its key have to have an octet "
                                        "each at least, so such RDATA is refused by the "
                                        "comparison of line 223 anyway",

        (299, 'greater-to-ge'): "A key of 65535 octets. With four octets of header and "
                                "one of HIT it exceeds RDLENGTH, and the check of the "
                                "whole RDATA refuses it",

        (347, 'false-to-true'): UNCOMPRESSED,
        (404, 'false-to-true'): UNCOMPRESSED,

    },

    "DNS/ResourceRecords/KX.cs": {
        (293, 'false-to-true'): UNCOMPRESSED,
    },

    "DNS/ResourceRecords/LP.cs": {
        (263, 'false-to-true'): UNCOMPRESSED,
    },

}

RECORDS_CHANGES_SUPERSEDED = {}


SERVER_CHANGES_KILLED = {

    "round 1": {
        "DNS/Server/DNSServer.cs": [1274, 1275, 1319, 1375, 1376, 1416, 1466, 1481, 1548],
        "DNS/Server/DNSMessagePipeline.cs": [680, 701],
        "DNS/Server/DNSOverHTTPSResource.cs": [374],
    },

}

SERVER_CHANGES_EQUIVALENT = {

    "DNS/Server/DNSMessagePipeline.cs": {

        (322, 'logical-and-to-or'): "TSIGKey is not null || priorMAC is not null. A prior "
                                    "MAC exists only under a key, and under a key the "
                                    "first message of the answer was signed a few lines "
                                    "above, so it has one",

        (326, 'less-to-less-or-equal'): "now <= lastTimeSigned: where they are equal, "
                                        "both arms are the same number",

    },

    "DNS/Server/DNSServer.cs": {

        (849, 'false-to-true'): "DualMode = true on the IPv6 listener beside an IPv4 one "
                                "on the same port. The IPv4 listener gets the IPv4 "
                                "connections, so nothing reaches the IPv6 one that did "
                                "not before; the comment there says so. The UDP twin is "
                                "the same",

        (1000, 'true-to-false'): "ownsSocket: false. The using around it disposes of the "
                                 "socket at the same place",

        (1317, 'true-to-false'): "EndOnProtocolError for a carried session. "
                                 "DNSDelegatedDSOSession refuses what is no DSO message "
                                 "before it frames it, so no length below twelve is ever "
                                 "on this stream",

        (1417, 'false-to-true'): "The default of Secure. The callers of TCP and TLS give "
                                 "it, and so do the three others",

        (1643, 'logical-or-to-and'): "!EnableDSO && !EnableDNSPush. Without DSO no "
                                     "SUBSCRIBE is read, and without DNS Push the session "
                                     "answers one with DSOTYPENI before it looks at its "
                                     "source: a source that is there is never asked",

    },

    "DNS/Server/DNSStreamSession.cs": {

        (1037, 'false-to-true'): "longLived = true in DisposeAsync. The session is "
                                 "aborted, its writer gone and the watchdog disposed of "
                                 "right after: nobody asks for a deadline again",

    },

}

SERVER_CHANGES_SUPERSEDED = {}


SAME_TICK = "one tick of the clock: only the case of equal times changes sides"

CLIENT_CHANGES_KILLED = {

    # Written after pass 2, each planted by hand and seen to fail one named test.
    "round 1": {
        "DNS/Client/DNSServerConfig.cs": [351, 356],
        "DNS/Client/DNSStreamPipeline.cs": [(405, 'true-to-false')],
        "DNS/Client/DNSClient.cs": [728, 729, 977, 1075],
        "DNS/Client/DNSPushWatcher.cs": [1024, (1391, 'logical-or-to-and', 0)],
    },

}

CLIENT_CHANGES_EQUIVALENT = {

    "DNS/Client/DNSClient.cs": {

        464: "read <= ReadsOfTheInterfaces: an interface configuration that cannot be read "
             "is read once more before the clause below gives it up",

        663: "`!disposedValue && CarriesDSO(...) && Contains(...)`, with || first: the "
             "watcher, the only caller, takes the server from this client's list and asks "
             "CarriesDSO before it comes here",

        664: "as line 663: the caller has asked both",

        679: "as line 663, for the port of DNS Push: the caller has a server over TLS from "
             "this client's list",

        680: "as line 679",

        1857: "`Transport == SSH && DomainName is not null`, with ||: a server over SSH has "
              "a name where it has no address, and one over another transport with a name "
              "alone is refused by AddressOf, here or when its client is made",

        1858: "`Transport == Delegated && Delegate is not null`, with ||: a server has a "
              "delegate exactly when it is asked through one, and a list with one that has "
              "none is refused",

    },

    "DNS/Client/DNSTCPClient.cs": {

        383: "`carriesEDNSKeepalive && Suppresses...`, with ||: where no such option is "
             "carried, leaving it out changes nothing",

        400: "`options.Length > 0`, with >=: an empty list of options in place of none, "
             "and the OPT record is the same",

        895: "the `true` of a session gone already: on false the DSO half aborts the "
             "connection, and finds it gone as well",

        906: "the `true` of a session closed gracefully: on false the DSO half aborts the "
             "connection, whose socket is disposed of already, or arms the timer of a "
             "session it no longer has",

    },

    "DNS/Client/DNSTLSClient.cs": {

        600:  "as DNSTCPClient 383",
        619:  "as DNSTCPClient 400",
        1225: "as DNSTCPClient 895",
        1245: "as DNSTCPClient 906",

    },

    "DNS/Client/DNSStreamPipeline.cs": {

        398: "as line 420, asked again once the turn to read is there",

        420: "the `false` of a connection no longer read for the session: on true the DSO "
             "half ends that session, which End finds is not the one there is",

        450: "as line 481",

        481: "the `false` of a connection that ended: on true the loop turns once more, "
             "finds no stream for the connection closed two lines above, and says so then",

        493: "as line 481",

    },

    "DNS/Client/DNSDelegatedClient.cs": {
        472: "`timeout < one second`, with <=: one second is set to one second",
    },

    "DNS/Client/DNSPushClient.cs": {
        1021: "`retryNotBefore > UtcNow`, with >=: " + SAME_TICK,
    },

    "DNS/Client/DNSPushWatcher.cs": {

        952:  "`TickCount64 >= resubscribeAt`, with >: " + SAME_TICK,
        1040: "`again < nextPoll`, with <=: where they are equal, both arms are",
        1439: "the `false` handed on as IsTimeout: AsStale, which every answer goes through "
              "on its way out, sets it to false itself",
        (2170, 'greater-to-ge'): "`ExpiresAt > now`, with >=: " + SAME_TICK + ", and a "
                                 "record would be told with a TTL of zero",

    },

}

CLIENT_CHANGES_SUPERSEDED = {}


LEDGERS = {
    "core": (CORE_KILLED, CORE_EQUIVALENT, CORE_SUPERSEDED),
    "tsig": (TSIG_KILLED, TSIG_EQUIVALENT, TSIG_SUPERSEDED),
    "dnssec": (DNSSEC_KILLED, DNSSEC_EQUIVALENT, DNSSEC_SUPERSEDED),
    "server": (SERVER_KILLED, SERVER_EQUIVALENT, SERVER_SUPERSEDED),
    "client": (CLIENT_KILLED, CLIENT_EQUIVALENT, CLIENT_SUPERSEDED),
    "multicast": (MULTICAST_KILLED, MULTICAST_EQUIVALENT, MULTICAST_SUPERSEDED),
    "svcparam": (SVCPARAM_KILLED, SVCPARAM_EQUIVALENT, SVCPARAM_SUPERSEDED),
    "streams": (STREAMS_KILLED, STREAMS_EQUIVALENT, STREAMS_SUPERSEDED),
    "presentation": (PRESENTATION_KILLED, PRESENTATION_EQUIVALENT, PRESENTATION_SUPERSEDED),
    "specialuse-client": (SPECIALUSE_CLIENT_KILLED, SPECIALUSE_CLIENT_EQUIVALENT, SPECIALUSE_CLIENT_SUPERSEDED),
    "specialuse-server": (SPECIALUSE_SERVER_KILLED, SPECIALUSE_SERVER_EQUIVALENT, SPECIALUSE_SERVER_SUPERSEDED),
    "dso-wire": (DSO_WIRE_KILLED, DSO_WIRE_EQUIVALENT, DSO_WIRE_SUPERSEDED),
    "dso-server": (DSO_SERVER_KILLED, DSO_SERVER_EQUIVALENT, DSO_SERVER_SUPERSEDED),
    "push-proxy": (PUSH_PROXY_KILLED, PUSH_PROXY_EQUIVALENT, PUSH_PROXY_SUPERSEDED),
    "forwarding": (FORWARDING_KILLED, FORWARDING_EQUIVALENT, FORWARDING_SUPERSEDED),
    "ssh-client": (SSH_CLIENT_KILLED, SSH_CLIENT_EQUIVALENT, SSH_CLIENT_SUPERSEDED),
    "delegated-client": (DELEGATED_CLIENT_KILLED, DELEGATED_CLIENT_EQUIVALENT, DELEGATED_CLIENT_SUPERSEDED),
    "serve-stale": (SERVE_STALE_KILLED, SERVE_STALE_EQUIVALENT, SERVE_STALE_SUPERSEDED),
    "dso-client": (DSO_CLIENT_KILLED, DSO_CLIENT_EQUIVALENT, DSO_CLIENT_SUPERSEDED),
    "tsig-changes": (TSIG_CHANGES_KILLED, TSIG_CHANGES_EQUIVALENT, TSIG_CHANGES_SUPERSEDED),
    "dnssec-changes": (DNSSEC_CHANGES_KILLED, DNSSEC_CHANGES_EQUIVALENT, DNSSEC_CHANGES_SUPERSEDED),
    "records-changes": (RECORDS_CHANGES_KILLED, RECORDS_CHANGES_EQUIVALENT, RECORDS_CHANGES_SUPERSEDED),
    "server-changes": (SERVER_CHANGES_KILLED, SERVER_CHANGES_EQUIVALENT, SERVER_CHANGES_SUPERSEDED),
    "client-changes": (CLIENT_CHANGES_KILLED, CLIENT_CHANGES_EQUIVALENT, CLIENT_CHANGES_SUPERSEDED),
}



def no_duplicate_keys():
    """A dict literal with the same key twice keeps the last and says nothing.

    That is how a ledger entry disappears: written into a second block for a file
    the table already had, discarded by Python before anything could check it, and
    invisible to the stray-entry test below — which can only look at entries that
    survived. It has now happened twice. Reading this file's own source is the only
    place the two spellings are still both present.
    """

    import ast

    tree      = ast.parse(io.open(__file__, encoding="utf-8").read())
    duplicate = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            seen = set()
            for key in node.keys:
                if isinstance(key, ast.Constant):
                    if key.value in seen:
                        duplicate.append("line %d: %r" % (key.lineno, key.value))
                    seen.add(key.value)

    if duplicate:
        sys.exit("the same key appears twice in a ledger table, so Python kept only the "
                 "last of them:" + chr(10) + "  " + (chr(10) + "  ").join(duplicate))


def listed(entries, line, operator, occurrence=None):
    """A line may carry more than one mutation, and they need not share a verdict:
    where they do not, the entry names the operator as well — and where the same
    operator occurs on the line twice and the two still differ, the occurrence.

    Returns the entry that matched, the most specific first, so the caller can
    tell an entry that closed something from one that never did."""
    for entry in ((line, operator, occurrence), (line, operator), line):
        if entry in entries:
            return entry
    return None


def keyed(table, line, operator, occurrence=None):
    entry = listed(table, line, operator, occurrence)
    return (entry, table[entry]) if entry is not None else (None, None)


def main():

    if len(sys.argv) < 2 or sys.argv[1] not in BLOCKS:
        sys.exit("usage: make_closed_folder.py <%s>" % "|".join(sorted(BLOCKS)))

    no_duplicate_keys()

    name = sys.argv[1]
    if name not in LEDGERS:
        sys.exit("no ledger for block '%s' yet — add one above" % name)

    killed, equivalent, superseded = LEDGERS[name]

    classified = os.path.join(HERE, "results", "%s-classified.tsv" % name)
    out        = os.path.join(HERE, "results", "%s-closed.tsv" % name)

    if not os.path.exists(classified):
        sys.exit("no classification to read: " + classified)

    rows, used = [], set()

    for line in io.open(classified, encoding="utf-8"):

        if line.startswith("#"):
            continue

        p = line.rstrip("\n").split("\t")

        # Noise is not a gap. Neither is a line the harness never managed to
        # measure - and that one has to be skipped here rather than merely left
        # unclosed, because a ledger entry may be a bare line number and would
        # then match every operator on its line. Three of these sit on lines that
        # already carry an entry for a different operator, and would have been
        # recorded as killed by a round that never saw them.
        if (len(p) < 5
                or p[3].startswith("noise")
                or p[3].startswith("unmeasured")
                or p[3] == "host-only"):
            continue

        rel, ln, op = p[0], int(p[1]), p[2]

        # The occurrence travels with the row when the classification has one,
        # so a line whose two `>` read differently stays two rows here too.
        occ  = int(p[5]) if len(p) > 5 and p[5] != "" else None
        tail = () if occ is None else (str(occ),)

        for round_name, files in killed.items():
            entry = listed(files.get(rel, ()), ln, op, occ)
            if entry is not None:
                used.add(("killed/" + round_name, rel, entry))
                rows.append((rel, str(ln), op, "killed", round_name, "") + tail)
                break

        else:
            entry, why = keyed(equivalent.get(rel, {}), ln, op, occ)
            if why:
                used.add(("equivalent", rel, entry))
                rows.append((rel, str(ln), op, "equivalent", "", why) + tail)
            else:
                entry, why = keyed(superseded.get(rel, {}), ln, op, occ)
                if why:
                    used.add(("superseded", rel, entry))
                    rows.append((rel, str(ln), op, "superseded", "", why) + tail)

    # A table entry that matched nothing is a mistake, and a silent one: a line
    # number that no longer exists, a path spelled a shade differently, or an
    # entry lost because a dict literal had the same key twice — which Python
    # resolves by keeping the last and saying nothing. The count of what is left
    # still adds up in every one of those cases, so it has to be checked here.
    #
    # Per entry, not per line. Asking only whether something on the entry's line
    # was closed let an entry for one occurrence pass on the strength of the
    # other, which is exactly the case occurrences were added to tell apart.
    stray = []

    def shown(entry):
        return ":".join(str(x) for x in entry) if isinstance(entry, tuple) else str(entry)

    for round_name, files in killed.items():
        for rel, entries in files.items():
            for entry in entries:
                if ("killed/" + round_name, rel, entry) not in used:
                    stray.append("killed/%s %s:%s" % (round_name, rel, shown(entry)))

    for table, what in ((equivalent, "equivalent"), (superseded, "superseded")):
        for rel, entries in table.items():
            for entry in entries:
                if (what, rel, entry) not in used:
                    stray.append("%s %s:%s" % (what, rel, shown(entry)))

    if stray:
        sys.exit("these ledger entries match no gap in %s-classified.tsv:" % name
                 + chr(10) + "  " + (chr(10) + "  ").join(sorted(stray)))


    with io.open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("# Gaps of the '%s' block that are no longer gaps, keyed to the same\n" % name)
        f.write("# revision as the verdicts.\n")
        f.write("# 'killed' means a mutation taken from this sweep's output now fails a test.\n")
        f.write("# 'equivalent' means the mutation is real and the program is the same either way.\n")
        f.write("# 'superseded' means the line the verdict belongs to was replaced by a fix.\n")
        if any(len(r) > 6 for r in rows):
            f.write("# file\tline\toperator\tstate\tround\twhy\toccurrence\n")
        else:
            f.write("# file\tline\toperator\tstate\tround\twhy\n")
        for r in rows:
            f.write("\t".join(r) + "\n")

    print("wrote %s" % out)
    for state in ("killed", "equivalent", "superseded"):
        n = sum(1 for r in rows if r[3] == state)
        if n:
            print("  %-12s %3d" % (state, n))


if __name__ == "__main__":
    main()
