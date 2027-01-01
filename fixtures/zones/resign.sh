#!/bin/sh
#
# Regenerate the DNSSEC fixtures used by DNSConformance.Dnssec.Tests.
#
# The signed zone is produced by BIND's dnssec-signzone — an independent
# implementation — so that Hermod's RRSIG validation is measured against
# signatures it did not create itself.
#
# Requires: bind9 / bind9utils (dnssec-keygen, dnssec-signzone)
# Usage:    wsl -e sh fixtures/zones/resign.sh
#
set -e

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/signed"
ZONE="dnssec.test"

rm -rf "$OUT"
mkdir -p "$OUT"
cd "$OUT"

cat > "$ZONE.zone" <<EOF
\$TTL 3600
@       IN  SOA ns1.$ZONE. hostmaster.$ZONE. (
                2026072501 ; serial
                7200       ; refresh
                3600       ; retry
                1209600    ; expire
                3600 )     ; minimum
@       IN  NS   ns1.$ZONE.
ns1     IN  A    192.0.2.53
a       IN  A    192.0.2.1
aaaa    IN  AAAA 2001:db8::1
mx      IN  MX   10 mail.$ZONE.
mail    IN  A    192.0.2.25
txt     IN  TXT  "signed by BIND"
*.wild  IN  A    192.0.2.77
EOF

# RSASHA256 (algorithm 8) — the most widely deployed algorithm, and the one
# used by the IANA root KSK, so the same code path as real-world validation.
# None of the dnssec-keygen calls below pass a nametype, deliberately. It is
# redundant on 9.20 -- its own usage text says "DNSKEY generation defaults to
# ZONE", and a key generated without it is the same 256 3 13 record -- and it
# is fatal on 9.21, which answers "the -n option has been deprecated" and
# exits 1. The nightly's upstream-tool lane found that on the day it was
# built, which is some years before 9.21 becomes a stable release and this
# script would otherwise have stopped working with no warning at all.
KSK=$(dnssec-keygen -a RSASHA256 -b 2048 -f KSK "$ZONE")
ZSK=$(dnssec-keygen -a RSASHA256 -b 1024        "$ZONE")

dnssec-signzone -o "$ZONE" -N INCREMENT -S -x -t "$ZONE.zone" > signing.log 2>&1 || \
dnssec-signzone -o "$ZONE" -k "$KSK" "$ZONE.zone" "$ZSK" > signing.log 2>&1

# The DS record of the KSK, i.e. what the parent zone would publish.
dnssec-dsfromkey -2 "$KSK.key" > "$ZONE.ds"

# Flatten to exactly one record per line: the multi-line parenthesized form
# BIND emits is awkward to consume from tests, and the flat form is what the
# fixture loader reads.
named-compilezone -f text -F text -o "$ZONE.zone.flat" "$ZONE" "$ZONE.zone.signed" > /dev/null 2>&1

# dnssec-signzone also writes "dsset-<zone>." — a trailing dot in a filename is
# illegal on Windows and breaks git on this checkout. The DS record is already
# in "$ZONE.ds", so drop it.
rm -f "dsset-$ZONE."


# ---------------------------------------------------------------------------
# One separately signed zone per signature algorithm Hermod claims to verify.
#
# These are not redundant with the RSASHA256 zone above. Each algorithm family
# has its own key and signature encoding, and those encodings are where
# implementations actually break: RSA carries its exponent in the two forms of
# RFC 3110, ECDSA is a fixed-width r||s pair rather than an ASN.1 sequence, and
# the Edwards curves are raw 32- and 57-octet keys. A verifier can handle one
# family perfectly and be entirely broken for the next.
#
# Algorithms that this BIND cannot sign with are skipped rather than aborting
# the run: the matching test then reports the fixture as missing and ignores
# itself, which keeps a bare checkout green.
# ---------------------------------------------------------------------------
sign_algorithm_zone() {

    zone="$1"      # zone name
    algo="$2"      # dnssec-keygen algorithm name
    bits="$3"      # key size flags, empty for the curve algorithms
    label="$4"     # human-readable, goes into the zone's TXT record
    extra="$5"     # extra dnssec-signzone flags, e.g. "-3 aabbccdd" for NSEC3
    records="$6"   # extra zone records, appended verbatim
    minimum="${7:-3600}"  # SOA MINIMUM, the time to live of a negative answer

    cat > "$zone.zone" <<EOF
\$TTL 3600
@       IN  SOA ns1.$zone. hostmaster.$zone. (
                2026072501 ; serial
                7200       ; refresh
                3600       ; retry
                1209600    ; expire
                $minimum )     ; minimum
@       IN  NS   ns1.$zone.
ns1     IN  A    192.0.2.54
a       IN  A    192.0.2.13
aaaa    IN  AAAA 2001:db8::13
txt     IN  TXT  "signed by BIND with $label"
*.wild  IN  A    192.0.2.77
$records
EOF

    # shellcheck disable=SC2086
    ksk=$(dnssec-keygen -a "$algo" $bits -f KSK "$zone" 2>/dev/null) || {
        echo "  skipped $zone: $algo key generation unsupported"
        rm -f "$zone.zone"
        return 0
    }

    # shellcheck disable=SC2086
    zsk=$(dnssec-keygen -a "$algo" $bits "$zone" 2>/dev/null)

    # shellcheck disable=SC2086
    if ! dnssec-signzone -o "$zone" -N INCREMENT -S -x -t $extra "$zone.zone" > "signing-$zone.log" 2>&1; then
        # shellcheck disable=SC2086
        if ! dnssec-signzone -o "$zone" -k "$ksk" $extra "$zone.zone" "$zsk" > "signing-$zone.log" 2>&1; then
            echo "  skipped $zone: $algo signing refused (see signing-$zone.log)"
            rm -f "$zone.zone" "K$zone."*
            return 0
        fi
    fi

    dnssec-dsfromkey -2 "$ksk.key" > "$zone.ds"
    named-compilezone -f text -F text -o "$zone.zone.flat" "$zone" "$zone.zone.signed" > /dev/null 2>&1
    rm -f "dsset-$zone."

    echo "  signed  $zone with $algo"

}

echo "signing one zone per algorithm:"

# 13 — ECDSA P-256. Keeps its historical zone name, since tests already use it.
sign_algorithm_zone "ecdsa.$ZONE"     ECDSAP256SHA256  ""          "ECDSA P-256"

# 14 — ECDSA P-384: same r||s convention, different curve and digest size.
sign_algorithm_zone "ecdsap384.$ZONE" ECDSAP384SHA384  ""          "ECDSA P-384"

# 15 / 16 — the Edwards curves (RFC 8080), verified through BouncyCastle.
sign_algorithm_zone "ed25519.$ZONE"   ED25519          ""          "Ed25519"
sign_algorithm_zone "ed448.$ZONE"     ED448            ""          "Ed448"

# 10 — RSA/SHA-512: same RFC 3110 key encoding as RSASHA256, different digest.
sign_algorithm_zone "rsasha512.$ZONE" RSASHA512        "-b 2048"   "RSA/SHA-512"

# 5 / 7 — RSA/SHA-1. RFC 8624 says these MUST NOT be used for new signatures but
# MAY still be validated, and zones signed with them are still out there, so the
# validation path is worth covering. Modern BIND often refuses to sign with them,
# in which case these are skipped.
sign_algorithm_zone "rsasha1.$ZONE"   RSASHA1          "-b 2048"   "RSA/SHA-1"
sign_algorithm_zone "nsec3rsasha1.$ZONE" NSEC3RSASHA1  "-b 2048"   "RSA/SHA-1 (NSEC3)"

# A zone actually signed with NSEC3, which none of the above are: the names
# ending in "nsec3rsasha1" refer to the *signature* algorithm, and BIND emits
# plain NSEC unless it is told otherwise. Authenticated denial of existence over
# NSEC3 needs a chain of hashed owner names to walk, so it needs this zone.
#
# Salt and iterations match the RFC 5155 Appendix A example, so a hash computed
# here can be checked against the published vectors as well as against BIND.
sign_algorithm_zone "nsec3.$ZONE"     RSASHA256        "-b 2048"   "RSASHA256 (NSEC3)"  "-3 aabbccdd -H 12"

# And one signed with NSEC3 opt-out (-A), holding an unsigned delegation.
#
# Opt-out is the part of RFC 5155 that cannot be tested with a zone alone: §6
# lets a signer skip the NSEC3 records for insecure delegations, so what a
# server has to send for one (§7.2.7) is a closest encloser proof whose covering
# record carries the Opt-Out flag — and there has to *be* an insecure delegation
# for any of that to exist. "insecure.optout.dnssec.test" is that delegation:
# NS records and glue, no DS, and — because of -A — no NSEC3 of its own.
sign_algorithm_zone "optout.$ZONE"    RSASHA256        "-b 2048"   "RSASHA256 (NSEC3 opt-out)"  "-3 aabbccdd -H 12 -A"  \
"insecure      IN  NS   ns1.insecure
ns1.insecure  IN  A    192.0.2.90"

# A zone holding a DNAME, so that the redirection can be checked by something
# that did not perform it.
#
# RFC 6672 §3.1 leaves the synthesized CNAME unsigned — the server invents it
# while answering, so there is nothing to have signed it. What a validator
# authenticates is the DNAME, and it then derives the CNAME for itself; a test
# that only looked at the answer section could not tell that apart from a
# server that simply forgot to sign one record.
#
# "redirect" is a sibling of "target" rather than above it, because RFC 6672
# §2.4 forbids records below a DNAME owner and BIND is right to refuse a zone
# that has them.
sign_algorithm_zone "dname.$ZONE"     RSASHA256        "-b 2048"   "RSASHA256 (DNAME)"  "" \
"redirect     IN  DNAME  target.dname.$ZONE.
host.target  IN  A      192.0.2.14"

# A zone whose RDATA names are not written in lowercase.
#
# RFC 4034 §6.2 item 3 lowercases the names inside the RDATA of the types RFC
# 3597 §7 lists — NS, CNAME, PTR, MX, RP, AFSDB, SRV, NAPTR, KX, DNAME and the
# rest of that closed list — before anything is signed, and leaves every later
# type's names as they were written. Every other fixture writes its names in
# lowercase, so neither half of that rule could show in any of them: a signer
# and a validator that both skipped it, or both applied it to every type, would
# agree with each other and with these files alike.
#
# LP (RFC 6742) and HIP (RFC 8005) are here for the second half: they came after
# RFC 3597, and lowercasing their names breaks a signature just as surely as
# leaving an MX's alone does.
#
# The apex NS RRset gets a second name exactly as long as the first, so that it
# tests the case and nothing else. "order" is the other thing: an RRset whose
# records sort one way by their RDATA octets and the other way by their length.
# RFC 4034 §6.3 orders by the octets alone — x.y.example. before aa.example.,
# because 01 sorts before 02 — and every RRset of more than one record in the
# other fixtures has records of equal length, where the two orders agree.
sign_algorithm_zone "rdatacase.$ZONE" RSASHA256        "-b 2048"   "RSASHA256 (RDATA case)"  "" \
"@            IN  NS     NS2.RdataCase.$ZONE.
ns2          IN  A      192.0.2.55
order        IN  MX     10 x.y.example.
order        IN  MX     10 aa.example.
mx           IN  MX     10 Mail.RdataCase.$ZONE.
kx           IN  KX     10 Mail.RdataCase.$ZONE.
cname        IN  CNAME  Target.RdataCase.$ZONE.
ptr          IN  PTR    Host.RdataCase.$ZONE.
_sip._tcp    IN  SRV    0 5 5060 Sip.RdataCase.$ZONE.
afsdb        IN  AFSDB  1 Db.RdataCase.$ZONE.
rp           IN  RP     Mbox.RdataCase.$ZONE. Txt.RdataCase.$ZONE.
naptr        IN  NAPTR  100 10 \"U\" \"E2U+sip\" \"!^.*\$!sip:x@example.!\" Replacement.RdataCase.$ZONE.
redirect     IN  DNAME  Target.Example.
lp           IN  LP     10 L64-Subnet.RdataCase.$ZONE.
hip          IN  HIP    2 200100107B1A74DF365639CC39F1D578 AwEAAQ== Rvs.RdataCase.$ZONE."

# A zone for the answers that are more than one RRset long.
#
# Aliases to a name that exists, to one that does not and to one without the type;
# the same from a wildcard; a name that is only there because something lies below
# it (RFC 4592 §2.2.2); and a delegation. What a server has to add to each of them -
# signatures, the SOA, the NSEC records of the last name and those of the wildcard -
# was decided by BIND when it made the chain.
#
# The MINIMUM of the SOA is smaller than its time to live, so that a negative answer
# shows which of the two it goes by (RFC 2308 §3).
sign_algorithm_zone "answers.$ZONE" ECDSAP256SHA256 "" "ECDSA P-256 (answers)"  "" \
"alias        IN  CNAME  a.answers.$ZONE.
lost         IN  CNAME  gone.answers.$ZONE.
empty        IN  CNAME  txt.answers.$ZONE.
*.star       IN  CNAME  a.answers.$ZONE.
*.void       IN  CNAME  txt.answers.$ZONE.
host.ent     IN  A      192.0.2.91
cut          IN  NS     ns.elsewhere.example."  300

echo
echo "signed zones written to $OUT"
ls -1 "$OUT"
