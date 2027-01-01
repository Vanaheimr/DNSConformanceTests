using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using DNSConformance.Core;

namespace DNSConformance.Dnssec.Tests
{

    /// <summary>
    /// The parts of signing a zone that BIND's <c>dnssec-verify</c> cannot see.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>BindVerifiesHermodSignaturesTests</c> is the important test for the signer
    /// — an implementation that has never seen this code accepting what it produces
    /// — but it reads a zone *file*, and a zone file holds a wildcard literally.
    /// Everything that only matters once a server has expanded one is invisible to
    /// it.
    /// </para>
    /// <para>
    /// That is not a guess. Making <see cref="DNSSECCanonical.LabelCount"/> count
    /// the asterisk, which RFC 4034 §3.1.3 says it must not, leaves every
    /// <c>dnssec-verify</c> test green: the signature still verifies against the
    /// literal name in the file. It would fail at the only moment it is ever used,
    /// which is a resolver reconstructing the wildcard from an expanded answer —
    /// finding 10, from the other side. These tests exist because that mutation
    /// survived.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Property("RFC", "4034 §3.1.3")]
    public class ZoneSignerTests
    {

        #region Data

        private const String Zone = "signer.test.";

        private static DomainName Name(String Text)
            => DomainName.ParseLenient(Text);

        private static List<IDNSResourceRecord> SmallZone()

            => [
                   new SOA (Name(Zone), DNSQueryClasses.IN, TimeSpan.FromHours(1),
                            Name("ns1." + Zone),
                            SimpleEMailAddress.Parse("hostmaster@" + Zone.TrimEnd('.')),
                            1, TimeSpan.FromHours(2), TimeSpan.FromHours(1),
                            TimeSpan.FromDays(14), TimeSpan.FromHours(1)),
                   new NS  (Name(Zone),            DNSQueryClasses.IN, TimeSpan.FromHours(1), Name("ns1." + Zone)),
                   new A   (Name("ns1." + Zone),   DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("192.0.2.53")),
                   new A   (Name("a."   + Zone),   DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("192.0.2.1")),
                   new A   (Name("*.w." + Zone),   DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("192.0.2.77"))
               ];

        private static List<IDNSResourceRecord> Signed(out DNSSECSigningKey Key)
        {

            Key = DNSSECSigningKey.Generate(Name(Zone), 13, KeySigningKey: true);

            return DNSSECZoneSigner.Sign(SmallZone(), Name(Zone), [ Key ]);

        }

        #endregion

        /// <summary>
        /// The small zone with an empty non-terminal and an insecure delegation —
        /// the two shapes NSEC3 has to handle that NSEC does not.
        /// </summary>
        private static List<IDNSResourceRecord> ZoneWithDelegation()
        {

            var zone = SmallZone();

            zone.Add(new A (Name("host.sub." + Zone),     DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("192.0.2.30")));
            zone.Add(new NS(Name("insecure." + Zone),     DNSQueryClasses.IN, TimeSpan.FromHours(1), Name("ns1.insecure." + Zone)));
            zone.Add(new A (Name("ns1.insecure." + Zone), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("192.0.2.90")));

            return zone;

        }

        private static Boolean HasNSEC3For(IEnumerable<IDNSResourceRecord>  Signed,
                                           String                           Name)
        {

            var owner = NSEC3.ComputeHashedOwnerName(DomainName.ParseLenient(Name),
                                                     DomainName.ParseLenient(Zone),
                                                     0,
                                                     []);

            return Signed.OfType<NSEC3>().Any(nsec3 => nsec3.DomainName.FullName.Equals(owner.FullName, StringComparison.OrdinalIgnoreCase));

        }

        #region The_Labels_Field_Does_Not_Count_The_Wildcard()

        [Test]
        public void The_Labels_Field_Does_Not_Count_The_Wildcard()
        {

            // "The Labels field value MUST NOT count either the null (root) label
            // that terminates the owner name or the wildcard label (if present)."
            Assert.Multiple(() => {

                Assert.That(DNSSECCanonical.LabelCount("a.example.com."),    Is.EqualTo((Byte) 3), "three labels, root not counted");
                Assert.That(DNSSECCanonical.LabelCount("example.com."),      Is.EqualTo((Byte) 2));
                Assert.That(DNSSECCanonical.LabelCount("com."),              Is.EqualTo((Byte) 1));
                Assert.That(DNSSECCanonical.LabelCount("."),                 Is.EqualTo((Byte) 0), "the root has none");

                Assert.That(DNSSECCanonical.LabelCount("*.example.com."),    Is.EqualTo((Byte) 2), "the asterisk is not counted");
                Assert.That(DNSSECCanonical.LabelCount("*.w.example.com."),  Is.EqualTo((Byte) 3));

                // An asterisk that is not the leftmost label is an ordinary label and
                // is counted like any other (RFC 4592 §2.1.1).
                Assert.That(DNSSECCanonical.LabelCount("a.*.example.com."),  Is.EqualTo((Byte) 4));

            });

        }

        #endregion

        #region A_Wildcards_Signature_Carries_The_Shortened_Count()

        [Test]
        public void A_Wildcards_Signature_Carries_The_Shortened_Count()
        {

            // The same rule where it is actually written down, because this is the
            // field a resolver uses to rebuild the wildcard from an expanded answer.
            // A zone file never exercises it — the name is stored with its asterisk —
            // so nothing that reads one can tell a right count from a wrong one.
            using var key = DNSSECSigningKey.Generate(Name(Zone), 13, KeySigningKey: true);

            var signed   = DNSSECZoneSigner.Sign(SmallZone(), Name(Zone), [ key ]);

            var wildcard = signed.OfType<RRSIG>().
                                  Single(rrsig => rrsig.DomainName.FullName.StartsWith("*.w.", StringComparison.OrdinalIgnoreCase) &&
                                                  rrsig.TypeCovered == DNSResourceRecordTypes.A);

            var ordinary = signed.OfType<RRSIG>().
                                  Single(rrsig => rrsig.DomainName.FullName.StartsWith("a.signer", StringComparison.OrdinalIgnoreCase) &&
                                                  rrsig.TypeCovered == DNSResourceRecordTypes.A);

            Assert.Multiple(() => {
                Assert.That(wildcard.Labels, Is.EqualTo((Byte) 3), "*.w.signer.test. counts w, signer and test");
                Assert.That(ordinary.Labels, Is.EqualTo((Byte) 3), "a.signer.test. counts all three");
            });

        }

        #endregion

        #region An_Expanded_Wildcard_Answer_Still_Validates()

        [Test]
        [Property("RFC", "4035 §5.3.2")]
        public void An_Expanded_Wildcard_Answer_Still_Validates()
        {

            // The moment the labels field is for: a server answers a name the zone
            // does not hold, with a record whose owner is the queried name, and the
            // validator has to put the asterisk back before checking the signature.
            // Finding 10 was this failing; here it is from the signing side.
            using var key = DNSSECSigningKey.Generate(Name(Zone), 13, KeySigningKey: true);

            var signed    = DNSSECZoneSigner.Sign(SmallZone(), Name(Zone), [ key ]);

            var signature = signed.OfType<RRSIG>().
                                   Single(rrsig => rrsig.DomainName.FullName.StartsWith("*.w.", StringComparison.OrdinalIgnoreCase) &&
                                                   rrsig.TypeCovered == DNSResourceRecordTypes.A);

            // What a server would put on the wire for "anything.w.signer.test.": the
            // wildcard's RDATA under the queried name, and the wildcard's signature
            // unchanged beside it.
            var expanded  = new A(Name("anything.w." + Zone),
                                  DNSQueryClasses.IN,
                                  TimeSpan.FromHours(1),
                                  IPv4Address.Parse("192.0.2.77"));

            var validator = new DNSSECValidator(new DNSClient(QueryTimeout: TimeSpan.FromSeconds(2)));

            Assert.That(validator.ValidateRRSig([ expanded ], signature, key.DNSKEY),
                        Is.EqualTo(DNSSECValidationResult.Secure),
                        "the expanded answer validates against the wildcard's signature");

        }

        #endregion

        #region Every_Authoritative_Rrset_Is_Signed()

        [Test]
        [Property("RFC", "4035 §2.2")]
        public void Every_Authoritative_Rrset_Is_Signed()
        {

            var signed = Signed(out var key);

            using (key)
            {

                var covered = signed.OfType<RRSIG>().
                                     Select(rrsig => (Name: rrsig.DomainName.FullName.ToLowerInvariant(), rrsig.TypeCovered)).
                                     ToHashSet();

                var missing = signed.Where (record => record.Type != DNSResourceRecordTypes.RRSIG).
                                     Select(record => (Name: record.DomainName.FullName.ToLowerInvariant(), TypeCovered: record.Type)).
                                     Distinct().
                                     Where (rrset  => !covered.Contains(rrset)).
                                     ToArray();

                Assert.That(missing, Is.Empty,
                            "every RRset of a zone with no delegations is authoritative and gets a signature: " +
                            String.Join(", ", missing.Select(m => $"{m.Name} {m.TypeCovered}")));

            }

        }

        #endregion

        #region The_Nsec_Chain_Names_Every_Name_And_Closes()

        [Test]
        [Property("RFC", "4035 §2.3")]
        public void The_Nsec_Chain_Names_Every_Name_And_Closes()
        {

            var signed = Signed(out var key);

            using (key)
            {

                var nsecs = signed.OfType<NSEC>().ToArray();

                var names = signed.Where (record => record.Type != DNSResourceRecordTypes.RRSIG &&
                                                    record.Type != DNSResourceRecordTypes.NSEC).
                                   Select(record => record.DomainName.FullName.ToLowerInvariant()).
                                   Distinct().
                                   Order().
                                   ToArray();

                Assert.Multiple(() => {

                    Assert.That(nsecs.Select(nsec => nsec.DomainName.FullName.ToLowerInvariant()).Order(),
                                Is.EqualTo(names),
                                "one NSEC per name the zone owns");

                    // §2.3: the last one wraps to the apex, which is what makes it a
                    // chain rather than a list.
                    Assert.That(nsecs.Any(nsec => nsec.NextDomainName.FullName.Equals(Zone, StringComparison.OrdinalIgnoreCase)),
                                Is.True,
                                "the chain closes back to the apex");

                });

            }

        }

        #endregion

        #region An_Opt_Out_Chain_Says_So_On_Every_Record()

        [Test]
        [Property("RFC", "5155 §6, §3.1.2.1")]
        public void An_Opt_Out_Chain_Says_So_On_Every_Record()
        {

            // §3.1.2.1: the Opt-Out flag says that this NSEC3 "may cover" insecure
            // delegations it does not name. Leaving a delegation out of the chain
            // while the flag is clear turns the record that spans its hash into a
            // proof that the delegation does not exist — a lie about the zone's own
            // data.
            //
            // dnssec-verify does not catch this: a mutation that never sets the flag
            // left all eleven of its tests green. It is the second thing the external
            // judge cannot see, after the labels field, and for the same reason — it
            // reads the zone rather than the answers the zone would give.
            using var key = DNSSECSigningKey.Generate(Name(Zone), 13, KeySigningKey: true);

            var withOptOut     = DNSSECZoneSigner.Sign(ZoneWithDelegation(), Name(Zone), [ key ],
                                                       NSEC3: new NSEC3Parameters([], 0, OptOut: true));

            var withoutOptOut  = DNSSECZoneSigner.Sign(ZoneWithDelegation(), Name(Zone), [ key ],
                                                       NSEC3: new NSEC3Parameters([], 0, OptOut: false));

            Assert.Multiple(() => {

                Assert.That(withOptOut.OfType<NSEC3>().Select(nsec3 => nsec3.Flags).Distinct(),
                            Is.EqualTo(new Byte[] { 1 }),
                            "every NSEC3 of an opt-out chain carries the flag");

                Assert.That(withoutOptOut.OfType<NSEC3>().Select(nsec3 => nsec3.Flags).Distinct(),
                            Is.EqualTo(new Byte[] { 0 }),
                            "and none of them does otherwise");

                // §4.1.2: the NSEC3PARAM's flags are zero either way, because it
                // describes the parameters rather than the chain.
                Assert.That(withOptOut.OfType<NSEC3PARAM>().Single().Flags,
                            Is.EqualTo((Byte) 0));

                // The delegation itself: named without opt-out, absent with it.
                Assert.That(HasNSEC3For(withoutOptOut, "insecure." + Zone), Is.True,
                            "without opt-out the insecure delegation is in the chain");

                Assert.That(HasNSEC3For(withOptOut,    "insecure." + Zone), Is.False,
                            "with opt-out it is left out, which is the point of it");

            });

        }

        #endregion

        #region An_Empty_Non_Terminal_Is_Hashed_With_An_Empty_Bitmap()

        [Test]
        [Property("RFC", "5155 §7.1")]
        public void An_Empty_Non_Terminal_Is_Hashed_With_An_Empty_Bitmap()
        {

            // "sub." owns nothing and exists only because "host.sub." does. §7.1
            // requires an NSEC3 for it all the same, and its type bitmap is empty
            // because there is nothing at that name to list.
            using var key = DNSSECSigningKey.Generate(Name(Zone), 13, KeySigningKey: true);

            var signed = DNSSECZoneSigner.Sign(ZoneWithDelegation(), Name(Zone), [ key ],
                                               NSEC3: NSEC3Parameters.Recommended);

            var owner  = NSEC3.ComputeHashedOwnerName(Name("sub." + Zone), Name(Zone), 0, []);

            var nsec3  = signed.OfType<NSEC3>().
                                SingleOrDefault(n => n.DomainName.FullName.Equals(owner.FullName, StringComparison.OrdinalIgnoreCase));

            Assert.Multiple(() => {
                Assert.That(nsec3,                    Is.Not.Null, "the empty non-terminal is in the chain");
                Assert.That(nsec3!.TypeBitMaps,       Is.Empty,    "and claims no types, because it holds none");
            });

        }

        #endregion

        #region No_Nsec3_Is_Made_For_A_Name_Above_The_Apex()

        [Test]
        [Property("RFC", "5155 §7.1")]
        public void No_Nsec3_Is_Made_For_A_Name_Above_The_Apex()
        {

            // Walking up from a name to find its empty non-terminals must stop at the
            // apex. One step further is the parent zone, and an NSEC3 for that is a
            // statement about data this zone does not hold. dnssec-verify caught this
            // one, which is why the guard is here rather than only in the comment.
            using var key = DNSSECSigningKey.Generate(Name(Zone), 13, KeySigningKey: true);

            var signed  = DNSSECZoneSigner.Sign(ZoneWithDelegation(), Name(Zone), [ key ],
                                                NSEC3: NSEC3Parameters.Recommended);

            var parent  = NSEC3.ComputeHashedOwnerName(Name("test."), Name(Zone), 0, []);

            Assert.That(signed.OfType<NSEC3>().Any(n => n.DomainName.FullName.Equals(parent.FullName, StringComparison.OrdinalIgnoreCase)),
                        Is.False,
                        "the parent of the apex is not this zone's to deny");

        }

        #endregion

        #region A_Root_Zone_Signed_With_Nsec3_Keeps_Its_Chain_One_Label_Below_The_Root()

        /// <summary>
        /// Finding 77. RFC 5155 §3: an NSEC3's owner name is the hashed owner name
        /// "prepended as a single label to the name of the zone". For the root zone
        /// that is the hash and the root: one label, <c>&lt;hash&gt;.</c>. A root zone
        /// that holds <c>host.tld.</c> also holds the empty non-terminal <c>tld.</c>,
        /// and §7.1 gives that its own NSEC3.
        /// </summary>
        /// <remarks>
        /// The signer writes the hash, a dot and the apex, and the apex of the root
        /// is itself a dot — so the owner name came out as <c>&lt;hash&gt;..</c>,
        /// which is not a name, and signing threw. The walk that collects empty
        /// non-terminals has the same shape: it keeps a name only if it ends in a dot
        /// and the apex, which for the root is two dots and nothing ends in them.
        /// </remarks>
        [Test]
        [Property("RFC", "5155 §3, §7.1")]
        public void A_Root_Zone_Signed_With_Nsec3_Keeps_Its_Chain_One_Label_Below_The_Root()
        {

            using var key = DNSSECSigningKey.Generate(Name("."), 13, KeySigningKey: true);

            List<IDNSResourceRecord> root = [
                new SOA(Name("."), DNSQueryClasses.IN, TimeSpan.FromHours(1),
                        Name("a.root-servers.test."),
                        SimpleEMailAddress.Parse("hostmaster@root-servers.test"),
                        1, TimeSpan.FromHours(2), TimeSpan.FromHours(1),
                        TimeSpan.FromDays(14), TimeSpan.FromHours(1)),
                new NS (Name("."),          DNSQueryClasses.IN, TimeSpan.FromHours(1), Name("a.root-servers.test.")),
                new A  (Name("host.tld."),  DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("192.0.2.31"))
            ];

            List<IDNSResourceRecord> signed;

            try
            {
                signed = DNSSECZoneSigner.Sign(root, Name("."), [ key ], NSEC3: NSEC3Parameters.Recommended);
            }
            catch (Exception exception)
            {
                Assert.Fail($"signing the root zone with NSEC3 threw: {exception.GetType().Name}: {exception.Message}");
                return;
            }

            var nsec3s = signed.OfType<NSEC3>().ToList();
            var ent    = NSEC3.ComputeHashedOwnerName(Name("tld."), Name("."), 0, []);

            Assert.Multiple(() => {

                Assert.That(nsec3s.Select(nsec3 => nsec3.DomainName.FullName.TrimEnd('.').Split('.').Length),
                            Is.All.EqualTo(1),
                            "every owner name is the hash and the root");

                Assert.That(nsec3s.Any(nsec3 => nsec3.DomainName.FullName.Equals(ent.FullName, StringComparison.OrdinalIgnoreCase)),
                            Is.True,
                            "and tld., which exists only because host.tld. does, is in the chain");

            });

        }

        #endregion

        #region What is the zone's to sign, and what is not

        /// <summary>
        /// A delegation and a name beside it whose first label holds a dot, a DNAME with a
        /// name below it, and one record written twice. The SOA's own TTL is shorter than
        /// its MINIMUM field.
        /// </summary>
        private const String Shapes = "@ 300 IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n" +
                                      "@ 300 IN NS ns1\n"                 +
                                      "ns1 IN A 192.0.2.53\n"             +
                                      "b IN NS ns.b\n"                    +
                                      "ns.b IN A 192.0.2.54\n"            +
                                      "a\\.b IN A 192.0.2.1\n"            +
                                      "old IN DNAME new\n"                +
                                      "below.old IN A 192.0.2.2\n"        +
                                      "twice IN A 192.0.2.3\n"            +
                                      "TWICE IN A 192.0.2.3\n";

        private static List<IDNSResourceRecord> SignedShapes(NSEC3Parameters? NSEC3 = null)
        {

            Assert.That(DNSZoneFile.TryParse(Shapes, out var records, out var error, Name(Zone)), Is.True, error);

            using var key = DNSSECSigningKey.Generate(Name(Zone), 13, KeySigningKey: true);

            return DNSSECZoneSigner.Sign(records!, Name(Zone), [ key ], NSEC3: NSEC3);

        }

        private static String[] TypesAt(IEnumerable<IDNSResourceRecord> Signed, String Owner)

            => [.. Signed.Where  (record => record.DomainName.FullName == Owner + Zone).
                          Select (record => record is RRSIG rrsig ? $"RRSIG {rrsig.TypeCovered}" : record.Type.ToString()).
                          Distinct().
                          OrderBy(text => text, StringComparer.Ordinal)];

        /// <summary>
        /// The name <c>a\.b.signer.test.</c> has the two labels of its zone below one more,
        /// which is "a.b" with the dot in it (RFC 1035 §5.1). It is a name of this zone and
        /// not one below the delegation of <c>b</c>: "For each authoritative RRset in a signed
        /// zone, there MUST be at least one RRSIG record" (RFC 4035 §2.2).
        /// </summary>
        [Test]
        [Property("RFC", "4035 §2.2, §2.3; 1035 §5.1")]
        [Category(TestCategories.KnownIssue)]
        public void A_Dot_Within_A_Label_Does_Not_Put_A_Name_Below_A_Delegation()
        {

            var signed = SignedShapes();

            Assert.Multiple(() => {
                Assert.That(TypesAt(signed, "ns.b."),   Is.EqualTo(new[] { "A" }),                                "the control: glue is not signed");
                Assert.That(TypesAt(signed, "a\\.b."),  Is.EqualTo(new[] { "A", "NSEC", "RRSIG A", "RRSIG NSEC" }), "this one is the zone's own");
            });

        }

        /// <summary>
        /// "Resource records MUST NOT exist at any subdomain of the owner of a DNAME RR", and
        /// where a zone has some, they "will be occluded" (RFC 6672 §2.4). An NSEC for one
        /// would say that a name is there which no query can reach.
        /// </summary>
        [Test]
        [Property("RFC", "6672 §2.4")]
        [Category(TestCategories.KnownIssue)]
        public void A_Name_Below_A_DNAME_Is_Not_Part_Of_The_Chain()
        {

            var signed = SignedShapes();

            Assert.Multiple(() => {

                Assert.That(TypesAt(signed, "old."),        Is.EqualTo(new[] { "DNAME", "NSEC", "RRSIG DNAME", "RRSIG NSEC" }), "the control: the DNAME is signed");
                Assert.That(TypesAt(signed, "below.old."),  Is.EqualTo(new[] { "A" }),                                            "what it occludes is not");

                Assert.That(signed.OfType<NSEC>().Any(nsec => nsec.NextDomainName.FullName == "below.old." + Zone), Is.False,
                            "nor is it anybody's next name");

            });

        }

        /// <summary>
        /// "an RRset is not allowed to contain duplicate records", and whoever finds one "MUST
        /// remove all but one of the duplicate RR(s) for the purposes of calculating the
        /// canonical form of the RRset" (RFC 4034 §6.3). A signature over both verifies for
        /// nobody.
        /// </summary>
        [Test]
        [Property("RFC", "4034 §6.3")]
        [Category(TestCategories.KnownIssue)]
        public void A_Record_That_Is_There_Twice_Is_Signed_Once()
        {

            var signed = SignedShapes();
            var twice  = signed.Where(record => record.Type == DNSResourceRecordTypes.A &&
                                                record.DomainName.FullName.Equals("twice." + Zone, StringComparison.OrdinalIgnoreCase)).ToArray();
            var rrsig  = signed.OfType<RRSIG>().Single(signature => signature.TypeCovered == DNSResourceRecordTypes.A &&
                                                                    signature.DomainName.FullName.Equals("twice." + Zone, StringComparison.OrdinalIgnoreCase));

            Assert.Multiple(() => {

                Assert.That(twice, Has.Length.EqualTo(1), "one record in the zone");

                Assert.That(DNSSECCanonical.SignedData([ twice[0], twice[0] ], rrsig),
                            Is.EqualTo(DNSSECCanonical.SignedData([ twice[0] ], rrsig)),
                            "and one in what is signed");

            });

        }

        /// <summary>
        /// "The TTL of the NSEC RR that is returned MUST be the lesser of the MINIMUM field of
        /// the SOA record and the TTL of the SOA itself" (RFC 9077 §3.2), and §3.3 says it of
        /// the NSEC3.
        /// </summary>
        [Test]
        [Property("RFC", "9077 §3.1, §3.2, §3.3")]
        [Category(TestCategories.KnownIssue)]
        public void A_Denial_Does_Not_Outlive_The_SOA()
        {
            Assert.Multiple(() => {

                Assert.That(SignedShapes().OfType<NSEC>().Select(nsec => nsec.TimeToLive.TotalSeconds),
                            Is.Not.Empty.And.All.EqualTo(300), "NSEC: 300 is the SOA's TTL, 3600 its MINIMUM");

                Assert.That(SignedShapes(NSEC3Parameters.Recommended).OfType<NSEC3>().Select(nsec3 => nsec3.TimeToLive.TotalSeconds),
                            Is.Not.Empty.And.All.EqualTo(300), "NSEC3");

            });
        }

        #endregion

        #region Rsa_Sha1_Is_Refused_For_Signing()

        [Test]
        [Property("RFC", "8624 §3.1")]
        public void Rsa_Sha1_Is_Refused_For_Signing()
        {

            // RFC 8624 §3.1: MUST NOT for signing, MAY for validation. The suite has
            // fixtures BIND signed with both, and they still validate — the refusal
            // is about what this implementation produces, not what it accepts.
            Assert.Multiple(() => {
                Assert.That(() => DNSSECSigningKey.Generate(Name(Zone), 5),  Throws.TypeOf<NotSupportedException>());
                Assert.That(() => DNSSECSigningKey.Generate(Name(Zone), 7),  Throws.TypeOf<NotSupportedException>());
            });

        }

        #endregion

    }

}
