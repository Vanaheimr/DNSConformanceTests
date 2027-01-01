using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Dnssec.Tests
{

    /// <summary>
    /// RFC 4034 §3.1.3 / RFC 4035 §5.3.2 — validating an RRset that a server
    /// synthesized from a wildcard.
    ///
    /// The signature is BIND's, over "*.wild.dnssec.test."; the answer a client
    /// actually receives has the wildcard expanded to the queried name. The Labels
    /// field is what tells the validator that happened, and the signed data has to
    /// be rebuilt with the wildcard name — not the expanded one.
    /// </summary>
    [TestFixture]
    [Property("RFC", "4035 §5.3.2")]
    public class WildcardSignatureTests
    {

        private SignedZoneFixture zone = null!;

        [OneTimeSetUp]
        public void LoadFixture()
        {

            if (!SignedZoneFixture.IsAvailable)
                Assert.Ignore("BIND-signed fixture zone missing — regenerate with: wsl -e sh fixtures/zones/resign.sh");

            zone = SignedZoneFixture.Load();

        }


        private static DNSSECValidator NewValidator()
            => new(new DNSClient(QueryTimeout: TimeSpan.FromSeconds(2)));


        #region Wildcard_Rrsig_Has_Fewer_Labels_Than_Its_Owner()

        [Test]
        [Property("RFC", "4034 §3.1.3")]
        public void Wildcard_Rrsig_Has_Fewer_Labels_Than_Its_Owner()
        {

            // RFC 4034 §3.1.3: the Labels field "MUST NOT count either the null (root) label
            // that terminates the owner name or the wildcard label (if present)".
            // So for "*.wild.dnssec.test." BIND writes 3, while the name itself has 4
            // labels. That difference is the entire wildcard signal.
            var signature = zone.SignatureFor("*.wild.dnssec.test", DNSResourceRecordTypes.A)!;

            Assert.That(signature.Labels, Is.EqualTo(3),
                        "Labels must exclude the leading asterisk and the root label");

        }

        #endregion

        #region Wildcard_Expanded_Rrset_Validates()

        [Test]
        public void Wildcard_Expanded_Rrset_Validates()
        {

            // A client asking for "anything.wild.dnssec.test" gets an A record at that
            // name, covered by the signature made over "*.wild.dnssec.test".
            //
            // RFC 4035 §5.3.2: with fewer labels in the Labels field than in the owner name,
            // the name that was signed is "*." followed by the rightmost <Labels> labels:
            // "if rrsig_labels < fqdn_labels".
            //
            // A validator that signs over the expanded name instead computes a digest
            // no signer ever produced, and every wildcard answer in the DNS becomes
            // Bogus.
            var signature = zone.SignatureFor("*.wild.dnssec.test", DNSResourceRecordTypes.A)!;
            var key       = zone.KeyFor(signature);

            Assert.That(key, Is.Not.Null, "the fixture must publish the DNSKEY that signed the wildcard");

            var expanded  = new A(
                                DomainName.Parse("anything.wild.dnssec.test"),
                                DNSQueryClasses.IN,
                                TimeSpan.FromSeconds(signature.OriginalTTL),
                                IPv4Address.Parse("192.0.2.77")   // the RDATA of *.wild, see fixtures/zones/resign.sh
                            );

            var result    = NewValidator().ValidateRRSig([expanded], signature, key!);

            Assert.That(result, Is.EqualTo(DNSSECValidationResult.Secure),
                        "a wildcard-expanded RRset must validate against the wildcard's signature");

        }

        #endregion

        #region Wildcard_Owner_Names_Are_Representable()

        [Test]
        [Property("RFC", "4592 §2.1.1")]
        public void Wildcard_Owner_Names_Are_Representable()
        {

            // RFC 4592 §2.1.1: a wildcard domain name is one whose leftmost label is a
            // single asterisk. It is an ordinary label on the wire, and it reaches
            // clients — the NSEC and RRSIG records that prove a wildcard match carry
            // one — so an owner name read from a response must be able to hold it.
            var lenient = DomainName.ParseLenient("*.wild.dnssec.test");
            var service = DNSServiceName.Parse   ("*.wild.dnssec.test");

            Assert.Multiple(() => {

                Assert.That(lenient.FullName,  Is.EqualTo("*.wild.dnssec.test."));
                Assert.That(lenient.Labels[0], Is.EqualTo("*"), "the asterisk is a label, not a marker");
                Assert.That(service.FullName,  Is.EqualTo("*.wild.dnssec.test."));

                // A wildcard is never a hostname, so the strict parser must keep
                // rejecting it — leniency belongs on the owner-name path only.
                Assert.That(() => DomainName.Parse("*.wild.dnssec.test"),
                            Throws.InstanceOf<ArgumentException>(),
                            "the strict parser must not accept a wildcard as a hostname");

            });

        }

        #endregion

        #region An_Asterisk_Elsewhere_Is_A_Label_Like_Any_Other(...)

        [TestCase("a.*.example",   new[] { "a",  "*", "example" }, TestName = "An_Asterisk_Elsewhere_Is_A_Label_Like_Any_Other(in the middle)")]
        [TestCase("example.*",     new[] { "example", "*" },       TestName = "An_Asterisk_Elsewhere_Is_A_Label_Like_Any_Other(at the end)")]
        [TestCase("*x.example",    new[] { "*x", "example" },      TestName = "An_Asterisk_Elsewhere_Is_A_Label_Like_Any_Other(not the whole label)")]
        [TestCase("**.example",    new[] { "**", "example" },      TestName = "An_Asterisk_Elsewhere_Is_A_Label_Like_Any_Other(two of them)")]
        [Property("RFC", "4592 §2.1.1")]
        [Category(TestCategories.KnownIssue)]
        public void An_Asterisk_Elsewhere_Is_A_Label_Like_Any_Other(String name, String[] labels)
        {

            // RFC 4592 §2.1.1 is specific: only a leftmost label that is exactly "*"
            // makes a wildcard. An asterisk anywhere else is an ordinary label that
            // happens to contain one - and as ordinary as any other: these are names a
            // zone may have (RFC 2181 §11), and no wildcards. This test used to ask for
            // the opposite, that they are refused; then a response with such a name was
            // lost as a whole.
            Assert.That(
                DomainName.ParseLenient(name).Labels,
                Is.EqualTo(labels),
                $"'{name}' is no wildcard domain name, and a domain name"
            );

        }

        #endregion

        #region The_Roots_Own_Wildcard_Is_A_Name()

        /// <summary>
        /// Finding 76. RFC 4592 §2.1.1 defines a wildcard domain name by its
        /// leftmost label and nothing else, and the root has a wildcard like every
        /// other name: <c>*.</c>, the asterisk label and nothing after it. RFC 5155
        /// §8.4 needs it by name — "the name formed by prepending the asterisk label
        /// to the closest encloser" — whenever the closest encloser is the root.
        /// </summary>
        /// <remarks>
        /// The lenient parser strips a leading <c>*.</c> before the hostname rules
        /// run, and lets the root through without them. For <c>*.</c> the strip
        /// left an empty string rather than the root's <c>.</c>, and the empty
        /// string failed the rules.
        /// </remarks>
        [Test]
        [Property("RFC", "4592 §2.1.1")]
        public void The_Roots_Own_Wildcard_Is_A_Name()
        {

            Assert.That(() => DomainName.ParseLenient("*."), Throws.Nothing,
                        "the asterisk label prepended to the root is a wildcard domain name");

            var wildcard = DomainName.ParseLenient("*.");

            Assert.Multiple(() => {

                Assert.That(wildcard.FullName,  Is.EqualTo("*."));
                Assert.That(wildcard.Labels[0], Is.EqualTo("*"), "one label, the asterisk");

            });

        }

        #endregion

        #region Wildcard_Owner_Name_Round_Trips_Through_The_Wire()

        [Test]
        [Property("RFC", "4592 §2.1.1")]
        public void Wildcard_Owner_Name_Round_Trips_Through_The_Wire()
        {

            // The asterisk must survive serialization as the single octet 0x2A in a
            // one-byte label, which is what every other implementation writes.
            var record = new A(
                             DomainName.ParseLenient("*.wild.dnssec.test"),
                             DNSQueryClasses.IN,
                             TimeSpan.FromMinutes(5),
                             IPv4Address.Parse("192.0.2.77")
                         );

            var stream = new MemoryStream();
            record.Serialize(stream, UseCompression: false);

            var wire = stream.ToArray();

            Assert.Multiple(() => {

                Assert.That(wire[0], Is.EqualTo(1),      "the wildcard label is one octet long");
                Assert.That(wire[1], Is.EqualTo(0x2A),   "…and that octet is '*'");

                Assert.That(RawDnsReader.ReadNameAt(wire, 0).Name.Presentation,
                            Is.EqualTo("*.wild.dnssec.test"),
                            "the independent reader must see the same name");

            });

        }

        #endregion

    }

}
