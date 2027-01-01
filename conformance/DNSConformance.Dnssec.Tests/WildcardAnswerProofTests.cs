using System.Security.Cryptography;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;

namespace DNSConformance.Dnssec.Tests
{

    /// <summary>
    /// What the signature of a wildcard proves, and what has to be proven beside it.
    ///
    /// <para>
    /// A wildcard's RRset is signed once, under the wildcard's own name, and the same
    /// signature goes out with every answer made from it: a validator that finds more
    /// labels in the owner name than the RRSIG has in its Labels field puts the asterisk
    /// back before it verifies. So the signature holds for every name below the closest
    /// encloser, those the wildcard does not apply to included: one that exists, or one
    /// with a wildcard closer to it. Which of them it was is for an NSEC or NSEC3 to say
    /// (RFC 4035 §5.3.4, RFC 5155 §8.8), and a denial has the same question the other way
    /// round: was there a wildcard that should have answered (§5.4)?
    /// </para>
    ///
    /// <para>
    /// The positive cases are the zones BIND signed. The attacks are a zone made here, in
    /// which every record is genuine and only put to a use it does not support.
    /// </para>
    /// </summary>
    [TestFixture]
    [Property("RFC", "4035 §5.3.4")]
    [Property("RFC", "4035 §5.4")]
    public class WildcardAnswerProofTests
    {

        #region Data

        private DNSSECSigningKey key = null!;

        // example.            SOA NS
        // *.example.          A
        // sub.example.        TXT
        // *.sub.example.      A
        // www.example.        A TXT
        private IDNSResourceRecord[] data  = null!;
        private IDNSResourceRecord[] chain = null!;

        private const DNSResourceRecordTypes A    = DNSResourceRecordTypes.A;
        private const DNSResourceRecordTypes AAAA = DNSResourceRecordTypes.AAAA;
        private const DNSResourceRecordTypes TXT  = DNSResourceRecordTypes.TXT;

        [OneTimeSetUp]
        public void SignTheZone()
        {

            key    = DNSSECSigningKey.Generate(DomainName.Parse("example"), 13, KeySigningKey: true);

            data   = [.. Signed("*.example.     300 IN A 192.0.2.66"),
                      .. Signed("*.sub.example. 300 IN A 192.0.2.99"),
                      .. Signed("www.example.   300 IN A 192.0.2.1")];

            chain  = [.. Signed("example.       300 IN NSEC *.example.     NS SOA RRSIG NSEC DNSKEY"),
                      .. Signed("*.example.     300 IN NSEC sub.example.   A RRSIG NSEC"),
                      .. Signed("sub.example.   300 IN NSEC *.sub.example. TXT RRSIG NSEC"),
                      .. Signed("*.sub.example. 300 IN NSEC www.example.   A RRSIG NSEC"),
                      .. Signed("www.example.   300 IN NSEC example.       A TXT RRSIG NSEC")];

        }

        [OneTimeTearDown]
        public void DropTheKey()
            => key.Dispose();

        private IDNSResourceRecord[] Signed(String Line)
        {

            var record = ADNSResourceRecord.ParseZoneFileString(Line);

            return [record,
                    DNSSECZoneSigner.SignRRSet([record],
                                               key,
                                               DateTime.UtcNow.AddDays(-1),
                                               DateTime.UtcNow.AddDays(14))];

        }

        /// <summary>The records at a name, as an answer that gives them another owner.</summary>
        private static IDNSResourceRecord[] As(String NewOwner, String Owner, IEnumerable<IDNSResourceRecord> Records)
            => [.. Records.Where (record => record.DomainName.FullName == Owner).
                           Select(record => ADNSResourceRecord.CloneWithOwner(record, DNSServiceName.Parse(NewOwner)))];

        private static DNSInfo Response(IEnumerable<IDNSResourceRecord>  Answers,
                                        IEnumerable<IDNSResourceRecord>  Authorities,
                                        DNSResponseCodes                 ResponseCode   = DNSResponseCodes.NoError)

            => new(new DNSServerConfig(IPv4Address.Localhost, IPPort.DNS),
                   0,
                   true, false, true, false,
                   ResponseCode,
                   [.. Answers],
                   [.. Authorities],
                   [],
                   true, false,
                   TimeSpan.FromSeconds(5),
                   TimeSpan.Zero);

        private Task<DNSSECValidationResult> Validate(DNSInfo Response, String? QName = null, DNSResourceRecordTypes QType = A)
        {

            var keySet     = new IDNSResourceRecord[] { key.DNSKEY };

            var validator  = new DNSSECValidator(
                                 new StubDnsClient().Answer(
                                     "example",
                                     DNSResourceRecordTypes.DNSKEY,
                                     key.DNSKEY,
                                     DNSSECZoneSigner.SignRRSet(keySet, key, DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(14))
                                 ),
                                 [DelegationSigner()]
                             );

            return validator.ValidateAsync(Response,
                                           QName is null ? null : (DomainName.ParseLenient(QName), QType));

        }

        /// <summary>RFC 4034 §5.1.4, computed here rather than asked of Hermod.</summary>
        private DS DelegationSigner()
        {

            var dnskey = key.DNSKEY;

            return new DS(DomainName.Parse("example"),
                          DNSQueryClasses.IN,
                          TimeSpan.FromDays(1),
                          DNSSECValidator.ComputeKeyTag(dnskey),
                          dnskey.Algorithm,
                          2,
                          SHA256.HashData([7, .. Encoding.ASCII.GetBytes("example"), 0,
                                           (Byte) (dnskey.Flags >> 8), (Byte) dnskey.Flags, dnskey.Protocol, dnskey.Algorithm,
                                           .. dnskey.PublicKey]));

        }

        #endregion


        #region An_Answer_BIND_Made_From_A_Wildcard_Needs_Its_Proof(...)

        /// <summary>
        /// The wildcards of two zones signed by BIND, one with NSEC and one with NSEC3. The
        /// whole chain beside the answer proves it, and without the chain, or with the
        /// records of it that say nothing about the name, it is not proven.
        /// </summary>
        [TestCase("dnssec.test",       TestName = "A_Wildcard_Answer_Needs_The_NSEC_That_Covers_The_Name",  Category = TestCategories.KnownIssue)]
        [TestCase("nsec3.dnssec.test", TestName = "A_Wildcard_Answer_Needs_The_NSEC3_That_Covers_The_Next_Closer_Name", Category = TestCategories.KnownIssue)]
        [Property("RFC", "5155 §8.8")]
        public async Task An_Answer_BIND_Made_From_A_Wildcard_Needs_Its_Proof(String Origin)
        {

            if (!SignedZoneFixture.IsAvailableFor(Origin))
                Assert.Ignore($"{Origin} is missing — run fixtures/zones/resign.sh (needs WSL + bind9utils).");

            var zone       = SignedZoneFixture.Load(Origin);

            var validator  = new DNSSECValidator(new StubDnsClient().Answer(Origin, DNSResourceRecordTypes.DNSKEY, zone.KeySetAnswer),
                                                 [zone.DelegationSigner]);

            var answer     = As($"b.wild.{Origin}.", $"*.wild.{Origin}.",
                                zone.Records.Where(record => record.Type == A || record is RRSIG { TypeCovered: A })).ToArray();

            Assert.That(answer, Has.Length.EqualTo(2), "the A record of the wildcard and its signature");

            var denial     = zone.Records.Where(record => record is NSEC or NSEC3 or RRSIG { TypeCovered: DNSResourceRecordTypes.NSEC or DNSResourceRecordTypes.NSEC3 }).
                                          ToArray();

            // The one record of the chain that is the proof, found by leaving it out.
            var needed     = new List<String>();

            foreach (var owner in denial.Select(record => record.DomainName.FullName).Distinct())
                if (await validator.ValidateAsync(Response(answer, denial.Where(record => record.DomainName.FullName != owner))) != DNSSECValidationResult.Secure)
                    needed.Add(owner);

            Assert.Multiple(async () => {

                Assert.That(await validator.ValidateAsync(Response(answer, denial)),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "the control: the answer with the whole chain beside it");

                Assert.That(await validator.ValidateAsync(Response(answer, [])),
                            Is.EqualTo(DNSSECValidationResult.Bogus),
                            "RFC 4035 §5.3.4: nothing shows that the name itself does not exist");

                Assert.That(needed, Has.Count.EqualTo(1),
                            "one record of the chain covers the name, and the others say nothing about it");

            });

        }

        #endregion

        #region A_Wildcards_Data_Is_Not_The_Answer_For_A_Name_That_Exists()

        /// <summary>
        /// The attack the proof is there for. The address of <c>www.example.</c> is 192.0.2.1,
        /// signed; whoever can write the answer puts the wildcard's there, with the
        /// wildcard's signature and every NSEC the zone has.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Wildcards_Data_Is_Not_The_Answer_For_A_Name_That_Exists()
        {

            Assert.Multiple(async () => {

                Assert.That(await Validate(Response(As("www.example.", "www.example.", data), [])),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "the control: what is at the name");

                Assert.That(await Validate(Response(As("foo.example.", "*.example.", data), chain)),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "and the wildcard, at a name it is for");

                Assert.That(await Validate(Response(As("www.example.", "*.example.", data), chain)),
                            Is.EqualTo(DNSSECValidationResult.Bogus),
                            "the name exists, and the wildcard does not apply to it");

            });

        }

        #endregion

        #region A_Wildcard_Further_Up_Does_Not_Answer_For_The_Closest_Enclosers()

        /// <summary>
        /// RFC 4592 §3.3.1: one wildcard may answer, that of the closest encloser. The name
        /// does not exist here, which an NSEC proves, and the same NSEC names
        /// <c>sub.example.</c> as its closest encloser.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("RFC", "4592 §3.3.1")]
        public async Task A_Wildcard_Further_Up_Does_Not_Answer_For_The_Closest_Enclosers()
        {

            Assert.Multiple(async () => {

                Assert.That(await Validate(Response(As("x.sub.example.", "*.sub.example.", data), chain)),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "the control: the wildcard of the closest encloser");

                Assert.That(await Validate(Response(As("x.sub.example.", "*.example.", data), chain)),
                            Is.EqualTo(DNSSECValidationResult.Bogus),
                            "a closer wildcard exists, and its data is another address");

            });

        }

        #endregion

        #region The_NSEC_Of_A_Wildcard_Does_Not_Speak_For_Other_Names()

        /// <summary>
        /// RFC 4035 §5.4: "If the number of labels in an authenticated NSEC RR's owner name
        /// equals the Labels field of the covering RRSIG RR, then the existence of the NSEC
        /// RR proves that wildcard expansion could not have been used to match the request."
        /// An NSEC is signed like everything else, so that of <c>*.example.</c> verifies
        /// under the name <c>www.example.</c> too, and there it denies the TXT record the
        /// name has.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        public async Task The_NSEC_Of_A_Wildcard_Does_Not_Speak_For_Other_Names()
        {

            Assert.Multiple(async () => {

                Assert.That(await Validate(Response([], chain), "www.example.", AAAA),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "the control: the name has no AAAA record, and its own NSEC says so");

                Assert.That(await Validate(Response([], As("www.example.", "*.example.", chain)), "www.example.", TXT),
                            Is.EqualTo(DNSSECValidationResult.Bogus),
                            "the name has a TXT record; the NSEC is that of the wildcard under another name");

            });

        }

        #endregion

        #region A_Name_A_Wildcard_Has_Data_For_Is_Not_Denied(...)

        /// <summary>
        /// RFC 4035 §5.4: "proving that the requested RRset does not exist also requires
        /// proving that no possible wildcard RRset exists that could have been used to
        /// generate a positive response." The zone has one for both names, and the NSEC at
        /// the wildcard lists the type: the chain proves that there is an answer.
        /// </summary>
        [TestCase("foo.example.",   TestName = "A_Denial_Is_Not_Proven_By_The_NSEC_Of_A_Wildcard_That_Has_The_Type",         Category = TestCategories.KnownIssue)]
        [TestCase("x.sub.example.", TestName = "A_Denial_Is_Not_Proven_Where_The_Closest_Enclosers_Wildcard_Has_The_Type", Category = TestCategories.KnownIssue)]
        public async Task A_Name_A_Wildcard_Has_Data_For_Is_Not_Denied(String QName)
        {

            Assert.Multiple(async () => {

                Assert.That(await Validate(Response([], chain), QName, AAAA),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "the control: neither the name nor the wildcard has this type");

                Assert.That(await Validate(Response([], chain, DNSResponseCodes.NameError), QName, A),
                            Is.EqualTo(DNSSECValidationResult.Bogus),
                            "the wildcard has an address for this name");

            });

        }

        #endregion

    }

}
