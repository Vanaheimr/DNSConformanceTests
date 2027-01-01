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
    /// Whether a validated answer is an answer to the question.
    ///
    /// <para>
    /// A signature proves whose record it is, and the validator has to see to the rest: that
    /// the records are those of the name that was asked for, or of the end of its aliases,
    /// and where there are none, that the zone says so (RFC 4035 §5.4). Every record in these
    /// responses is genuine and has a signature that verifies up to a trust anchor. The
    /// attacker here has a signed zone as well, <c>mallory.</c>, which is no forgery either.
    /// </para>
    /// </summary>
    [TestFixture]
    [Property("RFC", "4035 §5.4")]
    public class AnswerToTheQuestionTests
    {

        #region Data

        private const DNSResourceRecordTypes A     = DNSResourceRecordTypes.A;
        private const DNSResourceRecordTypes TLSA  = DNSResourceRecordTypes.TLSA;

        private DNSSECSigningKey bank    = null!;
        private DNSSECSigningKey mallory = null!;
        private DNSSECSigningKey open    = null!;

        private const String Good   = "_25._tcp.mail.bank.    300 IN TLSA 3 1 1 1111111111111111111111111111111111111111111111111111111111111111";
        private const String Other  = "_25._tcp.mail.mallory. 300 IN TLSA 3 1 1 6666666666666666666666666666666666666666666666666666666666666666";
        private const String Alias  = "_25._tcp.smtp.bank.    300 IN CNAME _25._tcp.mail.bank.";
        private const String Away   = "_25._tcp.old.bank.     300 IN CNAME gone.bank.";

        [OneTimeSetUp]
        public void MakeTheKeys()
        {
            bank     = DNSSECSigningKey.Generate(DomainName.Parse("bank"),    13, KeySigningKey: true);
            mallory  = DNSSECSigningKey.Generate(DomainName.Parse("mallory"), 13, KeySigningKey: true);
            open     = DNSSECSigningKey.Generate(DomainName.Parse("open.bank"), 13, KeySigningKey: true);
        }

        [OneTimeTearDown]
        public void DropTheKeys()
        {
            bank.   Dispose();
            mallory.Dispose();
            open.   Dispose();
        }

        private static RRSIG Sign(DNSSECSigningKey Key, params IDNSResourceRecord[] RRSet)
            => DNSSECZoneSigner.SignRRSet(RRSet, Key, DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(14));

        private static IDNSResourceRecord[] Signed(DNSSECSigningKey Key, String Line)
        {
            var record = ADNSResourceRecord.ParseZoneFileString(Line);
            return [record, Sign(Key, record)];
        }

        /// <summary>RFC 4034 §5.1.4, computed here rather than asked of Hermod.</summary>
        private static DS DelegationSigner(DNSSECSigningKey Key, String Zone)
            => DelegationSigner(Key.DNSKEY, Zone);

        private static DS DelegationSigner(DNSKEY Key, String Zone)

            => new (DomainName.Parse(Zone),
                    DNSQueryClasses.IN,
                    TimeSpan.FromDays(1),
                    DNSSECValidator.ComputeKeyTag(Key),
                    Key.Algorithm,
                    2,
                    SHA256.HashData([(Byte) Zone.Length, .. Encoding.ASCII.GetBytes(Zone), 0,
                                     (Byte) (Key.Flags >> 8), (Byte) Key.Flags, Key.Protocol, Key.Algorithm,
                                     .. Key.PublicKey]));

        private Task<DNSSECValidationResult> Validate(String                            QName,
                                                      IEnumerable<IDNSResourceRecord>   Answers,
                                                      IEnumerable<IDNSResourceRecord>?  Authorities   = null,
                                                      DNSResourceRecordTypes            QType         = TLSA)
        {

            // open.bank. is a delegation without a DS record, proven by the parent. It is signed
            // all the same, with a key nobody has to trust.
            var dns       = new StubDnsClient().
                                Answer   ("bank",      DNSResourceRecordTypes.DNSKEY, bank.   DNSKEY, Sign(bank,    bank.   DNSKEY)).
                                Answer   ("mallory",   DNSResourceRecordTypes.DNSKEY, mallory.DNSKEY, Sign(mallory, mallory.DNSKEY)).
                                Answer   ("open.bank", DNSResourceRecordTypes.DNSKEY, open.   DNSKEY, Sign(open,    open.   DNSKEY)).
                                Authority("open.bank", DNSResourceRecordTypes.DS,     Signed(bank, "open.bank. 300 IN NSEC bank. NS RRSIG NSEC"));

            var response  = new DNSInfo(
                                new DNSServerConfig(IPv4Address.Localhost, IPPort.DNS),
                                0,
                                true, false, true, false,
                                DNSResponseCodes.NoError,
                                [.. Answers],
                                [.. Authorities ?? []],
                                [],
                                true, false,
                                TimeSpan.FromSeconds(5),
                                TimeSpan.Zero
                            );

            return new DNSSECValidator(dns, [DelegationSigner(bank, "bank"), DelegationSigner(mallory, "mallory")]).
                       ValidateAsync(response, (DomainName.ParseLenient(QName), QType));

        }

        #endregion


        #region Signed_Records_Of_Another_Name_Are_No_Answer()

        /// <summary>
        /// The certificate association of a mail server is asked for, and the response has
        /// the one of another mail server, signed by the zone of that one. A caller that takes
        /// the TLSA records of a Secure response connects to the wrong server and finds the
        /// certificate in order (RFC 7672 §2.2).
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        public async Task Signed_Records_Of_Another_Name_Are_No_Answer()
        {

            Assert.Multiple(async () => {

                Assert.That(await Validate("_25._tcp.mail.bank.", Signed(bank, Good)),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "the control: the record of the name that was asked for");

                Assert.That(await Validate("_25._tcp.mail.mallory.", Signed(mallory, Other)),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "the control: the other zone's record is in order, where it was asked for");

                Assert.That(await Validate("_25._tcp.mail.bank.", Signed(mallory, Other)),
                            Is.EqualTo(DNSSECValidationResult.Bogus),
                            "and no answer about the bank's mail server");

                Assert.That(await Validate("_25._tcp.mail.bank.", [.. Signed(bank, Good), .. Signed(mallory, Other)]),
                            Is.EqualTo(DNSSECValidationResult.Bogus),
                            "nor is it one beside the record that was asked for");

            });

        }

        #endregion

        #region The_CNAME_Of_A_Redirection_Is_An_Answer_To_The_Question_For_It()

        /// <summary>
        /// A CNAME below a DNAME has no signature of its own, and the DNAME it follows from
        /// is part of the answer: that "the CNAME was properly synthesized is sufficient
        /// proof" (RFC 6672 §5.3.1). The question may be for the CNAME itself, whose chain
        /// ends where it begins.
        /// </summary>
        [Test]
        [Property("RFC", "6672 §5.3.1")]
        public async Task The_CNAME_Of_A_Redirection_Is_An_Answer_To_The_Question_For_It()
        {

            var dname  = Signed(bank, "old.bank. 300 IN DNAME new.bank.");
            var cname  = ADNSResourceRecord.ParseZoneFileString("www.old.bank. 300 IN CNAME www.new.bank.");
            var wrong  = ADNSResourceRecord.ParseZoneFileString("www.old.bank. 300 IN CNAME www.mallory.");

            Assert.Multiple(async () => {

                Assert.That(await Validate("www.old.bank.", [.. dname, cname], QType: DNSResourceRecordTypes.CNAME),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "the redirection is signed, and the CNAME is what follows from it");

                Assert.That(await Validate("www.old.bank.", [.. dname, wrong], QType: DNSResourceRecordTypes.CNAME),
                            Is.EqualTo(DNSSECValidationResult.Bogus),
                            "the control: this CNAME does not follow from it");

            });

        }

        #endregion

        #region A_Zone_Cannot_Sign_For_A_Name_That_Only_Looks_Like_Its_Own()

        /// <summary>
        /// The RRSIG's signer has to be "the name of the zone that contains the RRset"
        /// (RFC 4035 §5.3.1). The name <c>a\.mallory.</c> has one label, "a.mallory", and is
        /// the root's to have; the zone <c>mallory.</c> is somebody else's.
        /// </summary>
        [Test]
        [Property("RFC", "4035 §5.3.1; 1035 §5.1")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Zone_Cannot_Sign_For_A_Name_That_Only_Looks_Like_Its_Own()
        {

            Assert.Multiple(async () => {

                Assert.That(await Validate("a.mallory.", Signed(mallory, "a.mallory. 300 IN A 192.0.2.66"), QType: A),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "the control: a name of the zone");

                Assert.That(await Validate("a\\.mallory.", Signed(mallory, "a\\.mallory. 300 IN A 192.0.2.66"), QType: A),
                            Is.Not.EqualTo(DNSSECValidationResult.Secure),
                            "the dot is part of the label");

            });

        }

        #endregion

        #region The_End_Of_An_Alias_Chain_Cannot_Be_Taken_Away()

        /// <summary>
        /// An alias is signed for itself. What is at the end of it is another RRset, and a
        /// response without that one says "there is none", which the zone of the last name
        /// has to prove like any other denial. Without the proof the record was taken away:
        /// for DANE, TLS that nobody checks.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        public async Task The_End_Of_An_Alias_Chain_Cannot_Be_Taken_Away()
        {

            // In the canonical order of RFC 4034 §6.1, gone.bank. and *.bank. come after the
            // apex and before the first name below mail.bank.
            var gone = Signed(bank, "bank. 300 IN NSEC _25._tcp.mail.bank. NS SOA RRSIG NSEC DNSKEY");

            Assert.Multiple(async () => {

                Assert.That(await Validate("_25._tcp.smtp.bank.", [.. Signed(bank, Alias), .. Signed(bank, Good)]),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "the control: the alias and the record at its end");

                Assert.That(await Validate("_25._tcp.old.bank.", Signed(bank, Away), gone),
                            Is.EqualTo(DNSSECValidationResult.Secure),
                            "the control: nothing at the end, and the NSEC that proves it");

                Assert.That(await Validate("_25._tcp.smtp.bank.", Signed(bank, Alias)),
                            Is.EqualTo(DNSSECValidationResult.Bogus),
                            "the alias alone: nobody says that there is no TLSA record at the end");

                Assert.That(await Validate("_25._tcp.smtp.bank.", Signed(bank, Alias), gone),
                            Is.EqualTo(DNSSECValidationResult.Bogus),
                            "nor does a genuine NSEC about other names");

            });

        }

        #endregion

        #region An_Alias_Out_Of_The_Signed_Tree_Is_Insecure()

        /// <summary>
        /// The other direction: an alias into an unsigned zone that has nothing there is not
        /// an attack. No proof can be had of it, and the parent proves why.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        public async Task An_Alias_Out_Of_The_Signed_Tree_Is_Insecure()

            => Assert.That(await Validate("_25._tcp.smtp.bank.", Signed(bank, "_25._tcp.smtp.bank. 300 IN CNAME nothing.open.bank.")),
                           Is.EqualTo(DNSSECValidationResult.Insecure),
                           "the last name lies in a zone that is not signed, which the DS query proves");

        #endregion

        #region An_Unsigned_Alias_Into_A_Signed_Zone_Is_Insecure()

        /// <summary>
        /// And from an unsigned zone into a signed one: the denial at the end is proven, and
        /// it is one about the last name. Read as one about the name that was asked for, it
        /// proves nothing, and an honest answer was Bogus.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        public async Task An_Unsigned_Alias_Into_A_Signed_Zone_Is_Insecure()

            => Assert.That(await Validate("a.open.bank.",
                                          [ADNSResourceRecord.ParseZoneFileString("a.open.bank. 300 IN CNAME gone.bank.")],
                                          Signed(bank, "bank. 300 IN NSEC _25._tcp.mail.bank. NS SOA RRSIG NSEC DNSKEY"),
                                          A),
                           Is.EqualTo(DNSSECValidationResult.Insecure),
                           "nobody signed the alias, and nobody had to");

        #endregion

        #region A_Zone_Denies_Only_The_Names_Within_It(...)

        /// <summary>
        /// The last NSEC record of a zone covers every name behind it and every name before
        /// its apex, other zones' included. And the owner of a zone can have an NSEC3 record
        /// with the hash of any name there is in front. Both are genuine, and say nothing
        /// about a name of another zone: "A resolver can use authenticated NSEC RRs to prove
        /// that an RRset is not present in a signed zone" (RFC 4035 §5.4), which is the one
        /// they are from.
        /// </summary>
        [TestCase("bank",      false, DNSSECValidationResult.Secure, TestName = "A_Zone_Denies_Only_The_Names_Within_It(the control: its own, NSEC)")]
        [TestCase("bank",      true,  DNSSECValidationResult.Secure, TestName = "A_Zone_Denies_Only_The_Names_Within_It(the control: its own, NSEC3)")]
        [TestCase("mallory",   false, DNSSECValidationResult.Bogus,  TestName = "A_Zone_Denies_Only_The_Names_Within_It(another zone, NSEC)",   Category = TestCategories.KnownIssue)]
        [TestCase("mallory",   true,  DNSSECValidationResult.Bogus,  TestName = "A_Zone_Denies_Only_The_Names_Within_It(another zone, NSEC3)",  Category = TestCategories.KnownIssue)]
        [TestCase("open.bank", false, DNSSECValidationResult.Bogus,  TestName = "A_Zone_Denies_Only_The_Names_Within_It(a zone without a DS)",  Category = TestCategories.KnownIssue)]
        public async Task A_Zone_Denies_Only_The_Names_Within_It(String Zone, Boolean Hashed, DNSSECValidationResult Verdict)
        {

            const String qname = "_25._tcp.mail.bank.";

            var key     = Zone switch { "bank" => bank, "mallory" => mallory, _ => open };

            var denial  = Hashed
                              ? $"{NSEC3HashOf(qname)}.{Zone}. 300 IN NSEC3 1 0 0 - {new String('0', 32)} A"
                              : Zone == "bank"
                                    ? $"{qname} 300 IN NSEC bank. A RRSIG NSEC"
                                    : $"z.{Zone}. 300 IN NSEC {Zone}. A RRSIG NSEC";

            Assert.That(await Validate(qname, [], Signed(key, denial)), Is.EqualTo(Verdict));

        }

        /// <summary>RFC 5155 §5 without salt and with no additional iteration, in the alphabet of RFC 4648 §7.</summary>
        private static String NSEC3HashOf(String Name)
        {

            Byte[] wire  = [.. Name.TrimEnd('.').Split('.').SelectMany(label => (Byte[]) [(Byte) label.Length, .. Encoding.ASCII.GetBytes(label)]), 0];
            var    bits  = String.Concat(SHA1.HashData(wire).Select(octet => Convert.ToString(octet, 2).PadLeft(8, '0')));

            return String.Concat(Enumerable.Range(0, 32).Select(i => "0123456789abcdefghijklmnopqrstuv"[Convert.ToInt32(bits.Substring(5 * i, 5), 2)]));

        }

        #endregion

        #region A_Signed_Record_Without_A_DS_Does_Not_Excuse_The_Others(...)

        /// <summary>
        /// open.bank. is signed and has no DS record: what is there is Insecure, whoever signed
        /// it. That is no verdict on the alias that leads there. It is a name of bank., has
        /// no signature, and so is a forgery.
        /// </summary>
        [TestCase(true,  DNSSECValidationResult.Insecure, TestName = "A_Signed_Record_Without_A_DS_Does_Not_Excuse_The_Others(the control: the alias is signed)")]
        [TestCase(false, DNSSECValidationResult.Bogus,    TestName = "A_Signed_Record_Without_A_DS_Does_Not_Excuse_The_Others(the alias is not signed)", Category = TestCategories.KnownIssue)]
        public async Task A_Signed_Record_Without_A_DS_Does_Not_Excuse_The_Others(Boolean WithItsSignature, DNSSECValidationResult Verdict)
        {

            var alias  = Signed(bank, "_25._tcp.mail.bank. 300 IN CNAME x.open.bank.");
            var end    = Signed(open, "x.open.bank. 300 IN TLSA 3 1 1 6666666666666666666666666666666666666666666666666666666666666666");

            Assert.That(await Validate("_25._tcp.mail.bank.", [.. WithItsSignature ? alias : alias[..1], .. end]),
                        Is.EqualTo(Verdict));

        }

        #endregion

        #region An_Alias_From_A_Wildcard_Into_Another_Zone_Has_Two_Proofs()

        /// <summary>
        /// The first zone proves that there is no name closer than its wildcard, with NSEC3;
        /// the second that the name at the end is not there, with NSEC. Each is about its own
        /// zone, and neither has to be one about the other.
        /// </summary>
        [Test]
        public async Task An_Alias_From_A_Wildcard_Into_Another_Zone_Has_Two_Proofs()
        {

            var wildcard  = Signed(bank, "*.any.bank. 300 IN CNAME gone.mallory.").
                                Select(record => ADNSResourceRecord.CloneWithOwner(record, DNSServiceName.Parse("x.any.bank.")));

            var proofs    = new[] {
                                Signed(bank,    $"{new String('0', 32)}.bank. 300 IN NSEC3 1 0 0 - {new String('v', 32)} A RRSIG"),
                                Signed(mallory, "mallory. 300 IN NSEC z.mallory. NS SOA RRSIG NSEC DNSKEY")
                            };

            Assert.Multiple(async () => {

                Assert.That(await Validate("x.any.bank.", wildcard, [.. proofs[0], .. proofs[1]], A), Is.EqualTo(DNSSECValidationResult.Secure));
                Assert.That(await Validate("x.any.bank.", wildcard, [.. proofs[1], .. proofs[0]], A), Is.EqualTo(DNSSECValidationResult.Secure), "in whatever order");

            });

        }

        #endregion

        #region A_DNAME_That_Makes_The_Name_Too_Long_Is_The_Answer()

        /// <summary>
        /// "The DNAME record and its signature (if the zone is signed) are included in the
        /// answer as proof for the YXDOMAIN (value 6) RCODE" (RFC 6672 §2.2).
        /// </summary>
        [Test]
        [Property("RFC", "6672 §2.2")]
        public async Task A_DNAME_That_Makes_The_Name_Too_Long_Is_The_Answer()
        {

            var label  = new String('a', 60);
            var dname  = Signed(bank, $"old.bank. 300 IN DNAME {label}.{label}.bank.");

            Assert.That(await Validate($"{label}.{label}.{label}.old.bank.", dname, null, A),
                        Is.EqualTo(DNSSECValidationResult.Secure));

        }

        #endregion

        #region One_Valid_Signature_Is_Enough(Broken, Denial)

        /// <summary>
        /// "a resolver SHOULD accept any valid RRSIG as sufficient, and only determine that an
        /// RRset is Bogus if all RRSIGs fail validation" (RFC 6840 §5.4). A zone that changes its
        /// key signs with two for a while, and a cache has the keys of the day before; and a
        /// resolver that wants all of them "is also vulnerable to malicious insertion of gibberish
        /// signatures".
        /// </summary>
        [Test]
        [Property("RFC", "6840 §5.4")]
        [Category(TestCategories.KnownIssue)]
        public async Task One_Valid_Signature_Is_Enough([Values("expired", "of other data", "of a key that is not there")]  String   Broken,
                                                        [Values(false, true)]                                               Boolean  Denial)
        {

            using var gone  = DNSSECSigningKey.Generate(DomainName.Parse("bank"), 13, KeySigningKey: true);

            var line        = Denial
                                  ? "bank. 300 IN NSEC _25._tcp.mail.bank. NS SOA RRSIG NSEC DNSKEY"
                                  : Good;
            var record      = ADNSResourceRecord.ParseZoneFileString(line);

            var broken      = Broken switch {
                                  "expired"        => DNSSECZoneSigner.SignRRSet([record], bank, DateTime.UtcNow.AddDays(-30), DateTime.UtcNow.AddDays(-1)),
                                  "of other data"  => Sign(bank, ADNSResourceRecord.ParseZoneFileString(Denial
                                                                                                            ? "bank. 300 IN NSEC a.bank. NS SOA RRSIG NSEC DNSKEY"
                                                                                                            : Good.Replace("1111", "2222"))),
                                  _                => Sign(gone, record)
                              };

            Task<DNSSECValidationResult> With(params IDNSResourceRecord[] Records)
                => Denial
                       ? Validate("gone.bank.",          [], Records)
                       : Validate("_25._tcp.mail.bank.", Records);

            Assert.Multiple(async () => {

                Assert.That(await With(record, Sign(bank, record)),          Is.EqualTo(DNSSECValidationResult.Secure), "the control: the valid one alone");
                Assert.That(await With(record, broken),                      Is.EqualTo(DNSSECValidationResult.Bogus),  "the control: the broken one alone");

                Assert.That(await With(record, broken, Sign(bank, record)),  Is.EqualTo(DNSSECValidationResult.Secure), "the broken one first");
                Assert.That(await With(record, Sign(bank, record), broken),  Is.EqualTo(DNSSECValidationResult.Secure), "the valid one first");

            });

        }

        #endregion

        #region A_Signature_Counts_Only_With_A_Key_For_It(Flags, Protocol, Algorithm, TagOffset, Verdict)

        /// <summary>
        /// "The RRSIG RR's Signer's Name, Algorithm, and Key Tag fields MUST match the owner name,
        /// algorithm, and key tag for some DNSKEY RR in the zone's apex DNSKEY RRset", and that key
        /// "MUST have the Zone Flag bit (DNSKEY RDATA Flag bit 7) set" (RFC 4035 §5.3.1). A key with
        /// another protocol than 3 is "treated as invalid" (RFC 4034 §2.1.2), and the other bits of
        /// the flags change nothing.
        ///
        /// The numbers alone are wrong here: each signature verifies with the octets of its key. The
        /// key signs the answer once, and once the keys of the zone, for a DS record that names it.
        /// </summary>
        [TestCase((UInt16) 0x0100, (Byte) 3, (Byte)  8, 0, DNSSECValidationResult.Secure, TestName = "a zone key")]
        [TestCase((UInt16) 0x0101, (Byte) 3, (Byte)  8, 0, DNSSECValidationResult.Secure, TestName = "a zone key, and a secure entry point")]
        [TestCase((UInt16) 0x0102, (Byte) 3, (Byte)  8, 0, DNSSECValidationResult.Secure, TestName = "a zone key with a reserved bit")]
        [TestCase((UInt16) 0x0000, (Byte) 3, (Byte)  8, 0, DNSSECValidationResult.Bogus,  TestName = "no zone key")]
        [TestCase((UInt16) 0x0001, (Byte) 3, (Byte)  8, 0, DNSSECValidationResult.Bogus,  TestName = "a secure entry point that is no zone key")]
        [TestCase((UInt16) 0x0100, (Byte) 2, (Byte)  8, 0, DNSSECValidationResult.Bogus,  TestName = "a key of another protocol")]
        [TestCase((UInt16) 0x0100, (Byte) 3, (Byte) 10, 0, DNSSECValidationResult.Bogus,  TestName = "a key for another algorithm")]
        [TestCase((UInt16) 0x0100, (Byte) 3, (Byte)  8, 1, DNSSECValidationResult.Bogus,  TestName = "a key with another tag")]
        [Property("RFC", "4035 §5.3.1; 4034 §2.1.1, §2.1.2")]
        public async Task A_Signature_Counts_Only_With_A_Key_For_It(UInt16                  Flags,
                                                                    Byte                    Protocol,
                                                                    Byte                    Algorithm,
                                                                    Int32                   TagOffset,
                                                                    DNSSECValidationResult  Verdict)
        {

            // RSA, because its public keys look alike for the algorithms 8 and 10.
            using var rsa    = DNSSECSigningKey.Generate(DomainName.Parse("bank"), 8);

            var published    = new DNSKEY(
                                   DomainName.Parse("bank"),
                                   DNSQueryClasses.IN,
                                   rsa.DNSKEY.TimeToLive,
                                   Flags,
                                   Protocol,
                                   Algorithm,
                                   rsa.DNSKEY.PublicKey
                               );

            RRSIG SignWithIt(params IDNSResourceRecord[] RRSet)
            {

                var signature  = Sign(rsa, RRSet);

                RRSIG With(Byte[] Octets)
                    => new (DomainName.ParseLenient(signature.DomainName.FullName),
                            DNSQueryClasses.IN,
                            signature.TimeToLive,
                            signature.TypeCovered,
                            8,
                            signature.Labels,
                            signature.OriginalTTL,
                            signature.SignatureExpiration,
                            signature.SignatureInception,
                            (UInt16) (DNSSECValidator.ComputeKeyTag(published) + TagOffset),
                            signature.SignerName,
                            Octets);

                return With(rsa.Sign(DNSSECCanonical.SignedData(RRSet, With([]))));

            }

            async Task<DNSSECValidationResult> VerdictOn(RRSIG OfTheKeys, DNSKEY Named, Func<IDNSResourceRecord, RRSIG> SignTheAnswer)
            {

                var record     = ADNSResourceRecord.ParseZoneFileString(Good);

                var response   = new DNSInfo(
                                     new DNSServerConfig(IPv4Address.Localhost, IPPort.DNS),
                                     0,
                                     true, false, true, false,
                                     DNSResponseCodes.NoError,
                                     [record, SignTheAnswer(record)],
                                     [],
                                     [],
                                     true, false,
                                     TimeSpan.FromSeconds(5),
                                     TimeSpan.Zero
                                 );

                var dns        = new StubDnsClient().
                                     Answer("bank", DNSResourceRecordTypes.DNSKEY, bank.DNSKEY, published, OfTheKeys);

                return await new DNSSECValidator(dns, [DelegationSigner(Named, "bank")]).
                                 ValidateAsync(response, (DomainName.ParseLenient("_25._tcp.mail.bank."), TLSA));

            }

            Assert.Multiple(async () => {

                Assert.That(await VerdictOn(Sign(bank, bank.DNSKEY, published), bank.DNSKEY, record => SignWithIt(record)),
                            Is.EqualTo(Verdict), "the key signs the answer");

                Assert.That(await VerdictOn(SignWithIt(bank.DNSKEY, published), published,   record => Sign(bank, record)),
                            Is.EqualTo(Verdict), "the key signs the keys");

            });

        }

        #endregion

        #region A_Hash_That_Is_Repeated_Too_Often_Proves_Nothing(Iterations, Verdict)

        /// <summary>
        /// The owner of a zone says how often a validator has to hash each name, up to 65,535
        /// times. RFC 9276 §3.2 lets a validator "return an insecure response" for too many, once
        /// it has seen that the signature is right.
        /// </summary>
        [TestCase((UInt16)   0,  true,  DNSSECValidationResult.Secure)]
        [TestCase((UInt16) 100,  true,  DNSSECValidationResult.Secure)]
        [TestCase((UInt16) 101,  true,  DNSSECValidationResult.Insecure, Category = TestCategories.KnownIssue)]
        [TestCase((UInt16) 101,  false, DNSSECValidationResult.Bogus)]
        [Property("RFC", "9276 §3.2; 5155 §10.3")]
        public async Task A_Hash_That_Is_Repeated_Too_Often_Proves_Nothing(UInt16 Iterations, Boolean IsSigned, DNSSECValidationResult Verdict)
        {

            // One NSEC3 is the whole chain: its span is every hash but that of bank.
            var owner   = HashOfTheApex(Iterations);

            var nsec3   = ADNSResourceRecord.ParseZoneFileString($"{owner}.bank. 300 IN NSEC3 1 0 {Iterations} - {owner} NS SOA RRSIG DNSKEY NSEC3PARAM");
            var other   = ADNSResourceRecord.ParseZoneFileString($"{owner}.bank. 300 IN NSEC3 1 0 {Iterations} - {owner} NS SOA RRSIG DNSKEY");

            Assert.That(await Validate("gone.bank.", [], [nsec3, Sign(bank, IsSigned ? nsec3 : other)]),
                        Is.EqualTo(Verdict));

        }


        /// <summary>RFC 5155 §5 without a salt, for bank., in the alphabet of RFC 4648 §7.</summary>
        private static String HashOfTheApex(UInt16 Iterations = 0)
        {

            var hash = SHA1.HashData([4, .. "bank"u8, 0]);

            for (var i = 0; i < Iterations; i++)
                hash = SHA1.HashData(hash);

            var bits = String.Concat(hash.Select(octet => Convert.ToString(octet, 2).PadLeft(8, '0')));

            return String.Concat(bits.Chunk(5).Select(five => "0123456789abcdefghijklmnopqrstuv"[Convert.ToInt32(new String(five), 2)]));

        }

        #endregion

        #region An_NSEC3_That_Is_Not_Understood_Is_Ignored(Algorithm, Flags, Beside, Verdict)

        /// <summary>
        /// "A validator MUST ignore NSEC3 RRs with unknown hash types" and "with a Flag fields
        /// value other than zero or one" (RFC 5155 §8.1, §8.2). Whatever a later flag means, a
        /// span with it is not known to be a denial. And to ignore a record is to read the
        /// others as if it was not there.
        /// </summary>
        [TestCase(1,   0, false, DNSSECValidationResult.Secure,   TestName = "An_NSEC3_That_Is_Not_Understood_Is_Ignored(the control: a denial)")]
        [TestCase(1,   1, false, DNSSECValidationResult.Insecure, TestName = "An_NSEC3_That_Is_Not_Understood_Is_Ignored(the control: an opt-out)")]
        [TestCase(1,   2, false, DNSSECValidationResult.Bogus,    TestName = "An_NSEC3_That_Is_Not_Understood_Is_Ignored(another flag)",              Category = TestCategories.KnownIssue)]
        [TestCase(1, 255, false, DNSSECValidationResult.Bogus,    TestName = "An_NSEC3_That_Is_Not_Understood_Is_Ignored(all flags)",                 Category = TestCategories.KnownIssue)]
        [TestCase(2,   0, false, DNSSECValidationResult.Bogus,    TestName = "An_NSEC3_That_Is_Not_Understood_Is_Ignored(another hash)")]
        [TestCase(2,   0, true,  DNSSECValidationResult.Secure,   TestName = "An_NSEC3_That_Is_Not_Understood_Is_Ignored(another hash before a denial)", Category = TestCategories.KnownIssue)]
        [TestCase(1,   2, true,  DNSSECValidationResult.Secure,   TestName = "An_NSEC3_That_Is_Not_Understood_Is_Ignored(another flag before a denial)")]
        [Property("RFC", "5155 §8.1, §8.2")]
        public async Task An_NSEC3_That_Is_Not_Understood_Is_Ignored(Int32 Algorithm, Int32 Flags, Boolean Beside, DNSSECValidationResult Verdict)
        {

            var owner   = HashOfTheApex();
            var nsec3   = ADNSResourceRecord.ParseZoneFileString($"{owner}.bank. 300 IN NSEC3 1 0 0 - {owner} NS SOA RRSIG DNSKEY NSEC3PARAM");

            // Beside the denial, at another hash of the zone.
            var at      = Beside ? new String('0', 32) : owner;
            var odd     = ADNSResourceRecord.ParseZoneFileString($"{at}.bank. 300 IN NSEC3 {Algorithm} {Flags} 0 - {at} NS SOA RRSIG DNSKEY NSEC3PARAM");

            Assert.That(await Validate("gone.bank.", [], [odd, Sign(bank, odd), .. Beside ? [nsec3, Sign(bank, nsec3)] : Array.Empty<IDNSResourceRecord>()]),
                        Is.EqualTo(Verdict));

        }

        #endregion

        #region A_Denial_Does_Not_Keep_A_Validator_Busy()

        /// <summary>
        /// A name of 120 labels has as many ancestors to look for, each with 65,536 hashes.
        /// </summary>
        [Test]
        [Property("RFC", "9276 §3.2")]
        [Category(TestCategories.KnownIssue)]
        public void A_Denial_Does_Not_Keep_A_Validator_Busy()
        {

            var name   = DomainName.Parse(String.Concat(Enumerable.Repeat("a.", 119)) + "bank.");
            var clock  = System.Diagnostics.Stopwatch.StartNew();

            DenialOfExistenceValidator.Verify(
                name,
                A,
                [ ADNSResourceRecord.ParseZoneFileString($"{new String('0', 32)}.bank. 300 IN NSEC3 1 0 65535 - {new String('1', 32)} A") ]
            );

            Assert.That(clock.Elapsed, Is.LessThan(TimeSpan.FromMilliseconds(500)), "seven million hashes for one answer");

        }

        #endregion

    }

}
