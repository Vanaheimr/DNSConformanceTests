using System.Security.Cryptography;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;

namespace DNSConformance.Dnssec.Tests
{

    /// <summary>
    /// What the NSEC or NSEC3 record of a zone cut, or of a DNAME, may be used for.
    ///
    /// <para>
    /// RFC 6840 §4.1 closes a hole of RFC 4035 §5.4, which "would allow a validator to
    /// interpret an NSEC or NSEC3 RR from an ancestor zone as proving the nonexistence of
    /// an RR in a child zone". The parent's record at a delegation lists NS and nothing of
    /// what the child holds, and its span goes from the delegation to the next name of the
    /// parent, over everything below it. Both are genuine and signed, and every resolver
    /// gets them with every referral to an unsigned zone.
    /// </para>
    /// </summary>
    [TestFixture]
    [Property("RFC", "6840 §4.1")]
    public class DenialScopeTests
    {

        #region Data

        private static readonly Byte[] Salt = Convert.FromHexString("aabbccdd");

        private static NSEC Nsec(String Line)
            => (NSEC) ADNSResourceRecord.ParseZoneFileString(Line);

        // example. has a zone cut and a DNAME.
        private static readonly IDNSResourceRecord[] chain = [
            Nsec("example.     300 IN NSEC cut.example. NS SOA RRSIG NSEC DNSKEY"),
            Nsec("cut.example. 300 IN NSEC d.example.   NS RRSIG NSEC"),
            Nsec("d.example.   300 IN NSEC www.example. A DNAME RRSIG NSEC"),
            Nsec("www.example. 300 IN NSEC example.     A RRSIG NSEC")
        ];

        /// <summary>RFC 5155 §5 with no extra iterations, over the canonical form of RFC 4034 §6.2.</summary>
        private static Byte[] Hash(String Name)
        {

            var wire = new MemoryStream();

            foreach (var label in Name.TrimEnd('.').Split('.'))
            {
                wire.WriteByte((Byte) label.Length);
                wire.Write(Encoding.ASCII.GetBytes(label));
            }

            wire.WriteByte(0x00);
            wire.Write(Salt);

            return SHA1.HashData(wire.ToArray());

        }

        /// <summary>The same zone with NSEC3, in the order of the hashes.</summary>
        private static IDNSResourceRecord[] Chain3()
        {

            var names = new (Byte[] Hash, String Types)[] {
                            (Hash("example."),     "NS SOA RRSIG DNSKEY NSEC3PARAM"),
                            (Hash("cut.example."), "NS"),
                            (Hash("d.example."),   "A DNAME RRSIG"),
                            (Hash("www.example."), "A RRSIG")
                        }.OrderBy(name => Convert.ToHexString(name.Hash), StringComparer.Ordinal).ToArray();

            return [.. names.Select((name, i) => ADNSResourceRecord.ParseZoneFileString(
                                                     $"{NSEC3.Base32HexEncode(name.Hash)}.example. 300 IN NSEC3 1 0 0 aabbccdd " +
                                                     $"{NSEC3.Base32HexEncode(names[(i + 1) % names.Length].Hash)} {name.Types}"))];

        }

        private static DenialOfExistence Verify(String QName, DNSResourceRecordTypes QType, Boolean NSEC3)
            => DenialOfExistenceValidator.Verify(DomainName.ParseLenient(QName), QType, NSEC3 ? Chain3() : chain);

        #endregion


        #region The_Record_Of_A_Zone_Cut_Denies_DS_And_Nothing_Else(...)

        /// <summary>
        /// "Ancestor delegation NSEC or NSEC3 RRs MUST NOT be used to assume nonexistence of
        /// any RRs below that zone cut, which include all RRs at that (original) owner name
        /// other than DS RRs, and all RRs below that owner name regardless of type."
        /// </summary>
        [TestCase(false, TestName = "The_NSEC_Of_A_Zone_Cut_Denies_DS_And_Nothing_Else",  Category = TestCategories.KnownIssue)]
        [TestCase(true,  TestName = "The_NSEC3_Of_A_Zone_Cut_Denies_DS_And_Nothing_Else", Category = TestCategories.KnownIssue)]
        public void The_Record_Of_A_Zone_Cut_Denies_DS_And_Nothing_Else(Boolean NSEC3)
        {

            Assert.Multiple(() => {

                Assert.That(Verify("cut.example.", DNSResourceRecordTypes.DS, NSEC3),
                            Is.EqualTo(DenialOfExistence.NoDataForType),
                            "the control: DS is the parent's to hold, and it says there is none");

                Assert.That(Verify("nx.example.", DNSResourceRecordTypes.A, NSEC3),
                            Is.EqualTo(DenialOfExistence.NameDoesNotExist),
                            "and a name of the zone itself is denied");

                Assert.That(Verify("cut.example.", DNSResourceRecordTypes.A, NSEC3),
                            Is.EqualTo(DenialOfExistence.NotProven),
                            "what the child holds at its apex is not in the parent's record");

                Assert.That(Verify("www.cut.example.", DNSResourceRecordTypes.A, NSEC3),
                            Is.EqualTo(DenialOfExistence.NotProven),
                            "nor does the parent's chain say anything about a name below the cut");

                Assert.That(Verify("www.cut.example.", DNSResourceRecordTypes.DS, NSEC3),
                            Is.EqualTo(DenialOfExistence.NotProven),
                            "regardless of type");

            });

        }

        #endregion

        #region The_Record_Of_A_DNAME_Denies_No_Name_Below_It(...)

        /// <summary>
        /// "An NSEC or NSEC3 RR with the DNAME bit set MUST NOT be used to assume the
        /// nonexistence of any subdomain of that NSEC/NSEC3 RR's (original) owner name."
        /// RFC 6672 §5.3.4.1 has the example: without the DNAME in it, such an answer is the
        /// redirection taken away.
        /// </summary>
        [TestCase(false, TestName = "The_NSEC_Of_A_DNAME_Denies_No_Name_Below_It",  Category = TestCategories.KnownIssue)]
        [TestCase(true,  TestName = "The_NSEC3_Of_A_DNAME_Denies_No_Name_Below_It", Category = TestCategories.KnownIssue)]
        [Property("RFC", "6672 §5.3.4.1")]
        public void The_Record_Of_A_DNAME_Denies_No_Name_Below_It(Boolean NSEC3)
        {

            Assert.Multiple(() => {

                Assert.That(Verify("d.example.", DNSResourceRecordTypes.AAAA, NSEC3),
                            Is.EqualTo(DenialOfExistence.NoDataForType),
                            "the control: the name of the DNAME itself is not redirected (§2.3)");

                Assert.That(Verify("foo.d.example.", DNSResourceRecordTypes.A, NSEC3),
                            Is.EqualTo(DenialOfExistence.NotProven),
                            "a name below it is redirected, and not absent");

            });

        }

        #endregion

        #region The_Record_At_A_Zones_Own_Apex_Denies_No_DS(...)

        /// <summary>
        /// RFC 4035 §3.1.4.1: the DS RRset is at the parental side of the zone cut, so the
        /// child's own record never lists it. Taken for a denial, it makes any signed zone
        /// one without a DS.
        /// </summary>
        [TestCase(false, TestName = "The_NSEC_At_A_Zones_Own_Apex_Denies_No_DS",  Category = TestCategories.KnownIssue)]
        [TestCase(true,  TestName = "The_NSEC3_At_A_Zones_Own_Apex_Denies_No_DS", Category = TestCategories.KnownIssue)]
        [Property("RFC", "4035 §3.1.4.1")]
        public void The_Record_At_A_Zones_Own_Apex_Denies_No_DS(Boolean NSEC3)
        {

            Assert.Multiple(() => {

                Assert.That(Verify("example.", DNSResourceRecordTypes.AAAA, NSEC3),
                            Is.EqualTo(DenialOfExistence.NoDataForType),
                            "the control: a type that is the zone's own to hold");

                Assert.That(Verify("example.", DNSResourceRecordTypes.DS, NSEC3),
                            Is.EqualTo(DenialOfExistence.NotProven),
                            "whether there is a DS is for the parent to say");

            });

        }

        #endregion

        #region The_Record_Of_A_Zone_Cut_Denies_The_Names_Beside_It(Name, Covering)

        /// <summary>
        /// The other side: what the cut may not deny is "below that zone cut". Names behind it in
        /// the order of the zone, with more labels than it or with as many, are not.
        /// </summary>
        [TestCase("cuz.example.",     1)]
        [TestCase("a.b.cuz.example.", 1)]
        [TestCase(@"\200.example.",    3, Category = TestCategories.KnownIssue)]                  // behind "www": its octet counts, not the backslash (RFC 4034 §6.1)
        public void The_Record_Of_A_Zone_Cut_Denies_The_Names_Beside_It(String Name, Int32 Covering)
        {

            var name = DomainName.ParseLenient(Name);

            Assert.That(DenialOfExistenceValidator.Verify(name, DNSResourceRecordTypes.A, chain),
                        Is.EqualTo(DenialOfExistence.NameDoesNotExist));

            Assert.That(DenialOfExistenceValidator.Verify(name, DNSResourceRecordTypes.A, chain.Where((_, i) => i != Covering)),
                        Is.EqualTo(DenialOfExistence.NotProven),
                        "and it is this record that does");

        }

        #endregion

    }

}
