using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;

namespace DNSConformance.ResourceRecords.Tests
{

    /// <summary>
    /// RDATA of known types written as octets (RFC 3597 §5), which is how a zone file says what
    /// a message does. What the fields of the type do not fill, or what runs out before them, is
    /// no record of that type. BIND 9.20 takes and refuses the same lines.
    /// </summary>
    [TestFixture]
    [Property("RFC", "3597 §5; 1035 §4.1.3")]
    public class GenericRdataTests
    {

        private static IDNSResourceRecord? Read(String Type, String RData, out String? Error)
        {

            DNSZoneFile.TryParse($"r 60 IN {Type} \\# {RData.Length / 2} {RData}\n", out var records, out Error, DomainName.Parse("z.test."));

            return records?.FirstOrDefault();

        }

        #region RDATA_Ends_Where_Its_Fields_Do(...)

        [TestCase("A",           "C0000201",                                 "C000020100")]
        [TestCase("AAAA",        "20010DB8000000000000000000000001",         "20010DB800000000000000000000000100")]
        [TestCase("NS",          "016100",                                   "0161000000")]
        [TestCase("MX",          "000A016100",                               "000A01610001")]
        [TestCase("SRV",         "000100020003016100",                       "00010002000301610001")]
        [TestCase("HINFO",       "01610162",                                 "0161016200")]
        [TestCase("SOA",         "01610162000168016200" + "0000000100000002000000030000000400000005",
                                 "01610162000168016200" + "00000001000000020000000300000004000005")]
        [TestCase("NSEC3PARAM",  "0100000000",                               "0100000001")]
        [Category(TestCategories.KnownIssue)]
        public void RDATA_Ends_Where_Its_Fields_Do(String Type, String Whole, String Broken)
        {
            Assert.Multiple(() => {
                Assert.That(Read(Type, Whole,  out var error), Is.Not.Null, $"the control, {Whole}: {error}");
                Assert.That(Read(Type, Broken, out _),         Is.Null,     $"{Broken} is no {Type} record");
            });
        }

        #endregion

        #region A_CAA_Record_With_An_Unusual_Tag_Is_Written_As_Its_Octets()

        /// <summary>
        /// "Tags MAY contain ASCII characters "a" through "z", "A" through "Z", and the numbers 0
        /// through 9. Tags MUST NOT contain any other characters" (RFC 8659 §4.1). One with a
        /// blank in it, written down, reads as a tag and a value. But to drop a record that came
        /// that way would hide from a CA that there is something it does not understand.
        /// </summary>
        [Test]
        [Property("RFC", "8659 §4.1; 3597 §5")]
        [Category(TestCategories.KnownIssue)]
        public void A_CAA_Record_With_An_Unusual_Tag_Is_Written_As_Its_Octets()
        {

            var caa = Read("CAA", "0005697320756561", out var error);

            Assert.That(caa,                                Is.Not.Null, error);
            Assert.That(caa!.ToZoneFileString().TrimEnd(),  Does.EndWith(@"\# 8 0005697320756561"));

            static Boolean IsRead(String Tag)
                => DNSZoneFile.TryParse($"r 60 IN CAA 0 {Tag} \"a\"\n", out var records, out _, DomainName.Parse("z.test.")) &&
                   records.Any();

            Assert.That(IsRead("issue"),  Is.True,  "the control");
            Assert.That(IsRead("is-ue"),  Is.False, "a zone file has no such tag");

        }

        #endregion

        #region A_Type_Bit_Map_That_Cannot_Be_Taken_Apart_Is_None(...)

        /// <summary>
        /// A block is "a single octet window number (from 0 to 255), a single octet bitmap length
        /// (from 1 to 32) indicating the number of octets used for the window block's bitmap, and
        /// up to 32 octets (256 bits) of bitmap", and blocks come "in increasing numerical order"
        /// (RFC 4034 §4.1.2).
        /// </summary>
        [TestCase("0000",             TestName = "A_Type_Bit_Map_That_Cannot_Be_Taken_Apart_Is_None(no octets in the block)")]
        [TestCase("000240",           TestName = "A_Type_Bit_Map_That_Cannot_Be_Taken_Apart_Is_None(fewer than it says)")]
        [TestCase("00014000",         TestName = "A_Type_Bit_Map_That_Cannot_Be_Taken_Apart_Is_None(a block that ends at once)")]
        [TestCase("010140000140",     TestName = "A_Type_Bit_Map_That_Cannot_Be_Taken_Apart_Is_None(blocks out of order)")]
        [TestCase("000140000120",     TestName = "A_Type_Bit_Map_That_Cannot_Be_Taken_Apart_Is_None(one block twice)")]
        [Property("RFC", "4034 §4.1.2; 5155 §3.2.1; 7477 §2.1.2")]
        [Category(TestCategories.KnownIssue)]
        public void A_Type_Bit_Map_That_Cannot_Be_Taken_Apart_Is_None(String BitMap)
        {

            var types = new (String Type, String Before)[] {
                            ("NSEC",  "016100"),
                            ("NSEC3", "0100000000" + "14" + new String('A', 40)),
                            ("CSYNC", "000000010003")
                        };

            Assert.Multiple(() => {
                foreach (var (type, before) in types)
                {
                    Assert.That(Read(type, before + "000140010140", out var error), Is.Not.Null, $"the control, two blocks in {type}: {error}");
                    Assert.That(Read(type, before + BitMap,         out _),         Is.Null,     $"{BitMap} in {type}");
                }
            });

        }

        #endregion

        #region The_Largest_Timers_Of_An_SOA_Are_Written_Down()

        /// <summary>
        /// REFRESH, RETRY and EXPIRE are 32 bit values and MINIMUM is unsigned (RFC 1035 §3.3.13).
        /// </summary>
        [Test]
        [Property("RFC", "1035 §3.3.13")]
        [Category(TestCategories.KnownIssue)]
        public void The_Largest_Timers_Of_An_SOA_Are_Written_Down()
        {

            var soa = Read("SOA", "01610162000168016200" + "00000001" + "FFFFFFFF" + "FFFFFFFE" + "80000000" + "FFFFFFFD", out var error);

            Assert.That(soa, Is.Not.Null, error);

            Assert.That(soa!.ToZoneFileString().Split(' ', StringSplitOptions.RemoveEmptyEntries)[^4..],
                        Is.EqualTo(new[] { "4294967295", "4294967294", "2147483648", "4294967293" }));

        }

        #endregion

        #region A_Full_Block_Of_Types_Is_One()

        /// <summary>
        /// RFC 4034 §4.1.2: "Blocks with no types present MUST NOT be included", and a block has "up
        /// to 32 octets". The last type there is, 65535, needs all of them.
        /// </summary>
        [Test]
        [Property("RFC", "4034 §4.1.2")]
        [Category(TestCategories.KnownIssue)]
        public void A_Full_Block_Of_Types_Is_One()
        {

            var rdata = "0161" + "00" + "FF20" + new String('0', 62) + "01";

            Assert.That(Read("NSEC", rdata, out var error), Is.Not.Null, error);
            Assert.That(Read("NSEC", "0161" + "00" + "FF21" + new String('0', 64) + "01", out _), Is.Null, "33 octets");

        }

        #endregion

        #region A_Tag_Has_One_Character_At_Least(Length, AsText)

        /// <summary>RFC 8659 §4.1: "A single octet containing an unsigned integer specifying the tag length in octets".</summary>
        [TestCase(  0, false, Category = TestCategories.KnownIssue)]
        [TestCase(  1, true)]
        [TestCase(255, true)]
        [Property("RFC", "8659 §4.1; 3597 §5")]
        public void A_Tag_Has_One_Character_At_Least(Int32 Length, Boolean AsText)
        {

            var caa = Read("CAA", $"00{Length:X2}{String.Concat(Enumerable.Repeat("61", Length))}62", out var error);

            Assert.That(caa,                                                 Is.Not.Null, error);
            Assert.That(caa!.ToZoneFileString().Contains(@"\# "),            Is.EqualTo(!AsText));

        }

        #endregion

    }

}
