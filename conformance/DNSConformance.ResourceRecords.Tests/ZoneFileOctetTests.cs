using System.Globalization;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;

namespace DNSConformance.ResourceRecords.Tests
{

    /// <summary>
    /// What a zone file says, octet by octet. Every expectation here is what the RFC
    /// asks for and what BIND's named-compilezone makes of the same text.
    /// </summary>
    [TestFixture]
    public class ZoneFileOctetTests
    {

        #region (private static) Helpers

        private static Byte[] Hex(String Text)
            => Convert.FromHexString(Text.Replace(" ", ""));

        private static IDNSResourceRecord Read(String Line)
        {
            Assert.That(ADNSResourceRecord.TryParseZoneFileString(Line, out var record, out var error), Is.True, $"'{Line}' was refused: {error}");
            return record!;
        }

        private static String Describe(IDNSResourceRecord Record)
            => $"{Record.DomainName.FullName} {(UInt16) Record.Type} {(UInt32) Record.TimeToLive.TotalSeconds} {Convert.ToHexString(ADNSResourceRecord.RDataOf(Record)).ToLower()}";

        private static String[] ReadFile(String Text)
        {
            Assert.That(DNSZoneFile.TryParse(Text, out var records, out var error, DomainName.Parse("z.test.")), Is.True, $"the file was refused: {error}");
            return [.. records!.Select(Describe)];
        }

        #endregion


        #region A character-string is octets (RFC 1035 §3.3, §5.1)

        // RFC 1035 §3.3: "<character-string> is treated as binary information", and
        // §5.1: "\DDD where each D is a digit is the octet corresponding to the decimal
        // number described by DDD."
        [TestCase("TXT \"a\\255b\" \"\" c\\\"d",                 "03 61ff62 00 03 632264")]
        [TestCase("SPF \"v=spf1 \" \"-all\\255\"",               "07 763d7370663120 05 2d616c6cff")]
        [TestCase("HINFO \"a \\\"b\\\"\" \\065\\;\\255",         "05 6120226222 03 413bff")]
        [TestCase("CAA 0 issue \"a\\;\\255\\\"b\"",              "00 05 6973737565 613bff2262")]
        [TestCase("NAPTR 10 20 \"u\" \"E2U+sip\" \"!^.*$!sip:\\\\\\\\1@a\\032b!\" .", "000a 0014 01 75 07 4532552b736970 12 215e2e2a24217369703a5c5c31406120622100")]
        [TestCase("URI 10 1 \"http://a/\\\"\\255\"",             "000a 0001 687474703a2f2f612f22ff")]
        [Property("RFC", "1035 §3.3, §5.1")]
        [Category(TestCategories.KnownIssue)]
        public void A_Character_String_Is_The_Octets_It_Denotes(String Text, String RData)
        {

            var record = Read($"probe.example. 3600 IN {Text}");

            Assert.That(ADNSResourceRecord.RDataOf(record), Is.EqualTo(Hex(RData)), "the octets the zone file names");

            Assert.That(ADNSResourceRecord.RDataOf(Read(record.ToZoneFileString())), Is.EqualTo(Hex(RData)),
                        "and the record's own text names the same ones");

        }

        #endregion

        #region A mnemonic is a number (RFC 4034 §5.3 and Appendix A.1, RFC 4398 §2.2)

        // RFC 4034 §5.3: "The Algorithm field MUST be represented either as an unsigned
        // decimal integer or as an algorithm mnemonic specified in Appendix A.1."
        // RFC 4398 §2.2 says the same of the certificate type and the algorithm.
        [TestCase("DS     1 RSASHA256 1 0102030405060708090a0b0c0d0e0f1011121314",  "0001 08 01 0102030405060708090a0b0c0d0e0f1011121314")]
        [TestCase("CDS    1 ecdsap256sha256 1 0102030405060708090a0b0c0d0e0f1011121314", "0001 0d 01 0102030405060708090a0b0c0d0e0f1011121314")]
        [TestCase("DNSKEY 256 3 ED25519 AQIDBA==",                                  "0100 03 0f 01020304")]
        [TestCase("CDNSKEY 257 3 RSASHA512 AQIDBA==",                               "0101 03 0a 01020304")]
        [TestCase("RRSIG  A ECDSAP384SHA384 2 60 20270101000000 20261201000000 7 example. AQIDBA==", "0001 0e 02 0000003c 6b36ec80 6b0e0e00 0007 076578616d706c6500 01020304")]
        [TestCase("CERT   PGP 0 0 AQIDBA==",                                        "0003 0000 00 01020304")]
        [TestCase("CERT   PKIX 1 RSASHA1 AQIDBA==",                                 "0001 0001 05 01020304")]
        [TestCase("CERT   OID 1 PRIVATEOID AQIDBA==",                               "00fe 0001 fe 01020304")]
        [Property("RFC", "4034 §2.2, §3.2, §5.3, Appendix A.1; 4398 §2.2")]
        [Category(TestCategories.KnownIssue)]
        public void A_Mnemonic_Stands_For_Its_Number(String Text, String RData)
        {
            Assert.That(ADNSResourceRecord.RDataOf(Read($"probe.example. 3600 IN {Text}")), Is.EqualTo(Hex(RData)));
        }

        #endregion

        #region "ech" is Base64 (RFC 9848 §3)

        [Test]
        [Property("RFC", "9848 §3")]
        [Category(TestCategories.KnownIssue)]
        public void The_Value_Of_Ech_Is_Base64_In_A_Zone_File()
        {

            // RFC 9848 §3: "In presentation format, the value is the ECHConfigList in
            // Base 64 encoding".
            var record = Read("probe.example. 3600 IN HTTPS 1 . ech=AQIDBA==");

            Assert.Multiple(() => {
                Assert.That(ADNSResourceRecord.RDataOf(record), Is.EqualTo(Hex("0001 00 0005 0004 01020304")), "read");
                Assert.That(record.ToZoneFileString(),          Does.Match("ech=\"?AQIDBA==\"?$"),             "and written");
            });

        }

        #endregion

        #region A SvcParamKey that stands for no number (RFC 9460 §2.1)

        [Test]
        [Property("RFC", "9460 §2.1")]
        [Category(TestCategories.KnownIssue)]
        public void A_Record_With_An_Unknown_SvcParamKey_Is_Refused()
        {

            // The control: the same record with a key that has a number.
            Assert.That(ADNSResourceRecord.RDataOf(Read("probe.example. 3600 IN HTTPS 1 . port=53")), Is.EqualTo(Hex("0001 00 0003 0002 0035")));

            // A key is a registered name or "keyNNNNN" (§2.1). Left out, the record
            // would be another one than the zone file names, and nobody would be told.
            Assert.That(ADNSResourceRecord.TryParseZoneFileString("probe.example. 3600 IN HTTPS 1 . port=53 prot=1", out _, out var error), Is.False);
            Assert.That(error, Is.Not.Null.And.Not.Empty);

        }

        #endregion

        #region A LOC record is the same everywhere (RFC 1876 §3)

        [Test]
        [Property("RFC", "1876 §3")]
        [Category(TestCategories.KnownIssue)]
        public void A_LOC_Is_Written_With_A_Point_In_Every_Culture()
        {

            var culture = CultureInfo.CurrentCulture;

            try
            {

                CultureInfo.CurrentCulture = new CultureInfo("de-DE");

                // The control: this culture does write a comma.
                Assert.That($"{0.5}", Is.EqualTo("0,5"));

                // §3: "altitude [...] siz[...]" are decimal numbers with a point.
                var record = Read("probe.example. 3600 IN LOC 42 21 54.5 N 71 6 18 W -24.05m 0.30m 10.50m 2m");

                Assert.That(record.ToZoneFileString(), Does.Not.Contain(","));
                Assert.That(ADNSResourceRecord.RDataOf(Read(record.ToZoneFileString())), Is.EqualTo(ADNSResourceRecord.RDataOf(record)));

            }
            finally
            {
                CultureInfo.CurrentCulture = culture;
            }

        }

        #endregion


        #region What a line may leave out, and what it means then (RFC 1035 §5.1)

        private const String Apex = "@ 60 IN SOA ns host 1 2 3 4 5\n@ 60 IN NS ns.other.\n";

        // "The RR begins with optional TTL and class fields, followed by a type and
        // RDATA field appropriate to the type and class. [...] Omitted class and TTL
        // values are default to the last explicitly stated values."
        [TestCase("www A 192.0.2.1\n",                                          "www.z.test. 1 60 c0000201",      TestName = "neither a TTL nor a class")]
        [TestCase("www IN 77 A 192.0.2.1\nftp A 192.0.2.2\n",                   "ftp.z.test. 1 77 c0000202",      TestName = "the TTL stated last stood behind the class")]
        // "$ORIGIN is followed by a domain name, and resets the current origin for
        // relative domain names to the stated name", and the stated name is relative too.
        [TestCase("$ORIGIN sub\nwww A 192.0.2.1\n",                             "www.sub.z.test. 1 60 c0000201",  TestName = "a relative $ORIGIN")]
        [TestCase("$ORIGIN a.b\n$ORIGIN c\n@ A 192.0.2.1\n",                    "c.a.b.z.test. 1 60 c0000201",    TestName = "a relative $ORIGIN after another")]
        // "If an entry for an RR begins with a blank, then the RR is assumed to be owned
        // by the last stated owner."
        [TestCase("www A 192.0.2.1\n$ORIGIN sub.z.test.\n  TXT x\n",            "www.z.test. 16 60 0178",         TestName = "the last owner stays the last owner behind an $ORIGIN")]
        // "Quoting is accomplished with \" [...] Inside a \" delimited string any
        // character can occur".
        [TestCase("www TXT \"a   b\t;(\"\n",                                    "www.z.test. 16 60 08612020206209 3b28", TestName = "blanks, a semicolon and a parenthesis inside quotes")]
        [Property("RFC", "1035 §5.1")]
        [Category(TestCategories.KnownIssue)]
        public void A_Zone_File_Means(String Lines, String Expected)
        {

            var records = ReadFile(Apex + Lines);
            var wanted  = Expected.Split(' ');

            Assert.That(records, Does.Contain($"{wanted[0]} {wanted[1]} {wanted[2]} {String.Concat(wanted[3..])}"));

        }

        #endregion

        #region A file that ends too early

        [TestCase("www TXT \"a b\n",         TestName = "inside a quoted string")]
        [TestCase("www TXT ( \"a b\" \n",    TestName = "inside parentheses")]
        [TestCase("www TXT \"a b\" )\n",     TestName = "a parenthesis that nothing opened")]
        [TestCase("www TXT \"a b\\",         TestName = "behind a backslash")]
        [Property("RFC", "1035 §5.1")]
        [Category(TestCategories.KnownIssue)]
        public void A_File_Whose_Quotes_Or_Parentheses_Do_Not_Match_Is_Refused(String Lines)
        {

            Assert.That(DNSZoneFile.TryParse(Apex + "www TXT ( \"a b\" )\n", out _, out _, DomainName.Parse("z.test.")), Is.True,
                        "the control: with both of them it is a file");

            Assert.That(DNSZoneFile.TryParse(Apex + Lines,                   out _, out _, DomainName.Parse("z.test.")), Is.False);

        }

        #endregion

        #region A name in RDATA is written so that it can be read again

        [TestCase("RRSIG A 13 2 60 20270101000000 20261201000000 7 my\\032host\\;.example. AQIDBA==")]
        [TestCase("CNAME \\255\\254.my\\032host.example.")]
        [TestCase("MX 10 a\\.b.\\\"c\\\".example.")]
        [Property("RFC", "1035 §5.1; 2181 §11")]
        [Category(TestCategories.KnownIssue)]
        public void A_Name_In_RDATA_Survives_Its_Own_Text(String Text)
        {

            var record = Read($"probe.example. 3600 IN {Text}");

            Assert.That(ADNSResourceRecord.RDataOf(Read(record.ToZoneFileString())), Is.EqualTo(ADNSResourceRecord.RDataOf(record)));

        }

        #endregion

        #region What_Has_No_Character_Is_Written_As_Its_Number(...)

        /// <summary>
        /// A control character, and an octet that is no UTF-8, would be lost or read as something
        /// else on the way through a file.
        /// </summary>
        [TestCase(new Byte[] { 0x61, 0x01, 0x1F, 0x20, 0x7E, 0x7F },  "\"a\\001\\031 ~\\127\"", Category = TestCategories.KnownIssue)]
        [TestCase(new Byte[] { 0x61, 0x7F, 0x80, 0xFF },              "\"a\\127\\128\\255\"", Category = TestCategories.KnownIssue)]
        [TestCase(new Byte[] { 0xC3, 0xA4 },                          "\"\u00E4\"")]
        [Property("RFC", "1035 §5.1")]
        public void What_Has_No_Character_Is_Written_As_Its_Number(Byte[] Octets, String Text)
        {

            var record = Read($"probe.example. 3600 IN TXT \\# {Octets.Length + 1} {Octets.Length:x2}{Convert.ToHexString(Octets)}");

            Assert.That(record.ToZoneFileString().TrimEnd(), Does.EndWith(Text));

        }

        #endregion

        #region A_String_Has_255_Octets_At_Most(Type, Length, IsOne)

        /// <summary>RFC 1035 §3.3: "a single length octet followed by that number of characters".</summary>
        [TestCase("TXT \"{0}\"",              255, true)]
        [TestCase("TXT \"{0}\"",              256, false)]
        [TestCase("SPF \"{0}\"",              255, true)]
        [TestCase("SPF \"{0}\"",              256, false, Category = TestCategories.KnownIssue)]
        [TestCase("HINFO \"{0}\" b",          255, true)]
        [TestCase("HINFO \"{0}\" b",          256, false, Category = TestCategories.KnownIssue)]
        [TestCase("HINFO \"{0}\"",              1, false)]
        [TestCase("HINFO \"{0}\" b c",          1, false, Category = TestCategories.KnownIssue)]
        [TestCase("NAPTR 1 2 \"{0}\" b c .",  255, true)]
        [TestCase("NAPTR 1 2 \"{0}\" b c .",  256, false, Category = TestCategories.KnownIssue)]
        [Property("RFC", "1035 §3.3, §3.3.2")]
        public void A_String_Has_255_Octets_At_Most(String Type, Int32 Length, Boolean IsOne)
        {
            Assert.That(ADNSResourceRecord.TryParseZoneFileString($"probe.example. 3600 IN {String.Format(Type, new String('a', Length))}", out var record, out _),
                        Is.EqualTo(IsOne));
        }

        #endregion

        #region An_Address_Prefix_May_Be_All_Of_The_Address(Text)

        /// <summary>RFC 3123 §4: the prefix is from 0 to the length of the address.</summary>
        [TestCase("1:192.0.2.1/32")]
        [TestCase("2:2001:db8::1/128")]
        [Property("RFC", "3123 §4")]
        public void An_Address_Prefix_May_Be_All_Of_The_Address(String Text)
        {
            Assert.That(Read($"probe.example. 3600 IN APL {Text}").ToZoneFileString().TrimEnd(), Does.EndWith(Text));
        }

        #endregion

        #region An_Octet_Has_Three_Digits(Name)

        /// <summary>RFC 1035 §5.1: "\DDD where each D is a digit".</summary>
        [TestCase(@"a\0")]
        [TestCase(@"a\04")]
        [TestCase(@"a\0x5")]
        [TestCase(@"a\04x")]
        [TestCase(@"a\256")]
        [TestCase(@"a\045\")]
        [Property("RFC", "1035 §5.1")]
        [Category(TestCategories.KnownIssue)]
        public void An_Octet_Has_Three_Digits(String Name)
        {
            Assert.That(DomainName.TryParseLenient(Name,     out _, out _), Is.False);
            Assert.That(DomainName.TryParseLenient(@"a\045", out _, out _), Is.True, "the control");
        }

        #endregion

        #region A_Relative_Origin_Needs_One_To_Be_Relative_To()

        /// <summary>RFC 1035 §5.1: "A relative name is an error when no origin is available."</summary>
        [TestCase("$ORIGIN example.\n$ORIGIN sub\na 60 IN A 192.0.2.1\n", true)]
        [TestCase("$ORIGIN sub\na 60 IN A 192.0.2.1\n",                   false, Category = TestCategories.KnownIssue)]
        [Property("RFC", "1035 §5.1")]
        public void A_Relative_Origin_Needs_One_To_Be_Relative_To(String Text, Boolean IsOne)
        {
            Assert.That(DNSZoneFile.TryParse(Text, out _, out _), Is.EqualTo(IsOne));
        }

        #endregion

    }

}
