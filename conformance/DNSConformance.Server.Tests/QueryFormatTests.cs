using NUnit.Framework;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Server.Tests
{

    /// <summary>
    /// Queries that are not formed as they have to be, and queries for what this server does not
    /// have: another class, a whole zone. Each has its own answer, and none of them is "there is
    /// no such record".
    /// </summary>
    [TestFixture]
    public class QueryFormatTests
    {

        private const Int32 FORMERR = 1;
        private const Int32 REFUSED = 5;

        private HermodServerFixture server = null!;

        [OneTimeSetUp]
        public async Task StartServer()
            => server = await HermodServerFixture.StartAsync();

        [OneTimeTearDown]
        public async Task StopServer()
            => await server.DisposeAsync();

        private async Task<RawDnsMessage> Ask(Byte[] Query)
        {

            var response = await RawDnsProbe.UdpAsync(server.UdpPort, Query);

            Assert.That(response, Is.Not.Null, "the server must answer");

            return RawDnsReader.Parse(response!);

        }

        private static RawDnsWriter Query(UInt16 Questions, UInt16 Additionals)

            => new RawDnsWriter().
                   Header  (0x9619, RawDnsFlags.RD, Questions, 0, 0, Additionals).
                   Question(ZoneFixtures.AName, RawDnsType.A);

        private static Byte[] Option(UInt16 Code, UInt16 Length, params Byte[] Data)

            => new RawDnsWriter().U16(Code).U16(Length).Bytes(Data).ToArray();


        #region A_Query_With_Two_Questions_Is_A_Format_Error(...)

        /// <summary>
        /// "A DNS message with OPCODE = 0 and QDCOUNT > 1 MUST be treated as an incorrectly
        /// formatted message. The value of the RCODE parameter in the response message MUST be
        /// set to 1 (FORMERR)" (RFC 9619 §4).
        /// </summary>
        [TestCase(RawDnsType.AAAA, TestName = "A_Query_With_Two_Questions_Is_A_Format_Error(two types)")]
        [TestCase(RawDnsType.A,    TestName = "A_Query_With_Two_Questions_Is_A_Format_Error(the same one twice)")]
        [Property("RFC", "9619 §4")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Query_With_Two_Questions_Is_A_Format_Error(UInt16 SecondType)
        {

            var one = await Ask(Query(1, 0).ToArray());
            var two = await Ask(Query(2, 0).Question(ZoneFixtures.AName, SecondType).ToArray());

            Assert.Multiple(() => {

                Assert.That(one.RCode,   Is.Zero,      "the control: one question");
                Assert.That(one.Answers, Is.Not.Empty, "and its answer");

                Assert.That(two.RCode,   Is.EqualTo(FORMERR));
                Assert.That(two.Answers, Is.Empty);
                Assert.That(two.AA,      Is.False);

            });

        }

        #endregion

        #region An_OPT_Record_That_Cannot_Be_Processed_Is_A_Format_Error(...)

        /// <summary>
        /// "If a query message with more than one OPT RR is received, a FORMERR (RCODE=1) MUST be
        /// returned" (RFC 6891 §6.1.1), and "If there is a problem with processing the OPT record
        /// itself, such as an option value that is badly formatted or that includes out-of-range
        /// values, a FORMERR MUST be returned. If this occurs, the response MUST include an OPT
        /// record" (§7).
        /// </summary>
        [TestCase("an unknown option", false, TestName = "An_OPT_Record_That_Cannot_Be_Processed_Is_A_Format_Error(the control: an unknown option)")]
        [TestCase("two",               true,  TestName = "An_OPT_Record_That_Cannot_Be_Processed_Is_A_Format_Error(two of them)",                   Category = TestCategories.KnownIssue)]
        [TestCase("too long",          true,  TestName = "An_OPT_Record_That_Cannot_Be_Processed_Is_A_Format_Error(an option longer than the RDATA)", Category = TestCategories.KnownIssue)]
        [TestCase("no length",         true,  TestName = "An_OPT_Record_That_Cannot_Be_Processed_Is_A_Format_Error(an option without its length)",   Category = TestCategories.KnownIssue)]
        [TestCase("a name",            true,  TestName = "An_OPT_Record_That_Cannot_Be_Processed_Is_A_Format_Error(one that is not at the root)",    Category = TestCategories.KnownIssue)]
        [Property("RFC", "6891 §6.1.1, §6.1.2, §7")]
        public async Task An_OPT_Record_That_Cannot_Be_Processed_Is_A_Format_Error(String What, Boolean IsMalformed)
        {

            var response = await Ask(What switch {
                               "two"        => Query(1, 2).Opt(1232).Opt(1232).ToArray(),
                               "too long"   => Query(1, 1).Opt(1232, options: Option(65001, 9, 1)).ToArray(),
                               "no length"  => Query(1, 1).Opt(1232, options: [ 0xFD, 0xE9, 0 ]).ToArray(),
                               "a name"     => Query(1, 1).RR("opt.test", 41, 1232, 0, []).ToArray(),
                               _            => Query(1, 1).Opt(1232, options: Option(65001, 1, 1)).ToArray()
                           });

            Assert.Multiple(() => {
                Assert.That(response.RCode, Is.EqualTo(IsMalformed ? FORMERR : 0));
                Assert.That(response.Opt,   Is.Not.Null, "with an OPT record either way");
            });

        }

        #endregion

        #region A_Cookie_Of_A_Length_There_Is_Not_Is_An_Error_Within_EDNS(...)

        /// <summary>
        /// "In summary, valid cookie lengths are 8 and 16 to 40 inclusive" (RFC 7873 §5.2.2), and
        /// the FORMERR for any other has to carry an OPT record (RFC 6891 §7): without one it
        /// says that this server does not know EDNS.
        /// </summary>
        [TestCase(1)]
        [TestCase(9)]
        [TestCase(41)]
        [Property("RFC", "7873 §5.2.2; 6891 §7")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Cookie_Of_A_Length_There_Is_Not_Is_An_Error_Within_EDNS(Int32 Length)
        {

            var response = await Ask(Query(1, 1).Opt(1232, options: Option(10, (UInt16) Length, new Byte[Length])).ToArray());

            Assert.Multiple(() => {
                Assert.That(response.RCode,                            Is.EqualTo(FORMERR));
                Assert.That(response.Opt,                              Is.Not.Null);
                Assert.That(response.Questions.Select(q => q.Name.Canonical), Is.EqualTo(new[] { ZoneFixtures.AName.TrimEnd('.').ToLowerInvariant() }),
                            "the minimal response has the question section too");
            });

        }

        #endregion

        #region A_Zone_Has_Nothing_To_Say_About_Another_Class(...)

        /// <summary>
        /// "The domain database is partitioned in two ways: by class, and by 'cuts'" (RFC 1034
        /// §4.2). A server with a zone of class IN has none of class CH, and is no authority for
        /// it. Of all classes at once it is none either: "responses to QCLASS=* queries can never
        /// be authoritative" (§3.7.1).
        /// </summary>
        [TestCase((UInt16)   1, true,  0,       TestName = "A_Zone_Has_Nothing_To_Say_About_Another_Class(the control: IN)")]
        [TestCase((UInt16)   3, false, REFUSED, TestName = "A_Zone_Has_Nothing_To_Say_About_Another_Class(CH)",  Category = TestCategories.KnownIssue)]
        [TestCase((UInt16)   4, false, REFUSED, TestName = "A_Zone_Has_Nothing_To_Say_About_Another_Class(HS)",  Category = TestCategories.KnownIssue)]
        [TestCase((UInt16) 255, false, 0,       TestName = "A_Zone_Has_Nothing_To_Say_About_Another_Class(any)", Category = TestCategories.KnownIssue)]
        [Property("RFC", "1034 §3.7.1, §4.2")]
        public async Task A_Zone_Has_Nothing_To_Say_About_Another_Class(UInt16 Class, Boolean IsAuthoritative, Int32 RCode)
        {

            var response = await Ask(RawDnsWriter.Query(0x1034, ZoneFixtures.AName, RawDnsType.A, Class));

            Assert.Multiple(() => {
                Assert.That(response.AA,            Is.EqualTo(IsAuthoritative), "AA");
                Assert.That(response.RCode,         Is.EqualTo(RCode),           "RCODE");
                Assert.That(response.Answers.Any(), Is.EqualTo(RCode == 0),      "an address");
            });

        }

        #endregion

        #region Asking_For_A_Whole_Zone_Is_Not_Answered_With_Nothing(...)

        /// <summary>
        /// A zone transfer is a sequence that begins and ends with the SOA (RFC 5936 §2.2), and
        /// this server has none to give. NOERROR without a record says that the query was served.
        /// </summary>
        [TestCase((UInt16) 252, TestName = "Asking_For_A_Whole_Zone_Is_Not_Answered_With_Nothing(AXFR)")]
        [TestCase((UInt16) 251, TestName = "Asking_For_A_Whole_Zone_Is_Not_Answered_With_Nothing(IXFR)")]
        [Property("RFC", "5936 §2.2")]
        [Category(TestCategories.KnownIssue)]
        public async Task Asking_For_A_Whole_Zone_Is_Not_Answered_With_Nothing(UInt16 Type)
        {

            var raw = await RawDnsProbe.TcpAsync(server.TcpPort, RawDnsWriter.Query(0x5936, ZoneFixtures.Origin, Type));

            Assert.That(raw, Is.Not.Null, "the server must answer");

            var response = RawDnsReader.Parse(raw!);

            Assert.Multiple(() => {
                Assert.That(response.RCode, Is.EqualTo(REFUSED));
                Assert.That(response.AA,    Is.False);
            });

        }

        #endregion

        #region What_Cannot_Be_Read_Is_Answered_As_Far_As_It_Can(...)

        /// <summary>
        /// A request with a broken record in it. The OPT record behind that is still there, and
        /// so has to be one in the response (RFC 6891 §7). The question is sent back when it is
        /// one: a name with a pointer in it has nothing before it to point to.
        /// </summary>
        [TestCase("a name",         true,  TestName = "What_Cannot_Be_Read_Is_Answered_As_Far_As_It_Can(an OPT behind it)",          Category = TestCategories.KnownIssue)]
        [TestCase("a name",         false, TestName = "What_Cannot_Be_Read_Is_Answered_As_Far_As_It_Can(no OPT)",                    Category = TestCategories.KnownIssue)]
        [TestCase("a pointer",      true,  TestName = "What_Cannot_Be_Read_Is_Answered_As_Far_As_It_Can(a pointer in the question)", Category = TestCategories.KnownIssue)]
        [TestCase("a longest name", true,  TestName = "What_Cannot_Be_Read_Is_Answered_As_Far_As_It_Can(a question of 255 octets)",  Category = TestCategories.KnownIssue)]
        [Property("RFC", "1035 §4.1.1, 6891 §7")]
        public async Task What_Cannot_Be_Read_Is_Answered_As_Far_As_It_Can(String Question, Boolean WithOPT)
        {

            var query = new RawDnsWriter().Header(0x6891, RawDnsFlags.RD, 1, 0, 1, (UInt16) (WithOPT ? 2 : 0));

            // The pointer leads to the octets of ARCOUNT, whose first one reads as the root.
            if (Question == "a pointer")
                query.RawLabel("a").Pointer(10).U16(RawDnsType.A).U16(RawDnsClass.IN);

            else if (Question == "a longest name")
            {

                foreach (var length in new[] { 63, 63, 63, 61 })
                    query.RawLabel(new String('a', length));

                query.EndName().U16(RawDnsType.A).U16(RawDnsClass.IN);

            }

            else
                query.Question(ZoneFixtures.AName, RawDnsType.A);

            // An address of five octets.
            query.RR("b.test", RawDnsType.A, RawDnsClass.IN, 0, [ 192, 0, 2, 1, 0 ]);

            // And one in order, before the OPT record.
            if (WithOPT)
                query.RR("c.test", RawDnsType.A, RawDnsClass.IN, 0, [ 192, 0, 2, 2 ]).Opt(1232);

            var response = await Ask(query.ToArray());

            Assert.Multiple(() => {
                Assert.That(response.RCode,            Is.EqualTo(FORMERR));
                Assert.That(response.Opt is not null,  Is.EqualTo(WithOPT));
                Assert.That(response.Questions.Count,  Is.EqualTo(Question == "a pointer" ? 0 : 1));
            });

        }

        #endregion

    }

}
