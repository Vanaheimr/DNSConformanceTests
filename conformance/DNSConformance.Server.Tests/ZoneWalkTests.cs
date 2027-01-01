using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Server.Tests
{

    /// <summary>
    /// RFC 1034 §4.3.2 step 3: a server matches the name that was asked for "label by label",
    /// starting at the apex of the zone. What it meets first on the way down decides, and not
    /// what is closest to the name.
    /// </summary>
    [TestFixture]
    public class ZoneWalkTests
    {

        #region Data

        // BIND 9.20 answers the same for the cuts. It refuses to load a zone with a name
        // below a DNAME, which is why the last three lines have no second opinion.
        private const String ZoneFile = """
            $TTL 3600
            @              IN SOA   ns1 hostmaster 1 7200 3600 1209600 300
            @              IN NS    ns1
            ns1            IN A     192.0.2.53
            cut            IN NS    ns.cut
            ns.cut         IN A     192.0.2.60
            sub.cut        IN NS    ns.sub.cut
            ns.sub.cut     IN A     192.0.2.61
            into           IN CNAME www.cut
            one            IN CNAME two
            two            IN CNAME one
            lost           IN CNAME gone
            host.ent       IN A     192.0.2.62
            old            IN DNAME new
            below.old      IN NS    ns.elsewhere.test.
            www.below.new  IN A     192.0.2.63
            """;

        private HermodServerFixture server = null!;

        [OneTimeSetUp]
        public async Task StartServer()
            => server = await HermodServerFixture.StartAsync(
                                  new HermodServerFixtureOptions {
                                      Zone = new InMemoryDNSZone().AddZoneFile(ZoneFile, DomainName.Parse("walk.test."))
                                  }
                              );

        [OneTimeTearDown]
        public async Task StopServer()
            => await server.DisposeAsync();

        private async Task<RawDnsMessage> Ask(String Name, UInt16 Type = RawDnsType.A)
        {

            var response = await RawDnsProbe.UdpAsync(server.UdpPort, RawDnsWriter.Query(0x1034, $"{Name}.walk.test", Type));

            Assert.That(response, Is.Not.Null, "the server must answer");

            return RawDnsReader.Parse(response!);

        }

        private static String[] Names(IEnumerable<RawRecord> Section, UInt16 Type)
            => [.. Section.Where (record => record.Type == Type).
                           Select(record => record.Name.Canonical.Replace(".walk.test", ""))];

        #endregion


        #region The_Topmost_Zone_Cut_Is_The_Referral()

        /// <summary>
        /// Step 3b: "If a match would take us out of the authoritative data, we have a
        /// referral. This happens when we encounter a node with NS RRs marking cuts along the
        /// bottom of a zone." Below the first cut the zone has no say, and the second one is
        /// no more than leftover data.
        /// </summary>
        [Test]
        [Property("RFC", "1034 §4.3.2")]
        [Category(TestCategories.KnownIssue)]
        public async Task The_Topmost_Zone_Cut_Is_The_Referral()
        {

            var above = await Ask("www.cut");
            var below = await Ask("www.sub.cut");

            Assert.Multiple(() => {

                Assert.That(Names(above.Authorities, RawDnsType.NS),  Is.EqualTo(new[] { "cut" }),     "the control: below one cut");
                Assert.That(Names(below.Authorities, RawDnsType.NS),  Is.EqualTo(new[] { "cut" }),     "below two, the upper one");
                Assert.That(Names(below.Additionals, RawDnsType.A),   Is.EqualTo(new[] { "ns.cut" }),  "and the glue of that one");
                Assert.That(below.AA,                                 Is.False,                        "a referral is not authoritative");

            });

        }

        #endregion

        #region A_Zone_Cut_Below_A_DNAME_Is_Not_Reached()

        /// <summary>
        /// Step 3c as RFC 6672 §3.2 rewrites it looks for the DNAME on the way down, and
        /// RFC 6672 §2.4 has no records below one. Where a zone has them, they are occluded.
        /// </summary>
        [Test]
        [Property("RFC", "6672 §2.4")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Zone_Cut_Below_A_DNAME_Is_Not_Reached()
        {

            var response = await Ask("www.below.old");

            Assert.Multiple(() => {
                Assert.That(Names(response.Answers, RawDnsType.DNAME),   Is.EqualTo(new[] { "old" }),            "the DNAME was met first");
                Assert.That(Names(response.Answers, RawDnsType.A),       Is.EqualTo(new[] { "www.below.new" }),  "and followed");
                Assert.That(Names(response.Authorities, RawDnsType.NS),  Is.Empty,                               "no referral");
            });

        }

        #endregion

        #region An_Alias_To_A_Name_That_Is_Not_There_Is_An_NXDOMAIN()

        /// <summary>
        /// RFC 6604 §3, without a signature anywhere: the code is that of the last query
        /// cycle, and RFC 2308 §2.1 has the SOA beside it, without which nobody may keep it.
        /// </summary>
        [Test]
        [Property("RFC", "6604 §3")]
        [Category(TestCategories.KnownIssue)]
        public async Task An_Alias_To_A_Name_That_Is_Not_There_Is_An_NXDOMAIN()
        {

            var response = await Ask("lost");

            Assert.Multiple(() => {
                Assert.That(response.RCode,                               Is.EqualTo(3));
                Assert.That(Names(response.Answers,     RawDnsType.CNAME), Is.EqualTo(new[] { "lost" }));
                Assert.That(Names(response.Authorities, RawDnsType.SOA),   Has.Length.EqualTo(1));
            });

        }

        #endregion

        #region An_Alias_Across_A_Zone_Cut_Comes_With_The_Referral()

        /// <summary>
        /// The alias is the zone's own and its target is not: the referral is added, and the
        /// AA bit "corresponds to the name which matches the query name, or the first owner
        /// name in the answer section" (RFC 1035 §4.1.1).
        /// </summary>
        [Test]
        [Property("RFC", "1035 §4.1.1")]
        [Category(TestCategories.KnownIssue)]
        public async Task An_Alias_Across_A_Zone_Cut_Comes_With_The_Referral()
        {

            var response = await Ask("into");

            Assert.Multiple(() => {
                Assert.That(Names(response.Answers,     RawDnsType.CNAME),  Is.EqualTo(new[] { "into" }));
                Assert.That(Names(response.Authorities, RawDnsType.NS),     Is.EqualTo(new[] { "cut" }));
                Assert.That(response.AA,                                    Is.True);
            });

        }

        #endregion

        #region An_Alias_Loop_Is_Answered_Once()

        /// <summary>
        /// RFC 1034 §3.6.2: "CNAME chains should be followed and CNAME loops signalled as an
        /// error." Whatever the code is, the server has to come to an end.
        /// </summary>
        [Test]
        [Property("RFC", "1034 §3.6.2")]
        public async Task An_Alias_Loop_Is_Answered_Once()
        {

            var response = await Ask("one");

            Assert.That(Names(response.Answers, RawDnsType.CNAME),
                        Is.EquivalentTo(new[] { "one", "two" }),
                        "each alias once");

        }

        #endregion

    }


    /// <summary>
    /// RFC 2181 §11: "any binary string whatever can be used as the label of any resource
    /// record", and "Implementations of the DNS protocols must not place any restrictions on
    /// the labels that can be used." A query for such a name is a query like any other, and so
    /// is a zone that has one.
    /// </summary>
    [TestFixture]
    [Property("RFC", "2181 §11")]
    public class AnyLabelTests
    {

        #region Data

        private const String ZoneFile = """
            $TTL 3600
            @                IN SOA   ns1 hostmaster 1 7200 3600 1209600 300
            @                IN NS    ns1
            ns1              IN A     192.0.2.53
            *.any            IN CNAME ns1
            """;

        private const String OddRecords = """

            alias            IN CNAME my\032printer
            my\032printer    IN A     192.0.2.70
            a\.b             IN A     192.0.2.71
            *x               IN A     192.0.2.73
            host.*.below     IN A     192.0.2.72
            """;

        private HermodServerFixture server = null!;

        [OneTimeSetUp]
        public async Task StartServer()
            => server = await Serve(ZoneFile);

        [OneTimeTearDown]
        public async Task StopServer()
            => await server.DisposeAsync();

        private static Task<HermodServerFixture> Serve(String ZoneFile)
            => HermodServerFixture.StartAsync(
                   new HermodServerFixtureOptions {
                       Zone = new InMemoryDNSZone().AddZoneFile(ZoneFile, DomainName.Parse("odd.test."))
                   }
               );

        private static Byte[] QueryFor(Byte[] Label, String Parent, UInt16 Type)

            => new RawDnsWriter().
                   Header(0x2181, RawDnsFlags.RD, 1, 0, 0, 0).
                   RawLabel((Byte) Label.Length, Label).
                   Name(Parent).
                   U16(Type).
                   U16(RawDnsClass.IN).
                   ToArray();

        #endregion


        #region A_Query_For_Any_Label_Is_Answered(...)

        /// <summary>
        /// None of these names is in the zone, and that is the answer: NXDOMAIN. Below
        /// <c>any</c> there is an alias at a wildcard, and the answer is that with the name that was
        /// asked for. Both over UDP and over TCP, with the question as it was asked.
        /// </summary>
        [TestCase("my printer",  TestName = "A_Query_For_Any_Label_Is_Answered(a space)")]
        [TestCase("a.b",         TestName = "A_Query_For_Any_Label_Is_Answered(a dot inside the label)")]
        [TestCase("a\\b",        TestName = "A_Query_For_Any_Label_Is_Answered(a backslash)")]
        [TestCase("-edge-",      TestName = "A_Query_For_Any_Label_Is_Answered(hyphens at its ends)")]
        [TestCase("a*b",         TestName = "A_Query_For_Any_Label_Is_Answered(an asterisk inside)")]
        [TestCase("a\u0001b",    TestName = "A_Query_For_Any_Label_Is_Answered(a control character)")]
        [TestCase("\"@;$()",     TestName = "A_Query_For_Any_Label_Is_Answered(what a zone file gives a meaning)")]
        [TestCase("b\u00fccher", TestName = "A_Query_For_Any_Label_Is_Answered(UTF-8)")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Query_For_Any_Label_Is_Answered(String Label)
        {

            var label = Encoding.UTF8.GetBytes(Label);

            foreach (var (transport, port, ask) in new (String, Int32, Func<Int32, Byte[], Task<Byte[]?>>)[] {
                                                       ("UDP", server.UdpPort, (to, query) => RawDnsProbe.UdpAsync(to, query)),
                                                       ("TCP", server.TcpPort, (to, query) => RawDnsProbe.TcpAsync(to, query))
                                                   })
            {

                var absent    = await ask(port, QueryFor(label, "odd.test",     RawDnsType.A));
                var wildcard  = await ask(port, QueryFor(label, "any.odd.test", RawDnsType.A));
                var control   = await ask(port, QueryFor("plain"u8.ToArray(), "any.odd.test", RawDnsType.A));

                Assert.Multiple(() => {

                    Assert.That(control,   Is.Not.Null, $"{transport}: the control, a name of letters below the wildcard");
                    Assert.That(absent,    Is.Not.Null, $"{transport}: the server must answer");
                    Assert.That(wildcard,  Is.Not.Null, $"{transport}: the server must answer below the wildcard, too");

                    if (absent is not null)
                    {
                        var message = RawDnsReader.Parse(absent);
                        Assert.That(message.RCode,                                        Is.EqualTo(3),      $"{transport}: NXDOMAIN, and no FORMERR");
                        Assert.That(message.Questions.SingleOrDefault()?.Name.Labels[0],  Is.EqualTo(label),  $"{transport}: the question, unchanged");
                    }

                    if (wildcard is not null)
                    {
                        var message = RawDnsReader.Parse(wildcard);
                        Assert.That(message.RCode,                                        Is.Zero,            $"{transport}: the wildcard has the name");
                        Assert.That(message.Answers.FirstOrDefault()?.Name.Labels[0],     Is.EqualTo(label),  $"{transport}: and its alias the name that was asked for");
                    }

                });

            }

        }

        #endregion

        #region A_Zone_With_Any_Label_Is_Served()

        /// <summary>
        /// And the other side: a zone file may have such names, written with the escapes of
        /// RFC 1035 §5.1, as owners and as targets.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Zone_With_Any_Label_Is_Served()
        {

            await using var odd = await Serve(ZoneFile + OddRecords);

            async Task<RawDnsMessage> Ask(Byte[] Query)
                => RawDnsReader.Parse((await RawDnsProbe.UdpAsync(odd.UdpPort, Query))!);

            var space  = await Ask(QueryFor("my printer"u8.ToArray(), "odd.test", RawDnsType.A));
            var dot    = await Ask(QueryFor("a.b"u8.       ToArray(), "odd.test", RawDnsType.A));
            var two    = await Ask(RawDnsWriter.Query(1, "a.b.odd.test",   RawDnsType.A));
            var star   = await Ask(RawDnsWriter.Query(3, "*x.odd.test",    RawDnsType.A));
            var other  = await Ask(RawDnsWriter.Query(4, "yx.odd.test",    RawDnsType.A));
            var alias  = await Ask(RawDnsWriter.Query(2, "alias.odd.test", RawDnsType.A));

            Assert.Multiple(() => {

                Assert.That(space.Answers.Single().Rdata,                            Is.EqualTo(new Byte[] { 192, 0, 2, 70 }));
                Assert.That(dot.  Answers.Single().Rdata,                            Is.EqualTo(new Byte[] { 192, 0, 2, 71 }));
                Assert.That(two.  RCode,                                             Is.EqualTo(3), "a\\.b is one label, and a.b are two");
                Assert.That(star. Answers.Single().Rdata,                            Is.EqualTo(new Byte[] { 192, 0, 2, 73 }));
                Assert.That(other.RCode,                                             Is.EqualTo(3), "*x is no wildcard (RFC 4592 §2.1.1)");
                Assert.That(alias.Answers.Last().Rdata,                              Is.EqualTo(new Byte[] { 192, 0, 2, 70 }));
                Assert.That(alias.Answers.Last().Name.Labels[0],                     Is.EqualTo("my printer"u8.ToArray()));

            });

        }

        #endregion

        #region A_Dot_In_A_Label_Ends_No_Label(First, Rest, Control)

        /// <summary>
        /// A label may have a dot in it, and then it goes on behind the dot (RFC 2181 §11). The
        /// name ends in the letters of a zone, of a wildcard's parent, of a DNAME record's owner
        /// or of a delegation, and is below none of them. Each control has the dot between two
        /// labels. (Not in test., which a server answers for whether it has the zone or not: RFC 6761
        /// §6.2.)
        /// </summary>
        [TestCase("a.odd", "bank",     5, TestName = "a zone, and a name that only looks to be in it")]
        [TestCase("a.w",   "odd.bank", 3, TestName = "a wildcard, and a name that only looks to be below its parent")]
        [TestCase("a.old", "odd.bank", 3, TestName = "a DNAME record, and a name that only looks to be below it")]
        [TestCase("a.sub", "odd.bank", 3, TestName = "a delegation, and a name that only looks to be below it")]
        [Property("RFC", "2181 §11; 1034 §3.1, §4.3.2")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Dot_In_A_Label_Ends_No_Label(String First, String Rest, Byte RCode)
        {

            await using var odd = await Serve("""
                                              $ORIGIN odd.bank.
                                              $TTL 300
                                              @        IN SOA   ns hostmaster 1 3600 600 86400 300
                                              @        IN NS    ns
                                              ns       IN A     192.0.2.1
                                              a        IN A     192.0.2.2
                                              *.w      IN A     192.0.2.3
                                              old      IN DNAME new
                                              a.new    IN A     192.0.2.4
                                              sub      IN NS    ns.elsewhere.bank.
                                              """);

            async Task<RawDnsMessage> Ask(Byte[] Query)
                => RawDnsReader.Parse((await RawDnsProbe.UdpAsync(odd.UdpPort, Query))!);

            var control = await Ask(RawDnsWriter.Query(1, $"{First}.{Rest}", RawDnsType.A));
            var answer  = await Ask(QueryFor(Encoding.ASCII.GetBytes(First), Rest, RawDnsType.A));

            Assert.Multiple(() => {

                Assert.That(control.RCode,                                                 Is.Zero,             "the control: two labels");
                Assert.That(control.Answers.Count + control.Authorities.Count,             Is.GreaterThan(0),   "the control: an answer, or the delegation");

                Assert.That(answer. RCode,                                                 Is.EqualTo(RCode),   "one label");
                Assert.That(answer. Answers,                                               Is.Empty,            "and nothing of the record it is not below");
                Assert.That(answer. Authorities.Where(rr => rr.Type == RawDnsType.NS),     Is.Empty,            "and no referral");

            });

        }

        #endregion

        #region A_Wildcard_With_Names_Only_Below_It_Has_No_Data()

        /// <summary>
        /// RFC 4592 §2.1.3 has names below a wildcard, and then the wildcard exists without a
        /// record of its own. It is the source of synthesis all the same, and there is no data
        /// in it: NOERROR, and not NXDOMAIN. (BIND 9.20 is of two minds here: it answers so
        /// for some names and NXDOMAIN for others.)
        /// </summary>
        [Test]
        [Property("RFC", "4592 §2.1.3")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Wildcard_With_Names_Only_Below_It_Has_No_Data()
        {

            await using var odd = await Serve(ZoneFile + OddRecords);

            var synthesized  = RawDnsReader.Parse((await RawDnsProbe.UdpAsync(odd.UdpPort, RawDnsWriter.Query(1, "q.below.odd.test", RawDnsType.A)))!);
            var elsewhere    = RawDnsReader.Parse((await RawDnsProbe.UdpAsync(odd.UdpPort, RawDnsWriter.Query(2, "q.odd.test",       RawDnsType.A)))!);

            Assert.Multiple(() => {
                Assert.That(elsewhere.  RCode,    Is.EqualTo(3), "the control: no wildcard, no such name");
                Assert.That(synthesized.RCode,    Is.Zero);
                Assert.That(synthesized.Answers,  Is.Empty);
            });

        }

        #endregion

    }

}
