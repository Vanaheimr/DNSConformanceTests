using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// What the client remembers when an alias leads to nothing.
    ///
    /// <para>
    /// RFC 2308 §1 takes QNAME for "the name in the query section of an answer, or where this
    /// resolves to a CNAME, or CNAME chain, the data field of the last CNAME". The negative
    /// answer is about that name. About the alias it says what its CNAME record says: that the
    /// name is there.
    /// </para>
    /// </summary>
    [TestFixture]
    public class AliasNegativeCacheTests
    {

        #region Data

        private const String Alias = "www.example.test";
        private const String End   = "cdn.example.test";

        private static DNSClient ClientFor(ScriptedUdpServer Server)
            => new (IPv4Address.Localhost,
                    IPPort.Parse((UInt16) Server.Port),
                    QueryTimeout:  TimeSpan.FromSeconds(3));

        /// <summary>
        /// A server of one zone with an alias, and nothing of any other type at its end.
        /// </summary>
        /// <param name="RCode">0 for a name without the type, 3 for a name that is not there.</param>
        /// <param name="AtOnce">Whether the response to the alias has the negative answer as well (RFC 1034 §4.3.2).</param>
        private static ScriptedUdpServer ServerWith(Int32 RCode, Boolean AtOnce, UInt32 AliasTTL = 300, UInt32 NegativeTTL = 300)

            => new (request => {

                   var question  = RawDnsReader.Parse(request).Questions.Single();
                   var isAlias   = question.Name.Canonical == Alias;
                   var isOver    = isAlias && (question.Type == RawDnsType.CNAME || !AtOnce);

                   var response  = new RawDnsWriter().
                                       Header  (RawDnsReader.Parse(request).Id,
                                                (UInt16) (RawDnsFlags.QR | RawDnsFlags.AA | RawDnsFlags.RCode(isOver ? 0 : RCode)),
                                                1, (UInt16) (isAlias ? 1 : 0), (UInt16) (isOver ? 0 : 1), 0).
                                       Question(question.Name.Canonical, question.Type);

                   if (isAlias)
                       response.RR(Alias, RawDnsType.CNAME, RawDnsClass.IN, AliasTTL, RawDnsWriter.NameBytes(End));

                   if (!isOver)
                       response.RR("example.test", RawDnsType.SOA, RawDnsClass.IN, 300,
                                   RawDnsWriter.Soa("ns.example.test", "host.example.test", Minimum: NegativeTTL));

                   return response.ToArray();

               });

        #endregion


        #region An_Alias_To_Nothing_Is_Asked_About_Once(...)

        /// <summary>
        /// "Negative caching in resolvers is no-longer optional, if a resolver caches anything it
        /// must also cache negative answers" (RFC 2308 §8). An alias of a content network without
        /// an AAAA record is the everyday case.
        /// </summary>
        [TestCase(3, true,  TestName = "An_Alias_To_Nothing_Is_Asked_About_Once(the control: no such name)")]
        [TestCase(0, true,  TestName = "An_Alias_To_Nothing_Is_Asked_About_Once(no such type, all in one response)",  Category = TestCategories.KnownIssue)]
        [TestCase(0, false, TestName = "An_Alias_To_Nothing_Is_Asked_About_Once(no such type, a response for each)",  Category = TestCategories.KnownIssue)]
        [Property("RFC", "2308 §5, §8")]
        public async Task An_Alias_To_Nothing_Is_Asked_About_Once(Int32 RCode, Boolean AtOnce)
        {

            await using var server = ServerWith(RCode, AtOnce);
            await using var client = ClientFor(server);

            var first   = await client.Query(DomainName.Parse(Alias), [DNSResourceRecordTypes.AAAA]);
            var asked   = server.Requests.Count;
            var second  = await client.Query(DomainName.Parse(Alias), [DNSResourceRecordTypes.AAAA]);

            Assert.Multiple(() => {

                Assert.That(asked,                                    Is.GreaterThan(0), "the control: there was a question");
                Assert.That(server.Requests,                          Has.Count.EqualTo(asked), "and no second one");

                Assert.That((Int32) first. ResponseCode,              Is.EqualTo(RCode));
                Assert.That((Int32) second.ResponseCode,              Is.EqualTo(RCode));
                Assert.That(second.Answers.    Select(rr => rr.Type), Is.EqualTo(new[] { DNSResourceRecordTypes.CNAME }));
                Assert.That(second.Authorities.Select(rr => rr.Type), Is.EqualTo(new[] { DNSResourceRecordTypes.SOA }));

            });

        }

        #endregion

        #region It_Is_Forgotten_With_What_It_Stands_On(...)

        /// <summary>
        /// The answer stands on the alias, which has its time to live, and on the SOA record:
        /// its time "upon reaching zero (0) indicates the cached negative answer MUST NOT be used
        /// again" (RFC 2308 §5). The first of the two to go takes it along.
        /// </summary>
        [TestCase(0, 1u,   300u, TestName = "It_Is_Forgotten_With_What_It_Stands_On(no such type, the alias)")]
        [TestCase(0, 300u, 1u,   TestName = "It_Is_Forgotten_With_What_It_Stands_On(no such type, the SOA)")]
        [TestCase(3, 1u,   300u, TestName = "It_Is_Forgotten_With_What_It_Stands_On(no such name, the alias)", Category = TestCategories.KnownIssue)]
        [TestCase(3, 300u, 1u,   TestName = "It_Is_Forgotten_With_What_It_Stands_On(no such name, the SOA)", Category = TestCategories.KnownIssue)]
        [Property("RFC", "1035 §3.2.1, 2308 §5")]
        public async Task It_Is_Forgotten_With_What_It_Stands_On(Int32 RCode, UInt32 AliasTTL, UInt32 NegativeTTL)
        {

            await using var server = ServerWith(RCode, AtOnce: true, AliasTTL, NegativeTTL);
            await using var client = ClientFor(server);

            await client.Query(DomainName.Parse(Alias), [DNSResourceRecordTypes.AAAA]);

            var asked = server.Requests.Count;

            await Task.Delay(1200);

            await client.Query(DomainName.Parse(Alias), [DNSResourceRecordTypes.AAAA]);

            Assert.That(server.Requests, Has.Count.GreaterThan(asked));

        }

        #endregion

        #region The_Alias_Itself_Is_Still_There(Type)

        /// <summary>
        /// The name at the end is not there; the alias is, and is what a question for its CNAME
        /// record is about.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("RFC", "2308 §1, 1034 §3.6.2")]
        public async Task The_Alias_Itself_Is_Still_There()
        {

            await using var server = ServerWith(3, AtOnce: true);
            await using var client = ClientFor(server);

            var nothing  = await client.Query(DomainName.Parse(Alias), [DNSResourceRecordTypes.AAAA]);
            var alias    = await client.Query(DomainName.Parse(Alias), [DNSResourceRecordTypes.CNAME]);

            Assert.Multiple(() => {

                Assert.That(nothing.ResponseCode,                                       Is.EqualTo(DNSResponseCodes.NameError), "the control");
                Assert.That(alias.  ResponseCode,                                       Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(alias.  Answers.OfType<CNAME>().Select(rr => rr.CName.FullName.TrimEnd('.')), Is.EqualTo(new[] { End }));

            });

        }

        #endregion

        #region A_Wildcard_Answer_Is_Forgotten_With_Its_Proof()

        /// <summary>
        /// RFC 4035 §4.5 wants the cache to keep a response as "a single atomic entry containing the
        /// entire answer, including the named RRset and any associated DNSSEC RRs", and to drop it
        /// when any of them expires. The NSEC record beside a wildcard answer is one of them: a
        /// validator has to find the answer forged without it.
        /// </summary>
        [TestCase(300u, 1, TestName = "A_Wildcard_Answer_Is_Forgotten_With_Its_Proof(the control: the proof lives on)")]
        [TestCase(1u,   2, TestName = "A_Wildcard_Answer_Is_Forgotten_With_Its_Proof(the proof has expired)", Category = TestCategories.KnownIssue)]
        [Property("RFC", "4035 §4.5")]
        public async Task A_Wildcard_Answer_Is_Forgotten_With_Its_Proof(UInt32 TTLOfTheProof, Int32 Asked)
        {

            // Type covered, algorithm, labels, original TTL, expiration, inception, key tag, signer, signature (RFC 4034 §3.1)
            static Byte[] Signature(UInt16 Type, Byte Labels)
                => new RawDnsWriter().U16(Type).U8(13).U8(Labels).U32(300).U32(4000000000).U32(1).U16(1).Name("example.test").Bytes(new Byte[64]).ToArray();

            await using var server = new ScriptedUdpServer(request =>
                                         new RawDnsWriter().
                                             Header  (RawDnsReader.Parse(request).Id, (UInt16) (RawDnsFlags.QR | RawDnsFlags.AA), 1, 2, 2, 0).
                                             Question("x.example.test", RawDnsType.A).
                                             RR("x.example.test", RawDnsType.A,     RawDnsClass.IN, 300,           RawDnsWriter.IPv4("192.0.2.1")).
                                             RR("x.example.test", RawDnsType.RRSIG, RawDnsClass.IN, 300,           Signature(RawDnsType.A, 2)).
                                             RR("w.example.test", RawDnsType.NSEC,  RawDnsClass.IN, TTLOfTheProof, new RawDnsWriter().Name("example.test").Hex("000140").ToArray()).
                                             RR("w.example.test", RawDnsType.RRSIG, RawDnsClass.IN, TTLOfTheProof, Signature(RawDnsType.NSEC, 3)).
                                             ToArray());

            await using var client = ClientFor(server);

            await client.Query(DomainName.Parse("x.example.test"), [DNSResourceRecordTypes.A]);
            await Task.Delay(1200);

            var second = await client.Query(DomainName.Parse("x.example.test"), [DNSResourceRecordTypes.A]);

            Assert.Multiple(() => {
                Assert.That(server.Requests,               Has.Count.EqualTo(Asked));
                Assert.That(second.Answers.    Count(),    Is.EqualTo(2));
                Assert.That(second.Authorities.Count(),    Is.EqualTo(2), "the proof comes along");
            });

        }

        #endregion

        #region An_SOA_Beside_The_Data_Denies_Nothing()

        /// <summary>
        /// An authority section may hold an SOA record beside an answer. What RFC 2308 §2.2 calls
        /// NODATA has "no relevant answers in the answer section".
        /// </summary>
        [Test]
        [Property("RFC", "2308 §2.2")]
        public async Task An_SOA_Beside_The_Data_Denies_Nothing()
        {

            await using var server = new ScriptedUdpServer(request =>
                                         new RawDnsWriter().
                                             Header  (RawDnsReader.Parse(request).Id, (UInt16) (RawDnsFlags.QR | RawDnsFlags.AA), 1, 2, 1, 0).
                                             Question("alias.example.test", RawDnsType.A).
                                             RR("alias.example.test", RawDnsType.CNAME, RawDnsClass.IN, 300, new RawDnsWriter().Name("end.example.test").ToArray()).
                                             RR("end.example.test",   RawDnsType.A,     RawDnsClass.IN, 300, RawDnsWriter.IPv4("192.0.2.1")).
                                             RR("example.test",       RawDnsType.SOA,   RawDnsClass.IN, 300, new RawDnsWriter().Name("ns.example.test").Name("h.example.test").U32(1).U32(1).U32(1).U32(1).U32(300).ToArray()).
                                             ToArray());

            await using var client = ClientFor(server);

            for (var i = 0; i < 2; i++)
            {
                var response = await client.Query(DomainName.Parse("alias.example.test"), [DNSResourceRecordTypes.A]);
                Assert.That(response.Answers.OfType<A>().Count(), Is.EqualTo(1), i == 0 ? "the control: the answer" : "and it again");
            }

        }

        #endregion

    }

}
