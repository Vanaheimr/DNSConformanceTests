using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Server.Tests
{

    /// <summary>
    /// RFC 1034 §4.3.1 — a server that offers recursion: Hermod's DNS server with a
    /// <see cref="ForwardingDNSRequestHandler"/>, which answers its own zone itself
    /// and asks a resolver further up for everything else.
    /// </summary>
    /// <remarks>
    /// Both sides are raw sockets: the client's queries and the answers it gets, and
    /// the resolver further up, which is a script that writes down what it was asked.
    /// </remarks>
    [TestFixture]
    [Property("RFC", "1034 §4.3.1")]
    public class ServerForwardingTests
    {

        #region Data

        private const String Origin       = "forwarding.test.";
        private const String Outside      = "www.outside.example.";
        private const String OutsideAddr  = "192.0.2.80";

        private const String ZoneText     = $"""
            $ORIGIN {Origin}
            $TTL 3600
            @       IN  SOA    ns1 hostmaster 2026122201 7200 3600 1209600 300
            @       IN  NS     ns1
            ns1     IN  A      192.0.2.53
            host    IN  A      192.0.2.10
            alias   IN  CNAME  {Outside}
            cut     IN  NS     ns.cut
            ns.cut  IN  A      192.0.2.54
            """;

        /// <summary>
        /// The secret the server issues DNS Cookies with, where it does (RFC 7873).
        /// </summary>
        private static readonly Byte[] CookieSecret  = Convert.FromHexString("0123456789abcdef0123456789abcdef");

        private static readonly Byte[] ClientCookie  = Convert.FromHexString("a1a2a3a4a5a6a7a8");

        private const UInt16 CookieOption = 10;

        /// <summary>
        /// An RRSIG over an A RRset (RFC 4034 §3.1). Nobody here validates it.
        /// </summary>
        private static readonly Byte[] Signature =
            [ .. new RawDnsWriter().
                     U16(RawDnsType.A).Bytes([ 13, 3 ]).U32(300).
                     U32(1893456000).U32(1577836800).U16(4711).
                     Name("outside.example.").
                     ToArray(),
              .. Enumerable.Repeat((Byte) 0x5A, 64) ];


        /// <summary>
        /// A resolver that knows an address for every name, and signs it where asked to.
        /// </summary>
        private static ScriptedUdpServer Resolver(UInt32 Ttl = 300)

            => new (request => {

                   var query    = RawDnsReader.Parse(request);
                   var question = query.Questions[0];
                   var name     = question.Name.Presentation;

                   return question.Type != RawDnsType.A
                              ? RawDnsResponder.Negative(request, 0, "outside.example.")
                              : query.Edns?.Do == true
                                    ? RawDnsResponder.Answer(request,
                                                             (name, RawDnsType.A,     Ttl, RawDnsWriter.IPv4(OutsideAddr)),
                                                             (name, RawDnsType.RRSIG, Ttl, Signature))
                                    : RawDnsResponder.Answer(request,
                                                             (name, RawDnsType.A,     Ttl, RawDnsWriter.IPv4(OutsideAddr)));

               });


        private static DNSClient ClientOf(ScriptedUdpServer Upstream, Boolean Cache = false)

            => new (
                   IPv4Address.Localhost,
                   IPPort.Parse((UInt16) Upstream.Port),
                   QueryTimeout:   TimeSpan.FromSeconds(3),
                   UseQueryCache:  Cache
               );


        private static Task<HermodServerFixture> Start(IDNSClient  Upstream,
                                                       String      MoreZoneText   = "",
                                                       Boolean     Cookies        = false)

            => HermodServerFixture.StartAsync(
                   new HermodServerFixtureOptions {
                       Zone             = new InMemoryDNSZone().Add(DNSZoneFile.Parse($"{ZoneText}\n{MoreZoneText}", DomainName.Parse(Origin))),
                       Handler          = authoritative => new ForwardingDNSRequestHandler(Upstream, authoritative),
                       DNSCookieSecret  = Cookies ? CookieSecret : null
                   }
               );


        private static async Task<RawDnsMessage> Ask(HermodServerFixture  Server,
                                                     String               Name,
                                                     UInt16               Type              = RawDnsType.A,
                                                     Boolean              RecursionDesired  = true,
                                                     UInt16?              EdnsPayloadSize   = null,
                                                     Boolean              DnssecOk          = false,
                                                     Byte[]?              EdnsOptions       = null)
        {

            var raw = await RawDnsProbe.UdpAsync(
                                Server.UdpPort,
                                RawDnsWriter.Query(0x4E31, Name, Type,
                                                   recursionDesired:  RecursionDesired,
                                                   ednsPayloadSize:   EdnsPayloadSize,
                                                   dnssecOk:          DnssecOk,
                                                   ednsOptions:       EdnsOptions)
                            );

            Assert.That(raw, Is.Not.Null, $"the server must answer a query for {Name}");

            return RawDnsReader.Parse(raw!);

        }

        private static IEnumerable<String> AskedFor(ScriptedUdpServer Upstream)
            => Upstream.Requests.Select(request => RawDnsReader.Parse(request).Questions[0].Name.Canonical + ".").Distinct();

        #endregion


        #region A_Query_That_Desires_Recursion_Is_Answered_From_Further_Up()

        /// <summary>
        /// The control of this class: "The client can verify that recursive mode was
        /// used by checking that both RA and RD are set in the reply."
        /// </summary>
        [Test]
        public async Task A_Query_That_Desires_Recursion_Is_Answered_From_Further_Up()
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client);

            var response = await Ask(server, Outside);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.RCode,                                     Is.Zero);
                Assert.That(response.RD,                                        Is.True);
                Assert.That(response.RA,                                        Is.True);
                Assert.That(response.AA,                                        Is.False);
                Assert.That(response.TC,                                        Is.False);
                Assert.That(response.Answers.Select(rr => rr.Type),             Is.EqualTo(new[] { RawDnsType.A }));
                Assert.That(AskedFor(upstream),                                 Is.EqualTo(new[] { Outside }));
                Assert.That(RawDnsReader.Parse(upstream.Requests.First()).RD,   Is.True, "the resolver further up is to recurse as well");
            }

        }

        #endregion

        #region What_The_Own_Zone_Answers_Is_Not_Asked_Further_Up(Name, Type, RCode, Answers)

        /// <summary>
        /// RFC 1034 §4.3.2, steps 2 and 3: a zone that is "the nearest ancestor to
        /// QNAME" answers, and that it has no such name, or no such record, is an
        /// answer. So is an alias where the alias itself was asked for: "If the data at
        /// the node is a CNAME, and QTYPE doesn't match CNAME" is when it is followed.
        /// </summary>
        [TestCase("host."    + Origin, RawDnsType.A,     0, 1)]
        [TestCase("host."    + Origin, RawDnsType.TXT,   0, 0)]
        [TestCase("missing." + Origin, RawDnsType.A,     3, 0)]
        [TestCase("alias."   + Origin, RawDnsType.CNAME, 0, 1)]
        [Property("RFC", "1034 §4.3.2")]
        public async Task What_The_Own_Zone_Answers_Is_Not_Asked_Further_Up(String Name, UInt16 Type, Int32 RCode, Int32 Answers)
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client);

            var response = await Ask(server, Name, Type);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.RCode,            Is.EqualTo(RCode));
                Assert.That(response.AA,               Is.True);
                Assert.That(response.Answers,          Has.Count.EqualTo(Answers));
                Assert.That(response.Answers.All(rr => rr.Type == Type), Is.True);
                Assert.That(response.Authorities.Any(rr => rr.Type == RawDnsType.SOA), Is.EqualTo(Answers == 0));
                Assert.That(AskedFor(upstream),        Is.Empty);
            }

        }

        #endregion

        #region An_Alias_Asked_For_With_Everything_Else_At_Its_Name_Is_Not_Followed()

        /// <summary>
        /// QTYPE * "matches all RR types" (RFC 1034 §3.7.1), a CNAME among them, so the
        /// alias is the answer and nothing is asked for at the name it leads to.
        /// </summary>
        [Test]
        [Property("RFC", "1034 §4.3.2")]
        public async Task An_Alias_Asked_For_With_Everything_Else_At_Its_Name_Is_Not_Followed()
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client);

            var response = await Ask(server, "alias." + Origin, RawDnsType.ANY);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.RCode,                          Is.Zero);
                Assert.That(response.Answers.Select(rr => rr.Type),  Is.EqualTo(new[] { RawDnsType.CNAME }));
                Assert.That(AskedFor(upstream),                      Is.Empty);
            }

        }

        #endregion

        #region A_Server_Without_A_Zone_Of_Its_Own_Is_No_Authority(RecursionDesired)

        /// <summary>
        /// RFC 1035 §4.1.1: AA "specifies that the responding name server is an
        /// authority for the domain name in question section". One that only forwards is
        /// an authority for none, whether it answers or refuses.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        [Property("RFC", "1035 §4.1.1")]
        public async Task A_Server_Without_A_Zone_Of_Its_Own_Is_No_Authority(Boolean RecursionDesired)
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await HermodServerFixture.StartAsync(
                                                  new HermodServerFixtureOptions {
                                                      Handler = _ => new ForwardingDNSRequestHandler(client)
                                                  }
                                              );

            var response = await Ask(server, Outside, RecursionDesired: RecursionDesired);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.RCode,          Is.EqualTo(RecursionDesired ? 0 : 5));
                Assert.That(response.Answers.Count,  Is.EqualTo(RecursionDesired ? 1 : 0));
                Assert.That(response.AA,             Is.False);
                Assert.That(response.RA,             Is.True);
            }

        }

        #endregion

        #region An_Answer_With_The_Name_Servers_Beside_It_Is_No_Referral()

        /// <summary>
        /// A handler asked first need not be an authority: another forwarder hands on
        /// what it learned, without AA and with the NS records it was given beside the
        /// answer. RFC 1034 §4.3.1 has a referral "to name servers which have zones which
        /// are closer ancestors to the name than the server sending the reply" in place
        /// of an answer. Beside one, NS records are no reason to ask anybody else.
        /// </summary>
        [Test]
        public async Task An_Answer_With_The_Name_Servers_Beside_It_Is_No_Referral()
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await HermodServerFixture.StartAsync(
                                                  new HermodServerFixtureOptions {
                                                      Handler = _ => new ForwardingDNSRequestHandler(client, new WithNameServers())
                                                  }
                                              );

            var response = await Ask(server, "learned.example.");

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.Answers.Select(rr => rr.Type),      Is.EqualTo(new[] { RawDnsType.A }));
                Assert.That(response.Answers[0].Rdata,                   Is.EqualTo(RawDnsWriter.IPv4("192.0.2.99")));
                Assert.That(response.Authorities.Select(rr => rr.Type),  Is.EqualTo(new[] { RawDnsType.NS }));
                Assert.That(AskedFor(upstream),                          Is.Empty);
            }

        }


        /// <summary>
        /// A handler that has learned an address, and who the name servers are.
        /// </summary>
        private sealed class WithNameServers : IDNSRequestHandler
        {
            public Task<DNSResponse?> ProcessDNSRequest(DNSPacket Request, CancellationToken CancellationToken = default)
            {

                var records = DNSZoneFile.Parse("""
                                                $TTL 300
                                                learned.example.  IN  A   192.0.2.99
                                                example.          IN  NS  ns.example.
                                                """,
                                                DomainName.Parse("example.")).ToArray();

                return Task.FromResult<DNSResponse?>(
                           Request.CreateResponse(
                               Opcode:               0,
                               AuthoritativeAnswer:  false,
                               Truncation:           false,
                               RecursionDesired:     Request.RecursionDesired,
                               RecursionAvailable:   true,
                               ResponseCode:         DNSResponseCodes.NoError,
                               AnswerRRs:            records.Where(record => record is A),
                               AuthorityRRs:         records.Where(record => record is NS),
                               AdditionalRRs:        []
                           )
                       );

            }
        }

        #endregion

        #region A_Long_Chain_Of_Aliases_Is_Followed_To_Its_End() / A_Long_Circle_Of_Aliases_Comes_To_An_End()

        /// <summary>
        /// Twenty aliases in a row, the last of them for a name outside: more than the
        /// zones' own handler follows for one question.
        /// </summary>
        [Test]
        public async Task A_Long_Chain_Of_Aliases_Is_Followed_To_Its_End()
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client, String.Join('\n', Enumerable.Range(1, 20).Select(i => $"c{i} IN CNAME {(i < 20 ? $"c{i + 1}" : Outside)}")));

            var response = await Ask(server, "c1." + Origin, EdnsPayloadSize: 4096);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.RCode,                                               Is.Zero);
                Assert.That(response.Answers.Count(rr => rr.Type == RawDnsType.CNAME),    Is.EqualTo(20));
                Assert.That(response.Answers[^1].Type,                                    Is.EqualTo(RawDnsType.A));
                Assert.That(AskedFor(upstream),                                           Is.EqualTo(new[] { Outside }));
            }

        }


        /// <summary>
        /// RFC 1034 §3.6.2: "CNAME chains should be followed and CNAME loops signalled
        /// as an error" - by a resolver, which this server is here. Twenty aliases in a
        /// circle end in an answer, whatever it says, and ask nobody further up.
        /// </summary>
        [Test]
        [Property("RFC", "1034 §3.6.2")]
        public async Task A_Long_Circle_Of_Aliases_Comes_To_An_End()
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client, String.Join('\n', Enumerable.Range(1, 20).Select(i => $"r{i} IN CNAME r{i % 20 + 1}")));

            var response = await Ask(server, "r1." + Origin, EdnsPayloadSize: 4096);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.Answers.Any(rr => rr.Type != RawDnsType.CNAME),  Is.False);
                Assert.That(AskedFor(upstream),                                       Is.Empty);
            }

        }

        #endregion

        #region The_Lack_Of_A_Record_Is_Handed_On_For_No_Longer_Than_The_MINIMUM()

        /// <summary>
        /// RFC 2308 §3: "The TTL of this record is set from the minimum of the MINIMUM
        /// field of the SOA record and the TTL of the SOA itself, and indicates how long
        /// a resolver may cache the negative answer." An SOA record that was asked for
        /// is a record like any other, and keeps its TTL.
        /// </summary>
        [TestCase(RawDnsType.A,   60)]
        [TestCase(RawDnsType.SOA, 300)]
        [Property("RFC", "2308 §3")]
        public async Task The_Lack_Of_A_Record_Is_Handed_On_For_No_Longer_Than_The_MINIMUM(UInt16 Type, Int32 Ttl)
        {

            await using var upstream  = new ScriptedUdpServer(request => RawDnsReader.Parse(request).Questions[0].Type == RawDnsType.SOA
                                                                             ? RawDnsResponder.Answer  (request, ("outside.example.", RawDnsType.SOA, 300, RawDnsWriter.Soa("ns.outside.example.", "hostmaster.outside.example.", 1, 7200, 3600, 1209600, 60)))
                                                                             : RawDnsResponder.Negative(request, 0, "outside.example.", SoaMinimum: 60, SoaTtl: 300));
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client);

            var response = await Ask(server, "outside.example.", Type);
            var soa      = response.Answers.Concat(response.Authorities).Single(rr => rr.Type == RawDnsType.SOA);

            Assert.That(soa.Ttl, Is.InRange(Ttl - 2, Ttl));

        }

        #endregion

        #region A_Query_With_A_Cookie_Is_Answered_With_One(Name, RecursionDesired)

        /// <summary>
        /// RFC 7873 §5.2.3: a server that answers a query with a client cookie "SHALL
        /// generate its own COOKIE option containing both the Client Cookie copied from
        /// the request and a Server Cookie it has generated, and it will add this COOKIE
        /// option to the response's OPT record". Whoever knew the answer: §5.3 has a
        /// client that expects one discard a response without it.
        /// </summary>
        [TestCase("host."    + Origin, true)]
        [TestCase("missing." + Origin, true)]
        [TestCase("alias."   + Origin, true)]
        [TestCase("host."    + Origin, false)]
        [TestCase(Outside,             true)]
        [TestCase("www.cut." + Origin, true)]
        [TestCase(Outside,             false)]
        [Property("RFC", "7873 §5.2.3")]
        public async Task A_Query_With_A_Cookie_Is_Answered_With_One(String Name, Boolean RecursionDesired)
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client, Cookies: true);

            var response = await Ask(server, Name,
                                     RecursionDesired:  RecursionDesired,
                                     EdnsPayloadSize:   1232,
                                     EdnsOptions:       new RawDnsWriter().U16(CookieOption).U16((UInt16) ClientCookie.Length).Bytes(ClientCookie).ToArray());

            var cookies  = response.Edns!.Options.Where(option => option.Code == CookieOption).Select(option => option.Data).ToArray();

            Assert.That(cookies,                 Has.Length.EqualTo(1), "the response carries a COOKIE option");
            Assert.That(cookies[0][..8],         Is.EqualTo(ClientCookie));
            Assert.That(cookies[0].Length,       Is.InRange(16, 40),    "with a server cookie behind the client's");

        }

        #endregion

        #region A_Query_That_Does_Not_Desire_Recursion_Is_Not_Asked_Further_Up()

        /// <summary>
        /// "Note that the name server should never perform recursive service unless
        /// asked via RD, since this interferes with trouble shooting of name servers
        /// and their databases."
        /// </summary>
        [Test]
        public async Task A_Query_That_Does_Not_Desire_Recursion_Is_Not_Asked_Further_Up()
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client);

            var response = await Ask(server, Outside, RecursionDesired: false);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(AskedFor(upstream),        Is.Empty, "nobody asked for recursion, so the resolver further up is not asked");
                Assert.That(response.Answers,          Is.Empty, "and this server knows no answer of its own");
                Assert.That(response.RD,               Is.False);
                Assert.That(response.RA,               Is.True,  "RA signals availability rather than use");
            }

        }

        #endregion

        #region An_Answer_From_The_Own_Zone_Says_That_Recursion_Is_Available(RecursionDesired)

        /// <summary>
        /// "The recursion available, or RA bit, is set or cleared by a name server in
        /// all responses.  The bit is true if the name server is willing to provide
        /// recursive service for the client, regardless of whether the client
        /// requested recursive service."
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task An_Answer_From_The_Own_Zone_Says_That_Recursion_Is_Available(Boolean RecursionDesired)
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client);

            var response = await Ask(server, "host." + Origin, RecursionDesired: RecursionDesired);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.Answers,  Has.Count.EqualTo(1));
                Assert.That(response.AA,       Is.True);
                Assert.That(response.RA,       Is.True, "this server recurses for its clients, and says so in all responses");
            }

        }

        #endregion

        #region An_Alias_In_The_Own_Zone_Is_Followed_Out_Of_It()

        /// <summary>
        /// "If recursive service is requested and available, the recursive response to
        /// a query will be one of the following: The answer to the query, possibly
        /// preface by one or more CNAME RRs that specify aliases encountered on the
        /// way to an answer." A CNAME alone is none of them.
        /// </summary>
        [Test]
        public async Task An_Alias_In_The_Own_Zone_Is_Followed_Out_Of_It()
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client);

            var response = await Ask(server, "alias." + Origin);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.RCode,                          Is.Zero);
                Assert.That(response.Answers.Select(rr => rr.Type),  Is.EqualTo(new[] { RawDnsType.CNAME, RawDnsType.A }));
                Assert.That(AskedFor(upstream),                      Is.EqualTo(new[] { Outside }));
            }

        }

        #endregion

        #region An_Alias_Is_Not_Followed_Out_Of_The_Zone_Without_Recursion()

        /// <summary>
        /// The same query without RD gets what the zone holds, and no more.
        /// </summary>
        [Test]
        public async Task An_Alias_Is_Not_Followed_Out_Of_The_Zone_Without_Recursion()
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client);

            var response = await Ask(server, "alias." + Origin, RecursionDesired: false);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.Answers.Select(rr => rr.Type),  Is.EqualTo(new[] { RawDnsType.CNAME }));
                Assert.That(AskedFor(upstream),                      Is.Empty);
            }

        }

        #endregion

        #region A_Query_That_Desires_Recursion_Gets_No_Referral()

        /// <summary>
        /// "In this mode the name server acts in the role of a resolver and returns
        /// either an error or the answer, but never referrals."
        /// </summary>
        [Test]
        public async Task A_Query_That_Desires_Recursion_Gets_No_Referral()
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client);

            var response = await Ask(server, "www.cut." + Origin);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.RCode != 0 || response.Answers.Any(rr => rr.Type == RawDnsType.A),
                            Is.True, "the answer, or an error - not the NS records of the cut");
                Assert.That(response.Answers.Count == 0 || AskedFor(upstream).Contains("www.cut." + Origin),
                            Is.True, "an answer from below the cut can only have come from further up");
            }

        }

        #endregion

        #region A_Query_Without_Recursion_Gets_The_Referral()

        /// <summary>
        /// The control: without RD the referral is the answer (RFC 1034 §4.3.2, step 3b).
        /// </summary>
        [Test]
        public async Task A_Query_Without_Recursion_Gets_The_Referral()
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client);

            var response = await Ask(server, "www.cut." + Origin, RecursionDesired: false);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.Answers,                            Is.Empty);
                Assert.That(response.Authorities.Select(rr => rr.Type),  Is.EqualTo(new[] { RawDnsType.NS }));
                Assert.That(AskedFor(upstream),                          Is.Empty);
            }

        }

        #endregion

        #region A_Client_That_Did_Not_Ask_For_Signatures_Gets_None(DnssecOk)

        /// <summary>
        /// RFC 3225 §3: "The DO bit cleared (set to zero) indicates the resolver is
        /// unprepared to handle DNSSEC security RRs and those RRs MUST NOT be returned
        /// in the response". The resolver further up is asked for them (§3 again: "A
        /// recursive DNSSEC-aware server MUST set the DO bit on recursive requests,
        /// regardless of the status of the DO bit on the initiating resolver
        /// request"), so it is this server that has to take them out.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        [Property("RFC", "3225 §3")]
        public async Task A_Client_That_Did_Not_Ask_For_Signatures_Gets_None(Boolean DnssecOk)
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            client.DnssecOK           = true;
            await using var server    = await Start(client);

            var response = await Ask(server, Outside, EdnsPayloadSize: 1232, DnssecOk: DnssecOk);

            Assert.That(RawDnsReader.Parse(upstream.Requests.First()).Edns?.Do, Is.True, "the resolver further up is asked for signatures");

            Assert.That(response.Answers.Select(rr => rr.Type),
                        Is.EqualTo(DnssecOk
                                       ? new[] { RawDnsType.A, RawDnsType.RRSIG }
                                       : new[] { RawDnsType.A }));

        }

        #endregion

        #region A_Cached_Answer_Is_Handed_On_With_The_Time_It_Has_Left()

        /// <summary>
        /// RFC 1035 §3.2.1: the TTL "specifies the time interval that the resource
        /// record may be cached before the source of the information should again be
        /// consulted". A record that has already spent some of it in a cache has that
        /// much less left when the cache hands it on.
        /// </summary>
        [Test]
        [Property("RFC", "1035 §3.2.1")]
        public async Task A_Cached_Answer_Is_Handed_On_With_The_Time_It_Has_Left()
        {

            await using var upstream  = Resolver(Ttl: 300);
            using       var client    = ClientOf(upstream, Cache: true);
            await using var server    = await Start(client);

            var first   = await Ask(server, Outside);

            await Task.Delay(TimeSpan.FromSeconds(2.5));

            var second  = await Ask(server, Outside);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(upstream.Requests,         Has.Count.EqualTo(1), "the second answer comes from the cache");
                Assert.That(first. Answers[0].Ttl,     Is.InRange(299, 300));
                Assert.That(second.Answers[0].Ttl,     Is.InRange(290, 298), "two and a half seconds later it has that much less to live");
            }

        }

        #endregion

        #region A_Cached_Negative_Answer_Is_Handed_On_With_The_Time_It_Has_Left()

        /// <summary>
        /// RFC 2308 §6: "When a server, in answering a query, encounters a cached
        /// negative response it MUST add the cached SOA record to the authority
        /// section of the response with the TTL decremented by the amount of time it
        /// was stored in the cache."
        /// </summary>
        [Test]
        [Property("RFC", "2308 §6")]
        public async Task A_Cached_Negative_Answer_Is_Handed_On_With_The_Time_It_Has_Left()
        {

            await using var upstream  = new ScriptedUdpServer(request => RawDnsResponder.Negative(request, 3, "outside.example.", SoaMinimum: 300, SoaTtl: 300));
            using       var client    = ClientOf(upstream, Cache: true);
            await using var server    = await Start(client);

            var first   = await Ask(server, Outside);

            await Task.Delay(TimeSpan.FromSeconds(2.5));

            var second  = await Ask(server, Outside);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(upstream.Requests,            Has.Count.EqualTo(1), "the second answer comes from the cache");
                Assert.That(second.RCode,                 Is.EqualTo(3));
                Assert.That(first. Authorities[0].Ttl,    Is.InRange(299, 300));
                Assert.That(second.Authorities[0].Ttl,    Is.InRange(290, 298), "two and a half seconds later it has that much less to live");
            }

        }

        #endregion

        #region The_DO_Bit_Of_The_Query_Is_Copied_Into_The_Response(Name, DnssecOk)

        /// <summary>
        /// RFC 3225 §3: "The DO bit of the query MUST be copied in the response." From
        /// the own zone, from further up, and in an error alike.
        /// </summary>
        [TestCase("host."    + Origin, true)]
        [TestCase("missing." + Origin, true)]
        [TestCase(Outside,             true)]
        [TestCase("host."    + Origin, false)]
        [TestCase(Outside,             false)]
        [Property("RFC", "3225 §3")]
        public async Task The_DO_Bit_Of_The_Query_Is_Copied_Into_The_Response(String Name, Boolean DnssecOk)
        {

            await using var upstream  = Resolver();
            using       var client    = ClientOf(upstream);
            await using var server    = await Start(client);

            var response = await Ask(server, Name, EdnsPayloadSize: 1232, DnssecOk: DnssecOk);

            Assert.That(response.Edns,         Is.Not.Null, "a query with an OPT record gets one back");
            Assert.That(response.Edns!.Do,     Is.EqualTo(DnssecOk));

        }

        #endregion

        #region The_DO_Bit_Of_A_Query_In_A_Batch_Is_Copied_Into_Its_Answer(Admitted, DnssecOk)

        /// <summary>
        /// The same for queries that came as messages and not over a socket, answered
        /// by a <see cref="DNSBatchResponder"/>: from the zone, and where the question
        /// was refused before anybody was asked.
        /// </summary>
        [TestCase(true,  true)]
        [TestCase(false, true)]
        [TestCase(true,  false)]
        [TestCase(false, false)]
        [Property("RFC", "3225 §3")]
        public async Task The_DO_Bit_Of_A_Query_In_A_Batch_Is_Copied_Into_Its_Answer(Boolean Admitted, Boolean DnssecOk)
        {

            var zone     = new InMemoryDNSZone().Add(DNSZoneFile.Parse(ZoneText, DomainName.Parse(Origin)));

            var answers  = await new DNSBatchResponder(new AuthoritativeDNSRequestHandler(zone)).AnswerAsync(
                                     [ RawDnsWriter.Query(0x4E32, "host." + Origin, RawDnsType.A, ednsPayloadSize: 1232, dnssecOk: DnssecOk) ],
                                     TimeSpan.FromSeconds(5),
                                     _ => Admitted ? null : ExtendedDNSErrorCode.Prohibited
                                 );

            var response = RawDnsReader.Parse(answers[0]);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.RCode,     Is.EqualTo(Admitted ? 0 : 5));
                Assert.That(response.Edns?.Do,  Is.EqualTo(DnssecOk));
            }

        }

        #endregion

    }

}
