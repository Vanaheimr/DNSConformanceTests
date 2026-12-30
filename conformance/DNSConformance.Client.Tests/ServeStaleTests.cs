using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core.RawDns;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// Answers handed out after their time to live because no name server answers:
    /// serving stale data, RFC 8767, which <see cref="DNSClient.ServeStale"/> turns on.
    /// </summary>
    /// <remarks>
    /// The name server is a delegate of this file, so that "down" is an exception and
    /// not a wait. What it answers lives for a second and the tests wait that second
    /// out: nothing here empties Hermod's cache to pretend that time has passed. Each has
    /// a name server and a client of its own, so they do that beside each other.
    /// </remarks>
    [TestFixture]
    [Parallelizable(ParallelScope.Children)]
    [Property("RFC", "8767")]
    public class ServeStaleTests
    {

        #region Data

        private const String Name   = "host.example.";
        private const String Alias  = "www.example.";

        private static readonly DNSResourceRecordTypes[] TypeA     = [ DNSResourceRecordTypes.A ];
        private static readonly DNSResourceRecordTypes[] TypeAAAA  = [ DNSResourceRecordTypes.AAAA ];
        private static readonly DNSResourceRecordTypes[] TypeCNAME = [ DNSResourceRecordTypes.CNAME ];
        private static readonly DNSResourceRecordTypes[] TypeANY   = [ DNSResourceRecordTypes.Any ];

        /// <summary>Longer than what the name server answers may be cached.</summary>
        private static Task ItsTimeToLiveIsOver() => Task.Delay(TimeSpan.FromSeconds(1.3));


        /// <summary>
        /// One name server, which answers what the test says at the moment, and counts.
        /// </summary>
        private sealed class NameServer
        {

            private Int32 asked;

            public Int32                 Asked    => Volatile.Read(ref asked);

            /// <summary>What it answers; null when it is down.</summary>
            public Func<Byte[], Byte[]>? Answers  { get; set; }

            private Task<IReadOnlyList<Byte[]>> Send(IReadOnlyList<Byte[]>  Queries,
                                                     TimeSpan               Timeout,
                                                     Object?                Context,
                                                     CancellationToken      Token)
            {
                Interlocked.Add(ref asked, Queries.Count);
                return Answers is { } answer
                           ? Task.FromResult<IReadOnlyList<Byte[]>>([.. Queries.Select(answer)])
                           : throw new InvalidOperationException("the name server is down");
            }

            public DNSClient NewClient(TimeSpan? ServeStale = null)
                => new ([ DNSServerConfig.Delegated("ns1", Send, TimeSpan.FromSeconds(5)) ], QueryTimeout: TimeSpan.FromSeconds(5)) {
                       MaxRetries = 0,
                       ServeStale = ServeStale ?? TimeSpan.FromHours(1)
                   };

        }


        private static UInt16 Authoritative => (UInt16) (RawDnsResponder.DefaultFlags | RawDnsFlags.AA);

        /// <summary>The addresses 192.0.2.x, from the zone's own server.</summary>
        private static Func<Byte[], Byte[]> Addresses(UInt32 TimeToLive, params Byte[] Hosts)
            => query => RawDnsResponder.Build(query,
                                              Authoritative,
                                              [.. Hosts.Select(host => (Name, RawDnsType.A, TimeToLive, new Byte[] { 192, 0, 2, host }))]);

        /// <summary>"There is none", for a second, from the zone's own server.</summary>
        private static Func<Byte[], Byte[]> Denial(Int32 Rcode)
            => query => RawDnsResponder.Negative(query, Rcode, "example.", SoaMinimum: 1, SoaTtl: 1);

        private static Func<Byte[], Byte[]> Failure(Int32 Rcode)
            => query => RawDnsResponder.Rcode(query, Rcode);

        /// <summary>"There is no such record", for a second, from a server that is not the zone's own: no AA, but the zone's SOA.</summary>
        private static Byte[] NoDataFromAResolver(Byte[] Query)
        {
            var answer = Denial(0)(Query);
            answer[2] &= 0xFB;
            return answer;
        }

        private static UInt16 TypeOf(Byte[] Query)
            => RawDnsReader.Parse(Query, RawDnsReaderOptions.Lenient).Questions[0].Type;

        private static Boolean IsFor(Byte[] Query, String QName)
            => String.Equals(RawDnsReader.Parse(Query, RawDnsReaderOptions.Lenient).Questions[0].Name.ToString().TrimEnd('.'),
                             QName.TrimEnd('.'),
                             StringComparison.OrdinalIgnoreCase);

        /// <summary>www.example. is an alias of host.example., for a second; what follows it in the answer is up to the test.</summary>
        private static (String, UInt16, UInt32, Byte[]) TheAlias
            => (Alias, RawDnsType.CNAME, 1, RawDnsWriter.NameBytes(Name));


        private static Task<DNSInfo> Ask(DNSClient Client, DNSResourceRecordTypes[]? Types = null, String QName = Name)
            => Client.Query(DomainName.Parse(QName), Types ?? TypeA);

        private static String[] AddressesOf(DNSInfo Answer)
            => [.. Answer.Answers.OfType<A>().Select(a => a.IPv4Address.ToString()).Order()];

        #endregion


        #region What is served, and when

        /// <summary>
        /// "If the data is unable to be authoritatively refreshed when the TTL expires, the record MAY be used
        /// as though it is unexpired." A server that fails or refuses did not refresh it.
        /// </summary>
        [TestCase(null, TestName = "An_Expired_Answer_Is_Served_While(the server is down)")]
        [TestCase(2,    TestName = "An_Expired_Answer_Is_Served_While(it answers SERVFAIL)")]
        [TestCase(5,    TestName = "An_Expired_Answer_Is_Served_While(it answers REFUSED)")]
        [Property("RFC", "8767 §4")]
        public async Task An_Expired_Answer_Is_Served_While(Int32? Rcode)
        {

            var server = new NameServer { Answers = Addresses(1, 1) };
            using var client = server.NewClient();

            var fresh = await Ask(client);
            await ItsTimeToLiveIsOver();
            server.Answers = Rcode is { } rcode ? Failure(rcode) : null;
            var stale = await Ask(client);

            Assert.Multiple(() => {
                Assert.That(fresh.IsStale,          Is.False);
                Assert.That(server.Asked,           Is.GreaterThanOrEqualTo(2), "it is asked first: only an answer it does not give is replaced");
                Assert.That(AddressesOf(stale),     Is.EqualTo(new[] { "192.0.2.1" }));
                Assert.That(stale.IsStale,          Is.True, "whoever asked is told");
                Assert.That(stale.ResponseCode,     Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(stale.Answers.Select(record => record.TimeToLive), Is.All.EqualTo(TimeSpan.FromSeconds(30)),
                            "\"MUST set the TTL of each expired record in the message to a value greater than 0, with a RECOMMENDED value of 30 seconds\"");
            });

        }


        /// <summary>
        /// The server is back: its answer is the one that counts, and the one kept from then on.
        /// </summary>
        [Test]
        [Property("RFC", "8767 §4")]
        public async Task What_The_Server_Answers_Next_Replaces_What_Was_Kept()
        {

            var server = new NameServer { Answers = Addresses(1, 1) };
            using var client = server.NewClient();

            await Ask(client);
            await ItsTimeToLiveIsOver();
            server.Answers = null;
            var whileDown = await Ask(client);

            server.Answers = Addresses(1, 2);
            var whenBack  = await Ask(client);
            await ItsTimeToLiveIsOver();
            server.Answers = null;
            var downAgain = await Ask(client);

            Assert.Multiple(() => {
                Assert.That(AddressesOf(whileDown),  Is.EqualTo(new[] { "192.0.2.1" }));
                Assert.That(AddressesOf(whenBack),   Is.EqualTo(new[] { "192.0.2.2" }), "a stale answer is not cached: the server is asked at the next query");
                Assert.That(whenBack.IsStale,        Is.False);
                Assert.That(AddressesOf(downAgain),  Is.EqualTo(new[] { "192.0.2.2" }));
                Assert.That(downAgain.IsStale,       Is.True);
            });

        }


        /// <summary>
        /// The maximum stale timer "defines the length of time after a record expires that it should be retained",
        /// and zero, the default, retains nothing.
        /// </summary>
        [TestCase(0)]
        [TestCase(1)]
        [Property("RFC", "8767 §5")]
        public async Task No_Answer_Is_Served_Beyond_The_Maximum_Stale_Time(Int32 Seconds)
        {

            var server = new NameServer { Answers = Addresses(1, 1) };
            using var client = server.NewClient(TimeSpan.FromSeconds(Seconds));

            await Ask(client);
            await ItsTimeToLiveIsOver();
            server.Answers = null;

            if (Seconds > 0)
            {
                Assert.That(AddressesOf(await Ask(client)), Is.EqualTo(new[] { "192.0.2.1" }), "the control: within that second it is served");
                await ItsTimeToLiveIsOver();
            }

            var answer = await Ask(client);

            Assert.Multiple(() => {
                Assert.That(answer.Answers,  Is.Empty);
                Assert.That(answer.IsValid,  Is.False);
            });

        }

        #endregion

        #region What refreshes the data

        /// <summary>
        /// Finding 128: the zone's own server says there is no such name, or no such record, and then goes down. The
        /// address it took back is not served again. A SERVFAIL in the same place took nothing back.
        /// </summary>
        [TestCase(2, false, TestName = "What_Was_Served_Before_A(SERVFAIL)_Is_Still_Kept")]
        [TestCase(3, false, TestName = "What_Was_Served_Before_A(NXDOMAIN)_Is_Gone")]
        [TestCase(0, false, TestName = "What_Was_Served_Before_A(NODATA)_Is_Gone")]
        [TestCase(3, true,  TestName = "What_Was_Served_Before_A(NXDOMAIN to another type)_Is_Gone")]
        [Property("RFC", "8767 §4")]
        public async Task What_The_Server_Took_Back_Is_Not_Served(Int32 Rcode, Boolean AskingForAnotherType)
        {

            var server = new NameServer { Answers = Addresses(1, 1) };
            using var client = server.NewClient();

            await Ask(client);
            await ItsTimeToLiveIsOver();

            server.Answers = Rcode == 2 ? Failure(2) : Denial(Rcode);
            var between = await Ask(client, AskingForAnotherType ? TypeAAAA : TypeA);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var answer  = await Ask(client);

            if (Rcode == 2)
            {
                Assert.That(AddressesOf(answer), Is.EqualTo(new[] { "192.0.2.1" }),
                            "\"any other response code SHOULD be considered a failure to refresh the data and therefore leave any previous state intact\"");
                return;
            }

            Assert.That(between.Answers, Is.Empty, "the denial arrived");

            Assert.That(AddressesOf(answer), Is.Empty,
                        "\"Answers from authoritative servers that have a DNS response code of either 0 (NoError) or 3 (NXDomain) and the Authoritative Answer (AA) bit set MUST be considered to have refreshed the data at the resolver.\"");

        }


        /// <summary>
        /// Finding 129: a part of a set is not kept, neither in the place of the whole set nor where there was none.
        /// </summary>
        /// <remarks>
        /// Whether the whole set stays is not asked: no RFC says what a truncated answer does to it.
        /// </remarks>
        [TestCase(true)]
        [TestCase(false)]
        [Property("RFC", "1035 §7.4, 2181 §9")]
        public async Task A_Truncated_Answer_Is_Not_Kept(Boolean AfterAWholeOne)
        {

            var server = new NameServer { Answers = Addresses(1, 1, 2) };
            using var client = server.NewClient();

            if (AfterAWholeOne)
            {
                await Ask(client);
                await ItsTimeToLiveIsOver();
            }

            server.Answers = query => RawDnsResponder.Build(query, (UInt16) (Authoritative | RawDnsFlags.TC), (Name, RawDnsType.A, 1, [192, 0, 2, 1]));
            var part   = await Ask(client);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var answer = await Ask(client);

            Assert.That(part.IsTruncated, Is.True, "a part arrived");

            Assert.That(AddressesOf(answer),
                        AfterAWholeOne
                            ? Is.Empty.Or.EqualTo(new[] { "192.0.2.1", "192.0.2.2" })
                            : Is.Empty,
                        "RFC 1035 §7.4: \"When a response is truncated, and a resolver doesn't know whether it has a complete set, it should not cache a possibly partial set of RRs.\"");

        }


        /// <summary>
        /// Finding 129: "Zero values are interpreted to mean that the RR can only be used for the transaction in
        /// progress, and should not be cached."
        /// </summary>
        [Test]
        [Property("RFC", "8767 §4, 1035 §3.2.1")]
        public async Task An_Answer_With_A_Time_To_Live_Of_Zero_Is_Not_Kept()
        {

            var server = new NameServer { Answers = Addresses(0, 1) };
            using var client = server.NewClient();

            var first  = await Ask(client);
            server.Answers = null;
            var second = await Ask(client);

            Assert.That(AddressesOf(first),   Is.EqualTo(new[] { "192.0.2.1" }));
            Assert.That(AddressesOf(second),  Is.Empty);

        }


        /// <summary>
        /// "There is no such record" is told from "ask those servers over there" by the SOA record, whoever says it, or by
        /// the zone's own server saying it.
        /// </summary>
        [TestCase("a resolver, with the SOA",         true)]
        [TestCase("the zone's server, without a SOA", true)]
        [TestCase("a referral",                       false)]
        [TestCase("FORMERR",                          false)]
        [TestCase("NOTIMP",                           false)]
        [Property("RFC", "8767 §4, 2308 §2.2")]
        public async Task Which_Answers_Take_An_Address_Back(String Which, Boolean TakesItBack)
        {

            var server = new NameServer { Answers = Addresses(1, 1) };
            using var client = server.NewClient();

            await Ask(client);
            await ItsTimeToLiveIsOver();

            server.Answers = Which switch {
                                 "a resolver, with the SOA"          => NoDataFromAResolver,
                                 "the zone's server, without a SOA"  => query => RawDnsResponder.Build(query, Authoritative),
                                 "a referral"                        => query => RawDnsResponder.Referral(query, "example.", "ns2.example."),
                                 "FORMERR"                           => Failure(1),
                                 _                                   => Failure(4)
                             };
            var between = await Ask(client);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var answer  = await Ask(client);

            Assert.Multiple(() => {
                Assert.That(between.Answers,      Is.Empty, "nothing stale is served in the place of an answer");
                Assert.That(AddressesOf(answer),  Is.EqualTo(TakesItBack ? Array.Empty<String>() : [ "192.0.2.1" ]));
            });

        }


        /// <summary>
        /// Finding 130: the answer to a query for an alias speaks about the name the alias leads to: "the NXDOMAIN refers to" the last
        /// name of the chain (RFC 2308 §2.1), and the address in it is that name's.
        /// </summary>
        [TestCase(false, TestName = "What_An_Answer_Through_An_Alias_Says_Of_Its_Target_Counts(NXDOMAIN)")]
        [TestCase(true,  TestName = "What_An_Answer_Through_An_Alias_Says_Of_Its_Target_Counts(another address)")]
        [Property("RFC", "8767 §4, 2308 §2.1, 6604 §3")]
        public async Task What_An_Answer_Through_An_Alias_Says_Of_Its_Target_Counts(Boolean AnotherAddress)
        {

            var server = new NameServer { Answers = Addresses(1, 1) };
            using var client = server.NewClient();

            await Ask(client);
            await ItsTimeToLiveIsOver();

            server.Answers = AnotherAddress
                                 ? query => RawDnsResponder.Build(query, Authoritative,                                 TheAlias, (Name, RawDnsType.A, 1, [192, 0, 2, 2]))
                                 : query => RawDnsResponder.Build(query, (UInt16) (Authoritative | RawDnsFlags.RCode(3)), TheAlias);
            var alias  = await Ask(client, QName: Alias);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var answer = await Ask(client);

            Assert.That(alias.ResponseCode,   Is.EqualTo(AnotherAddress ? DNSResponseCodes.NoError : DNSResponseCodes.NameError));
            Assert.That(AddressesOf(answer),  Does.Not.Contain("192.0.2.1"), "the address the zone took back");

        }


        /// <summary>
        /// Finding 130: the address was kept as it came, behind an alias. It goes when the zone says that there is no such name, asked
        /// for that name and not for the alias, and when the alias leads elsewhere, though nobody answers there.
        /// </summary>
        [TestCase(false, TestName = "An_Address_Kept_Behind_An_Alias_Goes_When(its name does not exist any more)")]
        [TestCase(true,  TestName = "An_Address_Kept_Behind_An_Alias_Goes_When(the alias leads elsewhere)")]
        [Property("RFC", "8767 §4")]
        public async Task An_Address_Kept_Behind_An_Alias_Goes_When(Boolean TheAliasLeadsElsewhere)
        {

            var server = new NameServer { Answers = query => RawDnsResponder.Build(query, Authoritative, TheAlias, (Name, RawDnsType.A, 1, [192, 0, 2, 1])) };
            using var client = server.NewClient();

            var first   = await Ask(client, QName: Alias);
            await ItsTimeToLiveIsOver();

            server.Answers = TheAliasLeadsElsewhere
                                 ? query => IsFor(query, Alias)
                                                ? RawDnsResponder.Build(query, Authoritative, (Alias, RawDnsType.CNAME, 1, RawDnsWriter.NameBytes("elsewhere.example.")))
                                                : Failure(2)(query)
                                 : Denial(3);
            var between = await Ask(client, QName: TheAliasLeadsElsewhere ? Alias : Name);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var answer  = await Ask(client, QName: Alias);

            Assert.Multiple(() => {
                Assert.That(AddressesOf(first),    Is.EqualTo(new[] { "192.0.2.1" }));
                Assert.That(AddressesOf(between),  Is.Empty);
                Assert.That(AddressesOf(answer),   Is.Empty);
            });

        }


        /// <summary>
        /// Finding 131: an alias that is still answered leads to a name whose server is down. Its address is served stale, and says so.
        /// </summary>
        [Test]
        public async Task A_Stale_Address_Behind_An_Alias_Is_Told_To_Be_Stale()
        {

            var server = new NameServer { Answers = AliasAnd(Addresses(1, 1)) };
            using var client = server.NewClient();

            await Ask(client, QName: Alias);
            await ItsTimeToLiveIsOver();
            server.Answers = AliasAnd(Failure(2));
            var stale = await Ask(client, QName: Alias);

            Assert.Multiple(() => {
                Assert.That(AddressesOf(stale),  Is.EqualTo(new[] { "192.0.2.1" }));
                Assert.That(stale.IsStale,       Is.True);
            });

        }


        /// <summary>
        /// Finding 131: the maximum stale timer "defines the length of time after a record expires that it should be retained": serving
        /// a stale address through an alias in the meantime does not start it again.
        /// </summary>
        [Test]
        [Property("RFC", "8767 §5")]
        public async Task Serving_A_Stale_Address_Behind_An_Alias_Does_Not_Keep_It_Longer()
        {

            var server = new NameServer { Answers = AliasAnd(Addresses(1, 1)) };
            using var client = server.NewClient(TimeSpan.FromSeconds(4));

            // The address expires after one second, and may be served for four more.
            await Ask(client, QName: Alias);
            await Task.Delay(TimeSpan.FromSeconds(3.5));

            server.Answers = AliasAnd(Failure(2));
            var within = await Ask(client, QName: Alias);
            await Task.Delay(TimeSpan.FromSeconds(2));

            server.Answers = null;
            var direct = await Ask(client);
            var beyond = await Ask(client, QName: Alias);

            Assert.Multiple(() => {
                Assert.That(AddressesOf(within),  Is.EqualTo(new[] { "192.0.2.1" }), "the control: within its time it is served");
                Assert.That(AddressesOf(direct),  Is.Empty,                          "the control: asked for by its name, it is over");
                Assert.That(AddressesOf(beyond),  Is.Empty,                          $"and through the alias as well (told to be stale: {beyond.IsStale})");
            });

        }

        private static Func<Byte[], Byte[]> AliasAnd(Func<Byte[], Byte[]> Target)
            => query => IsFor(query, Alias)
                            ? RawDnsResponder.Build(query, Authoritative, TheAlias)
                            : Target(query);


        /// <summary>
        /// Serving stale is a cache's: a client told to use no cache any more hands out nothing it kept before, whether its time to
        /// live is over or not, and what it is answered meanwhile it does not keep.
        /// </summary>
        [TestCase("an expired answer from before")]
        [TestCase("an answer from before that is still good")]
        [TestCase("an answer from meanwhile")]
        public async Task A_Client_That_Uses_No_Cache_Serves_Nothing_Stale(String Which)
        {

            var meanwhile = Which == "an answer from meanwhile";
            var server    = new NameServer { Answers = Addresses(Which.EndsWith("still good") ? 60u : 1u, 1) };
            using var client = server.NewClient();

            client.UseCache = !meanwhile;
            var first  = await Ask(client);

            if (!Which.EndsWith("still good"))
                await ItsTimeToLiveIsOver();

            client.UseCache = meanwhile;
            server.Answers  = null;
            var answer = await Ask(client);

            Assert.That(AddressesOf(first),  Is.EqualTo(new[] { "192.0.2.1" }));
            Assert.That(answer.Answers,      Is.Empty);

        }


        /// <summary>
        /// "If a CNAME RR is present at a node, no other data should be present" (RFC 1034 §3.6.2). So a name that becomes
        /// an alias has none of its old records left, whichever type was asked for, and one that has no such record any
        /// more is no alias either.
        /// </summary>
        [TestCase(true,  TestName = "An_Alias_And_An_Address_Take_Each_Others_Place(the name became an alias)")]
        [TestCase(false, TestName = "An_Alias_And_An_Address_Take_Each_Others_Place(the alias is none any more)")]
        [Property("RFC", "8767 §4, 1034 §3.6.2")]
        public async Task An_Alias_And_An_Address_Take_Each_Others_Place(Boolean BecameAnAlias)
        {

            var server = new NameServer {
                             Answers = BecameAnAlias
                                           ? query => RawDnsResponder.Build(query, Authoritative, (Alias, RawDnsType.A, 1, [192, 0, 2, 1]))
                                           : query => RawDnsResponder.Build(query, Authoritative, TheAlias, (Name, RawDnsType.A, 1, [192, 0, 2, 1]))
                         };
            using var client = server.NewClient();

            var first   = await Ask(client, QName: Alias);
            await ItsTimeToLiveIsOver();

            // The new alias is seen by a query for another type.
            server.Answers = BecameAnAlias
                                 ? query => IsFor(query, Alias) ? RawDnsResponder.Build(query, Authoritative, TheAlias) : Failure(2)(query)
                                 : Denial(0);
            await Ask(client, BecameAnAlias ? TypeAAAA : TypeA, Alias);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var answer  = await Ask(client, QName: Alias);

            Assert.That(AddressesOf(first),   Is.EqualTo(new[] { "192.0.2.1" }));
            Assert.That(AddressesOf(answer),  Is.Empty);

        }


        /// <summary>
        /// An answer through aliases is served stale as it came: with every alias on the way, each with the time to live of
        /// a stale record. The second alias may be one made from a DNAME, or left to the client to make (RFC 6672 §3.4).
        /// </summary>
        [TestCase("two aliases")]
        [TestCase("a DNAME and its CNAME")]
        [TestCase("a DNAME alone")]
        [Property("RFC", "8767 §4, 6672 §3")]
        public async Task An_Answer_Through_Aliases_Is_Served_Stale(String Which)
        {

            (String, UInt16, UInt32, Byte[]) toTheSubtree  = (Alias,              RawDnsType.CNAME, 1, RawDnsWriter.NameBytes("a.b.old.example."));
            (String, UInt16, UInt32, Byte[]) alias         = ("a.b.old.example.", RawDnsType.CNAME, 1, RawDnsWriter.NameBytes("a.b.new.example."));
            (String, UInt16, UInt32, Byte[]) subtree       = ("old.example.",     RawDnsType.DNAME, 1, RawDnsWriter.NameBytes("new.example."));
            (String, UInt16, UInt32, Byte[]) address       = ("a.b.new.example.", RawDnsType.A,     1, [192, 0, 2, 1]);

            var server = new NameServer {
                             Answers = query => RawDnsResponder.Build(query, Authoritative, Which switch {
                                                    "two aliases"           => [ toTheSubtree,          alias, address ],
                                                    "a DNAME and its CNAME" => [ toTheSubtree, subtree, alias, address ],
                                                    _                       => [ toTheSubtree, subtree,        address ]
                                                })
                         };
            using var client = server.NewClient();

            var fresh  = await Ask(client, QName: Alias);
            await ItsTimeToLiveIsOver();
            server.Answers = null;
            var stale  = await Ask(client, QName: Alias);
            var second = await Ask(client, QName: "a.b.old.example.");

            static String[] RecordsOf(DNSInfo Answer)
                => [.. Answer.Answers.Select(record => $"{record.DomainName.FullName.TrimEnd('.')} {record.Type}").Order()];

            Assert.Multiple(() => {
                Assert.That(AddressesOf(fresh),   Is.EqualTo(new[] { "192.0.2.1" }), "the control");
                Assert.That(RecordsOf(stale),     Is.EqualTo(RecordsOf(fresh)));
                Assert.That(stale.IsStale,        Is.True);
                Assert.That(stale.Answers.Select(record => record.TimeToLive), Is.All.EqualTo(TimeSpan.FromSeconds(30)));
                Assert.That(AddressesOf(second),  Is.EqualTo(new[] { "192.0.2.1" }), "asked for the name on the way");
                Assert.That(RecordsOf(second),    Is.EqualTo(RecordsOf(fresh).Where(record => record != "www.example CNAME")), "with the DNAME its alias was made from");
            });

        }


        /// <summary>
        /// Everything at a name, asked for with ANY, holds its address as well: another one there takes the place of the old.
        /// </summary>
        [Test]
        [Property("RFC", "8767 §4")]
        public async Task What_Is_Said_Of_Everything_At_A_Name_Is_Said_Of_Its_Address()
        {

            var server = new NameServer { Answers = Addresses(1, 1) };
            using var client = server.NewClient();

            await Ask(client);
            await ItsTimeToLiveIsOver();

            server.Answers = query => RawDnsResponder.Build(query, Authoritative, (Name, RawDnsType.A, 1, [192, 0, 2, 2]), (Name, RawDnsType.TXT, 1, [1, (Byte) 'x']));
            var everything = await Ask(client, [ DNSResourceRecordTypes.Any ]);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var answer     = await Ask(client);

            Assert.That(everything.Answers.Count(),  Is.EqualTo(2));
            Assert.That(AddressesOf(answer),         Does.Not.Contain("192.0.2.1"));

        }


        /// <summary>
        /// Every record has its own time: an alias that expired longer ago than stale records may be served ends the
        /// answer it led to, though the address behind it could still be served by its own name.
        /// </summary>
        [Test]
        [Property("RFC", "8767 §5")]
        public async Task Every_Record_On_The_Way_Has_Its_Own_Maximum_Stale_Time()
        {

            var server = new NameServer { Answers = query => RawDnsResponder.Build(query, Authoritative, TheAlias, (Name, RawDnsType.A, 60, [192, 0, 2, 1])) };
            using var client = server.NewClient(TimeSpan.FromSeconds(1));

            await Ask(client, QName: Alias);
            await Task.Delay(TimeSpan.FromSeconds(2.5));

            server.Answers = null;
            var answer = await Ask(client, QName: Alias);

            Assert.That(answer.Answers, Is.Empty);

        }


        /// <summary>
        /// A denial of one type is for "the same &lt;QNAME, QTYPE, QCLASS&gt;" (RFC 2308 §5), and an answer for one type is about that
        /// type: the other address of the name stays what it was.
        /// </summary>
        [TestCase(false, TestName = "What_Is_Said_Of_One_Type_Leaves_The_Other(there is no IPv6 address any more)")]
        [TestCase(true,  TestName = "What_Is_Said_Of_One_Type_Leaves_The_Other(another IPv6 address)")]
        [Property("RFC", "8767 §4, 2308 §5")]
        public async Task What_Is_Said_Of_One_Type_Leaves_The_Other(Boolean AnotherAddress)
        {

            static Func<Byte[], Byte[]> both(Byte Host)
                => query => TypeOf(query) == RawDnsType.AAAA
                                ? RawDnsResponder.Build(query, Authoritative, (Name, RawDnsType.AAAA, 1, [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, Host]))
                                : Addresses(1, 1)(query);

            var server = new NameServer { Answers = both(1) };
            using var client = server.NewClient();

            await Ask(client);
            await Ask(client, TypeAAAA);
            await ItsTimeToLiveIsOver();

            server.Answers = AnotherAddress ? both(2) : Denial(0);
            await Ask(client, TypeAAAA);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var ipv4 = await Ask(client);
            var ipv6 = await Ask(client, TypeAAAA);

            Assert.Multiple(() => {
                Assert.That(AddressesOf(ipv4),  Is.EqualTo(new[] { "192.0.2.1" }));
                Assert.That(ipv6.Answers.OfType<AAAA>().Select(aaaa => aaaa.IPv6Address.GetBytes()[15]),
                            Is.EqualTo(AnotherAddress ? new Byte[] { 2 } : []));
            });

        }


        /// <summary>
        /// "If a CNAME RR is present at a node, no other data should be present" (RFC 1034 §3.6.2): a name that has an address of its
        /// own is no alias any more, and has nothing of what the alias led to.
        /// </summary>
        [Test]
        [Property("RFC", "8767 §4, 1034 §3.6.2")]
        public async Task An_Address_In_The_Place_Of_An_Alias_Ends_The_Alias()
        {

            var server = new NameServer { Answers = query => RawDnsResponder.Build(query, Authoritative, TheAlias, (Name, RawDnsType.AAAA, 1, [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])) };
            using var client = server.NewClient();

            var first  = await Ask(client, TypeAAAA, Alias);
            await ItsTimeToLiveIsOver();

            server.Answers = query => RawDnsResponder.Build(query, Authoritative, (Alias, RawDnsType.A, 1, [192, 0, 2, 2]));
            await Ask(client, QName: Alias);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var answer = await Ask(client, TypeAAAA, Alias);

            Assert.That(first. Answers.OfType<AAAA>().Count(),  Is.EqualTo(1), "the control");
            Assert.That(answer.Answers,                         Is.Empty);

        }


        /// <summary>
        /// An answer with a time to live of zero is for "the transaction in progress" alone, but it is an answer: what it
        /// replaces is gone.
        /// </summary>
        [Test]
        [Property("RFC", "8767 §4")]
        public async Task An_Answer_With_A_Time_To_Live_Of_Zero_Takes_The_Old_One_Back()
        {

            var server = new NameServer { Answers = Addresses(1, 1) };
            using var client = server.NewClient();

            await Ask(client);
            await ItsTimeToLiveIsOver();

            server.Answers = Addresses(0, 2);
            var second = await Ask(client);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var answer = await Ask(client);

            Assert.That(AddressesOf(second),  Is.EqualTo(new[] { "192.0.2.2" }));
            Assert.That(answer.Answers,       Is.Empty);

        }


        /// <summary>
        /// A name that is asked for its alias, and has none, is no alias any more. Asked for it again while the server is down, the
        /// client has nothing to say, which is a failure and not an answer.
        /// </summary>
        [TestCase(0)]
        [TestCase(3)]
        [Property("RFC", "8767 §4")]
        public async Task An_Alias_Asked_For_As_Such_And_Denied_Is_Gone(Int32 Rcode)
        {

            var server = new NameServer { Answers = query => RawDnsResponder.Build(query, Authoritative, TheAlias, (Name, RawDnsType.A, 1, [192, 0, 2, 1])) };
            using var client = server.NewClient();

            await Ask(client, QName: Alias);
            await ItsTimeToLiveIsOver();

            server.Answers = Denial(Rcode);
            await Ask(client, TypeCNAME, Alias);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var address = await Ask(client, QName: Alias);
            var alias   = await Ask(client, TypeCNAME, Alias);

            Assert.Multiple(() => {
                Assert.That(address.Answers,  Is.Empty);
                Assert.That(alias.  Answers,  Is.Empty);
                Assert.That(alias.  IsValid,  Is.False);
            });

        }


        /// <summary>
        /// "There is nothing at all" in answer to a query for everything takes back every record there was.
        /// </summary>
        [TestCase(0)]
        [TestCase(3)]
        [Property("RFC", "8767 §4")]
        public async Task Where_There_Is_Nothing_At_All_There_Is_No_Address(Int32 Rcode)
        {

            var server = new NameServer { Answers = Addresses(1, 1) };
            using var client = server.NewClient();

            await Ask(client);
            await ItsTimeToLiveIsOver();

            server.Answers = Denial(Rcode);
            var nothing = await Ask(client, TypeANY);
            await ItsTimeToLiveIsOver();

            server.Answers = null;
            var answer  = await Ask(client);

            Assert.That(nothing.Answers,  Is.Empty);
            Assert.That(answer.Answers,   Is.Empty);

        }


        /// <summary>
        /// An alias that may still be served leads to an address that may not. The alias alone would read "NOERROR and no relevant
        /// answers in the answer section", which is how RFC 2308 §2.2 says "there is none". Nobody said that.
        /// </summary>
        [Test]
        [Property("RFC", "8767 §5, 2308 §2.2")]
        public async Task An_Alias_Alone_Does_Not_Stand_In_For_The_Address_Behind_It()
        {

            var server = new NameServer { Answers = query => RawDnsResponder.Build(query, Authoritative, (Alias, RawDnsType.CNAME, 4, RawDnsWriter.NameBytes(Name)), (Name, RawDnsType.A, 1, [192, 0, 2, 1])) };
            using var client = server.NewClient(TimeSpan.FromSeconds(2));

            // The address may be served for three seconds, the alias for six.
            await Ask(client, QName: Alias);
            await Task.Delay(TimeSpan.FromSeconds(4.5));

            server.Answers = null;
            var answer = await Ask(client, QName: Alias);

            Assert.That(AddressesOf(answer),  Is.Empty);
            Assert.That(answer.IsValid,       Is.False);

        }


        /// <summary>
        /// A client that is told not to follow aliases gets the alias as the server sent it, and a stale one in the same way.
        /// </summary>
        [Test]
        [Property("RFC", "8767 §4")]
        public async Task A_Client_That_Follows_No_Alias_Is_Served_The_Alias()
        {

            var server = new NameServer { Answers = AliasAnd(Addresses(1, 1)) };
            using var client = server.NewClient();
            client.FollowCNAMEs = false;

            var fresh = await Ask(client, QName: Alias);
            await ItsTimeToLiveIsOver();
            server.Answers = null;
            var stale = await Ask(client, QName: Alias);

            Assert.Multiple(() => {
                Assert.That(fresh.Answers.Select(record => record.Type),  Is.EqualTo(TypeCNAME), "the control");
                Assert.That(stale.Answers.Select(record => record.Type),  Is.EqualTo(TypeCNAME));
                Assert.That(stale.IsStale,                                Is.True);
            });

        }


        /// <summary>
        /// "A security-aware resolver SHOULD cache each response as a single atomic entry containing the entire answer, including the
        /// named RRset and any associated DNSSEC RRs": a stale address still has its signature. And it claims no more than the
        /// server did: it is whole, somebody answered, and nobody vouched for it.
        /// </summary>
        [Test]
        [Property("RFC", "4035 §4.5, 4035 §3.2.3")]
        public async Task A_Stale_Answer_Has_Its_Signatures_And_Claims_No_More_Than_The_Fresh_One()
        {

            Byte[] signature = [
                0, 1, 13, 2,                                        // covers A, ECDSA P-256, two labels
                0, 0, 0, 1,                                         // original TTL
                0x7F, 0, 0, 0,  0x60, 0, 0, 0,  0x12, 0x34,         // expiration, inception, key tag
                .. RawDnsWriter.NameBytes("example."),
                .. Enumerable.Repeat((Byte) 0x5A, 64)
            ];

            var server = new NameServer { Answers = query => RawDnsResponder.Build(query, Authoritative, (Name, RawDnsType.A, 1, [192, 0, 2, 1]), (Name, RawDnsType.RRSIG, 1, signature)) };
            using var client = server.NewClient();

            var fresh = await Ask(client);
            await ItsTimeToLiveIsOver();
            server.Answers = null;
            var stale = await Ask(client);

            Assert.Multiple(() => {
                Assert.That(fresh.Answers.OfType<RRSIG>().Count(),  Is.EqualTo(1), "the control");
                Assert.That(fresh.AuthenticData,                    Is.False,      "the control");
                Assert.That(stale.Answers.OfType<RRSIG>().Count(),  Is.EqualTo(1));
                Assert.That(AddressesOf(stale),                     Is.EqualTo(new[] { "192.0.2.1" }));
                Assert.That(stale.AuthenticData,                    Is.False);
                Assert.That(stale.IsTruncated,                      Is.False);
                Assert.That(stale.IsTimeout,                        Is.False);
            });

        }


        /// <summary>
        /// An answer put together of an alias and the address behind it, both just answered, is a fresh one, and is
        /// not said to be stale.
        /// </summary>
        [Test]
        public async Task A_Fresh_Answer_Through_An_Alias_Is_Not_Told_To_Be_Stale()
        {

            var server = new NameServer { Answers = AliasAnd(Addresses(60, 1)) };
            using var client = server.NewClient();

            var answer = await Ask(client, QName: Alias);

            Assert.That(AddressesOf(answer),  Is.EqualTo(new[] { "192.0.2.1" }));
            Assert.That(answer.IsStale,       Is.False);

        }

        #endregion

    }

}
