using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// Finding a DNS Push server (RFC 8765 §6.1), and asking for the records where
    /// none takes the subscription (§6.8): Hermod's <c>DNSPushDiscovery</c> and
    /// <c>DNSPushWatcher</c> against a scripted resolver that counts every question.
    /// </summary>
    /// <remarks>
    /// <para>
    /// §6.1 has the client begin at its recursive resolver, over TLS on port 853,
    /// and go to the zone's own push server only when that fails. Hermod's watcher
    /// goes to the zone's push server at once; the RFC words the first step as what
    /// a client "begins by", with no MUST, and a resolver that relays subscriptions
    /// is rare. It is not asked for here.
    /// </para>
    /// <para>
    /// A SERVFAIL or a timeout ends Hermod's search for the zone, where step 4
    /// would have the next label stripped from any response without an SOA. The
    /// RFC describes steps 3 and 4 as how the DNS already works, and a name server
    /// that fails for a name says nothing of its parent. Only NOERROR and NXDOMAIN
    /// responses without an SOA are asked of here.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Property("RFC", "8765")]
    public class DnsPushDiscoveryTests
    {

        #region Data

        private const UInt16 SOA  = 6;
        private const UInt16 A    = 1;
        private const UInt16 AAAA = 28;
        private const UInt16 SRV  = 33;
        private const UInt16 CNAME = 5;
        private const UInt16 TXT   = 16;

        private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(2);

        private static readonly DNSServerCertificateValidationHandler AcceptAll = (_, _, _, _) => TLSValidationResult.Success();

        #endregion


        #region Helpers

        /// <summary>
        /// A resolver whose zones, SRV and A records the test sets: an SOA query of an
        /// apex is answered with its SOA, every other question of a name under an apex
        /// with NODATA and the apex's SOA in the authority section, and a name under
        /// no apex with NXDOMAIN and nothing else. Every question is recorded.
        /// </summary>
        private sealed class Resolver : IAsyncDisposable
        {

            public readonly List<String>                                            Apexes  = [];
            public readonly Dictionary<String, (UInt16, UInt16, UInt16, String)[]>  Srv     = [];
            public readonly Dictionary<String, (String Address, UInt32 Ttl)>        Address = [];
            public          UInt32                                                  SoaTtl  = 3600;
            public          Func<String, UInt16, Byte[], Byte[]?>?                  Override;

            public readonly ConcurrentQueue<(String Name, UInt16 Type, TimeSpan At)> Asked = new();

            private readonly Stopwatch          clock = Stopwatch.StartNew();
            private readonly ScriptedUdpServer  server;

            public Int32 Port => server.Port;

            public Resolver()
                => server = new ScriptedUdpServer(Respond);

            public String[] Questions(UInt16? Type = null)
                => [ .. Asked.Where(q => Type is null || q.Type == Type).Select(q => q.Name) ];

            private Byte[]? Respond(Byte[] Request)
            {

                var question = RawDnsReader.Parse(Request, RawDnsReaderOptions.Lenient).Questions[0];
                var name     = question.Name.Canonical.TrimEnd('.') + ".";

                Asked.Enqueue((name, question.Type, clock.Elapsed));

                if (Override?.Invoke(name, question.Type, Request) is Byte[] scripted)
                    return scripted;

                var apex = Apexes.Where(apex => name == apex || name.EndsWith("." + apex)).
                                  OrderByDescending(apex => apex.Length).
                                  FirstOrDefault();

                if (question.Type == SOA && name == apex)
                    return Response(Request, 0, [ (name, SOA, SoaTtl, Soa(name)) ], []);

                if (question.Type == SRV && Srv.TryGetValue(name, out var srv))
                    return Response(Request, 0, [ .. srv.Select(r => (name, SRV, 300u, SrvData(r.Item1, r.Item2, r.Item3, r.Item4))) ], []);

                if (question.Type == A && Address.TryGetValue(name, out var address))
                    return Response(Request, 0, [ (name, A, address.Ttl, RawDnsWriter.IPv4(address.Address)) ], []);

                return apex is null
                           ? Response(Request, 3, [], [])
                           : Response(Request, 0, [], [ (apex, SOA, SoaTtl, Soa(apex)) ]);

            }

            public ValueTask DisposeAsync()
                => server.DisposeAsync();

        }

        private static Byte[] Soa(String Apex)
            => RawDnsWriter.Soa($"ns1.{Apex}", $"hostmaster.{Apex}", Minimum: 3600);

        private static Byte[] SrvData(UInt16 Priority, UInt16 Weight, UInt16 Port, String Target)
            => new RawDnsWriter().U16(Priority).U16(Weight).U16(Port).Name(Target).ToArray();

        /// <summary>
        /// A response: the question echoed, the RCODE, answers and authority records.
        /// </summary>
        private static Byte[] Response(Byte[]                                                 Request,
                                       Int32                                                  Rcode,
                                       (String Name, UInt16 Type, UInt32 Ttl, Byte[] Data)[]  Answers,
                                       (String Name, UInt16 Type, UInt32 Ttl, Byte[] Data)[]  Authorities)
        {

            var query    = RawDnsReader.Parse(Request, RawDnsReaderOptions.Lenient);
            var question = Request[12..(12 + query.Questions[0].Name.WireLength + 4)];

            var writer   = new RawDnsWriter().
                               Header(query.Id,
                                      (UInt16) (RawDnsResponder.DefaultFlags | RawDnsFlags.RCode(Rcode)),
                                      1, (UInt16) Answers.Length, (UInt16) Authorities.Length, 0).
                               Bytes(question);

            foreach (var (name, type, ttl, data) in Answers.Concat(Authorities))
                writer.RR(name, type, RawDnsClass.IN, ttl, data);

            return writer.ToArray();

        }

        private static DNSClient ClientOf(Resolver Resolver, Boolean Cache = false)
            => new (IPv4Address.Localhost,
                    IPPort.Parse((UInt16) Resolver.Port),
                    QueryTimeout:   QueryTimeout,
                    UseQueryCache:  Cache);

        private static DNSServiceName Name(String Name)
            => DNSServiceName.Parse(Name);

        /// <summary>
        /// A TCP port on loopback that nothing listens on.
        /// </summary>
        private static UInt16 ClosedPort()
        {
            var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port = (UInt16) ((IPEndPoint) listener.LocalEndpoint).Port;
            listener.Stop();
            return port;
        }

        /// <summary>
        /// A push server over TLS: Hermod's server with the suite's standard zone,
        /// conformance.test., or with an empty zone of another name.
        /// </summary>
        private static Task<HermodServerFixture> PushServer(String? OtherZone = null)

            => HermodServerFixture.StartAsync(new HermodServerFixtureOptions {
                   EnableTls = true,
                   Zone      = OtherZone is null
                                   ? ZoneFixtures.CreateStandardZone()
                                   : new InMemoryDNSZone().Add(new org.GraphDefined.Vanaheimr.Hermod.DNS.SOA(
                                         DomainName.Parse(OtherZone),
                                         DNSQueryClasses.IN,
                                         TimeSpan.FromHours(1),
                                         DomainName.Parse("ns1." + OtherZone),
                                         SimpleEMailAddress.Parse("hostmaster@" + OtherZone.TrimEnd('.')),
                                         1,
                                         TimeSpan.FromHours(1),
                                         TimeSpan.FromMinutes(15),
                                         TimeSpan.FromDays(7),
                                         TimeSpan.FromMinutes(3)))
               });

        /// <summary>
        /// A TCP relay in front of a push server that counts the connections made
        /// through it: TLS passes it unread.
        /// </summary>
        private sealed class CountingRelay : IAsyncDisposable
        {

            private readonly TcpListener              listener = new (System.Net.IPAddress.Loopback, 0);
            private readonly CancellationTokenSource  cts      = new ();
            private readonly UInt16                   target;
            private          Int32                    accepted;

            public UInt16 Port      { get; }
            public Int32  Accepted  => Volatile.Read(ref accepted);

            public CountingRelay(UInt16 Target)
            {
                target = Target;
                listener.Start();
                Port   = (UInt16) ((IPEndPoint) listener.LocalEndpoint).Port;
                _      = Task.Run(AcceptLoop);
            }

            private async Task AcceptLoop()
            {
                try
                {
                    while (!cts.IsCancellationRequested)
                    {
                        var inbound  = await listener.AcceptTcpClientAsync(cts.Token);
                        Interlocked.Increment(ref accepted);
                        var outbound = new TcpClient();
                        await outbound.ConnectAsync(System.Net.IPAddress.Loopback, target, cts.Token);
                        _ = Pipe(inbound, outbound);
                        _ = Pipe(outbound, inbound);
                    }
                }
                catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or SocketException) { }
            }

            private async Task Pipe(TcpClient From, TcpClient To)
            {
                try
                {
                    await From.GetStream().CopyToAsync(To.GetStream(), cts.Token);
                }
                catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or IOException or SocketException) { }
                finally
                {
                    From.Dispose();
                    To.Dispose();
                }
            }

            public async ValueTask DisposeAsync()
            {
                await cts.CancelAsync();
                listener.Stop();
            }

        }

        private static DNSPushWatcher WatcherOf(DNSClient Client)
            => new (Client) {
                   CertificateValidator  = AcceptAll,
                   QueryTimeout          = QueryTimeout,
                   RetryDelay            = TimeSpan.FromMinutes(5)
               };

        private const String Zone = "conformance.test.";
        private const String Push = "_dns-push-tls._tcp.conformance.test.";

        /// <summary>
        /// A response with answers of any class: the question echoed, NOERROR.
        /// </summary>
        private static Byte[] Answer(Byte[]                                                               Request,
                                     params (String Name, UInt16 Type, UInt16 Class, UInt32 Ttl, Byte[] Data)[]  Answers)
        {

            var query    = RawDnsReader.Parse(Request, RawDnsReaderOptions.Lenient);
            var question = Request[12..(12 + query.Questions[0].Name.WireLength + 4)];

            var writer   = new RawDnsWriter().
                               Header(query.Id, (UInt16) RawDnsResponder.DefaultFlags, 1, (UInt16) Answers.Length, 0, 0).
                               Bytes(question);

            foreach (var (name, type, cls, ttl, data) in Answers)
                writer.RR(name, type, cls, ttl, data);

            return writer.ToArray();

        }

        private static String[] Addresses(DNSPushWatch Watch)
            => [ .. Watch.Records.OfType<org.GraphDefined.Vanaheimr.Hermod.DNS.A>().Select(record => record.IPv4Address.ToString()).Order() ];

        private static async Task<Boolean> Eventually(Func<Boolean> Condition, TimeSpan Timeout)
        {

            var until = DateTime.UtcNow + Timeout;

            while (DateTime.UtcNow < until)
            {
                if (Condition())
                    return true;
                await Task.Delay(25);
            }

            return Condition();

        }

        /// <summary>
        /// A resolver that knows conformance.test. and its push server, behind
        /// the given port, at 127.0.0.1.
        /// </summary>
        private static Resolver PushResolver(UInt16 Port)
        {
            var resolver = new Resolver();
            resolver.Apexes.Add(Zone);
            resolver.Srv[Push]                         = [ (0, 0, Port, "push.conformance.test.") ];
            resolver.Address["push.conformance.test."] = ("127.0.0.1", 300);
            return resolver;
        }

        private const String Printer = "printer.office.example.";

        #endregion


        #region Finding the zone (§6.1 steps 1 to 4)

        [Test]
        public async Task An_Soa_In_The_Answer_Names_The_Zone()
        {

            await using var resolver = new Resolver();
            resolver.Apexes.Add("printers.office.example.");

            using var client = ClientOf(resolver);

            var zone = await DNSPushDiscovery.FindZoneAsync(client, Name("printers.office.example."), QueryTimeout);

            Assert.Multiple(() => {
                Assert.That(zone?.FullName.TrimEnd('.'), Is.EqualTo("printers.office.example"), "step 2: the SOA of the name itself");
                Assert.That(resolver.Asked.Select(q => (q.Name, q.Type)), Is.EqualTo(new[] { ("printers.office.example.", SOA) }),
                            "step 1: one query, of type SOA, for the name to be subscribed to");
            });

        }

        [TestCase(0, TestName = "An_Soa_In_The_Authority_Section_Names_The_Zone(NODATA)")]
        [TestCase(3, TestName = "An_Soa_In_The_Authority_Section_Names_The_Zone(NXDOMAIN)")]
        public async Task An_Soa_In_The_Authority_Section_Names_The_Zone(Int32 Rcode)
        {

            await using var resolver = new Resolver();
            resolver.Override = (name, type, request) => type == SOA
                                                             ? Response(request, Rcode, [], [ ("office.example.", SOA, 3600, Soa("office.example.")) ])
                                                             : null;

            using var client = ClientOf(resolver);

            var zone = await DNSPushDiscovery.FindZoneAsync(client, Name("_ipp._tcp.head.office.example."), QueryTimeout);

            Assert.Multiple(() => {
                Assert.That(zone?.FullName.TrimEnd('.'), Is.EqualTo("office.example"), "step 3: the SOA of the closest enclosing zone, in the authority section");
                Assert.That(resolver.Questions(), Is.EqualTo(new[] { "_ipp._tcp.head.office.example." }), "found with the first query");
            });

        }

        [Test]
        public async Task Without_An_Soa_The_Name_Loses_One_Label_At_A_Time_Down_To_Two()
        {

            await using var resolver = new Resolver();
            resolver.Override = (name, type, request) => Response(request, 0, [], []);

            using var client = ClientOf(resolver);

            var zone = await DNSPushDiscovery.FindZoneAsync(client, Name("_ipp._tcp.head.office.example."), QueryTimeout);

            Assert.Multiple(() => {
                Assert.That(zone, Is.Null, "a network configuration error: the client gives up");
                Assert.That(resolver.Questions(SOA), Is.EqualTo(new[] {
                                "_ipp._tcp.head.office.example.",
                                "_tcp.head.office.example.",
                                "head.office.example.",
                                "office.example."
                            }), "step 4: one label less each time, while the name has at least two; the TLD is not asked");
            });

        }

        [Test]
        public async Task The_Search_Stops_At_The_First_Soa()
        {

            await using var resolver = new Resolver();
            resolver.Override = (name, type, request) => name == "head.office.example."
                                                             ? Response(request, 0, [ (name, SOA, 3600, Soa(name)) ], [])
                                                             : Response(request, 3, [], []);

            using var client = ClientOf(resolver);

            var zone = await DNSPushDiscovery.FindZoneAsync(client, Name("_ipp._tcp.head.office.example."), QueryTimeout);

            Assert.Multiple(() => {
                Assert.That(zone?.FullName.TrimEnd('.'), Is.EqualTo("head.office.example"));
                Assert.That(resolver.Questions(SOA), Is.EqualTo(new[] {
                                "_ipp._tcp.head.office.example.",
                                "_tcp.head.office.example.",
                                "head.office.example."
                            }), "the closest enclosing zone, and no further query");
            });

        }

        [Test]
        public async Task An_Soa_That_Does_Not_Enclose_The_Name_Is_Not_Its_Zone()
        {

            // A resolver that follows a CNAME answers with the SOA of the zone the alias
            // points into; the zone the name is in is the one that encloses it.
            await using var resolver = new Resolver();
            resolver.Override = (name, type, request) => name == "office.example."
                                                             ? Response(request, 0, [ (name, SOA, 3600, Soa(name)) ], [])
                                                             : Response(request, 0, [], [ ("elsewhere.example.", SOA, 3600, Soa("elsewhere.example.")) ]);

            using var client = ClientOf(resolver);

            var zone = await DNSPushDiscovery.FindZoneAsync(client, Name("printer.office.example."), QueryTimeout);

            Assert.That(zone?.FullName.TrimEnd('.'), Is.EqualTo("office.example"),
                        "the closest enclosing zone containing the name, not a zone beside it");

        }

        [Test]
        public async Task Discovery_Answers_Are_Kept_For_Their_TTL_And_No_Longer()
        {

            // "The client MUST respect the DNS TTL values on records it receives while
            // performing the discovery process and store them in its local cache with
            // this lifetime".
            await using var resolver = new Resolver { SoaTtl = 2 };
            resolver.Apexes.Add("office.example.");

            using var client = ClientOf(resolver, Cache: true);

            await DNSPushDiscovery.FindZoneAsync(client, Name("office.example."), QueryTimeout);
            await DNSPushDiscovery.FindZoneAsync(client, Name("office.example."), QueryTimeout);

            var withinTtl = resolver.Questions(SOA).Length;

            await Task.Delay(TimeSpan.FromMilliseconds(2600));

            var zone = await DNSPushDiscovery.FindZoneAsync(client, Name("office.example."), QueryTimeout);

            Assert.Multiple(() => {
                Assert.That(withinTtl,                       Is.EqualTo(1), "the second discovery within the TTL is answered from the cache");
                Assert.That(resolver.Questions(SOA).Length,  Is.EqualTo(2), "after the TTL the SOA is asked for again");
                Assert.That(zone?.FullName.TrimEnd('.'),     Is.EqualTo("office.example"));
            });

        }

        #endregion

        #region Finding the push servers (§6.1 steps 5 to 7, RFC 2782)

        [Test]
        public async Task The_Srv_Query_Is_For_Dns_Push_Tls_Under_The_Zone_And_Names_Target_And_Port()
        {

            await using var resolver = new Resolver();
            resolver.Srv["_dns-push-tls._tcp.office.example."] = [ (0, 0, 5352, "push.office.example.") ];

            using var client = ClientOf(resolver);

            var servers = await DNSPushDiscovery.FindServersAsync(client, Name("office.example."), DNSPushServices.TLS, QueryTimeout);

            Assert.Multiple(() => {
                Assert.That(resolver.Asked.Select(q => (q.Name, q.Type)), Is.EqualTo(new[] { ("_dns-push-tls._tcp.office.example.", SRV) }),
                            "step 5: SRV, for _dns-push-tls._tcp.<zone>");
                Assert.That(servers,                                       Has.Count.EqualTo(1));
                Assert.That(servers[0].Target.FullName.TrimEnd('.'),      Is.EqualTo("push.office.example"), "step 6: the SRV target");
                Assert.That(servers[0].Port.ToUInt16(),                    Is.EqualTo(5352), "step 6: the port in the SRV record, which need not be 53 or 853");
            });

        }

        [Test]
        public async Task Lower_Priorities_Come_First()
        {

            await using var resolver = new Resolver();
            resolver.Srv["_dns-push-tls._tcp.office.example."] = [ (20, 5, 5320, "b.office.example."),
                                                                    (10, 5, 5310, "a.office.example."),
                                                                    (30, 5, 5330, "c.office.example.") ];

            using var client = ClientOf(resolver, Cache: true);

            for (var seed = 0; seed < 20; seed++)
            {
                var servers = await DNSPushDiscovery.FindServersAsync(client, Name("office.example."), DNSPushServices.TLS, QueryTimeout, new Random(seed));
                Assert.That(servers.Select(s => s.Port.ToUInt16()), Is.EqualTo(new UInt16[] { 5310, 5320, 5330 }),
                            "step 7: the server with the lowest priority is contacted first (RFC 2782)");
            }

        }

        [TestCase(1, 3, 0.55, 0.85, TestName = "Among_Equal_Priorities_The_Weight_Is_The_Chance_To_Come_First(1 to 3)")]
        [TestCase(0, 10, 0.04, 0.15, TestName = "Among_Equal_Priorities_The_Weight_Is_The_Chance_To_Come_First(0 to 10)")]
        public async Task Among_Equal_Priorities_The_Weight_Is_The_Chance_To_Come_First(Int32 LightWeight, Int32 HeavyWeight, Double Low, Double High)
        {

            // RFC 2782: "Larger weights SHOULD be given a proportionately higher
            // probability of being selected", and records of weight 0 "should have a
            // very small chance of being selected" beside heavier ones. Its algorithm
            // draws a number "between 0 and the sum computed (inclusive)" and takes
            // the first record whose running sum reaches it: a 0 goes to the record
            // arranged first, which gets one chance in sum + 1 more than its weight.
            // With weights 1 and 3 the heavier comes first in 3/5 or 4/5 of the runs,
            // as the records are arranged in "any order"; with 0 and 10 the record of
            // weight 0, arranged first by rule, in 1/11. The bounds are those, with
            // room for chance over 4000 runs.
            await using var resolver = new Resolver();
            resolver.Srv["_dns-push-tls._tcp.office.example."] = [ (10, (UInt16) LightWeight, 5301, "light.office.example."),
                                                                   (10, (UInt16) HeavyWeight, 5302, "heavy.office.example.") ];

            using var client = ClientOf(resolver, Cache: true);

            var random  = new Random(8765);
            var heavy   = 0;
            const Int32 Runs = 4000;

            for (var run = 0; run < Runs; run++)
                if ((await DNSPushDiscovery.FindServersAsync(client, Name("office.example."), DNSPushServices.TLS, QueryTimeout, random))[0].Port.ToUInt16() == 5302)
                    heavy++;

            var lightShare = 1.0 - (Double) heavy / Runs;
            var expected   = LightWeight == 0 ? "a small chance, not none" : $"about {LightWeight}/{LightWeight + HeavyWeight}";

            if (LightWeight == 0)
                Assert.That(lightShare, Is.InRange(Low, High), $"the record of weight 0 came first in {lightShare:P1} of the runs; {expected}");
            else
                Assert.That(1.0 - lightShare, Is.InRange(Low, High), $"the heavier record came first in {1.0 - lightShare:P1} of the runs; {expected} for the lighter");

        }

        [Test]
        public async Task A_Target_Of_The_Root_Says_There_Is_No_Push_Server()
        {

            // RFC 2782: "A Target of "." means that the service is decidedly not
            // available at this domain."
            await using var resolver = new Resolver();
            resolver.Srv["_dns-push-tls._tcp.office.example."] = [ (0, 0, 0, ".") ];

            using var client = ClientOf(resolver);

            var servers = await DNSPushDiscovery.FindServersAsync(client, Name("office.example."), DNSPushServices.TLS, QueryTimeout);

            Assert.That(servers, Is.Empty);

        }

        #endregion

        #region The watcher: on to the next server (§6.1 step 7), one session a server

        [Test]
        public async Task An_Unreachable_Server_Is_Followed_By_The_Next()
        {

            await using var push     = await PushServer();
            await using var resolver = new Resolver();

            resolver.Apexes.Add(Zone);
            resolver.Srv[Push]                       = [ ( 0, 0, ClosedPort(), "dead.conformance.test."),
                                                         (10, 0, push.TlsPort, "push.conformance.test.") ];
            resolver.Address["dead.conformance.test."] = ("127.0.0.1", 300);
            resolver.Address["push.conformance.test."] = ("127.0.0.1", 300);

            using var       client  = ClientOf(resolver);
            await using var watcher = WatcherOf(client);

            var watch = await watcher.WatchAsync(Name(ZoneFixtures.AName), DNSResourceRecordTypes.A);

            Assert.Multiple(() => {
                Assert.That(watch.Mode,                     Is.EqualTo(DNSPushWatchModes.Pushed), "\"If a server is ... not reachable ... then a subsequent server is to be contacted\"");
                Assert.That(watch.Server?.Port.ToUInt16(),  Is.EqualTo(push.TlsPort),           "the second server, of priority 10");
            });

        }

        [Test]
        public async Task A_Server_Without_An_Address_Is_Followed_By_The_Next()
        {

            // The SRV target of priority 0 has no A or AAAA record: there is nothing
            // to connect to.
            await using var push     = await PushServer();
            await using var resolver = new Resolver();

            resolver.Apexes.Add(Zone);
            resolver.Srv[Push]                         = [ ( 0, 0, push.TlsPort, "nowhere.conformance.test."),
                                                           (10, 0, push.TlsPort, "push.conformance.test.") ];
            resolver.Address["push.conformance.test."] = ("127.0.0.1", 300);

            using var       client  = ClientOf(resolver);
            await using var watcher = WatcherOf(client);

            var watch = await watcher.WatchAsync(Name(ZoneFixtures.AName), DNSResourceRecordTypes.A);

            Assert.Multiple(() => {
                Assert.That(watch.Mode,                                    Is.EqualTo(DNSPushWatchModes.Pushed), "a subsequent server is to be contacted");
                Assert.That(watch.Server?.Target.FullName.TrimEnd('.'),    Is.EqualTo("push.conformance.test"));
            });

        }

        [Test]
        public async Task A_Server_That_Refuses_Is_Followed_By_The_Next()
        {

            // The first server is authoritative for another zone and answers NOTAUTH.
            await using var refusing = await PushServer(OtherZone: "other.test.");
            await using var push     = await PushServer();
            await using var resolver = new Resolver();

            resolver.Apexes.Add(Zone);
            resolver.Srv[Push]                          = [ ( 0, 0, refusing.TlsPort, "refusing.conformance.test."),
                                                            (10, 0, push.    TlsPort, "push.conformance.test.") ];
            resolver.Address["refusing.conformance.test."] = ("127.0.0.1", 300);
            resolver.Address["push.conformance.test."]     = ("127.0.0.1", 300);

            using var       client  = ClientOf(resolver);
            await using var watcher = WatcherOf(client);

            var watch = await watcher.WatchAsync(Name(ZoneFixtures.AName), DNSResourceRecordTypes.A);

            Assert.Multiple(() => {
                Assert.That(watch.Mode,                     Is.EqualTo(DNSPushWatchModes.Pushed), "\"If a server is not willing to accept a subscription request ... a subsequent server is to be contacted\"");
                Assert.That(watch.Server?.Port.ToUInt16(),  Is.EqualTo(push.TlsPort));
            });

        }

        [Test]
        public async Task Each_Subscription_Repeats_Discovery_And_One_Server_Has_One_Session()
        {

            // "Each time a client makes a new DNS Push Notification subscription, it
            // SHOULD repeat the discovery process ... If a client already has a DSO
            // session with that DNS server, the client SHOULD reuse that existing DSO
            // session for the new subscription".
            await using var push     = await PushServer();
            await using var relay    = new CountingRelay(push.TlsPort);
            await using var resolver = new Resolver();

            resolver.Apexes.Add(Zone);
            resolver.Srv[Push]                         = [ (0, 0, relay.Port, "push.conformance.test.") ];
            resolver.Address["push.conformance.test."] = ("127.0.0.1", 300);

            using var       client  = ClientOf(resolver);
            await using var watcher = WatcherOf(client);

            var first  = await watcher.WatchAsync(Name(ZoneFixtures.AName),     DNSResourceRecordTypes.A);
            var second = await watcher.WatchAsync(Name(ZoneFixtures.MultiName), DNSResourceRecordTypes.A);

            Assert.Multiple(() => {
                Assert.That(first.Mode,                     Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(second.Mode,                    Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(resolver.Questions(SRV),        Has.Length.EqualTo(2), "the push servers were looked up for each subscription");
                Assert.That(relay.Accepted,                 Is.EqualTo(1),         "and the one connection to the server carried both");
            });

        }

        #endregion

        #region The watcher answers its DNS client from the push (README "The cache")

        [TestCase(true,  TestName = "Queries_For_A_Pushed_Name_Are_Answered_From_The_Push(True)")]
        [TestCase(false, TestName = "Queries_For_A_Pushed_Name_Are_Answered_From_The_Push(False)")]
        public async Task Queries_For_A_Pushed_Name_Are_Answered_From_The_Push(Boolean AnswerQueries)
        {

            // RFC 8765 §6.3.1: while subscribed, the TTL of a pushed record "is not
            // decremented" and "a client does not have to poll to verify that the
            // record is still there": the pushed records are the answer. Hermod
            // answers its DNS client from them, ahead of the cache, unless told not to.
            await using var push     = await PushServer();
            await using var resolver = PushResolver(push.TlsPort);

            using var       client   = ClientOf(resolver, Cache: true);
            await using var watcher  = WatcherOf(client);

            if (!AnswerQueries)
                watcher.AnswerQueries = false;

            var watch = await watcher.WatchAsync(Name(ZoneFixtures.AName), DNSResourceRecordTypes.A);

            Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Pushed));
            Assert.That(await Eventually(() => watch.Records.Count == 1, TimeSpan.FromSeconds(3)), Is.True, "the first PUSH carries the A record");

            Int32 Asked() => resolver.Questions(A).Count(name => name == ZoneFixtures.AName);

            var before = Asked();
            var info   = await client.Query(Name(ZoneFixtures.AName), [ DNSResourceRecordTypes.A ], QueryTimeout);

            if (!AnswerQueries)
            {
                Assert.Multiple(() => {
                    Assert.That(Asked(),                       Is.EqualTo(before + 1),       "AnswerQueries = false: the resolver is asked");
                    Assert.That(info.Origin.Port.ToUInt16(),   Is.EqualTo(resolver.Port),    "and answers");
                });
                return;
            }

            Assert.Multiple(() => {
                Assert.That(Asked(),                                     Is.EqualTo(before),                       "the resolver is not asked for a pushed name");
                Assert.That(info.Answers.OfType<org.GraphDefined.Vanaheimr.Hermod.DNS.A>().Select(a => a.IPv4Address.ToString()),
                                                                         Is.EqualTo(new[] { ZoneFixtures.AAddress }), "the pushed record is the answer");
                Assert.That(info.ResponseCode,                           Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(info.IsValid,                                Is.True);
                Assert.That(info.IsTimeout,                              Is.False);
                Assert.That(info.IsTruncated,                            Is.False,                                 "the pushed RRset is whole (RFC 1035 §4.1.1 TC)");
                Assert.That(info.Origin.Port.ToUInt16(),                 Is.EqualTo(push.TlsPort),                 "the answer says it came from the push server");
                Assert.That(info.Origin.Transport,                       Is.EqualTo(DNSTransport.TLS),             "over TLS");
            });

        }

        [TestCase(ZoneFixtures.CNameAlias, TestName = "Neither_An_Alias_Nor_A_Name_Without_Records_Is_Answered_From_The_Push(alias)")]
        [TestCase(ZoneFixtures.TxtName,    TestName = "Neither_An_Alias_Nor_A_Name_Without_Records_Is_Answered_From_The_Push(empty)")]
        public async Task Neither_An_Alias_Nor_A_Name_Without_Records_Is_Answered_From_The_Push(String Watched)
        {

            // §6.2.1: a SUBSCRIBE for A matches a CNAME of the name too, and "A client may
            // SUBSCRIBE to records that are unknown to the server". An alias is the
            // resolver's to follow; a name without records is no answer either.
            await using var push     = await PushServer();
            await using var resolver = PushResolver(push.TlsPort);

            using var       client   = ClientOf(resolver, Cache: true);
            await using var watcher  = WatcherOf(client);

            var watch = await watcher.WatchAsync(Name(Watched), DNSResourceRecordTypes.A);

            Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Pushed));

            // Past the first PUSH, or past the query time after which a server that
            // pushed nothing holds nothing (README "The first PUSH").
            await Task.Delay(QueryTimeout + TimeSpan.FromMilliseconds(500));

            Int32 Asked() => resolver.Questions(A).Count(name => name == Watched);

            var before = Asked();
            var info   = await client.Query(Name(Watched), [ DNSResourceRecordTypes.A ], QueryTimeout);

            Assert.Multiple(() => {
                Assert.That(Asked(),                       Is.EqualTo(before + 1),    "the resolver is asked");
                Assert.That(info.Origin.Port.ToUInt16(),   Is.EqualTo(resolver.Port), "and answers");
            });

        }

        #endregion

        #region Polling where no server takes the subscription (§6.8)

        [Test]
        [Category(TestCategories.Slow)]
        public async Task Without_A_Push_Server_The_Records_Are_Asked_For_No_Sooner_Than_Two_Seconds_After_Their_TTL()
        {

            // "The interval between successive DNS queries for the same name, type, and
            // class SHOULD be at least the minimum of 900 seconds (15 minutes) or two
            // seconds more than the TTL of the answer RRset." And "Each time a client is
            // about to reissue its query ... it should first make a new attempt to
            // establish a DNS Push Notification subscription".
            await using var resolver = new Resolver();

            resolver.Apexes.Add("office.example.");
            resolver.Address["printer.office.example."] = ("192.0.2.80", 1);

            using var       client  = ClientOf(resolver);
            await using var watcher = WatcherOf(client);

            var watch = await watcher.WatchAsync(Name("printer.office.example."), DNSResourceRecordTypes.A);

            Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Polling), "no SRV record: no push server");

            await Task.Delay(TimeSpan.FromSeconds(4.5));

            var asked = resolver.Asked.ToArray();
            var polls = asked.Where(q => q.Name == "printer.office.example." && q.Type == A).Select(q => q.At).ToArray();

            Assert.That(polls, Has.Length.GreaterThanOrEqualTo(2), "the records are asked for again");

            var srvBetween = asked.Count(q => q.Type == SRV && q.At > polls[0] && q.At < polls[1]);

            Assert.Multiple(() => {
                Assert.That(polls[1] - polls[0], Is.GreaterThanOrEqualTo(TimeSpan.FromMilliseconds(2950)),
                            "a TTL of 1 s: the next query no sooner than 1 + 2 s later");
                Assert.That(srvBetween,          Is.GreaterThanOrEqualTo(1),
                            "the push servers were looked for again before the records were asked for again");
            });

        }

        [TestCase(false, TestName = "Without_A_Zone_Or_A_Push_Server_The_Records_Are_Asked_For(no zone)")]
        [TestCase(true,  TestName = "Without_A_Zone_Or_A_Push_Server_The_Records_Are_Asked_For(no SRV)")]
        public async Task Without_A_Zone_Or_A_Push_Server_The_Records_Are_Asked_For(Boolean WithZone)
        {

            // §6.8: "it may be that the zone apex discovery fails, or there is no
            // "_dns-push-tls._tcp.<zone>" SRV record" — the client "will obtain the
            // answer it seeks via a conventional DNS query instead".
            await using var resolver = new Resolver();

            if (WithZone)
            {
                resolver.Apexes.Add("office.example.");
                resolver.Address[Printer] = ("192.0.2.80", 300);
            }
            else
                resolver.Override = (name, type, request) => name == Printer && type == A
                                                                 ? Response(request, 0, [ (name, A, 300, RawDnsWriter.IPv4("192.0.2.80")) ], [])
                                                                 : Response(request, 0, [], []);

            using var       client  = ClientOf(resolver);
            await using var watcher = WatcherOf(client);

            // A watch that neither subscribes nor asks would never return.
            using var cts   = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var       watch = await watcher.WatchAsync(Name(Printer), DNSResourceRecordTypes.A, CancellationToken: cts.Token);

            Assert.Multiple(() => {
                Assert.That(watch.Mode,         Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(Addresses(watch),   Is.EqualTo(new[] { "192.0.2.80" }), "the records were asked for");
            });

        }

        [Test]
        public async Task A_Poll_Asks_The_Resolver_Not_The_Clients_Cache()
        {

            // §6.8 waits two seconds past the TTL so that the answer "has definitely
            // expired from the cache" of the resolver: the poll is a query that goes
            // out, not one the client answers from its own cache.
            await using var resolver = new Resolver();
            resolver.Apexes.Add("office.example.");
            resolver.Address[Printer] = ("192.0.2.80", 300);

            using var       client  = ClientOf(resolver, Cache: true);
            await using var watcher = WatcherOf(client);

            // The discovery asks for the SOA of the name first, and the NODATA it gets
            // takes the client's cache entry for the name, address and all. A first
            // watch learns the zone, so the second one finds it in the cache, and its
            // poll leaves the address there for 300 s.
            await (await watcher.WatchAsync(Name(Printer), DNSResourceRecordTypes.A)).DisposeAsync();

            resolver.Address[Printer] = ("192.0.2.81", 300);                                  // the resolver is idle now

            // The control: the client's cache still holds the old address.
            var cached = await client.Query(Name(Printer), [ DNSResourceRecordTypes.A ], QueryTimeout);

            var watch  = await watcher.WatchAsync(Name(Printer), DNSResourceRecordTypes.A);

            // And a polled name is no pushed one: the client answers it as ever.
            var info  = await client.Query(Name(Printer), [ DNSResourceRecordTypes.A ], QueryTimeout);

            Assert.Multiple(() => {
                Assert.That(cached.Answers.OfType<org.GraphDefined.Vanaheimr.Hermod.DNS.A>().Select(a => a.IPv4Address.ToString()),
                                                        Is.EqualTo(new[] { "192.0.2.80" }), "the control: the cache holds the old address");
                Assert.That(watch.Mode,                 Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(Addresses(watch),           Is.EqualTo(new[] { "192.0.2.81" }), "the resolver's answer, not the cached one");
                Assert.That(info,                       Is.Not.Null);
                Assert.That(info.Answers.Any(),         Is.True, "the client still answers a polled name");
            });

        }

        [Test]
        [Category(TestCategories.Slow)]
        public async Task Only_Real_Changes_Are_Reported_And_A_Record_Gone_Is_Removed()
        {

            // §6.8: the query is "repeated at some interval to detect when the answer
            // RRset changes". A failed query is no change, an answer as before is no
            // change, and a NODATA after the record is its removal.
            await using var resolver = new Resolver();
            resolver.Apexes.Add("office.example.");

            var asked = 0;

            resolver.Override = (name, type, request) => {

                if (name != Printer || type != A)
                    return null;

                // DNSClient asks once more after a SERVFAIL (MaxRetries is 1), so the
                // first poll fails only when both answers are SERVFAIL.
                return Interlocked.Increment(ref asked) switch {
                    1 or 2 => Response(request, 2, [], []),                                                   // SERVFAIL
                    3 or 4 => Response(request, 0, [ (name, A, 1, RawDnsWriter.IPv4("192.0.2.80")) ], []),
                    _      => null                                                                            // NODATA, the apex's SOA
                };

            };

            var changes = new ConcurrentQueue<DNSPushChanges>();

            using var       client  = ClientOf(resolver);
            await using var watcher = WatcherOf(client);

            watcher.RetryDelay = TimeSpan.FromSeconds(1);

            await watcher.WatchAsync(Name(Printer), DNSResourceRecordTypes.A,
                                     OnChanges: (_, change) => { changes.Enqueue(change); return Task.CompletedTask; });

            Assert.That(await Eventually(() => changes.Any(change => change.Removed.Count > 0), TimeSpan.FromSeconds(12)), Is.True,
                        "the record gone is reported removed");

            await Task.Delay(500);

            var all = changes.ToArray();

            Assert.Multiple(() => {
                Assert.That(all,                    Has.Length.EqualTo(2), "two changes: the record came, the record went — " +
                                                                           String.Join(", ", all.Select(c => $"+{c.Added.Count}/-{c.Removed.Count}")));
                Assert.That(all[0].Added.Count,     Is.EqualTo(1));
                Assert.That(all[0].Removed,         Is.Empty);
                Assert.That(all[^1].Added,          Is.Empty);
                Assert.That(all[^1].Removed.Count,  Is.EqualTo(1));
            });

        }

        [Test]
        public async Task A_Poll_Keeps_Only_The_Watched_Name_Class_And_Type_And_A_Cname()
        {

            // The poll's counterpart of §6.3.1: "the record name MUST match the name
            // given in the SUBSCRIBE request", "the TYPE of the record must either be
            // CNAME or match the TYPE", and "the CLASS of the record must match".
            const String Alias = "alias.office.example.";

            await using var resolver = new Resolver();
            resolver.Apexes.Add("office.example.");

            resolver.Override = (name, type, request) => (name, type) switch {

                (Printer, A) => Answer(request,
                                       (Printer, A,   RawDnsClass.IN, 300, RawDnsWriter.IPv4("192.0.2.80")),
                                       (Printer, TXT, RawDnsClass.IN, 300, new Byte[] { 3, (Byte) 'o', (Byte) 'f', (Byte) 'f' }),
                                       (Printer, A,   RawDnsClass.CH, 300, RawDnsWriter.IPv4("192.0.2.81"))),

                (Alias, A)   => Answer(request,
                                       (Alias,   CNAME, RawDnsClass.IN, 300, RawDnsWriter.NameBytes(Printer)),
                                       (Printer, A,     RawDnsClass.IN, 300, RawDnsWriter.IPv4("192.0.2.80"))),

                _            => null

            };

            using var       client  = ClientOf(resolver);
            await using var watcher = WatcherOf(client);

            var printer = await watcher.WatchAsync(Name(Printer), DNSResourceRecordTypes.A);
            var alias   = await watcher.WatchAsync(Name(Alias),   DNSResourceRecordTypes.A);

            Assert.Multiple(() => {
                Assert.That(printer.Records.Select(r => (r.Type, r.Class)), Is.EqualTo(new[] { (DNSResourceRecordTypes.A, DNSQueryClasses.IN) }),
                            "neither the TXT record nor the A record of class CH");
                Assert.That(Addresses(printer),                           Is.EqualTo(new[] { "192.0.2.80" }));
                Assert.That(alias.Records.Select(r => r.Type),            Is.EqualTo(new[] { DNSResourceRecordTypes.CNAME }),
                            "the alias's CNAME, and not the A record of its target");
            });

        }

        [Test]
        public async Task A_Stale_Answer_Is_No_Answer_And_The_Records_Age()
        {

            // RFC 8767 §7: "Stale data is used only when refreshing has failed". A
            // client that serves stale hands it out when its resolver fails; for the
            // watch that is a failed poll, after which the records age out (README:
            // "where nobody answers, they age").
            await using var resolver = new Resolver();
            resolver.Apexes.Add("office.example.");

            var asked = 0;

            resolver.Override = (name, type, request) => name == Printer && type == A
                                                             ? Interlocked.Increment(ref asked) == 1
                                                                   ? Response(request, 0, [ (name, A, 1, RawDnsWriter.IPv4("192.0.2.80")) ], [])
                                                                   : Response(request, 2, [], [])
                                                             : null;

            using var client = ClientOf(resolver, Cache: true);
            client.ServeStale = TimeSpan.FromMinutes(1);

            var changes = new ConcurrentQueue<DNSPushChanges>();

            await using var watcher = WatcherOf(client);

            var watch = await watcher.WatchAsync(Name(Printer), DNSResourceRecordTypes.A,
                                                 OnChanges: (_, change) => { changes.Enqueue(change); return Task.CompletedTask; });

            Assert.That(Addresses(watch), Is.EqualTo(new[] { "192.0.2.80" }));

            var removed = await Eventually(() => changes.Any(change => change.Removed.Count == 1), TimeSpan.FromSeconds(5));

            Assert.Multiple(() => {
                Assert.That(removed,        Is.True, "the second poll gets SERVFAIL and a stale answer: the record, expired, is removed");
                Assert.That(watch.Records,  Is.Empty);
            });

        }

        [Test]
        [Category(TestCategories.Slow)]
        public async Task A_Server_That_Can_Be_Reached_Again_Takes_Over_And_The_Polled_Records_Stay()
        {

            // §6.8: "After a temporary misconfiguration has been remedied, this allows
            // a client that is polling to return to using DNS Push Notifications". The
            // push server's target has no address at first; once it has one, the next
            // poll subscribes. The README: "the polled records stay until it" — the
            // first PUSH, which brings the same record.
            await using var push     = await PushServer();
            await using var resolver = new Resolver();
            using var       reachable = new ManualResetEventSlim();

            resolver.Apexes.Add(Zone);
            resolver.Srv[Push]                  = [ (0, 0, push.TlsPort, "push.conformance.test.") ];
            resolver.Address[ZoneFixtures.AName] = (ZoneFixtures.AAddress, 1);
            resolver.Override = (name, type, request) => name == "push.conformance.test." && type == A && reachable.IsSet
                                                             ? Response(request, 0, [ (name, A, 300, RawDnsWriter.IPv4("127.0.0.1")) ], [])
                                                             : null;

            var changes = new ConcurrentQueue<DNSPushChanges>();

            using var       client  = ClientOf(resolver);
            await using var watcher = WatcherOf(client);

            watcher.RetryDelay = TimeSpan.FromSeconds(1);

            var watch = await watcher.WatchAsync(Name(ZoneFixtures.AName), DNSResourceRecordTypes.A,
                                                 OnChanges: (_, change) => { changes.Enqueue(change); return Task.CompletedTask; });

            Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Polling), "no address for the push server: polling");

            reachable.Set();

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed, TimeSpan.FromSeconds(8)), Is.True,
                        "after its retry delay the server is tried again, before the next poll, and takes the subscription");

            await Task.Delay(TimeSpan.FromSeconds(1));

            var all = changes.ToArray();

            Assert.Multiple(() => {
                Assert.That(all.Where(change => change.Removed.Count > 0), Is.Empty,
                            "the polled record was not taken away and brought back by the takeover");
                Assert.That(all,                Has.Length.EqualTo(1), "one change: the polled record");
                Assert.That(Addresses(watch),   Is.EqualTo(new[] { ZoneFixtures.AAddress }));
            });

        }


        #endregion

        #region The watcher's lifetime

        [Test]
        public async Task Ending_One_Of_Two_Watches_Keeps_The_Session_For_The_Other()
        {

            // §6.7: closing the session cancels "all subscriptions" on it. A watch
            // that ends takes its own subscription away, not its neighbour's.
            await using var push     = await PushServer();
            await using var resolver = PushResolver(push.TlsPort);

            using var       client  = ClientOf(resolver);
            await using var watcher = WatcherOf(client);

            var first  = await watcher.WatchAsync(Name(ZoneFixtures.AName),     DNSResourceRecordTypes.A);
            var second = await watcher.WatchAsync(Name(ZoneFixtures.MultiName), DNSResourceRecordTypes.A);

            Assert.That(watcher.Sessions, Is.EqualTo(1), "one server, one session");

            await first.DisposeAsync();

            var afterFirst = watcher.Sessions;

            await second.DisposeAsync();

            Assert.Multiple(() => {
                Assert.That(afterFirst,        Is.EqualTo(1),                          "the session stays for the other watch");
                Assert.That(watcher.Sessions,  Is.EqualTo(0),                          "and goes with the last");
                Assert.That(first.Mode,        Is.EqualTo(DNSPushWatchModes.Ended));
            });

        }

        [Test]
        public async Task Disposing_An_Ended_Watch_Again_Leaves_Its_Successor_Alone()
        {

            // IAsyncDisposable: calls after the first are to be ignored. The name is
            // watched again in between, under the same name, type and class.
            await using var resolver = new Resolver();
            resolver.Apexes.Add("office.example.");
            resolver.Address[Printer] = ("192.0.2.80", 300);

            using var       client  = ClientOf(resolver);
            await using var watcher = WatcherOf(client);

            var first  = await watcher.WatchAsync(Name(Printer), DNSResourceRecordTypes.A);
            await first.DisposeAsync();

            var second = await watcher.WatchAsync(Name(Printer), DNSResourceRecordTypes.A);
            await first.DisposeAsync();

            Assert.Multiple(() => {
                Assert.That(watcher.Watches,  Has.Count.EqualTo(1).And.Some.SameAs(second), "the second watch is still the watcher's");
                Assert.That(second.Mode,      Is.EqualTo(DNSPushWatchModes.Polling));
            });

        }

        [Test]
        public async Task A_Disposed_Watcher_Takes_No_Watch()
        {

            await using var resolver = new Resolver();

            using var client  = ClientOf(resolver);
            var       watcher = WatcherOf(client);

            await watcher.DisposeAsync();

            Assert.That(async () => await watcher.WatchAsync(Name(Printer), DNSResourceRecordTypes.A),
                        Throws.InstanceOf<ObjectDisposedException>(),
                        "a disposed watcher takes no watch (IAsyncDisposable)");

        }

        #endregion


    }

}
