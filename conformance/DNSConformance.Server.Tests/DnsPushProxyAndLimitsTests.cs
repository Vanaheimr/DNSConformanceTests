using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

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
    /// What a DNS Push server of a Local Controller or a CSMS adds to RFC 8765
    /// (white paper "DNS Push Notifications for OCPP", chapter 5): the number of
    /// subscriptions one client may hold (section 5.2, criterion T12), and the push
    /// proxy that watches a name outside the zone once for all its subscribers
    /// (section 5.3, criterion T10). Hermod's server, the suite playing the clients
    /// with SUBSCRIBE and PUSH built and read by itself, and a scripted upstream
    /// resolver that counts every question.
    /// </summary>
    [TestFixture]
    [Property("RFC", "8765")]
    public class DnsPushProxyAndLimitsTests
    {

        private static readonly TimeSpan Answer   = TimeSpan.FromSeconds(3);

        private const Byte NOERROR  = 0;
        private const Byte REFUSED  = 5;


        #region Helpers

        private sealed record PushServer(HermodServerFixture Fixture, InMemoryDNSZone Zone) : IAsyncDisposable
        {
            public ValueTask DisposeAsync()
                => Fixture.DisposeAsync();
        }

        private static async Task<PushServer> Start(Int32?        MaxSubscriptions  = null,
                                                    DNSPushProxy? Proxy             = null)
        {

            var zone    = ZoneFixtures.CreateStandardZone();

            var fixture = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions {
                                                                   EnableTls                         = true,
                                                                   Zone                              = zone,
                                                                   DNSPushMaxSubscriptionsPerClient  = MaxSubscriptions,
                                                                   DNSPushProxy                      = Proxy
                                                               });

            return new PushServer(fixture, zone);

        }

        private static Task<RawStreamConnection> ConnectTls(PushServer Server)
            => RawStreamConnection.ConnectAsync(Server.Fixture.TlsPort, Tls: true);

        private static async Task<RawDsoMessage?> Next(RawStreamConnection Connection, TimeSpan Timeout)
        {
            var raw = await Connection.ReceiveMessageAsync(Timeout);
            return raw is null ? null : RawDsoMessage.Parse(raw);
        }

        /// <summary>
        /// Send a SUBSCRIBE and read its response, the PUSH messages that come
        /// before it set aside: on a session that has subscriptions already, a
        /// change may be pushed at any time.
        /// </summary>
        private static async Task<RawDsoMessage> Subscribe(RawStreamConnection  Connection,
                                                           UInt16               MessageId,
                                                           String               Name,
                                                           UInt16               Type,
                                                           List<RawDsoMessage>? PushedMeanwhile = null)
        {

            Assert.That(await Connection.SendAsync(RawDsoMessage.Request(MessageId, RawDsoTlv.Subscribe(Name, Type))), Is.True);

            var until = DateTime.UtcNow + Answer;

            while (DateTime.UtcNow < until)
            {

                var message = await Next(Connection, until - DateTime.UtcNow);

                if (message is null)
                    break;

                if (message.QR && message.MessageId == MessageId)
                    return message;

                PushedMeanwhile?.Add(message);

            }

            Assert.Fail($"the SUBSCRIBE of {Name} is answered");
            return null!;

        }

        /// <summary>
        /// The next PUSH, or null when none came in time.
        /// </summary>
        private static async Task<IReadOnlyList<RawPushChange>?> NextPush(RawStreamConnection Connection, TimeSpan? Timeout = null)
        {

            var push = await Next(Connection, Timeout ?? Answer);

            if (push is null)
                return null;

            Assert.That(push.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Push), $"a PUSH, not {push}");

            return push.PushChanges();

        }

        private static String Hex(String Address)
            => Convert.ToHexString(System.Net.IPAddress.Parse(Address).GetAddressBytes());

        private static A ARecord(String Name, String Address)
            => new (DomainName.Parse(Name), DNSQueryClasses.IN, ZoneFixtures.DefaultTtl, IPv4Address.Parse(Address));

        /// <summary>
        /// The refusal of a SUBSCRIBE beyond the limit: REFUSED, as section 5.2
        /// has it, with a Retry Delay TLV, and without an extended DNS error - a
        /// DSO response has no OPT record to carry one (RFC 8490 §5.4).
        /// </summary>
        private static void AssertRefusedWithRetryDelay(RawDsoMessage Response, String Because)
        {

            var retryDelay = Response.Tlvs.FirstOrDefault(tlv => tlv.Type == RawDsoType.RetryDelay);

            Assert.Multiple(() => {
                Assert.That(Response.RCode,   Is.EqualTo(REFUSED), $"{Because}: \"REFUSED for the rest\" (T12), not RCODE {Response.RCode}");
                Assert.That(retryDelay,       Is.Not.Null,         $"{Because}: the refusal says when to ask again, a Retry Delay TLV");
                Assert.That(Response.ArCount, Is.Zero,             $"{Because}: no OPT record, so no extended DNS error (section 5.2)");
            });

        }

        /// <summary>
        /// A stream to the server over loopback TCP whose server side is served by
        /// <see cref="DNSServer.ServeFramedStreamAsync"/> under the given login, as
        /// the channel of an SSH connection is: the transport knows the client.
        /// </summary>
        private sealed class LoginStream : IAsyncDisposable
        {

            private readonly TcpListener              listener = new (System.Net.IPAddress.Loopback, 0);
            private readonly CancellationTokenSource  cts      = new ();
            private          TcpClient?               accepted;
            private          Task?                    served;

            public RawStreamConnection Connection { get; private set; } = null!;

            public static async Task<LoginStream> OpenAsync(DNSServer Server, String Login)
            {

                var stream = new LoginStream();

                stream.listener.Start();

                var port       = ((IPEndPoint) stream.listener.LocalEndpoint).Port;
                var accepting  = stream.listener.AcceptTcpClientAsync();

                stream.Connection = await RawStreamConnection.ConnectAsync(port, Tls: false);
                stream.accepted   = await accepting;

                var local  = new IPSocket(IPv4Address.Localhost, IPPort.Parse((UInt16) port));
                var remote = new IPSocket(IPv4Address.Localhost, IPPort.Parse((UInt16) ((IPEndPoint) stream.accepted.Client.RemoteEndPoint!).Port));

                stream.served = Server.ServeFramedStreamAsync(stream.accepted.GetStream(),
                                                              local,
                                                              remote,
                                                              "SSH",
                                                              ClientIdentity:      Login,
                                                              EndOnProtocolError:  true,
                                                              Secure:              true,
                                                              CancellationToken:   stream.cts.Token);

                return stream;

            }

            public async ValueTask DisposeAsync()
            {

                await Connection.DisposeAsync();
                await cts.CancelAsync();

                try
                {
                    if (served is not null)
                        await served.WaitAsync(TimeSpan.FromSeconds(5));
                }
                catch (Exception e) when (e is OperationCanceledException or IOException or TimeoutException or InvalidDataException or EndOfStreamException) { }

                accepted?.Dispose();
                listener.Stop();

            }

        }

        #endregion


        #region The limit per client (section 5.2, T12)

        [Test]
        public async Task Beyond_The_Limit_A_Subscribe_Is_REFUSED_With_A_Retry_Delay_And_The_Others_Stay()
        {

            // T12: "A station asks for more than maxSubscriptions." - "REFUSED for the
            // rest; the ones it has stay."
            await using var server     = await Start(MaxSubscriptions: 2);
            await using var connection = await ConnectTls(server);

            var pushed = new List<RawDsoMessage>();

            Assert.That((await Subscribe(connection, 0x5101, ZoneFixtures.MultiName, RawDnsType.A,   pushed)).RCode, Is.EqualTo(NOERROR), "the first of two");
            Assert.That((await Subscribe(connection, 0x5102, ZoneFixtures.AName,     RawDnsType.A,   pushed)).RCode, Is.EqualTo(NOERROR), "the second of two");

            AssertRefusedWithRetryDelay(await Subscribe(connection, 0x5103, ZoneFixtures.TxtName, RawDnsType.TXT, pushed), "the third");

            // The initial PUSH of the second subscription may still be on its way.
            while (await Next(connection, TimeSpan.FromMilliseconds(500)) is RawDsoMessage late)
                pushed.Add(late);

            server.Zone.Add(ARecord(ZoneFixtures.MultiName, "192.0.2.13"));
            server.Zone.Add(ARecord(ZoneFixtures.AName,     "192.0.2.2"));

            var changes = new List<RawPushChange>();

            while (changes.Count(change => change.IsAdd) < 2 && await NextPush(connection) is IReadOnlyList<RawPushChange> more)
                changes.AddRange(more);

            Assert.Multiple(() => {
                Assert.That(changes.Any(change => change.Name.Canonical == ZoneFixtures.MultiName.TrimEnd('.') && Convert.ToHexString(change.RData) == Hex("192.0.2.13")),
                            Is.True, "the first subscription stays and is pushed its change");
                Assert.That(changes.Any(change => change.Name.Canonical == ZoneFixtures.AName.TrimEnd('.')     && Convert.ToHexString(change.RData) == Hex("192.0.2.2")),
                            Is.True, "and so does the second");
                Assert.That(changes.Any(change => change.Name.Canonical == ZoneFixtures.TxtName.TrimEnd('.')),
                            Is.False, "the refused one is pushed nothing");
            });

        }

        [Test]
        public async Task A_Client_The_Transport_Does_Not_Know_Is_Counted_Per_Session()
        {

            // Section 5.2 counts "a client its transport knows - the login of a
            // DNS-over-SSH channel - over all its sessions, one it does not per
            // session": a TLS client without a certificate is one it does not know.
            await using var server = await Start(MaxSubscriptions: 1);
            await using var first  = await ConnectTls(server);
            await using var second = await ConnectTls(server);

            Assert.That((await Subscribe(first,  0x5201, ZoneFixtures.MultiName, RawDnsType.A)).RCode, Is.EqualTo(NOERROR), "the first session's one");

            AssertRefusedWithRetryDelay(await Subscribe(first, 0x5202, ZoneFixtures.AName, RawDnsType.A), "the first session's second");

            Assert.That((await Subscribe(second, 0x5203, ZoneFixtures.AName,     RawDnsType.A)).RCode, Is.EqualTo(NOERROR),
                        "another session from the same address has a limit of its own");

        }

        [Test]
        public async Task A_Login_Is_Counted_Over_All_Its_Sessions_And_An_Unsubscribe_Frees_Its_Place()
        {

            await using var server   = await Start(MaxSubscriptions: 2);
            await using var first    = await LoginStream.OpenAsync(server.Fixture.Server, "cs001");
            await using var second   = await LoginStream.OpenAsync(server.Fixture.Server, "cs001");
            await using var other    = await LoginStream.OpenAsync(server.Fixture.Server, "cs002");

            Assert.That((await Subscribe(first.Connection,  0x5301, ZoneFixtures.MultiName, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            Assert.That((await Subscribe(first.Connection,  0x5302, ZoneFixtures.AName,     RawDnsType.A)).RCode, Is.EqualTo(NOERROR));

            AssertRefusedWithRetryDelay(await Subscribe(second.Connection, 0x5303, ZoneFixtures.TxtName, RawDnsType.TXT),
                                        "the login's third, on its second session");

            Assert.That((await Subscribe(other.Connection,  0x5304, ZoneFixtures.TxtName,   RawDnsType.TXT)).RCode, Is.EqualTo(NOERROR),
                        "another login has a limit of its own");

            // RFC 8765 §6.4: an UNSUBSCRIBE ends the subscription; its place is free.
            Assert.That(await first.Connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x5302))), Is.True);

            RawDsoMessage? again = null;

            for (var attempt = 0; attempt < 20 && again?.RCode != NOERROR; attempt++)
            {
                if (attempt > 0)
                    await Task.Delay(100);
                again = await Subscribe(second.Connection, (UInt16) (0x5310 + attempt), ZoneFixtures.TxtName, RawDnsType.TXT);
            }

            Assert.That(again?.RCode, Is.EqualTo(NOERROR), "after the UNSUBSCRIBE on its first session, the login's second session has its place");

        }

        [Test]
        public async Task Every_Subscription_And_Its_End_Is_Told_With_The_Login_The_Name_And_The_Type()
        {

            // Section 5.4, "What the node logs": "Every subscription and its end, with
            // the identity, the name and type". The server tells the node of both.
            await using var server = await Start(MaxSubscriptions: 2);

            var answered = new ConcurrentQueue<(String? Login, String Name, DNSResourceRecordTypes Type, DNSResponseCodes Answer)>();
            var ended    = new ConcurrentQueue<(String? Login, String Name, DNSResourceRecordTypes Type, DNSPushSubscriptionEndReasons Reason)>();

            server.Fixture.Server.OnDNSPushSubscribe += (_, _, subscription, responseCode, _, _) => {
                answered.Enqueue((subscription.ClientIdentity, subscription.Name.FullName.TrimEnd('.') + ".", subscription.Type, responseCode));
                return Task.CompletedTask;
            };

            server.Fixture.Server.OnDNSPushSubscriptionEnded += (_, _, subscription, reason, _) => {
                ended.Enqueue((subscription.ClientIdentity, subscription.Name.FullName.TrimEnd('.') + ".", subscription.Type, reason));
                return Task.CompletedTask;
            };

            static async Task Until(Func<Boolean> Condition)
            {
                for (var i = 0; i < 100 && !Condition(); i++)
                    await Task.Delay(50);
            }

            await using (var station = await LoginStream.OpenAsync(server.Fixture.Server, "cs001"))
            {

                Assert.That((await Subscribe(station.Connection, 0x5401, ZoneFixtures.MultiName, RawDnsType.A)).  RCode, Is.EqualTo(NOERROR));
                Assert.That((await Subscribe(station.Connection, 0x5402, ZoneFixtures.TxtName,   RawDnsType.TXT)).RCode, Is.EqualTo(NOERROR));
                Assert.That((await Subscribe(station.Connection, 0x5403, ZoneFixtures.AName,     RawDnsType.A)).  RCode, Is.EqualTo(REFUSED), "beyond the limit");

                Assert.That(await station.Connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x5401))), Is.True);

                await Until(() => !ended.IsEmpty);

                Assert.That(ended, Is.EqualTo(new[] { ("cs001", ZoneFixtures.MultiName, DNSResourceRecordTypes.A, DNSPushSubscriptionEndReasons.Unsubscribed) }),
                            "the UNSUBSCRIBE, and nothing yet of the other");

            }

            await Until(() => ended.Count > 1);

            Assert.Multiple(() => {

                Assert.That(ended.Skip(1), Is.EqualTo(new[] { ("cs001", ZoneFixtures.TxtName, DNSResourceRecordTypes.TXT, DNSPushSubscriptionEndReasons.SessionEnded) }),
                            "the end of its session, and no end of the one that was refused");

                Assert.That(answered,      Is.EquivalentTo(new[] {
                                               ("cs001", ZoneFixtures.MultiName, DNSResourceRecordTypes.A,   DNSResponseCodes.NoError),
                                               ("cs001", ZoneFixtures.TxtName,   DNSResourceRecordTypes.TXT, DNSResponseCodes.NoError),
                                               ("cs001", ZoneFixtures.AName,     DNSResourceRecordTypes.A,   DNSResponseCodes.Refused)
                                           }),
                            "every SUBSCRIBE and its answer");

            });

        }

        #endregion


        #region The push proxy (section 5.3, T10)

        private const String Printer = "printer.office.example.";

        /// <summary>
        /// An upstream resolver that knows one A record of <see cref="Printer"/>
        /// with a short TTL, whose address the test may change, and that counts the
        /// questions for it, those it leaves unanswered while it is silent included.
        /// It knows no DSO: it is asked over UDP.
        /// </summary>
        private sealed class Upstream : IAsyncDisposable
        {

            private readonly ScriptedUdpServer server;

            public volatile String                         Address = "192.0.2.80";
            public volatile Boolean                        Silent;
            public readonly UInt32                         Ttl;
            public readonly ConcurrentQueue<TimeSpan>      Asked   = new();
            public readonly Stopwatch                      Clock   = Stopwatch.StartNew();

            public Int32 Port => server.Port;

            public Upstream(UInt32 Ttl)
            {
                this.Ttl = Ttl;
                server   = new ScriptedUdpServer(Respond);
            }

            private Byte[]? Respond(Byte[] Request)
            {

                var question = RawDnsReader.Parse(Request, RawDnsReaderOptions.Lenient).Questions[0];

                if (question.Name.Canonical.TrimEnd('.') + "." != Printer || question.Type != RawDnsType.A)
                    return RawDnsResponder.Rcode(Request, 3);

                Asked.Enqueue(Clock.Elapsed);

                if (Silent)
                    return null;

                return RawDnsResponder.Answer(Request, (Printer, RawDnsType.A, Ttl, RawDnsWriter.IPv4(Address)));

            }

            public ValueTask DisposeAsync()
                => server.DisposeAsync();

        }

        [Test]
        public async Task A_Hundred_Subscribers_Of_A_Name_Upstream_Are_One_Query_Per_TTL_And_All_Get_Its_Change()
        {

            // T10: "100 stations subscribe to the same name at a Local Controller
            // whose upstream does not push." - "One upstream query per TTL; a change
            // upstream reaches all 100 by PUSH."
            const Int32 Stations = 100;

            await using var upstream = new Upstream(Ttl: 3);

            using var       client   = new DNSClient(IPv4Address.Localhost,
                                                     IPPort.Parse((UInt16) upstream.Port),
                                                     QueryTimeout:   TimeSpan.FromSeconds(2),
                                                     UseQueryCache:  false);

            await using var watcher  = new DNSPushWatcher(client) {
                                           Services                = [],
                                           SubscribeAtNameServers  = false,
                                           QueryTimeout            = TimeSpan.FromSeconds(2)
                                       };

            await using var proxy    = new DNSPushProxy(watcher);
            await using var server   = await Start(Proxy: proxy);

            var stations = new List<RawStreamConnection>();

            try
            {

                for (var i = 0; i < Stations; i++)
                {

                    var station  = await ConnectTls(server);
                    stations.Add(station);

                    var response = await Subscribe(station, (UInt16) (0x6000 + i), Printer, RawDnsType.A);

                    Assert.That(response.RCode, Is.EqualTo(NOERROR), $"station {i + 1}: a name outside the zone is the push proxy's (section 5.3)");

                }

                // Every station is pushed the address there is, the first ones perhaps
                // only once the proxy had its first answer.
                await Task.WhenAll(stations.Select(async (station, i) => {
                    var initial = await NextPush(station, TimeSpan.FromSeconds(10));
                    Assert.That(initial?.Any(change => change.IsAdd && Convert.ToHexString(change.RData) == Hex("192.0.2.80")), Is.True,
                                $"station {i + 1}: an initial PUSH with the record upstream");
                }));

                var changedAt = upstream.Clock.Elapsed;
                upstream.Address = "192.0.2.81";

                await Task.WhenAll(stations.Select(async (station, i) => {

                    var until = DateTime.UtcNow + TimeSpan.FromSeconds(20);

                    while (DateTime.UtcNow < until)
                    {
                        var changes = await NextPush(station, until - DateTime.UtcNow);
                        if (changes is null)
                            break;
                        if (changes.Any(change => change.IsAdd && Convert.ToHexString(change.RData) == Hex("192.0.2.81")))
                            return;
                    }

                    Assert.Fail($"station {i + 1}: the change upstream reaches it by PUSH");

                }));

                var elapsed  = upstream.Clock.Elapsed;
                var asked    = upstream.Asked.ToArray();

                // At most one query a TTL - RFC 8765 §6.8 has the next one no sooner
                // than two seconds after it -, and one more for the slack of the
                // clock: never one per station.
                var most     = (Int32) Math.Ceiling(elapsed.TotalSeconds / upstream.Ttl) + 1;

                TestContext.Out.WriteLine($"{asked.Length} upstream queries in {elapsed.TotalSeconds:F1} s: " +
                                          String.Join(", ", asked.Select(at => $"{at.TotalSeconds:F1}")) +
                                          $"; changed at {changedAt.TotalSeconds:F1} s");

                Assert.Multiple(() => {
                    Assert.That(asked.Length, Is.GreaterThanOrEqualTo(2),    "the proxy asked upstream, and again after the TTL");
                    Assert.That(asked.Length, Is.LessThanOrEqualTo(most),    $"one upstream query per TTL for all {Stations} stations");
                    Assert.That(asked.Zip(asked.Skip(1), (a, b) => b - a),
                                Is.All.GreaterThanOrEqualTo(TimeSpan.FromSeconds(upstream.Ttl) - TimeSpan.FromMilliseconds(250)),
                                "no query before the TTL of the last answer ran out");
                });

            }
            finally
            {
                foreach (var station in stations)
                    await station.DisposeAsync();
            }

        }

        /// <summary>
        /// A Local Controller whose upstream is asked over UDP and does not push.
        /// </summary>
        private sealed class PollingController : IAsyncDisposable
        {

            private readonly DNSClient       client;
            private readonly DNSPushWatcher  watcher;

            public Upstream      Upstream  { get; }
            public DNSPushProxy  Proxy     { get; }
            public PushServer    Server    { get; private set; } = null!;

            private PollingController(UInt32 Ttl, TimeSpan? Linger)
            {

                Upstream  = new Upstream(Ttl);

                client    = new DNSClient(IPv4Address.Localhost,
                                          IPPort.Parse((UInt16) Upstream.Port),
                                          QueryTimeout:   TimeSpan.FromSeconds(1),
                                          UseQueryCache:  false);

                watcher   = new DNSPushWatcher(client) {
                                Services                = [],
                                SubscribeAtNameServers  = false,
                                QueryTimeout            = TimeSpan.FromSeconds(1),
                                RetryDelay              = TimeSpan.FromSeconds(1)
                            };

                Proxy     = new DNSPushProxy(watcher, Linger);

            }

            public static async Task<PollingController> StartAsync(UInt32 Ttl, TimeSpan? Linger = null)
            {
                var controller = new PollingController(Ttl, Linger);
                controller.Server = await DnsPushProxyAndLimitsTests.Start(Proxy: controller.Proxy);
                return controller;
            }

            public async ValueTask DisposeAsync()
            {
                await Server.  DisposeAsync();
                await Proxy.   DisposeAsync();
                await watcher. DisposeAsync();
                client.        Dispose();
                await Upstream.DisposeAsync();
            }

        }

        /// <summary>
        /// The next PUSH adds the given address of the printer; its TTL.
        /// </summary>
        private static async Task<UInt32> AssertPushed(RawStreamConnection Station, String Address, String Because)
        {

            var changes = await NextPush(Station, TimeSpan.FromSeconds(10));
            var added   = changes?.Where(change => change.IsAdd).ToArray() ?? [];

            Assert.That(added.Select(change => Convert.ToHexString(change.RData)), Is.EqualTo(new[] { Hex(Address) }), Because);

            return added[0].Ttl;

        }

        [Test]
        public async Task Type_ANY_Outside_The_Zone_Is_REFUSED_And_Not_Followed_Upstream()
        {

            // Section 5.2: "Type ANY is refused for names outside the node's own zone:
            // it would make the proxy follow every type of a name upstream."
            await using var controller = await PollingController.StartAsync(Ttl: 300);
            await using var station    = await ConnectTls(controller.Server);

            AssertRefusedWithRetryDelay(await Subscribe(station, 0x6011, Printer, RawDnsType.ANY), "type ANY of a name upstream");

            Assert.That(controller.Proxy.Names, Is.Zero, "and the proxy watches nothing for it");

            // It is the type, not the name: its A record is the proxy's to push, and
            // type ANY of a name in the zone is the zone's (RFC 8765 section 6.2).
            Assert.That((await Subscribe(station, 0x6012, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            await AssertPushed(station, "192.0.2.80", "the record upstream");

            Assert.That((await Subscribe(station, 0x6013, ZoneFixtures.AName, RawDnsType.ANY)).RCode, Is.EqualTo(NOERROR),
                        "type ANY in the server's own zone");

        }

        [Test]
        public async Task A_Later_Station_Is_Pushed_What_Is_Left_Of_The_TTL()
        {

            // Section 5.3: "The TTL pushed is the TTL the Local Controller received,
            // counted down, so that a station whose session ends keeps the records
            // exactly as long as it may."
            await using var controller = await PollingController.StartAsync(Ttl: 300);
            await using var early      = await ConnectTls(controller.Server);
            await using var late       = await ConnectTls(controller.Server);

            var sinceBefore = Stopwatch.StartNew();

            Assert.That((await Subscribe(early, 0x6101, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            Assert.That(await AssertPushed(early, "192.0.2.80", "the record upstream"), Is.EqualTo(300), "the first station: as received");

            await Task.Delay(TimeSpan.FromSeconds(2.2));

            Assert.That((await Subscribe(late, 0x6102, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));

            var ttl = await AssertPushed(late, "192.0.2.80", "what the proxy has");

            Assert.Multiple(() => {
                Assert.That(ttl,                             Is.LessThanOrEqualTo(298),                                                       "counted down by the 2.2 s since");
                Assert.That(ttl,                             Is.GreaterThanOrEqualTo(299 - Math.Ceiling(sinceBefore.Elapsed.TotalSeconds)),    "and by no more than has passed");
                Assert.That(controller.Upstream.Asked.Count, Is.EqualTo(1),                                                                   "one query for both");
            });

        }

        [Test]
        public async Task While_The_Upstream_Is_Unreachable_Nothing_Is_Pushed()
        {

            // Section 5.3: "When the upstream is unreachable, the Local Controller
            // pushes nothing: no news is no change."
            await using var controller = await PollingController.StartAsync(Ttl: 1);
            await using var station    = await ConnectTls(controller.Server);

            Assert.That((await Subscribe(station, 0x6201, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            await AssertPushed(station, "192.0.2.80", "the record upstream");

            controller.Upstream.Silent = true;
            var before = controller.Upstream.Asked.Count;

            // Asked again three seconds after its last answer, and from then on a second
            // after every timeout: a record of one second that aged would be gone by then.
            Assert.That(await NextPush(station, TimeSpan.FromSeconds(10)), Is.Null, "no news is no change, not even past the TTL");
            Assert.That(controller.Upstream.Asked.Count - before, Is.GreaterThanOrEqualTo(2), "the upstream was asked, and did not answer");

            controller.Upstream.Address = "192.0.2.81";
            controller.Upstream.Silent  = false;

            await AssertPushed(station, "192.0.2.81", "once it answers again, its change is pushed");

        }

        [Test]
        public async Task A_Station_Back_Within_The_Linger_Is_Pushed_On_Past_It()
        {

            await using var controller = await PollingController.StartAsync(Ttl: 1, Linger: TimeSpan.FromSeconds(2));
            await using var station    = await ConnectTls(controller.Server);

            Assert.That((await Subscribe(station, 0x6301, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            await AssertPushed(station, "192.0.2.80", "the record upstream");

            // RFC 8765 section 6.4: the only subscriber of the name is gone.
            Assert.That(await station.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x6301))), Is.True);

            Assert.That((await Subscribe(station, 0x6302, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            await AssertPushed(station, "192.0.2.80", "back at once: what the proxy has");

            Assert.That(await NextPush(station, TimeSpan.FromSeconds(3)), Is.Null, "nothing changes while the linger passes");

            controller.Upstream.Address = "192.0.2.81";

            await AssertPushed(station, "192.0.2.81", "the linger ends no watch that has a subscriber again");

        }

        [Test]
        public async Task Past_The_Linger_The_Upstream_Is_Asked_No_More_And_The_Next_Station_Starts_Anew()
        {

            await using var controller = await PollingController.StartAsync(Ttl: 1, Linger: TimeSpan.FromSeconds(1));
            await using var station    = await ConnectTls(controller.Server);

            Assert.That((await Subscribe(station, 0x6401, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            await AssertPushed(station, "192.0.2.80", "the record upstream");

            Assert.That(await station.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x6401))), Is.True);

            await Task.Delay(TimeSpan.FromSeconds(2));

            var asked = controller.Upstream.Asked.Count;

            // Two polls of a record of one second.
            await Task.Delay(TimeSpan.FromSeconds(7));

            Assert.That(controller.Upstream.Asked.Count, Is.EqualTo(asked), "nobody subscribes to the name: nobody asks for it");

            controller.Upstream.Address = "192.0.2.81";

            Assert.That((await Subscribe(station, 0x6402, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            await AssertPushed(station, "192.0.2.81", "asked for anew, not what was kept");

        }

        /// <summary>
        /// The watch upstream, once it is another one than the given; null when none came in time.
        /// </summary>
        private static async Task<DNSPushWatch?> NextWatch(DNSPushWatcher Watcher, DNSPushWatch? Last)
        {

            var until = DateTime.UtcNow + TimeSpan.FromSeconds(10);

            while (DateTime.UtcNow < until)
            {

                if (Watcher.Watches.SingleOrDefault() is DNSPushWatch watch && !ReferenceEquals(watch, Last))
                    return watch;

                await Task.Delay(20);

            }

            return null;

        }

        [Test]
        public async Task A_Station_That_Comes_While_The_Last_Watch_Is_Ending_Is_Pushed_The_Records()
        {

            // One watch upstream per name and type: the next one waits until the last
            // one has ended. While the upstream is silent, a watch ends only once its
            // query has timed out, so that two of them are ending at the same time:
            // the second station's is still to begin when it leaves.
            await using var controller = await PollingController.StartAsync(Ttl: 300, Linger: TimeSpan.Zero);
            await using var station    = await ConnectTls(controller.Server);

            controller.Upstream.Silent = true;

            Assert.That((await Subscribe(station, 0x6601, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));

            var first  = await NextWatch(controller.Proxy.Watcher, null);

            Assert.That(await station.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x6601))), Is.True);
            Assert.That((await Subscribe(station, 0x6602, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            Assert.That(await station.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x6602))), Is.True);

            // Not by counting queries: an unanswered one is sent again.
            var second = await NextWatch(controller.Proxy.Watcher, first);

            Assert.That(second, Is.Not.Null, "the second watch begins once the first one has ended, although nobody waits for it any more");

            controller.Upstream.Silent = false;

            Assert.That((await Subscribe(station, 0x6603, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            await AssertPushed(station, "192.0.2.80", "the third watch waits for the second, and brings the record");

        }

        [Test]
        public async Task A_Linger_Set_To_Zero_Ends_No_Later_Watch_When_The_Old_One_Is_Over()
        {

            await using var controller = await PollingController.StartAsync(Ttl: 300, Linger: TimeSpan.FromSeconds(2));
            await using var station    = await ConnectTls(controller.Server);
            await using var other      = await ConnectTls(controller.Server);

            async Task SubscribeAndLeave(UInt16 MessageId)
            {
                Assert.That((await Subscribe(station, MessageId, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
                await AssertPushed(station, "192.0.2.80", "the record upstream");
                Assert.That(await station.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(MessageId))), Is.True);
            }

            // The first time the name lingers for two seconds, the second time not at
            // all: its watch has ended before the two seconds are over.
            await SubscribeAndLeave(0x6701);

            // The session takes its messages one after the other: the answer to a later
            // one says that the name lingers already, and not with what is set next.
            Assert.That((await Subscribe(station, 0x67FF, Printer, RawDnsType.ANY)).RCode, Is.EqualTo(REFUSED), "type ANY, which watches nothing");

            controller.Proxy.Linger = TimeSpan.Zero;

            await SubscribeAndLeave(0x6702);

            Assert.That((await Subscribe(station, 0x6703, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            await AssertPushed(station, "192.0.2.80", "a new watch brings the record again");

            Assert.That(controller.Upstream.Asked.Count, Is.EqualTo(2), "the second watch upstream, and the one there is");

            await Task.Delay(TimeSpan.FromSeconds(2.5));

            Assert.That((await Subscribe(other, 0x6704, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            await AssertPushed(other, "192.0.2.80", "one watch for all: the other station has what the proxy has");

            Assert.That(controller.Upstream.Asked.Count, Is.EqualTo(2), "and nothing was asked for it");

        }

        [Test]
        public async Task A_Proxy_That_Is_Gone_Takes_No_Session_With_It()
        {

            // Not the order its owner should choose - the server first -, but the
            // session holds subscriptions to the zone as well.
            await using var controller = await PollingController.StartAsync(Ttl: 300);
            await using var station    = await ConnectTls(controller.Server);

            Assert.That((await Subscribe(station, 0x6501, Printer, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            await AssertPushed(station, "192.0.2.80", "the record upstream");

            await controller.Proxy.DisposeAsync();

            // Gone already: nothing more to do, and nothing to throw.
            await controller.Proxy.DisposeAsync();

            Assert.That(await station.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x6501))), Is.True);

            Assert.That((await Subscribe(station, 0x6502, ZoneFixtures.AName, RawDnsType.A)).RCode, Is.EqualTo(NOERROR),
                        "the session goes on, with the zone's own names");

        }

        #endregion

    }

}
