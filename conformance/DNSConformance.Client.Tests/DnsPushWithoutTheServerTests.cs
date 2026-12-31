using System.Collections.Concurrent;
using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// A client without its push server (white paper "DNS Push Notifications for
    /// OCPP", chapter 11): a session that ends and does not come back leaves the
    /// records for their TTL and then to serving stale (T8, RFC 8767), and a server
    /// under load that answers with a Retry Delay is asked again after it, the
    /// records resolved by their TTL meanwhile (T15). Hermod's <c>DNSClient</c> and
    /// <c>DNSPushWatcher</c> against a scripted resolver, Hermod's push server and a
    /// scripted one.
    /// </summary>
    [TestFixture]
    [Property("RFC", "8765")]
    public class DnsPushWithoutTheServerTests
    {

        private const UInt16 SOA  = 6;
        private const UInt16 A    = 1;
        private const UInt16 SRV  = 33;

        private const String Zone     = "conformance.test.";
        private const String PushTls  = "_dns-push-tls._tcp.conformance.test.";

        private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(1);

        private static readonly DNSServerCertificateValidationHandler AcceptAll = (_, _, _, _) => TLSValidationResult.Success();


        #region Helpers

        /// <summary>
        /// The resolver: the SOA of <see cref="Zone"/>, its push server, and the A
        /// records the test sets. Silent, once the test says so: no name server
        /// answers.
        /// </summary>
        internal sealed class Resolver : IAsyncDisposable
        {

            public volatile Boolean                                                 Silent;
            public          UInt16                                                  PushPort;
            public readonly ConcurrentDictionary<String, (String Address, UInt32 Ttl)> Address = new();
            public readonly ConcurrentQueue<(String Name, UInt16 Type, TimeSpan At)> Asked   = new();
            public readonly Stopwatch                                               Clock   = Stopwatch.StartNew();

            private readonly ScriptedUdpServer server;

            public Int32 Port => server.Port;

            public Resolver()
                => server = new ScriptedUdpServer(Respond);

            public TimeSpan[] AskedFor(String Name, UInt16 Type)
                => [ .. Asked.Where(q => q.Name == Name && q.Type == Type).Select(q => q.At) ];

            private Byte[]? Respond(Byte[] Request)
            {

                if (Silent)
                    return null;

                var question = RawDnsReader.Parse(Request, RawDnsReaderOptions.Lenient).Questions[0];
                var name     = question.Name.Canonical.TrimEnd('.') + ".";

                Asked.Enqueue((name, question.Type, Clock.Elapsed));

                if (question.Type == SOA && name == Zone)
                    return RawDnsResponder.Answer(Request, (Zone, SOA, 3600, RawDnsWriter.Soa("ns1." + Zone, "hostmaster." + Zone, Minimum: 3600)));

                if (question.Type == SRV && name == PushTls && PushPort != 0)
                    return RawDnsResponder.Answer(Request, (name, SRV, 300u, new RawDnsWriter().U16(0).U16(0).U16(PushPort).Name("push." + Zone).ToArray()));

                if (question.Type == A && name == "push." + Zone)
                    return RawDnsResponder.Answer(Request, (name, A, 300u, RawDnsWriter.IPv4("127.0.0.1")));

                if (question.Type == A && Address.TryGetValue(name, out var address))
                    return RawDnsResponder.Answer(Request, (name, A, address.Ttl, RawDnsWriter.IPv4(address.Address)));

                return name == Zone || name.EndsWith("." + Zone)
                           ? RawDnsResponder.Negative(Request, 0, Zone)
                           : RawDnsResponder.Rcode(Request, 3);

            }

            public ValueTask DisposeAsync()
                => server.DisposeAsync();

        }

        private static String[] Addresses(DNSPushWatch Watch)
            => [ .. Watch.Records.OfType<org.GraphDefined.Vanaheimr.Hermod.DNS.A>().Select(record => record.IPv4Address.ToString()).Order() ];

        private static String[] Addresses(DNSInfo Info)
            => [ .. Info.Answers.OfType<org.GraphDefined.Vanaheimr.Hermod.DNS.A>().Select(record => record.IPv4Address.ToString()).Order() ];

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

        #endregion


        #region T8: the session ends and does not come back

        private const String Short        = "short.conformance.test.";
        private const String ShortAddress = "192.0.2.70";

        /// <summary>
        /// A name the client asked the resolver for, never pushed: the control of
        /// serving stale.
        /// </summary>
        private const String Asked        = "asked.conformance.test.";
        private const String AskedAddress = "192.0.2.71";

        /// <summary>
        /// A DNS client that caches and serves stale for a minute, subscribed through
        /// Hermod's push server to <see cref="Short"/>, whose A record lives three
        /// seconds; then the push server stops and the resolver falls silent. Returns
        /// when that happened.
        /// </summary>
        private static async Task<(DNSClient Client, DNSPushWatcher Watcher, DNSPushWatch Watch, DateTime Gone)> SubscribedThenAlone(Resolver Resolver)
        {

            var zone = ZoneFixtures.CreateStandardZone();
            zone.Add(new org.GraphDefined.Vanaheimr.Hermod.DNS.A(DomainName.Parse(Short), DNSQueryClasses.IN, TimeSpan.FromSeconds(3), IPv4Address.Parse(ShortAddress)));

            var push = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions { EnableTls = true, Zone = zone, DSORetryDelayOnStop = TimeSpan.FromMinutes(10) });

            Resolver.PushPort = push.TlsPort;

            var client  = new DNSClient(IPv4Address.Localhost,
                                        IPPort.Parse((UInt16) Resolver.Port),
                                        QueryTimeout:   QueryTimeout,
                                        UseQueryCache:  true) {
                              ServeStale = TimeSpan.FromMinutes(1)
                          };

            var watcher = new DNSPushWatcher(client) {
                              CertificateValidator  = AcceptAll,
                              QueryTimeout          = QueryTimeout,
                              RetryDelay            = TimeSpan.FromMinutes(10)
                          };

            var watch   = await watcher.WatchAsync(DNSServiceName.Parse(Short), DNSResourceRecordTypes.A);

            Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Pushed), "subscribed at the push server");
            Assert.That(await Eventually(() => Addresses(watch).Contains(ShortAddress), TimeSpan.FromSeconds(3)), Is.True, "the first PUSH carries the record");

            var pushed = await client.Query(DNSServiceName.Parse(Short), [ DNSResourceRecordTypes.A ], QueryTimeout);

            Resolver.Address[Asked] = (AskedAddress, 3);

            var asked  = await client.Query(DNSServiceName.Parse(Asked), [ DNSResourceRecordTypes.A ], QueryTimeout);

            Assert.That(Addresses(asked),  Is.EqualTo(new[] { AskedAddress }), "the control, asked of the resolver");

            Assert.That(Addresses(pushed), Is.EqualTo(new[] { ShortAddress }), "while subscribed, the pushed record is the answer");

            // The session ends, and does not come back: the server stops - its Retry
            // Delay of ten minutes keeps the client away (RFC 8490 §6.6.1) - and the
            // name server answers nothing any more.
            Resolver.Silent = true;
            await push.DisposeAsync();

            // From when the client knows: a session it has not noticed the end of is
            // one it still holds.
            var stopped = Stopwatch.StartNew();

            Assert.That(await Eventually(() => watch.Mode != DNSPushWatchModes.Pushed, TimeSpan.FromSeconds(10)), Is.True,
                        "the client notices that the session ended");

            TestContext.Out.WriteLine($"the watch left Pushed {stopped.Elapsed.TotalSeconds:F1} s after the server stopped, now {watch.Mode}, records {String.Join(", ", Addresses(watch))}");

            return (client, watcher, watch, DateTime.UtcNow);

        }

        /// <summary>
        /// What an answer out of the records of a session that is gone says of itself: an answer,
        /// from the push server over TLS that pushed them, and with no authority behind it now
        /// (RFC 1035 §4.1.1, AA).
        /// </summary>
        private static void AssertToldFromMemory(DNSInfo Info, UInt16 PushPort)
        {
            Assert.Multiple(() => {
                Assert.That(Info.IsValid,              Is.True,                       "it is an answer");
                Assert.That(Info.IsTimeout,            Is.False,                      "and not the lack of one");
                Assert.That(Info.AuthoritativeAnswer,  Is.False,                      "no authority said so just now");
                Assert.That(Info.IsTruncated,          Is.False,                      "nothing was cut");
                Assert.That(Info.RecursionRequested,   Is.True,                       "recursion was asked for, as by default");
                Assert.That(Info.RecursionAvailable,   Is.False,                      "no server offered recursion");
                Assert.That(Info.Origin.Transport,     Is.EqualTo(DNSTransport.TLS),  "it came from the push server, over TLS");
                Assert.That(Info.Origin.Port,          Is.EqualTo(IPPort.Parse(PushPort)));
            });
        }

        [Test]
        public async Task Once_The_Session_Is_Gone_The_Pushed_Records_Answer_For_Their_TTL()
        {

            // T8: "The session ends and does not come back." - "The records live for
            // their TTL from the end of the session". RFC 8765 §6.3.1: "record aging
            // resumes" once the subscription is canceled, "as a result of the DSO
            // session being closed" too - they are aged, not dropped.
            await using var resolver = new Resolver();

            var (client, watcher, watch, gone) = await SubscribedThenAlone(resolver);

            try
            {

                var info = await client.Query(DNSServiceName.Parse(Short), [ DNSResourceRecordTypes.A ], QueryTimeout);

                Assert.That(DateTime.UtcNow - gone, Is.LessThan(TimeSpan.FromSeconds(3)), "still within the record's TTL of three seconds");
                Assert.That(Addresses(info), Is.EqualTo(new[] { ShortAddress }),
                            $"the record pushed lives for its TTL from the end of the session, and answers while no name server does: " +
                            $"{(info.IsTimeout ? "the query timed out" : $"RCODE {info.ResponseCode}, {info.Answers.Count()} answer(s)")}, the watch {watch.Mode}");
                Assert.That(info.IsStale, Is.False, "and is not stale before that TTL ran out");

                AssertToldFromMemory(info, resolver.PushPort);

            }
            finally
            {
                await watcher.DisposeAsync();
                await client.DisposeAsync();
            }

        }

        [Test]
        public async Task After_Their_TTL_The_Records_Of_A_Session_That_Is_Gone_Are_Served_Stale()
        {

            // T8: "... then ServeStale." RFC 8767 §4: with no name server answering, a
            // record whose TTL ran out is served stale, with a TTL of 30 seconds.
            await using var resolver = new Resolver();

            var (client, watcher, watch, gone) = await SubscribedThenAlone(resolver);

            try
            {

                await Task.Delay(TimeSpan.FromSeconds(4));

                var control = await client.Query(DNSServiceName.Parse(Asked), [ DNSResourceRecordTypes.A ], QueryTimeout);
                var info    = await client.Query(DNSServiceName.Parse(Short), [ DNSResourceRecordTypes.A ], QueryTimeout);

                Assert.That(DateTime.UtcNow - gone, Is.GreaterThan(TimeSpan.FromSeconds(3)), "the record's TTL of three seconds ran out");

                Assert.Multiple(() => {
                    Assert.That(Addresses(control), Is.EqualTo(new[] { AskedAddress }), "the control: a record the resolver answered is served stale");
                    Assert.That(control.IsStale,    Is.True,                            "the control, as a stale answer");
                    Assert.That(Addresses(info), Is.EqualTo(new[] { ShortAddress }),
                                $"the record of the session is served stale: " +
                                $"{(info.IsTimeout ? "the query timed out" : $"RCODE {info.ResponseCode}, {info.Answers.Count()} answer(s)")}, the watch {watch.Mode}");
                    Assert.That(info.IsStale, Is.True, "as a stale answer");
                    Assert.That(info.Answers.Select(record => record.TimeToLive), Is.All.EqualTo(TimeSpan.FromSeconds(30)),
                                "with the TTL of 30 seconds RFC 8767 §4 recommends");
                });

                AssertToldFromMemory(info, resolver.PushPort);

            }
            finally
            {
                await watcher.DisposeAsync();
                await client.DisposeAsync();
            }

        }

        [Test]
        [Property("RFC", "8767 §4")]
        public async Task What_The_Name_Server_Said_After_The_Session_Is_Served_Stale_And_Not_What_Was_Pushed()
        {

            // The session is gone, and the name server answers once: with another address than
            // the one that was pushed. When it falls silent as well, the answer served stale is
            // its, the newer one - RFC 8767 §4: an answer with NoError "MUST be considered to
            // have refreshed the data at the resolver" -, and it says where it came from.
            const String newer = "192.0.2.72";

            await using var resolver = new Resolver();

            var zone = ZoneFixtures.CreateStandardZone();
            zone.Add(new org.GraphDefined.Vanaheimr.Hermod.DNS.A(DomainName.Parse(Short), DNSQueryClasses.IN, TimeSpan.FromSeconds(3), IPv4Address.Parse(ShortAddress)));

            var push = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions { EnableTls = true, Zone = zone, DSORetryDelayOnStop = TimeSpan.FromMinutes(10) });

            resolver.PushPort = push.TlsPort;

            await using var client   = new DNSClient(IPv4Address.Localhost,
                                                     IPPort.Parse((UInt16) resolver.Port),
                                                     QueryTimeout:   QueryTimeout,
                                                     UseQueryCache:  true) {
                                           ServeStale = TimeSpan.FromMinutes(1)
                                       };

            await using var watcher  = new DNSPushWatcher(client) {
                                           CertificateValidator  = AcceptAll,
                                           QueryTimeout          = QueryTimeout,
                                           RetryDelay            = TimeSpan.FromMinutes(10)
                                       };

            var watch = await watcher.WatchAsync(DNSServiceName.Parse(Short), DNSResourceRecordTypes.A);

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed && Addresses(watch).Contains(ShortAddress), TimeSpan.FromSeconds(3)), Is.True,
                        "the record is pushed");

            resolver.Address[Short] = (newer, 1);

            await push.DisposeAsync();

            Assert.That(await Eventually(() => Addresses(watch).SequenceEqual([ newer ]), TimeSpan.FromSeconds(10)), Is.True,
                        $"with the session gone the name server is asked: the watch {watch.Mode}, records {String.Join(", ", Addresses(watch))}");

            resolver.Silent = true;

            // Asked again two seconds after the TTL ran out, and not answered: the record goes.
            Assert.That(await Eventually(() => Addresses(watch).Length == 0, TimeSpan.FromSeconds(10)), Is.True,
                        "nobody answers any more, and the record's TTL is over");

            var info  = await client.Query(DNSServiceName.Parse(Short), [ DNSResourceRecordTypes.A ], QueryTimeout);

            Assert.Multiple(() => {
                Assert.That(Addresses(info),        Is.EqualTo(new[] { newer }),   "what the name server said last");
                Assert.That(info.IsStale,           Is.True,                       "as a stale answer");
                Assert.That(info.Origin.Transport,  Is.EqualTo(DNSTransport.UDP),  "from the name server, not from the push server");
                Assert.That(info.Origin.Port,       Is.EqualTo(IPPort.Parse((UInt16) resolver.Port)));
            });

        }

        #endregion


        #region T15: a server under load

        private const String Busy        = "busy.conformance.test.";
        private const String BusyPolled  = "192.0.2.60";
        private const String BusyPushed  = "192.0.2.61";

        [Test]
        public async Task A_Retry_Delay_Under_Load_Is_Waited_Out_And_The_Records_Are_Resolved_By_Their_TTL_Meanwhile()
        {

            // T15: "A server under load." - "Retry Delay TLV; the station tries again
            // after it, and resolves by TTL meanwhile." The push server answers the
            // first SUBSCRIBE SERVFAIL with a Retry Delay of three seconds (RFC 8765
            // §6.2.2: "the client SHOULD ... retry later"; RFC 8490 §6.6.1), and takes
            // the next one.
            var subscribes = new ConcurrentQueue<TimeSpan>();

            await using var resolver = new Resolver();

            resolver.Address[Busy] = (BusyPolled, 1);

            IEnumerable<Byte[]> Respond(Byte[] Request)
            {

                if (!RawDsoMessage.IsDso(Request))
                    return [ RawDnsResponder.Rcode(Request, 5) ];

                var message = RawDsoMessage.Parse(Request);

                if (message.PrimaryTlv?.Type == RawDsoType.Keepalive && !message.QR && message.MessageId != 0)
                    return [ RawDsoMessage.Build(message.MessageId, [ RawDsoTlv.Keepalive(UInt32.MaxValue, 3_600_000) ], QR: true) ];

                if (message.PrimaryTlv?.Type != RawDsoType.Subscribe || message.QR)
                    return [];

                subscribes.Enqueue(resolver.Clock.Elapsed);

                if (subscribes.Count == 1)
                    return [ RawDsoMessage.Build(message.MessageId, [ RawDsoTlv.RetryDelay(3_000) ], QR: true, RCode: 2) ];

                return [ RawDsoMessage.Build(message.MessageId, [], QR: true),
                         RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Push, new RawDnsWriter().RR(Busy, A, RawDnsClass.IN, 300, RawDnsWriter.IPv4(BusyPushed)).ToArray())) ];

            }

            await using var push     = new ScriptedTlsServer(Respond);

            resolver.PushPort = (UInt16) push.Port;

            using var       client   = new DNSClient(IPv4Address.Localhost,
                                                     IPPort.Parse((UInt16) resolver.Port),
                                                     QueryTimeout:   QueryTimeout,
                                                     UseQueryCache:  false);

            await using var watcher  = new DNSPushWatcher(client) {
                                           CertificateValidator  = AcceptAll,
                                           QueryTimeout          = QueryTimeout,
                                           RetryDelay            = TimeSpan.FromMinutes(10)
                                       };

            var watch = await watcher.WatchAsync(DNSServiceName.Parse(Busy), DNSResourceRecordTypes.A);

            Assert.That(await Eventually(() => subscribes.Count >= 1, TimeSpan.FromSeconds(3)), Is.True, "the first SUBSCRIBE");

            var first = subscribes.ToArray()[0];

            // Meanwhile: resolved by the TTL of what the name server says.
            Assert.That(await Eventually(() => Addresses(watch).Contains(BusyPolled), TimeSpan.FromSeconds(2.5)), Is.True,
                        "within the Retry Delay the records are resolved, not waited for");

            Assert.Multiple(() => {
                Assert.That(watch.Mode,   Is.EqualTo(DNSPushWatchModes.Polling), "no subscription within the Retry Delay");
                Assert.That(subscribes,   Has.Count.EqualTo(1),                  "nor a second SUBSCRIBE");
            });

            Assert.That(await Eventually(() => Addresses(watch).Contains(BusyPushed), TimeSpan.FromSeconds(10)), Is.True,
                        $"after the Retry Delay the server is asked again and pushes: {subscribes.Count} SUBSCRIBE(s), the watch {watch.Mode}, records {String.Join(", ", Addresses(watch))}");

            var times = subscribes.ToArray();

            Assert.Multiple(() => {
                Assert.That(times[1] - first,                       Is.GreaterThanOrEqualTo(TimeSpan.FromSeconds(3) - TimeSpan.FromMilliseconds(100)),
                            "not before the Retry Delay of three seconds is over");
                Assert.That(times[1] - first,                       Is.LessThan(TimeSpan.FromSeconds(8)),
                            "but after it, not after the watcher's own retry delay of ten minutes");
                Assert.That(resolver.AskedFor(Busy, A).Length,      Is.GreaterThanOrEqualTo(1), "the name server was asked meanwhile");
                Assert.That(watch.Mode,                             Is.EqualTo(DNSPushWatchModes.Pushed));
            });

        }

        #endregion

    }

}
