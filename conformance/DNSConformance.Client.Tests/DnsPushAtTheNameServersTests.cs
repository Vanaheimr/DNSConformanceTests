using System.Collections.Concurrent;
using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// DNS Push (RFC 8765) at a client's own name servers, on Hermod's watcher: RFC 8765 §6.1 has
    /// a client open "a DSO session to its normal configured DNS recursive resolver" first, and the
    /// white paper "DNS Push for OCPP" makes that the station's way to subscribe - at its configured
    /// name servers, in their order, on the connection it asks them on (section 3.3, section 4.1,
    /// decision Q3), over SSH in the channel it already uses (section 4.2), and on the port of DNS
    /// Push only where that connection takes no DSO session (section 7.1, <c>PushPort</c>).
    /// </summary>
    /// <remarks>
    /// The test plays the name servers. Every query and every DSO message the client sends arrives
    /// at a <see cref="StreamScriptServer"/>, over DNS over TLS or over a channel of the subsystem
    /// "dns@open.charging.cloud"; the queries are answered with one A record, the DSO messages are
    /// read octet for octet and answered by the test with messages the suite builds. Hermod's own
    /// server is not involved.
    /// </remarks>
    [TestFixture]
    [Property("RFC", "8765")]
    [Property("WhitePaper", "DNS Push for OCPP §3.3, §4.1, §4.2, §6.1, §7.1")]
    public class DnsPushAtTheNameServersTests
    {

        private static readonly TimeSpan Step     = TimeSpan.FromSeconds(5);
        private static readonly TimeSpan Silence  = TimeSpan.FromMilliseconds(1500);

        private const String Name     = "push.example.";
        private const String Other    = "other.example.";

        private const Byte NOERROR    = 0;
        private const Byte FORMERR    = 1;
        private const Byte SERVFAIL   = 2;
        private const Byte NOTIMP     = 4;
        private const Byte REFUSED    = 5;
        private const Byte NOTAUTH    = 9;
        private const Byte DSOTYPENI  = 11;

        /// <summary>
        /// The address every query is answered with (<see cref="StreamScriptServer"/>).
        /// </summary>
        private const String Asked    = "192.0.2.53";


        #region Helpers

        /// <summary>
        /// One of the station's name servers, scripted: queries are answered at once, a Keepalive
        /// that establishes a session is answered with long timeouts, and every other DSO message
        /// goes to the test.
        /// </summary>
        private sealed class NameServer : IAsyncDisposable
        {

            private readonly Channel<(StreamScriptServer.Connection Connection, RawDsoMessage Message)> dso = Channel.CreateUnbounded<(StreamScriptServer.Connection, RawDsoMessage)>();

            public StreamScriptServer          Server   { get; }
            public DNSServerConfig             Config   { get; }
            public ConcurrentQueue<String>     Queries  { get; } = new();

            /// <summary>The names and types asked for, in the order the queries arrived.</summary>
            public ConcurrentQueue<(String Name, UInt16 Type)> Questions { get; } = new();

            /// <summary>How many DSO messages other than a Keepalive arrived.</summary>
            public Int32                       DSOMessages;

            public NameServer(String Transport)
            {

                Server = new StreamScriptServer(Transport, OnMessage);

                Config = Transport switch {
                             "DoT"  => new DNSServerConfig(IPv4Address.Localhost, IPPort.Parse((UInt16) Server.Port), DNSTransport.TLS),
                             "SSH"  => DNSServerConfig.OverSSH(IPv4Address.Localhost,
                                                               ScriptedSshServer.ClientOptions(ScriptedSshServer.SharedHostKey, ScriptedSshServer.SharedClientKey),
                                                               IPPort.Parse((UInt16) Server.Port)),
                             _      => throw new ArgumentException($"No name server over {Transport}", nameof(Transport))
                         };

            }

            private async Task OnMessage(StreamScriptServer.Connection Connection, Byte[] Message)
            {

                if (!RawDsoMessage.IsDso(Message))
                {
                    Queries.Enqueue(StreamScriptServer.NameOf(Message));
                    Questions.Enqueue((StreamScriptServer.NameOf(Message), RawDnsReader.Parse(Message, RawDnsReaderOptions.Lenient).Questions[0].Type));
                    await Connection.Answer(Message);
                    return;
                }

                var message = RawDsoMessage.Parse(Message);

                if (message.PrimaryTlv?.Type == RawDsoType.Keepalive && !message.QR && message.MessageId != 0)
                {
                    await Connection.SendMessage(RawDsoMessage.Build(message.MessageId, [RawDsoTlv.Keepalive(UInt32.MaxValue, 3_600_000)], QR: true));
                    return;
                }

                Interlocked.Increment(ref DSOMessages);
                dso.Writer.TryWrite((Connection, message));

            }

            /// <summary>
            /// The next DSO message, or null if none comes in time.
            /// </summary>
            public async Task<(StreamScriptServer.Connection Connection, RawDsoMessage Message)?> Next(TimeSpan? Timeout = null)
            {

                // A read that is cancelled takes nothing out of the channel.
                using var timeout = new CancellationTokenSource(Timeout ?? Step);

                try
                {
                    return await dso.Reader.ReadAsync(timeout.Token);
                }
                catch (OperationCanceledException)
                {
                    return null;
                }

            }

            /// <summary>
            /// The next SUBSCRIBE, its layout checked.
            /// </summary>
            public async Task<(StreamScriptServer.Connection Connection, RawDsoMessage Subscribe)> NextSubscribe(String Of = Name)
            {

                var next = await Next();

                Assert.That(next, Is.Not.Null, $"a SUBSCRIBE for {Of} reaches the name server");

                AssertSubscribe(next!.Value.Message, Of);

                return next.Value;

            }

            public ValueTask DisposeAsync()
                => Server.DisposeAsync();

        }

        /// <summary>
        /// The station: a DNS client that asks the given name servers, in their order, and its
        /// watcher, which looks for no push servers of the zone - "a station subscribes at its name
        /// servers only" (white paper §3.3; <c>Services</c> empty).
        /// </summary>
        private sealed class Station : IAsyncDisposable
        {

            public required DNSClient       Resolver  { get; init; }
            public required DNSPushWatcher  Watcher   { get; init; }

            public ConcurrentQueue<(DNSServerConfig NameServer, String Name, DNSPushAttemptResults Result, DNSResponseCodes? ResponseCode)> Told { get; } = new();

            public async ValueTask DisposeAsync()
            {
                try { await Watcher.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10)); } catch { }
                try { await Resolver.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10)); } catch { }
            }

        }

        private static Station NewStation(TimeSpan? RetryDelay = null, params NameServer[] NameServers)
        {

            var resolver = new DNSClient(ManualDNSServers:  NameServers.Select(nameServer => nameServer.Config),
                                         QueryTimeout:      Step,
                                         UseQueryCache:     true) {
                               RemoteCertificateValidator = (_, _, _, _) => TLSValidationResult.Success()
                           };

            var watcher  = new DNSPushWatcher(resolver) {
                               Services      = [],
                               QueryTimeout  = Step,
                               RetryDelay    = RetryDelay ?? TimeSpan.FromMinutes(5)
                           };

            var station  = new Station { Resolver = resolver, Watcher = watcher };

            watcher.OnNameServerAnswered += (_, _, nameServer, name, _, result, responseCode) => {
                station.Told.Enqueue((nameServer, name.FullName.TrimEnd('.') + ".", result, responseCode));
                return Task.CompletedTask;
            };

            return station;

        }

        /// <summary>
        /// A SUBSCRIBE as RFC 8765 §6.2.1 lays it out, for the A records of a name.
        /// </summary>
        private static void AssertSubscribe(RawDsoMessage Message, String Of = Name)
        {

            Assert.Multiple(() => {
                Assert.That(Message.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Subscribe), $"a SUBSCRIBE, not {Message}");
                Assert.That(Message.QR,               Is.False);
                Assert.That(Message.Opcode,           Is.EqualTo(RawDsoMessage.DSOOpcode), "the OPCODE of DSO (RFC 8765 §6.2.1)");
                Assert.That(Message.MessageId,        Is.Not.Zero, "a SUBSCRIBE is a request: its MESSAGE ID is nonzero (RFC 8490 §5.4.1)");
                Assert.That(new[] { Message.QdCount, Message.AnCount, Message.NsCount, Message.ArCount }, Is.All.Zero,
                            "the four count fields must be zero (RFC 8765 §6.2.1)");
            });

            var data    = Message.PrimaryTlv!.Data;
            var offset  = 0;
            var owner   = RawDnsReader.ReadName(data, ref offset);

            Assert.Multiple(() => {
                Assert.That(owner.Canonical,                            Is.EqualTo(Of.TrimEnd('.')));
                Assert.That(data.Length - offset,                       Is.EqualTo(4), "the name, the type and the class, and nothing more (RFC 8765 §6.2.1)");
                Assert.That((data[offset]     << 8) | data[offset + 1], Is.EqualTo(RawDnsType.A),   "TYPE");
                Assert.That((data[offset + 2] << 8) | data[offset + 3], Is.EqualTo(RawDnsClass.IN), "CLASS");
            });

        }

        private static Task Respond(StreamScriptServer.Connection Connection, RawDsoMessage Subscribe, Byte RCode, params RawDsoTlv[] Tlvs)
            => Connection.SendMessage(RawDsoMessage.Build(Subscribe.MessageId, Tlvs, QR: true, RCode: RCode));

        private static Byte[] Change(String Owner, UInt32 Ttl, String Address)
        {

            var rdata = System.Net.IPAddress.Parse(Address).GetAddressBytes();

            return [.. RawDnsWriter.NameBytes(Owner),
                    (Byte) (RawDnsType.A  >> 8), (Byte) RawDnsType.A,
                    (Byte) (RawDnsClass.IN >> 8), (Byte) RawDnsClass.IN,
                    (Byte) (Ttl >> 24), (Byte) (Ttl >> 16), (Byte) (Ttl >> 8), (Byte) Ttl,
                    (Byte) (rdata.Length >> 8), (Byte) rdata.Length,
                    .. rdata];

        }

        private static Task Push(StreamScriptServer.Connection Connection, params Byte[][] Changes)
            => Connection.SendMessage(RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Push, [.. Changes.SelectMany(change => change)])));

        private static String[] Addresses(DNSPushWatch Watch)
            => [.. Watch.Records.OfType<A>().Select(record => record.IPv4Address.ToString()).Order()];

        private static DNSServiceName Service(String Of)
            => DNSServiceName.Parse(Of);

        private static async Task<Boolean> Eventually(Func<Boolean> Condition, TimeSpan? Timeout = null)
        {

            var until = DateTime.UtcNow + (Timeout ?? Step);

            while (DateTime.UtcNow < until)
            {
                if (Condition())
                    return true;
                await Task.Delay(25);
            }

            return Condition();

        }

        /// <summary>
        /// Watch the A records of a name, answer its SUBSCRIBE NOERROR and push one record.
        /// </summary>
        private static async Task<(DNSPushWatch Watch, StreamScriptServer.Connection Connection)> Pushed(Station     S,
                                                                                                           NameServer  At,
                                                                                                           String      Of       = Name,
                                                                                                           String      Address  = "192.0.2.1")
        {

            var watching                  = S.Watcher.WatchAsync(Service(Of), DNSResourceRecordTypes.A);
            var (connection, subscribe)   = await At.NextSubscribe(Of);

            await Respond(connection, subscribe, NOERROR);
            await Push(connection, Change(Of, 300, Address));

            var watch = await watching.WaitAsync(Step);

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed && Addresses(watch).SequenceEqual(new[] { Address })), Is.True,
                        $"the watch is pushed, with what was pushed: {watch.Mode}, {String.Join(", ", Addresses(watch))}");

            return (watch, connection);

        }

        #endregion


        #region A_Watch_Subscribes_At_The_Name_Server_On_The_Connection_It_Asks_On

        /// <summary>
        /// RFC 8765 §6.1: "The client begins by opening a DSO session to its normal configured DNS
        /// recursive resolver and requesting a Push Notification subscription." White paper §4.1,
        /// decision Q3: over TLS on the connection it already asks on - one connection fewer; §4.2:
        /// over SSH "in the channel it already uses for queries". T1 and T2: one SUBSCRIBE, NOERROR,
        /// a first PUSH with the records; a change pushed reaches the station; <c>PushStatus</c>
        /// <c>Subscribed</c>, <c>PushSubscriptions</c> 1. A query for the pushed name is answered
        /// with what was pushed, and does not go out.
        /// </summary>
        [TestCase("DoT")]
        [TestCase("SSH")]
        [Property("RFC", "8765 §6.1, §6.2.1, §6.3")]
        public async Task A_Watch_Subscribes_At_The_Name_Server_On_The_Connection_It_Asks_On(String Transport)
        {

            await using var ns = new NameServer(Transport);
            await using var s  = NewStation(null, ns);

            var asked = await s.Resolver.Query(Service(Other), [DNSResourceRecordTypes.A]);

            Assert.That(asked.Answers.OfType<A>().Select(record => record.IPv4Address.ToString()), Is.EqualTo(new[] { Asked }),
                        "the name server is asked as before");
            Assert.That(ns.Server.ConnectionCount, Is.EqualTo(1));

            var (watch, connection) = await Pushed(s, ns);

            Assert.Multiple(() => {
                Assert.That(connection.Number,                   Is.EqualTo(1),         "the SUBSCRIBE goes out on the connection the queries go out on (decision Q3)");
                Assert.That(ns.Server.ConnectionCount,           Is.EqualTo(1),         "no second connection to the name server");
                Assert.That(watch.NameServer,                    Is.EqualTo(ns.Config), "pushed by the station's own name server");
                Assert.That(watch.Server,                        Is.Null,               "no push server of the zone was looked for");
                Assert.That(s.Watcher.SubscriptionsAt(ns.Config), Is.EqualTo(1),       "PushSubscriptions (white paper §7.1)");
                Assert.That(s.Told.Select(told => (told.Result, told.ResponseCode)),
                            Is.EqualTo(new[] { (DNSPushAttemptResults.Subscribed, (DNSResponseCodes?) DNSResponseCodes.NoError) }),
                            "PushStatus Subscribed (white paper §7.1)");
            });

            await Push(connection, Change(Name, 300, "192.0.2.2"));

            Assert.That(await Eventually(() => Addresses(watch).SequenceEqual(new[] { "192.0.2.1", "192.0.2.2" })), Is.True,
                        $"the change pushed reached the watch (T2): {String.Join(", ", Addresses(watch))}");

            var queries  = ns.Queries.Count;
            var answer   = await s.Resolver.Query(Service(Name), [DNSResourceRecordTypes.A]);

            Assert.Multiple(() => {
                Assert.That(answer.Answers.OfType<A>().Select(record => record.IPv4Address.ToString()).Order(),
                            Is.EqualTo(new[] { "192.0.2.1", "192.0.2.2" }), "the station's cache has the pushed records (T2)");
                Assert.That(ns.Queries.Count, Is.EqualTo(queries), "and is answered from them, without a query");
            });

        }

        #endregion

        #region What_The_Name_Server_Answered_Is_Its_Push_Status

        /// <summary>
        /// White paper §7.1, <c>DNSServerController.PushStatus</c>: what became of the last attempt.
        /// RFC 8765 §6.2.2 lists the RCODEs of a SUBSCRIBE response: NOTIMP and DSOTYPENI from a
        /// server without DSO or without DNS Push (T5: <c>NotSupported</c>), REFUSED and NOTAUTH
        /// from one that will not take this subscription, and other errors, after which it is to
        /// be tried again later - "clients MUST be prepared to accept and handle SUBSCRIBE Responses
        /// with any other nonzero RCODE error values". In every case the name is asked for, as
        /// before (§3.3: "the station then keeps resolving that name as before, by TTL").
        /// </summary>
        [TestCase(NOTIMP,    DNSPushAttemptResults.NotSupported, DNSResponseCodes.NotImplemented)]
        [TestCase(DSOTYPENI, DNSPushAttemptResults.NotSupported, DNSResponseCodes.DSOTypeNotImplemented)]
        [TestCase(REFUSED,   DNSPushAttemptResults.Refused,      DNSResponseCodes.Refused)]
        [TestCase(NOTAUTH,   DNSPushAttemptResults.Refused,      DNSResponseCodes.NotAuthorized)]
        [TestCase(SERVFAIL,  DNSPushAttemptResults.RetryLater,   DNSResponseCodes.ServerFailure)]
        [TestCase(FORMERR,   DNSPushAttemptResults.RetryLater,   DNSResponseCodes.FormatError)]
        [Property("RFC", "8765 §6.2.2")]
        public async Task What_The_Name_Server_Answered_Is_Its_Push_Status(Byte RCode, DNSPushAttemptResults Result, DNSResponseCodes ResponseCode)
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A);
            var (connection, subscribe)  = await ns.NextSubscribe();

            await Respond(connection, subscribe, RCode);

            var watch = await watching.WaitAsync(Step);

            Assert.That(await Eventually(() => Addresses(watch).Length > 0), Is.True, "the name is asked for instead");

            Assert.Multiple(() => {
                Assert.That(watch.Mode,                Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(Addresses(watch),          Is.EqualTo(new[] { Asked }),  "the records the name server answered with");
                Assert.That(ns.Queries,                Does.Contain(Name),           "asked for, by TTL, as before (white paper §3.3)");
                Assert.That(s.Told.Select(told => (told.NameServer, told.Name, told.Result, told.ResponseCode)),
                            Is.EqualTo(new[] { (ns.Config, Name, Result, (DNSResponseCodes?) ResponseCode) }),
                            "PushStatus (white paper §7.1)");
                Assert.That(s.Watcher.SubscriptionsAt(ns.Config), Is.Zero);
            });

        }

        #endregion

        #region A_Name_Server_Without_DSO_Is_Not_Asked_Again_For_Another_Name

        /// <summary>
        /// RFC 8765 §6.2.2: after NOTIMP or DSOTYPENI "it is unlikely that the server will begin
        /// supporting DSO in the next few minutes, so the retry delay SHOULD be one hour", a value
        /// that "applies to what a client should assume by default" - and "for all other RCODEs [than
        /// NOTAUTH], the time delay applies to all subsequent requests to this server". A second
        /// name watched right after does not send the name server another SUBSCRIBE; it is asked
        /// for.
        /// </summary>
        [TestCase(NOTIMP)]
        [TestCase(DSOTYPENI)]
        [Property("RFC", "8765 §6.2.2")]
        public async Task A_Name_Server_Without_DSO_Is_Not_Asked_Again_For_Another_Name(Byte RCode)
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A);
            var (connection, subscribe)  = await ns.NextSubscribe();

            await Respond(connection, subscribe, RCode);
            await watching.WaitAsync(Step);

            var watchingOther  = s.Watcher.WatchAsync(Service(Other), DNSResourceRecordTypes.A);
            var next           = await ns.Next(Silence);

            if (next is { } sent)
                await Respond(sent.Connection, sent.Message, RCode);

            var other = await watchingOther.WaitAsync(Step);

            Assert.Multiple(() => {
                Assert.That(next,             Is.Null, $"no second SUBSCRIBE within the hour, but {next?.Message}, on connection {next?.Connection.Number}");
                Assert.That(other.Mode,       Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(ns.Queries,       Does.Contain(Other), "the other name is asked for");
            });

        }

        #endregion

        #region An_Error_Holds_Back_Every_Subscription_To_That_Server_For_Its_Retry_Delay

        /// <summary>
        /// RFC 8765 §6.2.2: a nonzero RCODE comes with a Retry Delay Additional TLV "specifying a
        /// delay before the client attempts this operation again", and "the client shouldn't retry
        /// the subscription to this server right away"; "for all other RCODEs [than NOTAUTH], the
        /// time delay applies to all subsequent requests to this server". A SERVFAIL with a delay of
        /// three seconds: a second name watched within them does not send a SUBSCRIBE; once the
        /// delay is over, both are subscribed again (finding 117). A REFUSED holds back its own name
        /// alone (white paper §5.2; FINDINGS.md, Interpretations).
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2.2")]
        public async Task An_Error_Holds_Back_Every_Subscription_To_That_Server_For_Its_Retry_Delay()
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A);
            var (connection, subscribe)  = await ns.NextSubscribe();
            var refused                  = DateTime.UtcNow;

            await Respond(connection, subscribe, SERVFAIL, RawDsoTlv.RetryDelay(3_000));
            await watching.WaitAsync(Step);

            var watchingOther  = s.Watcher.WatchAsync(Service(Other), DNSResourceRecordTypes.A);
            var next           = await ns.Next(TimeSpan.FromSeconds(3) - (DateTime.UtcNow - refused) - TimeSpan.FromMilliseconds(300));
            var after          = DateTime.UtcNow - refused;

            if (next is { } sent)
                await Respond(sent.Connection, sent.Message, SERVFAIL, RawDsoTlv.RetryDelay(3_000));

            var other = await watchingOther.WaitAsync(Step);

            Assert.That(next, Is.Null,
                        $"the delay applies to all subsequent requests to this server (RFC 8765 §6.2.2), but {next?.Message} went out {after.TotalSeconds:F1} s after the SERVFAIL");

            Assert.That(other.Mode, Is.EqualTo(DNSPushWatchModes.Polling), "the other name is asked for meanwhile");

            // Once the delay is over, the name server is asked again. The client's delay began
            // when the SERVFAIL reached it, which is after "refused" - on a busy machine by enough
            // that a Reconsider at three seconds still falls inside it. An attempt inside the delay
            // sends nothing, and the watcher is not bound to come back at its end on its own
            // (RFC 8765 §6.2.2 asks only that it not retry "right away"): so asked again until
            // the delay is over, and only the first SUBSCRIBE after it counts.
            var left = TimeSpan.FromSeconds(3) - (DateTime.UtcNow - refused);

            if (left > TimeSpan.Zero)
                await Task.Delay(left);

            var until = DateTime.UtcNow + Step;
            (StreamScriptServer.Connection Connection, RawDsoMessage Message)? later = null;

            while (later is null && DateTime.UtcNow < until)
            {
                s.Watcher.Reconsider();
                later = await ns.Next(TimeSpan.FromMilliseconds(250));
            }

            Assert.That(later?.Message.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Subscribe), "after the delay, a SUBSCRIBE goes out again");

        }

        #endregion

        #region A_Refusal_Leaves_The_Other_Subscriptions_At_That_Server

        /// <summary>
        /// RFC 8765 §6.2.2: "If the client has other successful subscriptions to this server, these
        /// subscriptions remain even though additional subscriptions may be refused. Neither the
        /// client nor the server is required to close the connection". A second name REFUSED: the
        /// first stays pushed, on the same connection, and its next change still arrives.
        /// </summary>
        [TestCase("DoT")]
        [TestCase("SSH")]
        [Property("RFC", "8765 §6.2.2")]
        public async Task A_Refusal_Leaves_The_Other_Subscriptions_At_That_Server(String Transport)
        {

            await using var ns = new NameServer(Transport);
            await using var s  = NewStation(null, ns);

            var (watch, connection) = await Pushed(s, ns);

            var watching             = s.Watcher.WatchAsync(Service(Other), DNSResourceRecordTypes.A);
            var (again, subscribe)   = await ns.NextSubscribe(Other);

            Assert.That(again.Number, Is.EqualTo(connection.Number), "the second SUBSCRIBE goes out in the session there is");

            await Respond(again, subscribe, REFUSED);

            var other = await watching.WaitAsync(Step);

            await Push(connection, Change(Name, 300, "192.0.2.2"));

            Assert.That(await Eventually(() => Addresses(watch).SequenceEqual(new[] { "192.0.2.1", "192.0.2.2" })), Is.True,
                        $"the first subscription remains, and its change arrives: {watch.Mode}, {String.Join(", ", Addresses(watch))}");

            Assert.Multiple(() => {
                Assert.That(watch.Mode,                           Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(other.Mode,                           Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(s.Watcher.SubscriptionsAt(ns.Config), Is.EqualTo(1));
                Assert.That(ns.Server.ConnectionCount,            Is.EqualTo(1), "the connection stays");
            });

            var unsubscribe = await ns.Next(Silence);

            Assert.That(unsubscribe, Is.Null, $"nothing is sent for the first subscription: {unsubscribe?.Message}");

        }

        #endregion

        #region Where_The_Connection_For_Queries_Takes_No_DSO_The_Push_Port_Is_Dialled

        /// <summary>
        /// White paper decision Q3 and §7.1, <c>DNSServerController.PushPort</c>: "Over TLS alone:
        /// the port of DNS Push, dialled where the connection for queries takes no subscription"
        /// - RFC 8765 §6.1's case of a resolver that "supports DNS over TLS on TCP port 853 but does
        /// not support DSO on that port". The connection for queries answers NOTIMP; the SUBSCRIBE
        /// is asked again on the push port, where it is taken, and the watch is pushed for the
        /// station's own name server. PushStatus says NotSupported, then Subscribed.
        /// </summary>
        [TestCase(NOTIMP)]
        [TestCase(DSOTYPENI)]
        [Property("RFC", "8765 §6.1")]
        public async Task Where_The_Connection_For_Queries_Takes_No_DSO_The_Push_Port_Is_Dialled(Byte RCode)
        {

            await using var ns    = new NameServer("DoT");
            await using var push  = new NameServer("DoT");
            await using var s     = NewStation(null, ns);

            s.Watcher.PushPortOf = nameServer => nameServer.Equals(ns.Config) ? IPPort.Parse((UInt16) push.Server.Port) : null;

            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A);
            var (connection, subscribe)  = await ns.NextSubscribe();

            await Respond(connection, subscribe, RCode);

            var (dedicated, second) = await push.NextSubscribe();

            await Respond(dedicated, second, NOERROR);
            await Push(dedicated, Change(Name, 300, "192.0.2.1"));

            var watch = await watching.WaitAsync(Step);

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed && Addresses(watch).Length == 1), Is.True,
                        $"pushed over the push port: {watch.Mode}");

            Assert.Multiple(() => {
                Assert.That(watch.NameServer,          Is.EqualTo(ns.Config), "pushed for the station's own name server");
                Assert.That(push.Queries,              Is.Empty,              "the push port is for DNS Push alone");
                Assert.That(ns.Queries,                Does.Not.Contain(Name), "pushed, the name is not asked for");
                Assert.That(s.Watcher.Sessions,        Is.EqualTo(1),         "the session on the connection for queries was let go of");
                Assert.That(s.Told.Select(told => told.Result),
                            Is.EqualTo(new[] { DNSPushAttemptResults.NotSupported, DNSPushAttemptResults.Subscribed }));
            });

            await Push(dedicated, Change(Name, 300, "192.0.2.2"));

            Assert.That(await Eventually(() => Addresses(watch).Length == 2), Is.True, "a change arrives over the push port");

        }

        #endregion

        #region Two_Watches_Share_The_Connection_To_The_Push_Port

        /// <summary>
        /// RFC 8765 §6.1: a client that already has a DSO session with a server "SHOULD reuse that
        /// existing DSO session for the new subscription" - on the port of DNS Push as well. The
        /// second name goes out on the connection the first one made.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.1")]
        public async Task Two_Watches_Share_The_Connection_To_The_Push_Port()
        {

            await using var ns    = new NameServer("DoT");
            await using var push  = new NameServer("DoT");
            await using var s     = NewStation(null, ns);

            s.Watcher.PushPortOf = _ => IPPort.Parse((UInt16) push.Server.Port);

            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A);
            var (connection, subscribe)  = await ns.NextSubscribe();

            await Respond(connection, subscribe, NOTIMP);

            var (first, firstSubscribe)  = await push.NextSubscribe();

            await Respond(first, firstSubscribe, NOERROR);
            await Push(first, Change(Name, 300, "192.0.2.1"));
            await watching.WaitAsync(Step);

            var other                    = s.Watcher.WatchAsync(Service(Other), DNSResourceRecordTypes.A);
            var (second, otherSubscribe) = await push.NextSubscribe(Other);

            await Respond(second, otherSubscribe, NOERROR);
            await Push(second, Change(Other, 300, "192.0.2.2"));

            var watch = await other.WaitAsync(Step);

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed && Addresses(watch).Length == 1), Is.True,
                        $"the second name is pushed over the push port too: {watch.Mode}");

            Assert.Multiple(() => {
                Assert.That(second.Number,                Is.EqualTo(first.Number), "on the connection of the first one");
                Assert.That(push.Server.ConnectionCount,  Is.EqualTo(1),            "there is one to the push port");
                Assert.That(s.Watcher.Sessions,           Is.EqualTo(1));
            });

        }

        #endregion

        #region A_Session_On_The_Push_Port_That_Is_Reset_Comes_Back

        /// <summary>
        /// White paper §6.3 and T7, as for the connection for queries below: when a session ends,
        /// the station "subscribes again as soon as a name server accepts" - here the session on
        /// the port of DNS Push (decision Q3). The connection for queries answered DSOTYPENI, after
        /// which "the retry delay SHOULD be one hour" (RFC 8765 §6.2.2) - for that connection; the
        /// push port took the subscription. Its connection is reset: the SUBSCRIBE comes again on
        /// the push port, on a new connection, within the station's retry delay of a second.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.1, §6.2.2")]
        public async Task A_Session_On_The_Push_Port_That_Is_Reset_Comes_Back()
        {

            await using var ns    = new NameServer("DoT");
            await using var push  = new NameServer("DoT");
            await using var s     = NewStation(TimeSpan.FromSeconds(1), ns);

            s.Watcher.PushPortOf = nameServer => nameServer.Equals(ns.Config) ? IPPort.Parse((UInt16) push.Server.Port) : null;

            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A);
            var (connection, subscribe)  = await ns.NextSubscribe();

            await Respond(connection, subscribe, DSOTYPENI);

            var (dedicated, second) = await push.NextSubscribe();

            await Respond(dedicated, second, NOERROR);
            await Push(dedicated, Change(Name, 300, "192.0.2.1"));

            var watch = await watching.WaitAsync(Step);

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed), Is.True, $"pushed over the push port: {watch.Mode}");

            dedicated.Reset();

            var next = await push.Next(Step + TimeSpan.FromSeconds(1));

            Assert.That(next?.Message.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Subscribe),
                        $"the SUBSCRIBE comes again on the push port (T7), but {next?.Message}; to the connection for queries came {ns.DSOMessages} DSO messages in all");

            Assert.That(next!.Value.Connection.Number, Is.Not.EqualTo(dedicated.Number), "on a new connection");

            await Respond(next.Value.Connection, next.Value.Message, NOERROR);
            await Push(next.Value.Connection, Change(Name, 300, "192.0.2.9"));

            Assert.That(await Eventually(() => Addresses(watch).Contains("192.0.2.9")), Is.True,
                        $"the first PUSH of the new subscription brings the change: {String.Join(", ", Addresses(watch))}");

            Assert.That(watch.NameServer, Is.EqualTo(ns.Config));

        }

        #endregion

        #region A_Retry_Delay_On_The_Push_Port_Is_Waited_Out_There

        /// <summary>
        /// RFC 8490 §6.6.1: the client "MUST make note of the reconnect delay for this server" and
        /// not reconnect before it is over; white paper §6.3: the station "subscribes again as soon
        /// as a name server accepts". As at the connection for queries, so on the port of DNS Push
        /// (decision Q3): the connection for queries answered DSOTYPENI, the push port took the
        /// subscription, and then ends its session with a Retry Delay of two seconds. When the
        /// delay is over the SUBSCRIBE comes again on the push port - not before it, and not only
        /// after the watcher's own retry delay of a minute.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §6.6.1; 8765 §6.1")]
        public async Task A_Retry_Delay_On_The_Push_Port_Is_Waited_Out_There()
        {

            await using var ns    = new NameServer("DoT");
            await using var push  = new NameServer("DoT");
            await using var s     = NewStation(TimeSpan.FromMinutes(1), ns);

            s.Watcher.PushPortOf = nameServer => nameServer.Equals(ns.Config) ? IPPort.Parse((UInt16) push.Server.Port) : null;

            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A);
            var (connection, subscribe)  = await ns.NextSubscribe();

            await Respond(connection, subscribe, DSOTYPENI);

            var (dedicated, second) = await push.NextSubscribe();

            await Respond(dedicated, second, NOERROR);
            await Push(dedicated, Change(Name, 300, "192.0.2.1"));

            var watch = await watching.WaitAsync(Step);

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed), Is.True, $"pushed over the push port: {watch.Mode}");

            await dedicated.SendMessage(RawDsoMessage.Unidirectional(RawDsoTlv.RetryDelay(2_000)));

            var delayed  = DateTime.UtcNow;
            var next     = await push.Next(TimeSpan.FromSeconds(2) + Step);
            var after    = DateTime.UtcNow - delayed;

            Assert.That(next?.Message.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Subscribe),
                        $"once the Retry Delay is over, the SUBSCRIBE comes again on the push port, but {next?.Message}; to the connection for queries came {ns.DSOMessages} DSO messages in all");

            Assert.That(after, Is.GreaterThan(TimeSpan.FromSeconds(1.9)),
                        $"not before the Retry Delay of two seconds is over (RFC 8490 §6.6.1) - it came {after.TotalSeconds:F1} s after it");

            await Respond(next!.Value.Connection, next.Value.Message, NOERROR);
            await Push(next.Value.Connection, Change(Name, 300, "192.0.2.9"));

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed && Addresses(watch).Contains("192.0.2.9")), Is.True,
                        $"and its first PUSH brings the change: {watch.Mode}, {String.Join(", ", Addresses(watch))}");

            Assert.That(watch.NameServer, Is.EqualTo(ns.Config), "pushed for the station's own name server");

        }

        #endregion

        #region A_Push_Port_That_Turns_The_Subscription_Down_Is_Asked_Again_After_Its_Retry_Delay

        /// <summary>
        /// RFC 8765 §6.2.2: a SUBSCRIBE turned down with a Retry Delay is not asked again before
        /// it is over; §6.8: the client "should first make a new attempt to establish a DNS
        /// Push Notification subscription" before every query. White paper §6.3: the station
        /// "subscribes again as
        /// soon as a name server accepts". The connection for queries answered DSOTYPENI, which
        /// holds it back for an hour (§6.2.2); the push port (decision Q3) turns the SUBSCRIBE down
        /// with a SERVFAIL and a Retry Delay of two seconds. The name is asked for every half
        /// second: within the two seconds no SUBSCRIBE reaches the push port, after them one does -
        /// the hour of the connection for queries is not the push port's.
        /// </summary>
        /// <remarks>
        /// Hermod a69263c9 asked the push port only after it had asked the connection for queries,
        /// in the same turn: while the DSOTYPENI held that connection back, the turn was skipped,
        /// and the push port with it. Its own delay of two seconds was over, and no SUBSCRIBE
        /// reached it for the hour - 13 queries for the name in 6.7 s, and none brought one. No
        /// finding: RFC 8765 §6.2.2 has a DSOTYPENI's delay apply "to all subsequent requests to
        /// this server", and §6.8 says "should". The white paper dials the push port because the
        /// connection for queries takes no DSO (decision Q3), and that connection's hour is no
        /// reason to keep the push port waiting. Hermod 281ff456 asks the push port by holds of
        /// its own while that connection is held back; without the change this case fails 3 of
        /// 3 times, with it it passes.
        /// </remarks>
        [Test]
        [Property("RFC", "8765 §6.1, §6.2.2, §6.8")]
        public async Task A_Push_Port_That_Turns_The_Subscription_Down_Is_Asked_Again_After_Its_Retry_Delay()
        {

            await using var ns    = new NameServer("DoT");
            await using var push  = new NameServer("DoT");
            await using var s     = NewStation(TimeSpan.FromMinutes(1), ns);

            s.Watcher.MaximumPollInterval  = TimeSpan.FromMilliseconds(500);
            s.Watcher.PushPortOf           = nameServer => nameServer.Equals(ns.Config) ? IPPort.Parse((UInt16) push.Server.Port) : null;

            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A);
            var (connection, subscribe)  = await ns.NextSubscribe();

            await Respond(connection, subscribe, DSOTYPENI);

            var (dedicated, second) = await push.NextSubscribe();
            var refused             = DateTime.UtcNow;
            var asked               = ns.Queries.Count(query => query == Name);

            await Respond(dedicated, second, SERVFAIL, RawDsoTlv.RetryDelay(2_000));

            var watch  = await watching.WaitAsync(Step);
            var early  = await push.Next(TimeSpan.FromSeconds(2) - (DateTime.UtcNow - refused) - TimeSpan.FromMilliseconds(300));

            Assert.That(early, Is.Null, $"no SUBSCRIBE within the Retry Delay, but {early?.Message} {(DateTime.UtcNow - refused).TotalSeconds:F1} s after the SERVFAIL");

            var again  = await push.Next(Step);
            var after  = DateTime.UtcNow - refused;
            var polls  = ns.Queries.Count(query => query == Name) - asked;

            Assert.That(again?.Message.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Subscribe),
                        $"once the delay is over, a query brings a SUBSCRIBE to the push port again (RFC 8765 §6.8), but {again?.Message} within {after.TotalSeconds:F1} s, with {polls} queries for the name meanwhile and {ns.DSOMessages} DSO messages to the connection for queries in all");

            await Respond(again!.Value.Connection, again.Value.Message, NOERROR);
            await Push(again.Value.Connection, Change(Name, 300, "192.0.2.9"));

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed && Addresses(watch).Contains("192.0.2.9")), Is.True,
                        $"pushed over the push port: {watch.Mode}, {String.Join(", ", Addresses(watch))}");

        }

        #endregion

        #region A_Refusal_Does_Not_Dial_The_Push_Port

        /// <summary>
        /// Decision Q3: the port of DNS Push is dialled "where it refuses DSO" - where the connection
        /// for queries takes no DSO session. A REFUSED is a server that has DNS Push and does not
        /// take this subscription (RFC 8765 §6.2.2); the push port is not dialled for it.
        /// </summary>
        [TestCase(REFUSED)]
        [TestCase(SERVFAIL)]
        [Property("RFC", "8765 §6.2.2")]
        public async Task A_Refusal_Does_Not_Dial_The_Push_Port(Byte RCode)
        {

            await using var ns    = new NameServer("DoT");
            await using var push  = new NameServer("DoT");
            await using var s     = NewStation(null, ns);

            s.Watcher.PushPortOf = _ => IPPort.Parse((UInt16) push.Server.Port);

            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A);
            var (connection, subscribe)  = await ns.NextSubscribe();

            await Respond(connection, subscribe, RCode);

            var watch = await watching.WaitAsync(Step);

            await Task.Delay(Silence);

            Assert.Multiple(() => {
                Assert.That(push.Server.ConnectionCount, Is.Zero, "the push port is not dialled");
                Assert.That(watch.Mode,                  Is.EqualTo(DNSPushWatchModes.Polling));
            });

        }

        #endregion

        #region SubscribeAt_Decides_Which_Name_Servers_Are_Asked

        /// <summary>
        /// White paper §7.1, <c>DNSServerController.Push</c>: "Whether the station subscribes at this
        /// name server". Where it says no, no DSO message reaches the name server and nothing is told
        /// of it; where it then says yes, the watch subscribes at once, not at the end of the TTL.
        /// </summary>
        [Test]
        public async Task SubscribeAt_Decides_Which_Name_Servers_Are_Asked()
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            var allowed = false;

            s.Watcher.SubscribeAt = _ => allowed;

            var watch = await s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A).WaitAsync(Step);

            await Task.Delay(Silence);

            Assert.Multiple(() => {
                Assert.That(watch.Mode,       Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(ns.DSOMessages,   Is.Zero,  "no DSO message reaches a name server that is not to take subscriptions");
                Assert.That(s.Told,           Is.Empty, "and nothing is told of it: PushStatus Off");
                Assert.That(ns.Queries,       Does.Contain(Name));
            });

            allowed = true;
            s.Watcher.Reconsider();

            var (connection, subscribe) = await ns.NextSubscribe();

            await Respond(connection, subscribe, NOERROR);
            await Push(connection, Change(Name, 300, "192.0.2.1"));

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed), Is.True, "subscribed once allowed");

        }

        /// <summary>
        /// <c>SubscribeAtNameServers</c> off: the name servers are only asked.
        /// </summary>
        [Test]
        public async Task Without_SubscribeAtNameServers_No_DSO_Message_Goes_Out()
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            s.Watcher.SubscribeAtNameServers = false;

            var watch = await s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A).WaitAsync(Step);

            await Task.Delay(Silence);

            Assert.Multiple(() => {
                Assert.That(watch.Mode,      Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(Addresses(watch), Is.EqualTo(new[] { Asked }));
                Assert.That(ns.DSOMessages,  Is.Zero);
                Assert.That(s.Told,          Is.Empty);
            });

        }

        /// <summary>
        /// White paper §7.1, <c>DNSServerController.Push</c>, as <c>SubscribeAt</c> above; and
        /// "Reconsider" there: a name server that is no longer to take subscriptions lets go of
        /// those it has. The watch is pushed by the name server; then <c>SubscribeAt</c> says no
        /// for it: its subscription is cancelled with an UNSUBSCRIBE (RFC 8765 §6.4), and the
        /// name is asked for again.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.4")]
        public async Task A_Name_Server_No_Longer_To_Take_Subscriptions_Lets_Go_Of_Them()
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            var (watch, _) = await Pushed(s, ns);

            s.Watcher.SubscribeAt = _ => false;
            s.Watcher.Reconsider();

            var next = await ns.Next();

            Assert.That(next?.Message.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Unsubscribe),
                        $"the subscription is cancelled at the name server, with an UNSUBSCRIBE (RFC 8765 §6.4), but {next?.Message}");

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Polling), Is.True, $"the name is asked for again: {watch.Mode}");
            Assert.That(s.Watcher.SubscriptionsAt(ns.Config), Is.Zero);

        }

        /// <summary>
        /// Hermod's README, "The cache": "While a watch is pushed, the <c>DNSClient</c> answers
        /// queries for its name and type from the pushed records" - while, because RFC 8765
        /// §6.3.1 keeps their TTL from being decremented only "while the subscription is active";
        /// "once a subscription is canceled ... record aging ... resumes". Let go of, the watch
        /// answers no more: with the name taken out of the query cache, a query for it goes to the
        /// name server again. While pushed, the same query, after the same removal, does not go
        /// out - the positive control that the push answered it.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.3.1, §6.4")]
        public async Task Once_The_Subscription_Is_Let_Go_Of_The_Pushed_Records_Answer_No_More()
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            var (watch, _) = await Pushed(s, ns);

            Int32 Queries() => ns.Queries.Count(query => query == Name);

            s.Resolver.RemoveFromCache(Service(Name));

            var before  = Queries();
            var pushed  = await s.Resolver.Query(Service(Name), [DNSResourceRecordTypes.A]);
            var unsaid  = await s.Resolver.Query(Service(Name), [DNSResourceRecordTypes.A], ForceUpdate: null);

            Assert.Multiple(() => {
                Assert.That(pushed.Answers.OfType<A>().Select(record => record.IPv4Address.ToString()), Is.EqualTo(new[] { "192.0.2.1" }),
                            "while pushed, the pushed record is the answer");
                Assert.That(unsaid.Answers.OfType<A>().Select(record => record.IPv4Address.ToString()), Is.EqualTo(new[] { "192.0.2.1" }),
                            "as it is to a query that says nothing about an update");
                Assert.That(Queries(), Is.EqualTo(before), "and the query does not go out");
            });

            s.Watcher.SubscribeAt = _ => false;
            s.Watcher.Reconsider();

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Polling && Queries() > before), Is.True,
                        $"let go of, the name is asked for again: {watch.Mode}");

            // Past the poll that follows the release: the next one is a TTL (60 s) away.
            await Task.Delay(500);

            s.Resolver.RemoveFromCache(Service(Name));

            before = Queries();

            var polled = await s.Resolver.Query(Service(Name), [DNSResourceRecordTypes.A]);

            Assert.Multiple(() => {
                Assert.That(Queries(), Is.EqualTo(before + 1), "the query goes to the name server: the pushed records answer no more");
                Assert.That(polled.Answers.OfType<A>().Select(record => record.IPv4Address.ToString()), Is.EqualTo(new[] { Asked }),
                            "and the name server's answer is the answer");
            });

        }

        /// <summary>
        /// Hermod's README, "The first PUSH": "When a push server takes over from polling, the
        /// polled records stay until it" - stay in the watch, not as an answer pushed: "The cache"
        /// answers from "the pushed records". The watch polls first (<c>SubscribeAt</c> says no),
        /// then subscribes; the name server says NOERROR and pushes nothing yet. A query for the
        /// name, taken out of the query cache, goes to the name server: what was polled is no
        /// push answer. Once the first PUSH is in, the same query does not go out - the positive
        /// control that a push answer would have been seen.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2, §6.3.1")]
        public async Task Before_The_First_Push_What_Was_Polled_Is_No_Push_Answer()
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            s.Watcher.SubscribeAt = _ => false;

            var watch = await s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A).WaitAsync(Step);

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Polling && Addresses(watch).SequenceEqual(new[] { Asked })), Is.True,
                        $"the name is polled first: {watch.Mode}, {String.Join(", ", Addresses(watch))}");

            s.Watcher.SubscribeAt = _ => true;
            s.Watcher.Reconsider();

            var (connection, subscribe) = await ns.NextSubscribe();

            await Respond(connection, subscribe, NOERROR);

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed), Is.True, $"subscribed: {watch.Mode}");

            Int32 Queries() => ns.Queries.Count(query => query == Name);

            s.Resolver.RemoveFromCache(Service(Name));

            var before  = Queries();
            var polled  = await s.Resolver.Query(Service(Name), [DNSResourceRecordTypes.A]);

            Assert.Multiple(() => {
                Assert.That(Queries(), Is.EqualTo(before + 1), "before the first PUSH, the query goes to the name server: what was polled is no push answer");
                Assert.That(polled.Answers.OfType<A>().Select(record => record.IPv4Address.ToString()), Is.EqualTo(new[] { Asked }));
            });

            await Push(connection, Change(Name, 300, "192.0.2.1"));

            Assert.That(await Eventually(() => Addresses(watch).SequenceEqual(new[] { "192.0.2.1" })), Is.True,
                        $"the first PUSH replaces what was polled: {String.Join(", ", Addresses(watch))}");

            s.Resolver.RemoveFromCache(Service(Name));

            before = Queries();

            var pushed = await s.Resolver.Query(Service(Name), [DNSResourceRecordTypes.A]);

            Assert.Multiple(() => {
                Assert.That(Queries(), Is.EqualTo(before), "after it, the query does not go out");
                Assert.That(pushed.Answers.OfType<A>().Select(record => record.IPv4Address.ToString()), Is.EqualTo(new[] { "192.0.2.1" }),
                            "the pushed record is the answer");
            });

        }

        #endregion

        #region SubscribeOnlyAt_Holds_A_Watch_To_The_Name_Servers_It_Picks

        /// <summary>
        /// <c>DNSPushWatcher.WatchAsync(SubscribeOnlyAt)</c>: one watch subscribes "at those of
        /// the DNS client's name servers alone that this picks". Of two name servers it picks the
        /// second: the first, which would be asked first (white paper §6.1), hears no DSO message,
        /// and the second has the subscription.
        /// </summary>
        [Test]
        public async Task SubscribeOnlyAt_Holds_A_Watch_To_The_Name_Servers_It_Picks()
        {

            await using var first   = new NameServer("DoT");
            await using var second  = new NameServer("DoT");
            await using var s       = NewStation(null, first, second);

            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A,
                                                                SubscribeOnlyAt: nameServer => nameServer.Equals(second.Config));
            var (connection, subscribe)  = await second.NextSubscribe();

            await Respond(connection, subscribe, NOERROR);
            await Push(connection, Change(Name, 300, "192.0.2.1"));

            var watch = await watching.WaitAsync(Step);

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed), Is.True, $"pushed by the second name server: {watch.Mode}");

            Assert.Multiple(() => {
                Assert.That(watch.NameServer,  Is.EqualTo(second.Config));
                Assert.That(first.DSOMessages, Is.Zero, "the name server not picked hears no DSO message");
                Assert.That(s.Told.Select(told => told.NameServer), Is.EqualTo(new[] { second.Config }), "and nothing is told of it");
            });

        }

        /// <summary>
        /// <c>SubscribeOnlyAt</c> also means "look for no push server": with the push servers of
        /// the zone to be looked for (<c>Services</c> TLS), a watch held to name servers that all
        /// say no asks no SOA query to find the zone (RFC 8765 §6.1) - it is asked for. A watch
        /// without <c>SubscribeOnlyAt</c>, on the same station, does look for the zone: the
        /// positive control, which shows the SOA query would be seen.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.1")]
        public async Task With_SubscribeOnlyAt_No_Push_Server_Of_The_Zone_Is_Looked_For()
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            s.Watcher.Services = [ DNSPushServices.TLS ];

            var watch = await s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A, SubscribeOnlyAt: _ => false).WaitAsync(Step);

            Assert.That(await Eventually(() => Addresses(watch).Length > 0), Is.True, "the name is asked for");

            await Task.Delay(Silence);

            Assert.Multiple(() => {
                Assert.That(ns.Questions.Where(question => question.Type != RawDnsType.A).Select(question => $"{question.Name} {question.Type}"),
                            Is.Empty, "no query but for the A records: no SOA query to find the zone");
                Assert.That(ns.DSOMessages, Is.Zero);
            });

            // The positive control: without SubscribeOnlyAt, the name server refuses, and the
            // zone of the name is looked for.
            var watchingOther            = s.Watcher.WatchAsync(Service(Other), DNSResourceRecordTypes.A);
            var (connection, subscribe)  = await ns.NextSubscribe(Other);

            await Respond(connection, subscribe, REFUSED);
            await watchingOther.WaitAsync(Step);

            Assert.That(await Eventually(() => ns.Questions.Contains((Other, RawDnsType.SOA))), Is.True,
                        $"a watch without SubscribeOnlyAt looks for the zone: {String.Join(", ", ns.Questions)}");

        }

        #endregion

        #region A_Refused_Name_Is_Subscribed_Again_Once_Its_Retry_Delay_Is_Over

        /// <summary>
        /// RFC 8765 §6.2.2: a REFUSED with a Retry Delay holds back that subscription for the
        /// delay; §6.8: the client "should first make a new attempt to establish a DNS Push
        /// Notification subscription" before every query. The name is asked for every half
        /// second
        /// (<c>MaximumPollInterval</c>): within the two seconds of the delay, no query brings a
        /// SUBSCRIBE; the first query after them does - without <c>Reconsider</c>. A REFUSED holds
        /// back its name alone (FINDINGS.md, Interpretations), so the watcher's own delay is all
        /// that keeps the SUBSCRIBE back. The station has just allowed subscriptions at the name
        /// server (<c>SubscribeAt</c>, then <c>Reconsider</c>): the delay holds after that, too.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2.2, §6.8")]
        public async Task A_Refused_Name_Is_Subscribed_Again_Once_Its_Retry_Delay_Is_Over()
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            var allowed = false;

            s.Watcher.MaximumPollInterval  = TimeSpan.FromMilliseconds(500);
            s.Watcher.SubscribeAt          = _ => allowed;

            await s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A).WaitAsync(Step);

            allowed = true;
            s.Watcher.Reconsider();

            var (connection, subscribe)  = await ns.NextSubscribe();
            var refused                  = DateTime.UtcNow;
            var asked                    = ns.Queries.Count(query => query == Name);

            await Respond(connection, subscribe, REFUSED, RawDsoTlv.RetryDelay(2_000));

            var early  = await ns.Next(TimeSpan.FromSeconds(2) - (DateTime.UtcNow - refused) - TimeSpan.FromMilliseconds(300));
            var after  = DateTime.UtcNow - refused;
            var polls  = ns.Queries.Count(query => query == Name) - asked;

            Assert.Multiple(() => {
                Assert.That(early, Is.Null, $"no SUBSCRIBE within the Retry Delay, but {early?.Message} {after.TotalSeconds:F1} s after the REFUSED");
                Assert.That(polls, Is.GreaterThanOrEqualTo(2), "the name was asked for meanwhile, more than once");
            });

            var again = await ns.Next();

            Assert.That(again?.Message.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Subscribe),
                        "once the delay is over, a query brings a SUBSCRIBE again (RFC 8765 §6.8)");

        }

        #endregion

        #region A_Push_That_Takes_The_Last_Record_Away_Empties_The_Watch

        /// <summary>
        /// RFC 8765 §6.3.1: "If the TTL has the value 0xFFFFFFFF, then the DNS Resource Record
        /// with the given name, type, class, and RDATA is removed." The watch is pushed one record;
        /// a PUSH takes it away: the watch tells of the record removed at once - within two
        /// seconds, long before a first PUSH would have been due (<c>QueryTimeout</c>, five
        /// seconds) - and has none left.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.3.1")]
        public async Task A_Push_That_Takes_The_Last_Record_Away_Empties_The_Watch()
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            var changes                  = new ConcurrentQueue<DNSPushChanges>();
            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A,
                                                                OnChanges: (_, change) => { changes.Enqueue(change); return Task.CompletedTask; });
            var (connection, subscribe)  = await ns.NextSubscribe();

            await Respond(connection, subscribe, NOERROR);
            await Push(connection, Change(Name, 300, "192.0.2.1"));

            var watch = await watching.WaitAsync(Step);

            Assert.That(await Eventually(() => changes.Any(change => change.Added.Count == 1)), Is.True, "the record pushed is told of");

            await Push(connection, Change(Name, 0xFFFFFFFF, "192.0.2.1"));

            Assert.That(await Eventually(() => changes.Any(change => change.Removed.Count == 1), TimeSpan.FromSeconds(2)), Is.True,
                        $"the record pushed away is told of as removed: {String.Join(", ", changes.Select(change => $"+{change.Added.Count}/-{change.Removed.Count}"))}");

            Assert.Multiple(() => {
                Assert.That(Addresses(watch), Is.Empty, "none is left");
                Assert.That(watch.Mode,       Is.EqualTo(DNSPushWatchModes.Pushed), "and the watch is still pushed");
            });

        }

        #endregion

        #region A_Record_Pushed_Away_Is_Not_Served_Stale_After_The_Session

        /// <summary>
        /// RFC 8767 §4 has a resolver serve stale what it could not refresh, not what it was told is
        /// gone. The name was asked for before it was subscribed, its record was then pushed away,
        /// and the name server is lost: the answer from before the subscription does not come back.
        /// Another name asked for at the same time does - the positive control, with nobody left to
        /// answer for either.
        /// </summary>
        [Test]
        [Property("RFC", "8767 §4, 8765 §6.3.1")]
        public async Task A_Record_Pushed_Away_Is_Not_Served_Stale_After_The_Session()
        {

            var             ns   = new NameServer("DoT");
            var             lost = false;
            await using var s    = NewStation(null, ns);

            try
            {

                s.Resolver.ServeStale = TimeSpan.FromMinutes(1);
                s.Resolver.MaxRetries = 0;

                foreach (var name in new[] { Name, Other })
                    Assert.That((await s.Resolver.Query(Service(name), [DNSResourceRecordTypes.A])).Answers.Count(), Is.EqualTo(1), $"{name} is answered");

                var (watch, connection) = await Pushed(s, ns);

                await Push(connection, Change(Name, 0xFFFFFFFF, "192.0.2.1"));

                Assert.That(await Eventually(() => Addresses(watch).Length == 0), Is.True, "the record is pushed away");
                Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Pushed));

                lost = true;
                await ns.DisposeAsync();

                Assert.That(await Eventually(() => watch.Mode != DNSPushWatchModes.Pushed, TimeSpan.FromSeconds(10)), Is.True, "the session is gone");

                s.Resolver.RemoveFromCache(Service(Name));
                s.Resolver.RemoveFromCache(Service(Other));

                var control = await s.Resolver.Query(Service(Other), [DNSResourceRecordTypes.A]);
                var info    = await s.Resolver.Query(Service(Name),  [DNSResourceRecordTypes.A]);

                Assert.Multiple(() => {
                    Assert.That(control.IsStale,          Is.True,    "the control: a name nobody took back is served stale");
                    Assert.That(control.Answers.Count(),  Is.EqualTo(1));
                    Assert.That(info.Answers,             Is.Empty,   "what was pushed away does not come back");
                    Assert.That(info.IsStale,             Is.False);
                });

            }
            finally
            {
                if (!lost)
                    await ns.DisposeAsync();
            }

        }

        #endregion

        #region The_First_Name_Server_That_Accepts_Has_The_Subscription

        /// <summary>
        /// White paper §6.1: the station "subscribes at the first of its name servers that accepts
        /// subscriptions, in the order of <c>DNSClientController.Servers</c>". RFC 8765 §6.2.2:
        /// after a nonzero RCODE "a subsequent server MAY be tried immediately". The first name
        /// server refuses; the second gets the SUBSCRIBE at once and takes it.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2.2")]
        public async Task The_First_Name_Server_That_Accepts_Has_The_Subscription()
        {

            await using var first   = new NameServer("DoT");
            await using var second  = new NameServer("DoT");
            await using var s       = NewStation(null, first, second);

            var watching                 = s.Watcher.WatchAsync(Service(Name), DNSResourceRecordTypes.A);
            var (connection, subscribe)  = await first.NextSubscribe();

            await Respond(connection, subscribe, REFUSED);

            var (next, again) = await second.NextSubscribe();

            await Respond(next, again, NOERROR);
            await Push(next, Change(Name, 300, "192.0.2.1"));

            var watch = await watching.WaitAsync(Step);

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed), Is.True);

            Assert.Multiple(() => {
                Assert.That(watch.NameServer, Is.EqualTo(second.Config));
                Assert.That(s.Told.Select(told => (told.NameServer, told.Result)),
                            Is.EqualTo(new[] { (first.Config,  DNSPushAttemptResults.Refused),
                                               (second.Config, DNSPushAttemptResults.Subscribed) }));
            });

        }

        /// <summary>
        /// The other way round: where the first name server takes the subscription, the second
        /// never hears of it.
        /// </summary>
        [Test]
        public async Task A_Name_Server_After_One_That_Accepts_Is_Not_Asked()
        {

            await using var first   = new NameServer("DoT");
            await using var second  = new NameServer("DoT");
            await using var s       = NewStation(null, first, second);

            await Pushed(s, first);

            // A whole step: a SUBSCRIBE to the second name server would first need a TLS
            // handshake with it.
            var toSecond  = await second.Next(Step);

            Assert.Multiple(() => {
                Assert.That(toSecond,                       Is.Null, $"the second name server never gets a SUBSCRIBE, but {toSecond?.Message}");
                Assert.That(second.Server.ConnectionCount,  Is.Zero, "nor a connection");
                Assert.That(s.Told.Select(told => (told.NameServer, told.Result)),
                            Is.EqualTo(new[] { (first.Config, DNSPushAttemptResults.Subscribed) }),
                            "PushStatus is told of the first name server alone");
                Assert.That(first.Queries, Does.Not.Contain(Name), "the name pushed is not asked for");
            });

        }

        #endregion

        #region A_Session_That_Is_Reset_Comes_Back_And_Its_First_Push_Brings_The_Change

        /// <summary>
        /// White paper §6.3 and T7: when a session ends, the station "subscribes again as soon as a
        /// name server accepts, and the server's first PUSH brings it up to date" - RFC 8765 §6.3:
        /// the first PUSH of a subscription has everything that matches. The name server's
        /// connection is reset; the SUBSCRIBE comes again on a new connection, and the change the
        /// first PUSH of the new subscription carries arrives.
        /// </summary>
        [TestCase("DoT")]
        [TestCase("SSH")]
        [Property("RFC", "8765 §6.3")]
        public async Task A_Session_That_Is_Reset_Comes_Back_And_Its_First_Push_Brings_The_Change(String Transport)
        {

            await using var ns = new NameServer(Transport);
            await using var s  = NewStation(TimeSpan.FromSeconds(1), ns);

            var (watch, connection) = await Pushed(s, ns);

            connection.Reset();

            var (next, again) = await ns.NextSubscribe();

            Assert.That(next.Number, Is.Not.EqualTo(connection.Number), "on a new connection");

            await Respond(next, again, NOERROR);
            await Push(next, Change(Name, 300, "192.0.2.9"));

            // RFC 8765 §6.3.1: what the old subscription pushed ages by its TTL from the end of
            // that session; whether the first PUSH of the new one also takes it away, the RFC
            // does not say.
            Assert.That(await Eventually(() => Addresses(watch).Contains("192.0.2.9")), Is.True,
                        $"the first PUSH of the new subscription brings the change (T7): {String.Join(", ", Addresses(watch))}");

            Assert.Multiple(() => {
                Assert.That(watch.Mode,                           Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(watch.NameServer,                     Is.EqualTo(ns.Config));
                Assert.That(s.Watcher.SubscriptionsAt(ns.Config), Is.EqualTo(1));
            });

        }

        /// <summary>
        /// The connection is closed by the station itself, to have the name server judged anew
        /// (<c>CloseConnection</c>, once its certificate is held to something else): the
        /// subscription goes with it, and is made again on the connection the queries go out on
        /// then - decision Q3, one connection for both -, not a retry delay later.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.1; 8490 §5.3")]
        public async Task A_Connection_The_Client_Lets_Go_Of_Takes_The_Subscription_To_The_Next_One()
        {

            await using var ns = new NameServer("DoT");
            await using var s  = NewStation(null, ns);

            var (watch, connection) = await Pushed(s, ns);

            Assert.That(s.Resolver.CloseConnection(ns.Config), Is.True, "there was a connection to close");

            // The watch may see that the connection is let go of before it is closed, and take
            // its subscription back on it: an UNSUBSCRIBE, which is what it owes the server.
            var message = await ns.Next();

            if (message?.Message.PrimaryTlv?.Type == RawDsoType.Unsubscribe)
            {
                Assert.That(message.Value.Connection.Number, Is.EqualTo(connection.Number), "taken back where it was made");
                message = await ns.Next();
            }

            Assert.That(message, Is.Not.Null, "the subscription is made again");

            var (next, again) = message!.Value;

            AssertSubscribe(again);

            Assert.That(next.Number, Is.Not.EqualTo(connection.Number), "on a new connection");

            await Respond(next, again, NOERROR);
            await Push(next, Change(Name, 300, "192.0.2.9"));

            Assert.That(await Eventually(() => Addresses(watch).Contains("192.0.2.9")), Is.True,
                        $"pushed again: {watch.Mode}, {String.Join(", ", Addresses(watch))}");

            var asked = await s.Resolver.Query(Service(Other), [DNSResourceRecordTypes.A]);

            Assert.Multiple(() => {
                Assert.That(asked.Answers.OfType<A>().Select(record => record.IPv4Address.ToString()), Is.EqualTo(new[] { Asked }));
                Assert.That(ns.Server.ConnectionCount, Is.EqualTo(2), "the queries and the subscription share the new connection");
                Assert.That(watch.NameServer,          Is.EqualTo(ns.Config));
            });

        }

        /// <summary>
        /// As above, but the name server that had the subscription turns it down when it comes
        /// again after the reset: REFUSED, "a server that implements DNS Push Notifications but is
        /// currently configured to disallow" them (RFC 8765 §6.2.2), with its retry delay. White
        /// paper §6.1: the station goes on to the next name server - by RFC 8765 §6.8 before its
        /// next query, when "it should first make a new attempt to establish a DNS Push
        /// Notification subscription"; queries come every half second here. The SUBSCRIBE goes to
        /// the second, which takes it; the subscription is the second's, and none is left at the
        /// first.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2.2, §6.3, §6.8")]
        public async Task A_Subscription_Turned_Down_When_It_Comes_Again_Goes_To_The_Next_Name_Server()
        {

            await using var first   = new NameServer("DoT");
            await using var second  = new NameServer("DoT");
            await using var s       = NewStation(TimeSpan.FromSeconds(1), first, second);

            s.Watcher.MaximumPollInterval = TimeSpan.FromMilliseconds(500);

            var (watch, connection) = await Pushed(s, first);

            connection.Reset();

            var (next, again) = await first.NextSubscribe();

            Assert.That(next.Number, Is.Not.EqualTo(connection.Number), "the SUBSCRIBE comes again, on a new connection");

            await Respond(next, again, REFUSED, RawDsoTlv.RetryDelay(60_000));

            var (atSecond, subscribe) = await second.NextSubscribe();

            await Respond(atSecond, subscribe, NOERROR);
            await Push(atSecond, Change(Name, 300, "192.0.2.9"));

            Assert.That(await Eventually(() => Addresses(watch).Contains("192.0.2.9")), Is.True,
                        $"the second name server's first PUSH reaches the watch: {String.Join(", ", Addresses(watch))}");

            Assert.Multiple(() => {
                Assert.That(watch.Mode,                               Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(watch.NameServer,                         Is.EqualTo(second.Config));
                Assert.That(s.Watcher.SubscriptionsAt(first.Config),  Is.Zero);
                Assert.That(s.Watcher.SubscriptionsAt(second.Config), Is.EqualTo(1));
            });

        }

        #endregion

        #region A_Retry_Delay_Takes_The_Subscription_To_The_Next_Name_Server

        /// <summary>
        /// RFC 8490 §7.2.1: a Retry Delay as the Primary TLV instructs the client "to close the DSO
        /// Session and underlying connection, and not to reconnect for the indicated time interval";
        /// §6.6.1: the client "MUST make note of the reconnect delay for this server". White paper
        /// §6.1: the station "moves its subscriptions to the next when that one's session ends". The
        /// first name server sends a Retry Delay of a minute; the subscription goes to the second,
        /// and the first hears no more DSO from the station.
        /// </summary>
        /// <remarks>
        /// Until Hermod 7ae7d113, the subscription stayed with the first name server, and its push
        /// client asked there again once the minute was over; meanwhile the record was asked for.
        /// RFC 8490 was kept - nothing reached the first name server within its delay -, the white
        /// paper's move to the next was not. No finding number: no RFC section asks for the move.
        /// </remarks>
        [Test]
        [Property("RFC", "8490 §6.6.1, §7.2.1")]
        public async Task A_Retry_Delay_Takes_The_Subscription_To_The_Next_Name_Server()
        {

            await using var first   = new NameServer("DoT");
            await using var second  = new NameServer("DoT");
            await using var s       = NewStation(TimeSpan.FromSeconds(1), first, second);

            var (watch, connection) = await Pushed(s, first);

            await connection.SendMessage(RawDsoMessage.Unidirectional(RawDsoTlv.RetryDelay(60_000)));

            var (next, again) = await second.NextSubscribe();

            await Respond(next, again, NOERROR);
            await Push(next, Change(Name, 300, "192.0.2.9"));

            Assert.That(await Eventually(() => Addresses(watch).Contains("192.0.2.9")), Is.True,
                        $"the second name server's first PUSH brings the change: {String.Join(", ", Addresses(watch))}");

            var toFirst = await first.Next(Silence);

            Assert.Multiple(() => {
                Assert.That(toFirst,                                  Is.Null, $"no DSO message to the first name server within its delay, but {toFirst?.Message}");
                Assert.That(watch.NameServer,                         Is.EqualTo(second.Config));
                Assert.That(s.Watcher.SubscriptionsAt(first.Config),  Is.Zero);
                Assert.That(s.Watcher.SubscriptionsAt(second.Config), Is.EqualTo(1));
            });

        }

        #endregion

        #region A_Retry_Delay_From_The_Only_Name_Server_Is_Waited_Out_There

        /// <summary>
        /// RFC 8490 §6.6.1: the client "MUST make note of the reconnect delay for this server" and
        /// not reconnect before it is over. White paper §6.3: when a session ends, the station
        /// "subscribes again as soon as a name server accepts". With no other name server, the
        /// subscription comes back to the one that sent the Retry Delay when the delay is over -
        /// not before it, and not only at the end of the TTL of what it answers queries with.
        /// </summary>
        /// <remarks>
        /// Red now and then on the CI runners after #139. Hermod 7ae7d113's watcher took the end
        /// of the delay from the DSO channel's tick count through a point in time and back, and
        /// could wake a millisecond or a tick before the channel's delay was over. Its attempt
        /// then never got to the server, and the watcher, having let go of the end of the delay,
        /// waited for the next query - a minute here. Hermod a69263c9 keeps the end of the delay
        /// when an attempt was held back by one, and wakes again then. Hermod planted to wake
        /// 50 ms early fails this case 3 of 3 times without that change, and passes with it.
        /// </remarks>
        [Test]
        [Property("RFC", "8490 §6.6.1, §7.2.1")]
        public async Task A_Retry_Delay_From_The_Only_Name_Server_Is_Waited_Out_There()
        {

            // The watcher's own retry delay is a minute: a query that fails inside the server's
            // delay does not bring the subscription back early either.
            await using var only    = new NameServer("DoT");
            await using var s       = NewStation(TimeSpan.FromMinutes(1), only);

            var (watch, connection) = await Pushed(s, only);

            await connection.SendMessage(RawDsoMessage.Unidirectional(RawDsoTlv.RetryDelay(2_000)));

            var delayed = DateTime.UtcNow;
            var next    = await only.Next(TimeSpan.FromSeconds(2) + Step);
            var after   = DateTime.UtcNow - delayed;

            Assert.That(next, Is.Not.Null, "a SUBSCRIBE reaches the name server again once its Retry Delay is over");

            AssertSubscribe(next!.Value.Message);

            Assert.That(after, Is.GreaterThan(TimeSpan.FromSeconds(1.9)),
                        $"not before the Retry Delay of two seconds is over (RFC 8490 §6.6.1) - it came {after.TotalSeconds:F1} s after it");

            await Respond(next.Value.Connection, next.Value.Message, NOERROR);
            await Push(next.Value.Connection, Change(Name, 300, "192.0.2.9"));

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed && Addresses(watch).Contains("192.0.2.9")), Is.True,
                        $"and its first PUSH brings the change: {watch.Mode}, {String.Join(", ", Addresses(watch))}");

            Assert.That(watch.NameServer, Is.EqualTo(only.Config));

        }

        #endregion

        #region A_Name_Watched_Within_A_Retry_Delay_Is_Subscribed_Once_It_Is_Over

        /// <summary>
        /// RFC 8490 §6.6.1 has the client note the reconnect delay for the server, not for the
        /// subscriptions it had: a name first watched while the delay runs is not subscribed within
        /// it either. White paper §6.3: it is "as soon as a name server accepts" - when the delay is
        /// over, not at the next query, which is a minute away here.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §6.6.1, §7.2.1")]
        public async Task A_Name_Watched_Within_A_Retry_Delay_Is_Subscribed_Once_It_Is_Over()
        {

            await using var only    = new NameServer("DoT");
            await using var s       = NewStation(TimeSpan.FromMinutes(1), only);

            var (_, connection)     = await Pushed(s, only);

            await connection.SendMessage(RawDsoMessage.Unidirectional(RawDsoTlv.RetryDelay(3_000)));

            var delayed = DateTime.UtcNow;

            Assert.That(await Eventually(() => s.Watcher.SubscriptionsAt(only.Config) == 0), Is.True, "the Retry Delay ends the subscription");

            var other   = await s.Watcher.WatchAsync(Service(Other), DNSResourceRecordTypes.A).WaitAsync(Step);

            Assert.Multiple(() => {
                Assert.That(DateTime.UtcNow - delayed, Is.LessThan(TimeSpan.FromSeconds(3)), "the other name is watched within the delay");
                Assert.That(other.Mode,                Is.EqualTo(DNSPushWatchModes.Polling), "and asked for meanwhile");
            });

            // Both names come, in either order.
            var names = new List<String>();

            for (var i = 0; i < 2; i++)
            {

                var next   = await only.Next(TimeSpan.FromSeconds(3) + Step);
                var after  = DateTime.UtcNow - delayed;

                Assert.That(next, Is.Not.Null, $"both names are subscribed once the delay is over, not only {String.Join(", ", names)}");
                Assert.That(after, Is.GreaterThan(TimeSpan.FromSeconds(2.9)), $"not before it is (RFC 8490 §6.6.1) - this came after {after.TotalSeconds:F1} s");

                var data   = next!.Value.Message.PrimaryTlv!.Data;
                var offset = 0;

                names.Add(RawDnsReader.ReadName(data, ref offset).Canonical + ".");

                await Respond(next.Value.Connection, next.Value.Message, NOERROR);

            }

            Assert.That(names, Is.EquivalentTo(new[] { Name, Other }));

        }

        #endregion

    }

}
