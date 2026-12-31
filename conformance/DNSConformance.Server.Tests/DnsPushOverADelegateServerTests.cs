using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Server.Tests
{

    /// <summary>
    /// DNS Push (RFC 8765) in a DSO session that another protocol carries, on Hermod's server:
    /// OCPP's SubscribeDNS and PushDNS of the white paper "DNS Push for OCPP", section 4.3. The
    /// test plays the station and its OCPP connection both: it hands the server batches of DSO
    /// messages it built itself (<c>DNSDelegatedDSOSession.AnswerAsync</c>), and reads what the
    /// server pushes through the sender it gave it. Hermod's own client half is not involved.
    /// </summary>
    /// <remarks>
    /// The messages are RFC 8765's, unchanged (the white paper's decision "the messages of RFC
    /// 8765, unchanged, on every transport"); what the carrier changes is that the connection is
    /// the session - no Keepalive, no timers -, that requests and pushes go in batches of at most
    /// sixteen, and that a server which would abort a connection cannot, and tells the client
    /// with a Retry Delay instead.
    /// </remarks>
    [TestFixture]
    [Property("RFC", "8765")]
    [Property("WhitePaper", "DNS Push for OCPP §4.3")]
    public class DnsPushOverADelegateServerTests
    {

        private static readonly TimeSpan Answer   = TimeSpan.FromSeconds(5);
        private static readonly TimeSpan Silence  = TimeSpan.FromMilliseconds(1500);

        private const Byte NOERROR  = 0;
        private const Byte REFUSED  = 5;

        private const UInt16 TypeA    = 1;
        private const UInt16 TypeANY  = 255;

        private const String Identity = "station-1";

        private static readonly String AName  = ZoneFixtures.AName;
        private static readonly String Multi  = ZoneFixtures.MultiName;

        private static readonly IPSocket Local   = new (IPv4Address.Parse("192.0.2.1"), IPPort.Parse(443));
        private static readonly IPSocket Remote  = new (IPv4Address.Parse("192.0.2.7"), IPPort.Parse(40000));


        #region Helpers

        /// <summary>
        /// A name server that is never started: it serves the session carried to it alone.
        /// </summary>
        private static DNSServer NameServer(InMemoryDNSZone Zone)

            => new (new AuthoritativeDNSRequestHandler(Zone),
                    new DNSServerOptions {
                        EnableUDPUnicast    = false,
                        EnableUDPMulticast  = false,
                        EnableTCPUnicast    = false,
                        EnableDNSPush       = true
                    });

        private static A ARecord(String Name, String Address, Int32 TtlSeconds = 300)

            => new (DomainName.Parse(Name),
                    DNSQueryClasses.IN,
                    TimeSpan.FromSeconds(TtlSeconds),
                    IPv4Address.Parse(Address));

        /// <summary>
        /// The station's end of the carrier: what the server pushes arrives here, batch by batch,
        /// and whether the push "arrived" is the test's to say.
        /// </summary>
        private sealed class Station
        {

            private readonly Channel<IReadOnlyList<Byte[]>> pushed = Channel.CreateUnbounded<IReadOnlyList<Byte[]>>();
            private          Int32                          inFlight;

            /// <summary>Whether the pushes arrive: a PushDNS answered, or not.</summary>
            public volatile Boolean  Arrives = true;

            /// <summary>Held shut, the first push waits until the test opens it.</summary>
            public TaskCompletionSource Gate { get; } = new (TaskCreationOptions.RunContinuationsAsynchronously);

            public Boolean  GateHeld;
            public Int32    Calls;
            public Int32    MostAtOnce;
            public Int32    LargestBatch;

            public Station()
                => Gate.TrySetResult();

            public Station(Boolean HoldTheFirstPush)
            {
                GateHeld = HoldTheFirstPush;
                if (!HoldTheFirstPush)
                    Gate.TrySetResult();
            }

            public async Task<Boolean> Push(IReadOnlyList<Byte[]> Messages, CancellationToken CancellationToken)
            {

                var now = Interlocked.Increment(ref inFlight);

                lock (this)
                {
                    Calls++;
                    MostAtOnce    = Math.Max(MostAtOnce,   now);
                    LargestBatch  = Math.Max(LargestBatch, Messages.Count);
                }

                try
                {

                    await Gate.Task.WaitAsync(CancellationToken);

                    if (!Arrives)
                        return false;

                    pushed.Writer.TryWrite([.. Messages]);
                    return true;

                }
                finally
                {
                    Interlocked.Decrement(ref inFlight);
                }

            }

            /// <summary>
            /// The next message pushed, one at a time across batches, or null if none came in time.
            /// </summary>
            public async Task<RawDsoMessage?> Next(TimeSpan? Timeout = null)
            {

                if (queue.Count > 0)
                    return queue.Dequeue();

                // A read that is cancelled takes nothing out of the channel; one abandoned by
                // WaitAsync would take the next batch and drop it.
                using var timeout = new CancellationTokenSource(Timeout ?? Answer);

                try
                {

                    var batch = await pushed.Reader.ReadAsync(timeout.Token);

                    foreach (var wire in batch)
                        queue.Enqueue(RawDsoMessage.Parse(wire));

                    return queue.Count > 0 ? queue.Dequeue() : null;

                }
                catch (OperationCanceledException)
                {
                    return null;
                }

            }

            private readonly Queue<RawDsoMessage> queue = new ();

        }

        private sealed class Carried : IAsyncDisposable
        {

            public required InMemoryDNSZone         Zone     { get; init; }
            public required DNSServer               Server   { get; init; }
            public required Station                 Station  { get; init; }
            public required DNSDelegatedDSOSession  Session  { get; init; }

            public async ValueTask DisposeAsync()
            {
                await Session.DisposeAsync();
                try { await Server.Stop(); } catch { }
            }

        }

        private static Carried Open(Station?               Station  = null,
                                    DNSQuestionAdmission?  Admit    = null)
        {

            var zone     = ZoneFixtures.CreateStandardZone();
            var server   = NameServer(zone);
            var station  = Station ?? new Station();

            return new Carried {
                       Zone     = zone,
                       Server   = server,
                       Station  = station,
                       Session  = server.OpenDelegatedDSOSession(station.Push, Local, Remote, "OCPP", Identity, AdmitSubscription: Admit)
                   };

        }

        private static Byte[] Subscribe(UInt16 MessageId, String Name, UInt16 Type = TypeA)
            => RawDsoMessage.Request(MessageId, RawDsoTlv.Subscribe(Name, Type));

        private static async Task<IReadOnlyList<RawDsoMessage>> Send(Carried C, params Byte[][] Messages)
            => [.. (await C.Session.AnswerAsync(Messages).WaitAsync(Answer)).Select(RawDsoMessage.Parse)];

        /// <summary>
        /// A response to a SUBSCRIBE as RFC 8765 §6.2.2 lays it out.
        /// </summary>
        private static void AssertSubscribeResponse(RawDsoMessage Response, UInt16 MessageId, Byte RCode)
        {
            Assert.Multiple(() => {
                Assert.That(Response.MessageId, Is.EqualTo(MessageId), "the MESSAGE ID of the SUBSCRIBE it answers (RFC 8490 §5.4.2)");
                Assert.That(Response.QR,        Is.True,               "a response");
                Assert.That(Response.Opcode,    Is.EqualTo(RawDsoMessage.DSOOpcode));
                Assert.That(Response.RCode,     Is.EqualTo(RCode));
                Assert.That(new[] { Response.QdCount, Response.AnCount, Response.NsCount, Response.ArCount }, Is.All.Zero,
                            "a DSO response has no question, answer, authority or additional section (RFC 8490 §5.4), and so no OPT record either (white paper §5.2)");
            });
        }

        /// <summary>
        /// The next message pushed, which has to be a PUSH as RFC 8765 §6.3.1 lays it out; its
        /// changes, or null if none came.
        /// </summary>
        private static async Task<IReadOnlyList<RawPushChange>?> NextPush(Station Station, TimeSpan? Timeout = null)
        {

            var push = await Station.Next(Timeout);

            if (push is null)
                return null;

            Assert.Multiple(() => {
                Assert.That(push.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Push), $"a PUSH, not {push}");
                Assert.That(push.MessageId,        Is.Zero,  "a PUSH is unidirectional: its MESSAGE ID MUST be zero (RFC 8765 §6.3.1)");
                Assert.That(push.QR,               Is.False);
                Assert.That(new[] { push.QdCount, push.AnCount, push.NsCount, push.ArCount }, Is.All.Zero,
                            "the four count fields must be zero (RFC 8765 §6.3.1)");
                Assert.That(push.Wire.Length,      Is.LessThanOrEqualTo(16_382),
                            "servers MUST NOT generate PUSH messages larger than 16,382 bytes (RFC 8765 §6.3.1)");
            });

            var changes = push.PushChanges();

            Assert.That(changes, Is.Not.Empty, "a PUSH Message MUST contain at least one change notification (RFC 8765 §6.3.1)");

            return changes;

        }

        private static String[] Added(IEnumerable<RawPushChange> Changes, String Name)

            => [.. Changes.Where (change => change.IsAdd && change.Type == TypeA &&
                                            change.Name.Canonical == Name.TrimEnd('.').ToLowerInvariant()).
                           Select(change => new System.Net.IPAddress(change.RData).ToString()).
                           Order()];

        /// <summary>
        /// Read pushes until one carries an A record of the name, or none comes in time.
        /// </summary>
        private static async Task<String[]> PushedAddresses(Station Station, String Name)
        {

            var until = DateTime.UtcNow + Answer;

            while (DateTime.UtcNow < until)
            {

                var changes = await NextPush(Station, until - DateTime.UtcNow);

                if (changes is null)
                    break;

                var added = Added(changes, Name);

                if (added.Length > 0)
                    return added;

            }

            return [];

        }

        /// <summary>
        /// The server tells the client that its session is over: a DSO unidirectional message
        /// whose Primary TLV is the Retry Delay (RFC 8490 §6.6.1, §7.2.1).
        /// </summary>
        private static async Task<RawDsoMessage> TheRetryDelay(Station Station, String Because)
        {

            var until = DateTime.UtcNow + TimeSpan.FromSeconds(10);

            while (DateTime.UtcNow < until)
            {

                var message = await Station.Next(until - DateTime.UtcNow);

                Assert.That(message, Is.Not.Null, $"{Because}: the client is told with a Retry Delay, as the server cannot abort the connection that carries the session");

                if (message!.PrimaryTlv?.Type == RawDsoType.RetryDelay)
                {
                    Assert.Multiple(() => {
                        Assert.That(message.MessageId, Is.Zero,  "the Retry Delay is a unidirectional message (RFC 8490 §7.2.1)");
                        Assert.That(message.QR,        Is.False);
                    });
                    return message;
                }

            }

            Assert.Fail($"{Because}: no Retry Delay came");
            return null!;

        }

        private static async Task<Boolean> Eventually(Func<Boolean> Condition, TimeSpan? Timeout = null)
        {

            var until = DateTime.UtcNow + (Timeout ?? Answer);

            while (DateTime.UtcNow < until)
            {
                if (Condition())
                    return true;
                await Task.Delay(25);
            }

            return Condition();

        }

        #endregion


        #region A_Subscribe_In_A_Batch_Is_Answered_And_The_Records_And_Every_Change_Are_Pushed

        /// <summary>
        /// T13 of the white paper, at the server: a SUBSCRIBE in a SubscribeDNS is answered NOERROR
        /// in its answers, without a Keepalive before it - the connection is the session -, and
        /// the records there are, then every change, go out as PUSH through the PushDNS sender.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2, §6.3")]
        public async Task A_Subscribe_In_A_Batch_Is_Answered_And_The_Records_And_Every_Change_Are_Pushed()
        {

            await using var carried = Open();

            var responses = await Send(carried, Subscribe(1, Multi));

            Assert.That(responses, Has.Count.EqualTo(1), "one answer for the one SUBSCRIBE");
            AssertSubscribeResponse(responses[0], 1, NOERROR);

            Assert.That(carried.Server.DNSPushSubscriptionsOf(Identity), Is.EqualTo(1),
                        "counted by the identity the carrier knows the client by");

            Assert.That(await PushedAddresses(carried.Station, Multi), Is.EqualTo(ZoneFixtures.MultiAddresses),
                        "the records that match the subscription, pushed at once (RFC 8765 §6.3)");

            carried.Zone.Add(ARecord(Multi, "192.0.2.13"));

            Assert.That(await PushedAddresses(carried.Station, Multi), Is.EqualTo(new[] { "192.0.2.13" }),
                        "a change of the zone is pushed");

        }

        #endregion

        #region Only_The_Subscribes_Of_A_Batch_Are_Answered_In_Their_Order

        /// <summary>
        /// White paper §4.3: the response to a SubscribeDNS "has answers: one DSO response for
        /// every SUBSCRIBE, in its order"; UNSUBSCRIBE and RECONFIRM get none. RFC 8765 §6.4.1:
        /// "There is no server response to an UNSUBSCRIBE message." One batch subscribes to two
        /// names, cancels the first and reconfirms a record: two answers, in the order of the
        /// SUBSCRIBEs, and the cancelled subscription is pushed nothing more.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2.2, §6.4.1, §6.5")]
        public async Task Only_The_Subscribes_Of_A_Batch_Are_Answered_In_Their_Order()
        {

            await using var carried = Open();

            var responses = await Send(carried,
                                       Subscribe(9, AName),
                                       Subscribe(4, Multi),
                                       RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(9)),
                                       RawDsoMessage.Unidirectional(RawDsoTlv.Reconfirm(Multi, TypeA, RawDnsClass.IN, [192, 0, 2, 10])));

            Assert.That(responses.Select(response => response.MessageId), Is.EqualTo(new UInt16[] { 9, 4 }),
                        "one answer for each SUBSCRIBE, in their order, and none for the UNSUBSCRIBE or the RECONFIRM");

            AssertSubscribeResponse(responses[0], 9, NOERROR);
            AssertSubscribeResponse(responses[1], 4, NOERROR);

            Assert.That(await Eventually(() => carried.Server.DNSPushSubscriptionsOf(Identity) == 1), Is.True,
                        "the UNSUBSCRIBE ended the first subscription, and the second stays");

            // Whatever the first subscription was pushed before its UNSUBSCRIBE: read it away.
            while (await carried.Station.Next(Silence) is not null)
            { }

            carried.Zone.Add(ARecord(AName, "192.0.2.99"));
            carried.Zone.Add(ARecord(Multi, "192.0.2.14"));

            var pushedFor = new List<String>();

            while (await NextPush(carried.Station, Silence) is IReadOnlyList<RawPushChange> changes)
                pushedFor.AddRange(changes.Select(change => change.Name.Canonical));

            Assert.That(pushedFor, Does.Contain(Multi.TrimEnd('.')),          "the subscription that stays is pushed its change");
            Assert.That(pushedFor, Does.Not.Contain(AName.TrimEnd('.')),      "the cancelled one is pushed nothing");

        }

        #endregion

        #region A_Subscribe_The_Client_May_Not_Resolve_Is_REFUSED_And_The_Others_Are_Served

        /// <summary>
        /// T11 of the white paper and §4.3: "A name that may not be resolved may not be subscribed
        /// to." Its SUBSCRIBE is REFUSED - without an extended error, as a DSO response has no
        /// additional section (§5.2) -, and the SUBSCRIBE beside it in the same batch is served.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2.2")]
        public async Task A_Subscribe_The_Client_May_Not_Resolve_Is_REFUSED_And_The_Others_Are_Served()
        {

            await using var carried = Open(Admit: question => question.DomainName.FullName.TrimEnd('.').Equals(AName.TrimEnd('.'), StringComparison.OrdinalIgnoreCase)
                                                                  ? ExtendedDNSErrorCode.Prohibited
                                                                  : null);

            var responses = await Send(carried, Subscribe(1, AName), Subscribe(2, Multi));

            Assert.That(responses, Has.Count.EqualTo(2));

            AssertSubscribeResponse(responses[0], 1, REFUSED);
            AssertSubscribeResponse(responses[1], 2, NOERROR);

            Assert.That(carried.Server.DNSPushSubscriptionsOf(Identity), Is.EqualTo(1), "the refused one is not held");
            Assert.That(await PushedAddresses(carried.Station, Multi),   Is.EqualTo(ZoneFixtures.MultiAddresses));

        }

        #endregion

        #region Pushes_Go_Out_At_Most_Sixteen_In_A_Batch_And_One_Batch_At_A_Time

        /// <summary>
        /// White paper §4.3: a PushDNS carries "DNS message[1..16]", and is a CALL that waits like
        /// any other for the one outstanding before it; "A server collects the changes that arrive
        /// meanwhile and sends them together." Twenty subscriptions, made one after the other so
        /// that each first PUSH is a message of its own, while the first PushDNS is held: the
        /// nineteen behind it go out in batches of one to sixteen messages, never two batches
        /// under way at once, and all twenty subscriptions are pushed their records.
        /// </summary>
        [Test]
        public async Task Pushes_Go_Out_At_Most_Sixteen_In_A_Batch_And_One_Batch_At_A_Time()
        {

            var station = new Station(HoldTheFirstPush: true);

            await using var carried = Open(station);

            var names = Enumerable.Range(1, 20).Select(i => $"host{i}.{ZoneFixtures.Origin}").ToArray();

            for (var i = 0; i < names.Length; i++)
                carried.Zone.Add(ARecord(names[i], $"192.0.2.{100 + i}"));

            for (var i = 0; i < names.Length; i++)
            {

                AssertSubscribeResponse((await Send(carried, Subscribe((UInt16) (i + 1), names[i])))[0], (UInt16) (i + 1), NOERROR);

                // Time for the server to write that subscription's first PUSH before the next
                // SUBSCRIBE, so that it is not one PUSH with the next one's records as well.
                await Task.Delay(30);

            }

            Assert.That(await Eventually(() => station.Calls >= 1), Is.True, "the first PushDNS is under way");

            // Give the server time to queue the rest behind the one it waits on.
            await Task.Delay(Silence);

            station.Gate.TrySetResult();

            var pushedTo  = new HashSet<String>();
            var messages  = 0;

            while (pushedTo.Count < names.Length && await NextPush(station) is IReadOnlyList<RawPushChange> changes)
            {
                messages++;
                foreach (var change in changes.Where(change => change.IsAdd))
                    pushedTo.Add(change.Name.Canonical);
            }

            Assert.That(messages, Is.GreaterThan(17),
                        "the premise of this test: more than sixteen PUSH messages waited behind the first PushDNS");

            Assert.Multiple(() => {
                Assert.That(pushedTo,             Is.EquivalentTo(names.Select(name => name.TrimEnd('.'))), "every subscription is pushed its record");
                Assert.That(station.LargestBatch, Is.InRange(1, 16), "a PushDNS carries DNS message[1..16] (white paper §4.3)");
                Assert.That(station.MostAtOnce,   Is.EqualTo(1),     "one PushDNS at a time: the next waits for the one outstanding");
                Assert.That(station.Calls,        Is.LessThan(messages), "what came while one was held went out together, not one by one");
            });

        }

        #endregion

        #region A_Push_That_Does_Not_Arrive_Ends_The_Session_At_The_Server

        /// <summary>
        /// White paper §4.3, as built: "A PushDNS that is not answered, or answered with an error,
        /// ends the session at the server". Its subscriptions are gone, a later change is pushed no
        /// more, and the next SubscribeDNS begins a new session that is pushed what there is.
        /// </summary>
        [Test]
        public async Task A_Push_That_Does_Not_Arrive_Ends_The_Session_At_The_Server()
        {

            await using var carried = Open();

            AssertSubscribeResponse((await Send(carried, Subscribe(1, Multi)))[0], 1, NOERROR);
            Assert.That(await PushedAddresses(carried.Station, Multi), Is.EqualTo(ZoneFixtures.MultiAddresses));

            carried.Station.Arrives = false;
            carried.Zone.Add(ARecord(Multi, "192.0.2.13"));

            Assert.That(await Eventually(() => carried.Server.DNSPushSubscriptionsOf(Identity) == 0, TimeSpan.FromSeconds(15)), Is.True,
                        "the session whose PUSH did not arrive is ended, and its subscription with it");

            carried.Station.Arrives = true;
            carried.Zone.Add(ARecord(Multi, "192.0.2.14"));

            Assert.That(await carried.Station.Next(Silence), Is.Null, "an ended session is pushed nothing");

            AssertSubscribeResponse((await Send(carried, Subscribe(1, Multi)))[0], 1, NOERROR);

            Assert.That(await PushedAddresses(carried.Station, Multi),
                        Is.EqualTo(ZoneFixtures.MultiAddresses.Concat(["192.0.2.13", "192.0.2.14"]).Order()),
                        "a SUBSCRIBE afterwards begins a new session, which is pushed everything that matches now (RFC 8765 §6.3)");

        }

        #endregion

        #region A_Duplicate_Subscribe_Ends_The_Session_And_The_Client_Is_Told_With_A_Retry_Delay

        /// <summary>
        /// RFC 8765 §6.2.1: "If a server receives such a duplicate SUBSCRIBE message, this is a
        /// fatal error and the server MUST forcibly abort the connection immediately." The server
        /// cannot abort the OCPP connection that carries the session: it ends the session, tells
        /// the client with a Retry Delay, and after it, by RFC 8490 §6.6.1, "MUST NOT send any
        /// further messages on that DSO Session".
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2.1; 8490 §6.6.1")]
        public async Task A_Duplicate_Subscribe_Ends_The_Session_And_The_Client_Is_Told_With_A_Retry_Delay()
        {

            await using var carried = Open();

            AssertSubscribeResponse((await Send(carried, Subscribe(1, Multi)))[0], 1, NOERROR);
            Assert.That(await PushedAddresses(carried.Station, Multi), Is.EqualTo(ZoneFixtures.MultiAddresses));

            // The same name, type and class, in other letters (§6.2.1: case insensitive).
            _ = carried.Session.AnswerAsync([Subscribe(2, Multi.ToUpperInvariant())]);

            await TheRetryDelay(carried.Station, "a duplicate SUBSCRIBE");

            Assert.That(await Eventually(() => carried.Server.DNSPushSubscriptionsOf(Identity) == 0), Is.True,
                        "the session ended, and its subscription with it");

            carried.Zone.Add(ARecord(Multi, "192.0.2.13"));

            Assert.That(await carried.Station.Next(Silence), Is.Null,
                        "after the Retry Delay, nothing more of that session (RFC 8490 §6.6.1)");

        }

        #endregion

        #region A_Retry_Delay_From_The_Client_Ends_The_Session

        /// <summary>
        /// RFC 8490 §6.6.1: "A DSO Retry Delay message MUST NOT be initiated by a client.  If a
        /// server receives a DSO Retry Delay message, this is a fatal error". As for a duplicate
        /// SUBSCRIBE, the carried session ends, and the client is told.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §6.6.1, §7.2.1")]
        public async Task A_Retry_Delay_From_The_Client_Ends_The_Session()
        {

            await using var carried = Open();

            AssertSubscribeResponse((await Send(carried, Subscribe(1, Multi)))[0], 1, NOERROR);
            Assert.That(await PushedAddresses(carried.Station, Multi), Is.EqualTo(ZoneFixtures.MultiAddresses));

            _ = carried.Session.AnswerAsync([RawDsoMessage.Unidirectional(RawDsoTlv.RetryDelay(60_000))]);

            await TheRetryDelay(carried.Station, "a Retry Delay from the client");

            Assert.That(await Eventually(() => carried.Server.DNSPushSubscriptionsOf(Identity) == 0), Is.True,
                        "the session ended, and its subscription with it");

        }

        #endregion

        #region A_Server_That_Stops_Tells_Its_Carried_Sessions_With_A_Retry_Delay

        /// <summary>
        /// RFC 8490 §6.6.1: a server that ends a session "SHOULD instead choose to shed client load
        /// by sending a Retry Delay message"; §7.2.1: "NOERROR indicates a routine shutdown or
        /// restart." The white paper (§4.3, as built): PushDNS carries "the Retry Delay TLV with
        /// which a server ends the session". A server that stops tells the session it carries.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §6.6.1, §7.2.1")]
        public async Task A_Server_That_Stops_Tells_Its_Carried_Sessions_With_A_Retry_Delay()
        {

            await using var carried = Open();

            // Started, with no listener of its own: a server that never started has nothing to stop.
            await carried.Server.Start();

            AssertSubscribeResponse((await Send(carried, Subscribe(1, Multi)))[0], 1, NOERROR);
            Assert.That(await PushedAddresses(carried.Station, Multi), Is.EqualTo(ZoneFixtures.MultiAddresses));

            await carried.Server.Stop();

            var retryDelay = await TheRetryDelay(carried.Station, "a server that stops");

            Assert.That(retryDelay.RCode, Is.EqualTo(NOERROR), "NOERROR indicates a routine shutdown or restart (RFC 8490 §7.2.1)");

            Assert.That(await carried.Station.Next(Silence), Is.Null,
                        "after its Retry Delay the server \"MUST NOT send any further messages on that DSO Session\" (RFC 8490 §6.6.1): no second one for the session's end");

        }

        #endregion

        #region The_End_Of_The_Carrying_Connection_Ends_Every_Subscription

        /// <summary>
        /// White paper §4.3: "The OCPP connection is the DSO session. [...] its end ends every
        /// subscription." The session disposed of as its connection ends: nothing is held for the
        /// client any more, and nothing is pushed.
        /// </summary>
        [Test]
        public async Task The_End_Of_The_Carrying_Connection_Ends_Every_Subscription()
        {

            await using var carried = Open();

            var responses = await Send(carried, Subscribe(1, Multi), Subscribe(2, AName));

            Assert.That(responses.Select(response => response.RCode), Is.All.EqualTo(NOERROR));
            Assert.That(carried.Server.DNSPushSubscriptionsOf(Identity), Is.EqualTo(2));

            while (await carried.Station.Next(Silence) is not null)
            { }

            await carried.Session.DisposeAsync();

            Assert.That(await Eventually(() => carried.Server.DNSPushSubscriptionsOf(Identity) == 0), Is.True,
                        "the connection's end ended both subscriptions");

            carried.Zone.Add(ARecord(Multi, "192.0.2.13"));

            Assert.That(await carried.Station.Next(Silence), Is.Null, "nothing is pushed to a connection that is gone");

        }

        #endregion

        #region A_Message_That_Is_No_DSO_Request_Is_Not_Carried

        private static IEnumerable<TestCaseData> NoDsoRequests()
        {
            yield return new TestCaseData(null).SetArgDisplayNames("no message at all");
            yield return new TestCaseData(RawDsoMessage.Request(1, RawDsoTlv.Subscribe(ZoneFixtures.MultiName, TypeA))[..4]).SetArgDisplayNames("four octets of one");
            yield return new TestCaseData(RawDsoMessage.Build(1, [RawDsoTlv.Subscribe(ZoneFixtures.MultiName, TypeA)], QR: true)).SetArgDisplayNames("a DSO response");
            yield return new TestCaseData(RawDsoMessage.Build(1, [RawDsoTlv.Subscribe(ZoneFixtures.MultiName, TypeA)], Opcode: 0)).SetArgDisplayNames("a standard query");
        }

        /// <summary>
        /// White paper §4.3: SubscribeDNS carries "DSO messages of RFC 8765". RFC 8490 §5.4: a
        /// DSO message is a DNS message with the DSO OPCODE, and only requests and unidirectional
        /// messages go from the client to the server; a response there answers nothing the server
        /// asked. What is no DSO request or unidirectional message is not handed to the server:
        /// the delegate's caller is told, and the server's session is not touched.
        /// </summary>
        [TestCaseSource(nameof(NoDsoRequests))]
        [Property("RFC", "8490 §5.4")]
        public async Task A_Message_That_Is_No_DSO_Request_Is_Not_Carried(Byte[]? Message)
        {

            await using var carried = Open();

            AssertSubscribeResponse((await Send(carried, Subscribe(1, Multi)))[0], 1, NOERROR);
            Assert.That(await PushedAddresses(carried.Station, Multi), Is.EqualTo(ZoneFixtures.MultiAddresses));

            await Assert.ThatAsync(async () => await carried.Session.AnswerAsync([Message!]).WaitAsync(Answer), Throws.TypeOf<ArgumentException>());

            Assert.That(await carried.Station.Next(Silence), Is.Null, "the session goes on: no Retry Delay");
            Assert.That(carried.Server.DNSPushSubscriptionsOf(Identity), Is.EqualTo(1), "and its subscription with it");

        }

        #endregion

        #region A_Request_Without_A_TLV_Is_The_Servers_To_Answer

        /// <summary>
        /// RFC 8490 §5.4: "A DSO request message or DSO unidirectional message MUST contain at
        /// least one TLV." A request of twelve octets, a header and nothing else, is still a DSO
        /// request the server has to judge, and it does as it does on a connection of its own: it
        /// ends the session, and the client is told with a Retry Delay. The delegate does not refuse
        /// it for its length.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §5.4")]
        public async Task A_Request_Without_A_TLV_Is_The_Servers_To_Answer()
        {

            await using var carried = Open();

            var headerOnly = RawDsoMessage.Request(1);

            Assert.That(headerOnly, Has.Length.EqualTo(12));

            IReadOnlyList<Byte[]>? answered = null;

            await Assert.ThatAsync(async () => answered = await carried.Session.AnswerAsync([headerOnly]).WaitAsync(TimeSpan.FromSeconds(15)),
                                   Throws.Nothing, "a DSO request without a TLV is the server's to judge");

            Assert.That(answered, Has.Count.EqualTo(1), "the request is answered");
            Assert.That(RawDsoMessage.Parse(answered![0]).RCode, Is.Not.EqualTo(NOERROR), "and not accepted");

            await TheRetryDelay(carried.Station, "a request the server cannot read");

        }

        #endregion

        #region A_Push_Is_Tried_As_Often_As_PushAttempts_Says

        /// <summary>
        /// White paper §4.3, as built: a PushDNS that does not arrive is tried again, and after
        /// <c>PushAttempts</c> tries the session at the server ends. Two attempts are two, and no
        /// third goes out once the session has ended.
        /// </summary>
        [Test]
        public async Task A_Push_Is_Tried_As_Often_As_PushAttempts_Says()
        {

            await using var carried = Open();

            carried.Session.PushAttempts = 2;

            AssertSubscribeResponse((await Send(carried, Subscribe(1, Multi)))[0], 1, NOERROR);
            Assert.That(await PushedAddresses(carried.Station, Multi), Is.EqualTo(ZoneFixtures.MultiAddresses));

            var before = carried.Station.Calls;

            carried.Station.Arrives = false;
            carried.Zone.Add(ARecord(Multi, "192.0.2.13"));

            Assert.That(await Eventually(() => carried.Server.DNSPushSubscriptionsOf(Identity) == 0, TimeSpan.FromSeconds(15)), Is.True,
                        "the session whose PUSH did not arrive is ended");

            // A third attempt would come two seconds after the second.
            await Task.Delay(TimeSpan.FromSeconds(3));

            Assert.That(carried.Station.Calls - before, Is.EqualTo(2), "PushAttempts = 2: the PUSH is tried twice");

        }

        #endregion

        #region A_Quiet_Carried_Session_Is_Kept

        /// <summary>
        /// White paper §4.3: "There is no Keepalive TLV: the WebSocket's pings and OCPP's
        /// heartbeats keep the connection". On a connection of its own a session nothing is said
        /// over is aborted after twice its keepalive interval (RFC 8490 §6.5.1), thirty seconds
        /// where the default of fifteen applies (§6.2). A carried one is not ended - no Retry Delay
        /// comes -, and a change afterwards is still pushed.
        /// </summary>
        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.2, §6.5.1")]
        public async Task A_Quiet_Carried_Session_Is_Kept()
        {

            await using var carried = Open();

            AssertSubscribeResponse((await Send(carried, Subscribe(1, Multi)))[0], 1, NOERROR);
            Assert.That(await PushedAddresses(carried.Station, Multi), Is.EqualTo(ZoneFixtures.MultiAddresses));

            Assert.That(await carried.Station.Next(TimeSpan.FromSeconds(32)), Is.Null,
                        "thirty-two seconds without a word: no Retry Delay, nothing at all");

            Assert.That(carried.Server.DNSPushSubscriptionsOf(Identity), Is.EqualTo(1));

            carried.Zone.Add(ARecord(Multi, "192.0.2.13"));

            Assert.That(await PushedAddresses(carried.Station, Multi), Is.EqualTo(new[] { "192.0.2.13" }));

        }

        #endregion

        #region A_Keepalive_On_A_Carried_Session_Is_Granted_No_Timer

        /// <summary>
        /// A client that sends a Keepalive all the same is answered what is so: neither timer runs.
        /// RFC 8490 §6.4.2 and §6.5.2: a value of 0xFFFFFFFF "represents 'infinity'", for the
        /// inactivity timeout as for the keepalive interval.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §6.4.2, §6.5.2, §7.1")]
        public async Task A_Keepalive_On_A_Carried_Session_Is_Granted_No_Timer()
        {

            await using var carried = Open();

            var answers = await Send(carried, RawDsoMessage.Request(1, RawDsoTlv.Keepalive(15_000, 15_000)));

            Assert.That(answers, Has.Count.EqualTo(1));

            Assert.Multiple(() => {
                Assert.That(answers[0].RCode,                Is.EqualTo(NOERROR));
                Assert.That(answers[0].PrimaryTlv?.Type,     Is.EqualTo(RawDsoType.Keepalive));
                Assert.That(answers[0].PrimaryTlv?.U32At(0), Is.EqualTo(UInt32.MaxValue), "the inactivity timeout");
                Assert.That(answers[0].PrimaryTlv?.U32At(4), Is.EqualTo(UInt32.MaxValue), "the keepalive interval");
            });

        }

        #endregion

    }

}
