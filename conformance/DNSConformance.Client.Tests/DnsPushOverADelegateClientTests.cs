using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// DNS Push (RFC 8765) in a DSO session that another protocol carries, on Hermod's push
    /// client: OCPP's SubscribeDNS and PushDNS of the white paper "DNS Push for OCPP", section
    /// 4.3. The test plays the CSMS and the OCPP connection both: every batch the client hands to
    /// its carrier (<c>DNSDSOBatchSender</c>) is read octet for octet and answered by the test, and
    /// every PUSH and Retry Delay is built by the suite and handed in as the carrier would
    /// (<c>DNSDelegatedDSO.ReceiveAsync</c>). Hermod's own server half is not involved.
    /// </summary>
    /// <remarks>
    /// The messages are RFC 8765's, unchanged; the carrier makes the connection the session -
    /// no Keepalive, no timers -, sends requests in batches of at most sixteen, one batch at a
    /// time, and cannot be aborted: where a client would abort its connection, the carried
    /// session ends while the connection stays.
    /// </remarks>
    [TestFixture]
    [Property("RFC", "8765")]
    [Property("WhitePaper", "DNS Push for OCPP §4.3")]
    public class DnsPushOverADelegateClientTests
    {

        private static readonly TimeSpan Step     = TimeSpan.FromSeconds(3);
        private static readonly TimeSpan Silence  = TimeSpan.FromMilliseconds(1500);

        private const String Name   = "push.example.";
        private const String Other  = "other.example.";

        private const Byte NOERROR    = 0;
        private const Byte REFUSED    = 5;
        private const Byte DSOTYPENI  = 11;


        #region Helpers

        /// <summary>
        /// One SubscribeDNS: the DSO messages it carries, read by the suite, and the answers the
        /// test gives it.
        /// </summary>
        private sealed class Batch(IReadOnlyList<RawDsoMessage> Messages)
        {

            public IReadOnlyList<RawDsoMessage>                         Messages  { get; } = Messages;
            public TaskCompletionSource<IReadOnlyList<Byte[]>?>         Reply     { get; } = new (TaskCreationOptions.RunContinuationsAsynchronously);

            public IEnumerable<RawDsoMessage> Requests
                => Messages.Where(message => message.MessageId != 0);

            /// <summary>
            /// Answer every request of the batch with the given RCODE, in their order.
            /// </summary>
            public void AnswerAll(Byte RCode = NOERROR)
                => Reply.TrySetResult([.. Requests.Select(request => RawDsoMessage.Build(request.MessageId, [], QR: true, RCode: RCode))]);

        }

        /// <summary>
        /// The CSMS's end of the OCPP connection, as a <c>DNSDSOBatchSender</c>.
        /// </summary>
        private sealed class Carrier
        {

            private readonly Channel<Batch> batches = Channel.CreateUnbounded<Batch>();
            private          Int32          inFlight;

            /// <summary>The far end knows no SubscribeDNS: UnknownVendorId, UnknownMessageId.</summary>
            public volatile Boolean  KnowsNoSubscribeDNS;

            public Int32  Calls;
            public Int32  MostAtOnce;
            public Int32  LargestBatch;

            public async Task<IReadOnlyList<Byte[]>?> Send(IReadOnlyList<Byte[]> Messages, CancellationToken CancellationToken)
            {

                var now = Interlocked.Increment(ref inFlight);

                try
                {

                    lock (this)
                    {
                        Calls++;
                        MostAtOnce    = Math.Max(MostAtOnce,   now);
                        LargestBatch  = Math.Max(LargestBatch, Messages.Count);
                    }

                    if (KnowsNoSubscribeDNS)
                        throw new NotSupportedException("UnknownMessageId");

                    var batch = new Batch([.. Messages.Select(RawDsoMessage.Parse)]);

                    batches.Writer.TryWrite(batch);

                    return await batch.Reply.Task.WaitAsync(CancellationToken);

                }
                finally
                {
                    Interlocked.Decrement(ref inFlight);
                }

            }

            /// <summary>
            /// The next batch the client sends, or null if none comes in time.
            /// </summary>
            public async Task<Batch?> Next(TimeSpan? Timeout = null)
            {

                // A read that is cancelled takes nothing out of the channel; one abandoned by
                // WaitAsync would take the next batch and drop it.
                using var timeout = new CancellationTokenSource(Timeout ?? Step);

                try
                {
                    return await batches.Reader.ReadAsync(timeout.Token);
                }
                catch (OperationCanceledException)
                {
                    return null;
                }

            }

        }

        private sealed class Station : IAsyncDisposable
        {

            public required Carrier          Carrier  { get; init; }
            public required DNSDelegatedDSO  DSO      { get; init; }
            public required DNSPushClient    Push     { get; init; }

            public async ValueTask DisposeAsync()
            {
                // The connection goes first, so that the push client has nobody to send its
                // UNSUBSCRIBEs to, and does not wait for their batch.
                DSO.Disconnected();
                try { await Push.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10)); } catch { }
                DSO.Dispose();
            }

        }

        private static Station NewStation()
        {

            var carrier = new Carrier();
            var dso     = new DNSDelegatedDSO("csms", carrier.Send);

            return new Station { Carrier = carrier, DSO = dso, Push = new DNSPushClient(dso) };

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
                Assert.That(owner.Canonical,                         Is.EqualTo(Of.TrimEnd('.')));
                Assert.That(data.Length - offset,                    Is.EqualTo(4), "the SUBSCRIBE TLV holds the name, the type and the class, and nothing more (RFC 8765 §6.2.1)");
                Assert.That((data[offset]     << 8) | data[offset + 1], Is.EqualTo(RawDnsType.A),   "TYPE");
                Assert.That((data[offset + 2] << 8) | data[offset + 3], Is.EqualTo(RawDnsClass.IN), "CLASS");
            });

        }

        /// <summary>
        /// Subscribe to the A records of a name, read the batch it goes out in, and answer it
        /// NOERROR.
        /// </summary>
        private static async Task<(DNSPushSubscription Subscription, RawDsoMessage Subscribe)> Subscribed(Station S, String Of = Name)
        {

            var subscribing = S.Push.SubscribeAsync(DNSServiceName.Parse(Of), DNSResourceRecordTypes.A);
            var batch       = await S.Carrier.Next();

            Assert.That(batch, Is.Not.Null, "the SUBSCRIBE goes out in a SubscribeDNS");
            Assert.That(batch!.Messages, Has.Count.EqualTo(1), "one message: no Keepalive before the SUBSCRIBE, as the connection is the session (white paper §4.3)");

            AssertSubscribe(batch.Messages[0], Of);

            batch.AnswerAll(NOERROR);

            var subscription = await subscribing.WaitAsync(Step);

            Assert.That(subscription.State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed), "a NOERROR response: the subscription is active");

            return (subscription, batch.Messages[0]);

        }

        private static Byte[] Change(String Owner, UInt16 Type, UInt16 Class, UInt32 Ttl, Byte[] RData)

            => [.. RawDnsWriter.NameBytes(Owner),
                (Byte) (Type  >> 8), (Byte) Type,
                (Byte) (Class >> 8), (Byte) Class,
                (Byte) (Ttl >> 24), (Byte) (Ttl >> 16), (Byte) (Ttl >> 8), (Byte) Ttl,
                (Byte) (RData.Length >> 8), (Byte) RData.Length,
                .. RData];

        private static Byte[] Push(params Byte[][] Changes)
            => RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Push, [.. Changes.SelectMany(change => change)]));

        private static Byte[] IPv4(String Address)
            => System.Net.IPAddress.Parse(Address).GetAddressBytes();

        private static String[] Addresses(DNSPushSubscription Subscription)
            => [.. Subscription.Records.OfType<A>().Select(record => record.IPv4Address.ToString()).Order()];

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

        #endregion


        #region A_Subscribe_Goes_Out_Alone_And_What_Is_Pushed_Reaches_The_Subscription

        /// <summary>
        /// T13 of the white paper, at the client: the SUBSCRIBE goes out in a SubscribeDNS as RFC
        /// 8765 §6.2.1 lays it out, without a Keepalive before it; a NOERROR makes the
        /// subscription active, and what PushDNS hands in - an add, then a removal - reaches it.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2.1, §6.3.1")]
        public async Task A_Subscribe_Goes_Out_Alone_And_What_Is_Pushed_Reaches_The_Subscription()
        {

            await using var s = NewStation();

            var (subscription, _) = await Subscribed(s);

            Assert.That(await s.DSO.ReceiveAsync([Push(Change(Name, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1")),
                                                       Change(Name, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.2")))]),
                        Is.True, "a PUSH that can be read is taken");

            Assert.That(await Eventually(() => Addresses(subscription).Length == 2), Is.True, "both records were added");

            Assert.That(await s.DSO.ReceiveAsync([Push(Change(Name, RawDnsType.A, RawDnsClass.IN, RawPushChange.RemoveOne, IPv4("192.0.2.1")))]),
                        Is.True);

            Assert.That(await Eventually(() => Addresses(subscription).SequenceEqual(new[] { "192.0.2.2" })), Is.True,
                        $"the single removal took 192.0.2.1 away (RFC 8765 §6.3.1), and left {String.Join(", ", Addresses(subscription))}");

        }

        #endregion

        #region Requests_Go_Out_At_Most_Sixteen_In_A_Batch_And_One_Batch_At_A_Time

        /// <summary>
        /// White paper §4.3: a SubscribeDNS carries "DNS message[1..16]", and is a CALL - one
        /// outstanding at a time. Twenty subscriptions asked for at once go out in batches of one
        /// to sixteen, never two batches under way together, each SUBSCRIBE with a MESSAGE ID of
        /// its own (RFC 8765 §6.2.1: "a unique value that the client is not using for any other
        /// active operation on this DSO session"), and all twenty become active.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2.1; 8490 §5.4.1")]
        public async Task Requests_Go_Out_At_Most_Sixteen_In_A_Batch_And_One_Batch_At_A_Time()
        {

            await using var s = NewStation();

            var names        = Enumerable.Range(1, 20).Select(i => $"host{i}.example.").ToArray();
            var subscribing  = names.Select(name => s.Push.SubscribeAsync(DNSServiceName.Parse(name), DNSResourceRecordTypes.A)).ToArray();
            var subscribes   = new List<RawDsoMessage>();

            while (subscribes.Count < names.Length)
            {

                var batch = await s.Carrier.Next();

                Assert.That(batch, Is.Not.Null, $"{names.Length - subscribes.Count} SUBSCRIBEs still to come");

                // Keep the batch a moment: a second batch must not be sent meanwhile.
                await Task.Delay(100);

                subscribes.AddRange(batch!.Messages.Where(message => message.PrimaryTlv?.Type == RawDsoType.Subscribe));
                batch.AnswerAll(NOERROR);

            }

            var subscriptions = await Task.WhenAll(subscribing).WaitAsync(Step);

            Assert.Multiple(() => {
                Assert.That(s.Carrier.LargestBatch, Is.InRange(1, 16), "a SubscribeDNS carries DNS message[1..16] (white paper §4.3)");
                Assert.That(s.Carrier.MostAtOnce,   Is.EqualTo(1),     "one SubscribeDNS at a time: the next waits for the answer to the one outstanding");
                Assert.That(subscribes.Select(subscribe => subscribe.MessageId), Is.Unique, "each SUBSCRIBE has a MESSAGE ID of its own");
                Assert.That(subscribes.Select(subscribe => subscribe.MessageId), Has.None.Zero);
                Assert.That(subscriptions.Select(subscription => subscription.State), Is.All.EqualTo(DNSPushSubscriptionStates.Subscribed));
            });

        }

        #endregion

        #region An_Unsubscribe_Is_Unidirectional_And_Needs_No_Answer

        /// <summary>
        /// RFC 8765 §6.4.1: "the MESSAGE ID field MUST be zero.  There is no server response to an
        /// UNSUBSCRIBE message." Cancelled, a subscription goes out as an UNSUBSCRIBE that names the
        /// MESSAGE ID of its SUBSCRIBE, in a SubscribeDNS whose answers are empty, and the client
        /// is content with that.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.4.1")]
        public async Task An_Unsubscribe_Is_Unidirectional_And_Needs_No_Answer()
        {

            await using var s = NewStation();

            var (subscription, subscribe) = await Subscribed(s);

            var cancelling = subscription.DisposeAsync().AsTask();
            var batch      = await s.Carrier.Next();

            Assert.That(batch, Is.Not.Null, "the UNSUBSCRIBE goes out in a SubscribeDNS");
            Assert.That(batch!.Messages, Has.Count.EqualTo(1));

            var unsubscribe = batch.Messages[0];

            Assert.Multiple(() => {
                Assert.That(unsubscribe.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Unsubscribe), $"an UNSUBSCRIBE, not {unsubscribe}");
                Assert.That(unsubscribe.MessageId,        Is.Zero,  "an UNSUBSCRIBE is unidirectional: its MESSAGE ID MUST be zero (§6.4.1)");
                Assert.That(unsubscribe.QR,               Is.False);
                Assert.That(unsubscribe.PrimaryTlv!.Data, Is.EqualTo(new[] { (Byte) (subscribe.MessageId >> 8), (Byte) subscribe.MessageId }),
                            "it names the MESSAGE ID of the SUBSCRIBE it cancels (§6.4.1)");
            });

            batch.Reply.TrySetResult([]);

            Assert.That(async () => await cancelling.WaitAsync(Step), Throws.Nothing, "an empty answer is all an UNSUBSCRIBE gets");
            Assert.That(subscription.State, Is.EqualTo(DNSPushSubscriptionStates.Ended));
            Assert.That(s.DSO.Subscriptions, Is.Zero, "the session holds no subscription any more");

        }

        #endregion

        #region A_Name_Given_Up_On_In_Flight_Is_Unsubscribed_Before_It_Is_Subscribed_Again

        /// <summary>
        /// RFC 8765 §6.2.1: "A client MUST NOT send a SUBSCRIBE message that duplicates the name,
        /// type and class of an existing active subscription on that DSO session." The CSMS has
        /// the first SUBSCRIBE and may have accepted it when the push client is let go of: its
        /// UNSUBSCRIBE (§6.4.1) goes out before the SUBSCRIBE of the next push client.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("RFC", "8765 §6.2.1")]
        public async Task A_Name_Given_Up_On_In_Flight_Is_Unsubscribed_Before_It_Is_Subscribed_Again()
        {

            await using var s = NewStation();

            _ = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);

            var batch = await s.Carrier.Next();

            Assert.That(batch, Is.Not.Null, "the SUBSCRIBE goes out in a SubscribeDNS");
            AssertSubscribe(batch!.Messages[0]);

            var first = batch.Messages[0].MessageId;

            await s.Push.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));

            await using var next = new DNSPushClient(s.DSO);

            var again = next.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);

            // Only now the CSMS answers: it has accepted the first SUBSCRIBE.
            batch.AnswerAll(NOERROR);

            var sent = new List<RawDsoMessage>();

            while (!sent.Any(message => message.PrimaryTlv?.Type == RawDsoType.Subscribe))
            {

                batch = await s.Carrier.Next();

                Assert.That(batch, Is.Not.Null, "the second SUBSCRIBE goes out");

                sent.AddRange(batch!.Messages);
                batch.AnswerAll(NOERROR);

            }

            Assert.That(sent.Select(message => message.PrimaryTlv?.Type), Is.EqualTo(new UInt16?[] { RawDsoType.Unsubscribe, RawDsoType.Subscribe }),
                        "a client MUST NOT send a SUBSCRIBE message that duplicates the name, type and class of an existing active subscription (§6.2.1): the UNSUBSCRIBE comes first");

            Assert.Multiple(() => {
                Assert.That(sent[0].MessageId,        Is.Zero, "an UNSUBSCRIBE is unidirectional: its MESSAGE ID MUST be zero (§6.4.1)");
                Assert.That(sent[0].PrimaryTlv!.Data, Is.EqualTo(new[] { (Byte) (first >> 8), (Byte) first }),
                            "it names the SUBSCRIBE that was given up on (§6.4.1)");
            });

            var subscription = await again.WaitAsync(Step);

            Assert.That(await s.DSO.ReceiveAsync([Push(Change(Name, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.7")))]), Is.True);
            Assert.That(await Eventually(() => Addresses(subscription).SequenceEqual(new[] { "192.0.2.7" })), Is.True,
                        "the second subscription is active and is pushed to");

            // Nobody is there to answer the UNSUBSCRIBE of the end.
            s.DSO.Disconnected();

        }

        #endregion

        #region A_Push_After_The_Push_Client_Is_Gone_Is_Ignored

        /// <summary>
        /// RFC 8765 §6: "a client MUST be prepared to receive (and silently ignore) Push
        /// Notifications for subscriptions it has previously removed" - also in the time between
        /// two push clients. The CSMS would be told of a fatal error with a Retry Delay otherwise.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("RFC", "8765 §6")]
        public async Task A_Push_After_The_Push_Client_Is_Gone_Is_Ignored()
        {

            await using var s = NewStation();

            await Subscribed(s);

            var leaving = s.Push.DisposeAsync().AsTask();
            var batch   = await s.Carrier.Next();

            Assert.That(batch, Is.Not.Null, "the UNSUBSCRIBE goes out in a SubscribeDNS");
            Assert.That(batch!.Messages[0].PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Unsubscribe));

            batch.AnswerAll();
            await leaving.WaitAsync(TimeSpan.FromSeconds(10));

            Assert.That(await s.DSO.ReceiveAsync([Push(Change(Name, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.9")))]), Is.True,
                        "a client MUST be prepared to receive (and silently ignore) Push Notifications for subscriptions it has previously removed (§6)");

            Assert.That(await s.Carrier.Next(Silence), Is.Null, "silently: the CSMS is told nothing");

            // The control: the session goes on, and the next push client subscribes on it.
            await using var next = new DNSPushClient(s.DSO);

            var subscribing = next.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);

            batch = await s.Carrier.Next();

            Assert.That(batch, Is.Not.Null, "the next push client's SUBSCRIBE goes out");
            AssertSubscribe(batch!.Messages[0]);

            batch.AnswerAll(NOERROR);

            var subscription = await subscribing.WaitAsync(Step);

            Assert.That(await s.DSO.ReceiveAsync([Push(Change(Name, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.8")))]), Is.True);
            Assert.That(await Eventually(() => Addresses(subscription).SequenceEqual(new[] { "192.0.2.8" })), Is.True,
                        "it is pushed to, and the PUSH before it left nothing behind");

            // Nobody is there to answer the UNSUBSCRIBE of the end.
            s.DSO.Disconnected();

        }

        #endregion

        #region A_Carrier_That_Knows_No_SubscribeDNS_Is_A_Server_Without_DSO

        /// <summary>
        /// T5 of the white paper: a far end that answers SubscribeDNS with UnknownVendorId or
        /// UnknownMessageId "is a name server that knows no DNS Push". The client treats it as RFC
        /// 8490 §5.1.1 treats a server that answers NOTIMP - it "MUST NOT issue further DSO
        /// messages on that connection" -: the subscription is not active, its SUBSCRIBE counts as
        /// answered DSOTYPENI, as a server that knows no DNS Push answers it (RFC 8765 §6.2.2),
        /// and the carrier is not asked again, although the client's backoff of one second passes
        /// three times over.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §5.1.1")]
        public async Task A_Carrier_That_Knows_No_SubscribeDNS_Is_A_Server_Without_DSO()
        {

            await using var s = NewStation();

            s.Carrier.KnowsNoSubscribeDNS = true;

            var subscription = await s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A).WaitAsync(Step);

            Assert.That(subscription.State,        Is.EqualTo(DNSPushSubscriptionStates.Waiting), "not subscribed: there is nobody to subscribe at");
            Assert.That(subscription.ResponseCode, Is.EqualTo(DNSResponseCodes.DSOTypeNotImplemented),
                        "the SUBSCRIBE is answered as by a server that knows no DNS Push: DSOTYPENI, not a batch that failed");
            Assert.That(s.Carrier.Calls,           Is.EqualTo(1));

            await Task.Delay(Step);

            Assert.That(s.Carrier.Calls, Is.EqualTo(1), "no further DSO message on that connection");

        }

        #endregion

        #region A_Retry_Delay_Through_The_Carrier_Ends_The_Session_And_Is_Waited_Out

        /// <summary>
        /// RFC 8490 §6.6.1: "Upon receipt of a DSO Retry Delay message from the server, the client
        /// MUST make note of the reconnect delay for this server"; §7.2.1: the server instructs it
        /// "not to reconnect for the indicated time interval". The white paper (§4.3, as built)
        /// carries the Retry Delay in a PushDNS. Told to stay away for three seconds, the client
        /// sends nothing before they are over, and subscribes again after them.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §6.6.1, §7.2.1")]
        public async Task A_Retry_Delay_Through_The_Carrier_Ends_The_Session_And_Is_Waited_Out()
        {

            await using var s = NewStation();

            s.Push.InitialBackoff = TimeSpan.FromMilliseconds(200);

            var (subscription, first) = await Subscribed(s);

            Assert.That(await s.DSO.ReceiveAsync([RawDsoMessage.Unidirectional(RawDsoTlv.RetryDelay(3_000))]), Is.True,
                        "a Retry Delay is no error");

            var told = DateTime.UtcNow;

            Assert.That(await Eventually(() => subscription.State != DNSPushSubscriptionStates.Subscribed), Is.True,
                        "the session is over, and the subscription with it");

            var again = await s.Carrier.Next(TimeSpan.FromSeconds(10));
            var after = DateTime.UtcNow - told;

            Assert.That(again, Is.Not.Null, "after the Retry Delay, the client subscribes again");

            Assert.Multiple(() => {
                Assert.That(after, Is.GreaterThanOrEqualTo(TimeSpan.FromSeconds(2.9)),
                            $"not before the three seconds the server asked for: {after.TotalSeconds:F1} s");
                Assert.That(again!.Messages.Select(message => message.PrimaryTlv?.Type), Has.All.EqualTo(RawDsoType.Subscribe),
                            "nothing but the SUBSCRIBE again: the server ended its subscriptions itself, and is told no UNSUBSCRIBE");
            });

            AssertSubscribe(again!.Messages[0]);
            again.AnswerAll(NOERROR);

            Assert.That(await Eventually(() => subscription.State == DNSPushSubscriptionStates.Subscribed), Is.True);

        }

        #endregion

        #region A_Push_With_A_Message_Id_Ends_The_Session_And_The_Server_Is_Told

        /// <summary>
        /// RFC 8765 §6.3.1: a PUSH's "MESSAGE ID field MUST be zero"; one that is not is a fatal
        /// error, after which a client over TCP aborts its connection. The carrier stays: the
        /// carried session ends, the handing-in is refused, and the server, which knows nothing of
        /// that end, is told by an UNSUBSCRIBE that the subscription is over.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.3.1, §6.4.1")]
        public async Task A_Push_With_A_Message_Id_Ends_The_Session_And_The_Server_Is_Told()
        {

            await using var s = NewStation();

            s.Push.InitialBackoff = TimeSpan.FromMinutes(5);

            var (subscription, subscribe) = await Subscribed(s);

            var taken = await s.DSO.ReceiveAsync([RawDsoMessage.Request(0x2222, new RawDsoTlv(RawDsoType.Push, Change(Name, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1"))))]);

            Assert.That(taken, Is.False, "a PUSH with a MESSAGE ID is a fatal error, and not taken");

            Assert.That(await Eventually(() => subscription.State != DNSPushSubscriptionStates.Subscribed), Is.True,
                        "the session is over, and the subscription with it");

            var batch = await s.Carrier.Next();

            Assert.That(batch, Is.Not.Null, "the server is told");

            var unsubscribe = batch!.Messages.FirstOrDefault(message => message.PrimaryTlv?.Type == RawDsoType.Unsubscribe);

            Assert.That(unsubscribe, Is.Not.Null, $"an UNSUBSCRIBE among {String.Join(", ", batch.Messages)}");
            Assert.That(unsubscribe!.PrimaryTlv!.Data, Is.EqualTo(new[] { (Byte) (subscribe.MessageId >> 8), (Byte) subscribe.MessageId }),
                        "for the subscription that ended");

            batch.Reply.TrySetResult([]);

            Assert.That(Addresses(subscription), Is.Empty, "the PUSH that was not taken added nothing");

        }

        #endregion

        #region An_Unrecognized_Primary_TLV_Pushed_Through_The_Carrier_Ends_The_Session_And_The_Server_Is_Told

        /// <summary>
        /// RFC 8490 §5.4.5: "If a DSO unidirectional message is received containing both an
        /// unrecognized Primary TLV and a zero MESSAGE ID [...] then this is a fatal error". Handed
        /// in through the carrier, which cannot be aborted, it ends the carried session as a PUSH
        /// with a MESSAGE ID does: the handing-in is refused, and the server is told by an
        /// UNSUBSCRIBE - for the subscription it accepted alone, not for the one it refused, which
        /// it never held.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §5.4.5")]
        public async Task An_Unrecognized_Primary_TLV_Pushed_Through_The_Carrier_Ends_The_Session_And_The_Server_Is_Told()
        {

            await using var s = NewStation();

            s.Push.InitialBackoff = TimeSpan.FromMinutes(5);

            var (subscription, subscribe) = await Subscribed(s);

            // A second subscription, which the server refuses.
            var refusing  = s.Push.SubscribeAsync(DNSServiceName.Parse(Other), DNSResourceRecordTypes.A);
            var refused   = await s.Carrier.Next();

            Assert.That(refused, Is.Not.Null, "the second SUBSCRIBE goes out");

            AssertSubscribe(refused!.Messages[0], Other);
            refused.AnswerAll(REFUSED);

            Assert.That((await refusing.WaitAsync(Step)).State, Is.Not.EqualTo(DNSPushSubscriptionStates.Subscribed), "refused");

            var taken = await s.DSO.ReceiveAsync([RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Experimental, [ 0x00 ]))]);

            Assert.That(taken, Is.False, "an unrecognized Primary TLV in a unidirectional message is a fatal error, and not taken");

            Assert.That(await Eventually(() => subscription.State != DNSPushSubscriptionStates.Subscribed), Is.True,
                        "the session is over, and the subscription with it");

            var batch = await s.Carrier.Next();

            Assert.That(batch, Is.Not.Null, "the server is told");

            var unsubscribes = batch!.Messages.Where(message => message.PrimaryTlv?.Type == RawDsoType.Unsubscribe).
                                               Select(message => message.PrimaryTlv!.Data).
                                               ToArray();

            Assert.That(unsubscribes, Is.EqualTo(new[] { new[] { (Byte) (subscribe.MessageId >> 8), (Byte) subscribe.MessageId } }),
                        $"one UNSUBSCRIBE, for the subscription the server accepted, not for the one it refused: {String.Join(", ", batch.Messages)}");

            batch.Reply.TrySetResult([]);

        }

        #endregion

        #region An_Unreadable_Message_Pushed_Through_The_Carrier_Ends_The_Session_And_The_Server_Is_Told

        /// <summary>
        /// RFC 8490 §5.3.1: situations "that should never happen when communicating with a
        /// compliant DSO implementation" are fatal errors. A PUSH whose TLV runs past the end of
        /// the message is one - DSO-LENGTH gives "the size in bytes of the DSO-DATA" (§5.4.4). The
        /// handing-in is refused, the server is told by an UNSUBSCRIBE, and nothing of the PUSH
        /// reaches the subscription.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §5.3.1, §5.4.4")]
        public async Task An_Unreadable_Message_Pushed_Through_The_Carrier_Ends_The_Session_And_The_Server_Is_Told()
        {

            await using var s = NewStation();

            s.Push.InitialBackoff = TimeSpan.FromMinutes(5);

            var (subscription, subscribe) = await Subscribed(s);

            var whole  = Push(Change(Name, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1")));
            var taken  = await s.DSO.ReceiveAsync([whole[..^1]]);

            Assert.That(taken, Is.False, "a message that cannot be read is a fatal error, and not taken");

            Assert.That(await Eventually(() => subscription.State != DNSPushSubscriptionStates.Subscribed), Is.True,
                        "the session is over, and the subscription with it");

            var batch = await s.Carrier.Next();

            Assert.That(batch, Is.Not.Null, "the server is told");
            Assert.That(batch!.Messages.Any(message => message.PrimaryTlv?.Type == RawDsoType.Unsubscribe &&
                                                       message.PrimaryTlv.Data.SequenceEqual(new[] { (Byte) (subscribe.MessageId >> 8), (Byte) subscribe.MessageId })),
                        Is.True, $"an UNSUBSCRIBE for the subscription among {String.Join(", ", batch.Messages)}");

            batch.Reply.TrySetResult([]);

            Assert.That(Addresses(subscription), Is.Empty, "the PUSH that could not be read added nothing");

        }

        #endregion

        #region The_Connections_End_Ends_The_Subscriptions_And_Its_Return_Subscribes_Again_At_Once

        /// <summary>
        /// White paper §4.3: "The OCPP connection is the DSO session [...] and its end ends every
        /// subscription". Its end is no reason to tell the server anything - there is nobody to
        /// tell -; its return, as built, is a reason to subscribe again at once: a SUBSCRIBE goes
        /// out within a second, although the client's backoff is five minutes.
        /// </summary>
        [Test]
        public async Task The_Connections_End_Ends_The_Subscriptions_And_Its_Return_Subscribes_Again_At_Once()
        {

            await using var s = NewStation();

            s.Push.InitialBackoff = TimeSpan.FromMinutes(5);

            var (subscription, _) = await Subscribed(s);

            s.DSO.Disconnected();

            Assert.That(await Eventually(() => subscription.State != DNSPushSubscriptionStates.Subscribed), Is.True,
                        "the connection's end ended the subscription");

            Assert.That(await s.Carrier.Next(Silence), Is.Null, "nothing goes out while the connection is gone");

            s.DSO.Connected();

            var again = await s.Carrier.Next(TimeSpan.FromSeconds(1));

            Assert.That(again, Is.Not.Null, "the connection is back: the subscription is made again at once, not after the backoff");

            AssertSubscribe(again!.Messages[0]);
            again.AnswerAll(NOERROR);

            Assert.That(await Eventually(() => subscription.State == DNSPushSubscriptionStates.Subscribed), Is.True);

        }

        #endregion

        #region Without_The_Connection_Nothing_Goes_Out_However_Often_The_Backoff_Passes

        /// <summary>
        /// White paper §4.3: the connection is the session, and its end ends every subscription.
        /// While it is gone the client has nobody to send to: with a backoff of 0.2 s, which passes
        /// several times over, no SUBSCRIBE goes out, the session is neither connected nor
        /// established, and a PushDNS handed in late, for the session that is gone, reaches no
        /// subscription. It is no fatal error either - there is no session left for it to end -,
        /// and is taken. The connection back, the SUBSCRIBE goes out at once: the backoff was not
        /// what held it back.
        /// </summary>
        [Test]
        public async Task Without_The_Connection_Nothing_Goes_Out_However_Often_The_Backoff_Passes()
        {

            await using var s = NewStation();

            s.Push.InitialBackoff = TimeSpan.FromMilliseconds(200);

            var (subscription, _) = await Subscribed(s);

            s.DSO.Disconnected();

            Assert.That(await Eventually(() => subscription.State != DNSPushSubscriptionStates.Subscribed), Is.True,
                        "the connection's end ended the subscription");

            Assert.Multiple(() => {
                Assert.That(s.DSO.IsConnected,    Is.False, "the connection is gone");
                Assert.That(s.DSO.IsEstablished,  Is.False, "and the session with it");
                Assert.That(s.DSO.Subscriptions,  Is.Zero,  "which holds no subscription any more");
            });

            Assert.That(await s.DSO.ReceiveAsync([Push(Change(Name, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.9")))]), Is.True,
                        "a PushDNS for a session that is gone is no fatal error: there is no session left to end for it");

            Assert.That(Addresses(subscription), Is.Empty, "and it reaches no subscription");

            var batch = await s.Carrier.Next(Silence);

            Assert.That(batch, Is.Null, $"the backoff of 0.2 s passed several times, and nothing went out without a connection, not {(batch is null ? "" : String.Join(", ", batch.Messages))}");

            // The positive control: what held the SUBSCRIBE back was the connection.
            s.DSO.Connected();

            var again = await s.Carrier.Next(TimeSpan.FromSeconds(1));

            Assert.That(again, Is.Not.Null, "the connection is back: the SUBSCRIBE goes out at once");

            AssertSubscribe(again!.Messages[0]);
            again.AnswerAll(NOERROR);

            Assert.That(await Eventually(() => subscription.State == DNSPushSubscriptionStates.Subscribed), Is.True);

        }

        #endregion

        #region A_Request_Queued_Behind_A_Batch_Does_Not_Go_Out_Once_The_Connection_Is_Gone

        /// <summary>
        /// White paper §4.3: one SubscribeDNS is outstanding at a time, and what is asked while it
        /// waits goes in the next one. When the connection ends in between, the session ends with
        /// it, and what waited for the next batch was asked of that session: the SUBSCRIBE does not
        /// go out once the outstanding batch is answered - late, by a far end that no longer holds
        /// the session -, and the subscription that asked for it does not wait for a batch that
        /// will never be sent. Neither subscription is active, the late NOERROR notwithstanding.
        /// The connection back, both are made again.
        /// </summary>
        [Test]
        public async Task A_Request_Queued_Behind_A_Batch_Does_Not_Go_Out_Once_The_Connection_Is_Gone()
        {

            await using var s = NewStation();

            s.Push.InitialBackoff = TimeSpan.FromMinutes(5);

            var first  = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
            var held   = await s.Carrier.Next();

            Assert.That(held, Is.Not.Null, "the first SUBSCRIBE goes out");
            AssertSubscribe(held!.Messages[0]);

            var second = s.Push.SubscribeAsync(DNSServiceName.Parse(Other), DNSResourceRecordTypes.A);

            Assert.That(await s.Carrier.Next(TimeSpan.FromMilliseconds(500)), Is.Null,
                        "the second SUBSCRIBE waits for the next batch, while the first is outstanding");

            s.DSO.Disconnected();

            DNSPushSubscription? queued = null;

            Assert.That(async () => queued = await second.WaitAsync(Step), Throws.Nothing,
                        "the subscription whose SUBSCRIBE waited does not wait for a batch that will never go out");
            Assert.That(queued!.State, Is.Not.EqualTo(DNSPushSubscriptionStates.Subscribed));

            // The far end answers the outstanding batch, after the session is gone.
            held.AnswerAll(NOERROR);

            var batch = await s.Carrier.Next(Silence);

            Assert.That(batch, Is.Null, $"the queued SUBSCRIBE was asked of the session that ended, and does not go out, not {(batch is null ? "" : String.Join(", ", batch.Messages))}");

            var subscription = await first.WaitAsync(Step);

            Assert.Multiple(() => {
                Assert.That(subscription.State,  Is.Not.EqualTo(DNSPushSubscriptionStates.Subscribed), "a NOERROR for a session that is gone makes no subscription active");
                Assert.That(s.DSO.Subscriptions, Is.Zero);
            });

            // The positive control: the connection back, both SUBSCRIBEs go out.
            s.DSO.Connected();

            var names = new List<String>();

            while (names.Count < 2 && await s.Carrier.Next() is Batch again)
            {
                foreach (var subscribe in again.Messages)
                {
                    var offset = 0;
                    names.Add(RawDnsReader.ReadName(subscribe.PrimaryTlv!.Data, ref offset).Canonical);
                }
                again.AnswerAll(NOERROR);
            }

            Assert.That(names.Order(), Is.EqualTo(new[] { Name.TrimEnd('.'), Other.TrimEnd('.') }.Order()),
                        "the connection back, both subscriptions are made again");

        }

        #endregion

        #region Records_Age_Out_By_Their_TTL_Once_The_Connection_Is_Gone

        /// <summary>
        /// RFC 8765 §6.3.1: "Once a subscription is canceled (individually, or as a result of the
        /// DSO session being closed), record aging for records covered by the subscription resumes
        /// and records are removed from the local cache when their TTL reaches zero." T8 of the
        /// white paper: the records "live for their TTL from the end of the session". The session
        /// ends with its connection: a record of two seconds is gone two seconds later, one of five
        /// minutes stays.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.3.1")]
        public async Task Records_Age_Out_By_Their_TTL_Once_The_Connection_Is_Gone()
        {

            await using var s = NewStation();

            s.Push.InitialBackoff = TimeSpan.FromMinutes(5);

            var (subscription, _) = await Subscribed(s);

            Assert.That(await s.DSO.ReceiveAsync([Push(Change(Name, RawDnsType.A, RawDnsClass.IN,   2, IPv4("192.0.2.1")),
                                                       Change(Name, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.2")))]),
                        Is.True);

            Assert.That(await Eventually(() => Addresses(subscription).Length == 2), Is.True);

            // Pushed records do not age while the subscription is active (§6.3.1).
            await Task.Delay(TimeSpan.FromSeconds(2.5));

            Assert.That(Addresses(subscription), Has.Length.EqualTo(2), "while subscribed, the TTL is not decremented (§6.3.1)");

            s.DSO.Disconnected();
            var ended = DateTime.UtcNow;

            Assert.That(await Eventually(() => !Addresses(subscription).Contains("192.0.2.1"), TimeSpan.FromSeconds(4)), Is.True,
                        $"{(DateTime.UtcNow - ended).TotalSeconds:F1} s after the end of the session the client still has {String.Join(", ", Addresses(subscription))}");

            Assert.Multiple(() => {
                Assert.That(DateTime.UtcNow - ended,  Is.GreaterThanOrEqualTo(TimeSpan.FromSeconds(1.8)), "not before its TTL, counted from the end of the session");
                Assert.That(Addresses(subscription),  Is.EqualTo(new[] { "192.0.2.2" }), "the record with the longer TTL stays");
            });

        }

        #endregion

        #region A_Quiet_Carried_Session_Sends_No_Keepalive

        /// <summary>
        /// White paper §4.3: "There is no Keepalive TLV: the WebSocket's pings and OCPP's
        /// heartbeats keep the connection". Over a carried session the client sends no Keepalive,
        /// although seventeen seconds pass without a word - longer than the fifteen seconds after
        /// which RFC 8490 §6.2 has a quiet session over TCP end -, and the subscription stays.
        /// </summary>
        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.2, §7.1")]
        public async Task A_Quiet_Carried_Session_Sends_No_Keepalive()
        {

            await using var s = NewStation();

            var (subscription, _) = await Subscribed(s);

            var batch = await s.Carrier.Next(TimeSpan.FromSeconds(17));

            Assert.That(batch, Is.Null, $"nothing goes out over a quiet carried session, not {(batch is null ? "" : String.Join(", ", batch.Messages))}");
            Assert.That(subscription.State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed));

        }

        #endregion

    }

}
