using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Server.Tests
{

    /// <summary>
    /// DNS Push Notifications (RFC 8765) on Hermod's server, over TLS as §5
    /// requires: SUBSCRIBE, PUSH and UNSUBSCRIBE built and read by the suite,
    /// and the zone changed under a subscription to see what is pushed. A PUSH
    /// is judged by what it does to a client's copy of the answer set, so that
    /// a removal may come one record at a time or as a collective one.
    /// </summary>
    [TestFixture]
    [Property("RFC", "8765")]
    public class DnsPushServerTests
    {

        private static readonly TimeSpan Answer   = TimeSpan.FromSeconds(3);
        private static readonly TimeSpan Silence  = TimeSpan.FromMilliseconds(1500);

        private const Byte NOERROR  = 0;
        private const Byte NOTAUTH  = 9;

        private const UInt16 TypeANY = 255;

        private static readonly String Multi = ZoneFixtures.MultiName;
        private static readonly String AName = ZoneFixtures.AName;


        #region Helpers

        private sealed record PushServer(HermodServerFixture Fixture, InMemoryDNSZone Zone) : IAsyncDisposable
        {
            public ValueTask DisposeAsync()
                => Fixture.DisposeAsync();
        }

        private static async Task<PushServer> Start(Boolean   PushOverTcp        = false,
                                                    TimeSpan? InactivityTimeout  = null,
                                                    TimeSpan? KeepaliveInterval  = null,
                                                    Int32?    MaxQueuedChanges   = null)
        {

            var zone    = ZoneFixtures.CreateStandardZone();

            var fixture = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions {
                                                                   EnableTls                = true,
                                                                   Zone                     = zone,
                                                                   DNSPushOverTCP           = PushOverTcp,
                                                                   DSOInactivityTimeout     = InactivityTimeout,
                                                                   DSOKeepaliveInterval     = KeepaliveInterval,
                                                                   DNSPushMaxQueuedChanges  = MaxQueuedChanges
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
        /// Send a SUBSCRIBE and read its response: the first message back.
        /// </summary>
        private static async Task<RawDsoMessage> Subscribe(RawStreamConnection  Connection,
                                                           UInt16               MessageId,
                                                           String               Name,
                                                           UInt16               Type,
                                                           UInt16               Class = RawDnsClass.IN)
        {

            Assert.That(await Connection.SendAsync(RawDsoMessage.Request(MessageId, RawDsoTlv.Subscribe(Name, Type, Class))), Is.True);

            var response = await Next(Connection, Answer);

            Assert.That(response, Is.Not.Null, $"the SUBSCRIBE of {Name} is answered");

            return response!;

        }

        /// <summary>
        /// The next PUSH, checked as §6.3.1 lays it out, or null if none came.
        /// </summary>
        private static async Task<IReadOnlyList<RawPushChange>?> NextPush(RawStreamConnection  Connection,
                                                                          TimeSpan?            Timeout = null)
        {

            var push = await Next(Connection, Timeout ?? Answer);

            if (push is null)
                return null;

            Assert.Multiple(() => {
                Assert.That(push.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Push), $"a PUSH, not {push}");
                Assert.That(push.MessageId,        Is.Zero,  "a PUSH is unidirectional: its MESSAGE ID MUST be zero (§6.3.1)");
                Assert.That(push.QR,               Is.False);
                Assert.That(new[] { push.QdCount, push.AnCount, push.NsCount, push.ArCount }, Is.All.Zero,
                            "the four count fields must be zero (§6.3.1)");
            });

            Assert.That(push.Wire.Length, Is.LessThanOrEqualTo(16_382),
                        "servers MUST NOT generate PUSH messages larger than 16,382 bytes (§6.3.1)");

            var changes = push.PushChanges();

            Assert.That(changes, Is.Not.Empty, "a PUSH Message MUST contain at least one change notification (§6.3.1)");

            foreach (var change in changes)
            {
                if (change.Ttl == RawPushChange.RemoveCollective)
                    Assert.That(change.RData, Is.Empty, "for collective remove notifications, RDLEN MUST be zero (§6.3.1)");
                else
                    Assert.That(change.Type == TypeANY || change.Class == RawDnsClass.ANY, Is.False,
                                $"type and class MUST NOT be 255 in an add or a single remove (§6.3.1): {change}");
            }

            return changes;

        }

        /// <summary>
        /// A client's copy of the answer set, as type and RDATA, with the changes
        /// of a PUSH applied the way §6.3.1 says they are.
        /// </summary>
        private sealed class AnswerSet
        {

            private readonly HashSet<(UInt16 Type, String RData)> records = [];

            public IReadOnlyCollection<(UInt16 Type, String RData)> Records
                => records;

            public void Apply(IEnumerable<RawPushChange> Changes, String Name)
            {
                foreach (var change in Changes)
                {

                    Assert.That(change.Name.Canonical, Is.EqualTo(Name.TrimEnd('.').ToLowerInvariant()),
                                $"a change for the subscribed name only: {change}");

                    Assert.That(change.Class, Is.EqualTo(RawDnsClass.IN).Or.EqualTo(RawDnsClass.ANY));

                    if (change.IsAdd)
                        records.Add((change.Type, Convert.ToHexString(change.RData)));

                    else if (change.Ttl == RawPushChange.RemoveOne)
                        records.Remove((change.Type, Convert.ToHexString(change.RData)));

                    else if (change.Ttl == RawPushChange.RemoveCollective)
                        records.RemoveWhere(record => change.Class == RawDnsClass.ANY ||
                                                      change.Type  == TypeANY         ||
                                                      record.Type  == change.Type);

                    else
                        Assert.Fail($"a TTL between 2^31 and 0xFFFFFFFD is neither an add nor a remove (§6.3.1): {change}");

                }
            }

        }

        private static String A(String Address)
            => Convert.ToHexString(System.Net.IPAddress.Parse(Address).GetAddressBytes());

        /// <summary>
        /// A name for the TXT records of the PUSH size tests.
        /// </summary>
        private const String Large = "large.conformance.test.";

        /// <summary>
        /// A TXT record at <see cref="Large"/> whose change notification, alone in
        /// a PUSH, makes a message of exactly the given length: twelve octets of
        /// DSO header and four of TLV header, the owner name uncompressed, ten of
        /// type, class, TTL and RDLEN, and the RDATA, as character-strings of at
        /// most 255 octets each (RFC 1035 §3.3.14).
        /// </summary>
        private static TXT TxtForPushOf(Int32 MessageLength, Char Fill)
        {

            var rdata   = MessageLength - 16 - RawDnsWriter.NameBytes(Large).Length - 10;
            var strings = new List<String>();

            while (rdata > 0)
            {
                var length = Math.Min(255, rdata - 1);
                strings.Add(new String(Fill, length));
                rdata -= length + 1;
            }

            return new TXT(DomainName.Parse(Large), DNSQueryClasses.IN, ZoneFixtures.DefaultTtl, strings.ToArray());

        }

        private static A ARecord(String Name, String Address)
            => new (DomainName.Parse(Name), DNSQueryClasses.IN, ZoneFixtures.DefaultTtl, IPv4Address.Parse(Address));

        /// <summary>
        /// A session with a subscription to every A record of <see cref="Multi"/>,
        /// and the answer set its initial PUSH holds.
        /// </summary>
        private static async Task<(RawStreamConnection Connection, AnswerSet Set)> SubscribedToMulti(PushServer Server)
        {

            var connection = await ConnectTls(Server);
            var response   = await Subscribe(connection, 0x4001, Multi, RawDnsType.A);

            Assert.That(response.RCode, Is.EqualTo(NOERROR));

            var set     = new AnswerSet();
            var initial = await NextPush(connection);

            Assert.That(initial, Is.Not.Null, "an initial PUSH, the answer set being non-empty (§6.3)");

            set.Apply(initial!, Multi);

            return (connection, set);

        }

        private static async Task AssertForciblyAborted(RawStreamConnection Connection, String Because)
        {

            var (end, before) = await Connection.ReceiveEndAsync(TimeSpan.FromSeconds(5));

            Assert.Multiple(() => {
                Assert.That(before,      Is.Empty, $"{Because}: nothing is answered");
                Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Reset),
                            $"{Because}: the connection is forcibly aborted, a TCP RST (RFC 8490 §5.3) — this was {end}");
            });

        }

        /// <summary>
        /// The session goes on: a Keepalive request is answered.
        /// </summary>
        private static async Task AssertSessionGoesOn(RawStreamConnection Connection, String Because)
        {

            Assert.That(await Connection.SendAsync(RawDsoMessage.Request(0x4E4E, RawDsoTlv.Keepalive(15_000, 15_000))), Is.True, Because);

            var answer = await Next(Connection, Answer);

            Assert.That(answer,           Is.Not.Null, $"{Because}: the session still answers");
            Assert.That(answer!.MessageId, Is.EqualTo(0x4E4E), $"{Because}: the next message is the Keepalive response, not {answer}");

        }

        #endregion


        #region SUBSCRIBE

        [Test]
        [Property("RFC", "8765 §6.2.1, §6.2.2, §6.3, §6.3.1")]
        public async Task A_Subscribe_Is_Answered_And_Followed_By_The_Records_There_Are()
        {

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            var response = await Subscribe(connection, 0x4001, Multi, RawDnsType.A);

            Assert.Multiple(() => {

                Assert.That(response.QR,        Is.True);
                Assert.That(response.Opcode,    Is.EqualTo(RawDsoMessage.DSOOpcode));
                Assert.That(response.MessageId, Is.EqualTo(0x4001), "in the SUBSCRIBE response, the server MUST echo back the MESSAGE ID value unchanged (§6.2.1)");
                Assert.That(response.RCode,     Is.EqualTo(NOERROR));

                Assert.That(new[] { response.QdCount, response.AnCount, response.NsCount, response.ArCount }, Is.All.Zero,
                            "the four count fields must be zero (§6.2.2)");

                Assert.That(response.Tlvs.Select(tlv => tlv.Type), Has.No.Member(RawDsoType.Subscribe),
                            "a SUBSCRIBE response message MUST NOT include a SUBSCRIBE TLV (§6.2.2)");

            });

            var initial = await NextPush(connection);

            Assert.That(initial, Is.Not.Null,
                        "the answer set was non-empty: an initial PUSH message will be sent immediately following the SUBSCRIBE Response (§6.3)");

            var set = new AnswerSet();
            set.Apply(initial!, Multi);

            Assert.That(set.Records, Is.EquivalentTo(ZoneFixtures.MultiAddresses.Select(address => (RawDnsType.A, A(address)))),
                        "the PUSH adds the three A records the name has");

        }


        [Test]
        [Property("RFC", "8765 §6.3, §6.3.1")]
        public async Task A_Record_Added_Later_Is_Pushed()
        {

            await using var server = await Start();

            var (connection, set) = await SubscribedToMulti(server);

            await using var _ = connection;

            server.Zone.Add(ARecord(Multi, "192.0.2.13"));

            var changes = await NextPush(connection);

            Assert.That(changes, Is.Not.Null, "a change to the answer set is communicated in a subsequent PUSH message (§6.3)");

            set.Apply(changes!, Multi);

            Assert.That(set.Records, Is.EquivalentTo(ZoneFixtures.MultiAddresses.Append("192.0.2.13").Select(address => (RawDnsType.A, A(address)))));

        }


        [Test]
        [Property("RFC", "8765 §6.3, §6.3.1")]
        public async Task Records_Removed_Later_Are_Pushed_As_Removals()
        {

            await using var server = await Start();

            var (connection, set) = await SubscribedToMulti(server);

            await using var _ = connection;

            server.Zone.Remove(DNSServiceName.Parse(Multi), DNSResourceRecordTypes.A);

            var changes = await NextPush(connection);

            Assert.That(changes, Is.Not.Null, "the removal is pushed (§6.3)");

            set.Apply(changes!, Multi);

            Assert.That(set.Records, Is.Empty, "and leaves the client's copy of the answer set empty");

        }


        [Test]
        [Property("RFC", "8765 §6.2.1, §6.3")]
        public async Task A_Name_Without_Records_Is_Subscribed_And_Pushed_When_It_Gets_One()
        {

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            const String Later = "later.conformance.test.";

            var response = await Subscribe(connection, 0x4002, Later, RawDnsType.A);

            Assert.That(response.RCode, Is.EqualTo(NOERROR),
                        "the server MUST NOT return NXDOMAIN, and MUST accept the request (§6.2.1)");

            Assert.That((await connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        "no initial PUSH for an empty answer set (§6.3)");

            server.Zone.Add(ARecord(Later, "192.0.2.77"));

            var changes = await NextPush(connection);

            Assert.That(changes, Is.Not.Null, "the server MUST send Push Notifications if and when matching records are found in the future (§6.2.1)");

            var set = new AnswerSet();
            set.Apply(changes!, Later);

            Assert.That(set.Records, Is.EquivalentTo(new[] { (RawDnsType.A, A("192.0.2.77")) }));

        }


        [Test]
        [Property("RFC", "8765 §6.2.1")]
        public async Task A_Subscription_Of_Type_ANY_Gets_Every_Change()
        {

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            var response = await Subscribe(connection, 0x4003, AName, TypeANY);

            Assert.That(response.RCode, Is.EqualTo(NOERROR));

            var set     = new AnswerSet();
            var initial = await NextPush(connection);

            Assert.That(initial, Is.Not.Null);
            set.Apply(initial!, AName);

            server.Zone.Add(new TXT(DomainName.Parse(AName), DNSQueryClasses.IN, ZoneFixtures.DefaultTtl, "pushed"));

            var changes = await NextPush(connection);

            Assert.That(changes, Is.Not.Null,
                        "the server MUST send Push Notification Updates for ALL record changes that match the subscription (§6.2.1)");

            set.Apply(changes!, AName);

            Assert.That(set.Records.Select(record => record.Type), Is.EquivalentTo(new[] { RawDnsType.A, RawDnsType.TXT }),
                        "the A record the name had, and the TXT record it got");

        }


        [Test]
        [Property("RFC", "8765 §6.2.2")]
        public async Task A_Name_Outside_The_Zone_Is_NOTAUTH()
        {

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            var response = await Subscribe(connection, 0x4004, "elsewhere.example.", RawDnsType.A);

            Assert.That(response.RCode, Is.EqualTo(NOTAUTH), "NOTAUTH: the server is not authoritative for the requested name (§6.2.2)");

        }


        [Test]
        [Property("RFC", "8765 §6.2.1; 1035 §2.3.4")]
        public async Task A_Name_With_A_Label_Of_63_Octets_Is_Subscribed()
        {

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            // "labels 63 octets or less" (RFC 1035 §2.3.4): the longest label there
            // is, under the zone, and nothing there yet - which is "not an error"
            // either (§6.2.1).
            var name     = new String('l', 63) + "." + ZoneFixtures.Origin;
            var response = await Subscribe(connection, 0x4063, name, RawDnsType.A);

            Assert.That(response.RCode, Is.EqualTo(NOERROR),
                        "a label of 63 octets is a label, and a name in the zone without records is subscribed (§6.2.1)");

        }


        // "The DSO-DATA for a SUBSCRIBE request MUST contain exactly one NAME,
        // TYPE, and CLASS" (§6.2.1). One that does not is "a malformed request",
        // which is what FORMERR says (§6.2.2): an error the server answers, not a
        // fatal one, so the session goes on.
        [TestCase("an octet after the class")]
        [TestCase("a label and nothing after it")]
        [TestCase("a name of 256 octets")]
        [Property("RFC", "8765 §6.2.1, §6.2.2; 1035 §2.3.4")]
        public async Task A_Subscribe_That_Cannot_Be_Read_Is_FORMERR(String What)
        {

            const Byte FORMERR = 1;

            Byte[] data = What switch {

                "an octet after the class"      => [.. RawDnsWriter.NameBytes(Multi), 0x00, 0x01, 0x00, 0x01, 0x00],

                // Four octets, as many as a type and a class: a length octet and
                // its label, with no root label to end the name.
                "a label and nothing after it"  => [0x03, (Byte) 'a', (Byte) 'b', (Byte) 'c'],

                // Three labels of 63 octets and one of 62 are 255 octets with their
                // length octets, and the root label makes 256: "255 octets or less"
                // is the limit of a name (RFC 1035 §2.3.4).
                _                               => [.. Label(63), .. Label(63), .. Label(63), .. Label(62), 0x00, 0x00, 0x01, 0x00, 0x01]

            };

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            Assert.That(await connection.SendAsync(RawDsoMessage.Request(0x4F4F, new RawDsoTlv(RawDsoType.Subscribe, data))), Is.True);

            var response = await Next(connection, Answer);

            Assert.That(response, Is.Not.Null, $"a SUBSCRIBE with {What} is answered");

            Assert.Multiple(() => {
                Assert.That(response!.MessageId, Is.EqualTo(0x4F4F), "the MESSAGE ID of the SUBSCRIBE (§6.2.2)");
                Assert.That(response.RCode,      Is.EqualTo(FORMERR), $"FORMERR: a SUBSCRIBE with {What} is a malformed request (§6.2.2)");
            });

            await AssertSessionGoesOn(connection, $"after a FORMERR for a SUBSCRIBE with {What}");

            static Byte[] Label(Int32 Length)
                => [(Byte) Length, .. Enumerable.Repeat((Byte) 'l', Length)];

        }


        [Test]
        [Property("RFC", "8765 §6.2.2; 2181 §11")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Subscribe_For_A_Label_That_Is_Not_UTF8_Is_Accepted()
        {

            // RFC 2181 §11: "any binary string whatever can be used as the label of
            // any resource record." A subscription may be for a name that has no
            // records yet, and this is one.
            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            Byte[] data = [0x01, 0xFF, .. RawDnsWriter.NameBytes(ZoneFixtures.Origin), 0x00, 0x01, 0x00, 0x01];

            Assert.That(await connection.SendAsync(RawDsoMessage.Request(0x4F50, new RawDsoTlv(RawDsoType.Subscribe, data))), Is.True);

            var response = await Next(connection, Answer);

            Assert.That(response,        Is.Not.Null, "the SUBSCRIBE is answered");
            Assert.That(response!.RCode, Is.EqualTo(NOERROR));

        }


        [Test]
        [Property("RFC", "8765 §2, §6.3.1")]
        public async Task A_CNAME_Belongs_To_A_Subscription_Of_Any_Type()
        {

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            // "a record of type CNAME in a zone matches any DNS TYPE in a query or
            // subscription" (§2), and for a subscription that is not of type ANY a
            // client accepts a record whose type "must either be CNAME or match"
            // (§6.3.1).
            var response = await Subscribe(connection, 0x4C4E, ZoneFixtures.CNameAlias, RawDnsType.A);

            Assert.That(response.RCode, Is.EqualTo(NOERROR));

            var initial = await NextPush(connection);

            Assert.That(initial, Is.Not.Null, "the alias has a record its subscription of type A matches: the CNAME");

            Assert.That(initial!.Select(change => change.Type), Is.EquivalentTo(new[] { RawDnsType.CNAME }),
                        "the CNAME of the name, and nothing else");

        }


        [Test]
        [Property("RFC", "8765 §6.2.1, §6.3.1")]
        public async Task A_Subscription_Of_Class_ANY_Gets_The_Records_Of_The_Name()
        {

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            // §6.2.1 tells a specific subscription from one where "TYPE nor CLASS
            // are ANY (255)", and §6.3.1 matches the class of a record only "if
            // the CLASS in the SUBSCRIBE request was not ANY".
            var response = await Subscribe(connection, 0x4A4A, Multi, RawDnsType.A, RawDnsClass.ANY);

            Assert.That(response.RCode, Is.EqualTo(NOERROR), "a SUBSCRIBE of class ANY for a name in the zone");

            var initial = await NextPush(connection);

            Assert.That(initial, Is.Not.Null, "and the records there are follow it");

            var set = new AnswerSet();

            set.Apply(initial!, Multi);

            Assert.That(set.Records, Is.EquivalentTo(ZoneFixtures.MultiAddresses.Select(address => (RawDnsType.A, A(address)))),
                        "every A record of the name, in class IN, which ANY includes");

        }


        [Test]
        [Property("RFC", "8765 §6.2.2; 4035 §2.6")]
        public async Task A_DS_At_A_Delegation_Is_The_Parents_To_Subscribe_To()
        {

            const String child = "child.conformance.test.";

            await using var server = await Start();

            server.Zone.Add(new NS(DomainName.Parse(child), DNSQueryClasses.IN, ZoneFixtures.DefaultTtl, DomainName.Parse("ns1.child.conformance.test.")));

            await using var connection = await ConnectTls(server);

            // The control: at the cut and below it, the child is authoritative and
            // this server is not.
            Assert.That((await Subscribe(connection, 0x4D01, child, RawDnsType.A)).RCode, Is.EqualTo(NOTAUTH),
                        "NOTAUTH: the server is not authoritative for an A record at a delegation (§6.2.2)");

            // DS "RRsets are authoritative for the parent when they appear at the
            // parent side of a zone cut" (RFC 4035 §2.6).
            Assert.That((await Subscribe(connection, 0x4D02, child, RawDnsType.DS)).RCode, Is.EqualTo(NOERROR),
                        "the DS RRset at the cut is this server's, and may be subscribed to though there is none yet (§6.2.1)");

        }


        [Test]
        [Property("RFC", "8765 §5, §7")]
        public async Task No_Subscription_Over_Plain_TCP()
        {

            await using var server = await Start();
            await using var plain  = await RawStreamConnection.ConnectAsync(server.Fixture.TcpPort);

            var refused = await Subscribe(plain, 0x4005, Multi, RawDnsType.A);

            Assert.Multiple(async () => {

                Assert.That(refused.RCode, Is.Not.EqualTo(NOERROR),
                            "TLS is REQUIRED for every connection between a client subscriber and server (§5)");

                Assert.That((await plain.ReceiveAsync(Silence)).Outcome, Is.Not.EqualTo(RawStreamOutcome.Message),
                            "and nothing is pushed");

            });

            // The control: a server told to serve DNS Push over TCP subscribes.
            await using var permissive = await Start(PushOverTcp: true);
            await using var tcp        = await RawStreamConnection.ConnectAsync(permissive.Fixture.TcpPort);

            Assert.That((await Subscribe(tcp, 0x4006, Multi, RawDnsType.A)).RCode, Is.EqualTo(NOERROR),
                        "the same SUBSCRIBE over TCP to a server told to allow it");

        }


        [Test]
        [Property("RFC", "8765 §6.2.1")]
        public async Task A_Duplicate_Subscription_Aborts()
        {

            await using var server = await Start();

            var (connection, _) = await SubscribedToMulti(server);

            await using var _c = connection;

            // The same name, type and class, in other letters (RFC 20 case insensitivity).
            Assert.That(await connection.SendAsync(RawDsoMessage.Request(0x4007, RawDsoTlv.Subscribe(Multi.ToUpperInvariant(), RawDnsType.A))), Is.True);

            await AssertForciblyAborted(connection,
                                        "a SUBSCRIBE that duplicates the name, type and class of an active subscription (§6.2.1)");

        }

        #endregion


        #region What a PUSH carries

        [Test]
        [Property("RFC", "8765 §6.3, §6.3.1")]
        public async Task A_Record_Added_Removed_And_Added_Again_Is_Pushed_Each_Time()
        {

            const String again = "again.conformance.test.";

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            Assert.That((await Subscribe(connection, 0x4A01, again, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));

            var set = new AnswerSet();

            foreach (var (step, there) in new[] { ("added", true), ("removed", false), ("added again", true) })
            {

                if (there)
                    server.Zone.Add(ARecord(again, "192.0.2.99"));
                else
                    server.Zone.Remove(DNSServiceName.Parse(again), DNSResourceRecordTypes.A);

                var changes = await NextPush(connection);

                Assert.That(changes, Is.Not.Null, $"the record {step} is pushed (§6.3)");

                set.Apply(changes!, again);

                Assert.That(set.Records,
                            there ? Is.EquivalentTo(new[] { (RawDnsType.A, A("192.0.2.99")) }) : Is.Empty,
                            $"the client's copy of the answer set after the record was {step}");

            }

        }


        [Test]
        [Property("RFC", "8765 §6.3.1; 6762 §18.14")]
        public async Task Owner_Names_In_A_Push_Are_Compressed()
        {

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            Assert.That((await Subscribe(connection, 0x4C01, Multi, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));

            var raw = await connection.ReceiveMessageAsync(Answer);

            Assert.That(raw, Is.Not.Null, "the initial PUSH");
            Assert.That(RawDsoMessage.Parse(raw!).PushChanges(), Has.Count.EqualTo(ZoneFixtures.MultiAddresses.Length),
                        "one change notification for each A record of the name, all three of one owner");

            // Sixteen octets of headers, the name once in full and then twice as a
            // pointer, and fourteen octets of type, class, TTL, RDLEN and address
            // for each record.
            var name = RawDnsWriter.NameBytes(Multi).Length;

            Assert.That(raw!.Length, Is.EqualTo(16 + (name + 14) + 2 * (2 + 14)),
                        "a server SHOULD use standard DNS name compression, and owner names should always be compressed (§6.3.1): the second and third owner names point to the first");

        }


        // "Servers may generate PUSH messages up to a maximum DNS message length
        // of 16,382 bytes, counting from the start of the DSO 12-byte header"
        // (§6.3.1): one of exactly that length is one a server may send.
        [TestCase("alone")]
        [TestCase("after a smaller change of the same change set")]
        [Property("RFC", "8765 §6.3.1")]
        public async Task A_Push_Of_Exactly_16382_Octets_Is_Sent(String How)
        {

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            Assert.That((await Subscribe(connection, 0x4B01, Large, RawDnsType.TXT)).RCode, Is.EqualTo(NOERROR));

            var exact = TxtForPushOf(16_382, 'x');

            // With the smaller one first, the two do not fit into one PUSH, and the
            // exact one goes into a PUSH of its own after the first is sent.
            if (How == "alone")
                server.Zone.Add(exact);
            else
                server.Zone.Add(new TXT(DomainName.Parse(Large), DNSQueryClasses.IN, ZoneFixtures.DefaultTtl, "small"), exact);

            var wanted  = How == "alone" ? 1 : 2;
            var set     = new AnswerSet();
            var lengths = new List<Int32>();

            while (set.Records.Count < wanted)
            {

                var push = await Next(connection, Answer);

                Assert.That(push, Is.Not.Null, $"every record is pushed: {set.Records.Count} of {wanted} so far, in PUSH messages of {String.Join(", ", lengths)} octets");
                Assert.That(push!.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Push));
                Assert.That(push.Wire.Length, Is.LessThanOrEqualTo(16_382), "servers MUST NOT generate PUSH messages larger than this (§6.3.1)");

                lengths.Add(push.Wire.Length);
                set.Apply(push.PushChanges(), Large);

            }

            Assert.That(lengths, Has.Member(16_382),
                        "the record whose change notification fills a PUSH to exactly 16,382 octets goes in one of exactly that length");

        }


        [Test]
        [Property("RFC", "8765 §6.3.1")]
        public async Task A_Record_Too_Large_For_Any_Push_Does_Not_Make_An_Empty_One()
        {

            await using var server     = await Start();
            await using var connection = await ConnectTls(server);

            Assert.That((await Subscribe(connection, 0x4B02, Large, RawDnsType.TXT)).RCode, Is.EqualTo(NOERROR));

            // One octet more than a PUSH may have: "Servers MUST NOT generate PUSH
            // messages larger than this" (§6.3.1), so this one cannot be pushed at
            // all. What can be is the change after it.
            server.Zone.Add(TxtForPushOf(16_383, 'y'));
            server.Zone.Add(new TXT(DomainName.Parse(Large), DNSQueryClasses.IN, ZoneFixtures.DefaultTtl, "after"));

            var changes = await NextPush(connection);

            Assert.That(changes, Is.Not.Null, "the change that fits is pushed");

            Assert.That(changes!.Select(change => change.RData.Length), Is.EqualTo(new[] { 6 }),
                        "the next PUSH carries the record that fits, and no PUSH before it came without a change notification (§6.3.1: a PUSH Message MUST contain at least one)");

        }


        // Hermod's own limit, as DNSServerOptions.DNSPushMaxQueuedChanges documents
        // it: "How many record changes may wait for one client to read them. A
        // client that falls further behind is forcibly aborted". The initial PUSH
        // waits too, with a change for each record there is.
        [TestCase(3, true,  TestName = "The_Initial_Push_Counts_Against_The_Changes_That_May_Wait(as many as may wait)")]
        [TestCase(2, false, TestName = "The_Initial_Push_Counts_Against_The_Changes_That_May_Wait(one more than may wait)")]
        [Property("RFC", "8765 §6.3; 8490 §5.3")]
        public async Task The_Initial_Push_Counts_Against_The_Changes_That_May_Wait(Int32 Limit, Boolean Pushed)
        {

            await using var server     = await Start(MaxQueuedChanges: Limit);
            await using var connection = await ConnectTls(server);

            if (Pushed)
            {
                Assert.That((await Subscribe(connection, 0x4B03, Multi, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
                Assert.That(await NextPush(connection), Has.Count.EqualTo(ZoneFixtures.MultiAddresses.Length),
                            $"three changes, and {Limit} may wait: the initial PUSH is sent");
                return;
            }

            // The abort may come before the SUBSCRIBE's response is read, and on
            // Windows a TCP RST discards what the client has not read yet: the
            // response may or may not arrive, and a PUSH must not.
            Assert.That(await connection.SendAsync(RawDsoMessage.Request(0x4B03, RawDsoTlv.Subscribe(Multi, RawDnsType.A, RawDnsClass.IN))), Is.True);

            var (end, before) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(5));

            var pushes = before.Select(RawDsoMessage.Parse).Where(message => message.PrimaryTlv?.Type == RawDsoType.Push).ToArray();

            Assert.Multiple(() => {
                Assert.That(pushes,      Is.Empty, "nothing is pushed");
                Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Reset),
                            $"three changes where {Limit} may wait: the client is forcibly aborted, a TCP RST (RFC 8490 §5.3) — this was {end}");
            });

        }

        #endregion


        #region UNSUBSCRIBE

        [Test]
        [Property("RFC", "8765 §6.4, §6.4.1")]
        public async Task Unsubscribe_Ends_The_Pushes()
        {

            await using var server = await Start();

            var (connection, set) = await SubscribedToMulti(server);

            await using var _ = connection;

            // While subscribed, a change is pushed: the control.
            server.Zone.Add(ARecord(Multi, "192.0.2.13"));
            Assert.That(await NextPush(connection), Is.Not.Null, "a change while subscribed is pushed");

            Assert.That(await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x4001))), Is.True);

            // A Keepalive exchanged behind it: the server has read the UNSUBSCRIBE
            // before the zone changes, so no PUSH can be "in flight" as §6 allows,
            // and no response to the UNSUBSCRIBE came before the Keepalive's.
            await AssertSessionGoesOn(connection, "there is no server response to an UNSUBSCRIBE message (§6.4.1), and it ends the subscription, not the session");

            server.Zone.Add(ARecord(Multi, "192.0.2.14"));

            var next = await connection.ReceiveAsync(Silence);

            Assert.That(next.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        $"after receipt of the UNSUBSCRIBE message, the SUBSCRIBE request is no longer active (§6.4.1) — this was {next}");

        }


        [Test]
        [Property("RFC", "8765 §6.4.1")]
        public async Task An_Unsubscribe_Matching_No_Subscription_Is_Ignored()
        {

            await using var server = await Start();

            var (connection, _) = await SubscribedToMulti(server);

            await using var _c = connection;

            Assert.That(await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x7777))), Is.True);

            await AssertSessionGoesOn(connection,
                                      "servers MUST silently ignore UNSUBSCRIBE messages that do not match any currently active subscription (§6.4.1)");

            server.Zone.Add(ARecord(Multi, "192.0.2.13"));

            Assert.That(await NextPush(connection), Is.Not.Null, "and the subscription that is active stays so");

        }

        #endregion


        #region RECONFIRM

        // What a RECONFIRM asks of a server that is no Discovery Proxy is left open
        // (§6.5); what the message is, is not. "There is no server response to a
        // RECONFIRM message" (§6.5.1), and the length of the RDATA is whatever
        // DSO-LENGTH leaves for it, since there is no RDLEN - which may be none:
        // "an Address Prefix List Resource Record [RFC3123] may have empty RDATA"
        // (§6.3.1).
        [TestCase(RawDnsType.A, new Byte[] { 192, 0, 2, 10 }, TestName = "A_Reconfirm_Is_Not_Answered_And_The_Session_Goes_On(an A record)")]
        [TestCase((UInt16) 42,  new Byte[0],                  TestName = "A_Reconfirm_Is_Not_Answered_And_The_Session_Goes_On(an APL record without RDATA)")]
        [Property("RFC", "8765 §6.3.1, §6.5, §6.5.1")]
        public async Task A_Reconfirm_Is_Not_Answered_And_The_Session_Goes_On(UInt16 Type, Byte[] RData)
        {

            await using var server = await Start();

            var (connection, _) = await SubscribedToMulti(server);

            await using var _c = connection;

            Assert.That(await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Reconfirm(Multi, Type, RawDnsClass.IN, RData))), Is.True);

            await AssertSessionGoesOn(connection, "there is no server response to a RECONFIRM message (§6.5.1), and it ends nothing");

        }


        // "The DSO-DATA in a RECONFIRM Primary TLV MUST contain exactly one
        // record" (§6.5.1). One that does not is no message a compliant client
        // sends, and as a unidirectional message it has no response to carry an
        // error: what is left is the fatal error of RFC 8490 §5.3.1.
        [TestCase("a name and nothing after it")]
        [TestCase("a compression pointer for a name")]
        [Property("RFC", "8765 §6.5.1; 8490 §5.3.1")]
        public async Task A_Reconfirm_That_Cannot_Be_Read_Aborts(String What)
        {

            Byte[] data = What switch {

                "a name and nothing after it"  => RawDnsWriter.NameBytes(Multi),

                // A pointer to offset 12, the TLV's own header, then a type, a class
                // and an address: a record but for its name.
                _                              => [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 192, 0, 2, 10]

            };

            await using var server = await Start();

            var (connection, _) = await SubscribedToMulti(server);

            await using var _c = connection;

            Assert.That(await connection.SendAsync(RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Reconfirm, data))), Is.True);

            await AssertForciblyAborted(connection, $"a RECONFIRM with {What}");

        }

        #endregion


        #region Messages a client never sends

        [Test]
        [Property("RFC", "8490 §5.4.1, 8765 §6.4.1")]
        public async Task An_Unsubscribe_With_A_Message_Id_Aborts()
        {

            await using var server = await Start();

            var (connection, _) = await SubscribedToMulti(server);

            await using var _c = connection;

            Assert.That(await connection.SendAsync(RawDsoMessage.Request(0x4008, RawDsoTlv.Unsubscribe(0x4001))), Is.True);

            await AssertForciblyAborted(connection,
                                        "an UNSUBSCRIBE is unidirectional, its MESSAGE ID MUST be zero (8765 §6.4.1); one that is not is malformed (8490 §5.4.1)");

        }


        [TestCase(RawDsoType.Subscribe,   TestName = "A_Response_From_The_Client_Aborts(SUBSCRIBE)")]
        [TestCase(RawDsoType.Unsubscribe, TestName = "A_Response_From_The_Client_Aborts(UNSUBSCRIBE)")]
        [TestCase(RawDsoType.Reconfirm,   TestName = "A_Response_From_The_Client_Aborts(RECONFIRM)")]
        [Property("RFC", "8765 §6.2, §6.4, §6.5")]
        public async Task A_Response_From_The_Client_Aborts(UInt16 Type)
        {

            await using var server = await Start();

            var (connection, _) = await SubscribedToMulti(server);

            await using var _c = connection;

            var tlv = Type switch {
                          RawDsoType.Subscribe    => RawDsoTlv.Subscribe(AName, RawDnsType.A),
                          RawDsoType.Unsubscribe  => RawDsoTlv.Unsubscribe(0x4001),
                          _                       => RawDsoTlv.Reconfirm(AName, RawDnsType.A, RawDnsClass.IN, [192, 0, 2, 1])
                      };

            Assert.That(await connection.SendAsync(RawDsoMessage.Build(0x4001, [tlv], QR: true)), Is.True);

            await AssertForciblyAborted(connection, $"a {tlv} sent with the QR bit set, indicating that it is a response");

        }


        [Test]
        [Property("RFC", "8765 §6.3")]
        public async Task A_Push_From_The_Client_Aborts()
        {

            await using var server = await Start();

            var (connection, _) = await SubscribedToMulti(server);

            await using var _c = connection;

            // One change notification: an A record added at a.conformance.test.
            var change = new RawDnsWriter().Name(AName).ToArray()
                             .Concat(new Byte[] { 0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 4, 192, 0, 2, 1 })
                             .ToArray();

            Assert.That(await connection.SendAsync(RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Push, change))), Is.True);

            await AssertForciblyAborted(connection, "a client MUST NOT send a PUSH message (§6.3)");

        }

        #endregion


        #region A subscription is an active operation

        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3, §6.4.1; 8765 §6.4.1")]
        public async Task After_Its_Last_Unsubscribe_A_Session_Can_Be_Inactive_Again()
        {

            await using var server     = await Start(InactivityTimeout: TimeSpan.FromSeconds(1));
            await using var connection = await ConnectTls(server);

            Assert.That(await connection.SendAsync(RawDsoMessage.Request(0x4E11, RawDsoTlv.Keepalive(1_000, 15_000))), Is.True);
            Assert.That((await Next(connection, Answer))?.PrimaryTlv?.U32At(0), Is.EqualTo(1_000u), "an inactivity timeout of one second");

            Assert.That((await Subscribe(connection, 0x4E12, Multi, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            Assert.That(await NextPush(connection), Is.Not.Null);

            // A long-lived operation is "in progress" for "as long as the operation
            // is active, i.e., until it is canceled" (8490 §6.3). Canceled, it
            // leaves a session with nothing in progress.
            Assert.That(await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x4E12))), Is.True);

            var started      = DateTime.UtcNow;
            var (end, _)     = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(12));
            var after        = DateTime.UtcNow - started;

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Reset),
                        $"a client that stays after its last subscription ended is inactive, and is forcibly aborted after five seconds (8490 §6.4.1) — this was {end} after {after.TotalSeconds:F1} s");

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3, §6.5.1, §6.5.2")]
        public async Task A_Subscribed_Session_That_Sends_Nothing_Is_Aborted_After_Twice_The_Keepalive_Interval()
        {

            await using var server     = await Start(KeepaliveInterval: TimeSpan.FromSeconds(10));
            await using var connection = await ConnectTls(server);

            Assert.That(await connection.SendAsync(RawDsoMessage.Request(0x4E21, RawDsoTlv.Keepalive(15_000, 10_000))), Is.True);
            Assert.That((await Next(connection, Answer))?.PrimaryTlv?.U32At(4), Is.EqualTo(10_000u),
                        "the keepalive interval the server is configured with: ten seconds, the least there may be (§6.5.2)");

            Assert.That((await Subscribe(connection, 0x4E22, Multi, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            Assert.That(await NextPush(connection), Is.Not.Null);

            // The subscription keeps the session from being inactive (§6.3), but
            // "twice the keepalive interval value ... without any DNS messages
            // being sent or received" and "the server SHOULD consider the client
            // delinquent and SHOULD forcibly abort the DSO Session" (§6.5.1).
            var started  = DateTime.UtcNow;
            var (end, _) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(30));
            var after    = DateTime.UtcNow - started;

            Assert.Multiple(() => {

                Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Reset),
                            $"a subscribed client that sends no Keepalives is forcibly aborted (§6.5.1) — this was {end} after {after.TotalSeconds:F1} s");

                Assert.That(after, Is.GreaterThan(TimeSpan.FromSeconds(15)),
                            "and not at the inactivity timeout of fifteen seconds, which a subscription suspends (§6.3)");

            });

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.2, §6.4.1, 8765 §6.2.1")]
        public async Task A_Subscription_Keeps_The_Session_From_Being_Inactive()
        {

            await using var server     = await Start(InactivityTimeout: TimeSpan.FromSeconds(1));
            await using var connection = await ConnectTls(server);

            // The session's inactivity timeout is the server's one second ...
            Assert.That(await connection.SendAsync(RawDsoMessage.Request(0x4009, RawDsoTlv.Keepalive(1_000, 15_000))), Is.True);

            var keepalive = await Next(connection, Answer);

            Assert.That(keepalive?.PrimaryTlv?.U32At(0), Is.EqualTo(1_000u), "the server grants an inactivity timeout of one second");

            // ... but an active long-lived operation means the session is not
            // inactive: no abort at five seconds, where a client that was would be
            // counted delinquent.
            Assert.That((await Subscribe(connection, 0x400A, Multi, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
            Assert.That(await NextPush(connection), Is.Not.Null);

            var (end, _) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(7));

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        $"an operation being active on a DSO Session includes an active long-lived operation (8490 §6.2): the session is not ended — this was {end}");

            await AssertSessionGoesOn(connection, "seven seconds after the subscription");

        }

        #endregion

    }

}
