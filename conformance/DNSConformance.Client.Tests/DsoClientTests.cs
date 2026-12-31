using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// DNS Stateful Operations (RFC 8490) on Hermod's TCP client, against a
    /// server the test plays message by message: what the client sends is read
    /// octet for octet, what it is sent is built by the suite, and how it ends a
    /// connection is told by TCP — a FIN when it closes gracefully, an RST when
    /// it forcibly aborts (§5.3).
    /// </summary>
    [TestFixture]
    [Property("RFC", "8490")]
    public class DsoClientTests
    {

        private static readonly TimeSpan Step     = TimeSpan.FromSeconds(3);
        private static readonly TimeSpan Silence  = TimeSpan.FromMilliseconds(1500);

        private static readonly DNSResourceRecordTypes[] TypeA = [ DNSResourceRecordTypes.A ];

        private const Byte NOERROR    = 0;
        private const Byte FORMERR    = 1;
        private const Byte NOTIMP     = 4;
        private const Byte DSOTYPENI  = 11;

        private const UInt16 EdnsTcpKeepaliveCode = 11;


        #region Helpers

        private static DNSTCPClient ClientOf(ScriptedDsoServer Server)

            => new (IPv4Address.Localhost,
                    Port:          IPPort.Parse((UInt16) Server.Port),
                    QueryTimeout:  Step);

        /// <summary>
        /// A session the client asked for, as far as the server's side: the
        /// connection, the Keepalive request read from it, and the client's wait.
        /// </summary>
        private sealed record Asked(RawStreamConnection            Connection,
                                    RawDsoMessage                  Request,
                                    Task<DSOEstablishment>         Establishing);

        private static async Task<Asked> Ask(ScriptedDsoServer  Server,
                                             DNSTCPClient       Client,
                                             TimeSpan?          InactivityTimeout = null,
                                             TimeSpan?          KeepaliveInterval = null)
        {

            var establishing = Client.EstablishDSOAsync(InactivityTimeout, KeepaliveInterval);

            var connection   = await Server.NextConnectionAsync(Step);
            Assert.That(connection, Is.Not.Null, "the client connects to establish a session");

            var raw          = await connection!.ReceiveMessageAsync(Step);
            Assert.That(raw, Is.Not.Null, "and sends a message");
            Assert.That(RawDsoMessage.IsDso(raw!), Is.True, "a DSO message (OPCODE 6)");

            return new Asked(connection, RawDsoMessage.Parse(raw!), establishing);

        }

        private static Task<Boolean> Grant(Asked                    Asked,
                                           UInt32                   InactivityMs,
                                           UInt32                   KeepaliveMs,
                                           params RawDsoTlv[]       Extra)

            => Asked.Connection.SendAsync(RawDsoMessage.Build(Asked.Request.MessageId,
                                                              [RawDsoTlv.Keepalive(InactivityMs, KeepaliveMs), .. Extra],
                                                              QR: true));

        /// <summary>
        /// A session established with the given timeouts, the server's side of it.
        /// </summary>
        private static async Task<RawStreamConnection> Established(ScriptedDsoServer  Server,
                                                                   DNSTCPClient       Client,
                                                                   UInt32             InactivityMs = 60_000,
                                                                   UInt32             KeepaliveMs  = 60_000)
        {

            var asked = await Ask(Server, Client);

            await Grant(asked, InactivityMs, KeepaliveMs);

            var result = await asked.Establishing.WaitAsync(Step);

            Assert.That(result.Result, Is.EqualTo(DSOEstablishmentResults.Established), "the session is established");

            return asked.Connection;

        }

        /// <summary>
        /// The client forcibly aborted the connection (§5.3.1): an RST, with
        /// nothing sent before it.
        /// </summary>
        private static async Task AssertClientAborts(RawStreamConnection  Connection,
                                                     String               Because)
        {

            var (end, before) = await Connection.ReceiveEndAsync(TimeSpan.FromSeconds(5));

            Assert.Multiple(() => {

                Assert.That(before, Is.Empty, $"{Because}: the client answers nothing");

                Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Reset),
                            $"{Because}: the client MUST forcibly abort the connection, which §5.3 says is a TCP RST — this was {end}");

            });

        }

        /// <summary>
        /// Ask a query and answer it as the server; the query the server read.
        /// </summary>
        private static async Task<RawDnsMessage> QueryAnswered(DNSTCPClient         Client,
                                                               RawStreamConnection  Connection,
                                                               Byte[]?              OptRecord = null)
        {

            var query = Client.Query(DNSServiceName.Parse("dso.example."), TypeA, Step);

            var raw   = await Connection.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null, "the query reaches the server on the same connection");
            Assert.That(RawDsoMessage.IsDso(raw!), Is.False, "as an ordinary query");

            await Connection.SendAsync(ScriptedDsoServer.AnswerTo(raw!, OptRecord));

            if (OptRecord is null)
            {
                var info = await query;
                Assert.That(info.Answers, Is.Not.Empty, "and is answered");
            }
            else
            {
                try { await query; } catch { }
            }

            return RawDnsReader.Parse(raw!);

        }

        private static Boolean CarriesEdnsTcpKeepalive(RawDnsMessage Query)
            => Query.Edns?.Options.Any(option => option.Code == EdnsTcpKeepaliveCode) == true;

        #endregion


        #region Establishing a session

        [Test]
        [Property("RFC", "8490 §5.1, §5.4, §5.4.1, §7.1")]
        public async Task The_Keepalive_That_Establishes_A_Session_Is_As_DSO_Says()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var asked   = await Ask(server, client, TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(30));
            var request = asked.Request;

            Assert.Multiple(() => {

                Assert.That(request.QR,         Is.False,  "a request has QR zero (§5.4.1)");
                Assert.That(request.MessageId,  Is.Not.Zero, "a DSO request has a nonzero MESSAGE ID (§5.4.1, §7.1)");
                Assert.That(request.Z,          Is.Zero,   "the Z bits are zero on transmission (§5.4.1)");
                Assert.That(request.RCode,      Is.Zero);

                Assert.That(new[] { request.QdCount, request.AnCount, request.NsCount, request.ArCount },
                            Is.All.Zero, "the four counts MUST be zero on transmission (§5.4)");

                Assert.That(request.PrimaryTlv?.Type,        Is.EqualTo(RawDsoType.Keepalive), "the Primary TLV is the Keepalive (§5.2, §7.1)");
                Assert.That(request.PrimaryTlv?.Data.Length, Is.EqualTo(8));
                Assert.That(request.PrimaryTlv!.U32At(0),    Is.EqualTo(20_000), "the inactivity timeout asked for, in milliseconds");
                Assert.That(request.PrimaryTlv!.U32At(4),    Is.EqualTo(30_000), "the keepalive interval asked for");

            });

            // The server decides, and the client "MUST respect" what it grants (§7.1).
            await Grant(asked, 40_000, 3_600_000);

            var result = await asked.Establishing.WaitAsync(Step);

            Assert.Multiple(() => {
                Assert.That(result.Result,               Is.EqualTo(DSOEstablishmentResults.Established));
                Assert.That(client.DSOInactivityTimeout, Is.EqualTo(TimeSpan.FromSeconds(40)), "the inactivity timeout the server granted");
                Assert.That(client.DSOKeepaliveInterval, Is.EqualTo(TimeSpan.FromHours(1)),    "the keepalive interval the server granted");
            });

        }


        [Test]
        [Property("RFC", "8490 §5.1.1")]
        public async Task After_NOTIMP_No_DSO_Message_Goes_Out_On_That_Connection()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var asked = await Ask(server, client);

            await asked.Connection.SendAsync(RawDsoMessage.Build(asked.Request.MessageId, [], QR: true, RCode: NOTIMP));

            var result = await asked.Establishing.WaitAsync(Step);

            Assert.That(result.Result, Is.EqualTo(DSOEstablishmentResults.NotSupported),
                        "NOTIMP: the client MUST assume that the server does not implement DSO at all (§5.1.1)");

            // "the client is permitted to continue sending DNS messages on that
            // connection but MUST NOT issue further DSO messages on that connection".
            await QueryAnswered(client, asked.Connection);

            var again = await client.EstablishDSOAsync().WaitAsync(Step);
            var next  = await asked.Connection.ReceiveAsync(Silence);

            Assert.Multiple(() => {
                Assert.That(next.Outcome,               Is.Not.EqualTo(RawStreamOutcome.Message), "no further DSO message on that connection");
                Assert.That(again.IsEstablished,        Is.False);
                Assert.That(server.ConnectionsAccepted, Is.EqualTo(1), "and none on another");
            });

        }


        [TestCase(10_000u, true,  TestName = "A_Keepalive_Interval_Below_Ten_Seconds_Aborts(10000 ms is accepted)")]
        [TestCase( 9_999u, false, TestName = "A_Keepalive_Interval_Below_Ten_Seconds_Aborts(9999 ms aborts)")]
        [Property("RFC", "8490 §6.5.2, §7.1")]
        public async Task A_Keepalive_Interval_Below_Ten_Seconds_Aborts(UInt32 KeepaliveMs, Boolean Accepted)
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var asked = await Ask(server, client);

            await Grant(asked, 15_000, KeepaliveMs);

            var result = await asked.Establishing.WaitAsync(Step);

            if (Accepted)
            {
                Assert.That(result.Result, Is.EqualTo(DSOEstablishmentResults.Established), "ten seconds is the least a server may grant");
                return;
            }

            Assert.That(result.IsEstablished, Is.False);

            await AssertClientAborts(asked.Connection,
                                     "a DSO Keepalive specifying a keepalive interval of less than ten seconds is a fatal error (§6.5.2)");

        }


        [Test]
        [Property("RFC", "8490 §5.4.2, §7.1")]
        public async Task A_Keepalive_Response_Without_Its_TLV_Aborts()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var asked = await Ask(server, client);

            await asked.Connection.SendAsync(RawDsoMessage.Build(asked.Request.MessageId, [], QR: true));

            await AssertClientAborts(asked.Connection,
                                     "a response that lacks the TLV its specification requires — exactly one Keepalive TLV (§7.1) — is a fatal error (§5.4.2)");

        }


        [Test]
        [Property("RFC", "8490 §5.4.5")]
        public async Task An_Unknown_Additional_TLV_In_The_Response_Is_Ignored()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var asked = await Ask(server, client);

            await Grant(asked, 15_000, 15_000, new RawDsoTlv(RawDsoType.Experimental, [7, 7]));

            var result = await asked.Establishing.WaitAsync(Step);

            Assert.That(result.Result, Is.EqualTo(DSOEstablishmentResults.Established),
                        "unrecognized TLVs in a DSO response MUST be silently ignored (§5.4.5)");

        }

        #endregion


        #region What the server sends on a session

        [Test]
        [Property("RFC", "8490 §7.1, §7.1.1")]
        public async Task A_Keepalive_From_The_Server_Updates_The_Timeouts_And_Is_Not_Answered()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Keepalive(120_000, 180_000)));

            var next = await connection.ReceiveAsync(Silence);

            Assert.Multiple(() => {

                Assert.That(next.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                            $"the client MUST NOT generate a response to a server-initiated DSO Keepalive message (§7.1) — it sent {next}");

                Assert.That(client.DSOInactivityTimeout, Is.EqualTo(TimeSpan.FromMinutes(2)), "the new inactivity timeout is in force (§7.1.1)");
                Assert.That(client.DSOKeepaliveInterval, Is.EqualTo(TimeSpan.FromMinutes(3)), "and the new keepalive interval");

            });

        }


        [Test]
        [Property("RFC", "8490 §7.1")]
        public async Task A_Keepalive_Request_From_The_Server_Aborts()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            await connection.SendAsync(RawDsoMessage.Request(0x5E5E, RawDsoTlv.Keepalive(15_000, 15_000)));

            await AssertClientAborts(connection, "a DSO Keepalive request message with a nonzero MESSAGE ID from the server (§7.1)");

        }


        [Test]
        [Property("RFC", "8490 §5.4.1, §5.5.2")]
        public async Task A_Response_With_Message_Id_Zero_Aborts()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            await connection.SendAsync(RawDsoMessage.Build(0, [RawDsoTlv.Keepalive(15_000, 15_000)], QR: true));

            await AssertClientAborts(connection, "a DSO response (QR=1) whose MESSAGE ID is zero (§5.4.1)");

        }


        [Test]
        [Property("RFC", "8490 §5.5.2")]
        public async Task A_Response_To_No_Request_Aborts()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            await connection.SendAsync(RawDsoMessage.Build(0x7777, [RawDsoTlv.Keepalive(15_000, 15_000)], QR: true));

            await AssertClientAborts(connection, "a response whose MESSAGE ID matches none of the client's outstanding operations (§5.5.2)");

        }


        [Test]
        [Property("RFC", "8490 §5.4.3, §5.4.5")]
        public async Task An_Unknown_Unidirectional_Message_From_The_Server_Aborts()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            await connection.SendAsync(RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Experimental, [1])));

            await AssertClientAborts(connection, "a DSO unidirectional message with an unrecognized Primary TLV (§5.4.5)");

        }


        [Test]
        [Property("RFC", "8490 §5.4.5, §5.5")]
        public async Task An_Unknown_Request_From_The_Server_Is_Answered_DSOTYPENI()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            await connection.SendAsync(RawDsoMessage.Request(0x3131, new RawDsoTlv(RawDsoType.Experimental, [1, 2])));

            var raw = await connection.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null, "a DSO request MUST elicit a corresponding response (§5.5)");

            var response = RawDsoMessage.Parse(raw!);

            Assert.Multiple(() => {

                Assert.That(response.QR,        Is.True);
                Assert.That(response.MessageId, Is.EqualTo(0x3131), "with a matching MESSAGE ID (§5.4.5)");
                Assert.That(response.RCode,     Is.EqualTo(DSOTYPENI), "and RCODE DSOTYPENI (§5.4.5)");

                Assert.That(response.Tlvs.Select(tlv => tlv.Type), Has.No.Member(RawDsoType.Experimental),
                            "the error response MUST NOT contain a copy of the unrecognized Primary TLV (§5.4.5)");

            });

        }

        #endregion


        #region The edns-tcp-keepalive option

        [Test]
        [Property("RFC", "8490 §7.1.2, §5.4.6")]
        public async Task No_Edns_Tcp_Keepalive_Option_Goes_Out_On_A_Session()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            client.EDNSOptions.Add(new EDNSKeepaliveOption());

            // The control: on a connection with no session the client was told to
            // send the option, and does.
            var plainConnectionTask = server.NextConnectionAsync(Step);
            var plainQuery          = client.Query(DNSServiceName.Parse("plain.example."), TypeA, Step);
            var plain               = await plainConnectionTask;

            Assert.That(plain, Is.Not.Null);

            var plainRaw = await plain!.ReceiveMessageAsync(Step);

            Assert.That(plainRaw, Is.Not.Null);
            Assert.That(CarriesEdnsTcpKeepalive(RawDnsReader.Parse(plainRaw!)), Is.True,
                        "without a session the client sends the edns-tcp-keepalive option it was told to");

            await plain.SendAsync(ScriptedDsoServer.AnswerTo(plainRaw!));
            await plainQuery;

            // The session is established on that same connection.
            var establishing = client.EstablishDSOAsync();
            var keepalive    = await plain.ReceiveMessageAsync(Step);

            Assert.That(keepalive, Is.Not.Null);

            await plain.SendAsync(RawDsoMessage.Build(RawDsoMessage.Parse(keepalive!).MessageId,
                                                      [RawDsoTlv.Keepalive(60_000, 60_000)],
                                                      QR: true));

            Assert.That((await establishing.WaitAsync(Step)).IsEstablished, Is.True);

            var onSession = await QueryAnswered(client, plain);

            Assert.That(CarriesEdnsTcpKeepalive(onSession), Is.False,
                        "a client that has sent a DSO message to establish a session MUST NOT send an edns-tcp-keepalive EDNS(0) Option from this point on (§7.1.2)");

        }


        [Test]
        [Property("RFC", "8490 §5.4.6, §7.1.2")]
        public async Task An_Edns_Tcp_Keepalive_Option_From_The_Server_On_A_Session_Aborts()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            // An OPT record whose one option is edns-tcp-keepalive with a timeout
            // of 10 seconds, as a server answering RFC 7828 would send it.
            var opt = new RawDnsWriter().Opt(1232, options: [0x00, 0x0B, 0x00, 0x02, 0x00, 0x64]).ToArray();

            var query = client.Query(DNSServiceName.Parse("dso.example."), TypeA, Step);
            var raw   = await connection.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null);

            await connection.SendAsync(ScriptedDsoServer.AnswerTo(raw!, opt));

            try { await query; } catch { }

            await AssertClientAborts(connection,
                                     "a message on a DSO Session that contains an edns-tcp-keepalive EDNS(0) Option is a fatal error (§5.4.6)");

        }

        #endregion


        #region The end of a session

        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.6.1, §6.6.3, §7.2.1")]
        public async Task A_Retry_Delay_Is_Followed_By_A_Graceful_Close_And_Respected()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            var sent = DateTimeOffset.UtcNow;

            await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.RetryDelay(3_000)));

            var (end, before) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(5));

            Assert.Multiple(() => {

                Assert.That(before, Is.Empty,
                            "the client MUST NOT send a response to a Retry Delay (§7.2.1)");

                Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                            $"upon receipt of a DSO Retry Delay message the client MUST make note of the reconnect delay and then immediately close the connection gracefully (§6.6.1) — a FIN, not an RST (§5.3); this was {end}");

            });

            // §6.6.3: "the client MUST respect the indicated delay ... before
            // attempting to reconnect".
            try { await client.Query(DNSServiceName.Parse("early.example."), TypeA, TimeSpan.FromSeconds(1)); } catch { }

            Assert.That(await server.NextConnectionAsync(TimeSpan.FromMilliseconds(500)), Is.Null,
                        "no connection to the server within the Retry Delay (§6.6.3)");

            Assert.That(server.ConnectionsAccepted, Is.EqualTo(1));

            var notBefore = client.DSORetryNotBefore;

            Assert.That(notBefore, Is.Not.Null.And.InRange(sent + TimeSpan.FromSeconds(2.5), sent + TimeSpan.FromSeconds(4)),
                        "the client holds off for the three seconds the server asked for");

            // After it, the client connects again.
            var rest = notBefore!.Value - DateTimeOffset.UtcNow + TimeSpan.FromMilliseconds(300);

            if (rest > TimeSpan.Zero)
                await Task.Delay(rest);

            var later     = client.Query(DNSServiceName.Parse("later.example."), TypeA, Step);
            var reconnect = await server.NextConnectionAsync(Step);

            Assert.That(reconnect, Is.Not.Null, "once the Retry Delay has passed the client connects again");

            var raw = await reconnect!.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null);

            await reconnect.SendAsync(ScriptedDsoServer.AnswerTo(raw!));

            Assert.That((await later).Answers, Is.Not.Empty);

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.4.1, §7.1")]
        public async Task An_Idle_Session_Is_Closed_Gracefully_At_Its_Inactivity_Timeout()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client, InactivityMs: 1_000, KeepaliveMs: 3_600_000);

            var started       = DateTime.UtcNow;
            var (end, before) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(8));
            var after         = DateTime.UtcNow - started;

            Assert.Multiple(() => {

                Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                            $"the client MUST close the connection gracefully when the inactivity timeout elapses (§6.4.1) — a FIN (§5.3); this was {end} after {after.TotalSeconds:F1} s");

                Assert.That(after, Is.LessThan(TimeSpan.FromSeconds(5)),
                            "before the server may count the client delinquent, at five seconds");

                Assert.That(before.Where(RawDsoMessage.IsDso).Select(m => RawDsoMessage.Parse(m).PrimaryTlv?.Type),
                            Has.None.Not.EqualTo(RawDsoType.Keepalive),
                            "nothing but a Keepalive before it");

            });

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.5.1, §7.1")]
        public async Task A_Quiet_Session_Gets_A_Keepalive_At_Its_Keepalive_Interval()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            // An infinite inactivity timeout (0xFFFFFFFF, §7.1) and the shortest
            // keepalive interval a server may grant.
            var connection = await Established(server, client, InactivityMs: UInt32.MaxValue, KeepaliveMs: 10_000);

            var started = DateTime.UtcNow;
            var raw     = await connection.ReceiveMessageAsync(TimeSpan.FromSeconds(16));
            var after   = DateTime.UtcNow - started;

            Assert.That(raw, Is.Not.Null,
                        "if the keepalive interval elapses without any DNS messages, the client MUST send a DSO Keepalive (§6.5.1)");

            var keepalive = RawDsoMessage.Parse(raw!);

            Assert.Multiple(() => {

                Assert.That(keepalive.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Keepalive));
                Assert.That(keepalive.QR,               Is.False);
                Assert.That(keepalive.MessageId,        Is.Not.Zero, "a client's Keepalive is a request with a nonzero MESSAGE ID (§7.1)");

                Assert.That(after, Is.InRange(TimeSpan.FromSeconds(8), TimeSpan.FromSeconds(15)),
                            $"at the keepalive interval of ten seconds — it came after {after.TotalSeconds:F1} s");

            });

            await connection.SendAsync(RawDsoMessage.Build(keepalive.MessageId,
                                                           [RawDsoTlv.Keepalive(UInt32.MaxValue, 10_000)],
                                                           QR: true));

            Assert.That((await connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        "and the session goes on");

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.5.1, §7.1")]
        public async Task A_Keepalive_Left_Unanswered_Is_Followed_By_The_Next_One()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client, InactivityMs: UInt32.MaxValue, KeepaliveMs: 10_000);

            var raw        = await connection.ReceiveMessageAsync(TimeSpan.FromSeconds(16));

            Assert.That(raw, Is.Not.Null,
                        "if the keepalive interval elapses without any DNS messages, the client MUST send a DSO Keepalive (§6.5.1)");

            var first      = RawDsoMessage.Parse(raw!);

            Assert.That(first.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Keepalive));

            // The server says nothing: the Keepalive was the last message sent or
            // received, and the interval starts again from it.
            var started    = DateTime.UtcNow;
            var next       = await connection.ReceiveAsync(TimeSpan.FromSeconds(16));
            var after      = DateTime.UtcNow - started;

            Assert.That(next.Outcome, Is.EqualTo(RawStreamOutcome.Message),
                        "if, at any time during the life of the DSO Session, the keepalive interval value elapses without any DNS messages being sent or received on a DSO Session, the client MUST take action to keep the DSO Session alive by sending a DSO Keepalive message (§6.5.1) — " +
                        $"an unanswered Keepalive of its own is no reason to stop: this was {next.Outcome} after {after.TotalSeconds:F1} s");

            var second     = RawDsoMessage.Parse(next.Message!);

            Assert.Multiple(() => {

                Assert.That(second.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Keepalive));
                Assert.That(second.QR,               Is.False);
                Assert.That(second.MessageId,        Is.Not.Zero.And.Not.EqualTo(first.MessageId),
                            "a second request while the first is outstanding has a MESSAGE ID of its own (§5.4.1)");

                Assert.That(after, Is.InRange(TimeSpan.FromSeconds(8), TimeSpan.FromSeconds(15)),
                            $"one keepalive interval after the first — it came after {after.TotalSeconds:F1} s");

            });

            await connection.SendAsync(RawDsoMessage.Build(second.MessageId, [RawDsoTlv.Keepalive(UInt32.MaxValue, 10_000)], QR: true));
            await connection.SendAsync(RawDsoMessage.Build(first.MessageId,  [RawDsoTlv.Keepalive(UInt32.MaxValue, 10_000)], QR: true));

            Assert.That((await connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        "and with both answered, out of order, the session goes on");

        }

        #endregion



        #region Asking for a session that is there, or on its way

        [Test]
        [TestCase(true,  TestName = "Two_Calls_At_Once_Share_One_Keepalive_And_Its_Outcome(granted)")]
        [TestCase(false, TestName = "Two_Calls_At_Once_Share_One_Keepalive_And_Its_Outcome(NOTIMP)")]
        [Property("RFC", "8490 §5.1, §5.1.1")]
        public async Task Two_Calls_At_Once_Share_One_Keepalive_And_Its_Outcome(Boolean Granted)
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            // Both before the connection is there: the second finds the first's
            // Keepalive on its way, not a session.
            var first      = client.EstablishDSOAsync();
            var second     = client.EstablishDSOAsync();

            var connection = await server.NextConnectionAsync(Step);
            Assert.That(connection, Is.Not.Null, "the client connects to establish a session");

            var raw        = await connection!.ReceiveMessageAsync(Step);
            Assert.That(raw, Is.Not.Null, "and sends a Keepalive");

            var request    = RawDsoMessage.Parse(raw!);
            var another    = await connection.ReceiveAsync(Silence);

            Assert.That(another.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        $"one DSO Session per connection (§5.1): the second call waits for the Keepalive that is out — it sent {another}");

            await connection.SendAsync(Granted
                                           ? RawDsoMessage.Build(request.MessageId, [RawDsoTlv.Keepalive(60_000, 60_000)], QR: true)
                                           : RawDsoMessage.Build(request.MessageId, [], QR: true, RCode: NOTIMP));

            var one = await first. WaitAsync(Step);
            var two = await second.WaitAsync(Step);

            Assert.Multiple(() => {

                Assert.That(one.Result, Is.EqualTo(Granted ? DSOEstablishmentResults.Established : DSOEstablishmentResults.NotSupported));

                Assert.That(two, Is.EqualTo(one), "and both learn the one outcome, with the same timeouts — none, where no session came of it");

            });

        }


        [Test]
        [Property("RFC", "8490 §7.1, §7.1.1")]
        public async Task Asking_Again_For_A_Session_Reports_The_Timeouts_In_Force()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client, InactivityMs: 60_000, KeepaliveMs: 60_000);

            await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Keepalive(120_000, 180_000)));

            Assert.That((await connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut));

            var again = await client.EstablishDSOAsync().WaitAsync(Step);
            var next  = await connection.ReceiveAsync(Silence);

            Assert.Multiple(() => {

                Assert.That(again.Result,            Is.EqualTo(DSOEstablishmentResults.Established), "the session that is there");
                Assert.That(next.Outcome,            Is.EqualTo(RawStreamOutcome.TimedOut),            "without a second Keepalive");

                Assert.That(again.InactivityTimeout, Is.EqualTo(TimeSpan.FromMinutes(2)),
                            "and the server's values from that Keepalive on, not the ones it granted first (§7.1.1)");
                Assert.That(again.KeepaliveInterval, Is.EqualTo(TimeSpan.FromMinutes(3)));

            });

        }

        #endregion


        #region When no session comes of it

        [Test]
        [Property("RFC", "8490 §5.1.1")]
        public async Task A_Server_That_Takes_No_Connection_Has_Said_Nothing_About_DSO()
        {

            // Nobody listens there: a port that was free a moment ago.
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port     = ((System.Net.IPEndPoint) listener.LocalEndpoint).Port;
            listener.Stop();

            await using var client = new DNSTCPClient(IPv4Address.Localhost,
                                                      Port:          IPPort.Parse((UInt16) port),
                                                      QueryTimeout:  Step);

            var result = await client.EstablishDSOAsync().WaitAsync(TimeSpan.FromSeconds(15));

            Assert.Multiple(() => {
                Assert.That(result.Result,                Is.EqualTo(DSOEstablishmentResults.ConnectionFailed));
                Assert.That(client.DSONotSupportedUntil,  Is.Null, "a server that was not reached is not marked as not supporting DSO");
            });

        }


        [Test]
        [Property("RFC", "8490 §5.1.1")]
        public async Task A_Server_That_Drops_The_Connection_Is_Marked_As_Not_Supporting_DSO()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var asked  = await Ask(server, client);

            asked.Connection.CloseGracefully();

            var result = await asked.Establishing.WaitAsync(Step);

            Assert.Multiple(() => {

                Assert.That(result.Result, Is.EqualTo(DSOEstablishmentResults.ConnectionDropped),
                            "the server dropped the connection instead of answering the Keepalive");

                Assert.That(client.DSONotSupportedUntil, Is.Not.Null,
                            "if the server drops the connection the client SHOULD mark that service instance as not supporting DSO (§5.1.1)");

            });

            var again = await client.EstablishDSOAsync().WaitAsync(Step);

            Assert.Multiple(() => {
                Assert.That(again.Result,               Is.EqualTo(DSOEstablishmentResults.KnownNotToSupport));
                Assert.That(server.ConnectionsAccepted, Is.EqualTo(1), "and asks no more");
            });

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §5.1.1")]
        public async Task A_Server_That_Never_Answers_The_Keepalive_Is_Aborted_After_30_Seconds()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var asked         = await Ask(server, client);

            var started       = DateTime.UtcNow;
            var (end, before) = await asked.Connection.ReceiveEndAsync(TimeSpan.FromSeconds(40));
            var after         = DateTime.UtcNow - started;

            Assert.Multiple(() => {

                Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Reset),
                            $"if the server sends no response the client SHOULD wait 30 seconds ... and MUST forcibly abort the connection (§5.1.1) — this was {end} after {after.TotalSeconds:F1} s");

                Assert.That(after,  Is.GreaterThan(TimeSpan.FromSeconds(25)), "not before the 30 seconds");
                Assert.That(before, Is.Empty, "with nothing sent while it waited");

            });

            var result = await asked.Establishing.WaitAsync(Step);

            Assert.Multiple(() => {
                Assert.That(result.Result,             Is.EqualTo(DSOEstablishmentResults.NoResponse));
                Assert.That(client.DSONotSupportedUntil, Is.Not.Null, "the server will be assumed not to support DSO (§5.1.1)");
            });

        }


        [Test]
        [Property("RFC", "8490 §5.1.1; 7828 §3.2.2")]
        public async Task After_NOTIMP_An_Edns_Tcp_Keepalive_Of_Zero_Closes_The_Connection()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var asked = await Ask(server, client);

            await asked.Connection.SendAsync(RawDsoMessage.Build(asked.Request.MessageId, [], QR: true, RCode: NOTIMP));

            Assert.That((await asked.Establishing.WaitAsync(Step)).Result, Is.EqualTo(DSOEstablishmentResults.NotSupported));

            // No session: RFC 7828 is what there is. An OPT record whose one
            // option is edns-tcp-keepalive with a TIMEOUT of 0.
            var opt = new RawDnsWriter().Opt(1232, options: [0x00, 0x0B, 0x00, 0x02, 0x00, 0x00]).ToArray();

            await QueryAnswered(client, asked.Connection, opt);

            var (end, _) = await asked.Connection.ReceiveEndAsync(Step);

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                        $"a client that receives the edns-tcp-keepalive option with a TIMEOUT value of 0 SHOULD ... initiate closing the connection (RFC 7828 §3.2.2) — no DSO Session is there to forbid the option; this was {end}");

        }

        #endregion


        #region What keeps a session active

        [Test]
        [Property("RFC", "8490 §5.4, §5.4.5")]
        public async Task A_Request_With_Nonzero_Counts_Gets_FORMERR_And_The_Session_Goes_On()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            await connection.SendAsync(RawDsoMessage.Build(0x2222, [new RawDsoTlv(RawDsoType.Experimental, [1, 2])], QdCount: 1));

            var raw = await connection.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null, "a DSO request whose counts are not zero is answered");

            var response = RawDsoMessage.Parse(raw!);

            Assert.Multiple(() => {
                Assert.That(response.QR,        Is.True);
                Assert.That(response.MessageId, Is.EqualTo(0x2222));
                Assert.That(response.RCode,     Is.EqualTo(FORMERR), "if any of the count fields are not zero, then a FORMERR MUST be returned (§5.4)");
            });

            Assert.That((await connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        "and the session goes on");

        }


        [Test]
        [Property("RFC", "8490 §6.3")]
        public async Task A_Query_On_A_Session_Is_Answered_And_The_Session_Goes_On()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            await QueryAnswered(client, connection);

            Assert.Multiple(() => {
                Assert.That(client.DSOSessionState, Is.EqualTo(DSOSessionStates.Established), "an answer without an edns-tcp-keepalive option is no error on a session");
            });

            Assert.That((await connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        "and the session goes on");

            await QueryAnswered(client, connection);

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3")]
        public async Task A_Session_Is_Not_Inactive_While_A_Query_Is_Outstanding()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client, InactivityMs: 1_000, KeepaliveMs: 3_600_000);

            var query = client.Query(DNSServiceName.Parse("dso.example."), TypeA, TimeSpan.FromSeconds(8));
            var raw   = await connection.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null, "the query reaches the server on the session's connection");

            var meanwhile = await connection.ReceiveAsync(TimeSpan.FromMilliseconds(2500));

            Assert.That(meanwhile.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        $"for as long as the client has an outstanding operation in progress, the inactivity timer remains cleared (§6.3) — this was {meanwhile}");

            await connection.SendAsync(ScriptedDsoServer.AnswerTo(raw!));

            var answered = DateTime.UtcNow;

            Assert.That((await query).Answers, Is.Not.Empty, "and the late answer is taken");

            // "The generation or reception of any complete DNS message ... resets both timers": the inactivity
            // timer starts at the answer, not at the query two and a half seconds before it, which
            // would have it overdue at once.
            var soon = await connection.ReceiveAsync(TimeSpan.FromMilliseconds(500));

            Assert.That(soon.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        $"the answer resets the inactivity timer (§6.3): no close within half of the one second — this was {soon} after {(DateTime.UtcNow - answered).TotalSeconds:F1} s");

            var closed = await connection.ReceiveAsync(Step);

            Assert.That(closed.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                        $"and the client closes at its inactivity timeout, one second after the answer — this was {closed} after {(DateTime.UtcNow - answered).TotalSeconds:F1} s");

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3, §7.1")]
        public async Task Keepalives_From_The_Server_Do_Not_Keep_A_Session_Active()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client, InactivityMs: 2_000, KeepaliveMs: 3_600_000);

            var started = DateTime.UtcNow;
            var last    = new RawStreamEvent(RawStreamOutcome.TimedOut);

            while (DateTime.UtcNow - started < TimeSpan.FromSeconds(6))
            {

                await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Keepalive(2_000, 3_600_000)));

                last = await connection.ReceiveAsync(TimeSpan.FromMilliseconds(500));

                if (last.Outcome != RawStreamOutcome.TimedOut)
                    break;

            }

            var after = DateTime.UtcNow - started;

            Assert.Multiple(() => {

                Assert.That(last.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                            $"a DSO Keepalive message resets only the keepalive timer, not the inactivity timeout timer (§6.3): the client closes at its inactivity timeout all the same — this was {last} after {after.TotalSeconds:F1} s");

                Assert.That(after, Is.LessThan(TimeSpan.FromSeconds(4.5)), "at two seconds");

            });

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3, §5.4.5")]
        public async Task An_Unknown_Request_From_The_Server_Keeps_A_Session_Active()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client, InactivityMs: 3_000, KeepaliveMs: 3_600_000);

            Assert.That((await connection.ReceiveAsync(TimeSpan.FromSeconds(2))).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut));

            await connection.SendAsync(RawDsoMessage.Request(0x3232, new RawDsoTlv(RawDsoType.Experimental, [1, 2])));

            var sent = DateTime.UtcNow;
            var raw  = await connection.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null);
            Assert.That(RawDsoMessage.Parse(raw!).RCode, Is.EqualTo(DSOTYPENI));

            var (end, _) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(6));
            var after    = DateTime.UtcNow - sent;

            Assert.Multiple(() => {

                Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed), $"the session is closed at its inactivity timeout — {end}");

                Assert.That(after, Is.GreaterThan(TimeSpan.FromSeconds(2.4)),
                            $"but counted from the server's request: the reception of any complete DNS message resets both timers (§6.3) — it came {after.TotalSeconds:F1} s after it");

            });

        }


        [Test]
        [Property("RFC", "8490 §7.1.1")]
        public async Task An_Inactivity_Timeout_That_Has_Already_Elapsed_Closes_The_Session_At_Once()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client, InactivityMs: 60_000, KeepaliveMs: 60_000);

            Assert.That((await connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut));

            // A second and a half of inactivity behind it, and one second allowed.
            await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Keepalive(1_000, 60_000)));

            var (end, _) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(1));

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                        $"if the current inactivity timer value is already greater than the new inactivity timeout, the client MUST immediately begin closing this DSO Session (§7.1.1) — this was {end}");

        }

        #endregion


        #region The client's own Keepalives

        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §7.1")]
        public async Task The_Timeouts_In_The_Response_To_A_Later_Keepalive_Are_Respected()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client, InactivityMs: UInt32.MaxValue, KeepaliveMs: 10_000);

            var raw = await connection.ReceiveMessageAsync(TimeSpan.FromSeconds(16));

            Assert.That(raw, Is.Not.Null, "a Keepalive at the keepalive interval");

            var keepalive = RawDsoMessage.Parse(raw!);

            Assert.That(keepalive.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Keepalive));

            // An inactivity timeout of one second now, ten seconds after the last
            // activity.
            await connection.SendAsync(RawDsoMessage.Build(keepalive.MessageId,
                                                           [RawDsoTlv.Keepalive(1_000, 10_000)],
                                                           QR: true));

            var (end, _) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(3));

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                        $"in a server response to a client-initiated DSO Keepalive request message, the Session Timeouts contain the server's chosen values from this point forward, which the client MUST respect (§7.1) — this was {end}");

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3, §6.5.1")]
        public async Task A_Keepalive_Exchange_Does_Not_Keep_A_Session_Active()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection  = await Established(server, client, InactivityMs: 12_000, KeepaliveMs: 10_000);
            var established = DateTime.UtcNow;

            var raw = await connection.ReceiveMessageAsync(TimeSpan.FromSeconds(12));

            Assert.That(raw, Is.Not.Null, "a Keepalive at the keepalive interval, before the inactivity timeout");

            var keepalive = RawDsoMessage.Parse(raw!);

            Assert.That(keepalive.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Keepalive));

            await connection.SendAsync(RawDsoMessage.Build(keepalive.MessageId,
                                                           [RawDsoTlv.Keepalive(12_000, 10_000)],
                                                           QR: true));

            var (end, _) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(7));
            var after    = DateTime.UtcNow - established;

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                        $"a DSO Keepalive message exchange resets only the keepalive timer, not the inactivity timer (§6.5.1): the session is closed twelve seconds after it was established — this was {end} after {after.TotalSeconds:F1} s");

        }


        /// <summary>
        /// §6.3: "the generation or reception of any complete DNS message ... resets both timers",
        /// and "at the client, the inactivity timer is cleared upon transmission of a request and
        /// remains cleared until reception of the corresponding response". A query is answered four
        /// seconds late: the inactivity timer runs from the answer, so the twelve seconds end
        /// sixteen seconds after the query, not twelve. The Keepalive ten seconds after the answer
        /// comes in between; the session is not closed with it, but two seconds later.
        /// </summary>
        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3")]
        public async Task The_Inactivity_Timer_Runs_From_The_Answer_Not_From_The_Query()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client, InactivityMs: 12_000, KeepaliveMs: 10_000);

            var query = client.Query(DNSServiceName.Parse("dso.example."), TypeA, TimeSpan.FromSeconds(8));
            var raw   = await connection.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null, "the query reaches the server on the session's connection");

            await Task.Delay(TimeSpan.FromSeconds(4));

            await connection.SendAsync(ScriptedDsoServer.AnswerTo(raw!));

            var answered = DateTime.UtcNow;

            Assert.That((await query).Answers, Is.Not.Empty, "the late answer is taken");

            var keepaliveRaw = await connection.ReceiveMessageAsync(TimeSpan.FromSeconds(12));

            Assert.That(keepaliveRaw, Is.Not.Null, "a Keepalive at the keepalive interval after the answer");

            var keepalive = RawDsoMessage.Parse(keepaliveRaw!);

            Assert.That(keepalive.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Keepalive));

            await connection.SendAsync(RawDsoMessage.Build(keepalive.MessageId,
                                                           [RawDsoTlv.Keepalive(12_000, 10_000)],
                                                           QR: true));

            var soon = await connection.ReceiveAsync(TimeSpan.FromMilliseconds(1200));

            Assert.That(soon.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        $"twelve seconds after the query, the inactivity timeout is not yet over: it runs from the answer (§6.3) — this was {soon} {(DateTime.UtcNow - answered).TotalSeconds:F1} s after the answer");

            var (end, _) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(5));
            var after    = DateTime.UtcNow - answered;

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                        $"and the session is closed twelve seconds after the answer — this was {end} after {after.TotalSeconds:F1} s");

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.5.1")]
        public async Task A_Query_Sent_On_A_Session_Defers_Its_Keepalive()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection  = await Established(server, client, InactivityMs: UInt32.MaxValue, KeepaliveMs: 10_000);

            Assert.That((await connection.ReceiveAsync(TimeSpan.FromSeconds(6))).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut));

            // A query that is never answered: what the client sent is all there is.
            var query = client.Query(DNSServiceName.Parse("dso.example."), TypeA, Step);
            var raw   = await connection.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null);
            Assert.That(RawDsoMessage.IsDso(raw!), Is.False, "the query");

            var sent      = DateTime.UtcNow;
            var keepalive = await connection.ReceiveMessageAsync(TimeSpan.FromSeconds(14));
            var after     = DateTime.UtcNow - sent;

            try { await query; } catch { }

            Assert.Multiple(() => {

                Assert.That(keepalive, Is.Not.Null, "a Keepalive in the end");

                Assert.That(after, Is.GreaterThan(TimeSpan.FromSeconds(8)),
                            $"the keepalive interval elapses without any DNS messages being sent or received (§6.5.1) only ten seconds after the query was sent — the Keepalive came {after.TotalSeconds:F1} s after it");

            });

        }


        /// <summary>
        /// What a session's connection carries besides DSO: an answer nobody waits for any
        /// more, a message too short to be one, an answer that cannot be read. Each is read
        /// to its end, so the stream is still aligned, and none of them ends the session:
        /// the server's next request is answered.
        /// </summary>
        [TestCase("an answer nobody waits for")]
        [TestCase("a message shorter than a header")]
        [TestCase("an answer that cannot be read")]
        [Property("RFC", "8490 §6.3; 7766 §6.2.1.1, §8")]
        public async Task A_Message_The_Client_Cannot_Use_Leaves_The_Session_Standing(String What)
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            switch (What)
            {

                case "an answer nobody waits for":
                    await connection.SendAsync(ScriptedDsoServer.AnswerTo(new RawDnsWriter().
                                                                              Header(0x4D4D, RawDnsFlags.RD, 1, 0, 0, 0).
                                                                              Question("dso.example.", RawDnsType.A, RawDnsClass.IN).
                                                                              ToArray()));
                    break;

                case "a message shorter than a header":
                    await connection.SendAsync([0x4D, 0x4D, 0x81, 0x80, 0x00]);
                    break;

                default:

                    var query = client.Query(DNSServiceName.Parse("dso.example."), TypeA, Step);
                    var raw   = await connection.ReceiveMessageAsync(Step);

                    Assert.That(raw, Is.Not.Null, "the query reaches the server on the session's connection");

                    // The answer announces one record, and ends in the middle of it.
                    await connection.SendAsync(ScriptedDsoServer.AnswerTo(raw!)[..^6]);

                    try { await query; } catch { }

                    break;

            }

            await connection.SendAsync(RawDsoMessage.Request(0x3232, new RawDsoTlv(RawDsoType.Experimental, [1, 2])));

            var answered = await connection.ReceiveMessageAsync(Step);

            Assert.That(answered, Is.Not.Null, $"after {What} the client still reads the session");

            var response = RawDsoMessage.Parse(answered!);

            Assert.Multiple(() => {
                Assert.That(response.MessageId,       Is.EqualTo(0x3232),                         "and answers what the server asks");
                Assert.That(response.RCode,           Is.EqualTo(DSOTYPENI));
                Assert.That(client.DSOSessionState,   Is.EqualTo(DSOSessionStates.Established),   "on the same session");
                Assert.That(server.ConnectionsAccepted, Is.EqualTo(1),                            "and the same connection");
            });

        }


        /// <summary>
        /// The server closes the connection while a query, and not the session, was reading it:
        /// the session is over all the same. RFC 8490 §5.3: "A DSO Session is terminated when
        /// the underlying connection is closed." A session believed in beyond that would keep
        /// the records it was pushed from ever aging.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §5.3; 8765 §6.3.1")]
        public async Task A_Connection_Closed_While_A_Query_Reads_It_Ends_The_Session()
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            var query = client.Query(DNSServiceName.Parse("dso.example."), TypeA, Step);

            Assert.That(await connection.ReceiveMessageAsync(Step), Is.Not.Null, "the query reaches the server on the session's connection");

            // The query waits for its turn to read. The session, which has it, gives it up
            // with the next message: a Keepalive that changes nothing.
            await Task.Delay(TimeSpan.FromMilliseconds(250));
            await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Keepalive(60_000, 60_000)));
            await Task.Delay(TimeSpan.FromMilliseconds(250));

            Assert.That(client.DSOSessionState, Is.EqualTo(DSOSessionStates.Established), "until the connection is closed");

            await connection.DisposeAsync();

            var deadline = DateTime.UtcNow + Step;

            while (client.DSOSessionState == DSOSessionStates.Established && DateTime.UtcNow < deadline)
                await Task.Delay(25);

            Assert.That(client.DSOSessionState, Is.Not.EqualTo(DSOSessionStates.Established), "the session is over with its connection");

            try { await query; } catch { }

        }


        /// <summary>
        /// The idle timeout an edns-tcp-keepalive option gave a connection before a session was
        /// established on it does not end the session: from then on its inactivity timeout is the
        /// Keepalive TLV's (RFC 8490 §7.1.2). Without a session the client closes the connection
        /// before that idle timeout expires (RFC 7828 §3.2.2).
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.2, §7.1.2; 7828 §3.2.2")]
        public async Task An_Idle_Timeout_From_Before_The_Session_Does_Not_End_It(Boolean WithSession)
        {

            await using var server = new ScriptedDsoServer();
            await using var client = ClientOf(server);

            // An OPT record whose one option is edns-tcp-keepalive with a TIMEOUT of 3 seconds.
            var opt        = new RawDnsWriter().Opt(1232, options: [0x00, 0x0B, 0x00, 0x02, 0x00, 0x1E]).ToArray();

            var query      = client.Query(DNSServiceName.Parse("dso.example."), TypeA, Step);
            var connection = await server.NextConnectionAsync(Step);

            Assert.That(connection, Is.Not.Null, "the client connects");

            var raw        = await connection!.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null, "the query reaches the server");

            await connection.SendAsync(ScriptedDsoServer.AnswerTo(raw!, opt));

            Assert.That((await query).Answers, Is.Not.Empty, "and is answered, with an idle timeout of 3 s");

            if (WithSession)
            {

                var establishing = client.EstablishDSOAsync();
                var keepalive    = await connection.ReceiveMessageAsync(Step);

                Assert.That(keepalive, Is.Not.Null, "the session is asked for on that connection");

                await connection.SendAsync(RawDsoMessage.Build(RawDsoMessage.Parse(keepalive!).MessageId,
                                                               [RawDsoTlv.Keepalive(60_000, 60_000)],
                                                               QR: true));

                Assert.That((await establishing.WaitAsync(Step)).IsEstablished, Is.True);

            }

            var after = await connection.ReceiveAsync(TimeSpan.FromMilliseconds(4500));

            Assert.That(after.Outcome,
                        Is.EqualTo(WithSession ? RawStreamOutcome.TimedOut : RawStreamOutcome.Closed),
                        WithSession
                            ? $"1.5 s after that idle timeout the session is still there: its inactivity timeout is a minute - this was {after}"
                            : $"without a session the client closes the connection before the timeout expires - this was {after}");

            if (WithSession)
                await QueryAnswered(client, connection);

        }

        #endregion


    }

}
