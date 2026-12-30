using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// DNS Stateful Operations (RFC 8490) on Hermod's TLS client: what
    /// <see cref="DsoClientTests"/> judges over TCP and the TLS client does in code of
    /// its own - how it ends a session, and on which connection it sends an
    /// edns-tcp-keepalive option.
    /// </summary>
    /// <remarks>
    /// A FIN and an RST are told apart beneath TLS, at the socket: RFC 8490 §5.3 makes
    /// the one a graceful close and the other a forcible abort for TLS as for TCP.
    /// </remarks>
    [TestFixture]
    [Parallelizable(ParallelScope.Children)]
    [Property("RFC", "8490")]
    public class DsoOverTlsClientTests
    {

        #region Helpers

        private static readonly TimeSpan Step = TimeSpan.FromSeconds(5);

        private static readonly DNSResourceRecordTypes[] TypeA = [ DNSResourceRecordTypes.A ];

        private const UInt16 EdnsTcpKeepaliveCode = 11;

        private static DNSTLSClient ClientOf(ScriptedDsoServer Server)

            => new (IPv4Address.Localhost,
                    TCPPort:                     IPPort.Parse((UInt16) Server.Port),
                    QueryTimeout:                Step,
                    RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success());

        /// <summary>
        /// Establish a session on the connection given, or on the one the client makes.
        /// </summary>
        private static async Task<RawStreamConnection> Established(ScriptedDsoServer     Server,
                                                                   DNSTLSClient          Client,
                                                                   RawStreamConnection?  On            = null,
                                                                   UInt32                InactivityMs  = 60_000)
        {

            var establishing = Client.EstablishDSOAsync();
            var connection   = On ?? await Server.NextConnectionAsync(Step);

            Assert.That(connection, Is.Not.Null, "the client connects over TLS to establish a session");

            var raw = await connection!.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null, "and sends a message");
            Assert.That(RawDsoMessage.IsDso(raw!), Is.True, "a DSO message (OPCODE 6)");

            await connection.SendAsync(RawDsoMessage.Build(RawDsoMessage.Parse(raw!).MessageId,
                                                           [ RawDsoTlv.Keepalive(InactivityMs, 3_600_000) ],
                                                           QR: true));

            Assert.That((await establishing.WaitAsync(Step)).IsEstablished, Is.True, "the session is established");

            return connection;

        }

        /// <summary>
        /// Ask a query, answer it on the connection given or on the one the client makes,
        /// and say whether it carried an edns-tcp-keepalive option.
        /// </summary>
        private static async Task<(RawStreamConnection Connection, Boolean CarriesKeepalive)> QueryAnswered(ScriptedDsoServer     Server,
                                                                                                            DNSTLSClient          Client,
                                                                                                            RawStreamConnection?  On = null)
        {

            var query      = Client.Query(DNSServiceName.Parse("dso.example."), TypeA, Step);
            var connection = On ?? await Server.NextConnectionAsync(Step);

            Assert.That(connection, Is.Not.Null, "the client connects");

            var raw        = await connection!.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null, "the query reaches the server");
            Assert.That(RawDsoMessage.IsDso(raw!), Is.False, "as an ordinary query");

            await connection.SendAsync(ScriptedDsoServer.AnswerTo(raw!));

            Assert.That((await query).Answers, Is.Not.Empty, "and is answered");

            return (connection,
                    RawDnsReader.Parse(raw!).Edns?.Options.Any(option => option.Code == EdnsTcpKeepaliveCode) == true);

        }

        #endregion


        #region A_Fatal_Error_On_A_Session_Resets_The_Connection

        /// <summary>
        /// RFC 8490 §5.5.2 and §5.3: a DSO response with a MESSAGE ID nobody asked with is
        /// a fatal error, upon which the client forcibly aborts the connection - an RST - and
        /// says nothing before it. The next query is asked on a new connection.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §5.3, §5.5.2")]
        public async Task A_Fatal_Error_On_A_Session_Resets_The_Connection()
        {

            await using var server = new ScriptedDsoServer(Tls: true);
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            await connection.SendAsync(RawDsoMessage.Build(0x7A7A, [ RawDsoTlv.Keepalive(60_000, 60_000) ], QR: true));

            var (end, before) = await connection.ReceiveEndAsync(Step);

            Assert.Multiple(() => {
                Assert.That(before,       Is.Empty,                            "the client answers nothing");
                Assert.That(end.Outcome,  Is.EqualTo(RawStreamOutcome.Reset),  $"and forcibly aborts the connection, which §5.3 says is a TCP RST - this was {end}");
            });

            await QueryAnswered(server, client);

            Assert.That(server.ConnectionsAccepted, Is.EqualTo(2), "the query after it is asked on a connection of its own");

        }

        #endregion

        #region A_Retry_Delay_Closes_The_Connection_Gracefully

        /// <summary>
        /// RFC 8490 §6.6.1: upon a Retry Delay the client closes the connection gracefully,
        /// which §5.3 tells from an abort: no RST.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §5.3, §6.6.1")]
        public async Task A_Retry_Delay_Closes_The_Connection_Gracefully()
        {

            await using var server = new ScriptedDsoServer(Tls: true);
            await using var client = ClientOf(server);

            var connection = await Established(server, client);

            await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.RetryDelay(30_000)));

            var (end, before) = await connection.ReceiveEndAsync(Step);

            Assert.Multiple(() => {
                Assert.That(before,       Is.Empty,                             "the client does not answer a Retry Delay (§7.2.1)");
                Assert.That(end.Outcome,  Is.EqualTo(RawStreamOutcome.Closed),  $"and closes the connection gracefully - this was {end}");
            });

        }

        #endregion

        #region An_Idle_Session_Is_Closed_Gracefully

        /// <summary>
        /// RFC 8490 §6.4.1: the client closes a session gracefully once the inactivity timeout
        /// has elapsed. The query after it is asked on a new connection.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §5.3, §6.4.1")]
        public async Task An_Idle_Session_Is_Closed_Gracefully()
        {

            await using var server = new ScriptedDsoServer(Tls: true);
            await using var client = ClientOf(server);

            var connection = await Established(server, client, InactivityMs: 1_000);
            var (end, _)   = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(10));

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed), $"a graceful close, not an RST - this was {end}");

            await QueryAnswered(server, client);

            Assert.That(server.ConnectionsAccepted, Is.EqualTo(2), "the query after it is asked on a connection of its own");

        }

        #endregion

        #region The_Edns_Tcp_Keepalive_Option_Is_Left_Out_On_A_Session_And_Nowhere_Else

        /// <summary>
        /// RFC 8490 §7.1.2: from the first DSO message on, no edns-tcp-keepalive option goes
        /// out on that connection. It does go out before - and again on the next connection,
        /// where no DSO message was sent, although the query is made while the client still
        /// remembers the one before.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §7.1.2, 7828 §3.2.1")]
        public async Task The_Edns_Tcp_Keepalive_Option_Is_Left_Out_On_A_Session_And_Nowhere_Else()
        {

            await using var server = new ScriptedDsoServer(Tls: true);
            await using var client = ClientOf(server);

            client.EDNSOptions.Add(new EDNSKeepaliveOption());

            var (first, before)  = await QueryAnswered(server, client);

            Assert.That(before, Is.True, "without a session the client sends the option it was told to");

            await Established(server, client, On: first);

            var (_, onSession)   = await QueryAnswered(server, client, On: first);

            Assert.That(onSession, Is.False, "once a DSO message was sent on the connection, no query on it carries the option (§7.1.2)");

            first.CloseGracefully();

            Assert.That((await first.ReceiveEndAsync(Step)).End.Outcome, Is.Not.EqualTo(RawStreamOutcome.TimedOut), "the client lets go of the connection the server closed");

            var (_, after)       = await QueryAnswered(server, client);

            Assert.Multiple(() => {
                Assert.That(server.ConnectionsAccepted,  Is.EqualTo(2),  "the next query is asked on a new connection");
                Assert.That(after,                       Is.True,        "on which no DSO message was sent: the option is back");
            });

        }

        #endregion

    }

}
