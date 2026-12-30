using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// What a client holds between queries, and that it lets go of it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// RFC 7766 §6.2.3 is the reason this is more than tidiness: "To mitigate the
    /// risk of unintentional server overload, DNS clients MUST take care to minimise
    /// the idle time of established DNS-over-TCP sessions made to any individual
    /// server." A client that has been disposed will never send on its connections
    /// again, so every one it still holds is idle for good — and the server at the
    /// other end keeps a socket for a conversation nobody will finish.
    /// </para>
    /// <para>
    /// None of this is reachable through the wire format; it is what the API does
    /// with what it opened. The server here counts the connections its peer ended,
    /// so "the client let go" is something the test observes rather than infers.
    /// </para>
    /// </remarks>
    [TestFixture]
    public class ClientLifecycleTests
    {

        #region Data

        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(2);


        private static Byte[] OneAddress(Byte[] Request)
            => RawDnsResponder.Answer(Request, ($"{RawDnsReader.Parse(Request).Questions[0].Name.Canonical}.", RawDnsType.A, 60, [192, 0, 2, 9]));


        private static DNSClient TcpClientFor(ScriptedTcpServer Server)
            => new (ManualDNSServers:  [
                                           new DNSServerConfig(
                                               IPv4Address.Localhost,
                                               IPPort.Parse((UInt16) Server.Port),
                                               DNSTransport.TCP
                                           )
                                       ],
                    QueryTimeout:      Timeout,
                    UseQueryCache:     false);


        /// <summary>Whether the server saw its peer end a connection within the deadline.</summary>
        private static async Task<Boolean> PeerClosedWithin(ScriptedTcpServer Server, TimeSpan Deadline)
        {

            var until = DateTime.UtcNow + Deadline;

            while (DateTime.UtcNow < until)
            {
                if (Server.ClosedByPeer > 0)
                    return true;
                await Task.Delay(20);
            }

            return Server.ClosedByPeer > 0;

        }

        #endregion


        #region A disposed client closes the connections it pooled

        [Test]
        [Property("RFC", "7766 §6.2.3")]
        public async Task A_Disposed_Client_Closes_The_Connection_It_Kept()
        {

            // The control comes first and is what makes the rest mean anything: after
            // the query the connection is still open, because the client keeps it for
            // the next one. Only then is the client disposed, and the connection has
            // to end with it.
            await using var server = new ScriptedTcpServer(OneAddress);

            var client = TcpClientFor(server);

            await client.Query(DNSServiceName.Parse("pooled.example."), [ DNSResourceRecordTypes.A ], Timeout);

            Assert.That(server.ClosedByPeer, Is.Zero, "the connection is kept for the next query");

            client.Dispose();

            Assert.That(await PeerClosedWithin(server, Timeout), Is.True,
                        "and disposing the client ends it");

        }


        [Test]
        [Property("RFC", "7766 §6.2.3")]
        public async Task An_Asynchronously_Disposed_Client_Closes_The_Connection_It_Kept()
        {

            // DisposeAsync is a second entry point with its own call into the same
            // cleanup, so it is a second chance for the cleanup to be skipped. An
            // `await using` reaches this one and not the other.
            await using var server = new ScriptedTcpServer(OneAddress);

            var client = TcpClientFor(server);

            await client.Query(DNSServiceName.Parse("pooledasync.example."), [ DNSResourceRecordTypes.A ], Timeout);

            Assert.That(server.ClosedByPeer, Is.Zero, "the connection is kept for the next query");

            await client.DisposeAsync();

            Assert.That(await PeerClosedWithin(server, Timeout), Is.True,
                        "and disposing the client asynchronously ends it as well");

        }


        [Test]
        [Property("RFC", "7766 §6.2.3")]
        public async Task Closing_One_Pooled_Connection_Ends_It_And_Says_Whether_There_Was_One()
        {

            // The same cleanup for one server rather than all of them, while the client
            // goes on: for a caller who changed what that server's certificate is held
            // to, or knows it moved. CloseConnection answers whether there was anything
            // to close, and that answer is the caller's only way of telling "closed it"
            // from "there was nothing" - so it is asserted both ways, with the server's
            // own count of ended connections as what makes the first one true.
            await using var server = new ScriptedTcpServer(OneAddress);

            var config = new DNSServerConfig(IPv4Address.Localhost,
                                             IPPort.Parse((UInt16) server.Port),
                                             DNSTransport.TCP);

            var never  = new DNSServerConfig(IPv4Address.Localhost,
                                             IPPort.Parse((UInt16) 53998),
                                             DNSTransport.TCP);

            using var client = TcpClientFor(server);

            Assert.That(client.CloseConnection(config), Is.False,
                        "before the first query there is no connection to the server to close");

            await client.Query(DNSServiceName.Parse("closeone.example."), [ DNSResourceRecordTypes.A ], Timeout);

            Assert.That(server.ClosedByPeer, Is.Zero, "the connection is kept for the next query");

            var closed  = client.CloseConnection(config);
            var ended   = await PeerClosedWithin(server, Timeout);
            var again   = client.CloseConnection(config);
            var other   = client.CloseConnection(never);

            Assert.Multiple(() => {

                Assert.That(closed, Is.True,  "after it there is one, and closing it says so");
                Assert.That(ended,  Is.True,  "and it is closed: the server sees its peer end it");
                Assert.That(again,  Is.False, "closed once, there is nothing left to close");
                Assert.That(other,  Is.False, "and a server this client was never told about has no connection either");

            });

        }

        #endregion


        #region Disposing twice is disposing once

        [Test]
        public async Task Disposing_A_Stream_Client_Twice_Is_Harmless()
        {

            // The IDisposable contract: a second call is to be ignored. It matters
            // more for these two than for most, because a DNSClient disposes the
            // transports it pooled while their creator may dispose them too — two
            // owners, two calls, and the second must not throw out of a cleanup
            // path where nothing is left to catch it.
            await using var tcpServer = new ScriptedTcpServer(OneAddress);
            await using var tlsServer = new ScriptedTlsServer(OneAddress);

            var tcp = new DNSTCPClient(IPv4Address.Localhost,
                                       Port:          IPPort.Parse((UInt16) tcpServer.Port),
                                       QueryTimeout:  Timeout);

            var tls = new DNSTLSClient(IPv4Address.Localhost,
                                       TCPPort:                     IPPort.Parse((UInt16) tlsServer.Port),
                                       QueryTimeout:                Timeout,
                                       RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success());

            // A query first, so that each client has a connection and a keepalive
            // timer to clean up rather than nothing at all.
            await tcp.Query(DNSServiceName.Parse("twice.example."), [ DNSResourceRecordTypes.A ], Timeout);
            await tls.Query(DNSServiceName.Parse("twice.example."), [ DNSResourceRecordTypes.A ], Timeout);

            // The third stream client: a channel and an SSH connection of its own
            // to let go of, and the same two owners.
            await using var sshServer = new ScriptedSshServer(OneAddress);

            var ssh = sshServer.NewClient(Timeout);

            await ssh.Query(DNSServiceName.Parse("twice.example."), [ DNSResourceRecordTypes.A ], Timeout);

            await tcp.DisposeAsync();
            await tls.DisposeAsync();
            await ssh.DisposeAsync();

            Assert.Multiple(() => {
                Assert.That(async () => await tcp.DisposeAsync(), Throws.Nothing, "DNSTCPClient");
                Assert.That(async () => await tls.DisposeAsync(), Throws.Nothing, "DNSTLSClient");
                Assert.That(async () => await ssh.DisposeAsync(), Throws.Nothing, "DNSSSHClient");
            });

        }

        #endregion



        #region A disposed client asks nothing more

        [Test]
        public async Task A_Disposed_Stream_Client_Refuses_A_Query_And_Sends_Nothing()
        {

            // The other half of disposing: what was let go of stays let go of. A
            // query asked of a disposed client is refused with the exception .NET
            // has for exactly that, and it never reaches the server - the client
            // has no connection left and must not open one, because nothing would
            // ever close it again.
            await using var tcpServer = new ScriptedTcpServer(OneAddress);
            await using var tlsServer = new ScriptedTlsServer(OneAddress);

            var tcp = new DNSTCPClient(IPv4Address.Localhost,
                                       Port:          IPPort.Parse((UInt16) tcpServer.Port),
                                       QueryTimeout:  Timeout);

            var tls = new DNSTLSClient(IPv4Address.Localhost,
                                       TCPPort:                     IPPort.Parse((UInt16) tlsServer.Port),
                                       QueryTimeout:                Timeout,
                                       RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success());

            await tcp.Query(DNSServiceName.Parse("before.example."), [ DNSResourceRecordTypes.A ], Timeout);
            await tls.Query(DNSServiceName.Parse("before.example."), [ DNSResourceRecordTypes.A ], Timeout);

            await using var sshServer = new ScriptedSshServer(OneAddress);

            var ssh = sshServer.NewClient(Timeout);

            await ssh.Query(DNSServiceName.Parse("before.example."), [ DNSResourceRecordTypes.A ], Timeout);

            await tcp.DisposeAsync();
            await tls.DisposeAsync();
            await ssh.DisposeAsync();

            Assert.Multiple(() => {

                Assert.That(async () => await ssh.Query(DNSServiceName.Parse("after.example."), [ DNSResourceRecordTypes.A ], Timeout),
                            Throws.InstanceOf<ObjectDisposedException>(), "DNSSSHClient refuses the query");

                Assert.That(sshServer.Requests.Count,     Is.EqualTo(1), "and nothing more reached the SSH server's subsystem");
                Assert.That(sshServer.ChannelsOpened,     Is.EqualTo(1), "on no further channel");
                Assert.That(sshServer.ConnectionCount,    Is.EqualTo(1), "of no further connection");

                Assert.That(async () => await tcp.Query(DNSServiceName.Parse("after.example."), [ DNSResourceRecordTypes.A ], Timeout),
                            Throws.InstanceOf<ObjectDisposedException>(), "DNSTCPClient refuses the query");

                Assert.That(async () => await tls.Query(DNSServiceName.Parse("after.example."), [ DNSResourceRecordTypes.A ], Timeout),
                            Throws.InstanceOf<ObjectDisposedException>(), "DNSTLSClient refuses the query");

                Assert.That(tcpServer.Requests.Count, Is.EqualTo(1), "and nothing more reached the TCP server");
                Assert.That(tlsServer.Requests.Count, Is.EqualTo(1), "nor the DoT server");

            });

        }


        [Test]
        public async Task A_Disposed_Doh_Client_Refuses_A_Query_And_Sends_Nothing()
        {

            // The same for DoH, whose connection is an HTTP one and whose disposal is
            // its own. A DoH client that had let go of its connection and then took a
            // query anyway would connect again to ask it - and that connection would
            // belong to a client nobody will dispose a second time.
            await using var server = new ScriptedDoHServer(OneAddress);

            var doh = new DNSHTTPSClient(org.GraphDefined.Vanaheimr.Hermod.HTTP.URL.Parse(server.Url),
                                         QueryTimeout: Timeout);

            await doh.Query(DNSServiceName.Parse("before.example."), [ DNSResourceRecordTypes.A ], Timeout);

            await doh.DisposeAsync();

            Assert.Multiple(() => {

                Assert.That(async () => await doh.Query(DNSServiceName.Parse("after.example."), [ DNSResourceRecordTypes.A ], Timeout),
                            Throws.InstanceOf<ObjectDisposedException>(), "DNSHTTPSClient refuses the query");

                Assert.That(server.Exchanges.Count, Is.EqualTo(1), "and nothing more reached the DoH server");

            });

        }

        #endregion


        #region A connection that was never made is not held

        [TestCaseSource(typeof(StreamScriptServer), nameof(StreamScriptServer.Transports))]
        public async Task A_Stream_Client_Whose_Connection_Was_Refused_Connects_For_The_Next_Query(String Transport)
        {

            // Nothing listens on the port when the first query is asked, so its
            // connection is refused. What the refused connect leaves behind is a
            // socket that never connected, and a client that takes it for a
            // connection it already has writes the next query into it - and fails
            // that one too, and every one after it, for as long as it lives. The
            // server is up by the time of the second query, and the second query
            // has to find it.
            var timeout = TimeSpan.FromSeconds(6);

            var probe   = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            probe.Start();
            var port    = ((System.Net.IPEndPoint) probe.LocalEndpoint).Port;
            probe.Stop();

            await using var client = StreamScriptServer.NewClient(Transport, port, timeout);

            var refused  = await client.Query(DNSServiceName.Parse("refused.example."),  [ DNSResourceRecordTypes.A ], timeout);

            await using var server = new StreamScriptServer(Transport, (connection, query) => connection.Answer(query), Port: port);

            var answered = await client.Query(DNSServiceName.Parse("answered.example."), [ DNSResourceRecordTypes.A ], timeout);

            Assert.Multiple(() => {

                Assert.That(refused.IsValid,                                     Is.False,       "nothing listened when the first query was asked");
                Assert.That(answered.IsValid && answered.Answers.Count() == 1,   Is.True,        "the next query connected and was answered");
                Assert.That(server.ConnectionCount,                              Is.EqualTo(1),  "on a connection it made for itself");

            });

        }

        #endregion


        #region A datagram client has no connection to report

        [Test]
        [Property("RFC", "768")]
        public async Task A_Udp_Client_Never_Claims_A_Connection()
        {

            // UDP has no connection, and this client opens a fresh socket for each
            // query and closes it with the answer. A caller reading IsConnected to
            // decide whether to reconnect, or whether a query is in flight, would be
            // told something no socket of this client ever was.
            await using var server = new ScriptedUdpServer(OneAddress);

            await using var client = new DNSUDPClient(IPv4Address.Localhost,
                                                      IPPort.Parse((UInt16) server.Port),
                                                      QueryTimeout: Timeout);

            var before = client.IsConnected;

            var info   = await client.Query(DNSServiceName.Parse("datagram.example."), [ DNSResourceRecordTypes.A ], Timeout);

            Assert.Multiple(() => {
                Assert.That(info.Answers.Count(), Is.EqualTo(1),  "the query was answered");
                Assert.That(before,               Is.False,       "not connected before it");
                Assert.That(client.IsConnected,   Is.False,       "and not connected after it either");
            });

        }

        #endregion


        #region A query whose client goes away

        [TestCaseSource(typeof(TransportPeers), nameof(TransportPeers.Transports))]
        public async Task A_Query_Whose_Client_Is_Disposed_Ends_As_A_Failure(String Transport)
        {

            // Disposing a client is how a caller says it wants no more answers from
            // it, and a query still in flight is owed one about that: it failed, and
            // it did not run out of time. The stream clients threw
            // ObjectDisposedException out of the query instead - DisposeAsync
            // disposed the lock the query held, and releasing it on the way out threw
            // - and UDP, whose query has a socket of its own, carried on to the end of
            // its deadline and called that a timeout.
            var deadline = TimeSpan.FromSeconds(6);

            await using var peer = TransportPeers.Silent(Transport, deadline);

            var clock = System.Diagnostics.Stopwatch.StartNew();
            var query = peer.Client.Query(DNSServiceName.Parse("abandoned.example."), [ DNSResourceRecordTypes.A ], deadline);

            // Disposed before the server has the question, this would be a test of a
            // query that never left.
            Assert.That(await peer.SawAQueryWithin(TimeSpan.FromSeconds(3)), Is.True, "the query reached the server");

            await peer.Client.DisposeAsync();

            DNSInfo? info = null;

            Assert.That(async () => info = await query, Throws.Nothing, "the query comes back rather than throwing");

            clock.Stop();

            Assert.Multiple(() => {
                Assert.That(info!.IsValid,  Is.False,                    "without an answer");
                Assert.That(info.IsTimeout, Is.False,                    "and not as a timeout: the client went away, the deadline did not pass");
                Assert.That(clock.Elapsed,  Is.LessThan(deadline / 2),   "and at once rather than at the deadline");
                Assert.That(info.Runtime,   Is.LessThan(deadline / 2),   "which is what its runtime says, too");
            });

        }

        #endregion

    }

}
