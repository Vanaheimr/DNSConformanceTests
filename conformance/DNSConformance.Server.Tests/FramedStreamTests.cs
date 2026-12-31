using System.Collections.Concurrent;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Server.Tests
{

    /// <summary>
    /// The two-octet length of RFC 1035 §4.2.2 where it says something no DNS
    /// message can have, and what a request handler is told about the stream its
    /// request came over.
    /// </summary>
    /// <remarks>
    /// Over TCP and TLS Hermod's server passes over a length of zero and goes on.
    /// No RFC asks for that and none forbids it: the length says where the next
    /// message begins, so the stream is still aligned. A channel of an SSH
    /// connection ends instead (white paper "DNS over SSH", section 3.5). The caller
    /// of <see cref="DNSServer.ServeFramedStreamAsync"/> says which of the two a
    /// transport of its own wants, and gets the behaviour of TCP when it says nothing.
    /// </remarks>
    [TestFixture]
    [Property("RFC", "1035 §4.2.2")]
    public class FramedStreamTests
    {

        #region Data

        private static readonly TimeSpan Answer = TimeSpan.FromSeconds(5);

        private static Byte[] Query(UInt16 Id)
            => RawDnsWriter.Query(Id, ZoneFixtures.AName, RawDnsType.A);

        /// <summary>The standard zone, and a note of what each request was said to have come over.</summary>
        private sealed class Noting(ConcurrentQueue<(Boolean OverStream, Boolean OverHTTP)> Seen) : IDNSRequestHandler
        {

            private readonly AuthoritativeDNSRequestHandler zone = new (ZoneFixtures.CreateStandardZone());

            public Task<DNSResponse?> ProcessDNSRequest(DNSPacket Request, CancellationToken CancellationToken = default)
            {
                Seen.Enqueue((Request.OverStream, Request.OverHTTP));
                return zone.ProcessDNSRequest(Request, CancellationToken);
            }

        }

        /// <summary>
        /// A connection over loopback whose far end is handed to
        /// <see cref="DNSServer.ServeFramedStreamAsync"/>, as a transport of the
        /// caller's own would be.
        /// </summary>
        private sealed class ServedStream : IAsyncDisposable
        {

            private readonly TcpListener              listener  = new (System.Net.IPAddress.Loopback, 0);
            private readonly CancellationTokenSource  cts       = new ();
            private          TcpClient                accepted  = null!;

            public RawStreamConnection  Connection  { get; private set; } = null!;

            /// <summary>What became of the stream at the server.</summary>
            public Task                 Served      { get; private set; } = Task.CompletedTask;

            public static async Task<ServedStream> OpenAsync(Func<Stream, IPSocket, IPSocket, CancellationToken, Task> Serve)
            {

                var served = new ServedStream();

                served.listener.Start();

                var port          = (UInt16) ((System.Net.IPEndPoint) served.listener.LocalEndpoint).Port;
                var accepting     = served.listener.AcceptTcpClientAsync();

                served.Connection = await RawStreamConnection.ConnectAsync(port);
                served.accepted   = await accepting;
                served.Served     = Serve(served.accepted.GetStream(),
                                          new IPSocket(IPv4Address.Localhost, IPPort.Parse(port)),
                                          new IPSocket(IPv4Address.Localhost, IPPort.Parse((UInt16) ((System.Net.IPEndPoint) served.accepted.Client.RemoteEndPoint!).Port)),
                                          served.cts.Token);

                return served;

            }

            public async ValueTask DisposeAsync()
            {

                await Connection.DisposeAsync();
                await cts.CancelAsync();

                try
                {
                    await Served.WaitAsync(TimeSpan.FromSeconds(5));
                }
                catch (Exception e) when (e is OperationCanceledException or IOException or TimeoutException or InvalidDataException or EndOfStreamException)
                { }

                accepted.Dispose();
                listener.Stop();
                cts.     Dispose();

            }

        }

        private static DNSServer NeverStarted()

            => new (new AuthoritativeDNSRequestHandler(ZoneFixtures.CreateStandardZone()),
                    new DNSServerOptions {
                        EnableUDPUnicast    = false,
                        EnableUDPMulticast  = false,
                        EnableTCPUnicast    = false,
                        EnableDNSPush       = true
                    });

        private static async Task AssertAnswered(RawStreamConnection Connection, UInt16 Id, String Because)
        {

            var raw = await Connection.ReceiveMessageAsync(Answer);

            Assert.That(raw, Is.Not.Null, Because);

            var response = RawDnsReader.Parse(raw!);

            Assert.Multiple(() => {
                Assert.That(response.Id,      Is.EqualTo(Id), Because);
                Assert.That(response.Answers, Is.Not.Empty,   Because);
            });

        }

        #endregion


        #region A_Length_Of_Zero_Over_TCP_Is_Passed_Over()

        [Test]
        public async Task A_Length_Of_Zero_Over_TCP_Is_Passed_Over()
        {

            await using var server     = await HermodServerFixture.StartAsync();
            await using var connection = await RawStreamConnection.ConnectAsync(server.TcpPort);

            Assert.That(await connection.SendRawAsync([ 0x00, 0x00 ]), Is.True);
            Assert.That(await connection.SendAsync(Query(0x1001)),     Is.True);

            await AssertAnswered(connection, 0x1001, "the query after a length of zero is answered on the same connection");

        }

        #endregion

        #region A_Stream_Of_The_Callers_Own_Is_Served_As_TCP_Is_Unless_Told_Otherwise()

        [Test]
        [Property("RFC", "8765 §5")]
        public async Task A_Stream_Of_The_Callers_Own_Is_Served_As_TCP_Is_Unless_Told_Otherwise()
        {

            var server = NeverStarted();

            await using var plain = await ServedStream.OpenAsync(
                                        (stream, local, remote, token) => server.ServeFramedStreamAsync(stream, local, remote, "TEST", CancellationToken: token)
                                    );

            await plain.Connection.SendRawAsync([ 0x00, 0x00 ]);
            await plain.Connection.SendAsync(Query(0x1101));

            await AssertAnswered(plain.Connection, 0x1101, "a length of zero is passed over, as over TCP");

            // RFC 8765 §5: TLS is REQUIRED. A stream nobody called secure is not.
            await plain.Connection.SendAsync(RawDsoMessage.Request(0x1102, RawDsoTlv.Subscribe(ZoneFixtures.MultiName, RawDnsType.A)));

            var refused = await plain.Connection.ReceiveMessageAsync(Answer);

            Assert.That(refused, Is.Not.Null, "the SUBSCRIBE is answered");
            Assert.That(RawDsoMessage.Parse(refused!).RCode, Is.Not.Zero,
                        "a stream that was not said to be secure takes no subscription (RFC 8765 §5)");

            // The control: the same SUBSCRIBE where the caller says that it is.
            await using var secure = await ServedStream.OpenAsync(
                                         (stream, local, remote, token) => server.ServeFramedStreamAsync(stream, local, remote, "TEST", Secure: true, CancellationToken: token)
                                     );

            await secure.Connection.SendAsync(RawDsoMessage.Request(0x1103, RawDsoTlv.Subscribe(ZoneFixtures.MultiName, RawDnsType.A)));

            var granted = await secure.Connection.ReceiveMessageAsync(Answer);

            Assert.That(granted, Is.Not.Null);
            Assert.That(RawDsoMessage.Parse(granted!).RCode, Is.Zero, "and one that was does");

        }

        #endregion

        #region Twelve_Octets_Are_A_Message_And_Eleven_Are_A_Protocol_Error()

        [Test]
        [Property("RFC",   "1035 §4.1.1")]
        [Property("Paper", "DNS over SSH §3.5")]
        public async Task Twelve_Octets_Are_A_Message_And_Eleven_Are_A_Protocol_Error()
        {

            // The header is twelve octets, and a message may be nothing else: its
            // four counts are zero. It asks nothing, but the server can tell whom to
            // answer. One octet less, and there is no header to read.
            var server = NeverStarted();

            await using var strict = await ServedStream.OpenAsync(
                                         (stream, local, remote, token) => server.ServeFramedStreamAsync(stream, local, remote, "TEST", EndOnProtocolError: true, CancellationToken: token)
                                     );

            var header = new RawDnsWriter().Header(0x1201, 0, 0, 0, 0, 0).ToArray();

            Assert.That(header, Has.Length.EqualTo(12));

            await strict.Connection.SendAsync(header);
            await strict.Connection.SendAsync(Query(0x1202));

            var first = await strict.Connection.ReceiveMessageAsync(Answer);

            Assert.That(first, Is.Not.Null, "a header alone does not end the stream");

            // Whether the header alone gets an answer is not what is asked here.
            if (RawDnsReader.Parse(first!).Id == 0x1201)
                await AssertAnswered(strict.Connection, 0x1202, "nor does it keep the next query from its answer");
            else
                Assert.That(RawDnsReader.Parse(first!).Id, Is.EqualTo(0x1202));

            await strict.Connection.SendAsync(header[..11]);

            await Assert.ThrowsAsync<InvalidDataException>(() => strict.Served.WaitAsync(Answer),
                                                           "eleven octets cannot hold a header: the stream ends");

        }

        #endregion

        #region A_Request_Handler_Is_Told_What_A_Request_Came_Over()

        [Test]
        [Property("RFC", "7766 §5")]
        public async Task A_Request_Handler_Is_Told_What_A_Request_Came_Over()
        {

            // A handler of the caller's own decides by it whether an answer has to
            // fit a datagram, and a forwarding one whether to ask on over a stream.
            var seen = new ConcurrentQueue<(Boolean OverStream, Boolean OverHTTP)>();

            await using var server = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions {
                                                                              Handler = _ => new Noting(seen)
                                                                          });

            Assert.That(await RawDnsProbe.UdpAsync(server.UdpPort, Query(0x1301)), Is.Not.Null);
            Assert.That(await RawDnsProbe.TcpAsync(server.TcpPort, Query(0x1302)), Is.Not.Null);

            Assert.That(seen, Is.EqualTo(new[] { (false, false), (true, false) }),
                        "(over a stream, over HTTP), first for the datagram, then for the TCP connection");

        }

        #endregion

    }

}
