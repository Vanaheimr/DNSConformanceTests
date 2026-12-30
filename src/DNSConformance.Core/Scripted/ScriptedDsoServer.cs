using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;

using DNSConformance.Core.RawDns;

namespace DNSConformance.Core.Scripted
{

    /// <summary>
    /// A loopback TCP listener that hands every connection it accepts to the
    /// test as a <see cref="RawStreamConnection"/>, so that a test plays a DSO
    /// server (RFC 8490) message by message: it reads what the client sends,
    /// answers or sends unasked, closes with a FIN or aborts with an RST, and
    /// sees how the client ended the connection.
    /// </summary>
    public sealed class ScriptedDsoServer : IAsyncDisposable
    {

        private readonly TcpListener                   listener;
        private readonly Channel<RawStreamConnection>  accepted = Channel.CreateUnbounded<RawStreamConnection>();
        private readonly List<RawStreamConnection>     all      = [];
        private readonly CancellationTokenSource       stop     = new ();
        private readonly Task                          acceptLoop;

        private Int32 connections;

        public Int32 Port { get; }

        /// <summary>
        /// How many connections the client made.
        /// </summary>
        public Int32 ConnectionsAccepted
            => Volatile.Read(ref connections);

        public ScriptedDsoServer()
        {

            listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();

            Port       = ((IPEndPoint) listener.LocalEndpoint).Port;
            acceptLoop = Task.Run(AcceptAll);

        }

        private async Task AcceptAll()
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {

                    var tcp        = await listener.AcceptTcpClientAsync(stop.Token);
                    var connection = RawStreamConnection.Accepted(tcp);

                    lock (all)
                        all.Add(connection);

                    Interlocked.Increment(ref connections);
                    accepted.Writer.TryWrite(connection);

                }
            }
            catch (Exception e) when (e is OperationCanceledException or SocketException or ObjectDisposedException)
            { }
        }

        /// <summary>
        /// The next connection the client makes, or null if it makes none in time.
        /// </summary>
        public async Task<RawStreamConnection?> NextConnectionAsync(TimeSpan Timeout)
        {

            using var cts = new CancellationTokenSource(Timeout);

            try
            {
                return await accepted.Reader.ReadAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                return null;
            }

        }


        /// <summary>
        /// An ordinary answer to an ordinary query: the question echoed and one A
        /// record, 192.0.2.7.
        /// </summary>
        public static Byte[] AnswerTo(Byte[] Query, Byte[]? OptRecord = null)
        {

            var query    = RawDnsReader.Parse(Query);
            var question = query.Questions[0];

            var writer = new RawDnsWriter()
                            .Header(query.Id,
                                    (UInt16) (RawDnsFlags.QR | RawDnsFlags.RD | RawDnsFlags.RA),
                                    1,
                                    (UInt16) (question.Type == RawDnsType.A ? 1 : 0),
                                    0,
                                    (UInt16) (OptRecord is null ? 0 : 1))
                            .Question(question.Name.Presentation, question.Type, question.Class);

            if (question.Type == RawDnsType.A)
                writer.RR(question.Name.Presentation, RawDnsType.A, RawDnsClass.IN, 300, [192, 0, 2, 7]);

            if (OptRecord is not null)
                writer.Bytes(OptRecord);

            return writer.ToArray();

        }


        public async ValueTask DisposeAsync()
        {

            stop.Cancel();
            listener.Stop();

            try { await acceptLoop; } catch { }

            RawStreamConnection[] connections;

            lock (all)
                connections = [.. all];

            foreach (var connection in connections)
                await connection.DisposeAsync();

            stop.Dispose();

        }

    }

}
