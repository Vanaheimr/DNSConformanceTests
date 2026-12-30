using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;

namespace DNSConformance.Core
{

    /// <summary>
    /// What a raw stream connection saw next.
    /// </summary>
    public enum RawStreamOutcome
    {

        /// <summary>A whole message, its two-octet length prefix removed.</summary>
        Message,

        /// <summary>The other side closed gracefully: a FIN, for TLS after its close_notify.</summary>
        Closed,

        /// <summary>The other side forcibly aborted: a TCP RST.</summary>
        Reset,

        /// <summary>Nothing within the time given.</summary>
        TimedOut

    }


    /// <summary>
    /// One thing seen on a raw stream connection.
    /// </summary>
    public sealed record RawStreamEvent(RawStreamOutcome Outcome, Byte[]? Message = null, String? Detail = null)
    {
        public override String ToString()
            => Outcome == RawStreamOutcome.Message
                   ? $"a message of {Message!.Length} octets"
                   : Detail is null ? Outcome.ToString() : $"{Outcome} ({Detail})";
    }


    /// <summary>
    /// A TCP or TLS connection to a DNS server that speaks RFC 1035 §4.2.2
    /// framing and nothing else, so that a DSO session (RFC 8490) is judged on
    /// the octets alone. It reads all the time, so that a message is never lost
    /// to a timeout, and it tells a graceful close (FIN) from a forcible abort
    /// (RST), which RFC 8490 §5.3 makes two different things.
    /// </summary>
    public sealed class RawStreamConnection : IAsyncDisposable
    {

        private readonly TcpClient                tcp;
        private readonly Stream                   stream;
        private readonly Channel<RawStreamEvent>  received = Channel.CreateUnbounded<RawStreamEvent>();
        private readonly CancellationTokenSource  stop     = new ();
        private readonly Task                     reader;
        private readonly SemaphoreSlim            writeLock = new (1, 1);

        private RawStreamConnection(TcpClient Tcp, Stream Stream)
        {
            tcp     = Tcp;
            stream  = Stream;
            reader  = Task.Run(ReadAll);
        }


        /// <summary>
        /// Connect over TCP, or over TLS when <paramref name="Tls"/> is set, with
        /// any certificate accepted: the suite's servers present their own.
        /// </summary>
        public static async Task<RawStreamConnection> ConnectAsync(Int32    Port,
                                                                   Boolean  Tls   = false,
                                                                   String   Host  = "127.0.0.1")
        {

            var tcp = new TcpClient { NoDelay = true };

            await tcp.ConnectAsync(IPAddress.Parse(Host), Port);

            Stream stream = tcp.GetStream();

            if (Tls)
            {

                var ssl = new SslStream(stream, false, (_, _, _, _) => true);

                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                                                         TargetHost = "localhost",
                                                         ApplicationProtocols = [ new SslApplicationProtocol("dot") ]
                                                     });

                stream = ssl;

            }

            return new RawStreamConnection(tcp, stream);

        }


        /// <summary>
        /// The server's end of a connection a listener accepted.
        /// </summary>
        public static RawStreamConnection Accepted(TcpClient Tcp)
        {
            Tcp.NoDelay = true;
            return new RawStreamConnection(Tcp, Tcp.GetStream());
        }

        /// <summary>
        /// The server's end of a TLS connection a listener accepted, once its
        /// handshake is done.
        /// </summary>
        public static async Task<RawStreamConnection> AcceptedOverTLSAsync(TcpClient          Tcp,
                                                                           X509Certificate2   Certificate,
                                                                           CancellationToken  CancellationToken = default)
        {

            Tcp.NoDelay = true;

            var ssl = new SslStream(Tcp.GetStream(), false);

            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions {
                                                    ServerCertificate          = Certificate,
                                                    ClientCertificateRequired  = false
                                                },
                                                CancellationToken);

            return new RawStreamConnection(Tcp, ssl);

        }


        /// <summary>
        /// Close gracefully: a FIN (RFC 8490 §5.3). The connection still reads
        /// what the other side sends until it closes too.
        /// </summary>
        public void CloseGracefully()
        {
            try { tcp.Client.Shutdown(SocketShutdown.Send); }
            catch (Exception e) when (e is SocketException or ObjectDisposedException) { }
        }

        /// <summary>
        /// Forcibly abort: a TCP RST (RFC 8490 §5.3). The socket itself is closed
        /// with a linger time of zero; closing the stream around it would shut it
        /// down first, and the shutdown sends a FIN.
        /// </summary>
        public void Reset()
        {
            try
            {
                tcp.Client.LingerState = new LingerOption(true, 0);
                tcp.Client.Close(0);
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException) { }
        }


        /// <summary>
        /// Send one message with its two-octet length prefix, in one write.
        /// Whether it could be written at all.
        /// </summary>
        public async Task<Boolean> SendAsync(Byte[] Message)
        {

            var framed = new Byte[Message.Length + 2];
            framed[0]  = (Byte) (Message.Length >> 8);
            framed[1]  = (Byte)  Message.Length;
            Message.CopyTo(framed, 2);

            return await SendRawAsync(framed);

        }

        /// <summary>
        /// Send octets exactly as given.
        /// </summary>
        public async Task<Boolean> SendRawAsync(Byte[] Octets)
        {

            await writeLock.WaitAsync();

            try
            {
                await stream.WriteAsync(Octets);
                await stream.FlushAsync();
                return true;
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or SocketException)
            {
                return false;
            }
            finally
            {
                writeLock.Release();
            }

        }


        /// <summary>
        /// The next thing the connection saw, or <see cref="RawStreamOutcome.TimedOut"/>.
        /// After a close or a reset every later call says the same.
        /// </summary>
        public async Task<RawStreamEvent> ReceiveAsync(TimeSpan Timeout)
        {

            using var cts = new CancellationTokenSource(Timeout);

            try
            {

                var next = await received.Reader.ReadAsync(cts.Token);

                // An end stays an end for whoever asks next.
                if (next.Outcome is RawStreamOutcome.Closed or RawStreamOutcome.Reset)
                    received.Writer.TryWrite(next);

                return next;

            }
            catch (OperationCanceledException)
            {
                return new RawStreamEvent(RawStreamOutcome.TimedOut);
            }
            catch (ChannelClosedException)
            {
                return new RawStreamEvent(RawStreamOutcome.Closed);
            }

        }

        /// <summary>
        /// The next message, skipping none; null when the connection ended or
        /// nothing came.
        /// </summary>
        public async Task<Byte[]?> ReceiveMessageAsync(TimeSpan Timeout)
            => (await ReceiveAsync(Timeout)) is { Outcome: RawStreamOutcome.Message } e ? e.Message : null;

        /// <summary>
        /// Wait until the connection ends, skipping messages; what ended it, or
        /// <see cref="RawStreamOutcome.TimedOut"/>, and how many messages came first.
        /// </summary>
        public async Task<(RawStreamEvent End, List<Byte[]> MessagesBefore)> ReceiveEndAsync(TimeSpan Timeout)
        {

            var deadline = DateTime.UtcNow + Timeout;
            var messages = new List<Byte[]>();

            while (true)
            {

                var left = deadline - DateTime.UtcNow;
                var next = await ReceiveAsync(left > TimeSpan.Zero ? left : TimeSpan.FromMilliseconds(1));

                if (next.Outcome != RawStreamOutcome.Message)
                    return (next, messages);

                messages.Add(next.Message!);

            }

        }


        private async Task ReadAll()
        {

            var prefix = new Byte[2];

            try
            {

                while (!stop.IsCancellationRequested)
                {

                    if (!await ReadExactly(prefix))
                        break;

                    var message = new Byte[prefix[0] << 8 | prefix[1]];

                    if (!await ReadExactly(message))
                    {
                        received.Writer.TryWrite(new RawStreamEvent(RawStreamOutcome.Closed, Detail: "in the middle of a message"));
                        return;
                    }

                    received.Writer.TryWrite(new RawStreamEvent(RawStreamOutcome.Message, message));

                }

                received.Writer.TryWrite(new RawStreamEvent(RawStreamOutcome.Closed));

            }
            catch (Exception e) when (IsReset(e))
            {
                received.Writer.TryWrite(new RawStreamEvent(RawStreamOutcome.Reset));
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException or SocketException)
            {
                // TLS without a close_notify, or our own dispose: an end, but not a reset.
                received.Writer.TryWrite(new RawStreamEvent(RawStreamOutcome.Closed, Detail: e.GetType().Name + ": " + e.Message));
            }

        }

        private async Task<Boolean> ReadExactly(Byte[] Buffer)
        {

            var filled = 0;

            while (filled < Buffer.Length)
            {

                var read = await stream.ReadAsync(Buffer.AsMemory(filled), stop.Token);

                if (read == 0)
                    return false;

                filled += read;

            }

            return true;

        }

        private static Boolean IsReset(Exception e)
        {

            for (Exception? x = e; x is not null; x = x.InnerException)
                if (x is SocketException { SocketErrorCode: SocketError.ConnectionReset })
                    return true;

            return false;

        }


        private Int32 disposed;

        public async ValueTask DisposeAsync()
        {

            if (Interlocked.Exchange(ref disposed, 1) == 1)
                return;

            stop.Cancel();

            try { stream.Dispose(); } catch { }
            tcp.Dispose();

            try { await reader; } catch { }

            stop.Dispose();
            writeLock.Dispose();

        }

    }

}
