using System.Net;
using System.Net.Sockets;

namespace DNSConformance.Core.Scripted
{

    /// <summary>
    /// A TCP port on loopback to which no connection comes about for a while: it listens,
    /// nobody accepts, and its queue of connections is full.
    /// </summary>
    /// <remarks>
    /// Linux does not answer a SYN then. Windows refuses it, and its client sends the next
    /// one half a second later, and a few more. Either way a client that connects waits, and
    /// for longer than a deadline of a second.
    /// </remarks>
    public sealed class BusyTcpPort : IDisposable
    {

        private readonly TcpListener      listener  = new (IPAddress.Loopback, 0);
        private readonly List<TcpClient>  waiting   = [];

        private BusyTcpPort()
        {
            listener.Start(1);
        }

        public UInt16 Port
            => (UInt16) ((IPEndPoint) listener.LocalEndpoint).Port;

        /// <summary>
        /// Connect until a connection does not come about within half a second.
        /// </summary>
        public static async Task<BusyTcpPort> Create()
        {

            var busy = new BusyTcpPort();

            while (busy.waiting.Count < 50)
            {

                var one = new TcpClient();
                busy.waiting.Add(one);

                using var patience = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));

                try
                {
                    await one.ConnectAsync(IPAddress.Loopback, busy.Port, patience.Token);
                }
                catch (OperationCanceledException)
                {
                    return busy;
                }

            }

            busy.Dispose();

            throw new InvalidOperationException("The queue of a listener nobody accepts from did not get full.");

        }

        public void Dispose()
        {

            foreach (var one in waiting)
                one.Dispose();

            listener.Dispose();

        }

    }

}
