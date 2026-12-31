using System.Net;
using System.Net.Sockets;

namespace DNSConformance.Core.Scripted
{

    /// <summary>
    /// A TCP port on loopback that refuses every connection for as long as this is held.
    /// </summary>
    /// <remarks>
    /// Its socket is bound and does not listen. A port that is found by binding one and
    /// letting it go is free for anybody, and a server of a test that runs beside this one
    /// may be given it a moment later: what was to be refused is then accepted.
    /// </remarks>
    public sealed class RefusedTcpPort : IDisposable
    {

        private readonly Socket socket;

        public RefusedTcpPort()
        {
            socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        }

        public UInt16 Port
            => (UInt16) ((IPEndPoint) socket.LocalEndPoint!).Port;

        public void Dispose()
            => socket.Dispose();

    }

}
