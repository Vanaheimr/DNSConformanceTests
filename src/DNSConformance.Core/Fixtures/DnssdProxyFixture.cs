using System.Diagnostics;
using System.Net.Sockets;

namespace DNSConformance.Core.Fixtures
{

    /// <summary>
    /// DNS Push Notifications (RFC 8765) with nothing of Hermod's on the server side:
    /// the Discovery Proxy of Apple's open-source mDNSResponder (<c>dnssd-proxy</c>,
    /// RFC 8766), which serves the services <c>mdnsd</c> sees on the link as the
    /// zone <see cref="Domain"/>, and pushes their changes over TLS. Inside WSL, or
    /// natively on a Linux host.
    /// </summary>
    /// <remarks>
    /// <para>
    /// mDNSResponder is not packaged by Debian: <c>interop/mdnsresponder/build-mdnsresponder.sh</c>
    /// builds mDNSResponder-2881.0.25 from Apple's sources into <c>/opt/mDNSResponder</c>,
    /// or the directory the environment variable <c>MDNSRESPONDER_DIR</c> names as the
    /// shell sees it, which is where this fixture looks.
    /// </para>
    /// <para>
    /// The script applies one patch to the proxy, <c>dnssd-proxy-tls-read.patch</c>:
    /// unpatched, the proxy reads a framed message over TLS as two reads of mbedtls,
    /// the length first, and where a client wrote the length and the message in one
    /// TLS record - as RFC 7766 section 8 asks of it, and as Hermod does - the
    /// message waits in mbedtls's buffer until the socket has an event again: the
    /// SUBSCRIBE is answered once the client hangs up. Apple's own client writes
    /// the two separately, which hides it. The patch reads on while mbedtls holds
    /// data; the DNS Push of the proxy is untouched.
    /// </para>
    /// <para>
    /// In the configuration read from a file, as here, the proxy does not publish
    /// its own <c>_dns-push-tls._tcp</c> SRV record (its source: "not set hardwired
    /// response for now"): clients are pointed at it, as these tests do.
    /// </para>
    /// <para>
    /// <c>dnssd-proxy</c> reads its configuration from <c>/etc/dnssd-proxy.cf</c> and
    /// nowhere else. The fixture writes it only where there is none, or the one
    /// there is its own from an earlier run, and takes it away again. <c>mdnsd</c>
    /// is one per machine - its socket is <c>/var/run/mdnsd</c> -: one that runs
    /// already is used, and one the fixture started is stopped with it. Services are
    /// registered with <c>dns-sd -R</c>, which keeps a registration for as long as
    /// it runs.
    /// </para>
    /// </remarks>
    public sealed class DnssdProxyFixture : IAsyncDisposable
    {

        /// <summary>The zone the proxy serves the link as.</summary>
        public const String Domain = "service.home.arpa.";

        /// <summary>The name in the proxy's self-signed certificate.</summary>
        public const String HostName = "discoveryproxy.home.arpa";

        private const String ConfigFile = "/etc/dnssd-proxy.cf";

        private readonly String    source;
        private readonly String    workDir;
        private readonly Process?  proxy;
        private readonly Process?  mdnsd;

        /// <summary>The address of the proxy, as a client on the Windows side - or on this host - dials it.</summary>
        public String  Address   { get; }

        /// <summary>DNS over UDP and TCP.</summary>
        public UInt16  DnsPort   { get; }

        /// <summary>DNS over TLS, and DNS Push Notifications.</summary>
        public UInt16  TlsPort   { get; }

        private DnssdProxyFixture(String Source, String WorkDir, String Address, UInt16 DnsPort, UInt16 TlsPort, Process? Proxy, Process? Mdnsd)
        {
            source        = Source;
            workDir       = WorkDir;
            this.Address  = Address;
            this.DnsPort  = DnsPort;
            this.TlsPort  = TlsPort;
            proxy         = Proxy;
            mdnsd         = Mdnsd;
        }


        /// <summary>
        /// Where mDNSResponder is built, as the shell sees it, if it is: null
        /// otherwise.
        /// </summary>
        public static String? BuiltSource()
        {

            var found = Wsl.Run("d=${MDNSRESPONDER_DIR:-/opt/mDNSResponder}; " +
                                "test -x \"$d/ServiceRegistration/build/dnssd-proxy\" && " +
                                "test -x \"$d/mDNSPosix/build/prod/mdnsd\" && " +
                                "test -x \"$d/Clients/build/dns-sd\" && echo \"$d\"",
                                TimeSpan.FromSeconds(15)).StdOut.Trim();

            return found.Length > 0 ? found : null;

        }


        public static async Task<DnssdProxyFixture> StartAsync(String Source)
        {

            var workDir  = $"/tmp/hermod-dnssd-proxy-{Guid.NewGuid():N}";
            var dnsPort  = (UInt16) Random.Shared.Next(20000, 40000);
            var tlsPort  = (UInt16) (dnsPort + 1);

            // The interface the link is: the one of the address clients dial.
            var stage    = Wsl.Run(
                               $"set -e; " +
                               $"if [ -e {ConfigFile} ] && ! grep -q '^tls-key /tmp/hermod-dnssd-proxy-' {ConfigFile}; then echo foreign; exit 1; fi; " +
                               $"mkdir -p {workDir}; " +
                               $"openssl req -x509 -newkey rsa:2048 -nodes -keyout {workDir}/server.key -out {workDir}/server.crt " +
                                   $"-subj /CN={HostName} -days 2 2>/dev/null; " +
                               $"addr=$(ip -4 -o addr show eth0 | awk '{{print $4}}' | cut -d/ -f1); " +
                               $"printf '%s\\n' " +
                                   $"'interface eth0 {Domain}' " +
                                   $"'my-name {HostName}.' " +
                                   $"\"listen-addr $addr\" " +
                                   $"'udp-port {dnsPort}' " +
                                   $"'tcp-port {dnsPort}' " +
                                   $"'tls-port {tlsPort}' " +
                                   $"'tls-key {workDir}/server.key' " +
                                   $"'tls-cert {workDir}/server.crt' " +
                                   $"> {ConfigFile}; " +
                               $"pgrep -x mdnsd >/dev/null && echo mdnsd=running || echo mdnsd=none; " +
                               $"echo address=$addr; echo staged",
                               TimeSpan.FromSeconds(60),
                               asRoot: true
                           );

            if (stage.StdOut.Contains("foreign"))
                throw new InvalidOperationException($"{ConfigFile} exists and is not this suite's: it is left alone.");

            if (!stage.StdOut.Contains("staged"))
                throw new InvalidOperationException($"Could not stage dnssd-proxy:\n{stage}");

            var lines    = stage.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var address  = lines.First(line => line.StartsWith("address=", StringComparison.Ordinal))["address=".Length..];

            Process? mdnsd = null;
            Process? proxy = null;

            try
            {

                // In the foreground, held open for the fixture's lifetime: nothing a
                // wsl.exe session leaves behind survives it.
                if (lines.Contains("mdnsd=none"))
                {
                    mdnsd = Wsl.StartDetached($"{Source}/mDNSPosix/build/prod/mdnsd -debug > {workDir}/mdnsd.log 2>&1");
                    await Task.Delay(1000);
                }

                proxy = Wsl.StartDetached($"{Source}/ServiceRegistration/build/dnssd-proxy --log-stderr > {workDir}/dnssd-proxy.log 2>&1");

                var fixture = new DnssdProxyFixture(Source, workDir, address, dnsPort, tlsPort, proxy, mdnsd);

                for (var attempt = 0; attempt < 25; attempt++)
                {

                    await Task.Delay(200);

                    try
                    {
                        using var probe = new TcpClient();
                        await probe.ConnectAsync(address, tlsPort).WaitAsync(TimeSpan.FromSeconds(2));
                        return fixture;
                    }
                    catch (Exception)
                    { }

                }

                await fixture.DisposeAsync();

                throw new InvalidOperationException($"dnssd-proxy did not become reachable at {address}:{tlsPort}.");

            }
            catch when (proxy is null)
            {
                Wsl.Run($"rm -rf {workDir} {ConfigFile} || true", TimeSpan.FromSeconds(10), asRoot: true);
                throw;
            }

        }


        /// <summary>
        /// Register a service on the link by Multicast DNS, as a printer on it would:
        /// it stays registered until the returned registration is disposed of.
        /// </summary>
        public async Task<IAsyncDisposable> RegisterAsync(String Instance, String Type, UInt16 Port)
        {

            var log      = $"{workDir}/register-{Guid.NewGuid():N}.log";

            var process  = Wsl.StartDetached($"LD_LIBRARY_PATH={source}/mDNSPosix/build/prod " +
                                             $"{source}/Clients/build/dns-sd -R '{Instance}' {Type} local {Port} > {log} 2>&1");

            for (var attempt = 0; attempt < 50; attempt++)
            {

                await Task.Delay(100);

                if (Wsl.Run($"grep -c 'registered and active' {log} 2>/dev/null || true", TimeSpan.FromSeconds(10), asRoot: true).StdOut.Trim() is var count &&
                    count.Length > 0 && count != "0")
                {
                    return new Registration(process, Instance);
                }

            }

            try { process.Kill(entireProcessTree: true); } catch { }

            throw new InvalidOperationException($"mdnsd did not register '{Instance}' {Type}.");

        }

        private sealed class Registration(Process Process, String Instance) : IAsyncDisposable
        {
            public ValueTask DisposeAsync()
            {

                // The dns-sd of this registration only; ending it withdraws the service.
                // The brackets keep the pattern from matching the shell that runs pkill.
                Wsl.Run($"pkill -f \"[d]ns-sd -R {Instance}\" || true", TimeSpan.FromSeconds(10), asRoot: true);

                try
                {
                    if (!Process.HasExited)
                        Process.Kill(entireProcessTree: true);
                }
                catch { }

                Process.Dispose();

                return ValueTask.CompletedTask;

            }
        }


        /// <summary>How many lines of the proxy's log hold the given text: what the server itself says happened, counted.</summary>
        public Int32 LogCount(String Text)
            => Int32.TryParse(Wsl.Run($"grep -c -F '{Text}' {workDir}/dnssd-proxy.log 2>/dev/null", TimeSpan.FromSeconds(10), asRoot: true).StdOut.Trim(), out var count)
                   ? count
                   : 0;

        /// <summary>The last lines of what the proxy and mdnsd wrote, for a test that has to say why it failed.</summary>
        public String LogTail()
            => Wsl.Run($"tail -40 {workDir}/dnssd-proxy.log {workDir}/mdnsd.log 2>/dev/null", TimeSpan.FromSeconds(10), asRoot: true).StdOut;


        public ValueTask DisposeAsync()
        {

            Wsl.Run($"pkill -f '{source}/ServiceRegistration/build/[d]nssd-proxy' || true", TimeSpan.FromSeconds(10), asRoot: true);

            if (mdnsd is not null)
                Wsl.Run($"pkill -f '{source}/mDNSPosix/build/prod/[m]dnsd -debug' || true", TimeSpan.FromSeconds(10), asRoot: true);

            foreach (var process in new[] { proxy, mdnsd })
            {
                try
                {
                    if (process is { HasExited: false })
                        process.Kill(entireProcessTree: true);
                }
                catch { }
                process?.Dispose();
            }

            Wsl.Run($"rm -rf {workDir} {ConfigFile} || true", TimeSpan.FromSeconds(10), asRoot: true);

            return ValueTask.CompletedTask;

        }

    }

}
