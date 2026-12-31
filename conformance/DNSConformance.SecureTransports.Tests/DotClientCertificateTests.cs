using System.Collections.Concurrent;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.SecureTransports.Tests
{

    /// <summary>
    /// A resolver whose configuration of a DNS-over-TLS server carries a client
    /// certificate shows it to a server that asks for one, and to no other. The
    /// server is .NET's own TLS, and says which certificate it was shown.
    /// </summary>
    [TestFixture]
    [Property("RFC", "7858 §3")]
    [Property("RFC", "8446 §4.4.2")]
    public class DotClientCertificateTests
    {

        #region Data

        private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

        /// <summary>
        /// A certificate that signed itself, with its key, read back from a PKCS#12:
        /// Windows' TLS does not sign with a key that was never stored.
        /// </summary>
        private static X509Certificate2 CreateClientCertificate(String Subject)
        {

            using var key  = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request    = new CertificateRequest(Subject, key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));

            // id-kp-clientAuth
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.2") ], false));

            using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

            return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        }

        /// <summary>
        /// A name server over TLS that asks every client for a certificate, takes any
        /// or none, and answers one query per connection.
        /// </summary>
        private sealed class AskingServer : IAsyncDisposable
        {

            private readonly TcpListener              listener     = new (System.Net.IPAddress.Loopback, 0);
            private readonly CancellationTokenSource  cts          = new ();
            private readonly X509Certificate2         certificate  = TestCertificate.CreateServerCertificate();
            private readonly Task                     serving;

            /// <summary>The certificate each connection showed, by its SHA-256 hash; "none" for a connection that showed none.</summary>
            public ConcurrentQueue<String>  Shown  { get; } = new ();

            public UInt16  Port
                => (UInt16) ((System.Net.IPEndPoint) listener.LocalEndpoint).Port;

            public AskingServer()
            {
                listener.Start();
                serving = Task.Run(ServeAsync);
            }

            private async Task ServeAsync()
            {

                while (!cts.IsCancellationRequested)
                {
                    try
                    {

                        using var       client  = await listener.AcceptTcpClientAsync(cts.Token);
                        await using var tls     = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);

                        await tls.AuthenticateAsServerAsync(
                                  new SslServerAuthenticationOptions {
                                      ServerCertificate                    = certificate,
                                      EnabledSslProtocols                  = SslProtocols.Tls12 | SslProtocols.Tls13,
                                      ClientCertificateRequired            = true,
                                      RemoteCertificateValidationCallback  = (_, _, _, _) => true
                                  },
                                  cts.Token
                              );

                        Shown.Enqueue(tls.RemoteCertificate is X509Certificate shown
                                          ? shown.GetCertHashString(HashAlgorithmName.SHA256)
                                          : "none");

                        var length    = new Byte[2];
                        await tls.ReadExactlyAsync(length, cts.Token);

                        var query     = new Byte[(length[0] << 8) | length[1]];
                        await tls.ReadExactlyAsync(query, cts.Token);

                        var question  = RawDnsReader.Parse(query);
                        var answer    = RawDnsWriter.Response(question.Id,
                                                              ZoneFixtures.AName,
                                                              RawDnsType.A,
                                                              [ (ZoneFixtures.AName, RawDnsType.A, 300u, RawDnsWriter.IPv4(ZoneFixtures.AAddress)) ]);

                        await tls.WriteAsync((Byte[]) [ (Byte) (answer.Length >> 8), (Byte) answer.Length, .. answer ], cts.Token);

                        // Until the client is done with it.
                        await tls.ReadAsync(length, cts.Token);

                    }
                    catch (Exception e) when (e is IOException or AuthenticationException or EndOfStreamException or SocketException or OperationCanceledException or ObjectDisposedException)
                    { }
                }

            }

            public async ValueTask DisposeAsync()
            {
                await cts.CancelAsync();
                listener.Stop();
                await serving;
                certificate.Dispose();
                cts.        Dispose();
            }

        }

        private static async Task<String[]> AskAsync(DNSServerConfig NameServer)
        {

            using var resolver = new DNSClient(
                                           [ NameServer ],
                                           QueryTimeout:             Patience,
                                           SearchForIPv4DNSServers:  false,
                                           SearchForIPv6DNSServers:  false,
                                           UseQueryCache:            false
                                       ) {
                                           MaxRetries                  = 0,
                                           RemoteCertificateValidator  = (_, _, _, _) => TLSValidationResult.Success()
                                       };

            var response = await resolver.Query(DomainName.Parse(ZoneFixtures.AName), [ DNSResourceRecordTypes.A ], Timeout: Patience);

            return [.. response.Answers.OfType<A>().Select(a => a.IPv4Address.ToString())];

        }

        #endregion


        #region The_Client_Certificate_Of_A_Server_Configuration_Is_Shown_To_That_Server()

        [Test]
        public async Task The_Client_Certificate_Of_A_Server_Configuration_Is_Shown_To_That_Server()
        {

            using var       station  = CreateClientCertificate("CN=station-1");
            await using var server   = new AskingServer();

            var nameServer = new DNSServerConfig(IPv4Address.Localhost, IPPort.Parse(server.Port), DNSTransport.TLS);

            // The control comes first: without a certificate in the configuration the
            // same server is shown none, and answers.
            Assert.That(await AskAsync(nameServer), Is.EqualTo(new[] { ZoneFixtures.AAddress }));

            Assert.That(await AskAsync(nameServer.WithTLSClientCertificate([ station ])), Is.EqualTo(new[] { ZoneFixtures.AAddress }));

            Assert.That(server.Shown, Is.EqualTo(new[] { "none", station.GetCertHashString(HashAlgorithmName.SHA256) }));

        }

        #endregion

        #region A_Client_Certificate_Needs_TLS_And_A_Certificate()

        [Test]
        public void A_Client_Certificate_Needs_TLS_And_A_Certificate()
        {

            using var station = CreateClientCertificate("CN=station-1");

            Assert.Multiple(() => {

                // Over UDP and TCP there is no handshake to show it in: taking it in
                // silence would leave the caller to believe that it is shown.
                foreach (var transport in new[] { DNSTransport.UDP, DNSTransport.TCP })
                    Assert.Throws<ArgumentException>(
                        () => new DNSServerConfig(IPv4Address.Localhost, IPPort.Parse(853), transport).WithTLSClientCertificate([ station ]),
                        transport.ToString()
                    );

                Assert.Throws<ArgumentException>(
                    () => new DNSServerConfig(IPv4Address.Localhost, IPPort.Parse(853), DNSTransport.TLS).WithTLSClientCertificate([]),
                    "an empty chain shows nothing"
                );

            });

        }

        #endregion

    }

}
