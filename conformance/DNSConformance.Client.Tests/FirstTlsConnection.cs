using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// One query over TLS before the first test.
    /// </summary>
    /// <remarks>
    /// The first TLS connection of a process loads and compiles what TLS needs, in .NET and in
    /// Windows. On a busy machine that took 0.5 to 2.2 seconds, without Hermod as well, where
    /// the second one took 15 milliseconds. Many tests here give a query one to three seconds,
    /// and whichever came first measured that instead of the client.
    /// </remarks>
    [SetUpFixture]
    public class FirstTlsConnection
    {

        [OneTimeSetUp]
        public async Task Before_The_First_Test()
        {

            var patience = TimeSpan.FromSeconds(30);

            await using var server = new ScriptedTlsServer(request => RawDnsResponder.Rcode(request, 3));

            await using var client = new DNSTLSClient(
                                         IPv4Address.Localhost,
                                         TCPPort:                     IPPort.Parse((UInt16) server.Port),
                                         QueryTimeout:                patience,
                                         RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success()
                                     );

            // Whether it is answered is for the tests to judge.
            await client.Query(DNSServiceName.Parse("first.example."), [ DNSResourceRecordTypes.A ], patience);

        }

    }

}
