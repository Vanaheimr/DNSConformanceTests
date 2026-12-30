using NUnit.Framework;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using DNSConformance.Core;
using DNSConformance.Core.Fixtures;

namespace DNSInterop.ExternalServers.Tests
{

    /// <summary>
    /// DNS Push Notifications (RFC 8765) against a server that has nothing of
    /// Hermod in it: the Discovery Proxy of Apple's mDNSResponder, which serves what
    /// Multicast DNS sees on its link as a unicast zone and pushes its changes over
    /// TLS. Hermod's <see cref="DNSPushClient"/> is the client - criterion T1 to T3
    /// of chapter 11 of the white paper "DNS Push Notifications for OCPP", against an
    /// independent implementation as section 10.3 asks.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The conformance tests of the client run against a scripted DSO server and
    /// against Hermod's own push server. What they cannot show is that the client's
    /// session, its SUBSCRIBE and its reading of a PUSH are understood by a server
    /// written by somebody else, from the RFC alone. Here the session, every answer
    /// and every PUSH are mDNSResponder's, and the changes come from Multicast DNS:
    /// a service registered and withdrawn on the link by <c>dns-sd</c>.
    /// </para>
    /// <para>
    /// mDNSResponder is built from its sources; see <see cref="DnssdProxyFixture"/>.
    /// Where it is not built, the tests are skipped.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Wsl)]
    [Category(TestCategories.DnssdProxy)]
    [Property("Paper", "DNS Push Notifications for OCPP, chapter 11")]
    [NonParallelizable]
    public class DnssdProxyPushInteropTests
    {

        private DnssdProxyFixture proxy = null!;

        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);


        [OneTimeSetUp]
        public async Task StartTheDiscoveryProxy()
        {

            TestEnvironment.RequireWsl("openssl", "pgrep", "pkill");

            var source = DnssdProxyFixture.BuiltSource();

            if (source is null)
                Assert.Ignore("mDNSResponder is not built inside WSL (dnssd-proxy, mdnsd, dns-sd): see DnssdProxyFixture.");

            try
            {
                proxy = await DnssdProxyFixture.StartAsync(source);
            }
            catch (Exception e)
            {
                Assert.Ignore($"Could not start mDNSResponder's dnssd-proxy inside WSL: {e.Message}");
            }

        }

        [OneTimeTearDown]
        public async Task StopTheDiscoveryProxy()
        {
            if (proxy is not null)
                await proxy.DisposeAsync();
        }


        private sealed class Session : IAsyncDisposable
        {

            public required DNSTLSClient   Client  { get; init; }
            public required DNSPushClient  Push    { get; init; }

            public async ValueTask DisposeAsync()
            {
                try { await Push.DisposeAsync(); } catch { }
                await Client.DisposeAsync();
            }

        }

        /// <summary>
        /// A client of the proxy's TLS port. Its certificate is self-signed, made for
        /// the run: what is checked here is DNS Push, not the certificate.
        /// </summary>
        private Session NewSession()
        {

            var client = new DNSTLSClient(IPv4Address.Parse(proxy.Address),
                                          TCPPort:                     IPPort.Parse(proxy.TlsPort),
                                          QueryTimeout:                Timeout,
                                          TLSHostname:                 DnssdProxyFixture.HostName,
                                          RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success());

            return new Session { Client = client, Push = new DNSPushClient(client) };

        }

        /// <summary>Subscribe to the PTR records of a service type in the proxy's zone, saying what the proxy logged where that fails.</summary>
        private async Task<DNSPushSubscription> Subscribe(Session S, String ServiceType)
        {
            try
            {
                return await S.Push.SubscribeAsync(TypeIn(ServiceType), DNSResourceRecordTypes.PTR).WaitAsync(Timeout);
            }
            catch (Exception e)
            {
                Assert.Fail($"SUBSCRIBE {ServiceType} failed: {e.GetType().Name} {e.Message}\nProxy:\n{proxy.LogTail()}");
                throw;
            }
        }

        private static DNSServiceName TypeIn(String ServiceType)
            => DNSServiceName.Parse($"{ServiceType}.{DnssdProxyFixture.Domain}");

        /// <summary>The instances a subscription to a service type holds now: the first label of each PTR's target.</summary>
        private static String[] Instances(DNSPushSubscription Subscription)
            => [.. Subscription.Records.OfType<PTR>().Select(ptr => ptr.Target.ToString().Split('.')[0]).Order()];

        private static async Task<Boolean> Eventually(Func<Boolean> Condition)
        {

            var until = DateTime.UtcNow + Timeout;

            while (DateTime.UtcNow < until)
            {
                if (Condition())
                    return true;
                await Task.Delay(100);
            }

            return Condition();

        }


        [Test]
        public async Task A_Subscription_To_A_Service_Type_Is_Accepted_And_Holds_The_Instances_On_The_Link()
        {

            await using var printer  = await proxy.RegisterAsync("HermodInteropPrinter", "_ipp._tcp", 631);
            await using var s        = NewSession();

            var subscription         = await Subscribe(s, "_ipp._tcp");

            Assert.That(await Eventually(() => Instances(subscription).Contains("HermodInteropPrinter")), Is.True,
                        $"The subscription stands {subscription.State} and holds [{String.Join(", ", Instances(subscription))}]. Proxy:\n{proxy.LogTail()}");

            Assert.That(subscription.State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed));

        }


        [Test]
        public async Task A_Service_That_Appears_On_The_Link_Is_Pushed_And_One_That_Goes_Is_Pushed_Away()
        {

            await using var s   = NewSession();

            var subscription    = await Subscribe(s, "_http._tcp");

            Assert.That(Instances(subscription), Does.Not.Contain("HermodInteropWeb"),
                        "Nothing of this name is registered yet.");

            var pushes          = 0;
            subscription.OnChanges += (_, _) => { Interlocked.Increment(ref pushes); return Task.CompletedTask; };

            var web             = await proxy.RegisterAsync("HermodInteropWeb", "_http._tcp", 8080);

            try
            {
                Assert.That(await Eventually(() => Instances(subscription).Contains("HermodInteropWeb")), Is.True,
                            $"The registration was not pushed: the subscription holds [{String.Join(", ", Instances(subscription))}]. Proxy:\n{proxy.LogTail()}");
            }
            finally
            {
                await web.DisposeAsync();
            }

            Assert.That(await Eventually(() => !Instances(subscription).Contains("HermodInteropWeb")), Is.True,
                        $"The withdrawal was not pushed: the subscription holds [{String.Join(", ", Instances(subscription))}]. Proxy:\n{proxy.LogTail()}");

            Assert.That(pushes,             Is.GreaterThanOrEqualTo(2), "an addition and a removal, each a PUSH");
            Assert.That(subscription.State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed));

        }


        [Test]
        public async Task A_Subscription_To_The_Srv_Of_An_Instance_Holds_Its_Port_And_Host()
        {

            await using var scanner  = await proxy.RegisterAsync("HermodInteropScanner", "_uscan._tcp", 8090);
            await using var s        = NewSession();

            var name                 = DNSServiceName.Parse($"HermodInteropScanner._uscan._tcp.{DnssdProxyFixture.Domain}");
            DNSPushSubscription subscription;

            try
            {
                subscription = await s.Push.SubscribeAsync(name, DNSResourceRecordTypes.SRV).WaitAsync(Timeout);
            }
            catch (Exception e)
            {
                Assert.Fail($"SUBSCRIBE SRV failed: {e.GetType().Name} {e.Message}\nProxy:\n{proxy.LogTail()}");
                throw;
            }

            Assert.That(await Eventually(() => subscription.Records.OfType<SRV>().Any()), Is.True,
                        $"No SRV pushed. Proxy:\n{proxy.LogTail()}");

            var srv = subscription.Records.OfType<SRV>().First();

            Assert.That(srv.Port.ToUInt16(),   Is.EqualTo(8090));
            Assert.That(srv.Target.ToString(), Does.EndWith(DnssdProxyFixture.Domain.TrimEnd('.')).Or.EndWith(DnssdProxyFixture.Domain),
                        "the host translated from .local into the proxy's zone");

        }


        [Test]
        public async Task An_Unsubscribed_Name_Is_Ended_At_The_Proxy_And_The_Session_Carries_The_Next_Subscription()
        {

            await using var s   = NewSession();

            var unsubscribes    = proxy.LogCount("DNS Push Unsubscribe");

            var first           = await Subscribe(s, "_ftp._tcp");
            await first.DisposeAsync();

            Assert.That(await Eventually(() => proxy.LogCount("DNS Push Unsubscribe") > unsubscribes), Is.True,
                        $"The proxy saw no UNSUBSCRIBE. Proxy:\n{proxy.LogTail()}");

            await using var printer  = await proxy.RegisterAsync("HermodInteropPrinter2", "_ipps._tcp", 631);

            var second          = await Subscribe(s, "_ipps._tcp");

            Assert.That(await Eventually(() => Instances(second).Contains("HermodInteropPrinter2")), Is.True,
                        $"The second subscription holds [{String.Join(", ", Instances(second))}]. Proxy:\n{proxy.LogTail()}");

        }

    }

}
