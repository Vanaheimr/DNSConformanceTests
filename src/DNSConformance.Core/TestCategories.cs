namespace DNSConformance.Core
{

    /// <summary>
    /// NUnit category names used to gate tests on external prerequisites.
    /// Default CI filter: TestCategory!=Online&amp;TestCategory!=WSL&amp;TestCategory!=Docker.
    /// </summary>
    public static class TestCategories
    {

        /// <summary>
        /// Needs outbound internet (public resolvers).
        /// </summary>
        public const String Online      = "Online";

        /// <summary>
        /// Needs WSL with the GNU/Linux DNS tools installed (dig/kdig/delv/drill/named).
        /// </summary>
        public const String Wsl         = "WSL";

        /// <summary>
        /// Needs a reachable Docker daemon.
        /// </summary>
        public const String Docker      = "Docker";

        /// <summary>
        /// Needs a multicast-capable network interface and may use the host's
        /// native DNS-SD implementation.
        /// </summary>
        public const String Multicast   = "Multicast";

        /// <summary>
        /// Needs Apple's mDNSResponder built from its sources (dnssd-proxy, mdnsd,
        /// dns-sd; see DnssdProxyFixture). The tests carry WSL as well, which is where
        /// they run on a developer machine; the nightly runs them in a job of their
        /// own that builds mDNSResponder, and its tool lanes leave them out.
        /// </summary>
        public const String DnssdProxy  = "DnssdProxy";

        /// <summary>
        /// Longer-running tests (&gt; ~5 s).
        /// </summary>
        public const String Slow        = "Slow";

        /// <summary>
        /// Encodes an RFC requirement Hermod is currently known to violate — see FINDINGS.md.
        /// </summary>
        public const String KnownIssue  = "KnownIssue";

    }

}
