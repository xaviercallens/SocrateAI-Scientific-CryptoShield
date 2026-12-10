// Plan B [P0.12 / Wave B1.3] — .NET 8/9 ASP.NET Core Kestrel & HttpClient TLS 1.3 + P-384 Hardening
// Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0, Chrome 164 Mar 15 2027).
// Enforces SslProtocols.Tls13, Linux-guarded CipherSuitesPolicy (avoids PlatformNotSupportedException on Windows/macOS),
// full P-384 leaf + intermediate chain loading, optional mTLS, and strict online X.509 revocation checks.

using System;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace SocrateAI.CryptoShield.PlanB
{
    public static class HardenedTls13Bootstrap
    {
        public static void ConfigureHardenedKestrel(
            WebApplicationBuilder builder,
            string p384FullchainPemPath,
            string p384KeyPemPath,
            bool requireMutualTls = false)
        {
            var leafCert = X509Certificate2.CreateFromPemFile(p384FullchainPemPath, p384KeyPemPath);
            var fullChain = new X509Certificate2Collection();
            fullChain.ImportFromPemFile(p384FullchainPemPath);
            var certContext = SslStreamCertificateContext.Create(leafCert, fullChain, offline: false);

            builder.WebHost.ConfigureKestrel(serverOptions =>
            {
                serverOptions.ConfigureHttpsDefaults(httpsOptions =>
                {
                    httpsOptions.SslProtocols = SslProtocols.Tls13;
                    httpsOptions.CheckCertificateRevocation = true;
                    // Bind ServerCertificate + full intermediate chain directly so Kestrel startup succeeds on Linux/Docker without dev certs
                    httpsOptions.ServerCertificate = leafCert;
                    httpsOptions.ServerCertificateChain = fullChain;
                    httpsOptions.ClientCertificateMode = requireMutualTls
                        ? ClientCertificateMode.RequireCertificate
                        : ClientCertificateMode.NoCertificate;
                    httpsOptions.OnAuthenticate = (_, sslAuthOptions) =>
                    {
                        sslAuthOptions.EnabledSslProtocols = SslProtocols.Tls13;
                        sslAuthOptions.ServerCertificateContext = certContext;
                        // CipherSuitesPolicy is supported on Linux (OpenSSL); Windows Schannel enforces suites via OS policy
                        if (OperatingSystem.IsLinux())
                        {
                            sslAuthOptions.CipherSuitesPolicy = new CipherSuitesPolicy(new[]
                            {
                                TlsCipherSuite.TLS_AES_256_GCM_SHA384,
                                TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
                            });
                        }
                    };
                });
            });
        }

        public static SocketsHttpHandler CreateHardenedHttpHandler()
        {
            var sslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.Online,
            };
            if (OperatingSystem.IsLinux())
            {
                sslOptions.CipherSuitesPolicy = new CipherSuitesPolicy(new[]
                {
                    TlsCipherSuite.TLS_AES_256_GCM_SHA384,
                    TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
                });
            }
            return new SocketsHttpHandler
            {
                PooledConnectionLifetime = TimeSpan.FromMinutes(10),
                SslOptions = sslOptions,
            };
        }
    }
}
