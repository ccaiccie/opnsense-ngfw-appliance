# URL filtering and application visibility

DNS domain blocking is coarse access control. It decides whether a hostname resolves, not whether a URL path is allowed. The Squid fixture shows a different rule: allow HTTPS /docs on a permitted origin, deny HTTPS /uploads on that **same host**, then show /docs still works. Scope TLS bump to that synthetic origin and import only the public CA into the synthetic client trust store. Do not ship the private CA or a reusable CA in the final image. Keep upstream certificate validation enabled.

The explicit proxy only accepts the fixture's hostname and approved client subnet. For a managed-client policy test, configure the OPNsense LAN rule to deny direct connections to the fixture and permit only proxy-to-origin traffic. Re-test using fresh connections after every rule change. Firefox or curl must show an actual rejection and the proxy log must match it. QUIC, pinned applications, and unmanaged endpoints are separate policy cases.

Zeek listens on the pre-NAT side to preserve client identity. Its conn, dns, http and ssl logs tell you what protocols were observed and who used them. With encryption you may have TLS metadata but not request paths. Compare this visibility with Squid policy decisions and the Suricata alert feed; they answer different questions. This build does not claim parity with a commercial signature-based App-ID engine.
