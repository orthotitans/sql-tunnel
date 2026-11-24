# Qualification matrix

All rows initially NOT RUN. Record actual build, patches, versions and result. Do not advertise untested combinations. Proposed baseline: Windows 11 x64 workstation and a supported Windows Server x64 VM (qualify actual version first; older Windows Server may require approved OS upgrade or supported runtime design decision). .NET 10 support and SSMS version must be checked against actual platform before implementation freeze.

| Dimension | Required coverage | Gate |
|---|---|---|
| Windows | Actual VM + workstation OS build; fresh install, service identity, reboot, portable user, console | P0 |
| SQL Server | Actual two versions; lab candidates SQL Server 2016/2019/2022/2025 if supported and required | P0 actual versions |
| Driver | Current organization-approved SSMS, Microsoft.Data.SqlClient, actual legacy System.Data.SqlClient if used | P0 actual clients |
| SQL auth | SQL login success/failure, DB permissions unchanged | P0 |
| Windows auth | Domain identity, SPN/DNS, Kerberos verification via DBA-approved query; NTLM only if approved | conditional P0 |
| SQL TLS | Trusted chain, expected hostname, wrong name/untrusted negative; Encrypt mandatory where supported; strict TDS version only where server/driver support | P0 |
| Named instance | Fixed TCP port, no SQL Browser UDP, explicit local endpoint | P0 |
| SQL workload | Select, transaction rollback, long idle/pool, bulk transfer, concurrent queries, cancellation | P0 |
| MARS | Multiple active readers on supported driver | P1 |
| WSS/IPv6 | Approved endpoint, cert auth, binary relay, timeout, IPv6 literal syntax | P1 |
| Always On | Listener, redirects, read-only routing and multi-subnet failover topology | P2 only |
| RDP | Supported client/server/extension builds, session reconnect/logout, enterprise policy | conditional P2 |

SQL client endpoint example `tcp:127.0.0.1,14331`; supported Microsoft.Data.SqlClient connection string `Server=tcp:127.0.0.1,14331;Database=Example;Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql-a.internal.example;Integrated Security=True;` only after Windows auth qualification. Use SQL login via user-managed driver credentials when approved; never put passwords in tunnel config. If driver does not support expected hostname override, use a DBA-approved supported name mapping or upgrade; do not relax SQL TLS. Test Kerberos with actual client SPN handling (ServerSPN in supported driver versions), not just successful login that silently negotiated NTLM. Gateway does not perform delegation. Connection pooling belongs to driver; interrupted queries and transaction outcome ambiguity handled by application, not relay.
