# Stable error catalog

Use RFC 9457 application/problem+json for API failures: type URI `urn:sqltunnel:error:<code>`, title, status, safe detail, code, correlationId, optional fieldErrors (field and message). Never expose raw exception, certificate secret or unauthorized target information. CLI prints code and corrective guidance. Logs may contain approved route IDs but not SQL data.

| Code | HTTP | Meaning / operator action |
|---|---:|---|
| INVALID_CONFIG | 400 | Correct indicated fields; no commit |
| INVALID_REQUEST | 400 | Correct malformed request |
| AUTH_REQUIRED | 401 | Authenticate with approved Windows identity |
| ACCESS_DENIED | 403 | Verify group / route grant; no enumeration |
| ORIGIN_DENIED | 403 | Use local trusted UI origin |
| NOT_FOUND | 404 | Refresh resource list |
| CONFLICT | 409 | Resource collision or activation conflict; existing config preserved |
| REVISION_MISMATCH | 412 | Refresh and reconcile unsaved edits |
| PRECONDITION_REQUIRED | 428 | Supply If-Match current ETag |
| RATE_LIMITED | 429 | Retry after indicated delay |
| FEATURE_DISABLED | 409 | Feature requires explicit release/approval |
| BIND_FAILED | 409 | Check configured IP/port and owning process; do not displace service |
| GATEWAY_UNREACHABLE | 503 | Check approved VPN, endpoint and firewall |
| TLS_VALIDATION_FAILED | 503 | Check CA, SAN, EKU, expiry and revocation |
| ROUTE_DENIED | 403 | Verify route registration and grant |
| DNS_FAILED | 503 | Check approved DNS and route host |
| TARGET_POLICY_FAILED | 503 | Ask administrator to verify approved inventory |
| TARGET_REFUSED | 503 | Verify SQL TCP listener and egress |
| TARGET_TIMEOUT | 503 | Check SQL network reachability |
| TARGET_UNAVAILABLE | 503 | Verify destination availability |
| CAPACITY_EXCEEDED | 503 | Wait or review connection limits |
| CIRCUIT_OPEN | 503 | Wait for recovery or authorized probe |
| PROTOCOL_UNSUPPORTED | 503 | Use compatible gateway/client version |
| PROTOCOL_INVALID | 503 | Check client release and protocol logs |
| AUDIT_UNAVAILABLE | 503 | Restore secured audit storage before mutations |
| ROLLBACK_FAILED | 503 | Follow recovery runbook; health degraded |
| INTERNAL_ERROR | 500 | Use correlation ID with operator support |

Diagnostics return HTTP 200 for a completed probe with individual failed/skipped stages; HTTP errors describe inability to execute probe itself. CLI exit codes: 0 success, 1 general/unexpected error, 2 usage/validation, 3 access denied, 4 service stopped/degraded (status), 5 connectivity failure, 6 conflict, 7 install/upgrade failure, 8 other internal failure. No automatic retry on authorization or config errors.

CLI `admin logs export` maps to `listLogs` cursor-paged queries over the protected local named pipe, writing bounded sanitized diagnostic records to the caller-selected directory under caller identity; `exportSupport` (`POST /support/export`) and `exportAudit` (`POST /audit/export`) serve P1 support and audit ZIP bundles.
