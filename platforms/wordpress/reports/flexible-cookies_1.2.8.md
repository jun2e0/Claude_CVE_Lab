# Vulnerability Scan Report — `flexible-cookies` v1.2.8

- Generated: 2026-08-31 22:30:35Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6ea8625a17fc2d4a6196035e021ef96f94e590d22272df1baae72a148f00bf40`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ PHP_OBJECT_INJECTION — `vendor_prefixed/wpdesk/wp-plugin-flow-common/src/PluginBootstrap.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor_prefixed'), not plugin-authored attack surface. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `vendor_prefixed/wpdesk/wp-wpdesk-tracker/src/data_provider/class-wpdesk-tracker-data-provider-identification-gdpr.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor_prefixed'), not plugin-authored attack surface. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          flexible-cookies
Version:         1.2.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
