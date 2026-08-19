# Vulnerability Scan Report — `viva-com-smart-for-woocommerce` v1.1.1

- Generated: 2026-08-19 12:01:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bfd938f09a809774d2f27a77ac1302ff6577e9666a4c7396ba43e3353a8c8dce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-vivacom-smart-endpoints.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_vivacom_smart_fail`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-wc-api handler check_hook_response_fail() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `vendor_prefixed/guzzlehttp/psr7/src/Utils.php:249` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor_prefixed'), not plugin-authored attack surface. axis upload: NO-EXT-CHECK in streamFor (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          viva-com-smart-for-woocommerce
Version:         1.1.1
Finding:         broken_access_control via unauth-wc-api:wc_vivacom_smart_fail
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wc_vivacom_smart_fail -> check_hook_response_fail()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
