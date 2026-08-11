# Vulnerability Scan Report — `sb-rss-feed-plus` v1.4.20

- Generated: 2026-08-11 01:01:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1863952d421da9db62598076cd91a6b1a8d3053010e1564f2d6804b69a41c298`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟠 AUTH_BYPASS — `SB-RSS_feed-plus.php:373` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches loose_secret_compare with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches loose_secret_compare

**Suggested fix (diff):**

```diff
--- a/SB-RSS_feed-plus.php
+++ b/SB-RSS_feed-plus.php
@@ -373 +373 @@
+		// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 		if ( $secret == $passed_secret ) $result = true;
```

### 🔶 AUTH_BYPASS — `SB-RSS_feed-plus.php:373` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in check_fsk - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sb-rss-feed-plus
Version:         1.4.20
Finding:         auth_bypass via loose_secret_compare
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if ( $secret == $passed_secret ) $result = true;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
