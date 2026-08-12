# Vulnerability Scan Report — `void-visual-whmcs-element` v1.0.4.3

- Generated: 2026-08-12 22:33:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8d3972eeb0585bb671ae163932fe42ea0d4fd8bfb26b0dda4fdc9f8e2ebe405b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-void-visual-whmcs-notice.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:void_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax handle_dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `helper/helper.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/helper/helper.php
+++ b/helper/helper.php
@@ -23 +23 @@
+    // FIX: wp_http_validate_url( $response ) + host allowlist before the request
     $response = wp_remote_get('http://whoiz.herokuapp.com/lookup.json?url='.$_POST['domain']);
```

---

```
======================================
Round Summary

Target:          void-visual-whmcs-element
Version:         1.0.4.3
Finding:         broken_access_control via authed-ajax:void_dismiss_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_void_dismiss_notice -> handle_dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
