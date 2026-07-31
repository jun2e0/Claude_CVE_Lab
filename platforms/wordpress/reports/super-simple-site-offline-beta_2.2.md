# Vulnerability Scan Report — `super-simple-site-offline-beta` v2.2

- Generated: 2026-07-31 16:01:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b397455840fd653313bf550cbed98fbe668af9746147f272cb1df5c237a4e57`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `template/wp-admin-access.php:15` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/template/wp-admin-access.php
+++ b/template/wp-admin-access.php
@@ -15 +15 @@
+// FIX: esc_html( $_SERVER['REMOTE_ADDR'] )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php _e('Separate the IP adresses with a comma. Your IP address is:','betaoffline'); echo $_SERVER['REMOTE_ADDR']; ?> </p><br />
```

---

```
======================================
Round Summary

Target:          super-simple-site-offline-beta
Version:         2.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <p><?php _e('Separate the IP adresses with a comma. Your IP address is:','betaof
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
