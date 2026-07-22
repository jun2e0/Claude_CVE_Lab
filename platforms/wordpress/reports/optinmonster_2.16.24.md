# Vulnerability Scan Report — `optinmonster` v2.16.24

- Generated: 2026-07-22 11:40:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f1f1d80cb48db9c793b0e54c7d64f447d6d2bdee1c3dce751f77bb9ba3ec9fc6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `OMAPI/RestApi.php:716` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/OMAPI/RestApi.php
+++ b/OMAPI/RestApi.php
@@ -716 +716 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $posts )   /* never interpolate raw */
 $posts = $wpdb->get_results( "SELECT ID AS `value`, post_title AS `name` FROM {$wpdb->prefix}posts WHERE post_type IN (\"{$post_types}\") AND post_status IN('publish', 'future') ORDER BY post_title ASC", ARRAY_A );
```

### 🟣 BROKEN_ACCESS_CONTROL — `OMAPI/ConstantContact.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:om_constant_contact_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax constant_contact_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          optinmonster
Version:         2.16.24
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $posts = $wpdb->get_results( "SELECT ID AS `value`, post_title AS `name` FROM {$
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
