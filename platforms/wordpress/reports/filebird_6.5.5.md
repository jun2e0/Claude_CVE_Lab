# Vulnerability Scan Report — `filebird` v6.5.5

- Generated: 2026-07-24 15:55:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5092795013fcac2286e01f85223f4f4ba061a8cf412660fe5b31c9577406490a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `includes/Classes/Tree.php:149` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $lang)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/Classes/Tree.php
+++ b/includes/Classes/Tree.php
@@ -149 +149 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $query );
```

### 🟣 BROKEN_ACCESS_CONTROL — `recommended-modules/yaymail-wc-settings-banner/main.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaymail_banner_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_plugin() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          filebird
Version:         6.5.5
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $results = $wpdb->get_results( $query );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
