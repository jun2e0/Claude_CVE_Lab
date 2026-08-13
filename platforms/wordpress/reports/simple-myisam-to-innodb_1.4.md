# Vulnerability Scan Report — `simple-myisam-to-innodb` v1.4

- Generated: 2026-08-13 01:05:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `beb7f442ebb4e2da395782d703672e7e5bd0fe03c896036d3761077664548d6e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `simple-myisam-to-innodb.php:88` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/simple-myisam-to-innodb.php
+++ b/simple-myisam-to-innodb.php
@@ -88 +88 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $repair_db )   /* never interpolate raw */
 $repair_db = $wpdb->query("ALTER TABLE $table ENGINE=INNODB");
```

### 🔵 XSS — `simple-myisam-to-innodb.php:102` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/simple-myisam-to-innodb.php
+++ b/simple-myisam-to-innodb.php
@@ -102 +102 @@
+				// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 				window.location.href = '<?php echo $_SERVER['PHP_SELF'].'?'.$_SERVER['QUERY_STRING']; ?>';
```

---

```
======================================
Round Summary

Target:          simple-myisam-to-innodb
Version:         1.4
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $repair_db = $wpdb->query("ALTER TABLE $table ENGINE=INNODB");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
