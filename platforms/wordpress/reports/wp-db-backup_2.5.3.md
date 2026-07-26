# Vulnerability Scan Report — `wp-db-backup` v2.5.3

- Generated: 2026-07-26 11:16:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1696bc57fdcda2a43f85a18331fb61a311e653a40399e3eb2a35043874055a53`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wp-db-backup.php:681` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-db-backup.php
+++ b/wp-db-backup.php
@@ -681 +681 @@
+					// FIX: esc_html( $time )   /* or esc_attr / wp_kses_post depending on context */
 					echo gmdate( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $time + ( get_option( 'gmt_offset' ) * 3600 ) );
```

### 🟢 XSS — `wp-db-backup.php:1480` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-db-backup.php
+++ b/wp-db-backup.php
@@ -1480 +1480 @@
+// FIX: esc_html( $cron_recipient_input )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'wp_db_b_cron_recipient_input', $cron_recipient_input );
```

---

```
======================================
Round Summary

Target:          wp-db-backup
Version:         2.5.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo gmdate( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
