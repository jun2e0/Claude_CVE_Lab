# Vulnerability Scan Report — `woo-multi-currency` v2.2.15

- Generated: 2026-07-27 11:07:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `147c46bc19913d371465cac205aee5124d484a2bc02f01310c066a0755249362`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/system.php:110` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/system.php
+++ b/admin/system.php
@@ -110 +110 @@
+// FIX: esc_html( $_SERVER )   /* or esc_attr / wp_kses_post depending on context */
 <pre><?php print_r( array_map( 'esc_html', $_SERVER ) ) ?></pre>
```

## Cross-verified false positives

### ⚫ LFI — `plugins/woo-wallet.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/plugins/woo-wallet.php
+++ b/plugins/woo-wallet.php
@@ -59 +59 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          woo-multi-currency
Version:         2.2.15
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      <pre><?php print_r( array_map( 'esc_html', $_SERVER ) ) ?></pre>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
