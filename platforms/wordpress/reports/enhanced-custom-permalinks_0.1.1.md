# Vulnerability Scan Report — `enhanced-custom-permalinks` v0.1.1

- Generated: 2026-12-13 00:52:22Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `88b0ae2ad0f3d6734b70c44b65c9d19a8e5bdaa39104707fa3680a23dd9ca735`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `enh-custom-permalinks.php:482` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $permalink)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/enh-custom-permalinks.php
+++ b/enh-custom-permalinks.php
@@ -482 +482 @@
+// FIX: esc_html( $permalink )   /* or esc_attr / wp_kses_post depending on context */
 style="width: 250px; <?php if ( !$permalink ) echo 'color: #ddd;' ?>"
```

### 🔵 XSS — `enh-custom-permalinks.php:653` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/enh-custom-permalinks.php
+++ b/enh-custom-permalinks.php
@@ -653 +653 @@
+		// FIX: esc_html( $redirectUrl )   /* or esc_attr / wp_kses_post depending on context */
 		document.location = '<?php echo $redirectUrl ?>'
```

### 🔵 XSS — `enh-custom-permalinks.php:662` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/enh-custom-permalinks.php
+++ b/enh-custom-permalinks.php
@@ -662 +662 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form method="post" action="<?php echo $_SERVER['REQUEST_URI'] ?>">
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `enh-custom-permalinks.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/enh-custom-permalinks.php
+++ b/enh-custom-permalinks.php
@@ -122 +122 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 		wp_redirect( get_home_url()."/".$url, 301 );
```

---

```
======================================
Round Summary

Target:          enhanced-custom-permalinks
Version:         0.1.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      style="width: 250px; <?php if ( !$permalink ) echo 'color: #ddd;' ?>"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
