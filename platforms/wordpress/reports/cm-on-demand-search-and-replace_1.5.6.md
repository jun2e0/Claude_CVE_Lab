# Vulnerability Scan Report — `cm-on-demand-search-and-replace` v1.5.6

- Generated: 2026-07-20 14:44:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `82cca27870e7f2b7aabf9618ccc3334d30cfe396614e8ce8d706765bb213b4a8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `package/cminds-free.php:2773` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/package/cminds-free.php
+++ b/package/cminds-free.php
@@ -2773 +2773 @@
+// FIX: esc_html( $_SERVER['SERVER_SOFTWARE'] )   /* or esc_attr / wp_kses_post depending on context */
 Web Server Info:          <?php echo $_SERVER['SERVER_SOFTWARE'] . "\n"; ?>
```

### 🔵 XSS — `package/cminds-free.php:2897` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/package/cminds-free.php
+++ b/package/cminds-free.php
@@ -2897 +2897 @@
+				// FIX: esc_html( $_POST['cminds-sysinfo'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo wp_strip_all_tags($_POST['cminds-sysinfo']);
```

### ⚪ OPEN_REDIRECT — `package/cminds-free.php:129` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/package/cminds-free.php
+++ b/package/cminds-free.php
@@ -129 +129 @@
+                    // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
                     wp_redirect($url);
```

---

```
======================================
Round Summary

Target:          cm-on-demand-search-and-replace
Version:         1.5.6
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      Web Server Info:          <?php echo $_SERVER['SERVER_SOFTWARE'] . "\n"; ?>
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
