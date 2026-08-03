# Vulnerability Scan Report — `sb-elementor-contact-form-db` v2.1.12

- Generated: 2026-08-03 02:37:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b261b88cb0e2b2626f04b0e7a844259ce171861374f3f7db9fca1a2f7e4dc19f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/feedback/admin-feedback-form.php:293` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/feedback/admin-feedback-form.php
+++ b/admin/feedback/admin-feedback-form.php
@@ -293 +293 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response          = wp_remote_post(
```

### 🔵 OPTIONS_WRITE — `includes/class-fdbgp-old-submission.php:99` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-fdbgp-old-submission.php
+++ b/includes/class-fdbgp-old-submission.php
@@ -99 +99 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('fdbgp_legacy_save_enabled', $enable);
```

## Cross-verified false positives

### ⚫ XSS — `admin/views/old-submission.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/old-submission.php
+++ b/admin/views/old-submission.php
@@ -106 +106 @@
+                    // FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
                     <li class="all"><a href="<?php echo esc_url(remove_query_arg(array('status', 'paged'))); ?>" class="<?php echo esc_attr( $status === 'publish' ? 'current' : '' ); ?>"><?php esc_html_e('All', 'sb-elementor-contact-form-db'); ?> <span class="count">(<?php echo intval($count_publish); ?>)</span></a> |</li>
```

### ⚫ XSS — `admin/views/old-submission.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/old-submission.php
+++ b/admin/views/old-submission.php
@@ -107 +107 @@
+                    // FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
                     <li class="trash"><a href="<?php echo esc_url(add_query_arg('status', 'trash', remove_query_arg('paged'))); ?>" class="<?php echo esc_attr( $status === 'trash' ? 'current' : '' ); ?>"><?php esc_html_e('Trash', 'sb-elementor-contact-form-db'); ?> <span class="count">(<?php echo intval($count_trash); ?>)</span></a></li>
```

---

```
======================================
Round Summary

Target:          sb-elementor-contact-form-db
Version:         2.1.12
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $response          = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
