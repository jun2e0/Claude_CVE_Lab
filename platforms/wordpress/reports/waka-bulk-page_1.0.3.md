# Vulnerability Scan Report — `waka-bulk-page` v1.0.3

- Generated: 2026-08-18 05:22:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `caba3eea510ebfa6ab8f1cd8fa96a50c34bf81136ad77a5785f95ca399233d66`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-waka-bulk-page-admin.php:203` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-waka-bulk-page-admin.php
+++ b/includes/class-waka-bulk-page-admin.php
@@ -203 +203 @@
+// FIX: esc_html( $message_ko )   /* or esc_attr / wp_kses_post depending on context */
 <div class="notice notice-error is-dismissible"><?php echo $message_ko; ?></div>
```

### 🔵 OPTIONS_WRITE — `includes/class-waka-bulk-page-admin.php:132` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-waka-bulk-page-admin.php
+++ b/includes/class-waka-bulk-page-admin.php
@@ -132 +132 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option('wbp_preferred_status', $_POST['wbp-status']);
```

---

```
======================================
Round Summary

Target:          waka-bulk-page
Version:         1.0.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <div class="notice notice-error is-dismissible"><?php echo $message_ko; ?></div>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
