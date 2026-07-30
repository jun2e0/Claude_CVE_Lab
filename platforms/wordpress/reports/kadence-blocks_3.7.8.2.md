# Vulnerability Scan Report — `kadence-blocks` v3.7.8.2

- Generated: 2026-07-30 05:20:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `760c6b8c5422178d742715765ee0bb7b484cbb56a2bd9dd84250c8d7ad819699`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/form-ajax.php:360` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/form-ajax.php
+++ b/includes/form-ajax.php
@@ -360 +360 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/advanced-form/advanced-form-ajax.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:kb_process_advanced_form_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler process_ajax() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['kb_form_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/settings/class-kadence-blocks-settings.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kadence_blocks_activate_deactivate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_blocks_activate_deactivate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/settings/class-kadence-blocks-settings.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kadence_blocks_save_config`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_blocks_save_config() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/settings/class-kadence-blocks-settings.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kadence_post_default_width`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_default_editor_width() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-kadence-blocks-cpt-import-export.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-kadence-blocks-cpt-import-export.php
+++ b/includes/class-kadence-blocks-cpt-import-export.php
@@ -192 +192 @@
+				// FIX: esc_html( $_GET['error_message'] )   /* or esc_attr / wp_kses_post depending on context */
 				<p><?php echo esc_html(urldecode($_GET['error_message'])); ?></p>
```

---

```
======================================
Round Summary

Target:          kadence-blocks
Version:         3.7.8.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
