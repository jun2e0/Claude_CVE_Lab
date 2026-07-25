# Vulnerability Scan Report — `axiachat-ai` v4.3.0

- Generated: 2026-07-25 10:03:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9a8a4b0beef8200ca95a32ddeeee94d21fa9d78ec34d5aca817306748e654d19`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 12 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 LFI — `axiachat-ai.php:414` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/axiachat-ai.php
+++ b/axiachat-ai.php
@@ -414 +414 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile( $path );
```

### 🟡 DESERIALIZE — `includes/contexto-ajax-create.php:362` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/contexto-ajax-create.php
+++ b/includes/contexto-ajax-create.php
@@ -362 +362 @@
+// FIX: json_decode($items) OR unserialize($items, ['allowed_classes' => false])
 $items = maybe_unserialize($context['items_to_process']);
```

### 🟡 SSRF — `includes/contexto-ajax-modify.php:382` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/contexto-ajax-modify.php
+++ b/includes/contexto-ajax-modify.php
@@ -382 +382 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 SSRF — `includes/contexto-ajax-modify.php:518` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/contexto-ajax-modify.php
+++ b/includes/contexto-ajax-modify.php
@@ -518 +518 @@
+// FIX: wp_http_validate_url( $endpoint ) + host allowlist before the request
 wp_remote_post( $endpoint, [
```

### 🟡 SSRF — `includes/contexto-ajax-modify.php:719` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/contexto-ajax-modify.php
+++ b/includes/contexto-ajax-modify.php
@@ -719 +719 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post(
```

### 🟢 SSRF — `includes/add-ons/leads/class-leads-manager.php:699` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/add-ons/leads/class-leads-manager.php
+++ b/includes/add-ons/leads/class-leads-manager.php
@@ -699 +699 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $webhook_url, [
```

### 🟢 PATH_TRAVERSAL — `includes/file-upload-ajax.php:441` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $tmp_path)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/file-upload-ajax.php
+++ b/includes/file-upload-ajax.php
@@ -441 +441 @@
+// FIX: sanitize_file_name( basename( $real_path ) ) + base-dir containment check
 @unlink( $real_path );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/bots_ajax.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_bots_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax aichat_bots_list() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/bots_ajax.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_bot_create`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax aichat_bot_create() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/bots_ajax.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_bot_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax aichat_bot_update() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/bots_ajax.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_bot_reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax aichat_bot_reset() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/bots_ajax.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_bot_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax aichat_bot_delete() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/contexto-ajax-create.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_process_context`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax aichat_process_context() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/contexto-ajax-settings.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_update_context_name`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax aichat_update_context_name() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/contexto-ajax-settings.php:70` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_delete_context`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax aichat_delete_context() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/training-ajax.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_training_save_instructions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax aichat_training_save_instructions() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/training-ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_training_save_context_sources`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax aichat_training_save_context_sources() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/training-ajax.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_training_set_bot_context`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax aichat_training_set_bot_context() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/training-ajax.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aichat_training_save_advanced`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax aichat_training_save_advanced() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/contexto-ajax-modify.php:494` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/contexto-ajax-modify.php
+++ b/includes/contexto-ajax-modify.php
@@ -494 +494 @@
+// FIX: json_decode($items) OR unserialize($items, ['allowed_classes' => false])
 $items = maybe_unserialize( $context['items_to_process'] );
```

### ⚫ DESERIALIZE — `includes/contexto-ajax-modify.php:628` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/contexto-ajax-modify.php
+++ b/includes/contexto-ajax-modify.php
@@ -628 +628 @@
+// FIX: json_decode($current) OR unserialize($current, ['allowed_classes' => false])
 $current = maybe_unserialize( $context['items_to_process'] );
```

### ⚫ DESERIALIZE — `includes/contexto-ajax-settings.php:226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/contexto-ajax-settings.php
+++ b/includes/contexto-ajax-settings.php
@@ -226 +226 @@
+// FIX: json_decode($current_queue) OR unserialize($current_queue, ['allowed_classes' => false])
 $current_queue = maybe_unserialize($row['items_to_process']);
```

---

```
======================================
Round Summary

Target:          axiachat-ai
Version:         4.3.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      19  FalsePositives(x-verified): 3
Root Cause:      readfile( $path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
