# Vulnerability Scan Report — `wc-ajax-product-filter` v4.4.0

- Generated: 2026-07-29 00:04:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `881347959e5aaf7a7195fa39f01e69aa3b2eaabe32e82ea41fe8f49434fd66b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/hooks/class-wcapf-api.php:169` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hooks/class-wcapf-api.php
+++ b/includes/hooks/class-wcapf-api.php
@@ -169 +169 @@
+// FIX: json_decode($filter) OR unserialize($filter, ['allowed_classes' => false])
 $filter = maybe_unserialize( $post->post_content );
```

### 🟡 DESERIALIZE — `includes/hooks/class-wcapf-api.php:175` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hooks/class-wcapf-api.php
+++ b/includes/hooks/class-wcapf-api.php
@@ -175 +175 @@
+// FIX: json_decode($form_settings) OR unserialize($form_settings, ['allowed_classes' => false])
 $form_settings = maybe_unserialize( $form->post_content );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/migration/class-wcapf-v4-migration-hooks.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcapf_dismiss_v4_migration_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_v4_migration_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/migration/class-wcapf-v4-migration-hooks.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcapf_dismiss_v4_review_filters_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_v4_review_filters_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wc-ajax-product-filter
Version:         4.4.0
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $filter = maybe_unserialize( $post->post_content );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
