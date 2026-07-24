# Vulnerability Scan Report — `wp-webhooks` v3.4.3

- Generated: 2026-07-24 07:24:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3572707538516e97100aad4f839e92025a6c845ade932fc8b219b33e81ac8a18`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `core/includes/classes/class-wp-webhooks-pro-run.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ironikus_change_status_webhook_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ironikus_change_status_webhook_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/includes/classes/class-wp-webhooks-pro-run.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ironikus_save_webhook_trigger_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ironikus_save_webhook_trigger_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/includes/classes/class-wp-webhooks-pro-run.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ironikus_save_webhook_action_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ironikus_save_webhook_action_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `core/includes/classes/class-wp-webhooks-pro-helpers.php:494` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/core/includes/classes/class-wp-webhooks-pro-helpers.php
+++ b/core/includes/classes/class-wp-webhooks-pro-helpers.php
@@ -494 +494 @@
+			// FIX: use an allowlist; validate_file($response) and restrict to a known base dir
 			$response = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          wp-webhooks
Version:         3.4.3
Finding:         broken_access_control via authed-ajax:ironikus_change_status_webhook_action
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_ironikus_change_status_webhook_action -> ironikus_change_status_webhook_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
