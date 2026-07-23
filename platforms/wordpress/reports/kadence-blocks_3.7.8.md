# Vulnerability Scan Report — `kadence-blocks` v3.7.8

- Generated: 2026-07-23 00:38:57Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `cefdb4cbc429e5f19e48e843ef95e132cca4b8685480068d4f7bb11b7cd53b08`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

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
Version:         3.7.8
Finding:         broken_access_control via authed-ajax:kadence_blocks_activate_deactivate
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_kadence_blocks_activate_deactivate -> ajax_blocks_activate_deactivate()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
