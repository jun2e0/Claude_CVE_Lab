# Vulnerability Scan Report — `groovy-menu-free` v1.4.8

- Generated: 2026-07-25 02:04:06Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `125d27690e951cf03c739586acfd5ccf5d7bb6929d9c0256dbc1ded5d612fd32`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 5 |

## Findings (candidates / confirmed)

### 🔵 XSS — `template/Preview.php:113` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/template/Preview.php
+++ b/template/Preview.php
@@ -113 +113 @@
+// FIX: esc_html( $rtl_flag )   /* or esc_attr / wp_kses_post depending on context */
 ?><html <?php echo $rtl_flag ? 'dir="rtl"' : ''; ?>>
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/walkers/inc/WalkerHelper.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gm_save_menu_item_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_menu_item_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/core/inc/GroovyMenuSettings.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gm_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax saveSettings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/core/inc/GroovyMenuSettings.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gm_save_styles`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax saveStyles() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/core/inc/GroovyMenuSettings.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gm_save_auto_integration`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax saveAutoIntegration() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/core/inc/GroovyMenuSettings.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gm_save_single_location_integration`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax saveSingleLocationIntegration() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          groovy-menu-free
Version:         1.4.8
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      ?><html <?php echo $rtl_flag ? 'dir="rtl"' : ''; ?>>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
