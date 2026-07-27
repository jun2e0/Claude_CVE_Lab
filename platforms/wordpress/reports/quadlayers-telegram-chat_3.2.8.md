# Vulnerability Scan Report — `quadlayers-telegram-chat` v3.2.8

- Generated: 2026-07-27 11:08:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4bee93dcbe8e042da22f5fb7e2db3dc68ae9b5fe4060c6b2cb3a1dd9e7141ed3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `lib/controllers/class-contact.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qltgm_delete_contact`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_delete_contact() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `lib/view/backend/pages/parts/header.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/view/backend/pages/parts/header.php
+++ b/lib/view/backend/pages/parts/header.php
@@ -63 +63 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				nav-tab<?php echo ( isset( $_GET['page'] ) && $_GET['page'] == $tab[2] ) ? ' nav-tab-active' : ''; ?> "><?php echo wp_kses_post( $tab[0] ); ?></a>
```

---

```
======================================
Round Summary

Target:          quadlayers-telegram-chat
Version:         3.2.8
Finding:         broken_access_control via authed-ajax:qltgm_delete_contact
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_qltgm_delete_contact -> ajax_delete_contact()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
