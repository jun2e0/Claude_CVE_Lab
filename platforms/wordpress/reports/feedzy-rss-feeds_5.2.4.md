# Vulnerability Scan Report — `feedzy-rss-feeds` v5.2.4

- Generated: 2026-07-24 08:29:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ef47ed36081bbb28987034b5bfc7c076a274c507c41e2bc43423e7d0fd7a30ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/feedzy-rss-feeds-limited-offers.php:95` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_themeisle_sale_notice_feedzy`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax disable_notification_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/feedzy-rss-feeds-ui.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/feedzy-rss-feeds-ui.php
+++ b/includes/admin/feedzy-rss-feeds-ui.php
@@ -199 +199 @@
+					// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="page-title h1"><?php echo isset( $_GET['action'] ) && 'edit' === $_GET['action'] ? esc_html__( 'Edit Import', 'feedzy-rss-feeds' ) : esc_html__( 'New Import', 'feedzy-rss-feeds' ); // phpcs:ignore WordPress.Security.NonceVerification ?></div>
```

---

```
======================================
Round Summary

Target:          feedzy-rss-feeds
Version:         5.2.4
Finding:         broken_access_control via authed-ajax:dismiss_themeisle_sale_notice_feedzy
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_dismiss_themeisle_sale_notice_feedzy -> disable_notification_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
