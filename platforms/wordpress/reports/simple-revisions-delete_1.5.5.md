# Vulnerability Scan Report — `simple-revisions-delete` v1.5.5

- Generated: 2026-08-02 07:56:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5c8af5e1592b001d61b18ddf7e407dd9b4c21eb1fb1c570938024a6e45f4fadf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `wp-simple-revisions-delete-once.php:25` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wp-simple-revisions-delete-once.php
+++ b/wp-simple-revisions-delete-once.php
@@ -25 +25 @@
+			// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div id="wpsrd-btn-container" style="display:none"><a href="#delete-revision" data-nonce="' . $nonce . '" class="action wpsrd-btn once">' . __( 'Delete' ) . '</a></div>';
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-simple-revisions-delete-single.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsrd_purge_revisions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsrd_purge_revisions() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-revisions-delete
Version:         1.5.5
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo '<div id="wpsrd-btn-container" style="display:none"><a href="#delete-revisi
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
