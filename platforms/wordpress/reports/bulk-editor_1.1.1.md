# Vulnerability Scan Report — `bulk-editor` v1.1.1

- Generated: 2026-07-25 02:04:53Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `2005e1bbe34d826d324e8d6aec80dc1f9aab265c16c8dfa4a463b35ec9d1fb8d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ext/bulk/bulk.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpbe_bulk_delete_posts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpbe_bulk_delete_posts() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/history/history.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpbe_history_revert_bulk_portion`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpbe_history_revert_bulk_portion() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/history/history.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpbe_history_delete_solo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpbe_history_delete_solo() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/history/history.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpbe_history_delete_bulk`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpbe_history_delete_bulk() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `lib/storage.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/storage.php
+++ b/lib/storage.php
@@ -47 +47 @@
+                // FIX: strip CR/LF and sanitize before header( $key )
                 setcookie($key, $value, time() + 1 * 24 * 3600); //1 day
```

### ⚫ XSS — `index.php:372` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -372 +372 @@
+				// FIX: esc_html( $_GET['start_page'] )   /* or esc_attr / wp_kses_post depending on context */
 				var start_page = <?php echo (isset($_GET['start_page']) ? intval($_GET['start_page']) : 0) ?>;
```

---

```
======================================
Round Summary

Target:          bulk-editor
Version:         1.1.1
Finding:         broken_access_control via authed-ajax:wpbe_bulk_delete_posts
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_wpbe_bulk_delete_posts -> wpbe_bulk_delete_posts()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
