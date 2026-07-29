# Vulnerability Scan Report — `attribute-stock-for-woocommerce` v2.2.10

- Generated: 2026-07-29 01:29:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e74209c9b926b25df554515e5f997811992a48dc88e3ecb5a666808a973849fd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `src/Aspects/Admin/Stock/StockListFilters.php:109` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Aspects/Admin/Stock/StockListFilters.php
+++ b/src/Aspects/Admin/Stock/StockListFilters.php
@@ -109 +109 @@
+// FIX: json_decode($ids) OR unserialize($ids, ['allowed_classes' => false])
 $ids = unserialize($result);
```

### 🔵 LFI — `src/Aspects/Admin/Stock/StockExport.php:46` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Aspects/Admin/Stock/StockExport.php
+++ b/src/Aspects/Admin/Stock/StockExport.php
@@ -46 +46 @@
+		// FIX: use an allowlist; validate_file($csv) and restrict to a known base dir
 		$csv = fopen($_FILES['import_file']['tmp_name'], 'r');
```

## Cross-verified false positives

### ⚫ XSS — `templates/admin/stock/list-filter.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/stock/list-filter.php
+++ b/templates/admin/stock/list-filter.php
@@ -27 +27 @@
+					// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?= esc_attr($key) ?>" <?php selected($key, $value) ?>><?= esc_html($option) ?></option>
```

### ⚫ XSS — `templates/admin/stock/list-filter.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/stock/list-filter.php
+++ b/templates/admin/stock/list-filter.php
@@ -35 +35 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="<?= esc_attr($key) ?>" <?php selected($key, $value) ?>><?= esc_html($option) ?></option>
```

---

```
======================================
Round Summary

Target:          attribute-stock-for-woocommerce
Version:         2.2.10
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $ids = unserialize($result);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
