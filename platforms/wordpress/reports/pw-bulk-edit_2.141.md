# Vulnerability Scan Report — `pw-bulk-edit` v2.141

- Generated: 2026-07-24 08:08:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0554bc88cc58d73d544ab6b6b24fb4dcb9633d81f50b02851222835b26613744`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `includes/views.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/views.php
+++ b/includes/views.php
@@ -49 +49 @@
+// FIX: json_decode($saved_views) OR unserialize($saved_views, ['allowed_classes' => false])
 $saved_views = maybe_unserialize( get_option( 'pwbe_views' ) );
```

### 🟢 DESERIALIZE — `pw-bulk-edit.php:192` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/pw-bulk-edit.php
+++ b/pw-bulk-edit.php
@@ -192 +192 @@
+// FIX: json_decode($views) OR unserialize($views, ['allowed_classes' => false])
 $views = maybe_unserialize( $option_value );
```

### 🟢 DESERIALIZE — `pw-bulk-edit.php:210` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/pw-bulk-edit.php
+++ b/pw-bulk-edit.php
@@ -210 +210 @@
+// FIX: json_decode($views) OR unserialize($views, ['allowed_classes' => false])
 $views = maybe_unserialize( $option_value );
```

### ⚪ XSS — `ui/results.php:248` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ui/results.php
+++ b/ui/results.php
@@ -248 +248 @@
+		// FIX: esc_html( $products )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="pwbe-filter-error-message"><?php echo $products; ?></div>
```

### 🟣 BROKEN_ACCESS_CONTROL — `pw-bulk-edit.php:127` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pwbe_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pw-bulk-edit.php:129` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pwbe_get_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_get_view() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pw-bulk-edit.php:130` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pwbe_save_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_view() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pw-bulk-edit.php:131` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pwbe_delete_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_delete_view() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pw-bulk-edit
Version:         2.141
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      $saved_views = maybe_unserialize( get_option( 'pwbe_views' ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
