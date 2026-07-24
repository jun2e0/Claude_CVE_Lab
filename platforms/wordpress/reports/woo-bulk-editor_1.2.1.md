# Vulnerability Scan Report — `woo-bulk-editor` v1.2.1

- Generated: 2026-07-24 08:33:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dcfcb54dc431a574b2d67e549c3e061eacc1a8588aa8f83f5305886e5277bce4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 9 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### ⚪ HEADER_INJECTION — `lib/storage.php:48` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/storage.php
+++ b/lib/storage.php
@@ -48 +48 @@
+				// FIX: strip CR/LF and sanitize before header( $key )
 				setcookie( $key, $value, time() + 1 * 24 * 3600 ); // 1 day
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/alert.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woobe_dismiss_alert`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax woobe_dismiss_alert() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/rate_alert.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woobe_manage_alert`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax manage_alert() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/bulkoperations/bulkoperations.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woobe_bulkoperations_apply_default_combination`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax woobe_bulkoperations_apply_default_combination() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/bulkoperations/bulkoperations.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woobe_bulkoperations_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax woobe_bulkoperations_delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/bulkoperations/bulkoperations.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woobe_bulkoperations_attaching`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax woobe_bulkoperations_attaching() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/bulkoperations/bulkoperations.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woobe_bulkoperations_visibility`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax woobe_bulkoperations_visibility() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/history/history.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woobe_history_delete_solo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax woobe_history_delete_solo() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/history/history.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woobe_history_delete_bulk`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax woobe_history_delete_bulk() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/fprofiles/models/profiles.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woobe_fprofile_saved_cencel`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax fprofile_saved_cencel() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `ext/bulk/bulk.php:160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/bulk/bulk.php
+++ b/ext/bulk/bulk.php
@@ -160 +160 @@
+		// FIX: esc_html( $ids )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode( $ids );
```

### ⚫ XSS — `ext/bulk/bulk.php:363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/bulk/bulk.php
+++ b/ext/bulk/bulk.php
@@ -363 +363 @@
+		// FIX: esc_html( $_REQUEST['products_ids'] )   /* or esc_attr / wp_kses_post depending on context */
 		die( json_encode( $_REQUEST['products_ids'] ) );
```

### ⚫ XSS — `ext/bulkoperations/bulkoperations.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/bulkoperations/bulkoperations.php
+++ b/ext/bulkoperations/bulkoperations.php
@@ -77 +77 @@
+		// FIX: esc_html( $_REQUEST['attribute'] )   /* or esc_attr / wp_kses_post depending on context */
 		die( json_encode( WOOBE_HELPER::get_taxonomies_terms_hierarchy( sanitize_text_field( $_REQUEST['attribute'] ) ) ) );
```

### ⚫ XSS — `ext/bulkoperations/bulkoperations.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ext/bulkoperations/bulkoperations.php
+++ b/ext/bulkoperations/bulkoperations.php
@@ -89 +89 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				die( json_encode( $this->generate_combinations( $_REQUEST['arrays'] ) ) );
```

### ⚫ XSS — `index.php:848` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -848 +848 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_kses_post( $this->products->get_post_field( intval( $_REQUEST['product_id'] ), sanitize_key( $_REQUEST['field'] ), ( isset( $_REQUEST['post_parent'] ) ? intval( $_REQUEST['post_parent'] ) : 0 ) ) );
```

---

```
======================================
Round Summary

Target:          woo-bulk-editor
Version:         1.2.1
Finding:         header_injection via setcookie
Status:          needs_review
Candidates:      10  FalsePositives(x-verified): 5
Root Cause:      setcookie( $key, $value, time() + 1 * 24 * 3600 ); // 1 day
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
