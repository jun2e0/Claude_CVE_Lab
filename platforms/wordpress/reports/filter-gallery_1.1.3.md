# Vulnerability Scan Report — `filter-gallery` v1.1.3

- Generated: 2026-07-26 03:24:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6d2402862f1f99fd73f653ff2da7060c10e6bbdf40a9aa32142eb7ae73c9b894`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `filter-gallery.php:605` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ufg_gallery_filters`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ufg_gallery_filters_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `filter-gallery.php:866` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ufg_save_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ufg_save_gallery_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `filter-gallery.php:1058` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ufg_save_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ufg_save_setting_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `filter-gallery.php:1095` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ufg_remove_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ufg_remove_gallery_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `filter-gallery.php:1161` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ufg_clone_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ufg_clone_gallery_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `filter-gallery.php:699` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/filter-gallery.php
+++ b/filter-gallery.php
@@ -699 +699 @@
+		// FIX: esc_html( $filters )   /* or esc_attr / wp_kses_post depending on context */
 		print_r(($filters));
```

### ⚫ XSS — `filter-gallery.php:675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filter-gallery.php
+++ b/filter-gallery.php
@@ -675 +675 @@
+				// FIX: esc_html( $ufg_attachment_id )   /* or esc_attr / wp_kses_post depending on context */
 				echo wp_kses_post(ufg_get_filter_list($ufg_attachment_id, $filters, $selected_filters));
```

### ⚫ XSS — `filter-gallery.php:929` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filter-gallery.php
+++ b/filter-gallery.php
@@ -929 +929 @@
+						// FIX: esc_html( $ufg_attachment_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo wp_kses_post(ufg_get_filter_list($ufg_attachment_id, $filters, $selected_filters));
```

---

```
======================================
Round Summary

Target:          filter-gallery
Version:         1.1.3
Finding:         broken_access_control via authed-ajax:ufg_gallery_filters
Status:          authz_review
Candidates:      5  FalsePositives(x-verified): 3
Root Cause:      wp_ajax_ufg_gallery_filters -> ufg_gallery_filters_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
