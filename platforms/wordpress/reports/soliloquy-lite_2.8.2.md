# Vulnerability Scan Report — `soliloquy-lite` v2.8.2

- Generated: 2026-07-24 05:36:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1ac050414065a38cbf827014f1ca04c02f8ca258c96986b7133b4f787e716a1b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/admin/ajax.php:1146` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/ajax.php
+++ b/includes/admin/ajax.php
@@ -1146 +1146 @@
+// FIX: esc_html( $js )   /* or esc_attr / wp_kses_post depending on context */
 echo $js; //@codingStandardsIgnoreLine
```

### 🟢 XSS — `includes/admin/metaboxes.php:721` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/metaboxes.php
+++ b/includes/admin/metaboxes.php
@@ -721 +721 @@
+// FIX: esc_html( $slide_view )   /* or esc_attr / wp_kses_post depending on context */
 <li><a href="#" class="soliloquy-display-grid soliloquy-display<?php echo 'grid' === $slide_view ? ' active-display' : ''; ?>" data-soliloquy-display="grid"><i class="soliloquy-icon-grid"></i></a></li>
```

### 🟢 XSS — `soliloquy-lite.php:594` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/soliloquy-lite.php
+++ b/soliloquy-lite.php
@@ -594 +594 @@
+// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 echo do_shortcode( $shortcode );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/ajax.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:soliloquy_init_sliders`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler init_sliders() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/notifications.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:soliloquy_notification_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/review.php:78` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:soliloquy_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/ajax.php:384` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/ajax.php
+++ b/includes/admin/ajax.php
@@ -384 +384 @@
+		// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_json_encode( $html );
```

---

```
======================================
Round Summary

Target:          soliloquy-lite
Version:         2.8.2
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      echo $js; //@codingStandardsIgnoreLine
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
