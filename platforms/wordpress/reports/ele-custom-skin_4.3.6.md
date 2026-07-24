# Vulnerability Scan Report — `ele-custom-skin` v4.3.6

- Generated: 2026-07-24 14:13:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db96ab049035793d0677020db34e0f50d93be37835a7fa91c3c375294042aafc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚪ needs_review | 5 |

## Findings (candidates / confirmed)

### ⚪ XSS — `modules/color-scheme/widgets/class-ecs-color-switcher-widget.php:380` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/color-scheme/widgets/class-ecs-color-switcher-widget.php
+++ b/modules/color-scheme/widgets/class-ecs-color-switcher-widget.php
@@ -380 +380 @@
+		// FIX: esc_html( $is_dark )   /* or esc_attr / wp_kses_post depending on context */
 		<button class="ecs-dms-btn<?php echo $is_dark ? ' is-active' : ''; ?>"
```

### ⚪ XSS — `modules/color-scheme/widgets/class-ecs-color-switcher-widget.php:395` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/color-scheme/widgets/class-ecs-color-switcher-widget.php
+++ b/modules/color-scheme/widgets/class-ecs-color-switcher-widget.php
@@ -395 +395 @@
+		// FIX: esc_html( $is_dark )   /* or esc_attr / wp_kses_post depending on context */
 		<button class="ecs-dms-btn ecs-dms-btn-light<?php echo ! $is_dark ? ' is-active' : ''; ?>"
```

### ⚪ XSS — `modules/color-scheme/widgets/class-ecs-color-switcher-widget.php:397` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/color-scheme/widgets/class-ecs-color-switcher-widget.php
+++ b/modules/color-scheme/widgets/class-ecs-color-switcher-widget.php
@@ -397 +397 @@
+		        // FIX: esc_html( $is_dark )   /* or esc_attr / wp_kses_post depending on context */
 		        aria-pressed="<?php echo ! $is_dark ? 'true' : 'false'; ?>">
```

### ⚪ XSS — `modules/color-scheme/widgets/class-ecs-color-switcher-widget.php:400` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/color-scheme/widgets/class-ecs-color-switcher-widget.php
+++ b/modules/color-scheme/widgets/class-ecs-color-switcher-widget.php
@@ -400 +400 @@
+		// FIX: esc_html( $is_dark )   /* or esc_attr / wp_kses_post depending on context */
 		<button class="ecs-dms-btn ecs-dms-btn-dark<?php echo $is_dark ? ' is-active' : ''; ?>"
```

### ⚪ XSS — `modules/color-scheme/widgets/class-ecs-color-switcher-widget.php:402` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/color-scheme/widgets/class-ecs-color-switcher-widget.php
+++ b/modules/color-scheme/widgets/class-ecs-color-switcher-widget.php
@@ -402 +402 @@
+		        // FIX: esc_html( $is_dark )   /* or esc_attr / wp_kses_post depending on context */
 		        aria-pressed="<?php echo $is_dark ? 'true' : 'false'; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax-pagination.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ecsload`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler get_document_data() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ele-custom-skin
Version:         4.3.6
Finding:         xss via echo
Status:          needs_review
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      <button class="ecs-dms-btn<?php echo $is_dark ? ' is-active' : ''; ?>"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
