# Vulnerability Scan Report — `countdown-builder` v3.0.8

- Generated: 2026-07-31 16:00:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `86069892676891b212192f2a761ab8f1650d55721b046d0587473dbf602a3780`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `classes/Ajax.php:68` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Ajax.php
+++ b/classes/Ajax.php
@@ -68 +68 @@
+		// FIX: use an allowlist; validate_file($value) and restrict to a known base dir
 		$value = ! empty( $_REQUEST['include'] ) ? array_map( 'intval', $_REQUEST['include'] ) : null;
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Ajax.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ycd_dont_show_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dontShowReview() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Ajax.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ycd_change_review_show_period`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax changeReviewPeriod() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `assets/views/newsletters/options.php:183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/views/newsletters/options.php
+++ b/assets/views/newsletters/options.php
@@ -183 +183 @@
+		// FIX: esc_html( $_GET['postId'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="id" value="<?php echo esc_attr($_GET['postId']);?>"/>
```

### ⚫ XSS — `assets/views/subscriptionSection.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/views/subscriptionSection.php
+++ b/assets/views/subscriptionSection.php
@@ -61 +61 @@
+            // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
             <button class="btn reset-sent-newslatter" data-id="<?php echo esc_attr($id); ?>" <?php echo empty($sent)? 'disabled': ''?>>Reset</button>
```

---

```
======================================
Round Summary

Target:          countdown-builder
Version:         3.0.8
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      $value = ! empty( $_REQUEST['include'] ) ? array_map( 'intval', $_REQUEST['inclu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
