# Vulnerability Scan Report — `sticky-menu-or-anything-on-scroll` v2.35

- Generated: 2026-07-24 14:12:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6d4a24caebb650dbf3714b44bdf17a2e7bf3de6f3dce224722178f6ea508b3e3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 XSS — `sticky-menu-or-anything.php:436` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sticky-menu-or-anything.php
+++ b/sticky-menu-or-anything.php
@@ -436 +436 @@
+					// FIX: esc_html( $activeTab )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="tab-content tab-sticky-advanced <?php if ($activeTab != 'advanced') {echo 'hide';}?>">
```

### 🔵 XSS — `sticky-menu-or-anything.php:507` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sticky-menu-or-anything.php
+++ b/sticky-menu-or-anything.php
@@ -507 +507 @@
+					// FIX: esc_html( $activeTab )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="tab-content tab-sticky-main tab-sticky-advanced <?php if (($activeTab != 'main') && ($activeTab != 'advanced')) {echo 'hide';} ?>">
```

### 🔵 XSS — `sticky-menu-or-anything.php:517` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sticky-menu-or-anything.php
+++ b/sticky-menu-or-anything.php
@@ -517 +517 @@
+				// FIX: esc_html( $activeTab )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="tab-content tab-sticky-faq <?php if ($activeTab != 'faq') {echo 'hide';} ?>">
```

### ⚪ XSS — `sticky-menu-or-anything.php:337` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sticky-menu-or-anything.php
+++ b/sticky-menu-or-anything.php
@@ -337 +337 @@
+					// FIX: esc_html( $activeTab )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="tab-content tab-sticky-main <?php if ($activeTab != 'main') {echo 'hide';} ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `sticky-menu-or-anything.php:1203` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sticky_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sticky_ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `sticky-menu-or-anything.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sticky-menu-or-anything.php
+++ b/sticky-menu-or-anything.php
@@ -250 +250 @@
+				// FIX: esc_html( $activeTab )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php if ($activeTab == 'main') { echo 'nav-tab-active'; } ?>" href="#main"><?php esc_html_e('Basic settings','sticky-menu-or-anything-on-scroll'); ?></a>
```

### ⚫ XSS — `sticky-menu-or-anything.php:251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sticky-menu-or-anything.php
+++ b/sticky-menu-or-anything.php
@@ -251 +251 @@
+				// FIX: esc_html( $activeTab )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php if ($activeTab == 'advanced') { echo 'nav-tab-active'; } ?>" href="#advanced"><?php esc_html_e('Advanced settings','sticky-menu-or-anything-on-scroll'); ?></a>
```

### ⚫ XSS — `sticky-menu-or-anything.php:252` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sticky-menu-or-anything.php
+++ b/sticky-menu-or-anything.php
@@ -252 +252 @@
+        // FIX: esc_html( $activeTab )   /* or esc_attr / wp_kses_post depending on context */
         <a class="nav-tab <?php if ($activeTab == 'faq') { echo ' nav-tab-active'; } ?>" href="#faq"><?php esc_html_e('Support/FAQ','sticky-menu-or-anything-on-scroll'); ?></a>
```

---

```
======================================
Round Summary

Target:          sticky-menu-or-anything-on-scroll
Version:         2.35
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 3
Root Cause:      <div class="tab-content tab-sticky-advanced <?php if ($activeTab != 'advanced') 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
