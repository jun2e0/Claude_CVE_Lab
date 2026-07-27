# Vulnerability Scan Report — `testimonial-widgets` v1.4.13

- Generated: 2026-07-27 00:56:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c94b97f137ea0cba7f41dabc1d199bd9c31cf9a8c365b4e61a85ce0097d9a60f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 17 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:104` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -104 +104 @@
+// FIX: json_decode($widget_value) OR unserialize($widget_value, ['allowed_classes' => false])
 $widget_value = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:114` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -114 +114 @@
+// FIX: json_decode($widget_value) OR unserialize($widget_value, ['allowed_classes' => false])
 $widget_value = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:238` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -238 +238 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:285` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -285 +285 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:318` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -318 +318 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:338` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -338 +338 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:365` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -365 +365 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:393` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -393 +393 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:417` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -417 +417 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:438` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -438 +438 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:459` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -459 +459 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:479` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -479 +479 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:499` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -499 +499 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:519` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -519 +519 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:539` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -539 +539 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:559` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -559 +559 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

### 🟡 DESERIALIZE — `tabs/create-widget-header.php:579` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tabs/create-widget-header.php
+++ b/tabs/create-widget-header.php
@@ -579 +579 @@
+// FIX: json_decode($widget) OR unserialize($widget, ['allowed_classes' => false])
 $widget = unserialize($w->value);
```

---

```
======================================
Round Summary

Target:          testimonial-widgets
Version:         1.4.13
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      17  FalsePositives(x-verified): 0
Root Cause:      $widget_value = unserialize($w->value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
