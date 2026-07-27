# Vulnerability Scan Report — `double-opt-in` v5.1.5

- Generated: 2026-07-26 23:58:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a90e1ff6678730bff89eb3d923223232eceb9677925234f4181bc0b87e2c654a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `compatibility/OptInFrontend.class.php:1145` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/compatibility/OptInFrontend.class.php
+++ b/compatibility/OptInFrontend.class.php
@@ -1145 +1145 @@
+// FIX: json_decode($files) OR unserialize($files, ['allowed_classes' => false])
 $files = maybe_unserialize( $OptIn->get_files() );
```

### 🟡 DESERIALIZE — `compatibility/cf7/CF7Frontend.class.php:326` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/compatibility/cf7/CF7Frontend.class.php
+++ b/compatibility/cf7/CF7Frontend.class.php
@@ -326 +326 @@
+// FIX: json_decode($files) OR unserialize($files, ['allowed_classes' => false])
 $files = maybe_unserialize( $OptIn->get_files() );
```

### 🟡 DESERIALIZE — `src/Integration/CF7Integration.php:483` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Integration/CF7Integration.php
+++ b/src/Integration/CF7Integration.php
@@ -483 +483 @@
+// FIX: json_decode($files) OR unserialize($files, ['allowed_classes' => false])
 $files = maybe_unserialize( $optIn->get_files() );
```

## Cross-verified false positives

### ⚫ XSS — `core/Ajax.class.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/Ajax.class.php
+++ b/core/Ajax.class.php
@@ -99 +99 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( [ 'status' => 200, 'content' => $content ] );
```

### ⚫ DESERIALIZE — `core/Ajax.class.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/Ajax.class.php
+++ b/core/Ajax.class.php
@@ -166 +166 @@
+// FIX: json_decode($formfields) OR unserialize($formfields, ['allowed_classes' => false])
 $formfields = maybe_unserialize( $OptIn->get_content() );
```

### ⚫ SQLI — `src/Admin/AdminRestController.php:780` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/AdminRestController.php
+++ b/src/Admin/AdminRestController.php
@@ -780 +780 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ), ARRAY_A );
```

### ⚫ SQLI — `src/Admin/AdminRestController.php:901` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/AdminRestController.php
+++ b/src/Admin/AdminRestController.php
@@ -901 +901 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ), ARRAY_A );
```

### ⚫ SQLI — `src/Admin/AdminRestController.php:1066` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/AdminRestController.php
+++ b/src/Admin/AdminRestController.php
@@ -1066 +1066 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 		$row = $wpdb->get_row( $wpdb->prepare( "SELECT id, hash, doubleoptin FROM {$table} WHERE id = %d", $id ), ARRAY_A );
```

---

```
======================================
Round Summary

Target:          double-opt-in
Version:         5.1.5
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 5
Root Cause:      $files = maybe_unserialize( $OptIn->get_files() );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
