# Vulnerability Scan Report — `gtmetrix-for-wordpress` v0.4.8

- Generated: 2026-08-11 00:25:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `19eccc24c8a99f92ff5aaa6cb7c6ca1a8dbb9f5bb60bdd4dc344fed42c3400d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `gtmetrix-for-wordpress.php:1356` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/gtmetrix-for-wordpress.php
+++ b/gtmetrix-for-wordpress.php
@@ -1356 +1356 @@
+// FIX: json_decode($notifications) OR unserialize($notifications, ['allowed_classes' => false])
 $notifications = unserialize( $custom_fields['gfw_notifications'][0] );
```

### 🟢 XSS — `gtmetrix-for-wordpress.php:986` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/gtmetrix-for-wordpress.php
+++ b/gtmetrix-for-wordpress.php
@@ -986 +986 @@
+// FIX: esc_html( $custom_fields['gfw_adblock'] )   /* or esc_attr / wp_kses_post depending on context */
 <div style="text-align: center"><b>Adblock:</b> <?php echo ( $custom_fields['gfw_adblock'][0] ? 'On' : 'Off' ); ?></div>
```

## Cross-verified false positives

### ⚫ XSS — `gtmetrix-for-wordpress.php:1020` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gtmetrix-for-wordpress.php
+++ b/gtmetrix-for-wordpress.php
@@ -1020 +1020 @@
+                // FIX: esc_html( $_POST['id'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<div><a href="' . esc_html( wp_unslash( $_POST['id'] ) ) . '" class="gfw-open-graph gfw-scores-graph" id="gfw-scores-graph">PageSpeed and YSlow scores graph</a></div>';
```

### ⚫ XSS — `gtmetrix-for-wordpress.php:1021` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gtmetrix-for-wordpress.php
+++ b/gtmetrix-for-wordpress.php
@@ -1021 +1021 @@
+                // FIX: esc_html( $_POST['id'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<div><a href="' . esc_html( wp_unslash( $_POST['id'] ) ) . '" class="gfw-open-graph gfw-times-graph" id="gfw-times-graph">Page load times graph</a></div>';
```

### ⚫ XSS — `gtmetrix-for-wordpress.php:1022` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gtmetrix-for-wordpress.php
+++ b/gtmetrix-for-wordpress.php
@@ -1022 +1022 @@
+                // FIX: esc_html( $_POST['id'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<div><a href="' . esc_html( wp_unslash( $_POST['id'] ) ) . '" class="gfw-open-graph gfw-sizes-graph" id="gfw-sizes-graph">Page sizes graph</a></div>';
```

---

```
======================================
Round Summary

Target:          gtmetrix-for-wordpress
Version:         0.4.8
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      $notifications = unserialize( $custom_fields['gfw_notifications'][0] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
