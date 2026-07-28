# Vulnerability Scan Report — `koko-analytics` v2.5.1

- Generated: 2026-07-28 12:53:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f047d036fabaab5499bbde4baa5fde8209f31aee24aafe75da236a16046b4f73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `src/Resources/functions/collect.php:330` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/src/Resources/functions/collect.php
+++ b/src/Resources/functions/collect.php
@@ -330 +330 @@
+        // FIX: strip CR/LF and sanitize before header( $things )
         \setcookie('_koko_analytics_pages_viewed', \join('-', $things), (new DateTimeImmutable('tomorrow, midnight', get_site_timezone()))->getTimestamp(), '/', "", false, true);
```

### 🟠 LFI — `src/Resources/functions/collect.php:368` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/src/Resources/functions/collect.php
+++ b/src/Resources/functions/collect.php
@@ -368 +368 @@
+            // FIX: use an allowlist; validate_file($things) and restrict to a known base dir
             $things = \file($session_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
```

### 🟢 PATH_TRAVERSAL — `src/Resources/functions/collect.php:366` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/src/Resources/functions/collect.php
+++ b/src/Resources/functions/collect.php
@@ -366 +366 @@
+// FIX: sanitize_file_name( basename( $session_file ) ) + base-dir containment check
 \unlink($session_file);
```

### 🟢 PATH_TRAVERSAL — `src/Resources/functions/collect.php:387` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/src/Resources/functions/collect.php
+++ b/src/Resources/functions/collect.php
@@ -387 +387 @@
+// FIX: sanitize_file_name( basename( $session_file ) ) + base-dir containment check
 \file_put_contents($session_file, $append, FILE_APPEND | LOCK_EX);
```

### 🔵 RCE — `src/Admin/Actions.php:75` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Actions.php
+++ b/src/Admin/Actions.php
@@ -75 +75 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $map[$action] ) + allowlist
             call_user_func($map[$action]);
```

### 🔵 PATH_TRAVERSAL — `src/Admin/Data_Import.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Data_Import.php
+++ b/src/Admin/Data_Import.php
@@ -38 +38 @@
+        // FIX: sanitize_file_name( basename( $import_file['tmp_name'] ) ) + base-dir containment check
         unlink($import_file['tmp_name']);
```

### 🔵 LFI — `src/Import/Plausible_Importer.php:37` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Import/Plausible_Importer.php
+++ b/src/Import/Plausible_Importer.php
@@ -37 +37 @@
+        // FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
         $fh         = fopen($export_file['tmp_name'], "r");
```

## Cross-verified false positives

### ⚫ XSS — `src/Dashboard.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Dashboard.php
+++ b/src/Dashboard.php
@@ -282 +282 @@
+                // FIX: esc_html( $d )   /* or esc_attr / wp_kses_post depending on context */
                 printf(esc_html__('%1$d – %2$d of %3$d', 'koko-analytics'), (int) $offset + 1, (int) min($count, $offset + $limit), (int) $count);
```

### ⚫ XSS — `src/Dashboard.php:287` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Dashboard.php
+++ b/src/Dashboard.php
@@ -287 +287 @@
+                    // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                     <a  href="<?php echo esc_attr(add_query_arg(['p' => null, $key => $offset >= $limit * 2 ? ['offset' => $offset - $limit, 'limit' => $limit] : null ])); ?>" rel="nofollow">← <?php esc_html_e('Previous', 'koko-analytics'); ?></a>
```

### ⚫ XSS — `src/Dashboard.php:293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Dashboard.php
+++ b/src/Dashboard.php
@@ -293 +293 @@
+                // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                 <a  href="<?php echo esc_attr(add_query_arg(['p' => null, $key => ['offset' => $offset + $limit, 'limit' => $limit]])); ?>" rel="nofollow"><?php esc_html_e('Next', 'koko-analytics'); ?> →</a>
```

### ⚫ XSS — `src/Dashboard.php:339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Dashboard.php
+++ b/src/Dashboard.php
@@ -339 +339 @@
+                    // FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
                     <tr <?= (string) $page === $page_filter ? 'class="page-filter-active"' : ''; ?> style="background: linear-gradient(to right, var(--koko-analytics-row-gradient-color) <?= esc_attr((string) $pct); ?>%, transparent <?= esc_attr((string) $pct); ?>%);">
```

### ⚫ XSS — `src/Dashboard.php:340` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Dashboard.php
+++ b/src/Dashboard.php
@@ -340 +340 @@
+                        // FIX: esc_html( $offset )   /* or esc_attr / wp_kses_post depending on context */
                         <td class="text-muted"><?= esc_html((string) ($offset + $i + 1)); ?></td>
```

### ⚫ XSS — `src/Dashboard.php:395` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Dashboard.php
+++ b/src/Dashboard.php
@@ -395 +395 @@
+                        // FIX: esc_html( $offset )   /* or esc_attr / wp_kses_post depending on context */
                         <td class="text-muted"><?= esc_html((string) ($offset + $i + 1)); ?></td>
```

### ⚫ XSS — `src/Resources/views/dashboard-page.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Resources/views/dashboard-page.php
+++ b/src/Resources/views/dashboard-page.php
@@ -59 +59 @@
+                                // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<input type="hidden" name="', esc_attr($key), '" value="', esc_attr(wp_unslash($_GET[$key])), '">';
```

### ⚫ XSS — `src/Resources/views/settings-page.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Resources/views/settings-page.php
+++ b/src/Resources/views/settings-page.php
@@ -32 +32 @@
+                        // FIX: esc_html( $_GET['error'] )   /* or esc_attr / wp_kses_post depending on context */
                         <?= esc_html(wp_unslash($_GET['error'])); ?>
```

### ⚫ XSS — `src/Resources/views/settings-page.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Resources/views/settings-page.php
+++ b/src/Resources/views/settings-page.php
@@ -40 +40 @@
+                        // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
                         <?= esc_html(wp_unslash($_GET['message'])); ?>
```

---

```
======================================
Round Summary

Target:          koko-analytics
Version:         2.5.1
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 9
Root Cause:      \setcookie('_koko_analytics_pages_viewed', \join('-', $things), (new DateTimeImm
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
