# Vulnerability Scan Report — `sf-move-login` v2.6

- Generated: 2026-07-23 04:33:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `695cdf96f9b4a739a2f48d9ff98eb813004ae1e0f791d60b202268289480d1d0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `free/classes/settings/class-movelogin-settings-modules.php:552` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-movelogin-settings-modules.php
+++ b/free/classes/settings/class-movelogin-settings-modules.php
@@ -552 +552 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p>' . sprintf( __( 'Last %1$s/%2$s disallowed IPs:', 'movelogin' ), number_format_i18n( $limit ), $count_ips ) . '</p>' . "\n";
```

### 🟢 XSS — `free/classes/settings/class-movelogin-settings-modules.php:582` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-movelogin-settings-modules.php
+++ b/free/classes/settings/class-movelogin-settings-modules.php
@@ -582 +582 @@
+// FIX: esc_html( $ban_ips )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="spinner movelogin-inline-spinner' . ( $ban_ips || $is_search ? ' hide-if-no-js' : ' hidden' ) . '"></span>';
```

### 🟢 XSS — `free/classes/settings/class-movelogin-settings-modules.php:649` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-movelogin-settings-modules.php
+++ b/free/classes/settings/class-movelogin-settings-modules.php
@@ -649 +649 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p>' . sprintf( __( 'Last %1$s/%2$s allowed IPs:', 'movelogin' ), number_format_i18n( $limit ), $count_ips ) . '</p>' . "\n";
```

### 🟢 XSS — `free/classes/settings/class-movelogin-settings-modules.php:677` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-movelogin-settings-modules.php
+++ b/free/classes/settings/class-movelogin-settings-modules.php
@@ -677 +677 @@
+// FIX: esc_html( $ban_ips )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="spinner movelogin-inline-spinner' . ( $ban_ips || $is_search ? ' hide-if-no-js' : ' hidden' ) . '"></span>';
```

## Cross-verified false positives

### ⚫ XSS — `free/classes/settings/class-movelogin-settings-modules.php:536` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-movelogin-settings-modules.php
+++ b/free/classes/settings/class-movelogin-settings-modules.php
@@ -536 +536 @@
+			// FIX: esc_html( $search_val )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="search" id="movelogin-search-banned-ip" name="movelogin-search-banned-ip" value="' . esc_attr( wp_unslash( $search_val ) ) . '"/> ';
```

### ⚫ XSS — `free/classes/settings/class-movelogin-settings-modules.php:539` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-movelogin-settings-modules.php
+++ b/free/classes/settings/class-movelogin-settings-modules.php
@@ -539 +539 @@
+			// FIX: esc_html( $search_val )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<a class="movelogin-button movelogin-button-secondary' . ( $search_val ? '' : ' hidden' ) . '" href="' . esc_url( $page_url ) . '" ">' . __( 'Cancel search', 'movelogin' ) . '</a> ';
```

### ⚫ XSS — `free/classes/settings/class-movelogin-settings-modules.php:633` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-movelogin-settings-modules.php
+++ b/free/classes/settings/class-movelogin-settings-modules.php
@@ -633 +633 @@
+			// FIX: esc_html( $search_val )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="search" id="movelogin-search-whitelist-ip" name="movelogin-search-whitelist-ip" value="' . esc_attr( wp_unslash( $search_val ) ) . '"/> ';
```

### ⚫ XSS — `free/classes/settings/class-movelogin-settings-modules.php:636` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-movelogin-settings-modules.php
+++ b/free/classes/settings/class-movelogin-settings-modules.php
@@ -636 +636 @@
+			// FIX: esc_html( $search_val )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<a class="movelogin-button movelogin-button-secondary' . ( $search_val ? '' : ' hidden' ) . '" href="' . esc_url( $page_url ) . '" data-loading-i18n="' . esc_attr__( 'Reset in progress&hellip;', 'movelogin' ) . '" data-original-i18n="' . esc_attr__( 'Reset', 'movelogin' ) . '">' . __( 'Cancel search', 'movelogin' ) . '</a> ';
```

---

```
======================================
Round Summary

Target:          sf-move-login
Version:         2.6
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 4
Root Cause:      echo '<p>' . sprintf( __( 'Last %1$s/%2$s disallowed IPs:', 'movelogin' ), numbe
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
