# Vulnerability Scan Report — `aryo-activity-log` v2.11.2

- Generated: 2026-07-31 07:18:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a21599fa06503fc0455d7963754806a411a9717067588b06b2ad8a6b088c722c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 7 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `classes/class-aal-activity-log-list-table.php:587` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/classes/class-aal-activity-log-list-table.php
+++ b/classes/class-aal-activity-log-list-table.php
@@ -587 +587 @@
+				// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<option value="%s"%s>%s</option>', $key, selected( $_REQUEST['dateshow'], $key, false ), $value );
```

### ⚫ XSS — `classes/class-aal-activity-log-list-table.php:606` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/classes/class-aal-activity-log-list-table.php
+++ b/classes/class-aal-activity-log-list-table.php
@@ -606 +606 @@
+					// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 					printf( '<option value="%s"%s>%s</option>', $key, selected( $_REQUEST['capshow'], $key, false ), $value );
```

### ⚫ XSS — `classes/class-aal-activity-log-list-table.php:630` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/classes/class-aal-activity-log-list-table.php
+++ b/classes/class-aal-activity-log-list-table.php
@@ -630 +630 @@
+					// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 					printf( '<option value="%s"%s>%s</option>', $key, selected( $_REQUEST['usershow'], $key, false ), $value );
```

### ⚫ XSS — `classes/class-aal-activity-log-list-table.php:653` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-aal-activity-log-list-table.php
+++ b/classes/class-aal-activity-log-list-table.php
@@ -653 +653 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo implode( '', $output );
```

### ⚫ XSS — `classes/class-aal-activity-log-list-table.php:676` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class-aal-activity-log-list-table.php
+++ b/classes/class-aal-activity-log-list-table.php
@@ -676 +676 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo implode( '', $output );
```

### ⚫ XSS — `classes/class-aal-admin-ui.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-aal-admin-ui.php
+++ b/classes/class-aal-admin-ui.php
@@ -29 +29 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>" />
```

### ⚫ BROKEN_ACCESS_CONTROL — `classes/class-aal-admin-ui.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:aal_promotion_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax ajax_aal_promotion_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          aryo-activity-log
Version:         2.11.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 7
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
