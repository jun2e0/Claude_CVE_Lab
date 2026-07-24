# Vulnerability Scan Report — `advanced-dynamic-pricing-for-woocommerce` v4.13.2

- Generated: 2026-07-24 08:10:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ee788c00686c21d2e4c142495ce6e682f134d54a9749e02ee0e4d2ab407d7bc0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `BaseVersion/Includes/AdminExtensions/AdminPage/Tabs/Tools.php:112` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/BaseVersion/Includes/AdminExtensions/AdminPage/Tabs/Tools.php
+++ b/BaseVersion/Includes/AdminExtensions/AdminPage/Tabs/Tools.php
@@ -112 +112 @@
+        // FIX: strip CR/LF and sanitize before header( $export )
         header("Content-Disposition: attachment; filename=advanced-dynamic-json-{$export}.json");
```

### 🟠 LFI — `BaseVersion/Includes/AdminExtensions/AdminPage/Tabs/Tools.php:160` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $csvFilePath)]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/BaseVersion/Includes/AdminExtensions/AdminPage/Tabs/Tools.php
+++ b/BaseVersion/Includes/AdminExtensions/AdminPage/Tabs/Tools.php
@@ -160 +160 @@
+        // FIX: use an allowlist; validate_file($newBulkRanges) and restrict to a known base dir
         $newBulkRanges = array_map('str_getcsv', file($csvFilePath));
```

### ⚪ SQLI — `BaseVersion/Includes/AdminExtensions/Ajax.php:282` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/BaseVersion/Includes/AdminExtensions/Ajax.php
+++ b/BaseVersion/Includes/AdminExtensions/Ajax.php
@@ -282 +282 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
         $items = $wpdb->get_results("SELECT $wpdb->terms.term_id, $wpdb->terms.name, taxonomy FROM $wpdb->term_taxonomy INNER JOIN $wpdb->terms USING (term_id) WHERE taxonomy in ($taxonomies) AND $wpdb->terms.name  like '%$query%' LIMIT $this->limit");
```

### 🟣 BROKEN_ACCESS_CONTROL — `BaseVersion/Includes/AdminExtensions/AdminNotice.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adp_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax noticeDismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `BaseVersion/Includes/Debug/ReporterAjax.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/BaseVersion/Includes/Debug/ReporterAjax.php
+++ b/BaseVersion/Includes/Debug/ReporterAjax.php
@@ -164 +164 @@
+// FIX: sanitize_file_name( basename( $handler ) ) + base-dir containment check
 fwrite($handler, json_encode($data, JSON_PRETTY_PRINT));
```

### ⚫ XSS — `BaseVersion/Includes/AdminExtensions/AdminPage/Tabs/Tools.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/BaseVersion/Includes/AdminExtensions/AdminPage/Tabs/Tools.php
+++ b/BaseVersion/Includes/AdminExtensions/AdminPage/Tabs/Tools.php
@@ -123 +123 @@
+        // FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
         echo array_key_exists($export, $items) ? json_encode($items[$export]['data']) : '';
```

---

```
======================================
Round Summary

Target:          advanced-dynamic-pricing-for-woocommerce
Version:         4.13.2
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      header("Content-Disposition: attachment; filename=advanced-dynamic-json-{$export
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
