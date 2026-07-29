# Vulnerability Scan Report — `wpcat2tag-importer` v0.6.3

- Generated: 2026-07-29 10:09:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af66ddf740fc0125656caa8feb9e221f874744d5e4981ff06e334f8a2398f6b8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wpcat2tag-importer.php:257` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wpcat2tag-importer.php
+++ b/wpcat2tag-importer.php
@@ -257 +257 @@
+// FIX: esc_html( $term_info )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p>' . $term_info->get_error_message() . ' ';
```

### 🔵 HEADER_INJECTION — `wpcat2tag-importer.php:471` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wpcat2tag-importer.php
+++ b/wpcat2tag-importer.php
@@ -471 +471 @@
+		// FIX: strip CR/LF and sanitize before header( $this )
 		$this->header( $tab );
```

---

```
======================================
Round Summary

Target:          wpcat2tag-importer
Version:         0.6.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo '<p>' . $term_info->get_error_message() . ' ';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
