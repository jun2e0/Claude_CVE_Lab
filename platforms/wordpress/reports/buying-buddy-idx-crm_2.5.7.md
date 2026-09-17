# Vulnerability Scan Report — `buying-buddy-idx-crm` v2.5.7

- Generated: 2026-09-17 13:36:06Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b703ac1090447656f14c924addbbb66eb2b845c27fac2e88082725f0d65d8760`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `includes/class-buying-buddy-admin.php:117` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-buying-buddy-admin.php
+++ b/includes/class-buying-buddy-admin.php
@@ -117 +117 @@
+			// FIX: json_decode($orderarr) OR unserialize($orderarr, ['allowed_classes' => false])
 			$orderarr = unserialize(base64_decode(sanitize_text_field($_GET["buyingbuddy_orderstr"])));
```

### 🔶 RCE — `includes/class-buying-buddy-metadata.php:225` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from SLASHED-REQUEST in process_metadata_buffer - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-buying-buddy-request.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-buying-buddy-request.php
+++ b/includes/class-buying-buddy-request.php
@@ -248 +248 @@
+// FIX: wp_http_validate_url( $json ) + host allowlist before the request
 $json               = wp_remote_post( $url, $args );
```

### ⚫ XSS — `includes/class-buying-buddy-metadata.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-buying-buddy-metadata.php
+++ b/includes/class-buying-buddy-metadata.php
@@ -277 +277 @@
+				// FIX: esc_html( $current_url )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<link rel="canonical" href="' . esc_url($current_url) . '" />' . "\n";
```

### ⚫ XSS — `includes/class-buying-buddy-metadata.php:485` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-buying-buddy-metadata.php
+++ b/includes/class-buying-buddy-metadata.php
@@ -485 +485 @@
+			// FIX: esc_html( $canonical )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<link rel="canonical" href="' . esc_url($canonical) . '" />' . "\n";
```

---

```
======================================
Round Summary

Target:          buying-buddy-idx-crm
Version:         2.5.7
Finding:         deserialize via unserialize
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      $orderarr = unserialize(base64_decode(sanitize_text_field($_GET["buyingbuddy_ord
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
