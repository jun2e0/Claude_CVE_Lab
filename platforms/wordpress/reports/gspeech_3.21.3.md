# Vulnerability Scan Report — `gspeech` v3.21.3

- Generated: 2026-07-26 04:32:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `00d2ce74e7574d6a2a0334697a1bfb832bab0315ac2d909baab7a4097c18b01b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/gspeech_backend.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/gspeech_backend.php
+++ b/includes/gspeech_backend.php
@@ -99 +99 @@
+// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 $fh = @fopen('https://gspeech.io/apply-feedback/'.$d_, 'r', false, $context);
```

### 🟡 XSS — `includes/gspeech_backend.php:168` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/gspeech_backend.php
+++ b/includes/gspeech_backend.php
@@ -168 +168 @@
+// FIX: esc_html( $f )   /* or esc_attr / wp_kses_post depending on context */
 echo '{"e":"bad_field","field":"'.$f.'"}';
```

### 🟡 SSRF — `streamer.php:33` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/streamer.php
+++ b/streamer.php
@@ -33 +33 @@
+// FIX: wp_http_validate_url( $media ) + host allowlist before the request
 $media = curl_exec($ch) ;
```

### 🟡 XSS — `streamer.php:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/streamer.php
+++ b/streamer.php
@@ -40 +40 @@
+// FIX: esc_html( $media )   /* or esc_attr / wp_kses_post depending on context */
 echo $media;
```

## Cross-verified false positives

### ⚫ SQLI — `includes/gspeech_backend.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/gspeech_backend.php
+++ b/includes/gspeech_backend.php
@@ -197 +197 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($prepared);
```

### ⚫ XSS — `includes/gspeech_frontend_protection.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/gspeech_frontend_protection.php
+++ b/includes/gspeech_frontend_protection.php
@@ -88 +88 @@
+    // FIX: esc_html( $version )   /* or esc_attr / wp_kses_post depending on context */
     <script id="wpgs-fallback-init" data-no-defer="1" data-no-optimize="1" data-no-minify="1" data-cfasync="false" nowprocket>(function(){try{if(window.gspeechFront){console.log("[GSpeech.io] gspeech_front already initialized");return;}function waitFor(e,n,t,o,a){var r=Date.now(),i=setInterval(function(){if(e()){clearInterval(i);n&&n();return}if(Date.now()-r>(o||1500)){clearInterval(i);t&&t()}},a||50)}function ensureDataDiv(){if(!document.getElementById("gsp_data_html")){var e=document.createElement("div");e.id="gsp_data_html";e.setAttribute("data-g_version",<?php echo json_encode($version); ?>);e.setAttribute("data-w_id",<?php echo json_encode($widget_id); ?>);e.setAttribute("data-s_enc","");e.setAttribute("data-h_enc","");e.setAttribute("data-hh_enc","");e.setAttribute("data-lazy_load",<?php echo json_encode($lazy_load); ?>);e.setAttribute("data-reload_session",<?php echo json_encode($reload_session); ?>);e.setAttribute("data-gt-w",<?php echo json_encode($wrapper_selector); ?>);e.setAttribute("data-vv_index",<?php echo json_encode($version_index_1); ?>);e.setAttribute("data-ref",encodeURI(<?php echo json_encode($referer); ?>));(document.body||document.documentElement).appendChild(e)}}"loading"===document.readyState?document.addEventListener("DOMContentLoaded",ensureDataDiv):ensureDataDiv();function loadScript(e,n,t,o){var a=document.createElement("script");if(n)a.id=n;a.setAttribute("data-no-defer","");a.setAttribute("data-no-optimize","");a.setAttribute("data-cfasync","false");a.src=e;a.onload=function(){t&&t()};a.onerror=function(){o&&o()};(document.head||document.documentElement).appendChild(a)}function loadFrontWithFallback(){var e=<?php echo json_encode($front_src.(strpos($front_src,"?")===false?"?v=":"&v=").$version); ?>,n=<?php echo json_encode($front_src_ajax.(strpos($front_src_ajax,"?")===false?"?v=":"&v=").$version); ?>;if(window.gspeechFront)return;loadScript(e,"wpgs-script777-js",null,function(){console.warn("[GSpeech.io] primary JS failed, switching to AJAX proxy");loadScript(n,"wpgs-script777-js",null,function(){console.error("[GSpeech.io] both primary and AJAX fallback failed")})})}var jqUrl=<?php echo json_encode($jquery_url.(strpos($jquery_url,'?')===false?'?v=':'&v=').$version); ?>;function start(){window.jQuery?loadFrontWithFallback():loadScript(jqUrl,"wpgs-jquery-fallback",loadFrontWithFallback,loadFrontWithFallback)}waitFor(function(){return!!window.gspeechFront},function(){console.log("[GSpeech.io] initialized by external loader")},start,1500,50)}catch(e){console.error("[GSpeech.io] fallback error:",e)}})();</script>
```

---

```
======================================
Round Summary

Target:          gspeech
Version:         3.21.3
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      $fh = @fopen('https://gspeech.io/apply-feedback/'.$d_, 'r', false, $context);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
