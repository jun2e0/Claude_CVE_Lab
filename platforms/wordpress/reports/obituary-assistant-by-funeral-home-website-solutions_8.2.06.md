# Vulnerability Scan Report — `obituary-assistant-by-funeral-home-website-solutions` v8.2.06

- Generated: 2026-07-30 00:05:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `87425d37f6da50f6a5e8cebbafd32c636f2f91206b407a3f0c8fdc46452c0f5c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `public/partials/fhw-solutions-obituaries-public-display.php:314` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/public/partials/fhw-solutions-obituaries-public-display.php
+++ b/public/partials/fhw-solutions-obituaries-public-display.php
@@ -314 +314 @@
+                    // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                     <a id="obituary-share-icon-facebook" role="button" class="obituary-share-icon facebook oa-share-popup" data-href="https://facebook.com/sharer/sharer.php?u=<?php echo $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI']?>" data-share-type="facebook" data-obit-id="<?php echo $jsonString['OBITUARIES']['ID'];?>" data-obit-url="<?php echo $jsonString['OBITUARIES']['OBIT_URL_REWRITE'];?>&related=" title="Share this <?php echo $jsonString['CLIENT_ELEMENTS']['OBITUARY_SINGULAR'];?> on Facebook">
```

### 🟠 XSS — `public/partials/fhw-solutions-obituaries-public-display.php:321` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/public/partials/fhw-solutions-obituaries-public-display.php
+++ b/public/partials/fhw-solutions-obituaries-public-display.php
@@ -321 +321 @@
+                    // FIX: esc_html( $jsonString['OBITUARIES'] )   /* or esc_attr / wp_kses_post depending on context */
                     <a id="obituary-share-icon-twitter" role="button" class="obituary-share-icon twitter oa-share-popup" data-href="https://twitter.com/intent/tweet?text=<?php echo htmlspecialchars(str_replace('|',' ', $jsonString['OBITUARIES']['FUNERAL_HOME_NAME']) . ' - ' . $jsonString['OBITUARIES']['FIRST_NAME'] . ' ' . $jsonString['OBITUARIES']['LAST_NAME']) . "'s " . $jsonString['CLIENT_ELEMENTS']['OBITUARY_SINGULAR'] . ' Page ' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'] . '&related=';?>" data-share-type="twitter" data-obit-id="<?php echo $jsonString['OBITUARIES']['ID'];?>" data-obit-url="<?php echo $jsonString['OBITUARIES']['OBIT_URL_REWRITE'];?>" title="Tweet this <?php echo $jsonString['CLIENT_ELEMENTS']['OBITUARY_SINGULAR'];?>">
```

### 🟡 XSS — `public/partials/florist-one-flower-delivery-checkout-4.php:633` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/florist-one-flower-delivery-checkout-4.php
+++ b/public/partials/florist-one-flower-delivery-checkout-4.php
@@ -633 +633 @@
+// FIX: esc_html( $showToken )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="token" value="<?php echo $showToken ?>" />
```

### 🟢 XSS — `public/obituaries.php:1308` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/obituaries.php
+++ b/public/obituaries.php
@@ -1308 +1308 @@
+// FIX: esc_html( $handle )   /* or esc_attr / wp_kses_post depending on context */
 'scanId'     => $handle,            // echo what we used (photoId if numeric)
```

### 🟢 XSS — `public/obituaries.php:1323` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/obituaries.php
+++ b/public/obituaries.php
@@ -1323 +1323 @@
+// FIX: esc_html( $handle )   /* or esc_attr / wp_kses_post depending on context */
 'scanId'     => $handle,         // echo back what we used (photoId if numeric)
```

## Cross-verified false positives

### ⚫ LFI — `public/obituaries.php:1024` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/obituaries.php
+++ b/public/obituaries.php
@@ -1024 +1024 @@
+  // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
   $raw = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          obituary-assistant-by-funeral-home-website-solutions
Version:         8.2.06
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      <a id="obituary-share-icon-facebook" role="button" class="obituary-share-icon fa
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
