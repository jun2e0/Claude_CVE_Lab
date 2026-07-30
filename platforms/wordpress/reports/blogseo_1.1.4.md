# Vulnerability Scan Report — `blogseo` v1.1.4

- Generated: 2026-07-30 00:37:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4b346ca1787f1c5c77dc72252f4d01ca39480090914584ae32d16a2e462f44fd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 5 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `includes/class-blogseo-pairing.php:121` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $endpoint)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-blogseo-pairing.php
+++ b/includes/class-blogseo-pairing.php
@@ -121 +121 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, [
```

### 🟢 SSRF — `includes/class-blogseo-poller.php:197` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-blogseo-poller.php
+++ b/includes/class-blogseo-poller.php
@@ -197 +197 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, [
```

### 🟢 SSRF — `includes/class-blogseo-poller.php:253` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $endpoint)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-blogseo-poller.php
+++ b/includes/class-blogseo-poller.php
@@ -253 +253 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, [
```

### 🟢 SSRF — `includes/class-blogseo-settings.php:234` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $api_key); second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-blogseo-settings.php
+++ b/includes/class-blogseo-settings.php
@@ -234 +234 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, [
```

### 🟢 XSS — `includes/class-blogseo-settings.php:391` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-blogseo-settings.php
+++ b/includes/class-blogseo-settings.php
@@ -391 +391 @@
+// FIX: esc_html( $connection_status )   /* or esc_attr / wp_kses_post depending on context */
 <details class="blogseo-manage" <?php echo $connection_status === 'pending' ? 'open' : ''; ?>>
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-blogseo-settings.php:298` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-blogseo-settings.php
+++ b/includes/class-blogseo-settings.php
@@ -298 +298 @@
+                    // FIX: esc_html( $notice_msg )   /* or esc_attr / wp_kses_post depending on context */
                     <p><?php echo esc_html($notice_msg); ?></p>
```

---

```
======================================
Round Summary

Target:          blogseo
Version:         1.1.4
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_post($url, [
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
