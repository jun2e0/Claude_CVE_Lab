# Vulnerability Scan Report — `social-testimonials-and-reviews-widget` v6.0.1

- Generated: 2026-07-25 02:39:01Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `9e613251027cbf6e98130c6b232b25e79e941e250854e0c6317613b2c4072cdd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `social-testimonials-and-reviews-widget.php:1691` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/social-testimonials-and-reviews-widget.php
+++ b/social-testimonials-and-reviews-widget.php
@@ -1691 +1691 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $this->apiUrl . $path, $args );
```

### 🟢 XSS — `social-testimonials-and-reviews-widget.php:1724` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/social-testimonials-and-reviews-widget.php
+++ b/social-testimonials-and-reviews-widget.php
@@ -1724 +1724 @@
+// FIX: esc_html( $body_out )   /* or esc_attr / wp_kses_post depending on context */
 echo $body_out;
```

---

```
======================================
Round Summary

Target:          social-testimonials-and-reviews-widget
Version:         6.0.1
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_request( $this->apiUrl . $path, $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
