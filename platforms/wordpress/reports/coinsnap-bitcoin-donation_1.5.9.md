# Vulnerability Scan Report — `coinsnap-bitcoin-donation` v1.5.9

- Generated: 2026-07-30 01:34:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7537e8ac5f4ef6eca2709d860bf2314d35591d7700bd4b4a83df4da8ff5c9ea5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `includes/class-coinsnap-bitcoin-donation-webhooks.php:321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-coinsnap-bitcoin-donation-webhooks.php
+++ b/includes/class-coinsnap-bitcoin-donation-webhooks.php
@@ -321 +321 @@
+        // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
         $payload = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/class-coinsnap-bitcoin-donation-shoutout-posts.php:246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-coinsnap-bitcoin-donation-shoutout-posts.php
+++ b/includes/class-coinsnap-bitcoin-donation-shoutout-posts.php
@@ -246 +246 @@
+			// FIX: use an allowlist; validate_file($json_body) and restrict to a known base dir
 			$json_body = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          coinsnap-bitcoin-donation
Version:         1.5.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
