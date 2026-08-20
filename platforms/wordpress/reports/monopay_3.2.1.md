# Vulnerability Scan Report — `monopay` v3.2.1

- Generated: 2026-08-20 14:14:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `93ec50a7ffe84f3e4bed3626b5bf324fa7bc4cb306e3bcad071d4a3c4dfd80b5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-mono-gateway.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:mono_gateway`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler webhook() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-mono-gateway.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-mono-gateway.php
+++ b/includes/class-wc-mono-gateway.php
@@ -227 +227 @@
+        // FIX: use an allowlist; validate_file($webhook_bytes) and restrict to a known base dir
         $webhook_bytes = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          monopay
Version:         3.2.1
Finding:         broken_access_control via unauth-wc-api:mono_gateway
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      mono_gateway -> webhook()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
