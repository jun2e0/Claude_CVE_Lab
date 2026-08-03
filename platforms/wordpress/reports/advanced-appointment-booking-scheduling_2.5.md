# Vulnerability Scan Report — `advanced-appointment-booking-scheduling` v2.5

- Generated: 2026-08-03 07:37:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10386ba8e394b869900637ff8af38319c97dc69604a98f6b3b184eeddc4b7e73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-appointment-admin.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:submit_appointment_booking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-admin-post handler abp_handle_appointment_booking() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/service-operations-handler.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:add_service`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-admin-post handler abp_handle_service_add() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/abp-get-api.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/abp-get-api.php
+++ b/includes/abp-get-api.php
@@ -17 +17 @@
+    // FIX: use an allowlist; validate_file($postData) and restrict to a known base dir
     $postData = json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          advanced-appointment-booking-scheduling
Version:         2.5
Finding:         broken_access_control via unauth-admin-post:submit_appointment_booking
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      submit_appointment_booking -> abp_handle_appointment_booking()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
