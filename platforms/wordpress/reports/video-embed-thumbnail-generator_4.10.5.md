# Vulnerability Scan Report — `video-embed-thumbnail-generator` v4.10.5

- Generated: 2026-07-22 10:17:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3e8a22765aefa6ab8959fd80c766aa92173c630c3316c37b6148cbf207257a72`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 6 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `src/admin/videopack-admin-ajax.php:367` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/admin/videopack-admin-ajax.php
+++ b/src/admin/videopack-admin-ajax.php
@@ -367 +367 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$uploaded = wp_handle_upload( $_FILES['file'], array( 'test_form' => false ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/admin/videopack-admin-ajax.php:90` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kgvid_update_child_format`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax kgvid_update_child_format() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/admin/videopack-admin-ajax.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kgvid_clear_child_format`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax kgvid_clear_child_format() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/admin/videopack-admin-ajax.php:846` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kgvid_get_set_featured`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax kgvid_get_set_featured() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/admin/videopack-admin-ajax.php:869` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kgvid_set_featured`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax kgvid_set_featured() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/admin/videopack-admin-ajax.php:945` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kgvid_get_switch_parents`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax kgvid_get_switch_parents() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/admin/videopack-admin-ajax.php:991` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kgvid_switch_parents`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax kgvid_switch_parents() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          video-embed-thumbnail-generator
Version:         4.10.5
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      $uploaded = wp_handle_upload( $_FILES['file'], array( 'test_form' => false ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
