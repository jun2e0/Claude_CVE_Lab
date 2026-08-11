# Vulnerability Scan Report — `user-blocker` v2.2

- Generated: 2026-08-11 05:52:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `83a0ba8f9ec29f50277a8382ca6254dc26c2edd730ee7e8717a59da11d336a19`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 12 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:1334` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -1334 +1334 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_date' );
```

### 🟠 OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:1335` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -1335 +1335 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_msg_date' );
```

### 🟠 OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:1336` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -1336 +1336 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_url_date' );
```

### 🟠 OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:1785` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -1785 +1785 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_is_active' );
```

### 🟠 OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:1786` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -1786 +1786 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_msg_permenant' );
```

### 🟠 OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:1787` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -1787 +1787 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_url_permenant' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:589` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -589 +589 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_day' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:590` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -590 +590 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_msg_day' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:591` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -591 +591 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_url_day' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:2228` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -2228 +2228 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_is_active' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:2229` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -2229 +2229 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_date' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:2230` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -2230 +2230 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_day' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:2231` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -2231 +2231 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_msg_permenant' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:2232` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -2232 +2232 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_msg_date' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:2233` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -2233 +2233 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_msg_day' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:2234` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -2234 +2234 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_url_day' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:2235` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -2235 +2235 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_url_date' );
```

### ⚪ OPTIONS_WRITE — `includes/user-blocker-blocked-users-list.php:2236` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/user-blocker-blocked-users-list.php
+++ b/includes/user-blocker-blocked-users-list.php
@@ -2236 +2236 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_url_permenant' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `user_blocker.php:969` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ublk_submit_optin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ublk_submit_optin() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          user-blocker
Version:         2.2
Finding:         options_write via delete_option
Status:          likely_true_positive
Candidates:      19  FalsePositives(x-verified): 0
Root Cause:      delete_option( sanitize_text_field( wp_unslash( $_GET['role'] ) ) . '_block_date
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
