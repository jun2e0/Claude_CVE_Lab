# Vulnerability Scan Report — `remove-admin-menus-by-role` v1.38

- Generated: 2026-08-05 06:36:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `804a2eaaf1127e3501036a6448c54e7998539987d5b2252d435b96d1d14476af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 DESERIALIZE — `remove-admin-menus-by-role.php:356` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unserialize, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/remove-admin-menus-by-role.php
+++ b/remove-admin-menus-by-role.php
@@ -356 +356 @@
+				// FIX: json_decode($roles_selected) OR unserialize($roles_selected, ['allowed_classes' => false])
 				$roles_selected = unserialize($profile->roles);
```

### 🔵 DESERIALIZE — `remove-admin-menus-by-role.php:357` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unserialize, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/remove-admin-menus-by-role.php
+++ b/remove-admin-menus-by-role.php
@@ -357 +357 @@
+				// FIX: json_decode($menus_hidden) OR unserialize($menus_hidden, ['allowed_classes' => false])
 				$menus_hidden = unserialize($profile->menus_hidden);
```

### 🔵 DESERIALIZE — `remove-admin-menus-by-role.php:358` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unserialize, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/remove-admin-menus-by-role.php
+++ b/remove-admin-menus-by-role.php
@@ -358 +358 @@
+				// FIX: json_decode($submenus_hidden) OR unserialize($submenus_hidden, ['allowed_classes' => false])
 				$submenus_hidden = unserialize($profile->submenus_hidden);
```

### ⚪ DESERIALIZE — `remove-admin-menus-by-role.php:156` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/remove-admin-menus-by-role.php
+++ b/remove-admin-menus-by-role.php
@@ -156 +156 @@
+			// FIX: json_decode($roles_selected) OR unserialize($roles_selected, ['allowed_classes' => false])
 			$roles_selected = unserialize($profile->roles);
```

### ⚪ DESERIALIZE — `remove-admin-menus-by-role.php:158` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/remove-admin-menus-by-role.php
+++ b/remove-admin-menus-by-role.php
@@ -158 +158 @@
+			// FIX: json_decode($menus_hidden) OR unserialize($menus_hidden, ['allowed_classes' => false])
 			$menus_hidden = unserialize($profile->menus_hidden);
```

### ⚪ DESERIALIZE — `remove-admin-menus-by-role.php:160` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/remove-admin-menus-by-role.php
+++ b/remove-admin-menus-by-role.php
@@ -160 +160 @@
+			// FIX: json_decode($submenus_hidden) OR unserialize($submenus_hidden, ['allowed_classes' => false])
 			$submenus_hidden = unserialize($profile->submenus_hidden);
```

## Cross-verified false positives

### ⚫ SQLI — `remove-admin-menus-by-role.php:339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/remove-admin-menus-by-role.php
+++ b/remove-admin-menus-by-role.php
@@ -339 +339 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $query )   /* never interpolate raw */
 			$query = $wpdb->query($wpdb->prepare( "REPLACE INTO ".$wpdb->prefix . "remove_menu_admin_profiles (`id`, `name`, `roles`, `menus_hidden`, `submenus_hidden`, `active`) VALUES (1, 'Profil', %s, %s, %s, %d)", serialize($_POST['roles']), serialize($_POST['menus_hidden']), serialize($_POST['submenus_hidden']), $_POST['active']));
```

---

```
======================================
Round Summary

Target:          remove-admin-menus-by-role
Version:         1.38
Finding:         deserialize via unserialize
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      $roles_selected = unserialize($profile->roles);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
