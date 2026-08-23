# acychecker v2.0.1 — CLEAN (hardened)
Unauth path CallbackController::handleCallback gated by per-batch secret token hash_equals
 (CronService.php:284-291); test_id API-assigned; results filtered to allowedEmails; INSERT via escapeDB.
No wp_ajax_nopriv/rest/admin_post/upload. All admin tasks manage_options + Form::checkToken nonce (26 sites).
SQLi neg (escapeDB/intval/secureDBColumn whitelist incl ORDER BY). SSRF neg (fixed ACYC_API_URL host).
POI neg (2 unserialize on wp_usermeta only). Upload neg (basename; CSV export-only admin+nonce).
Hardening notes: TestClass::addBlockReason concatenates array KEY unescaped (safe today, fragile); User.php raw unserialize.
