# rabbit-loader v3.1.1 — CLEAN
15 wp_ajax_*, 3 nopriv (purge/mode_change/mode_get admin.php:75/98/135) BUT all gated by RL21UtilWP::verifyAjaxNonce
 (util_wp.php:386): valid rl-ajax-nonce OR $_POST['token'] verified server-side via wp_remote_post to api-v2.rabbitloader.com
 Bearer (verifyToken :337, dies unless HTTP 200). Nonce emitted only on RL admin page (manage_options). Not unauth/low-priv reachable.
xss=1 FP: no request param echoed; survey-notice add_query_arg esc_url'd (admin.php:734). All add_query_arg esc_url/urlencode.
Cache key md5(scheme+HTTP_HOST+path?query) full query in key -> no poisoning; md5 filenames no traversal.
SQLi 0 ($wpdb none). POI 0 (no unserialize). RCE 0 (call_user_func internal purgeCallback only). SSRF pinned CURLOPT_RESOLVE 127.0.0.1/home_url. Option writes verifyAjaxNonce+current_user_can('manage_options').
Minor: ajax_purge no cap check (only nonce) but impact=cache flush (self-healing), gate still needs admin nonce/backend token. A-type.
