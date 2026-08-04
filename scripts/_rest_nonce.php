<?php
$raw = trim(file_get_contents('/var/www/html/_rt_lival.txt'));
$_COOKIE[LOGGED_IN_COOKIE] = $raw;
$uid = wp_validate_auth_cookie($raw, 'logged_in');
wp_set_current_user($uid ?: 0);
echo "UID\t" . var_export($uid, true) . "\n";
echo "NONCE\t" . wp_create_nonce('wp_rest') . "\n";
