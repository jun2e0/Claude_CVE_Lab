<?php
// Emit a consistent logged-in cookie + mpt_gutenberg_block nonce for the contributor,
// with the SAME session token bound to both (so wp_verify_nonce matches on the HTTP side).
$u = get_user_by('login', 'ssrftester');
if (!$u) { echo "no user\n"; exit; }
$uid = $u->ID;
$expiration = time() + 3600;

$manager = WP_Session_Tokens::get_instance($uid);
$token   = $manager->create($expiration);

$cookie = wp_generate_auth_cookie($uid, $expiration, 'logged_in', $token);

// Make wp_get_session_token() (used by wp_create_nonce) parse OUR token:
$_COOKIE[LOGGED_IN_COOKIE] = $cookie;
wp_set_current_user($uid);

$nonce = wp_create_nonce('mpt_gutenberg_block');

echo "USER_ID=" . $uid . "\n";
echo "ROLE=" . implode(',', $u->roles) . "\n";
echo "COOKIE=" . LOGGED_IN_COOKIE . "=" . $cookie . "\n";
echo "NONCE=" . $nonce . "\n";
