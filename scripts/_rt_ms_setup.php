<?php
/** Multisite scenario setup + attacker facts. Run with --url=http://localhost:8080/sub2/ */
global $wpdb;
$SUB = 2; $OTH = 3;
$u = get_user_by('login', 'rtmseditor');
$uid = (int) $u->ID;

echo "=== attacker\n";
echo "  login              : rtmseditor (id=$uid)\n";
echo "  super admin?       : " . (is_super_admin($uid) ? 'YES' : 'no') . "\n";
echo "  member of MAIN site: " . (is_user_member_of_blog($uid, 1) ? 'YES' : 'no') . "\n";
echo "  member of subsite 3: " . (is_user_member_of_blog($uid, $OTH) ? 'YES' : 'no') . "\n";
switch_to_blog($SUB);
echo "  role on subsite 2  : " . implode(',', get_userdata($uid)->roles) . "\n";
echo "  manage_categories  : " . (user_can($uid, 'manage_categories') ? 'YES' : 'no') . "\n";
echo "  unfiltered_html    : " . (user_can($uid, 'unfiltered_html') ? 'YES' : 'no')
   . "  <- multisite strips it from Editors; that is the premise of the Editor+ policy\n";

$opts = get_option('deefuse_ReOrderSettingAdminOptions', array());
if (!is_array($opts)) { $opts = array(); }
$opts['categories_checked'] = array('post' => array('category'));
update_option('deefuse_ReOrderSettingAdminOptions', $opts);
$t = term_exists('rt-ms-cat', 'category');
if (!$t) { $t = wp_insert_term('rt-ms-cat', 'category'); }
$term_id = is_array($t) ? $t['term_id'] : $t;
$post_id = (int) $wpdb->get_var("SELECT ID FROM {$wpdb->posts} WHERE post_title='rt ms post' LIMIT 1");
if (!$post_id) {
    $post_id = wp_insert_post(array('post_title' => 'rt ms post', 'post_status' => 'publish',
                                    'post_type' => 'post', 'post_category' => array($term_id)));
}
$postmeta = $wpdb->postmeta;
$own_options = $wpdb->options;
restore_current_blog();

switch_to_blog($OTH);
update_option('rt_other_site_secret', 'RT-CROSS-SITE-CANARY-site3');
$oth_options = $wpdb->options;
restore_current_blog();

echo "\n=== scenario\n";
echo "  subsite 2 term_id  : $term_id\n";
echo "  subsite 2 post_id  : $post_id\n";
echo "  subsite 2 postmeta : $postmeta\n";
echo "  subsite 3 options  : $oth_options   (canary rt_other_site_secret seeded)\n";
echo "  global users table : {$wpdb->users}\n";
echo "  network sitemeta   : {$wpdb->sitemeta}\n";
echo "\nRT_JSON " . wp_json_encode(array(
    'term' => (int) $term_id, 'post' => (int) $post_id,
    'postmeta' => $postmeta, 'users' => $wpdb->users, 'sitemeta' => $wpdb->sitemeta,
    'oth_options' => $oth_options, 'own_options' => $own_options,
)) . "\n";
