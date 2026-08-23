<?php
global $wpdb;
$tbl = $wpdb->prefix.'ip_based_login';
echo "== columns ==\n";
foreach($wpdb->get_results("SHOW COLUMNS FROM $tbl") as $x){ echo $x->Field."|".$x->Type."\n"; }

// admin identity
$admin = get_user_by('id', 1);
echo "admin login = ".($admin?$admin->user_login:'?')." role=".($admin?implode(',',$admin->roles):'?')."\n";

// 1) enable header-based IP preference (the plugin's proxy/Cloudflare setting)
update_option('ipbl_ip_pref', 'HTTP_X_FORWARDED_FOR');
echo "ipbl_ip_pref = ".get_option('ipbl_ip_pref')."\n";

// 2) map an IP range to the admin account (intended config: office IP auto-login)
$wpdb->query("DELETE FROM $tbl WHERE username='".esc_sql($admin->user_login)."'");
$wpdb->insert($tbl, array(
  'start' => '203.0.113.7',
  'end'   => '203.0.113.7',
  'username' => $admin->user_login,
  'status' => 1,
));
echo "range row id = ".$wpdb->insert_id."\n";
foreach($wpdb->get_results("SELECT * FROM $tbl", ARRAY_A) as $r){ echo "ROW: ".json_encode($r)."\n"; }
