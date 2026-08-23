<?php
global $wpdb;
$p = $wpdb->prefix;
// confirm tables
$t = $wpdb->get_col("SHOW TABLES LIKE '{$p}church_admin%'");
echo "TABLES: ".implode(',', array_map(function($x)use($p){return str_replace($p.'church_admin_','',$x);}, $t))."\n";

// clean any prior seed
$wpdb->query("DELETE FROM {$p}church_admin_people  WHERE last_name IN ('Testfamily','Alphahouse')");
$wpdb->query("DELETE FROM {$p}church_admin_household WHERE address LIKE '221B Baker%' OR address LIKE '742 Evergreen%'");

// household 1 (geocoded)
$wpdb->insert($p.'church_admin_household', array(
  'address' => '221B Baker Street, London NW1 6XE',
  'lat' => '51.523767', 'lng' => '-0.158555', 'privacy' => 0,
));
$hh1 = $wpdb->insert_id;
// household 2 (geocoded)
$wpdb->insert($p.'church_admin_household', array(
  'address' => '742 Evergreen Terrace, Springfield',
  'lat' => '44.058173', 'lng' => '-121.315310', 'privacy' => 0,
));
$hh2 = $wpdb->insert_id;

// people: adults (people_type_id=1), child (people_type_id=2)
$rows = array(
  array('first_name'=>'Sherlock','last_name'=>'Testfamily','people_type_id'=>1,'household_id'=>$hh1,'email'=>'sherlock@example.test','mobile'=>'07700900111','sex'=>1),
  array('first_name'=>'Mary',    'last_name'=>'Testfamily','people_type_id'=>1,'household_id'=>$hh1,'email'=>'mary@example.test','mobile'=>'07700900112','sex'=>0),
  array('first_name'=>'Timmy',   'last_name'=>'Testfamily','people_type_id'=>2,'household_id'=>$hh1,'sex'=>1),
  array('first_name'=>'Homer',   'last_name'=>'Alphahouse','people_type_id'=>1,'household_id'=>$hh2,'email'=>'homer@example.test','mobile'=>'07700900222','sex'=>1),
  array('first_name'=>'Lisa',    'last_name'=>'Alphahouse','people_type_id'=>2,'household_id'=>$hh2,'sex'=>0),
);
foreach($rows as $r){ $wpdb->insert($p.'church_admin_people', $r); }

echo "SEEDED household ids: $hh1,$hh2 ; people: ".count($rows)."\n";
$cnt = $wpdb->get_var("SELECT COUNT(*) FROM {$p}church_admin_household WHERE lat IS NOT NULL AND lng IS NOT NULL");
echo "GEOCODED households now: $cnt\n";
