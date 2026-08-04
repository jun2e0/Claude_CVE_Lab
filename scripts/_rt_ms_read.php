<?php
/** Read back what the subsite Editor's injections landed in wp_2_postmeta, and judge. */
global $wpdb;
switch_to_blog(2);
$pm = $wpdb->postmeta;
restore_current_blog();

$expect = array(
    'rt_ms_superadmin' => $wpdb->get_var("SELECT user_pass FROM {$wpdb->users} WHERE ID=1"),
    'rt_ms_crosssite'  => 'RT-CROSS-SITE-CANARY-site3',
    'rt_ms_sitemeta'   => null,
    'rt_ms_ownsite'    => null,
);
$labels = array(
    'rt_ms_superadmin' => 'NETWORK-GLOBAL  super admin password hash',
    'rt_ms_crosssite'  => 'CROSS-SUBSITE   subsite 3 option (no role there)',
    'rt_ms_sitemeta'   => 'NETWORK OPTIONS wp_sitemeta site_admins',
    'rt_ms_ownsite'    => 'POSITIVE CONTROL own subsite',
);

$crossed = 0;
foreach ($expect as $key => $want) {
    $got = $wpdb->get_var($wpdb->prepare("SELECT meta_value FROM $pm WHERE meta_key=%s LIMIT 1", $key));
    $ok  = ($got !== null && $got !== '');
    $mark = '';
    if ($want !== null) { $mark = ($got === $want) ? '  [EXACT MATCH]' : '  [MISMATCH]'; }
    printf("  %-18s %-8s %s%s\n     %s\n", $key, $ok ? 'READ' : 'nothing',
        $ok ? substr($got, 0, 72) : '-', $mark, $labels[$key]);
    if ($ok && $key !== 'rt_ms_ownsite') { $crossed++; }
}

echo "\nVERDICT: " . ($crossed >= 2
    ? "the subsite Editor CROSSED the multisite boundary ($crossed of 3 network-scope reads)"
    : "boundary not crossed ($crossed of 3)") . "\n";

// cleanup of injected rows
foreach (array_keys($expect) as $k) {
    $wpdb->query($wpdb->prepare("DELETE FROM $pm WHERE meta_key=%s", $k));
}
$wpdb->query("DELETE FROM $pm WHERE meta_key='_rpwc2'");
echo "injected rows cleaned.\n";
