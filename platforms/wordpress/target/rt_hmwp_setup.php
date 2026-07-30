<?php
// Configure hide-my-wp the way a normal user would: enable a non-default mode
// and rename the wp-json path. Both are the plugin's headline features.
if ( ! class_exists( 'HMWP_Classes_Tools' ) ) { echo "TOOLS-MISSING\n"; return; }
HMWP_Classes_Tools::getOptions();
HMWP_Classes_Tools::saveOptions( 'hmwp_mode', 'lite' );
HMWP_Classes_Tools::saveOptions( 'hmwp_wp-json', 'api' );
$o = HMWP_Classes_Tools::getOptions();
echo "mode=" . $o['hmwp_mode'] . " wp-json=" . $o['hmwp_wp-json'] . "\n";
