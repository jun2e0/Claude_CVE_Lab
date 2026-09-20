<?php
// Force-run SP install tables without going through admin UI
define('SP_PLUGIN_DIR', '/var/www/html/wp-content/plugins/simplepress');
define('SPBOOT', SP_PLUGIN_DIR . '/sp-startup/');

// Load SP constants
require_once SP_PLUGIN_DIR . '/sp-startup/sp-load-constants.php';

// Run the install
require_once SP_PLUGIN_DIR . '/sp-startup/install/sp-install.php';
sp_perform_install();

echo "SP install completed\n";
echo "sfpage: " . get_option('sfpage', 'NOT SET') . "\n";
echo "sfversion: " . get_option('sfversion', 'NOT SET') . "\n";
