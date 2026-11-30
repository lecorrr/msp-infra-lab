<?php

function interface_reset($interface, $ifacecfg = false, $suspend = false)
{
    msp_test_record('interface_reset', $interface);
}

function interface_configure($verbose = false, $interface = 'wan', $reload = false, $linkup = false)
{
    /* the real function may print progress, which callers have to tolerate */
    echo "Configuring {$interface}...\n";
    msp_test_record('interface_configure', $interface, $reload);
    return [];
}
