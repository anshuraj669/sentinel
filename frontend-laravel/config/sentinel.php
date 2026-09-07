<?php

return [

    /*
    |--------------------------------------------------------------------------
    | CLI installer source
    |--------------------------------------------------------------------------
    |
    | Where the install.sh we serve tells pipx to install the `sentinel` CLI
    | from. Forks should point this at their own repository so the one-line
    | curl command on /terminal installs their build, not ours.
    |
    */

    'repo' => env('SENTINEL_CLI_REPO', 'https://github.com/anshuraj669/sentinel.git'),

    'ref' => env('SENTINEL_CLI_REF', 'main'),

    /*
    | When the browser fetching install.sh is on this same machine (a local
    | `make dev frontend`, say), we can install straight from the checkout this
    | app is running out of instead of going to GitHub — you get the code you
    | are actually working on, and it works with no network at all. Set to
    | false to always install from the repository above.
    */

    'install_from_local_checkout' => env('SENTINEL_CLI_LOCAL_INSTALL', true),

];
