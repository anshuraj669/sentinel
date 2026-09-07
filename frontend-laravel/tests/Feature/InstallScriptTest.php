<?php

namespace Tests\Feature;

use Tests\TestCase;

/**
 * The one-line CLI install the terminal guide prints:
 *
 *     curl -fsSL https://this-site/install.sh | sh
 *
 * install.sh sits at the repository root, outside public/, and a script piped
 * into `sh` cannot tell where it came from — so the app both serves the file
 * and stamps this site's details into it.
 */
class InstallScriptTest extends TestCase
{
    private function fetch(string $ip = '127.0.0.1'): string
    {
        $res = $this->call('GET', '/install.sh', [], [], [], ['REMOTE_ADDR' => $ip]);
        $res->assertOk();

        return $res->getContent();
    }

    public function test_it_is_served_without_logging_in(): void
    {
        $res = $this->call('GET', '/install.sh', [], [], [], ['REMOTE_ADDR' => '127.0.0.1']);

        $res->assertOk();
        // text/plain and not an attachment, or `curl | sh` gets a download.
        $this->assertStringContainsString('text/plain', (string) $res->headers->get('Content-Type'));
        $this->assertStringNotContainsString('attachment', (string) $res->headers->get('Content-Disposition'));
        $this->assertStringContainsString('#!/usr/bin/env sh', $res->getContent());
    }

    public function test_it_stamps_in_this_sites_url_so_sentinel_login_has_a_target(): void
    {
        $this->assertStringContainsString(
            'SENTINEL_WEB_URL="${SENTINEL_WEB_URL:-http://localhost}"',
            $this->fetch(),
        );
    }

    public function test_it_installs_from_the_configured_repository_not_a_placeholder(): void
    {
        config(['sentinel.repo' => 'https://github.com/anshuraj669/sentinel.git', 'sentinel.ref' => 'main']);

        $script = $this->fetch();

        $this->assertStringContainsString('SENTINEL_REPO="${SENTINEL_REPO:-https://github.com/anshuraj669/sentinel.git}"', $script);
        $this->assertStringContainsString('SENTINEL_REF="${SENTINEL_REF:-main}"', $script);
        $this->assertStringNotContainsString('your-org', $script);
    }

    public function test_a_caller_on_this_machine_installs_from_the_local_checkout(): void
    {
        $backend = realpath(base_path('../backend'));
        $this->assertNotFalse($backend, 'expected a backend/ next to frontend-laravel/');

        $this->assertStringContainsString(
            'SENTINEL_SPEC="${SENTINEL_SPEC:-' . $backend . '}"',
            $this->fetch('127.0.0.1'),
        );
    }

    public function test_a_remote_caller_gets_no_local_path(): void
    {
        // A server-side filesystem path means nothing on someone else's machine,
        // so remote callers must fall through to the repository instead.
        $script = $this->fetch('203.0.113.5');

        $this->assertStringContainsString('SENTINEL_SPEC="${SENTINEL_SPEC:-}"', $script);
        $this->assertStringNotContainsString(base_path(), $script);
    }

    public function test_local_install_can_be_turned_off(): void
    {
        config(['sentinel.install_from_local_checkout' => false]);

        $this->assertStringContainsString('SENTINEL_SPEC="${SENTINEL_SPEC:-}"', $this->fetch('127.0.0.1'));
    }

    public function test_the_served_script_is_still_valid_shell(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'install') ?: null;
        $this->assertNotNull($file);

        try {
            file_put_contents($file, $this->fetch());
            exec('sh -n ' . escapeshellarg($file) . ' 2>&1', $out, $status);
            $this->assertSame(0, $status, "served install.sh is not valid sh:\n" . implode("\n", $out));
        } finally {
            @unlink($file);
        }
    }
}
