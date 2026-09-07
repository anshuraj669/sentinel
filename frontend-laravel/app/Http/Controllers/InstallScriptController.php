<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Http\Response;

/**
 * Serves the CLI installer script that the terminal guide tells people to pipe
 * into a shell:
 *
 *     curl -fsSL https://your-sentinel-site/install.sh | sh
 *
 * install.sh lives at the repository root, next to backend/ and
 * frontend-laravel/, so it is outside Laravel's document root and would 404 if
 * we relied on the web server to find it. Routing it explicitly means the
 * command printed on /terminal works in every deployment — including the
 * `php artisan serve` dev server — without anyone remembering to copy the file
 * into public/.
 *
 * We also rewrite the script's config block on the way out. A script that is
 * piped into `sh` cannot tell where it was downloaded from — $0 is just "sh" —
 * so if we shipped it verbatim the user would install from whatever repository
 * the file happens to name and then have to guess their own site's URL. Since
 * *we* are the site, we know both, and can bake them in.
 */
class InstallScriptController extends Controller
{
    /** Delimiters of the block in install.sh that we rewrite. Kept in sync with the script. */
    private const BEGIN = '# --- sentinel:config';
    private const END = '# --- end sentinel:config';

    public function __invoke(Request $request): Response
    {
        $script = $this->readScript();

        return response($this->configure($script, $request), 200, [
            // text/plain, not a download: this is meant to be piped to sh.
            'Content-Type' => 'text/plain; charset=UTF-8',
            // The body varies with the requesting host, so it must not be
            // cached by a proxy and handed to someone on a different one.
            'Cache-Control' => 'no-store',
        ]);
    }

    /**
     * A copy in public/install.sh wins, so a deployment that ships its own
     * (e.g. one built by a release pipeline) keeps working unchanged.
     */
    private function readScript(): string
    {
        foreach ([public_path('install.sh'), base_path('../install.sh')] as $candidate) {
            if (is_file($candidate) && is_readable($candidate)) {
                return (string) file_get_contents($candidate);
            }
        }

        abort(404, 'Installer script is not available on this deployment.');
    }

    /** Replace the script's defaults block with values for this site. */
    private function configure(string $script, Request $request): string
    {
        $start = strpos($script, self::BEGIN);
        $end = strpos($script, self::END);

        // No markers (an unrecognised or hand-rolled script) — serve it as-is
        // rather than mangling it.
        if ($start === false || $end === false || $end < $start) {
            return $script;
        }

        $lineEnd = strpos($script, "\n", $end);
        $lineEnd = $lineEnd === false ? strlen($script) : $lineEnd + 1;

        return substr($script, 0, $start)
            . $this->configBlock($request)
            . substr($script, $lineEnd);
    }

    private function configBlock(Request $request): string
    {
        $baseUrl = rtrim($request->getSchemeAndHttpHost(), '/');

        $lines = [
            self::BEGIN . ' (rewritten by ' . $baseUrl . ') ---',
            'SENTINEL_SPEC="${SENTINEL_SPEC:-' . $this->localSpec($request) . '}"',
            'SENTINEL_REPO="${SENTINEL_REPO:-' . $this->shellSafe((string) config('sentinel.repo')) . '}"',
            'SENTINEL_REF="${SENTINEL_REF:-' . $this->shellSafe((string) config('sentinel.ref')) . '}"',
            'SENTINEL_WEB_URL="${SENTINEL_WEB_URL:-' . $this->shellSafe($baseUrl) . '}"',
            self::END . ' ---',
        ];

        return implode("\n", $lines) . "\n";
    }

    /**
     * The backend/ directory of the checkout we are running from — but only for
     * a caller on this same machine, since a filesystem path is meaningless to
     * anyone else. That makes `curl … | sh` against a local dev server install
     * the working tree instead of cloning main from GitHub.
     */
    private function localSpec(Request $request): string
    {
        if (! config('sentinel.install_from_local_checkout') || ! $this->isLoopback($request)) {
            return '';
        }

        $backend = realpath(base_path('../backend'));

        return $backend !== false && is_file($backend . '/pyproject.toml')
            ? $this->shellSafe($backend)
            : '';
    }

    private function isLoopback(Request $request): bool
    {
        $ip = (string) $request->ip();

        return $ip === '127.0.0.1' || $ip === '::1' || str_starts_with($ip, '127.');
    }

    /**
     * These values land inside a double-quoted shell assignment, so anything
     * the shell would still act on there has to go. We drop the characters
     * rather than escaping them: a URL or path that contains them is a
     * misconfiguration, not something to faithfully reproduce.
     */
    private function shellSafe(string $value): string
    {
        return preg_replace('/[^A-Za-z0-9_.\-\/:@+~ ]/', '', $value) ?? '';
    }
}
