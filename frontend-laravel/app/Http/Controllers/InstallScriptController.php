<?php

namespace App\Http\Controllers;

use Illuminate\Http\Response;
use Symfony\Component\HttpFoundation\BinaryFileResponse;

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
 * A copy dropped into public/install.sh still wins, so a deployment that ships
 * its own (e.g. a fork pinning SENTINEL_REPO) keeps working unchanged.
 */
class InstallScriptController extends Controller
{
    public function __invoke(): BinaryFileResponse|Response
    {
        foreach ([public_path('install.sh'), base_path('../install.sh')] as $candidate) {
            if (is_file($candidate) && is_readable($candidate)) {
                // text/plain, not a download: this is meant to be piped to sh.
                return response()->file($candidate, [
                    'Content-Type' => 'text/plain; charset=UTF-8',
                    'Cache-Control' => 'public, max-age=300',
                ]);
            }
        }

        abort(404, 'Installer script is not available on this deployment.');
    }
}
