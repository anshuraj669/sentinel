<?php

namespace App\Http\Controllers;

use App\Models\ApiToken;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\View\View;

/**
 * Browser "loopback" login for the CLI (`sentinel login`), modelled on the way
 * tools like gcloud/gh authenticate.
 *
 * The CLI starts a local server on 127.0.0.1:<port>, opens the user's browser
 * here, and we — after the user approves — redirect the browser to
 * http://127.0.0.1:<port>/callback with a freshly issued API token. The token
 * therefore only ever travels to the user's own machine.
 *
 * Security: we take only the *port* from the request and always send the token
 * to 127.0.0.1 — never a host supplied by the caller — so this can't be turned
 * into an open redirect that leaks the token to a third party.
 */
class CliAuthController extends Controller
{
    /** Show the consent screen (requires a logged-in web session). */
    public function show(Request $request): View|RedirectResponse
    {
        $port = $this->validPort($request);
        if ($port === null) {
            abort(400, 'Invalid or missing loopback port.');
        }

        return view('cli-authorize', [
            'port' => $port,
            'state' => (string) $request->query('state', ''),
            'device' => $this->cleanDevice($request->query('device')),
        ]);
    }

    /** Approve or deny; redirect the browser back to the CLI's loopback URL. */
    public function approve(Request $request): RedirectResponse
    {
        $port = $this->validPort($request);
        if ($port === null) {
            abort(400, 'Invalid loopback port.');
        }
        $state = (string) $request->input('state', '');
        $callback = "http://127.0.0.1:{$port}/callback";

        if ($request->input('decision') !== 'approve') {
            return redirect()->away($callback.'?'.http_build_query([
                'error' => 'access_denied',
                'state' => $state,
            ]));
        }

        $name = 'CLI '.$this->cleanDevice($request->input('device')).' · '.now()->format('Y-m-d');
        [$plain] = ApiToken::issue($request->user(), trim($name, ' ·'));

        return redirect()->away($callback.'?'.http_build_query([
            'token' => $plain,
            'state' => $state,
        ]));
    }

    /** The loopback port must be a real, non-privileged TCP port. */
    private function validPort(Request $request): ?int
    {
        $port = $request->input('port');
        if (! is_numeric($port)) {
            return null;
        }
        $port = (int) $port;

        return ($port >= 1024 && $port <= 65535) ? $port : null;
    }

    private function cleanDevice(mixed $device): string
    {
        $device = is_string($device) ? $device : '';

        return substr(preg_replace('/[^A-Za-z0-9._\- ]/', '', $device) ?? '', 0, 60) ?: 'terminal';
    }
}
