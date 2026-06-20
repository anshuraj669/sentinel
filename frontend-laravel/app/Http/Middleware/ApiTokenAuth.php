<?php

namespace App\Http\Middleware;

use App\Models\ApiToken;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

/** Authenticate REST API requests via a `Authorization: Bearer stnl_…` token. */
class ApiTokenAuth
{
    public function handle(Request $request, Closure $next)
    {
        $token = ApiToken::findByPlain($request->bearerToken());

        if (! $token) {
            return response()->json([
                'message' => 'Unauthenticated. Send a valid Authorization: Bearer token.',
            ], 401);
        }

        $token->forceFill(['last_used_at' => now()])->save();

        $user = $token->user;
        Auth::setUser($user);
        $request->setUserResolver(fn () => $user);
        $request->attributes->set('api_token', $token);

        return $next($request);
    }
}
