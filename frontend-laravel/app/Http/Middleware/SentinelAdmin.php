<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

/** Require the authenticated user to have the admin role. */
class SentinelAdmin
{
    public function handle(Request $request, Closure $next)
    {
        $user = Auth::user();
        if (! $user || ! $user->isAdmin()) {
            return redirect()->route('dashboard');
        }

        return $next($request);
    }
}
