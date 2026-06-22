<?php

use App\Http\Controllers\Api\AuthController;
use App\Http\Controllers\Api\ScanController;
use Illuminate\Support\Facades\Route;

// Public endpoints (rate-limited) — get a token from the terminal.
Route::prefix('v1')->group(function () {
    Route::post('register', [AuthController::class, 'register'])->middleware('throttle:6,1');
    Route::post('tokens', [AuthController::class, 'createToken'])->middleware('throttle:10,1');

    // Everything below requires a Bearer token.
    Route::middleware('auth.token')->group(function () {
        Route::get('me', [AuthController::class, 'me']);
        Route::delete('tokens/current', [AuthController::class, 'revoke']);

        // Standard scans only — deep (active) scanning is CLI-only.
        Route::get('scans', [ScanController::class, 'index']);
        Route::post('scans', [ScanController::class, 'store'])->middleware('throttle:30,1');
        // Save a locally-run (deep / --code) scan from the CLI into history.
        Route::post('scans/import', [ScanController::class, 'import'])->middleware('throttle:60,1');
        Route::get('scans/{id}', [ScanController::class, 'show'])->whereNumber('id');
        Route::delete('scans/{id}', [ScanController::class, 'destroy'])->whereNumber('id');
    });
});
