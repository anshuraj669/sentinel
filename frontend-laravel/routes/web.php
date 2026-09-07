<?php

use App\Livewire\Admin\Overview;
use App\Livewire\Admin\Scans as AdminScans;
use App\Livewire\Admin\Users as AdminUsers;
use App\Http\Controllers\CliAuthController;
use App\Http\Controllers\InstallScriptController;
use App\Livewire\Auth\Login;
use App\Livewire\Scanner;
use App\Livewire\Terminal;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Route::get('/', fn () => redirect()->route('dashboard'));

Route::get('/login', Login::class)->name('login');

// The CLI installer, fetched by curl before anyone has a session — so this is
// deliberately public. See InstallScriptController for where the file lives.
Route::get('/install.sh', InstallScriptController::class)->name('install.sh');

Route::post('/logout', function () {
    Auth::logout();
    request()->session()->invalidate();
    request()->session()->regenerateToken();
    return redirect()->route('login');
})->name('logout');

Route::middleware('auth')->group(function () {
    Route::get('/dashboard', Scanner::class)->name('dashboard');
    Route::get('/terminal', Terminal::class)->name('terminal');

    // CLI "loopback" login consent (sentinel login). Logging in on the website
    // hands a token back to the CLI on the user's own machine.
    Route::get('/cli/authorize', [CliAuthController::class, 'show'])->name('cli.authorize');
    Route::post('/cli/authorize', [CliAuthController::class, 'approve'])->name('cli.approve');

    Route::middleware('sentinel.admin')->group(function () {
        Route::get('/admin', Overview::class)->name('admin.overview');
        Route::get('/admin/users', AdminUsers::class)->name('admin.users');
        Route::get('/admin/scans', AdminScans::class)->name('admin.scans');
    });
});
