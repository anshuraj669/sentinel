<?php

use App\Livewire\Admin\Overview;
use App\Livewire\Admin\Scans as AdminScans;
use App\Livewire\Admin\Users as AdminUsers;
use App\Livewire\Auth\Login;
use App\Livewire\Scanner;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Route::get('/', fn () => redirect()->route('dashboard'));

Route::get('/login', Login::class)->name('login');

Route::post('/logout', function () {
    Auth::logout();
    request()->session()->invalidate();
    request()->session()->regenerateToken();
    return redirect()->route('login');
})->name('logout');

Route::middleware('auth')->group(function () {
    Route::get('/dashboard', Scanner::class)->name('dashboard');

    Route::middleware('sentinel.admin')->group(function () {
        Route::get('/admin', Overview::class)->name('admin.overview');
        Route::get('/admin/users', AdminUsers::class)->name('admin.users');
        Route::get('/admin/scans', AdminScans::class)->name('admin.scans');
    });
});
