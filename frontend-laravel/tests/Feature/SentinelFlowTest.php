<?php

namespace Tests\Feature;

use App\Livewire\Auth\Login;
use App\Livewire\Scanner;
use App\Models\User;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\Auth;
use Livewire\Livewire;
use Tests\TestCase;

/**
 * Runs against the real MySQL `sentinel` DB. Uses transactions so every test
 * rolls back — the seeded admin/demo accounts are read but never mutated.
 * The scan test needs the Python scanner running on :8000.
 */
class SentinelFlowTest extends TestCase
{
    use DatabaseTransactions;

    public function test_seeded_demo_user_can_log_in(): void
    {
        Livewire::test(Login::class)
            ->set('email', 'demo@sentinel.test')
            ->set('password', 'demo12345')
            ->call('submit')
            ->assertRedirect(route('dashboard'));

        $this->assertTrue(Auth::check());
        $this->assertSame('user', Auth::user()->role);
    }

    public function test_seeded_admin_lands_on_admin_dashboard(): void
    {
        Livewire::test(Login::class)
            ->set('email', 'admin@sentinel.test')
            ->set('password', 'admin12345')
            ->call('submit')
            ->assertRedirect(route('admin.overview'));

        $this->assertTrue(Auth::user()->isAdmin());
        $this->assertTrue(Auth::user()->is_super);
    }

    public function test_wrong_password_is_rejected(): void
    {
        Livewire::test(Login::class)
            ->set('email', 'demo@sentinel.test')
            ->set('password', 'wrongpass')
            ->call('submit')
            ->assertSet('error', 'Incorrect email or password.');
        $this->assertFalse(Auth::check());
    }

    public function test_registration_persists_to_mysql(): void
    {
        $email = 'reg'.time().'@shop.com';
        Livewire::test(Login::class)
            ->set('mode', 'register')
            ->set('email', $email)
            ->set('password', 'password12')
            ->call('submit')
            ->assertRedirect(route('dashboard'));

        $this->assertDatabaseHas('users', ['email' => $email, 'role' => 'user']);
    }

    public function test_scan_persists_to_history(): void
    {
        $this->actingAs(User::where('email', 'demo@sentinel.test')->firstOrFail());

        $component = Livewire::test(Scanner::class)
            ->set('url', 'example.com')
            ->call('scan')
            ->assertSet('error', '');

        $this->assertIsArray($component->get('result'));
        $this->assertArrayHasKey('grade', $component->get('result'));
        $this->assertDatabaseHas('scans', ['target' => 'https://example.com']);
    }

    public function test_protected_routes_require_login(): void
    {
        $this->get('/dashboard')->assertRedirect(route('login'));
        $this->get('/admin')->assertRedirect(route('login'));
    }
}
