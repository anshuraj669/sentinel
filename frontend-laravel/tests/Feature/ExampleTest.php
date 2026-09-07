<?php

namespace Tests\Feature;

use App\Models\User;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Tests\TestCase;

/**
 * The site root is a signpost, not a page: it forwards to the dashboard, which
 * is behind auth. So a guest ends up at the login screen and a logged-in user
 * ends up on their dashboard.
 */
class ExampleTest extends TestCase
{
    use DatabaseTransactions;

    public function test_the_root_url_forwards_to_the_dashboard(): void
    {
        $this->get('/')->assertRedirect('/dashboard');
    }

    public function test_a_guest_following_the_root_url_lands_on_login(): void
    {
        $this->followingRedirects()
            ->get('/')
            ->assertOk()
            ->assertSee('you@company.com');
    }

    public function test_a_logged_in_user_following_the_root_url_lands_on_the_dashboard(): void
    {
        $this->actingAs(User::factory()->create())
            ->followingRedirects()
            ->get('/')
            ->assertOk()
            ->assertSee("Scan your site's security", false);
    }
}
