<?php

namespace Tests\Feature;

use App\Models\User;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Routing\Middleware\ThrottleRequests;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

/**
 * REST API (token-authenticated). Uses Http::fake so no real scanner is needed.
 * Throttle middleware is disabled to avoid cache-based flakiness across tests.
 */
class ApiTest extends TestCase
{
    use DatabaseTransactions;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutMiddleware(ThrottleRequests::class);
    }

    private function fakeEngine(): void
    {
        Http::fake([
            '*/api/scan' => Http::response([
                'target' => 'https://example.com',
                'profile' => 'standard',
                'score' => 80,
                'grade' => 'B',
                'headline' => 'A few things to tidy up.',
                'summary' => [],
                'findings' => [],
                'reachable' => true,
                'checks_run' => [],
                'duration_seconds' => 1.0,
            ]),
        ]);
    }

    private function tokenFor(string $email = 'demo@sentinel.test', string $pw = 'demo12345'): string
    {
        return $this->postJson('/api/v1/tokens', ['email' => $email, 'password' => $pw])
            ->assertOk()
            ->json('token');
    }

    public function test_register_returns_a_usable_token(): void
    {
        $res = $this->postJson('/api/v1/register', [
            'email' => 'apitester@example.com',
            'password' => 'supersecret',
        ])->assertCreated();

        $token = $res->json('token');
        $this->assertStringStartsWith('stnl_', $token);

        $this->withToken($token)->getJson('/api/v1/me')
            ->assertOk()
            ->assertJsonPath('email', 'apitester@example.com')
            ->assertJsonMissingPath('password');
    }

    public function test_token_endpoint_rejects_bad_credentials(): void
    {
        $this->postJson('/api/v1/tokens', ['email' => 'demo@sentinel.test', 'password' => 'wrong'])
            ->assertStatus(401);
    }

    public function test_protected_routes_require_a_token(): void
    {
        $this->getJson('/api/v1/me')->assertStatus(401);
        $this->getJson('/api/v1/scans')->assertStatus(401);
    }

    public function test_standard_scan_via_api(): void
    {
        $this->fakeEngine();
        $token = $this->tokenFor();

        $res = $this->withToken($token)
            ->postJson('/api/v1/scans', ['url' => 'example.com'])
            ->assertCreated()
            ->assertJsonPath('result.grade', 'B');

        $this->assertDatabaseHas('scans', ['id' => $res->json('id')]);

        $this->withToken($token)->getJson('/api/v1/scans')
            ->assertOk()
            ->assertJsonStructure(['data', 'total']);
    }

    public function test_deep_scan_is_rejected_by_the_api(): void
    {
        $this->fakeEngine();
        $token = $this->tokenFor();

        // Deep is CLI-only: the API refuses it and never calls the scanner engine.
        $this->withToken($token)
            ->postJson('/api/v1/scans', ['url' => 'myshop.test', 'deep' => true])
            ->assertStatus(422)
            ->assertJsonPath('message', fn ($m) => str_contains($m, 'CLI-only'));

        Http::assertNothingSent();
        $this->assertDatabaseMissing('scans', ['target' => 'https://myshop.test']);
    }

    public function test_domain_verification_endpoints_are_gone(): void
    {
        $token = $this->tokenFor();
        $this->withToken($token)->getJson('/api/v1/verification')->assertNotFound();
        $this->withToken($token)->postJson('/api/v1/domains/verify', ['url' => 'x.test'])->assertNotFound();
    }

    public function test_scan_lifecycle_show_and_delete(): void
    {
        $this->fakeEngine();
        $token = $this->tokenFor();

        $id = $this->withToken($token)
            ->postJson('/api/v1/scans', ['url' => 'example.com'])
            ->json('id');

        $this->withToken($token)->getJson("/api/v1/scans/{$id}")->assertOk()->assertJsonPath('id', $id);
        $this->withToken($token)->deleteJson("/api/v1/scans/{$id}")->assertOk();
        $this->withToken($token)->getJson("/api/v1/scans/{$id}")->assertStatus(404);
    }

    public function test_scans_are_scoped_to_the_owner(): void
    {
        $this->fakeEngine();
        $other = User::where('email', 'admin@sentinel.test')->firstOrFail();
        $id = $this->withToken($this->tokenFor())
            ->postJson('/api/v1/scans', ['url' => 'example.com'])->json('id');

        // Admin's token must not see the demo user's scan.
        $adminToken = $this->tokenFor('admin@sentinel.test', 'admin12345');
        $this->withToken($adminToken)->getJson("/api/v1/scans/{$id}")->assertStatus(404);
    }

    public function test_revoked_token_stops_working(): void
    {
        $token = $this->tokenFor();
        $this->withToken($token)->getJson('/api/v1/me')->assertOk();
        $this->withToken($token)->deleteJson('/api/v1/tokens/current')->assertOk();
        $this->withToken($token)->getJson('/api/v1/me')->assertStatus(401);
    }
}
