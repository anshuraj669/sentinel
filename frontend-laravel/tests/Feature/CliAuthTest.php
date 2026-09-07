<?php

namespace Tests\Feature;

use App\Models\ApiToken;
use App\Models\User;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Routing\Middleware\ThrottleRequests;
use Tests\TestCase;

/**
 * The "log in on the website, use the CLI in your terminal" flow:
 *  - the /cli/authorize consent page,
 *  - the loopback redirect that hands a token to 127.0.0.1, and
 *  - importing a locally-run scan into history.
 */
class CliAuthTest extends TestCase
{
    use DatabaseTransactions;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutMiddleware(ThrottleRequests::class);
    }

    private function user(): User
    {
        return User::factory()->create();
    }

    public function test_authorize_requires_web_login(): void
    {
        $this->get('/cli/authorize?port=49160&state=abc')->assertRedirect('/login');
    }

    public function test_consent_page_shows_account_and_approve(): void
    {
        $user = $this->user();
        $this->actingAs($user)
            ->get('/cli/authorize?port=49160&state=abc&device=my-laptop')
            ->assertOk()
            ->assertSee($user->email)
            ->assertSee('Approve')
            ->assertSee('my-laptop');
    }

    public function test_privileged_or_invalid_port_is_rejected(): void
    {
        $user = $this->user();
        $this->actingAs($user)->get('/cli/authorize?port=80&state=x')->assertStatus(400);
        $this->actingAs($user)->get('/cli/authorize?port=notaport&state=x')->assertStatus(400);
    }

    public function test_approve_issues_token_and_redirects_to_loopback(): void
    {
        $user = $this->user();
        $before = ApiToken::where('user_id', $user->id)->count();

        $res = $this->actingAs($user)->post('/cli/authorize', [
            'port' => 49160,
            'state' => 'state-xyz',
            'device' => 'my-laptop',
            'decision' => 'approve',
        ]);

        $location = $res->headers->get('Location');
        $this->assertStringStartsWith('http://127.0.0.1:49160/callback?', $location);
        parse_str(parse_url($location, PHP_URL_QUERY), $q);
        $this->assertSame('state-xyz', $q['state']);
        $this->assertStringStartsWith('stnl_', $q['token']);
        $this->assertSame($before + 1, ApiToken::where('user_id', $user->id)->count());

        // The issued token must actually authenticate API calls.
        $this->withToken($q['token'])->getJson('/api/v1/me')
            ->assertOk()->assertJsonPath('email', $user->email);
    }

    public function test_deny_redirects_with_error_and_issues_no_token(): void
    {
        $user = $this->user();
        $before = ApiToken::where('user_id', $user->id)->count();

        $res = $this->actingAs($user)->post('/cli/authorize', [
            'port' => 49160,
            'state' => 's',
            'decision' => 'deny',
        ]);

        $location = $res->headers->get('Location');
        $this->assertStringContainsString('error=access_denied', $location);
        $this->assertStringNotContainsString('token=', $location);
        $this->assertSame($before, ApiToken::where('user_id', $user->id)->count());
    }

    public function test_terminal_guide_requires_login(): void
    {
        $this->get('/terminal')->assertRedirect('/login');
    }

    public function test_terminal_guide_renders_for_a_user(): void
    {
        $this->actingAs($this->user())
            ->get('/terminal')
            ->assertOk()
            ->assertSee('Use Sentinel in your terminal')
            ->assertSee('sentinel login')
            ->assertSee('sentinel .')
            ->assertSee('/install.sh');
    }

    public function test_install_script_is_served_without_logging_in(): void
    {
        $res = $this->get('/install.sh');

        $res->assertOk();
        $this->assertStringContainsString('text/plain', (string) $res->headers->get('Content-Type'));
        $this->assertStringContainsString('sentinel', $res->streamedContent());
    }

    public function test_import_saves_a_locally_run_scan_to_history(): void
    {
        $user = $this->user();
        [$token] = ApiToken::issue($user, 'cli');

        $payload = [
            'profile' => 'deep',
            'target' => 'https://mysite.test',
            'result' => [
                'target' => 'https://mysite.test',
                'score' => 42,
                'grade' => 'F',
                'findings' => [['severity' => 'high'], ['severity' => 'low']],
            ],
        ];

        $id = $this->withToken($token)->postJson('/api/v1/scans/import', $payload)
            ->assertCreated()->json('id');

        $this->withToken($token)->getJson("/api/v1/scans/{$id}")
            ->assertOk()->assertJsonPath('result.grade', 'F');

        $this->assertDatabaseHas('scans', [
            'id' => $id,
            'user_id' => $user->id,
            'profile' => 'deep',
            'target' => 'https://mysite.test',
            'score' => 42,
            'grade' => 'F',
            'findings_count' => 2,
        ]);
    }
}
