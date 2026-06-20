<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Str;

/**
 * A personal access token for the REST API. Only the sha256 hash is stored; the
 * plaintext (prefixed `stnl_`) is shown once at creation and sent as a Bearer token.
 */
#[Fillable(['user_id', 'name', 'token', 'last_used_at'])]
#[Hidden(['token'])]
class ApiToken extends Model
{
    protected function casts(): array
    {
        return ['last_used_at' => 'datetime'];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    protected static function hashToken(string $plain): string
    {
        return hash('sha256', $plain);
    }

    /** Create a token; returns [plaintext, model]. The plaintext is never stored. */
    public static function issue(User $user, string $name = 'api'): array
    {
        $plain = 'stnl_'.Str::random(48);
        $token = static::create([
            'user_id' => $user->id,
            'name' => $name !== '' ? $name : 'api',
            'token' => static::hashToken($plain),
        ]);

        return [$plain, $token];
    }

    public static function findByPlain(?string $plain): ?self
    {
        if (! $plain || ! str_starts_with($plain, 'stnl_')) {
            return null;
        }

        return static::where('token', static::hashToken($plain))->first();
    }
}
