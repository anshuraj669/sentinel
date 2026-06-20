<?php

namespace App\Services;

use Illuminate\Support\Facades\Http;
use RuntimeException;

/**
 * Client for the Python (FastAPI) Sentinel scanning engine.
 *
 * The engine is now stateless — it just runs a scan and returns the report.
 * Users, auth and scan history live in Laravel's MySQL database, not here.
 */
class SentinelApi
{
    protected string $base;
    protected ?string $key;

    public function __construct()
    {
        $this->base = rtrim((string) config('services.sentinel.url'), '/');
        $this->key = config('services.sentinel.key');
    }

    protected function request(int $timeout = 180)
    {
        $req = Http::acceptJson()->timeout($timeout);
        if ($this->key) {
            $req = $req->withHeaders(['X-Internal-Key' => $this->key]);
        }

        return $req;
    }

    protected function detail($response, string $fallback): string
    {
        $detail = $response->json('detail') ?? $fallback;

        return is_array($detail) ? json_encode($detail) : (string) $detail;
    }

    public function scan(string $url, bool $deep = false, ?string $verificationToken = null): array
    {
        $response = $this->request()->post($this->base.'/api/scan', [
            'url' => $url,
            'deep' => $deep,
            'authorized' => $deep,
            'verification_token' => $verificationToken,
        ]);

        if ($response->successful()) {
            return $response->json();
        }

        throw new RuntimeException(
            $this->detail($response, 'Scan failed ('.$response->status().')'),
            $response->status(),
        );
    }
}
