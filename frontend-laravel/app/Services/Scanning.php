<?php

namespace App\Services;

use App\Models\Scan;
use App\Models\User;
use InvalidArgumentException;

/**
 * Standard-scan logic shared by the web dashboard and the REST API.
 *
 * This only ever runs safe, passive website checks. Deep scanning from the
 * terminal targets local projects (`sentinel . --code`) and is imported into
 * history via the API, not run here.
 */
class Scanning
{
    public function __construct(protected SentinelApi $api)
    {
    }

    /**
     * Run a standard scan and persist it.
     *
     * @throws InvalidArgumentException bad/empty URL
     * @throws \RuntimeException        scanner engine error
     */
    public function run(User $user, string $url): Scan
    {
        $url = trim($url);
        if ($url === '') {
            throw new InvalidArgumentException('A website address is required.');
        }

        $data = $this->api->scan($url, deep: false);

        return $user->scans()->create([
            'target' => $data['target'] ?? $url,
            'profile' => $data['profile'] ?? 'standard',
            'score' => $data['score'] ?? 0,
            'grade' => $data['grade'] ?? '?',
            'findings_count' => count($data['findings'] ?? []),
            'result' => $data,
        ]);
    }
}
