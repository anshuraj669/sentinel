<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Services\Scanning;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use InvalidArgumentException;
use RuntimeException;

class ScanController extends Controller
{
    /** List the authenticated user's scans (paginated, newest first). */
    public function index(Request $request): JsonResponse
    {
        $scans = $request->user()->scans()
            ->latest()
            ->paginate(20, ['id', 'target', 'profile', 'score', 'grade', 'findings_count', 'created_at']);

        return response()->json($scans);
    }

    /**
     * Run a standard scan. Deep (active) scanning is CLI-only — the API rejects
     * deep=true so active attacks can't be launched over HTTP.
     */
    public function store(Request $request, Scanning $scanning): JsonResponse
    {
        $data = $request->validate([
            'url' => 'required|string|max:2048',
            'deep' => 'boolean',
        ]);

        if ($data['deep'] ?? false) {
            return response()->json([
                'message' => 'Deep scans are CLI-only. Run: sentinel <url> --deep '
                    .'(the CLI verifies you own the domain first). The API performs '
                    .'standard scans only.',
            ], 422);
        }

        try {
            $scan = $scanning->run($request->user(), $data['url']);
        } catch (InvalidArgumentException $e) {
            return response()->json(['message' => $e->getMessage()], 422);
        } catch (RuntimeException $e) {
            return response()->json(['message' => $e->getMessage()], 502);
        }

        return response()->json(['id' => $scan->id, 'result' => $scan->result], 201);
    }

    /** Fetch one of the user's scans by id. */
    public function show(Request $request, int $id): JsonResponse
    {
        $scan = $request->user()->scans()->find($id);
        if (! $scan) {
            return response()->json(['message' => 'Scan not found.'], 404);
        }

        return response()->json(['id' => $scan->id, 'result' => $scan->result]);
    }

    /** Delete one of the user's scans. */
    public function destroy(Request $request, int $id): JsonResponse
    {
        $request->user()->scans()->whereKey($id)->delete();

        return response()->json(['message' => 'Deleted.']);
    }
}
