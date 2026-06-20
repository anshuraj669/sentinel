<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\ApiToken;
use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

class AuthController extends Controller
{
    /** Create an account and return an API token. */
    public function register(Request $request): JsonResponse
    {
        $data = $request->validate([
            'name' => 'nullable|string|max:255',
            'email' => 'required|email|max:255',
            'password' => 'required|string|min:8|max:255',
        ]);

        $email = strtolower(trim($data['email']));
        if (User::where('email', $email)->exists()) {
            return response()->json(['message' => 'An account with this email already exists.'], 422);
        }

        // role/is_super are non-mass-assignable; new accounts get the default 'user'.
        $user = User::create([
            'email' => $email,
            'password' => $data['password'],
            'name' => $data['name'] ?? (strstr($email, '@', true) ?: null),
        ]);

        [$plain] = ApiToken::issue($user, 'registration');

        return response()->json([
            'token' => $plain,
            'token_type' => 'Bearer',
            'user' => $user,
        ], 201);
    }

    /** Exchange email + password for a new API token. */
    public function createToken(Request $request): JsonResponse
    {
        $data = $request->validate([
            'email' => 'required|email',
            'password' => 'required|string',
            'device_name' => 'nullable|string|max:255',
        ]);

        $user = User::where('email', strtolower(trim($data['email'])))->first();
        if (! $user || ! Hash::check($data['password'], $user->password)) {
            return response()->json(['message' => 'Invalid credentials.'], 401);
        }

        [$plain] = ApiToken::issue($user, $data['device_name'] ?? 'api');

        return response()->json(['token' => $plain, 'token_type' => 'Bearer']);
    }

    /** The authenticated user. */
    public function me(Request $request): JsonResponse
    {
        return response()->json($request->user());
    }

    /** Revoke the token used for this request. */
    public function revoke(Request $request): JsonResponse
    {
        optional($request->attributes->get('api_token'))->delete();

        return response()->json(['message' => 'Token revoked.']);
    }
}
