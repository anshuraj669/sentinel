<?php

namespace Database\Seeders;

use App\Models\User;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\Hash;

class DemoUserSeeder extends Seeder
{
    public function run(): void
    {
        $user = User::updateOrCreate(
            ['email' => 'demo@sentinel.test'],
            [
                'name' => 'Demo User',
                'password' => Hash::make('demo12345'),
            ],
        );
        // Explicit (non-mass-assignable) privilege fields; matches the column defaults.
        $user->forceFill(['role' => 'user', 'is_super' => false])->save();

        // Demo login details (the "user id" you sign in with is the email).
        $this->command?->info("Demo user seeded  ->  id={$user->id}  email=demo@sentinel.test  password=demo12345");
    }
}
