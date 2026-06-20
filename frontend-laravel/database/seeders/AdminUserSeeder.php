<?php

namespace Database\Seeders;

use App\Models\User;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\Hash;

class AdminUserSeeder extends Seeder
{
    public function run(): void
    {
        // The password is passed in plain text; the User model's `hashed` cast
        // hashes it automatically (bcrypt). updateOrCreate keeps re-seeding safe.
        $admin = User::updateOrCreate(
            ['email' => 'admin@sentinel.test'],
            [
                'name' => 'Sentinel Admin',
                'password' => Hash::make('admin12345'),
            ],
        );
        // role / is_super are non-mass-assignable privilege fields — set them
        // explicitly here in trusted seeder code.
        $admin->forceFill(['role' => 'admin', 'is_super' => true])->save();

        $this->command?->info('Admin seeded  ->  admin@sentinel.test / admin12345');
    }
}
