<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Domain-ownership verification moved entirely into the CLI deep scan (which
 * checks ownership live via the well-known file / DNS TXT record). The Laravel
 * app no longer runs deep scans, so the `verified_domains` table and the
 * `users.verify_token` column are obsolete. This migration removes them.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::dropIfExists('verified_domains');

        if (Schema::hasColumn('users', 'verify_token')) {
            Schema::table('users', function (Blueprint $table) {
                $table->dropColumn('verify_token');
            });
        }
    }

    public function down(): void
    {
        if (! Schema::hasColumn('users', 'verify_token')) {
            Schema::table('users', function (Blueprint $table) {
                $table->string('verify_token', 64)->nullable()->after('is_super');
            });
        }

        if (! Schema::hasTable('verified_domains')) {
            Schema::create('verified_domains', function (Blueprint $table) {
                $table->id();
                $table->foreignId('user_id')->constrained()->cascadeOnDelete();
                $table->string('host');
                $table->timestamp('verified_at')->nullable();
                $table->timestamps();
                $table->unique(['user_id', 'host']);
            });
        }
    }
};
