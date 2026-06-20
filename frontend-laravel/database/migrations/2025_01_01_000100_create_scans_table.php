<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('scans', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->constrained()->cascadeOnDelete();
            $table->string('target');
            $table->string('profile')->default('standard'); // 'standard' | 'deep'
            $table->unsignedTinyInteger('score')->default(0);
            $table->string('grade', 2)->default('?');
            $table->unsignedInteger('findings_count')->default(0);
            $table->json('result')->nullable();              // full ScanResult from the scanner
            $table->timestamps();

            $table->index(['user_id', 'created_at']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('scans');
    }
};
