<?php

namespace App\Livewire\Admin;

use App\Models\Scan;
use App\Models\User;
use Illuminate\Support\Facades\Auth;
use Livewire\Attributes\Layout;
use Livewire\Component;

#[Layout('layouts.app')]
class Overview extends Component
{
    public array $stats = [];
    public string $error = '';

    /** Re-verify admin on every request, including Livewire AJAX updates. */
    public function boot(): void
    {
        abort_unless(Auth::check() && Auth::user()->isAdmin(), 403);
    }

    public function mount(): void
    {
        $avg = Scan::avg('score');

        $this->stats = [
            'users' => User::count(),
            'admins' => User::where('role', 'admin')->count(),
            'total_scans' => Scan::count(),
            // Deep project scans run from the terminal (sentinel . --code).
            'project_scans' => Scan::where('profile', 'code')->count(),
            'avg_score' => $avg !== null ? round((float) $avg, 1) : null,
            'total_issues' => (int) Scan::sum('findings_count'),
            'grade_distribution' => Scan::selectRaw('grade, COUNT(*) as n')
                ->groupBy('grade')
                ->pluck('n', 'grade')
                ->toArray(),
        ];
    }

    public function render()
    {
        return view('livewire.admin.overview');
    }
}
