<?php

namespace App\Livewire\Admin;

use App\Models\Scan;
use Illuminate\Support\Facades\Auth;
use Livewire\Attributes\Layout;
use Livewire\Component;

#[Layout('layouts.app')]
class Scans extends Component
{
    public ?array $detail = null;
    public string $error = '';
    public string $filter = 'all';

    /** Re-verify admin on every request, including Livewire AJAX updates. */
    public function boot(): void
    {
        abort_unless(Auth::check() && Auth::user()->isAdmin(), 403);
    }

    public function view(int $id): void
    {
        $this->error = '';
        $this->filter = 'all';
        $scan = Scan::with('user')->find($id);
        if ($scan) {
            $this->detail = array_merge($scan->result ?? [], [
                'id' => $scan->id,
                'owner_email' => $scan->user?->email,
            ]);
        }
    }

    public function back(): void
    {
        $this->detail = null;
    }

    public function remove(int $id): void
    {
        Scan::whereKey($id)->delete();
        if (($this->detail['id'] ?? null) === $id) {
            $this->detail = null;
        }
    }

    public function setFilter(string $filter): void
    {
        $this->filter = $filter;
    }

    public function render()
    {
        return view('livewire.admin.scans', [
            'scans' => Scan::with('user')->latest()->get(),
        ]);
    }
}
