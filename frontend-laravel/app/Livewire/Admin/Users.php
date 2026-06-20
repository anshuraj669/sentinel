<?php

namespace App\Livewire\Admin;

use App\Models\User;
use Illuminate\Support\Facades\Auth;
use Livewire\Attributes\Layout;
use Livewire\Component;

#[Layout('layouts.app')]
class Users extends Component
{
    public string $error = '';

    /** Re-verify admin on every request, including Livewire AJAX updates. */
    public function boot(): void
    {
        abort_unless(Auth::check() && Auth::user()->isAdmin(), 403);
    }

    public function toggleRole(int $id): void
    {
        $this->error = '';
        $me = Auth::user();
        if (! $me->is_super) {
            $this->error = 'Only the super-admin can create or change admins.';
            return;
        }
        $user = User::find($id);
        if (! $user) {
            return;
        }
        if ($user->is_super) {
            $this->error = "The super-admin's role can't be changed.";
            return;
        }
        $user->role = $user->role === 'admin' ? 'user' : 'admin';
        $user->save();
    }

    public function removeUser(int $id): void
    {
        $this->error = '';
        $me = Auth::user();
        $user = User::find($id);
        if (! $user) {
            return;
        }
        if ($user->id === $me->id) {
            $this->error = "You can't delete your own account here.";
            return;
        }
        if ($user->is_super) {
            $this->error = "The super-admin can't be deleted.";
            return;
        }
        if ($user->role === 'admin' && ! $me->is_super) {
            $this->error = 'Only the super-admin can delete other admins.';
            return;
        }
        $user->delete();
    }

    public function render()
    {
        return view('livewire.admin.users', [
            'users' => User::withCount('scans')->orderBy('created_at')->get(),
        ]);
    }
}
