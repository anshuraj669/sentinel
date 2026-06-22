<?php

namespace App\Livewire\Auth;

use App\Models\User;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\RateLimiter;
use Livewire\Attributes\Layout;
use Livewire\Component;

#[Layout('layouts.guest')]
class Login extends Component
{
    public string $email = '';
    public string $password = '';
    public string $mode = 'login'; // 'login' | 'register'
    public string $error = '';

    public function toggleMode(): void
    {
        $this->mode = $this->mode === 'login' ? 'register' : 'login';
        $this->error = '';
    }

    public function submit()
    {
        $this->error = '';
        $email = strtolower(trim($this->email));

        if (! filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $this->error = 'Please enter a valid email address.';
            return;
        }

        // Throttle by email+IP to blunt credential brute-forcing / account spam.
        $throttleKey = $this->mode.'|'.$email.'|'.request()->ip();
        if (RateLimiter::tooManyAttempts($throttleKey, 5)) {
            $seconds = RateLimiter::availableIn($throttleKey);
            $this->error = "Too many attempts. Please try again in {$seconds} seconds.";
            return;
        }

        if ($this->mode === 'register') {
            if (strlen($this->password) < 8) {
                $this->error = 'Password must be at least 8 characters.';
                return;
            }
            if (User::where('email', $email)->exists()) {
                RateLimiter::hit($throttleKey, 60);
                $this->error = 'An account with this email already exists.';
                return;
            }
            // `role`/`is_super` are non-mass-assignable; new accounts get the
            // column default ('user') — never trust request input for privilege.
            $user = User::create([
                'email' => $email,
                'password' => $this->password,        // hashed by the model cast
                'name' => strstr($email, '@', true) ?: null,
            ]);
            Auth::login($user);
        } else {
            if (! Auth::attempt(['email' => $email, 'password' => $this->password])) {
                RateLimiter::hit($throttleKey, 60);
                $this->error = 'Incorrect email or password.';
                return;
            }
            $user = Auth::user();
        }

        RateLimiter::clear($throttleKey);

        session()->regenerate();

        // Honour the originally-requested URL (e.g. the CLI /cli/authorize consent
        // page) when present; otherwise land on the right dashboard.
        $default = $user->isAdmin() ? route('admin.overview') : route('dashboard');
        return redirect()->intended($default);
    }

    public function render()
    {
        return view('livewire.auth.login');
    }
}
