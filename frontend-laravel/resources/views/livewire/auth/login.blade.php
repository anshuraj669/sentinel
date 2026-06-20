<div class="auth-page">
    <div class="auth-card">
        <div class="brand">
            <span class="shield">🛡️</span>
            <h1>Sentinel</h1>
        </div>
        <p class="auth-sub">
            {{ $mode === 'register'
                ? 'Create an account to scan your sites and track them over time.'
                : 'Sign in to scan your sites and view past reports.' }}
        </p>

        <form wire:submit="submit" class="auth-form">
            <label>
                Email
                <input type="email" wire:model="email" placeholder="you@company.com" autocomplete="email" required>
            </label>
            <label>
                Password
                <input type="password" wire:model="password"
                       placeholder="{{ $mode === 'register' ? 'At least 8 characters' : '••••••••' }}"
                       autocomplete="{{ $mode === 'register' ? 'new-password' : 'current-password' }}" required>
            </label>

            @if($error)
                <div class="error">⚠️ {{ $error }}</div>
            @endif

            <button type="submit" wire:loading.attr="disabled" wire:target="submit">
                <span wire:loading.remove wire:target="submit">
                    {{ $mode === 'register' ? 'Create account' : 'Sign in' }}
                </span>
                <span wire:loading wire:target="submit">Please wait…</span>
            </button>
        </form>

        <p class="auth-switch">
            {{ $mode === 'register' ? 'Already have an account?' : "Don't have an account?" }}
            <button type="button" class="linklike" wire:click="toggleMode">
                {{ $mode === 'register' ? 'Sign in' : 'Create one' }}
            </button>
        </p>
    </div>
</div>
