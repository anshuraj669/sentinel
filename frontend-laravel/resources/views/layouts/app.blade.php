<!doctype html>
@php($user = auth()->user())
@php($isAdmin = $user && $user->isAdmin())
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Sentinel — Dashboard</title>
    <link rel="stylesheet" href="{{ asset('css/app.css') }}">
    @livewireStyles
</head>
<body>
    <div class="app-shell">
        {{-- Mobile-only top bar with the hamburger toggle --}}
        <header class="topbar">
            <button class="hamburger" id="navToggle" type="button" aria-label="Open menu" aria-controls="sidebar" aria-expanded="false">☰</button>
            <span class="brand-side">
                <span class="shield">🛡️</span>
                <span>Sentinel</span>
                @if($isAdmin)<span class="role-badge">ADMIN</span>@endif
            </span>
        </header>

        <div class="sidebar-backdrop" id="navBackdrop" hidden></div>

        <aside class="sidebar" id="sidebar">
            <div class="brand-side">
                <span class="shield">🛡️</span>
                <span>Sentinel</span>
                @if($isAdmin)<span class="role-badge">ADMIN</span>@endif
                <button class="side-close" id="navClose" type="button" aria-label="Close menu">×</button>
            </div>

            <a class="side-new" href="{{ route('dashboard') }}">
                <span class="plus">+</span> New scan
            </a>

            <div class="side-section">Scan</div>
            <a class="side-link {{ request()->routeIs('dashboard') ? 'is-active' : '' }}" href="{{ route('dashboard') }}">
                <span class="ico">🔍</span> Scanner
            </a>
            <a class="side-link {{ request()->routeIs('terminal') ? 'is-active' : '' }}" href="{{ route('terminal') }}">
                <span class="ico">🖥️</span> Use in terminal
            </a>

            @if($isAdmin)
                <div class="side-section">Manage</div>
                <a class="side-link {{ request()->routeIs('admin.overview') ? 'is-active' : '' }}" href="{{ route('admin.overview') }}">
                    <span class="ico">📊</span> Overview
                </a>
                <a class="side-link {{ request()->routeIs('admin.users') ? 'is-active' : '' }}" href="{{ route('admin.users') }}">
                    <span class="ico">👥</span> Users
                </a>
                <a class="side-link {{ request()->routeIs('admin.scans') ? 'is-active' : '' }}" href="{{ route('admin.scans') }}">
                    <span class="ico">🗂️</span> All scans
                </a>
            @endif

            {{-- The Scanner component teleports its history list into here. --}}
            <div class="side-hist" id="sidebar-history"></div>

            <div class="side-foot">
                <span class="avatar">{{ strtoupper(substr($user->email ?? '?', 0, 1)) }}</span>
                <span class="who">
                    <span class="email">{{ $user->email ?? '' }}</span>
                    <span class="plan">{{ $isAdmin ? 'Administrator' : 'Member' }}</span>
                </span>
                <form method="POST" action="{{ route('logout') }}">
                    @csrf
                    <button class="logout" type="submit">Log out</button>
                </form>
            </div>
        </aside>

        <main class="workspace">
            <div class="workspace-inner">
                {{ $slot }}
            </div>
        </main>
    </div>

    <script>
        (function () {
            var shell = document.querySelector('.app-shell');
            var toggle = document.getElementById('navToggle');
            var close = document.getElementById('navClose');
            var backdrop = document.getElementById('navBackdrop');
            if (!shell) return;

            function setOpen(open) {
                shell.classList.toggle('nav-open', open);
                if (toggle) toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
                if (backdrop) backdrop.hidden = !open;
            }

            if (toggle) toggle.addEventListener('click', function () { setOpen(!shell.classList.contains('nav-open')); });
            if (close) close.addEventListener('click', function () { setOpen(false); });
            if (backdrop) backdrop.addEventListener('click', function () { setOpen(false); });

            // On mobile, close the drawer after tapping a sidebar item (incl. the
            // teleported history). Desktop is unaffected.
            document.addEventListener('click', function (e) {
                if (window.innerWidth > 820) return;
                if (e.target.closest('#sidebar .side-link, #sidebar .side-new, #sidebar .hist-main')) {
                    setOpen(false);
                }
            });

            // Esc closes the drawer; leaving mobile width resets it.
            document.addEventListener('keydown', function (e) { if (e.key === 'Escape') setOpen(false); });
            window.addEventListener('resize', function () { if (window.innerWidth > 820) setOpen(false); });
        })();
    </script>

    @livewireScripts
</body>
</html>
