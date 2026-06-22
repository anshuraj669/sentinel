<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Sentinel — Connect your terminal</title>
    <link rel="stylesheet" href="{{ asset('css/app.css') }}">
    <style>
        .cli-wrap { min-height: 100vh; display: grid; place-items: center; padding: 24px; }
        .cli-card {
            width: 100%; max-width: 440px; background: var(--panel, #131a2e);
            border: 1px solid var(--border, rgba(255,255,255,.08)); border-radius: 16px;
            padding: 28px; text-align: center;
        }
        .cli-card .shield { font-size: 40px; }
        .cli-card h1 { font-size: 20px; margin: 12px 0 6px; }
        .cli-card p { color: var(--muted, #9aa4b2); line-height: 1.6; margin: 6px 0; }
        .cli-acct {
            display: inline-block; margin: 14px 0; padding: 8px 14px; border-radius: 999px;
            background: var(--panel-2, #1b2540); font-weight: 600;
        }
        .cli-grants { text-align: left; margin: 16px auto; max-width: 320px; color: var(--muted); font-size: 14px; }
        .cli-grants li { margin: 6px 0; }
        .cli-actions { display: flex; gap: 10px; margin-top: 22px; }
        .cli-actions button { flex: 1; padding: 12px; border-radius: 10px; font-weight: 600; cursor: pointer; border: 0; }
        .btn-approve { background: var(--accent, #4f7cff); color: #fff; }
        .btn-cancel { background: transparent; color: var(--muted); border: 1px solid var(--border, rgba(255,255,255,.12)); }
        .cli-foot { margin-top: 18px; font-size: 12px; color: var(--muted); }
    </style>
</head>
<body>
    <div class="cli-wrap">
        <div class="cli-card">
            <div class="shield">🛡️</div>
            <h1>Connect your terminal to Sentinel</h1>
            <p>The Sentinel CLI running on <strong>{{ $device }}</strong> is asking to
               connect to your account.</p>

            <div class="cli-acct">{{ auth()->user()->email }}</div>

            <ul class="cli-grants">
                <li>✓ Run scans from your terminal as you</li>
                <li>✓ Save those scans to your dashboard history</li>
            </ul>

            <form method="POST" action="{{ route('cli.approve') }}">
                @csrf
                <input type="hidden" name="port" value="{{ $port }}">
                <input type="hidden" name="state" value="{{ $state }}">
                <input type="hidden" name="device" value="{{ $device }}">
                <div class="cli-actions">
                    <button class="btn-cancel" type="submit" name="decision" value="deny">Cancel</button>
                    <button class="btn-approve" type="submit" name="decision" value="approve">Approve</button>
                </div>
            </form>

            <p class="cli-foot">Only approve this if you just ran
                <code>sentinel login</code> in your own terminal.</p>
        </div>
    </div>
</body>
</html>
