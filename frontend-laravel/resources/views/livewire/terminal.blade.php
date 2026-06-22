<div class="term-guide">
    <header class="term-head">
        <h1>🖥️ Use Sentinel in your terminal</h1>
        <p>Install once, log in through this site, then <strong>deep-scan any project
           you have access to</strong> straight from your terminal — on Windows, macOS
           or Linux. Every scan you run is saved to your dashboard automatically.</p>
    </header>

    @php
        $install = "curl -fsSL {$baseUrl}/install.sh | sh";
        $setUrl = "export SENTINEL_WEB_URL={$baseUrl}";
    @endphp

    <ol class="term-steps">
        <li class="term-step">
            <div class="term-step-no">1</div>
            <div class="term-step-body">
                <h2>Install the CLI</h2>
                <p>One command — no Python setup to manage. (Works on macOS & Linux;
                   on Windows use WSL.)</p>
                <x-cmd :command="$install" />
            </div>
        </li>

        <li class="term-step">
            <div class="term-step-no">2</div>
            <div class="term-step-body">
                <h2>Point it at this site &amp; log in</h2>
                <p>Tell the CLI where Sentinel lives, then sign in. <code>sentinel login</code>
                   opens your browser to a consent page here — click <strong>Approve</strong>
                   and your terminal is linked to your account. No API keys to copy.</p>
                <x-cmd :command="$setUrl" />
                <x-cmd command="sentinel login" />
            </div>
        </li>

        <li class="term-step">
            <div class="term-step-no">3</div>
            <div class="term-step-body">
                <h2>Deep-scan your project</h2>
                <p>Go to a project you have access to and scan the whole thing — code,
                   dependencies and git history:</p>
                <x-cmd command="cd ~/your-project && sentinel ." />
                <p class="term-note">The terminal only deep-scans projects you have access
                   to — it can't be pointed at a live website. (Need to check a website?
                   Use the <a href="{{ route('dashboard') }}">Scanner</a> here in the app.)</p>
            </div>
        </li>

        <li class="term-step">
            <div class="term-step-no">4</div>
            <div class="term-step-body">
                <h2>See results here</h2>
                <p>Each scan is saved to your <a href="{{ route('dashboard') }}">dashboard
                   history</a> the moment it finishes — open it to read the findings,
                   severities and fixes.</p>
            </div>
        </li>
    </ol>

    <section class="term-ref">
        <h2>Handy commands</h2>
        <table class="term-table">
            <tr><td><code>sentinel .</code></td><td>Deep-scan the current project (code + dependencies + git history)</td></tr>
            <tr><td><code>sentinel ./path</code></td><td>Deep-scan a specific directory</td></tr>
            <tr><td><code>sentinel . --fail-on high</code></td><td>Exit non-zero on High+ findings (use in CI)</td></tr>
            <tr><td><code>sentinel . --json</code></td><td>Machine-readable output</td></tr>
            <tr><td><code>sentinel . --no-sync</code></td><td>Run without saving to your account</td></tr>
            <tr><td><code>sentinel whoami</code></td><td>Show which account this terminal is linked to</td></tr>
            <tr><td><code>sentinel logout</code></td><td>Disconnect this terminal</td></tr>
        </table>
    </section>

    <script>
        document.addEventListener('click', function (e) {
            var btn = e.target.closest('[data-copy]');
            if (!btn) return;
            navigator.clipboard.writeText(btn.getAttribute('data-copy')).then(function () {
                var old = btn.textContent;
                btn.textContent = 'Copied';
                setTimeout(function () { btn.textContent = old; }, 1200);
            });
        });
    </script>
</div>
