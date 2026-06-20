<div>
    {{-- History lives in the left sidebar (teleported), but stays part of this
         component so open/delete remain reactive. --}}
    @teleport('#sidebar-history')
        <div class="side-hist-inner">
        <div class="hist-head">Recent scans</div>
        <ul class="hist-list">
            @forelse($history as $s)
                @php($gc = ['A' => 'grade-a', 'B' => 'grade-b', 'C' => 'grade-c', 'D' => 'grade-d', 'F' => 'grade-f'])
                <li class="hist-item {{ $selectedId === $s->id ? 'is-active' : '' }}">
                    <button class="hist-main" wire:click="open({{ $s->id }})">
                        <span class="hist-grade {{ $gc[$s->grade] ?? '' }}">{{ $s->grade }}</span>
                        <span class="hist-info">
                            <span class="hist-target">{{ preg_replace('#^https?://#', '', $s->target) }}</span>
                            <span class="hist-meta">
                                {{ $s->created_at->format('M j, H:i') }} · {{ $s->findings_count }} issues
                                @if($s->profile === 'deep')<span class="deep-badge">deep</span>@endif
                            </span>
                        </span>
                    </button>
                    <button class="hist-del" wire:click="remove({{ $s->id }})" wire:confirm="Delete this scan?">×</button>
                </li>
            @empty
                <p class="hist-empty">No scans yet — run your first one →</p>
            @endforelse
        </ul>
        </div>
    @endteleport

    @unless($result)
        <div class="hero">
            <h1>Scan your site's security</h1>
            <p>Paste any website address and Sentinel checks it for encryption, exposed
               files, injection flaws and more — in plain language, with fixes.</p>
        </div>
    @endunless

    <form class="composer" wire:submit="scan">
        <div class="composer-row">
            <input type="text" placeholder="Enter a website to scan, e.g. example.com"
                   wire:model="url" aria-label="Website address" autofocus>
            <div class="composer-actions">
                <button type="submit" class="send" wire:loading.attr="disabled" wire:target="scan">
                    <span wire:loading.remove wire:target="scan">Scan →</span>
                    <span wire:loading wire:target="scan">Scanning…</span>
                </button>
            </div>
        </div>
    </form>

    @unless($result)
        <p class="deep-note">Looking for <strong>deep</strong> vulnerability testing
           (SQL injection, XSS, command injection…)? That runs from the terminal —
           use the <code>sentinel &lt;your-site&gt; --deep</code> CLI, which first
           verifies you own the domain.</p>
    @endunless

    @unless($result)
        <div class="suggest-row">
            <button type="button" class="suggest" wire:click="$set('url', 'example.com')"><span class="ico">🌐</span> example.com</button>
            <button type="button" class="suggest" wire:click="$set('url', 'github.com')"><span class="ico">🐙</span> github.com</button>
            <button type="button" class="suggest" wire:click="$set('url', 'wikipedia.org')"><span class="ico">📚</span> wikipedia.org</button>
        </div>
    @endunless

    <div class="status" wire:loading.flex wire:target="scan">
        <div class="spinner"></div>
        <p>Running security checks…</p>
    </div>

    @if($error)
        <div class="error">⚠️ {{ $error }}</div>
    @endif

    @if($result)
        @include('partials.report', ['result' => $result, 'filter' => $filter])
    @endif
</div>
