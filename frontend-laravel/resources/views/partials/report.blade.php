@php
    $gradeClass = ['A' => 'grade-a', 'B' => 'grade-b', 'C' => 'grade-c', 'D' => 'grade-d', 'F' => 'grade-f'];
    $order = ['critical', 'high', 'medium', 'low', 'info'];
    $findings = $result['findings'] ?? [];
    $summary = $result['summary'] ?? [];
    $total = array_sum($summary);
    $visible = ($filter === 'all')
        ? $findings
        : array_values(array_filter($findings, fn ($f) => $f['severity'] === $filter));
@endphp

@if(! ($result['reachable'] ?? true))
    <section class="scorecard unreachable">
        <div class="grade-badge grade-f">—</div>
        <div class="score-text">
            <h2>We couldn't reach this site</h2>
            <p>{{ $result['headline'] ?? '' }}</p>
        </div>
    </section>
@else
    <section class="scorecard">
        <div class="grade-badge {{ $gradeClass[$result['grade']] ?? '' }}">
            {{ $result['grade'] }}<span class="score-num">{{ $result['score'] }}/100</span>
        </div>
        <div class="score-text">
            <h2>{{ $result['headline'] }}</h2>
            @if($total)
                <div class="sevbar">
                    @foreach($order as $s)
                        @if(($summary[$s] ?? 0) > 0)
                            <div class="sevbar-seg seg-{{ $s }}" style="flex-grow: {{ $summary[$s] }}"></div>
                        @endif
                    @endforeach
                </div>
            @else
                <p class="clean-line">No issues detected.</p>
            @endif
        </div>
    </section>
@endif

@if(($result['reachable'] ?? true) && count($findings))
    <div class="filters">
        <button class="chip {{ $filter === 'all' ? 'chip-active' : '' }}" wire:click="setFilter('all')">
            All ({{ count($findings) }})
        </button>
        @foreach($order as $s)
            @if(($summary[$s] ?? 0) > 0)
                <button class="chip chip-{{ $s }} {{ $filter === $s ? 'chip-active' : '' }}"
                        wire:click="setFilter('{{ $s }}')">
                    {{ $summary[$s] }} {{ $s }}
                </button>
            @endif
        @endforeach
    </div>

    <div class="findings">
        @foreach($visible as $f)
            <article class="finding finding-{{ $f['severity'] }}">
                <div class="finding-head">
                    <span class="sev-pill sev-{{ $f['severity'] }}">{{ ucfirst($f['severity']) }}</span>
                    <span class="finding-title">{{ $f['title'] }}</span>
                    <span class="finding-cat">{{ $f['category'] }}</span>
                </div>
                <div class="finding-body">
                    <p class="what">{{ $f['what_it_means'] }}</p>
                    <div class="fix">
                        <span class="fix-label">How to fix it</span>
                        <p>{{ $f['recommendation'] }}</p>
                    </div>
                    @if(!empty($f['evidence']))
                        <p class="evidence"><strong>What we saw:</strong> <code>{{ $f['evidence'] }}</code></p>
                    @endif
                    @if(!empty($f['location']))
                        <p class="evidence"><strong>Where:</strong> <code>{{ $f['location'] }}</code></p>
                    @endif
                    @if(!empty($f['compliance']))
                        <p class="compliance">
                            @foreach($f['compliance'] as $tag)
                                <span class="compliance-tag">{{ $tag }}</span>
                            @endforeach
                        </p>
                    @endif
                </div>
            </article>
        @endforeach
    </div>
@elseif($result['reachable'] ?? true)
    <div class="all-clear">
        ✅ No issues found by our current checks. Keep your software and certificates up to date.
    </div>
@endif

<footer class="meta">
    @if(!empty($result['owner_email'])) Owner: {{ $result['owner_email'] }} · @endif
    Scanned {{ $result['final_url'] ?? $result['target'] }} ·
    {{ count($result['checks_run'] ?? []) }} checks · {{ $result['duration_seconds'] ?? 0 }}s
    @if(($result['profile'] ?? 'standard') === 'deep')
        · {{ $result['pages_scanned'] ?? 0 }} pages · {{ $result['params_tested'] ?? 0 }} params ·
        {{ $result['requests_made'] ?? 0 }} requests
    @endif
</footer>
