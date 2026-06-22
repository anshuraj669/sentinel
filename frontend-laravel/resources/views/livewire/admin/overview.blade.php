<div class="admin-body">
    <div class="page-head">
        <h1>Overview</h1>
        <p>Platform activity at a glance.</p>
    </div>

    @if($error)
        <div class="error">⚠️ {{ $error }}</div>
    @endif

    @if($stats)
        @php
            $cards = [
                ['Users', $stats['users']],
                ['Admins', $stats['admins']],
                ['Total scans', $stats['total_scans']],
                ['Project scans', $stats['project_scans']],
                ['Avg score', $stats['avg_score'] ?? '—'],
                ['Issues found', $stats['total_issues']],
            ];
            $grades = ['A', 'B', 'C', 'D', 'F'];
            $gc = ['A' => 'grade-a', 'B' => 'grade-b', 'C' => 'grade-c', 'D' => 'grade-d', 'F' => 'grade-f'];
            $dist = $stats['grade_distribution'] ?? [];
            $max = max(1, ...array_map(fn ($g) => $dist[$g] ?? 0, $grades));
        @endphp

        <div class="stat-grid">
            @foreach($cards as [$label, $value])
                <div class="stat-card">
                    <div class="stat-value">{{ $value }}</div>
                    <div class="stat-label">{{ $label }}</div>
                </div>
            @endforeach
        </div>

        <div class="panel">
            <h3>Grade distribution</h3>
            <div class="grade-bars">
                @foreach($grades as $g)
                    @php($n = $dist[$g] ?? 0)
                    <div class="grade-bar-row">
                        <span class="grade-tag {{ $gc[$g] }}">{{ $g }}</span>
                        <div class="grade-bar-track">
                            <div class="grade-bar-fill {{ $gc[$g] }}" style="width: {{ ($n / $max) * 100 }}%"></div>
                        </div>
                        <span class="grade-count">{{ $n }}</span>
                    </div>
                @endforeach
            </div>
        </div>
    @else
        <div class="status"><div class="spinner"></div></div>
    @endif
</div>
