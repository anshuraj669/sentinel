<div class="admin-body">
    @php($gc = ['A' => 'grade-a', 'B' => 'grade-b', 'C' => 'grade-c', 'D' => 'grade-d', 'F' => 'grade-f'])

    <div class="page-head">
        <h1>All scans</h1>
        <p>Every scan run across all accounts.</p>
    </div>

    <div class="panel">
        @if($error)
            <div class="error">⚠️ {{ $error }}</div>
        @endif

        @if($detail)
            <button class="btn-sm" wire:click="back">← Back to all scans</button>
            <div style="margin-top: 16px">
                @include('partials.report', ['result' => $detail, 'filter' => $filter])
            </div>
        @else
            <h3>All scans ({{ count($scans) }})</h3>
            <div class="table-wrap">
                <table class="admin-table">
                    <thead>
                        <tr>
                            <th>Owner</th><th>Target</th><th>Grade</th><th>Issues</th>
                            <th>Mode</th><th>When</th><th class="ta-right">Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        @foreach($scans as $s)
                            <tr>
                                <td>{{ $s->user?->email }}</td>
                                <td class="cell-target">{{ preg_replace('#^https?://#', '', $s->target) }}</td>
                                <td><span class="role-pill {{ $gc[$s->grade] ?? '' }}">{{ $s->grade }} · {{ $s->score }}</span></td>
                                <td>{{ $s->findings_count }}</td>
                                <td>@if($s->profile === 'deep')<span class="deep-badge">deep</span>@else standard @endif</td>
                                <td>{{ $s->created_at->format('M j, H:i') }}</td>
                                <td class="ta-right">
                                    <button class="btn-sm" wire:click="view({{ $s->id }})">View</button>
                                    <button class="btn-sm btn-danger" wire:click="remove({{ $s->id }})" wire:confirm="Delete this scan?">Delete</button>
                                </td>
                            </tr>
                        @endforeach
                    </tbody>
                </table>
            </div>
        @endif
    </div>
</div>
