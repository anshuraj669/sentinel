<div class="admin-body">
    @php($me = auth()->user())
    @php($isSuper = (bool) ($me->is_super ?? false))

    <div class="page-head">
        <h1>Users</h1>
        <p>Manage accounts and roles.</p>
    </div>

    <div class="panel">
        <h3>Users ({{ count($users) }})</h3>
        @unless($isSuper)
            <p class="panel-hint">Only the super-admin can create or change admins.</p>
        @endunless
        @if($error)
            <div class="error">⚠️ {{ $error }}</div>
        @endif

        <div class="table-wrap">
            <table class="admin-table">
                <thead>
                    <tr>
                        <th>Email</th><th>Role</th><th>Scans</th><th>Joined</th>
                        <th class="ta-right">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    @foreach($users as $u)
                        @php($isSelf = ($u->id === $me->id))
                        @php($canDelete = ! $isSelf && ! $u->is_super && ! ($u->role === 'admin' && ! $isSuper))
                        <tr>
                            <td>
                                {{ $u->email }}
                                @if($isSelf)<span class="you-tag">you</span>@endif
                            </td>
                            <td>
                                <span class="role-pill role-{{ $u->role }}">{{ $u->role }}</span>
                                @if($u->is_super)<span class="super-tag">super</span>@endif
                            </td>
                            <td>{{ $u->scans_count }}</td>
                            <td>{{ $u->created_at->format('M j, Y') }}</td>
                            <td class="ta-right">
                                @if($isSuper && ! $u->is_super)
                                    <button class="btn-sm" wire:click="toggleRole({{ $u->id }})">
                                        {{ $u->role === 'admin' ? 'Demote' : 'Make admin' }}
                                    </button>
                                @endif
                                <button class="btn-sm btn-danger"
                                        wire:click="removeUser({{ $u->id }})"
                                        wire:confirm="Delete {{ $u->email }} and all their scans? This cannot be undone."
                                        @disabled(! $canDelete)>
                                    Delete
                                </button>
                            </td>
                        </tr>
                    @endforeach
                </tbody>
            </table>
        </div>
    </div>
</div>
