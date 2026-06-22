@props(['command'])
<div class="cmd">
    <code>{{ $command }}</code>
    <button type="button" class="cmd-copy" data-copy="{{ $command }}">Copy</button>
</div>
