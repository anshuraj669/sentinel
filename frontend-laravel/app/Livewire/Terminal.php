<?php

namespace App\Livewire;

use Livewire\Attributes\Layout;
use Livewire\Component;

/**
 * "Use Sentinel in your terminal" guide — walks a logged-in user through
 * installing the CLI, linking it to their account (sentinel login), and
 * deep-scanning a project they have access to. Static content; the only dynamic
 * bit is this site's own URL, so the copy-paste commands point at the right host.
 */
#[Layout('layouts.app')]
class Terminal extends Component
{
    public string $baseUrl = '';

    public function mount(): void
    {
        // The host the user is actually viewing — so copied commands target it.
        $this->baseUrl = rtrim(request()->getSchemeAndHttpHost(), '/');
    }

    public function render()
    {
        return view('livewire.terminal');
    }
}
