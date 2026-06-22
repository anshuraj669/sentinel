<?php

namespace App\Livewire;

use App\Services\Scanning;
use Illuminate\Support\Facades\Auth;
use InvalidArgumentException;
use Livewire\Attributes\Layout;
use Livewire\Component;
use RuntimeException;

/**
 * The web dashboard runs **standard** (safe, passive) website scans only.
 * Active website attacking is not exposed anywhere; the terminal's deep scan
 * targets local projects (`sentinel . --code`), not live sites.
 */
#[Layout('layouts.app')]
class Scanner extends Component
{
    public string $url = '';
    public string $error = '';
    public ?array $result = null;
    public ?int $selectedId = null;
    public string $filter = 'all';

    protected function scanning(): Scanning
    {
        return app(Scanning::class);
    }

    public function scan(): void
    {
        $this->error = '';
        $this->result = null;
        $this->selectedId = null;
        $this->filter = 'all';

        if (trim($this->url) === '') {
            return;
        }

        try {
            // Browser scans are always standard; deep is CLI-only.
            $scan = $this->scanning()->run(Auth::user(), $this->url);
            $this->result = $scan->result;
            $this->selectedId = $scan->id;
        } catch (InvalidArgumentException $e) {
            $this->error = $e->getMessage();
        } catch (RuntimeException $e) {
            $this->error = $e->getMessage();
        }
    }

    public function open(int $id): void
    {
        $this->error = '';
        $this->filter = 'all';
        $scan = Auth::user()->scans()->find($id);
        if ($scan) {
            $this->result = $scan->result;
            $this->selectedId = $id;
        }
    }

    public function remove(int $id): void
    {
        Auth::user()->scans()->whereKey($id)->delete();
        if ($this->selectedId === $id) {
            $this->result = null;
            $this->selectedId = null;
        }
    }

    public function setFilter(string $filter): void
    {
        $this->filter = $filter;
    }

    public function render()
    {
        return view('livewire.scanner', [
            'history' => Auth::user()->scans()->latest()->get(),
        ]);
    }
}
