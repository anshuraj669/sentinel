"""Base class for all checks."""
from __future__ import annotations

import abc

from ..context import ScanContext
from ..models import Finding


class Check(abc.ABC):
    id: str = "check"
    name: str = "Check"
    category: str = "general"
    #: If True the scanner skips this check when the homepage couldn't be fetched.
    needs_home: bool = True

    @abc.abstractmethod
    async def run(self, ctx: ScanContext) -> list[Finding]:
        raise NotImplementedError
