"""Hidden test set: private, versioned evaluation scenarios kept outside this repository.

See docs/HIDDEN_TEST_SET.md. Public here: the code that builds and scores a
pack, an example pack under tests/fixtures (public, not used for scores), and
the commitments (pack digests) in hidden_eval/commitments.json.
"""

from .dialect import DialectError, apply_dialect
from .pack import HIDDEN_TASKS, HiddenPack, PackError

__all__ = ["HIDDEN_TASKS", "DialectError", "HiddenPack", "PackError", "apply_dialect"]
