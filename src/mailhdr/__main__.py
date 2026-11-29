"""``python -m mailhdr``: the same command-line interface as the ``mailhdr`` command."""

import sys

from mailhdr.cli import main

sys.exit(main())
