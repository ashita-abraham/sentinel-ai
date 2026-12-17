"""Evidence-based verification of candidate security patches.

Layers, each testable on its own:

* ``catalog``: the hard-coded security cases and their bundled candidate patches.
* ``static``: static-analysis comparison of original and candidate (scanner reuse).
* ``runner`` and ``harness``: check execution in a guarded child process.
* ``evidence``: validates harness reports and groups results into stages.
* ``verdict``: pure decision rules from evidence to a verdict.
* ``service``: orchestration and report assembly.
* ``models``: the public response shapes.

This package's ``__init__`` stays import-free so the child process that runs
``harness`` loads nothing but the standard library.
"""
