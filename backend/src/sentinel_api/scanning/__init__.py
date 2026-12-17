"""Static security scanning of allowlisted sample apps.

Layers, each testable on its own:

* ``bandit``: runs the Bandit CLI as a guarded subprocess and parses its JSON
  report into ``RawFinding`` objects. Knows nothing about HTTP.
* ``guidance``: Sentinel's own explanation and remediation text per rule.
* ``service``: picks the sample, runs the scanner, adds evidence and guidance,
  and returns a ``ScanResult``.
* ``models``: the public response shapes.
"""
