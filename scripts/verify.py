"""Run functional tests exclusively against isolated synthetic storage."""

import os
import unittest

if __name__ == "__main__":
    for key in list(os.environ):
        if key.startswith("DLP_"):
            del os.environ[key]
    suite = unittest.defaultTestLoader.discover("tests", top_level_dir=None)
    raise SystemExit(
        not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()
    )
