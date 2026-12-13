import os
import tempfile

os.environ["TRIDENTGUARD_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
