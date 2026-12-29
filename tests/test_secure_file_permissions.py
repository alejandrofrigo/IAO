from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest

from omega.secure_file_permissions import open_private_file, secure_private_file


class SecureFilePermissionTests(unittest.TestCase):
    def test_private_file_is_created_as_regular_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.key"
            fd = open_private_file(path, os.O_CREAT | os.O_EXCL | os.O_RDWR)
            try:
                os.write(fd, b"private-key")
                self.assertTrue(stat.S_ISREG(os.fstat(fd).st_mode))
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.fstat(fd).st_mode), 0o600)
            finally:
                os.close(fd)

    def test_existing_private_file_is_hardened(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "secret.key"
            path.write_bytes(b"secret")
            secure_private_file(path)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_symlink_is_rejected(self):
        if os.name == "nt":
            self.skipTest("symlink creation requires Windows developer-mode privileges")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.key"
            link = root / "link.key"
            target.write_bytes(b"secret")
            link.symlink_to(target)
            with self.assertRaisesRegex(RuntimeError, "PRIVATE_FILE_SYMLINK_FORBIDDEN"):
                open_private_file(link, os.O_RDONLY)


if __name__ == "__main__":
    unittest.main()
