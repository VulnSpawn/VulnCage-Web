import errno
import json
import os
import stat
import sys
from typing import Optional


def read_answer(path: str, limit: int) -> Optional[str]:
    try:
        # the script controls what sits at the path
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ELOOP, errno.EACCES, errno.ENOTDIR):
            return None
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.read(fd, limit).decode("utf-8", "replace")
    finally:
        os.close(fd)


if __name__ == "__main__":
    print(json.dumps({"answer": read_answer(sys.argv[1], int(sys.argv[2]))}))
