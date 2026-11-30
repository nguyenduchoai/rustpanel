# Password-protected MariaDB ignores defaults files if their mode is world-writable.
import tempfile
from pathlib import Path
from unittest.mock import patch


def check_private_mysql_defaults():
    with tempfile.TemporaryDirectory() as folder:
        client=Path(folder)/'check-mysql-client'
        client.write_text("""#!/usr/bin/env python3
import os, stat, sys
option=sys.argv[1]
assert option.startswith('--defaults-file=/proc/self/fd/')
fd=int(option.rsplit('/',1)[1])
assert stat.S_IMODE(os.fstat(fd).st_mode)==0o600
with os.fdopen(fd) as options:
    assert options.read()=='[client]\\nuser="fixture"\\npassword="sample-only"\\n'
assert all('sample-only' not in arg for arg in sys.argv)
print('options accepted')
""")
        client.chmod(0o700)

        def anonymous_file(name, flags):
            # macOS has no memfd_create. Match Linux's initial 0777 mode there.
            fd,path=tempfile.mkstemp(dir=folder)
            os.unlink(path)
            os.fchmod(fd,0o777)
            return fd

        create_fd=getattr(os,'memfd_create',anonymous_file)
        with patch.object(os,'memfd_create',create_fd,create=True), \
                patch.object(os,'MFD_CLOEXEC',getattr(os,'MFD_CLOEXEC',1),create=True), \
                patch.dict(globals(),binary=lambda dump:str(client),local_socket=lambda:'/fixture.sock'):
            for dump in (False,True):
                with mysql_process(dump,('fixture','sample-only'),[]) as output:
                    assert output.read()==b'options accepted\n'


check_private_mysql_defaults()
