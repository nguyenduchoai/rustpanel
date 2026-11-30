def entry_name(name, parent):
    try:
        data=name.encode('utf-8')
    except UnicodeError:
        raise SourceError(32)
    if (not data or len(data)>255 or len((parent+name).encode('utf-8'))>1024
            or name in ('.','..') or '\\' in name or any(ord(c)<32 or ord(c)==127 for c in name)):
        raise SourceError(32)


def identity(st):
    return st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns,st.st_nlink


def mount_points():
    # Bind mounts may share st_dev with their parent. Do not cross one and
    # inadvertently collect another filesystem or a different site's files.
    with open('/proc/self/mountinfo','rb') as mounts:
        points=set()
        for line in mounts:
            token=line.split(b' ')[4]
            token=re.sub(rb'\\([0-7]{3})',lambda m:bytes([int(m[1],8)]),token)
            points.add(os.fsdecode(token))
        return points


def visit_tree(path, runtime, archive=None):
    root = open_directory(path)
    marks = hashlib.sha256()
    counts = {'entries':0,'files':0,'bytes':0}
    mounts=mount_points()
    root_dev=os.fstat(root).st_dev
    def mark(rel, st):
        marks.update(rel.encode('utf-8')+b'\0'+str(identity(st)).encode('ascii')+b'\n')

    def visit(fd, rel, depth):
        if depth>64:
            raise SourceError(34)
        opened=os.fstat(fd)
        mark(rel,opened)
        names=[]
        with os.scandir(fd) as listing:
            for item in listing:
                counts['entries']+=1
                if counts['entries']>MAX_ENTRIES:
                    raise SourceError(34)
                entry_name(item.name,rel)
                check_web_member(runtime,rel,item.name)
                names.append(item.name)
        for name in sorted(names):
            child=rel+name
            if path+'/'+child in mounts:
                raise SourceError(32)
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if st.st_dev!=root_dev or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                raise SourceError(32)
            info=tarfile.TarInfo(child)
            info.mtime=st.st_mtime_ns//1_000_000_000
            if stat.S_ISDIR(st.st_mode):
                sub=os.open(name,DIR_FLAGS,dir_fd=fd)
                try:
                    if identity(os.fstat(sub))!=identity(st):
                        raise SourceError(32)
                    if archive is not None:
                        info.type=tarfile.DIRTYPE
                        info.mode=0o755
                        archive.addfile(info)
                    visit(sub, child+'/', depth+1)
                finally:
                    os.close(sub)
            else:
                if st.st_nlink!=1 or st.st_size>MAX_BYTES-counts['bytes']:
                    raise SourceError(32)
                mark(child,st)
                counts['files']+=1
                counts['bytes']+=st.st_size
                if archive is not None:
                    handle=os.open(name, FILE_FLAGS | getattr(os,'O_NOATIME',0),dir_fd=fd)
                    with os.fdopen(handle,'rb') as fp:
                        if identity(os.fstat(handle))!=identity(st):
                            raise SourceError(32)
                        # Catch conventional private keys even under an arbitrary
                        # filename before any part of this file goes on the wire.
                        if re.match(rb'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----',fp.read(128).lstrip()):
                            raise SourceError(37)
                        fp.seek(0)
                        info.size=st.st_size
                        info.mode=0o755 if st.st_mode & 0o111 else 0o644
                        archive.addfile(info,fp)
                        if identity(os.fstat(handle))!=identity(st):
                            raise SourceError(32)
        if identity(os.fstat(fd))!=identity(opened):
            raise SourceError(32)
    try:
        visit(root,'',0)
    finally:
        os.close(root)
    return marks.digest(),counts


def stream_files(site):
    sink=Payload(MAX_BYTES)
    with tarfile.open(mode='w|',fileobj=sink,format=tarfile.PAX_FORMAT) as archive:
        marks,counts=visit_tree(site['path'],site['runtime'],archive)
    if not counts['files']:
        raise SourceError(32)
    metadata({'sha256':sink.finish(),'file_count':counts['files'],'file_bytes':counts['bytes']})
    return sink.size,marks
