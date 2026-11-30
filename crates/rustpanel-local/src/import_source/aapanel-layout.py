AA_DB = '/www/server/panel/data/default.db'

# aaPanel Free 8.0.8 ships split-schema definitions alongside the legacy driver
# used by its live getData API. Recognize that verified reader, without running
# vendor Python as root or treating a missing split database as an empty panel.
# Digests are from the installed Free 8.0.8 distribution whose v2 API returned
# the same website and database recorded in default.db.
AA_LEGACY_READERS = {
    'class_v2/data_v2.py': 'cd381b0c55bf88865c9e59cf4d7dc467cf4f387756d42841f10032426d4e2203',
    'class/public/common.py': 'fc05752d787a004c1ca6116f64b2bce44cc51148556fb12037c3ba07ded98e22',
    'class/db.py': '332eb4cb6c414f5194fff2d7fffc01cde3a72863af9ea585ae8982269348f7ad',
}


def aa_legacy_reader(panel):
    for source, expected in AA_LEGACY_READERS.items():
        directory, name = os.path.split(os.path.join(panel, source))
        try:
            fd = open_directory(directory)
            try:
                content = small_file(fd, name)
            finally:
                os.close(fd)
        except (OSError, SourceError):
            return False
        if content is None or hashlib.sha256(content).hexdigest() != expected:
            return False
    return True


def aa_files():
    data = os.path.dirname(AA_DB)
    panel = os.path.dirname(data)
    split = [os.path.join(data, 'db', name) for name in ('site.db', 'database.db', 'panel.db')]
    routing = os.path.join(panel, 'config', 'databases.json')
    assigned = False
    if os.path.isfile(routing):
        with open(routing, 'rb') as f:
            raw = f.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise SourceError(34)
        tables = json.loads(raw)
        assigned = 'sites' in tables.get('site.db', {}) and 'databases' in tables.get('database.db', {})

    if any(os.path.lexists(path) for path in split[:2]):
        if (not all(os.path.isfile(path) and not os.path.islink(path) for path in split[:2])
                or (not assigned and os.path.isfile(AA_DB))):
            raise SourceError(31)
        return split
    if os.path.lexists(split[2]):
        raise SourceError(31)
    if assigned and (os.path.islink(AA_DB) or not os.path.isfile(AA_DB) or not aa_legacy_reader(panel)):
        raise SourceError(31)
    return AA_DB, AA_DB, AA_DB
