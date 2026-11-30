# Embedded read-only source adapter. Sent over SSH stdin, never installed on the source.
import configparser
import hashlib
import io
import json
import os
import re
import sqlite3
import stat
import struct
import subprocess
import sys
import tarfile

MAX_BYTES = 8 * 1024 ** 3
MAX_ENTRIES = 100_000
MAX_SITES = 1000
MAX_TABLES = 4096
DOMAIN_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
DB_ID = re.compile(r'[A-Za-z0-9_]{1,64}\Z')
SYSTEM_DBS = {'mysql', 'sys', 'performance_schema', 'information_schema', 'cyberpanel'}
DIR_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class SourceError(Exception):
    def __init__(self, code):
        self.code = code


def domain_name(name):
    return isinstance(name, str) and len(name) <= 253 and '.' in name and all(
        DOMAIN_LABEL.fullmatch(label) for label in name.split('.'))


def db_name(name):
    return isinstance(name, str) and bool(DB_ID.fullmatch(name)) and name.lower() not in SYSTEM_DBS


def open_directory(path):
    if not path.startswith('/') or os.path.normpath(path) != path:
        raise SourceError(32)
    fd = os.open('/', DIR_FLAGS)
    try:
        for part in path.strip('/').split('/'):
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def small_file(fd, name, maximum=512*1024):
    try:
        f = os.open(name, FILE_FLAGS, dir_fd=fd)
    except FileNotFoundError:
        return None
    with os.fdopen(f, 'rb') as fp:
        st = os.fstat(fp.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > maximum:
            raise SourceError(32)
        data = fp.read(maximum+1)
        if len(data) > maximum:
            raise SourceError(32)
        return data


def has_file(fd, name):
    try:
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode):
            raise SourceError(32)
        return True
    except FileNotFoundError:
        return False


def wp_config(raw):
    # Accept one standalone literal definition per supported setting. Nothing
    # from the website is included/evaluated as Python, PHP, a shell or SQL.
    config = {}
    if raw is None:
        return config
    data = raw.decode('utf-8')
    for field in ('DB_NAME', 'DB_USER', 'DB_PASSWORD', 'DB_HOST'):
        name = r"""['"]""" + field + r"""['"]"""
        prefix = r'(?im)^[ \t]*define\s*\(\s*' + name + r'\s*,\s*'
        literal = r"""(?:'((?:\\.|[^'\\\r\n])*)'|"((?:\\.|[^"\\$\r\n])*)")"""
        matches = re.findall(prefix + literal + r'\s*\)\s*;', data)
        if len(matches) != 1 or len(re.findall(prefix, data)) != 1:
            raise SourceError(35)
        sq, dq = matches[0]
        if dq and '\\' in dq:
            raise SourceError(35)
        value = re.sub(r"\\(['\\])", r'\1', sq) if sq else dq
        if any(ord(c) < 32 for c in value) or len(value) > 4096:
            raise SourceError(35)
        config[field] = value
    if not db_name(config['DB_NAME']) or (config['DB_HOST'] not in
            ('localhost', '127.0.0.1', 'localhost:3306', '127.0.0.1:3306')):
        raise SourceError(35)
    return config


def metadata(value):
    data = json.dumps(value, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    if len(data) > 1024*1024:
        raise SourceError(34)
    sys.stdout.buffer.write(struct.pack('!I', len(data)))
    sys.stdout.buffer.write(data)


class Payload:
    def __init__(self, limit):
        self.limit = limit
        self.size = 0
        self.digest = hashlib.sha256()

    def write(self, data):
        if self.size + len(data) > self.limit:
            raise SourceError(34)
        self.digest.update(data)
        self.size += len(data)
        for start in range(0, len(data), 65536):
            part = memoryview(data)[start:start+65536]
            sys.stdout.buffer.write(struct.pack('!I', len(part)))
            sys.stdout.buffer.write(part)
        return len(data)

    def finish(self):
        sys.stdout.buffer.write(b'\0\0\0\0')
        return self.digest.hexdigest()
