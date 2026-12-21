"""Native binary backups. Call only while the panel service is stopped.

Archives are specific to the native deployment. Backups include database
snapshots, the dotenv file, and data/core files; they do not include the panel
binary or system packages. Restore accepts only the same database identities
and credentials as the current configuration.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import posixpath
import shutil
import sqlite3
import stat
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

_TEMPLATE_LINK = '/opt/zagros/bin/_internal/app/templates'


def _fingerprint(urls, db_ops):
    values = db_ops._backends(urls)
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


def _safe_link(name, target):
    if target.startswith('/'):
        return name == 'data/app/templates' and target == _TEMPLATE_LINK
    result = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
    if result in ('data/backups', 'data/host-actions') or result.startswith(('data/backups/', 'data/host-actions/')):
        return False
    return result == 'data' or result.startswith('data/')


def _write_bytes(tar, name, data, mode=0o600):
    member = tarfile.TarInfo(name)
    member.mode = mode
    member.size = len(data)
    tar.addfile(member, io.BytesIO(data))


def _walk_data(root, db_ops, urls, include_logs):
    excluded = set()
    for b in db_ops._backends(urls):
        if b['kind'] == 'sqlite':
            for suffix in ('', '-wal', '-shm', '-journal'):
                excluded.add(os.path.abspath(b['path'] + suffix))
    for current, dirs, files in os.walk(root, followlinks=False):
        rel_dir = Path(current).relative_to(root)
        # host-actions contains live privileged requests and readiness flags;
        # replaying these from an archive could trigger a stale root action.
        dirs[:] = sorted(d for d in dirs if not (rel_dir == Path('.') and d in ('backups', 'host-actions'))
                         and (include_logs or d.lower() != 'logs'))
        for name in list(dirs) + sorted(files):
            path = Path(current) / name
            rel = rel_dir / name
            if os.path.abspath(path) in excluded:
                continue
            if not include_logs and (name.endswith('.log') or '.log.' in name):
                continue
            yield path, 'data/' + rel.as_posix()


def create_backup(archive, data_dir, env_file, urls, db_ops, include_logs=False):
    root, env_file, archive = Path(data_dir), Path(env_file), Path(archive)
    if not root.is_dir() or not env_file.is_file():
        raise ValueError('Panel data directory or configuration file is missing')
    archive.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if archive.parent.resolve() != (root / 'backups').resolve():
        raise ValueError('Backups must be written to the panel backups directory')
    if archive.exists():
        raise FileExistsError(archive)
    partial = archive.with_name(archive.name + '.partial')
    try:
        with tempfile.TemporaryDirectory(prefix='.zagros-backup-', dir=archive.parent) as temp:
            snapshot = Path(temp) / 'databases'
            db_ops.backup_databases(snapshot, urls)
            meta = {'format': 'zagros-native-backup-v1', 'db_fingerprint': _fingerprint(urls, db_ops),
                    'logs_included': bool(include_logs)}
            with open(partial, 'xb') as raw:
                os.chmod(partial, 0o600)
                with tarfile.open(fileobj=raw, mode='w:gz', dereference=False) as tar:
                    _write_bytes(tar, 'manifest.json', json.dumps(meta, sort_keys=True).encode())
                    _write_bytes(tar, 'config.env', env_file.read_bytes())
                    data_root = tarfile.TarInfo('data')
                    data_root.type = tarfile.DIRTYPE
                    data_root.mode = 0o700
                    tar.addfile(data_root)
                    for file in sorted(snapshot.iterdir()):
                        if not file.is_file() or file.is_symlink():
                            raise ValueError('Invalid database snapshot file')
                        info = tar.gettarinfo(str(file), arcname='databases/' + file.name)
                        with file.open('rb') as src: tar.addfile(info, src)
                    for path, name in _walk_data(root, db_ops, urls, include_logs):
                        st = path.lstat()
                        if stat.S_ISLNK(st.st_mode):
                            target = os.readlink(path)
                            if not _safe_link(name, target):
                                raise ValueError(f'Unsafe data symlink: {name}')
                        elif not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                            continue  # sockets, FIFOs and devices are transient
                        # Reset inode tracking: otherwise tarfile turns repeated
                        # hardlinks into link entries, which restore refuses.
                        tar.inodes.clear()
                        info = tar.gettarinfo(str(path), arcname=name)
                        if info.isfile():
                            with path.open('rb') as src: tar.addfile(info, src)
                        else: tar.addfile(info)
                raw.flush(); os.fsync(raw.fileno())
            # Verify extraction, metadata and SQLite integrity before declaring
            # success; a safety archive must not be merely a writable tarball.
            verify = Path(temp) / 'verify'
            verify.mkdir()
            _extract_verified(partial, verify, urls, db_ops)
        os.replace(partial, archive)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    return str(archive)


def _extract_verified(archive, staging, urls, db_ops):
    staging = Path(staging)
    names = set()
    links = []
    with tarfile.open(archive, 'r:gz') as tar:
        members = tar.getmembers()
        for m in members:
            p = PurePosixPath(m.name)
            if (p.is_absolute() or '..' in p.parts or not p.parts or m.name in names
                    or (p.parts[0] not in ('manifest.json', 'config.env', 'databases', 'data'))):
                raise ValueError('Unsafe or duplicate backup entry: ' + m.name)
            if p.parts[0] in ('manifest.json', 'config.env') and len(p.parts) != 1:
                raise ValueError('Invalid backup entry: ' + m.name)
            if p.parts[:2] in (('data', 'backups'), ('data', 'host-actions')):
                raise ValueError('Backup must not contain live maintenance directories')
            if m.islnk() or not (m.isfile() or m.isdir() or m.issym()):
                raise ValueError('Unsupported backup entry: ' + m.name)
            if m.issym() and (p.parts[0] != 'data' or not _safe_link(m.name, m.linkname)):
                raise ValueError('Unsafe backup link: ' + m.name)
            names.add(m.name)
            if m.issym(): links.append(m)
        symlinks = {m.name for m in links}
        for m in members:
            p = PurePosixPath(m.name)
            if any(str(parent) in symlinks for parent in p.parents):
                raise ValueError('Backup contains a file underneath a symlink: ' + m.name)
        for required in ('manifest.json', 'config.env', 'databases/databases.json'):
            if required not in names or not tar.getmember(required).isfile():
                raise ValueError('Backup missing ' + required)
        if 'data' not in names or not tar.getmember('data').isdir():
            raise ValueError('Backup missing panel data directory')
        for m in members:
            if m.issym(): continue
            path = staging.joinpath(*PurePosixPath(m.name).parts)
            if m.isdir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(m) as source, path.open('xb') as dest:
                    shutil.copyfileobj(source, dest)
                os.chmod(path, m.mode & 0o777)
        for m in links:
            path = staging.joinpath(*PurePosixPath(m.name).parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(m.linkname)
        data_root = (staging / 'data').resolve()
        for m in links:
            if m.name == 'data/app/templates' and m.linkname == _TEMPLATE_LINK:
                continue
            try:
                target = staging.joinpath(*PurePosixPath(m.name).parts).resolve()
                if (not target.is_relative_to(data_root)
                        or target.is_relative_to(data_root / 'backups')
                        or target.is_relative_to(data_root / 'host-actions')):
                    raise ValueError('Backup link resolves outside allowed panel data: ' + m.name)
            except (OSError, RuntimeError) as exc:
                raise ValueError('Invalid backup symlink: ' + m.name) from exc
    meta = json.loads((staging / 'manifest.json').read_text(encoding='utf-8'))
    if meta.get('format') != 'zagros-native-backup-v1':
        raise ValueError('Unsupported backup format')
    if meta.get('db_fingerprint') != _fingerprint(urls, db_ops):
        raise ValueError('Backup database settings differ from the current installation')
    db_entries = json.loads((staging / 'databases/databases.json').read_text(encoding='utf-8'))
    backends = db_ops._backends(urls)
    if not isinstance(db_entries, list) or [e['backend'] for e in db_entries] != [db_ops._public(b) for b in backends]:
        raise ValueError('Backup database manifest does not match this installation')
    for i, entry in enumerate(db_entries):
        if entry['snapshot'] != f'db-{i}.backup': raise ValueError('Invalid snapshot name')
        snapshot = staging / 'databases' / entry['snapshot']
        if entry['exists'] and not snapshot.is_file():
            raise ValueError('Missing database snapshot')
        if entry['exists'] and backends[i]['kind'] == 'sqlite':
            with sqlite3.connect(snapshot.as_uri() + '?mode=ro', uri=True) as con:
                if con.execute('PRAGMA quick_check').fetchone() != ('ok',):
                    raise ValueError('SQLite snapshot failed integrity validation')
    return meta


def validate_backup(archive, data_dir, urls, db_ops):
    backups = Path(data_dir) / 'backups'
    backups.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.zagros-validate-', dir=backups) as tmp:
        return _extract_verified(archive, tmp, urls, db_ops)


def restore_backup(archive, data_dir, env_file, urls, db_ops):
    root = Path(data_dir)
    backups = root / 'backups'
    backups.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.zagros-restore-', dir=backups) as tmp:
        staging = Path(tmp)
        _extract_verified(archive, staging, urls, db_ops)
        # Do not permit an archive with no data folder to wipe the installation.
        data = staging / 'data'
        if not data.is_dir(): raise ValueError('Backup contains no panel data')
        for path in root.iterdir():
            if path.name in ('backups', 'host-actions'): continue
            if path.is_dir() and not path.is_symlink(): shutil.rmtree(path)
            else: path.unlink()
        for path in data.iterdir():
            os.replace(path, root / path.name)
        db_ops.restore_databases(staging / 'databases', urls)
        temp_env = Path(env_file).with_name('.env.zagros-restore-tmp')
        shutil.copyfile(staging / 'config.env', temp_env)
        os.chmod(temp_env, 0o600)
        os.replace(temp_env, env_file)
