#!/usr/bin/env python3
"""bfdb.py - persistent analysis database (.bfdb).

Names and comments survive across sessions the way an IDA .idb does. The
file is plain JSON so it diffs cleanly in git:

    {"format": "bfDIZAS-db/1",
     "names": {"20A": "draw_frame"},
     "comments": {"20C": "sprite row loop"}}
"""
import json
import os

FORMAT = 'bfDIZAS-db/1'


def default_path(rom_path):
    return os.path.splitext(rom_path)[0] + '.bfdb'


def load(db, path):
    if not path or not os.path.exists(path):
        return False
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return False
    if data.get('format') != FORMAT:
        return False
    for k, v in (data.get('names') or {}).items():
        try:
            db.names[int(k, 16)] = str(v)
        except ValueError:
            pass
    for k, v in (data.get('comments') or {}).items():
        try:
            db.comments[int(k, 16)] = str(v)
        except ValueError:
            pass
    return True


def save(db, path):
    data = {
        'format': FORMAT,
        'names': {'%03X' % k: v for k, v in sorted(db.names.items())},
        'comments': {'%03X' % k: v for k, v in sorted(db.comments.items())},
    }
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write('\n')
    os.replace(tmp, path)
    return data
