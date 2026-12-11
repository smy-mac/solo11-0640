import argparse
from contextlib import nullcontext
import json
import os
import stat
import sys

from . import CodecError, edit, publish, transfer
from .codec import require


def open_input(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), 'source-type')
        return os.fdopen(fd, 'rb', buffering=0)
    except BaseException:
        os.close(fd)
        raise


def load_manifest(path):
    stream = sys.stdin.buffer if path == '-' else open(path, 'rb')
    with stream:
        data = stream.read()
    try:
        document = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise CodecError('edit-manifest') from error
    if isinstance(document, dict) and 'requests' in document and len(document) == 1:
        document = document['requests']
    if not isinstance(document, list):
        raise CodecError('edit-manifest')
    requests = []
    for item in document:
        if not isinstance(item, dict) or set(item) != {'joint', 'start', 'end', 'offset'}:
            raise CodecError('edit-manifest')
        values = [item['joint'], item['start'], item['end'], item['offset']]
        if any(type(value) is bool or not isinstance(value, int) for value in values):
            raise CodecError('edit-manifest')
        requests.append(tuple(values))
    return requests


def main(argv=None):
    cli = argparse.ArgumentParser()
    commands = cli.add_subparsers(dest='mode', required=True)
    for name in ('encode', 'decode', 'verify', 'extract', 'edit'):
        command = commands.add_parser(name)
        command.add_argument('input')
        if name != 'verify':
            command.add_argument('-o', required=True)
        if name == 'extract':
            for arg in ('joint', 'start', 'end'):
                command.add_argument('--' + arg, type=int, required=True)
        if name == 'edit':
            command.add_argument('--manifest', required=True)
    args = cli.parse_args(argv)
    try:
        if args.input == '-':
            require(args.mode not in ('extract', 'edit'), 'source-type')
            source = nullcontext(sys.stdin.buffer.raw)
        else:
            source = open_input(args.input)
        with source as stream:
            if args.mode == 'verify':
                result = transfer('decode', stream)
            elif args.mode == 'extract':
                result = publish('extract', stream, args.o, joint=args.joint,
                                 start=args.start, end=args.end)
            elif args.mode == 'edit':
                requests = load_manifest(args.manifest)
                result = publish('edit', stream, args.o, requests=requests)
            else:
                result = publish(args.mode, stream, args.o)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, CodecError, ValueError) as error:
        print(str(error) if isinstance(error, CodecError) else f'io: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
