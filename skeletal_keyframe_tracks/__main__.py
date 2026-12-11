import argparse
from contextlib import nullcontext
import json
import os
import stat
import sys

from . import CodecError, publish, transfer
from .codec import require


def open_input(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), 'source-type')
        return os.fdopen(fd, 'rb', buffering=0)
    except BaseException:
        os.close(fd)
        raise


def main(argv=None):
    cli = argparse.ArgumentParser()
    commands = cli.add_subparsers(dest='mode', required=True)
    for name in ('encode', 'decode', 'verify', 'extract', 'sample'):
        command = commands.add_parser(name)
        command.add_argument('input')
        if name != 'verify':
            command.add_argument('-o', required=True)
        if name == 'extract':
            for arg in ('joint', 'start', 'end'):
                command.add_argument('--' + arg, type=int, required=True)
        if name == 'sample':
            command.add_argument('--joint', type=int, action='append', required=True)
            command.add_argument('--tick', type=int, action='append', required=True)
    args = cli.parse_args(argv)
    try:
        if args.input == '-':
            require(args.mode not in ('extract', 'sample'), 'source-type')
            source = nullcontext(sys.stdin.buffer.raw)
        else:
            source = open_input(args.input)
        with source as stream:
            if args.mode == 'verify':
                result = transfer('decode', stream)
            elif args.mode == 'extract':
                result = publish('extract', stream, args.o, joint=args.joint,
                                 start=args.start, end=args.end)
            elif args.mode == 'sample':
                result = publish('sample', stream, args.o, joints=args.joint, ticks=args.tick)
            else:
                result = publish(args.mode, stream, args.o)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, CodecError, ValueError) as error:
        print(str(error) if isinstance(error, CodecError) else f'io: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
