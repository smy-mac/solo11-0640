import argparse
from contextlib import nullcontext
import json
import sys

from . import CodecError, publish, transfer
from .codec import require
from .diff import inspect_report, normalize_direction, read_all_chunked
from .publish import open_input, publish_apply, publish_diff


def build_parser():
    cli = argparse.ArgumentParser(prog='python3 -m skeletal_keyframe_tracks')
    commands = cli.add_subparsers(dest='mode', required=True)
    for name in ('encode', 'decode', 'verify', 'extract'):
        command = commands.add_parser(name)
        command.add_argument('input')
        if name != 'verify':
            command.add_argument('-o', required=True)
        if name == 'extract':
            for arg in ('joint', 'start', 'end'):
                command.add_argument('--' + arg, type=int, required=True)

    diff_command = commands.add_parser(
        'diff', aliases=('make-diff', 'create-diff', 'generate-diff', 'mkdiff', 'delta'),
        help='generate a reversible SKD1 diff from old and new SKT1 files')
    diff_command.add_argument('old')
    diff_command.add_argument('new')
    diff_command.add_argument('-o', '--output', required=True)

    apply_command = commands.add_parser(
        'apply-diff', aliases=('apply', 'diff-apply', 'apply-delta', 'apply_delta'),
        help='apply a SKD1 diff in update (old->new) or undo (new->old) direction')
    apply_command.add_argument('diff')
    apply_command.add_argument('base')
    direction = apply_command.add_mutually_exclusive_group()
    direction.add_argument('-d', '--direction', '--mode',
                           metavar='update|undo',
                           help='update (old->new) or undo (new->old)')
    apply_command.add_argument('direction_pos', nargs='?',
                               metavar='update|undo',
                               help='direction as a positional argument')
    apply_command.add_argument('-o', '--output', required=True)

    info_command = commands.add_parser(
        'diff-info', aliases=('inspect-diff', 'verify-diff', 'diff_inspect'),
        help='parse and integrity-check a SKD1 artifact without a base version')
    info_command.add_argument('diff')
    return cli


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.mode in ('diff', 'make-diff', 'create-diff', 'generate-diff',
                        'mkdiff', 'delta'):
            with open_input(args.old) as old_source, open_input(args.new) as new_source:
                result = publish_diff(old_source, new_source, args.output)
        elif args.mode in ('apply-diff', 'apply', 'diff-apply', 'apply-delta',
                           'apply_delta'):
            direction = normalize_direction(args.direction or args.direction_pos)
            with open_input(args.diff) as diff_source, open_input(args.base) as base_source:
                result = publish_apply(diff_source, base_source, direction, args.output)
        elif args.mode in ('diff-info', 'inspect-diff', 'verify-diff', 'diff_inspect'):
            with open_input(args.diff) as diff_source:
                result = inspect_report(read_all_chunked(diff_source))
        else:
            if args.input == '-':
                require(args.mode != 'extract', 'source-type')
                source = nullcontext(sys.stdin.buffer.raw)
            else:
                source = open_input(args.input)
            with source as stream:
                if args.mode == 'verify':
                    result = transfer('decode', stream)
                elif args.mode == 'extract':
                    result = publish('extract', stream, args.o, joint=args.joint,
                                     start=args.start, end=args.end)
                else:
                    result = publish(args.mode, stream, args.o)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, CodecError, ValueError) as error:
        print(str(error) if isinstance(error, CodecError) else f'io: {error}',
              file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
