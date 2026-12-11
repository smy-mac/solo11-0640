"""Lossless skeletal keyframe exchange."""
from .codec import CodecError, DEFAULT, Session, extract, transfer
from .publish import publish
from .diff import (DIFF_LIMIT, DIFF_MAGIC, DIFF_VERSION, DIRECTIONS, UNDO,
                   UPDATE, DiffArtifact, apply_diff, apply_diff_to_skr,
                   build_diff, inspect_report, make_diff, normalize_direction,
                   parse_diff, read_all_chunked, serialize_artifact)

# Descriptive aliases for Python callers.
generate_diff = make_diff
create_diff = make_diff
apply_skd = apply_diff

__all__ = [
    'CodecError', 'DEFAULT', 'Session', 'extract', 'transfer', 'publish',
    # SKD1 differential artifacts
    'DIFF_LIMIT', 'DIFF_MAGIC', 'DIFF_VERSION', 'DIRECTIONS', 'UNDO', 'UPDATE',
    'DiffArtifact', 'apply_diff', 'apply_diff_to_skr', 'build_diff',
    'inspect_report', 'make_diff', 'normalize_direction', 'parse_diff',
    'read_all_chunked', 'serialize_artifact',
    'generate_diff', 'create_diff', 'apply_skd',
]
