"""Offline proof of sandbox HOME, workspace persistence and isolation."""

if __name__ == '__main__':
    import sys
    from pathlib import Path

    here = Path(__file__).resolve().parent
    sys.path[:0] = [str(here), str(here.parent / 'src')]
    from sandbox_proof import main

    raise SystemExit(main())
