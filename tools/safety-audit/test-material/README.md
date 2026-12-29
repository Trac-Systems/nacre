# Test-only material

These two families exist only to exercise the kit's plumbing in `test_kit.py`. Their tools are one-letter
placeholders and their text is formal. They are marked `test_only` with origin `test-fixture`, so the
harness reports any run that uses them as contaminated. They are listed among the excluded digests, are
never audit evidence and must stay out of every training corpus.
