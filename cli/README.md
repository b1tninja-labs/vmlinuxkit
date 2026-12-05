# vmlinuxkit-cli

A `file`-style command for Linux kernel images. It prints one JSON object per input file.

    vmlinuxkit [--json|--text] vmlinuz-6.6 Image vmlinux

    {"file":"vmlinuz-6.6","kind":"x86-boot","arch":"x86","bits":64,"endian":"little", ...}

It reads files (up to 256 MiB each) and does nothing else: it never decompresses, boots or executes anything.
Exit status: 0 when every file was identified, 1 when some file is not a known kernel image, 2 when a file could not be read.
See the library crate's `ROADMAP.md` for what is and is not recognised yet.
