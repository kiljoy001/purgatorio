# Native 64-bit Purgatorio on amd64

This tree runs Dis with pointer-sized words; it is not the Ref32 layer.
`WORD`/`UWORD` are `intptr`/`uintptr`, `IBY2WD` is `sizeof(void *)`, and
the 32-bit `W` operations keep their sign-extended invariant through
`CW()`.  The pool quantum is 63 bytes for the 64-bit header, the same
choice Inferno64 and InferNode make.

## Build the host tools and emu

```sh
export PATH=$PWD/Linux/amd64/bin:$PATH
(cd limbo && mk && mk install)
(cd libinterp && mk && mk install)
(cd emu && mk && mk install)
```

`mkconfig` must select `OBJTYPE=amd64`.  BearSSL is rebuilt with
`EMUCFLAGS='-O2 -fno-strict-aliasing -DBR_64=0'` on this host.

## Rebuild the Dis corpus

Every `.dis` must come from the 64-bit `limbo`; a 32-bit module will load
but its word-sized types and doubles are wrong.

```sh
(cd appl && mk && mk install)
```

`mk` builds each module next to its `.b` source.  `mk install` copies it
into `$ROOT/dis`, `$ROOT/dis/lib` and the application subdirectories.
The `.dis` files are ignored by git, so a fresh checkout has no install
directories; create the ones named by `DISBIN` in the `mkfile`s first.

The build covers `appl/lib` (the module library) and all of `appl/cmd`,
plus acme, charon, collab, grid, math, mpeg, spree, svc, tiny and wm.

## Verify

```sh
./emu/Linux/o.emu -c0 -r$PWD /dis/echo.dis hello
./emu/Linux/o.emu -c0 -r$PWD /dis/sh.dis -c 'echo hi'
./emu/Linux/o.emu -c0 -r$PWD /dis/date.dis
```

The shell and its imported modules must be the rebuilt copies in `dis/`.

## The #~ host ring

`#~` is driven by the shared 9ring submodule, not a private copy:

- `os/pc/9ring.c` compiles the canonical ring and `P9Conn` into the
  kernel;
- `os/pc/hostring.h` installs Purgatorio's types and `coherence()` fence;
- `devhostring.c` exposes `#~/host` and, when the host offers it,
  `#~/ns` as byte streams over `P9Conn`.

The slot table keeps one slot per request, refuses a duplicate in-flight
tag, reserves the last slot for `Tflush`, and accepts completions in any
order.  The host half and the asynchronous ns relay live in 9ring as
`P9Host` and `P9Ns`.

The native kernel itself is still configured as `os/pc` 386; bringing the
64-bit kernel up under 9vm and the ARM64 host/JIT are separate steps.
