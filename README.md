# gomma

A command-line uploader for [Gömma](https://gm.hehexd.fi/).

Build with `make` on a POSIX system with a C compiler and `curl` installed.

```sh
./gomma "my file.txt"
./gomma "my file.txt" custom-name
```

Omit the name or pass an empty string to let Gömma generate one.
The uploaded file's URL goes to stdout. Errors go to stderr.
