The out-of-memory start-up hint now also says that files written to `/tmp`
count against the application's 512 MB memory limit (`/tmp` is a
memory-backed tmpfs).
