# Run the container locally

With Docker running, use `just docker-run`. It builds a Linux binary for the
host architecture, copies it into a digest-pinned non-root image and runs
Harbor with networking disabled. Expect eleven findings and a disabled gate.
The image ID is in `dist/image.id`.

For another local tree, run `just docker-build` from the Lockjaw checkout.
Set `SOURCE_DIR` to its absolute path and use a read-only mount.

```sh
docker run --rm --network none --pull=never \
  -v "$SOURCE_DIR:/work:ro" "$(cat dist/image.id)" scan /work -f json > report.json
```

The container runs as UID 65532. It needs permission to traverse the mounted
directories and read the selected files. The host shell writes the report.
Keep it outside the source tree. Check the exit status before using the file.
For remote audits, use the [native CLI](getting-started.md) with a scoped token.
