# file-triage-tool

A small static triage script for a single file. It never executes the file; it only reads its bytes.

## What it reports

- File name, size, MD5 / SHA-1 / SHA-256
- File type from magic bytes (PE, PDF, PNG, ZIP/OOXML, OLE, JPEG, ELF, RAR, GZIP, ...)
- Extension vs. detected type mismatch (e.g. an EXE renamed to `.pdf`; executable content with an unknown extension is always flagged)
- Shannon entropy and a Low / Medium / High classification (High often means packed or encrypted)
- Printable strings matching suspicious keywords (`powershell`, `-EncodedCommand`, `certutil`, `VirtualAlloc`, `CreateRemoteThread`, Run keys, ...)
- URLs and IP addresses found in the strings, listed separately
- **PE analysis** (Windows executables, via `pefile`):
  - Architecture, EXE/DLL, entry point and the section that contains it
  - Compile timestamp (shown as unreliable: it is often faked or replaced by a build hash)
  - Per-section entropy, raw/virtual size and W/X flags
  - Packing indicators: high entropy outside `.rsrc`, writable + executable sections, sections empty on disk but allocated in memory, known packer section names (UPX, ASPack, MPRESS, ...), entry point outside `.text`

## Usage

Requires Python 3.10+ and `pefile`:

```bash
pip install -r requirements.txt
```

```bash
python spy.py <file> [-o report.json]
```

Example:

```bash
python spy.py sample.bin
```

A short summary is printed and the full report is written to `triage_report.json` (or the `-o` path).

## Tests

```bash
pip install pytest
python -m pytest
```

## Sample

`sample.bin` is a harmless training file: a few printable strings padded with random bytes. It is not malware.
