# Binary Format Analysis (Phase 28)

- **PE**: sections with characteristics and per-section entropy,
  import DLLs/functions and export names via data directories
  and RVA mapping (bounded), Authenticode certificate-table
  presence, overlay size, timestamp anomalies, writable+
  executable sections, injection-API combinations.
- **ELF**: class/machine/type, program segments, PT_DYNAMIC
  parsing for DT_NEEDED/SONAME/RPATH/RUNPATH via DT_STRTAB,
  PT_GNU_STACK execute flag, section names via shstrtab.
- **Mach-O**: 32/64-bit and fat inventory, CPU type, load
  commands, linked dylibs, LC_CODE_SIGNATURE presence. Fat
  slices are inventoried, not parsed individually.
- **DEX**: header version, string/type/proto/field/method/class
  counts with section bounds validation.

Signature presence is reported as presence only; certificate
trust is not validated offline.
