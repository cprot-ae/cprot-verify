# cprot-verify

Lightweight C++17 inspector and Before/After comparison tool for Windows `EXE` and `DLL` binaries (`PE32` / `PE32+` / `.NET`).

Inspect a single binary before protection, or compare an **original** `.exe`/`.dll` against a **protected** build to see exact changes in sections, entry point, Shannon entropy, exposed strings, and PDB debug hints.

## Build

```bash
clang++ -std=c++17 -O2 main.cpp -o cprot-verify
```

## Usage

### Inspect a single `.exe` or `.dll`

```bash
./cprot-verify app.exe
./cprot-verify module.dll
```

### Compare Original vs Protected

```bash
./cprot-verify original.dll protected.dll
./cprot-verify original.exe protected.exe
```

## License

[MIT License](LICENSE)
