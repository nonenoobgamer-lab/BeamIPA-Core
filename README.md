<div align="center">

# BeamIPA Open Core

**MIT-licensed core signing pipeline, clean-room ADI proxy/ELF64 loader, and CLI powering [BeamIPA](https://beamipa.app).**

<p>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-38bdf8?style=for-the-badge&labelColor=0b1220" alt="MIT License" />
  </a>
  <a href="https://github.com/nonenoobgamer-lab/BeamIPA">
    <img src="https://img.shields.io/badge/Main%20App%20Repo-BeamIPA-818cf8?style=for-the-badge&logo=github&labelColor=0b1220" alt="Main BeamIPA Repo" />
  </a>
  <a href="https://beamipa.app/security#open-core">
    <img src="https://img.shields.io/badge/Site-beamipa.app-34d399?style=for-the-badge&labelColor=0b1220" alt="BeamIPA Website" />
  </a>
</p>

**[Download Desktop Apps (macOS & Windows)](https://github.com/nonenoobgamer-lab/BeamIPA/releases/latest)** · **[Main Repository](https://github.com/nonenoobgamer-lab/BeamIPA)** · **[BeamIPA Website](https://beamipa.app)** · **[Security & Notices](https://beamipa.app/security#open-core)**

</div>

---

## Included Open-Core Packages (`MIT License`)

- **`Packages/beamipa-adi`** — Clean-room Rust `ADIProxy` trait, in-process ARM64/x86_64 ELF64 loader, and minimal POSIX/Bionic ABI bridge for Apple `libstoreservicescore.so` / `libCoreADI.so` on macOS & Windows (replaces vendored `omnisette` / `android-loader`). Dual-licensed `MIT OR Apache-2.0`.
- **`Packages/BeamIPACore`** — Cross-platform Swift signing pipeline, IPA extension stripper (`PlugIns`/`Watch`), Bundle ID rewriter, GrandSlam SRP-6a authentication, Apple TV/iOS pairing, canonical `BeamIPAErrorCatalog`, GitHub `.ipa` fetcher, and `beamipa-cli`. Dual-licensed `MIT OR Apache-2.0`.
- **`Scripts/build-deps.sh`** — Reproducible build script for native libraries (`OpenSSL 3.4.0`, `zsign`, `idevice-ffi`).

---

## Companion Proprietary Releases

Looking for the prebuilt **macOS Universal (`.dmg`)** or **Windows x64 (`.exe` / `.zip`)** desktop applications (UI, built-in `AnisetteV4` runtime, Pro `GitHubIPABuilder`, `ProIPACustomizer`, IPA Store, App Stacks, and Web Queue)?

- **Main Distribution Repository:** [nonenoobgamer-lab/BeamIPA](https://github.com/nonenoobgamer-lab/BeamIPA) (Proprietary license)
- **Official Website & Installers:** [beamipa.app](https://beamipa.app)
- **Terms of Service:** [beamipa.app/terms](https://beamipa.app/terms)

---

## Building & Testing

### Rust Clean-Room ADI (`Packages/beamipa-adi`)
```bash
cargo test --manifest-path Packages/beamipa-adi/Cargo.toml
```

### Swift Core & CLI (`Packages/BeamIPACore`)
```bash
./Scripts/build-deps.sh
swift test --package-path Packages/BeamIPACore
```

---

## Licensing & Third-Party Notices

This repository is licensed under the **[MIT License](LICENSE)** (with `beamipa-adi` and `BeamIPACore` dual-licensed `MIT OR Apache-2.0`). Bundled third-party dependencies (`zsign` MIT, `idevice` MIT, `OpenSSL 3.4.0` Apache-2.0) are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
