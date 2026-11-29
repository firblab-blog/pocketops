# Fonts

JetBrains Mono **2.304** (`Version 2.304; ttfautohint (v1.8.4.7-5d5b)` in
the name table), Regular, SemiBold and Bold, from
<https://github.com/JetBrains/JetBrainsMono>. Licensed under the SIL Open
Font License 1.1: [OFL.txt](OFL.txt), which ships in the `.deb` as
`/usr/share/doc/pocketops/fonts/OFL.txt`.

pocketops never loads these files at runtime: `tools/assetgen` rasterizes
them into `crates/pocketops-fb/src/assets/generated.rs` (run
`cargo run -p assetgen`; CI checks the output is current with
`cargo run -p assetgen -- --check`).

SHA-256:

    5590990c82e097397517f275f430af4546e1c45cff408bde4255dad142479dcb  JetBrainsMono-Bold.ttf
    a0bf60ef0f83c5ed4d7a75d45838548b1f6873372dfac88f71804491898d138f  JetBrainsMono-Regular.ttf
    1b3bfa1ed5665a4ce3f9feb68d2d4e40e70bf8b4b7d9a3edd418f321b4e166a0  JetBrainsMono-SemiBold.ttf
