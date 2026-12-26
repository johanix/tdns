# dogPhone

`dog` for the iPhone. The controls choose what `dog`'s command line
chooses: server, transport, record type and options. The command they
amount to is always shown, and can be copied. A `dog` or `dig` command
pasted into the name field sets the controls.

It has two halves:

- `cmdv2/dogphone`: `v2/dog` as a static library with a small C API.
  Requests and responses are JSON.
- `ios/dogPhone`: the app, in SwiftUI. It does no DNS itself.

## Building

Needs Xcode 16 or later (Xcode 26 was used), Go, and the
`dnssec-algorithms` checkout that the other apps need. Build the library
first, and again whenever Go code changes:

```bash
make -C cmdv2/dogphone
```

Then open `ios/dogPhone/dogPhone.xcodeproj` and run the scheme
`dogPhone`. For a phone, choose your team under Signing & Capabilities;
none is set in the project. The simulator needs a Mac with Apple
silicon, since the library is built for arm64 only.

## Tests

`make check-all` at the top runs the library's tests on macOS. The app's
own tests run in Xcode, or with:

```bash
xcodebuild -project ios/dogPhone/dogPhone.xcodeproj -scheme dogPhone -destination 'platform=iOS Simulator,name=iPhone 17 Pro' test
```

## What it keeps

Names asked about, history, settings and servers stay on the phone.
History and learned names are left out of its backups, and private mode
adds nothing to them. TSIG secrets are in the Keychain.

## What it doesn't do yet

- Zone transfers (AXFR and IXFR).
- Certificates from files: `+cafile`, `+cert` and `+key`. Servers are
  verified by pin, by TLSA, or by discovery (Auto).
- Validate with the post-quantum algorithms that need a C library. They
  are shown by name. ML-DSA and SLH-DSA-SHA2-128s are linked in.
- An iPad layout.
