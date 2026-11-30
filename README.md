# rust-asn1

[![Dependency Status][deps-rs-image]][deps-rs-link]
[![Documentation][docs-rs-image]][docs-rs-link]

This is a Rust library for parsing and generating ASN.1 data (DER only).

## Installation

Add `asn1` to your `Cargo.toml`:

```console
$ cargo add asn1
```

Builds on Rust 1.83.0 and newer.

`rust-asn1` is compatible with `#![no_std]` environments:

```console
$ cargo add asn1 --no-default-features
```

## Changelog

### Unreleased

### [0.25.1]

#### Changes

- Derived trait implementations are now marked with `#[automatically_derived]`.
  ([#636](https://github.com/alex/rust-asn1/pull/636))

### [0.25.0]

#### :rotating_light: Breaking changes

- Parsing now enforces a maximum nesting depth, returning
  `ParseErrorKind::ExceededMaxDepth` for deeply nested input instead of
  exhausting the stack. As part of this, `SimpleAsn1Readable::parse_data`
  takes a new `depth: Depth` argument, which implementations that parse nested
  values must forward. ([#630](https://github.com/alex/rust-asn1/pull/630))

### [0.24.2]

#### Added

- Added `NumericString` for parsing and writing strings containing only ASCII
  digits and spaces. ([#632](https://github.com/alex/rust-asn1/pull/632))
- `IA5String` now implements `Hash`. ([#634](https://github.com/alex/rust-asn1/pull/634))

#### Changes

- Optimized DER encoding for primitive integers. ([#614](https://github.com/alex/rust-asn1/pull/614))

### [0.24.1]

#### Added

- Added `Tlv::tag_bytes()` which returns the DER-encoded bytes
  of the tag portion of a TLV. ([#608](https://github.com/alex/rust-asn1/pull/608))

#### Fixes

- Fixed encoding a `Set` with absent optional fields incorrectly
  returning `InvalidSetOrdering`. ([#607](https://github.com/alex/rust-asn1/pull/607))

### [0.24.0]

#### Added

- Added `Set`, `SetWriter`, and `SetElementWriter` types for parsing and
  writing ASN.1 `SET` values with DER ordering validation.
  ([#600](https://github.com/alex/rust-asn1/pull/600))
- Added an associated error type to the `Asn1Writable`, `SimpleAsn1Writable`
  and `Asn1DefinedByWritable` traits. Types implementing these traits can
  now return a custom error type during serialization, as long as the error
  type is convertible to `WriteError`. ([#597](https://github.com/alex/rust-asn1/pull/597))
- Added `BigInt::bit_length()` and `OwnedBigInt::bit_length()` which return
  the number of significant bits in the integer's magnitude (absolute value).
  ([#603](https://github.com/alex/rust-asn1/pull/603))
- Added `ObjectIdentifier::as_der()`. ([#598](https://github.com/alex/rust-asn1/pull/598))

#### Changes

- `SequenceWriter` is now generic over the error type, which defaults to
  `WriteError`. ([#601](https://github.com/alex/rust-asn1/pull/601))

#### Removed

- `Tag::write_to` has been removed from the public API.
  ([#604](https://github.com/alex/rust-asn1/pull/604))

### [0.23.1]

#### Added

- `Tag` now exposes a `write_to` method that writes the tag's encoded
  representation to a `WriteBuf`.

### [0.23.0]

#### Added

- `Writer` now exposes `write_explicit_element` and `write_implicit_element`
   methods that allow encoding EXPLICIT/IMPLICIT elements when the tag number
   is not known at compile time.

- `NonZero` numbers now implement `Asn1Writable`.

#### Changes

- Updated MSRV to 1.83.0.

### [0.22.0]

#### Added

- Added `Asn1Writable::encoded_length`, `SimpleAsn1Writable::data_length`, and
  `Asn1DefinedByWritable::encoded_length`. Implementing these functions reduces
  the number of re-allocations required when writing. `None` can be returned if
  it is not possible to provide an efficient implementation.

#### Changes

- Updated MSRV to 1.74.0.

### [0.21.3]

#### Added

- `BitString::new` is now `const fn`.

### [0.21.2]

#### Added

- `BigInt::new`, `BigUint::new`, and `DateTime::new` are now `const fn`.

### [0.21.1]

#### Added

- `Parser` now exposes a `peek_tag` method that returns the tag of the next
   element in the parse, without consuming that element.
   ([#532](https://github.com/alex/rust-asn1/pull/532))
- `Parser` now exposes `read_explicit_element` and `read_implicit_element`
   methods that allow parsing EXPLICIT/IMPLICIT elements when the tag number
   is not known at compile time.
- `PrintableString`, `Utf8String`, `BMPString`, and `UniversalString` now
  `#[derive(Hash)]`. ([#536](https://github.com/alex/rust-asn1/pull/536))

### [0.21.0]

#### Changes

- Updated MSRV to 1.65.0.

#### Fixes

- Fixed ["perfect derives"](https://smallcultfollowing.com/babysteps/blog/2022/04/12/implied-bounds-and-perfect-derive/)
  in conjunction with `#[derive(Asn1DefinedByRead)]` and
  `#[derive(Asn1DefinedByWrite)]`.
  ([#506](https://github.com/alex/rust-asn1/pull/506))

### [0.20.0]

#### :rotating_light: Breaking changes

- Removed `Writer::{write_explicit_element, write_optional_explicit_element, write_implicit_element, write_optional_implicit_element}`.
  These can all be better accomplished with the `asn1::Explicit` and
  `asn1::Implicit` types.

#### Fixes

- Fixed ["perfect derives"](https://smallcultfollowing.com/babysteps/blog/2022/04/12/implied-bounds-and-perfect-derive/)
  in conjunction with `#[implicit]` and `#[explicit]`.
  ([#502](https://github.com/alex/rust-asn1/pull/502))

### [0.19.0]

#### :rotating_light: Breaking changes

- `GeneralizedTime` has been renamed to `X509GeneralizedTime`. The type does
  not allow fractional seconds, however this restriction is not actually a DER
  rule, it is specific to X.509.
  ([#494](https://github.com/alex/rust-asn1/pull/494))

- `GeneralizedTime` is a new type that accepts fractional seconds
  replacing the old `GeneralizedTime`.
  ([#492](https://github.com/alex/rust-asn1/pull/492))

- `#[derive(asn1::Asn1Read)]` and `#[derive(asn1::Asn1Write)]` now implement
  ["perfect derives"](https://smallcultfollowing.com/babysteps/blog/2022/04/12/implied-bounds-and-perfect-derive/).
  ([#496](https://github.com/alex/rust-asn1/pull/496))

[deps-rs-image]: https://deps.rs/repo/github/alex/rust-asn1/status.svg
[deps-rs-link]: https://deps.rs/repo/github/alex/rust-asn1
[docs-rs-image]: https://docs.rs/asn1/badge.svg
[docs-rs-link]: https://docs.rs/asn1/
