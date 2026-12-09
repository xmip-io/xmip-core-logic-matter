//! An element written as Matter TLV, with codec's writer: the control byte,
//! the tag, then the value, each number in the narrowest width that holds
//! it.

use codec::writer::ByteWriter;

use super::{END_OF_CONTAINER, Element, Tag, Value};

/// `element`'s bytes onto `out`.
pub(super) fn write(element: &Element, out: &mut Vec<u8>) {
    let control_at = out.len();
    out.push(0);
    let tag_control = write_tag(element.tag, out);
    let element_type = match &element.value {
        Value::Signed(n) => write_signed(*n, out),
        Value::Unsigned(n) => write_unsigned(*n, out),
        Value::Bool(false) => 0x08,
        Value::Bool(true) => 0x09,
        Value::Float(f) => {
            out.f32_le(*f);
            0x0A
        }
        Value::Double(f) => {
            out.f64_le(*f);
            0x0B
        }
        // The length's width is the element type's low two bits.
        Value::Utf8(text) => 0x0C | write_length(text.as_bytes(), out),
        Value::Octets(bytes) => 0x10 | write_length(bytes, out),
        Value::Null => 0x14,
        Value::Structure(members) => write_container(members, out, 0x15),
        Value::Array(members) => write_container(members, out, 0x16),
        Value::List(members) => write_container(members, out, 0x17),
    };
    // The control byte pushed above, now that its type is known.
    if let Some(control) = out.get_mut(control_at) {
        *control = tag_control | element_type;
    }
}

/// The tag's bytes onto `out`; returns the control byte's high three bits.
fn write_tag(tag: Tag, out: &mut Vec<u8>) -> u8 {
    match tag {
        Tag::Anonymous => 0x00,
        Tag::Context(n) => {
            out.push(n);
            0x20
        }
        Tag::Common(n) => write_tag_number(0x40, n, out),
        Tag::Implicit(n) => write_tag_number(0x80, n, out),
        Tag::FullyQualified {
            vendor,
            profile,
            number,
        } => {
            out.u16_le(vendor);
            out.u16_le(profile);
            write_tag_number(0xC0, number, out)
        }
    }
}

/// A tag number in two bytes where it fits, else four: the tag control.
fn write_tag_number(short_control: u8, number: u32, out: &mut Vec<u8>) -> u8 {
    if let Ok(short) = u16::try_from(number) {
        out.u16_le(short);
        return short_control;
    }
    out.u32_le(number);
    short_control | 0x20
}

/// The narrowest of one, two, four or eight little-endian bytes that holds
/// `n`; returns the element type.
fn write_signed(n: i64, out: &mut Vec<u8>) -> u8 {
    if let Ok(n) = i8::try_from(n) {
        out.extend_from_slice(&n.to_le_bytes());
        0x00
    } else if let Ok(n) = i16::try_from(n) {
        out.extend_from_slice(&n.to_le_bytes());
        0x01
    } else if let Ok(n) = i32::try_from(n) {
        out.extend_from_slice(&n.to_le_bytes());
        0x02
    } else {
        out.extend_from_slice(&n.to_le_bytes());
        0x03
    }
}

fn write_unsigned(n: u64, out: &mut Vec<u8>) -> u8 {
    if let Ok(n) = u8::try_from(n) {
        out.push(n);
        0x04
    } else if let Ok(n) = u16::try_from(n) {
        out.u16_le(n);
        0x05
    } else if let Ok(n) = u32::try_from(n) {
        out.u32_le(n);
        0x06
    } else {
        out.u64_le(n);
        0x07
    }
}

/// The length prefix and the bytes; returns the width's offset into the
/// element type, 0 to 3.
fn write_length(bytes: &[u8], out: &mut Vec<u8>) -> u8 {
    let length = bytes.len();
    let width = if let Ok(v) = u8::try_from(length) {
        out.push(v);
        0
    } else if let Ok(v) = u16::try_from(length) {
        out.u16_le(v);
        1
    } else if let Ok(v) = u32::try_from(length) {
        out.u32_le(v);
        2
    } else {
        // A usize is at most 64 bits wide: the eight bytes hold any length.
        out.u64_le(length as u64);
        3
    };
    out.extend_from_slice(bytes);
    width
}

fn write_container(members: &[Element], out: &mut Vec<u8>, element_type: u8) -> u8 {
    for member in members {
        write(member, out);
    }
    out.push(END_OF_CONTAINER);
    element_type
}
