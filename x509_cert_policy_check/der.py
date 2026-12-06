from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple


class ParseError(ValueError):
    pass


class DerViolation(ValueError):
    def __init__(self, code: str, field: str, message: str):
        super().__init__(message)
        self.code, self.field, self.message = code, field, message


@dataclass
class Node:
    tag: int
    content: bytes
    raw: bytes
    children: List[Node]


def violation(code: str, field: str, message: str) -> None:
    raise DerViolation(code, field, message)


def parse(data: bytes, offset: int = 0, field: str = 'der', depth: int = 0) -> Tuple[Node, int]:
    if depth > 64:
        raise ParseError('DER nesting limit exceeded')
    start = offset
    if offset >= len(data):
        raise ParseError('truncated DER tag')
    tag = data[offset]
    offset += 1
    number = tag & 31
    if number == 31:
        if offset >= len(data):
            raise ParseError('truncated DER tag')
        number = 0
        first = True
        while True:
            if offset >= len(data):
                raise ParseError('truncated DER tag')
            b = data[offset]
            offset += 1
            if first and b == 0x80:
                violation('der_invalid_tag_form', field, 'non-minimal high tag number')
            first = False
            number = (number << 7) | (b & 127)
            if not b & 128:
                break
        if number < 31:
            violation('der_invalid_tag_form', field, 'non-minimal high tag number')
    if tag & 0xc0 == 0:
        if (number in (1, 2, 3, 4, 5, 6, 7, 9, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30) and tag & 32) or (number in (16, 17) and not tag & 32):
            violation('der_invalid_tag_form', field, 'invalid universal tag form')
    if offset >= len(data):
        raise ParseError('truncated DER length')
    length = data[offset]
    offset += 1
    if tag & 0xc0 == 0 and number == 0:
        violation('der_invalid_tag_form', field, 'end-of-contents is forbidden in DER')
    if length == 128:
        violation('der_indefinite_length', field, 'indefinite length is forbidden')
    if length & 128:
        count = length & 127
        if count > 4:
            violation('der_non_minimal_length', field, 'invalid length encoding')
        if offset + count > len(data):
            raise ParseError('truncated DER length')
        encoded = data[offset:offset + count]
        offset += count
        length = int.from_bytes(encoded, 'big')
        if encoded[0] == 0 or length < 128:
            violation('der_non_minimal_length', field, 'non-minimal length encoding')
    if offset + length > len(data):
        raise ParseError('truncated DER content')
    content = data[offset:offset + length]
    end = offset + length
    if tag == 2 and (not content or (len(content) > 1 and ((content[0] == 0 and content[1] < 128) or (content[0] == 255 and content[1] >= 128)))):
        violation('der_non_minimal_integer', field, 'non-minimal INTEGER')
    if tag == 3:
        validate_bitstring(content, field)
    if tag == 1 and (len(content) != 1 or content[0] not in (0, 255)):
        violation('der_non_canonical_boolean', field, 'non-canonical BOOLEAN')
    if tag == 5 and content:
        violation('der_invalid_null', field, 'invalid NULL')
    if tag == 6:
        decode_oid(content, field)
    children = []
    if tag & 32:
        pos = 0
        while pos < len(content):
            child, pos = parse(content, pos, field, depth + 1)
            children.append(child)
    if tag == 0x31:
        validate_set_order(children, field)
    return Node(tag, content, data[start:end], children), end


def validate_set_order(children: List[Node], field: str) -> None:
    if any(a.raw > b.raw for a, b in zip(children, children[1:])):
        violation('der_set_order', field, 'non-canonical SET ordering')


def validate_bitstring(content: bytes, field: str) -> None:
    if not content or content[0] > 7 or (len(content) == 1 and content[0]):
        violation('der_bitstring_invalid_unused_bits', field, 'invalid BIT STRING unused bits')
    if len(content) > 1 and content[0] and content[-1] & ((1 << content[0]) - 1):
        violation('der_bitstring_nonzero_padding', field, 'nonzero BIT STRING padding')


def decode_oid(data: bytes, field: str = 'oid') -> str:
    if not data or data[-1] & 128:
        violation('der_invalid_oid', field, 'invalid OBJECT IDENTIFIER')
    values = []
    value = 0
    first = True
    for b in data:
        if first and b == 128:
            violation('der_invalid_oid', field, 'non-minimal OBJECT IDENTIFIER')
        value = (value << 7) | (b & 127)
        first = False
        if not b & 128:
            values.append(value)
            value = 0
            first = True
    first_value = values.pop(0)
    head = min(first_value // 40, 2)
    return '.'.join(str(x) for x in [head, first_value - head * 40] + values)


def parse_der_exact(data: bytes, field: str = 'der') -> Node:
    node, end = parse(data, 0, field)
    if end != len(data):
        violation('der_trailing_bytes', field, 'trailing DER bytes')
    return node
