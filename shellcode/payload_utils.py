"""Shared helpers for shellcode payload builder modules."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass


def to_network_endpoint_bytes(ip_address, port):
    """Return IPv4 and big-endian port bytes for a sockaddr_in payload."""
    ip_bytes = ipaddress.IPv4Address(ip_address).packed

    port_int = int(port)
    if not 0 <= port_int <= 0xFFFF:
        raise ValueError("port must be in range 0-65535")

    port_bytes = port_int.to_bytes(2, "big")
    return ip_bytes, port_bytes


def format_bad_byte_list(values):
    """Format byte values as a comma-separated ``0xNN`` list."""
    return ", ".join(f"0x{value:02x}" for value in values)


@dataclass(frozen=True)
class NetworkEndpoint:
    """A ``sockaddr_in`` endpoint plus the bad bytes it collides with.

    ``family_bytes`` is little-endian, ``port_bytes`` is big-endian (network
    order) and ``ip_bytes`` is network order, matching the bytes written into
    ``struct sockaddr_in``.  ``bad_bytes`` holds the endpoint bytes, in write
    order (family, then port, then address), that are forbidden and nonzero:
    ``0x00`` is omitted because it is always materialised by the pre-zeroed
    variable buffer rather than as an immediate.
    """

    ip_bytes: bytes
    port_bytes: bytes
    family: int = socket.AF_INET
    bad_bytes: tuple[int, ...] = ()

    @classmethod
    def from_address(
        cls, ip_address, port, bad_bytes=None, family=socket.AF_INET
    ):
        """Build the endpoint and detect which of its bytes are forbidden."""
        ip_bytes, port_bytes = to_network_endpoint_bytes(ip_address, port)
        forbidden = set(bad_bytes or ())
        collisions = [
            byte
            for byte in dict.fromkeys(
                (*int(family).to_bytes(2, "little"), *port_bytes, *ip_bytes)
            )
            if byte in forbidden and byte != 0x00
        ]
        return cls(ip_bytes, port_bytes, int(family), tuple(collisions))

    @property
    def family_bytes(self) -> bytes:
        """Return ``sin_family`` as the little-endian word written to the struct."""
        return int(self.family).to_bytes(2, "little")

    @property
    def sockaddr_in_data(self) -> bytes:
        """Return the family, port and address bytes laid out for ``sockaddr_in``.

        The trailing ``sin_zero`` padding is omitted; it is covered by the
        pre-zeroed variable buffer.
        """
        return self.family_bytes + self.port_bytes + self.ip_bytes

    def report(self, label):
        """Print a notice when endpoint bytes collide with the bad-byte set."""
        if not self.bad_bytes:
            return
        print(
            f"[*] {label} contains bad byte(s) "
            f"{format_bad_byte_list(self.bad_bytes)}; writing them without "
            f"literal immediates."
        )


def format_shellcode_asm(assembly: str) -> str:
    """Align shellcode labels, instructions, and comments for readability."""
    formatted = []
    for source_line in assembly.splitlines():
        line = source_line.strip()
        if not line:
            continue

        if line.endswith(":"):
            formatted.append(line)
            continue

        instruction, separator, comment = line.partition(";")
        instruction = instruction.strip()
        if separator:
            formatted.append(f"    {instruction:<36} ; {comment.strip()}")
        else:
            formatted.append(f"    {instruction}")

    return "\n".join(formatted)


def flatten_asm(items):
    """Flatten nested lists of assembly strings into a single list."""
    flattened = []
    for item in items:
        if isinstance(item, list):
            flattened.extend(flatten_asm(item))
        else:
            flattened.append(item)
    return flattened
