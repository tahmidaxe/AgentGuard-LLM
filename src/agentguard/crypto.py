"""Signed context and development certificate generation."""

from __future__ import annotations

import ipaddress
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .domain import Invalid, canonical, digest
from .policy import Policy


def _private_file(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def _private_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


class Signer:
    def __init__(self, key: Ed25519PrivateKey | Ed25519PublicKey):
        self.private = key if isinstance(key, Ed25519PrivateKey) else None
        self.public = key.public_key() if self.private else key
        self.key_id = digest(self.public.public_bytes_raw())[:24]

    @classmethod
    def load(cls, path: str | Path) -> Signer:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise Invalid("expected an Ed25519 private key")
        return cls(key)

    @classmethod
    def load_public(cls, path: str | Path) -> Signer:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
        if not isinstance(key, Ed25519PublicKey):
            raise Invalid("expected an Ed25519 public key")
        return cls(key)

    def sign(self, context: str, value: dict) -> str:
        if self.private is None:
            raise Invalid("signing requires a private key")
        return self.private.sign(canonical([context, value])).hex()

    def verify(self, context: str, value: dict, signature: str) -> None:
        try:
            self.public.verify(bytes.fromhex(signature), canonical([context, value]))
        except (InvalidSignature, TypeError, ValueError) as exc:
            raise Invalid("signature verification failed") from exc


def create_development_pki(directory: Path, policy: Policy, dns: list[str], addresses: list[str]) -> None:
    hosts = [x509.DNSName(host) for host in dns] + [
        x509.IPAddress(ipaddress.ip_address(host)) for host in addresses
    ]
    directory.mkdir(parents=True, exist_ok=False, mode=0o700)
    now = datetime.now(timezone.utc)
    ca_key = Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AgentGuard development CA")])
    ca_identifier = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    authority_identifier = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_identifier)

    def builder(subject, key):
        return (
            x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=2)).not_valid_after(now + timedelta(days=7))
        )

    ca = builder(ca_name, ca_key).add_extension(
        x509.BasicConstraints(ca=True, path_length=0), critical=True
    ).add_extension(
        x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
    ).add_extension(
        ca_identifier, critical=False
    ).add_extension(
        authority_identifier, critical=False
    ).sign(ca_key, algorithm=None)
    _private_file(directory / "ca.crt", ca.public_bytes(serialization.Encoding.PEM))
    for name, alt, usage in [
        ("gateway", hosts, ExtendedKeyUsageOID.SERVER_AUTH),
        ("detector", hosts, ExtendedKeyUsageOID.SERVER_AUTH),
        ("detector-client", [x509.UniformResourceIdentifier("spiffe://agentguard.local/detector-client")],
         ExtendedKeyUsageOID.CLIENT_AUTH),
        *((f"node-{node.name}", [x509.UniformResourceIdentifier(node.identity)],
            ExtendedKeyUsageOID.CLIENT_AUTH) for node in policy.nodes.values()),
    ]:
        key = Ed25519PrivateKey.generate()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name[:64])])
        certificate = (
            builder(subject, key)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(alt), critical=False)
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                           critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(authority_identifier, critical=False)
            .sign(ca_key, algorithm=None)
        )
        _private_file(directory / f"{name}.crt", certificate.public_bytes(serialization.Encoding.PEM))
        _private_file(directory / f"{name}.key", _private_bytes(key))
    signing_key = Ed25519PrivateKey.generate()
    _private_file(directory / "audit.key", _private_bytes(signing_key))
    _private_file(directory / "audit.pub", signing_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ))
