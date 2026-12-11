################################################################################
# Copyright (C) 2026 the Eclipse BaSyx Authors and Fraunhofer IESE
#
# Permission is hereby granted, free of charge, to any person obtaining
# a copy of this software and associated documentation files (the
# "Software"), to deal in the Software without restriction, including
# without limitation the rights to use, copy, modify, merge, publish,
# distribute, sublicense, and/or sell copies of the Software, and to
# permit persons to whom the Software is furnished to do so, subject to
# the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
# LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
# OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
# WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
#
# SPDX-License-Identifier: MIT
################################################################################

import contextlib
import ipaddress
import json
import os
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fixture import available_port, running_service

PEER = "spiffe://benchmark.test/submodel-api"


def private_file(path, contents):
    with open(
        path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)
    ) as stream:
        stream.write(contents)


def certificate(work, name, parent=None, usage=None, alternative=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer, signing_key = parent if parent else (subject, key)
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.BasicConstraints(ca=parent is None, path_length=None), critical=True
        )
    )
    if usage:
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        builder = builder.add_extension(
            x509.SubjectAlternativeName([alternative]), critical=False
        )
    cert = builder.sign(signing_key, hashes.SHA256())
    private_file(work / f"{name}.crt", cert.public_bytes(serialization.Encoding.PEM))
    if parent:
        private_file(
            work / f"{name}.key",
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
    return subject, key


def private_tls(work):
    if not (work / "bench-api.key").exists():
        ca = certificate(work, "bench-ca")
        certificate(
            work,
            "bench-recorder",
            ca,
            ExtendedKeyUsageOID.SERVER_AUTH,
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        )
        certificate(
            work,
            "bench-api",
            ca,
            ExtendedKeyUsageOID.CLIENT_AUTH,
            x509.UniformResourceIdentifier(PEER),
        )


@contextlib.contextmanager
def recorder(args, cluster, axis, trust, label, api_env):
    work = cluster.work
    private_tls(work)
    port = available_port()
    address = f"127.0.0.1:{port}"
    config = work / "recorder.yaml"
    config.write_text(
        json.dumps(
            {
                "history": {
                    "mode": "audit",
                    "fullSnapshotInterval": 1,
                    "auditIdentityMode": "none",
                },
                "abac": {"enabled": True, "policyScope": "submodelrepositoryservice"},
                "oidc": {"trustlistPath": str(trust)},
            }
        )
    )
    env = {
        **{
            key: api_env[key]
            for key in ("PATH", "HOME", "TMPDIR", "SYSTEMROOT", "TZ")
            if key in api_env
        },
        "RLS_PV_ENABLED": "true",
        "BASYX_RECORDER_CONFIG": str(config),
        "BASYX_RECORDER_PEER_URI": PEER,
        "BASYX_RECORDER_LISTEN": address,
        "BASYX_RECORDER_CERT": str(work / "bench-recorder.crt"),
        "BASYX_RECORDER_KEY": str(work / "bench-recorder.key"),
        "BASYX_RECORDER_CLIENT_CA": str(work / "bench-ca.crt"),
        "POSTGRES_DSN": cluster.dsn(axis, "sm_recorder"),
        "RLS_PV_RECORDER_DSN": cluster.dsn(axis, "sm_recorder"),
        "RLS_PV_RECORDER_BINDING_KEY_FILE": str(work / "recorder-binding-key"),
    }
    with running_service(
        args.bin_dir / "policyrecorder",
        args.source,
        env,
        port,
        args.output / f"recorder-{label}.log",
    ) as pid:
        yield (
            {
                "RLS_PV_RECORDER_URL": f"https://{address}",
                "RLS_PV_RECORDER_CA_FILE": str(work / "bench-ca.crt"),
                "RLS_PV_RECORDER_CLIENT_CERT_FILE": str(work / "bench-api.crt"),
                "RLS_PV_RECORDER_CLIENT_KEY_FILE": str(work / "bench-api.key"),
            },
            pid,
        )
