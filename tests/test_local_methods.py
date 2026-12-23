#!/usr/bin/env python3
#
# Copyright Venafi, Inc. and CyberArk Software Ltd. ("CyberArk")
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#  http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
import base64
import json
import logging
import unittest
from unittest import mock

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, hmac, hpke
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from nacl.public import PrivateKey, SealedBox

from assets import POLICY_CLOUD1, POLICY_TPP1, EXAMPLE_CSR, EXAMPLE_CHAIN
from vcert import (CloudConnection, KeyType, TPPConnection, CertificateRequest, ZoneConfig, CertField, FakeConnection,
                   NGTSConnection, RevocationRequest, logger, CSR_ORIGIN_SERVICE, VenafiPlatform,
                   venafi_connection)
from vcert.connection_cloud import (URLS, CSR_ATTR_CN, CSR_ATTR_SANS_BY_TYPE, CSR_ATTR_SANS_IP_ADDR,
                                    CSR_ATTR_KEY_TYPE_PARAMS, CSR_ATTR_KEY_CURVE)
from vcert.connection_ngts import (_parse_ngts_zone, _with_workspace_id, DEFAULT_API_URL, DEFAULT_TOKEN_URL,
                                   TRUSTED_TOKEN_HOST_SUFFIX)
from vcert.errors import (ClientBadData, ServerUnexptedBehavior, VenafiError, VenafiConnectionError,
                          CertificateRevokeError, EdgeEncryptionKeyError)
from vcert.http_status import HTTPStatus
from vcert.pem import parse_pem, Certificate
from vcert.policy.pm_cloud import (CertificateAuthorityDetails, CertificateAuthorityInfo, build_policy_spec,
                                   validate_policy_spec, get_invalid_cloud_ec_value)
from vcert.policy.policy_spec import DEFAULT_CA, Policy, PolicySpecification
from vcert.vaas_utils import (EdgeEncryptionKey, encrypt_for_edge_key, _HpkeSuite, _HPKE_P384_SHA512_AES256GCM,
                              _hpke_base_seal)

pkcs12_enc_cert = """-----BEGIN CERTIFICATE-----
MIICljCCAX6gAwIBAgIRAO8Qp6LUsgVDQrxHXX1LUV4wDQYJKoZIhvcNAQENBQAw
gYAxCzAJBgNVBAYTAlVTMQ0wCwYDVQQIDARVdGFoMRcwFQYDVQQHDA5TYWx0IExh
a2UgQ2l0eTEPMA0GA1UECgwGVmVuYWZpMRswGQYDVQQLDBJOT1QgRk9SIFBST0RV
Q1RJT04xGzAZBgNVBAMMElZDZXJ0IFRlc3QgTW9kZSBDQTAeFw0xODA4MDUwMTE4
MjVaFw0xODExMDMwMTE4MjVaMAwxCjAIBgNVBAMTAXEwXDANBgkqhkiG9w0BAQEF
AANLADBIAkEAz5jYYiZbUvxbsaboaoJBUnPdFf6bNwux1Ip3tXRcNQ4j4LIZVn+l
EcnISnOzAGxjGTnixwlZ7TDX2GupqkuxZQIDAQABo0YwRDATBgNVHSUEDDAKBggr
BgEFBQcDATAMBgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaAFM6kRQ7y19Js+AIz2+Ob
Sxmr5vAHMA0GCSqGSIb3DQEBDQUAA4IBAQBjQB1LiSx0eh0NK3uA9/lbFHfM26D/
FE/CAupvCaSJNi7sc5P35mYAcbVjjPhKG9k+Gn9LXxtbF5O1ipYCLcuYRFGLh7kM
Nd4DqHPZRaIcxXQMYGHZ26omPgx9m7GvPuFFNhtxBSNLPBDoGW2XuUearObxgIWV
IGfez+BB1qWlRNT/aF0qqPCSvYsN5oX79Int8f8wTT4PSmYd9gxOgDq5JlAgvYw5
BfM/og0jia3XsLC25gILLbj3ozkvTndKOF0KDqYIW0kCEE9DiBlC84hIybpgILL7
T9Aufk2CABqo6tnwIW1GC4qf/6xsO6qnU2yGpmds8s1JZqeZ+jC3Dov3
-----END CERTIFICATE-----"""

pkcs12_enc_pk = """-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-256-CBC,1fe24235e016f1c40adbdca0a19cf9d6

B2Fu5Hs31UgSIL689SPisaEpabz+QdmXVnTO1/Ax6so9AN00+HgpMTBDF7t6XqZ6
nCJ24Rlkrb3LJL1yvTX3isRS0ab7uLGh9h6VYX7SpjAvFNsEeY79JyZfHMFBjkyg
IEBwwR1Gyp9MOyUHgaku0cUfcGkRPjWQ/8c/VHUZe5KZ3yBh4lHCGYZoBnDLZfte
Li8WWx+StyDKuCVtt9c/wQkaTgAdWjxe6Sowt2nuE7uJyu5PXSsvqi/eohqh9mE7
Al3nqH2F3QSbPUMTIV6ar6uEFiOIjp6BSPRTOUNgigqlPY51KJVZboKapFHy23Sy
JdT1+vbzuKt50CcU6uqaYxBbU7lpwT61Gvw8bnrLhXVrOcs4Oi2Cc8nt+5qt+++y
ozO8ZQRvOf56AHRMUBmVR4ouRrP0ABOfxSGWjhTBqCgtqeI/+FNDwxpQP/4kiXoT
-----END RSA PRIVATE KEY-----"""

pkcs12_enc_pk_pass = "asdf"

pkcs12_plain_cert = """-----BEGIN CERTIFICATE-----
MIIIWjCCBkKgAwIBAgITbQCc17MIowF0HpTqwAAAAJzXszANBgkqhkiG9w0BAQsF
ADBbMRMwEQYKCZImiZPyLGQBGRYDY29tMRYwFAYKCZImiZPyLGQBGRYGdmVuYWZp
MRUwEwYKCZImiZPyLGQBGRYFdmVucWExFTATBgNVBAMTDFFBIFZlbmFmaSBDQTAe
Fw0yMTEwMDcyMTAyNTVaFw0yOTEwMDUyMTAyNTVaMCgxJjAkBgNVBAMTHWRnZXB3
cnZidmwudmVuYWZpLmV4YW1wbGUuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
MIIBCgKCAQEAtFtt1HHu1YYkJHfLhJrBdtRxpy7MccsV2GI24dq2GWiqoQ6veOfe
X8iKV152H8Zq9YHbBvs7acil+lOMHjATO0flYl1QKoXjdiLWTFv/By5088pL63OR
rUjeKTY6opVeaWQBAlhy+YQMI5c48SRUlybNwW6DtBuKKwhQL5QUygvqNtTnIdMZ
VkVmxpdeaO4LrjaXf8Jd0x4ONLJ1aYBAjWgidfg3bINkNWL7SBdFN4Lfk3pRL7Rf
RAFUWQmXzTvTlvF155lQiybcole7/Tg/9DlAPKleU6L1piMrz5u3l/zfMY/k6+SY
/cRCesqZXr5UVigJSfR4G58XvZT/tEDUOwIDAQABo4IESDCCBEQwggEiBgNVHREE
ggEZMIIBFaAmBgorBgEEAYI3FAIDoBgMFmUxQHZlbmFmaS5leGFtcGxlLmNvbQCg
JgYKKwYBBAGCNxQCA6AYDBZlMkB2ZW5hZmkuZXhhbXBsZS5jb20AgRVlMUB2ZW5h
ZmkuZXhhbXBsZS5jb22BFWUyQHZlbmFmaS5leGFtcGxlLmNvbYIdd3d3LmNsaWVu
dC52ZW5hZmkuZXhhbXBsZS5jb22CHXd3MS5jbGllbnQudmVuYWZpLmV4YW1wbGUu
Y29tgh1kZ2Vwd3J2YnZsLnZlbmFmaS5leGFtcGxlLmNvbYYWaHR0cHM6Ly93d3cu
dmVuYWZpLmNvbYYUaHR0cHM6Ly92ZW5hZmkuY2xvdWSHBH8AAAGHBMCoAQEwHQYD
VR0OBBYEFN+D5ApcSSlu0bdEIAqiLOL8yK0UMB8GA1UdIwQYMBaAFDysnKYNoTDU
Vqc9eLwjG+y0e011MIIBIgYDVR0fBIIBGTCCARUwggERoIIBDaCCAQmGQmh0dHA6
Ly9xYXZlbmFmaWNhLnZlbnFhLnZlbmFmaS5jb20vQ2VydEVucm9sbC9RQSUyMFZl
bmFmaSUyMENBLmNybIaBwmxkYXA6Ly8vQ049UUElMjBWZW5hZmklMjBDQSxDTj1x
YXZlbmFmaWNhLENOPUNEUCxDTj1QdWJsaWMlMjBLZXklMjBTZXJ2aWNlcyxDTj1T
ZXJ2aWNlcyxDTj1Db25maWd1cmF0aW9uLERDPXZlbnFhLERDPXZlbmFmaSxEQz1j
b20/Y2VydGlmaWNhdGVSZXZvY2F0aW9uTGlzdD9iYXNlP29iamVjdENsYXNzPWNS
TERpc3RyaWJ1dGlvblBvaW50MIIBOAYIKwYBBQUHAQEEggEqMIIBJjBqBggrBgEF
BQcwAoZeaHR0cDovL3FhdmVuYWZpY2EudmVucWEudmVuYWZpLmNvbS9DZXJ0RW5y
b2xsL3FhdmVuYWZpY2EudmVucWEudmVuYWZpLmNvbV9RQSUyMFZlbmFmaSUyMENB
LmNydDCBtwYIKwYBBQUHMAKGgapsZGFwOi8vL0NOPVFBJTIwVmVuYWZpJTIwQ0Es
Q049QUlBLENOPVB1YmxpYyUyMEtleSUyMFNlcnZpY2VzLENOPVNlcnZpY2VzLENO
PUNvbmZpZ3VyYXRpb24sREM9dmVucWEsREM9dmVuYWZpLERDPWNvbT9jQUNlcnRp
ZmljYXRlP2Jhc2U/b2JqZWN0Q2xhc3M9Y2VydGlmaWNhdGlvbkF1dGhvcml0eTAL
BgNVHQ8EBAMCBaAwOwYJKwYBBAGCNxUHBC4wLAYkKwYBBAGCNxUIgY+JcoSEsGr1
nRCHlv98xIkVYITPmmOF+65DAgFkAgEEMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBsG
CSsGAQQBgjcVCgQOMAwwCgYIKwYBBQUHAwEwDQYJKoZIhvcNAQELBQADggIBALNX
Fmv1VlebYKENpp8CHu6deggKo9Atsxrein/jYE8OQu3hw1c1dKj0wYszjGpkuX5L
6H3latuWlOYggSqUFI10IYkn93GUQloQz6ZjhQ6gmyGLB/LNNHiK5fQmE+meI+DB
o0OdpB/Aj670CHIx3ycmPWWQrB/KqaNUI1cPn4EtZvJPmZlMY1NqjSkaQD2bCAXU
ywoKHmVNFyNcGicV51Od8fTjohgy5N3jWgSnTqdeuesYQo0NC2x+jc/ALblT0IgO
QrodxC8PEhEkTFpZn1VbrTZN+PcBMRMqEWiIkCxSzh+984txykdjh3b+NKVEx6y6
AEQe3u/sPWIg4UrjjnUu8QAIaazUeKYpM7ppnjn0bWdh+eoFoHBUB2R8S/+Q4Jd6
SeLBz3LOpzv4qXM/9MNCCmmEtrdaoSIY+85CcdLShlpO3lOcScsAdMkofbcrcpLN
+lIT4q7hnJaOiSnN5MzQVsICLKMbKFrBhe9oBW0bLWvoornASq2vNLmShegHFtCA
B2lQPyUyYcJyu48wE7fylfOs4sE0lvsknCs9PYtEDmmVWYNQl3XzMIlPnaGcYM3J
KrGQ3499d3hzo4RAvx+Q9Zu//BRElHQr41NRqdE0Lmnmvtuhs1do3t8cazQMeYp+
dkuKzLf+umxyd1lMSMYu+BJsR3iaPEgY+GdwunnJ
-----END CERTIFICATE-----
"""

pkcs12_plain_pk = """-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAtFtt1HHu1YYkJHfLhJrBdtRxpy7MccsV2GI24dq2GWiqoQ6v
eOfeX8iKV152H8Zq9YHbBvs7acil+lOMHjATO0flYl1QKoXjdiLWTFv/By5088pL
63ORrUjeKTY6opVeaWQBAlhy+YQMI5c48SRUlybNwW6DtBuKKwhQL5QUygvqNtTn
IdMZVkVmxpdeaO4LrjaXf8Jd0x4ONLJ1aYBAjWgidfg3bINkNWL7SBdFN4Lfk3pR
L7RfRAFUWQmXzTvTlvF155lQiybcole7/Tg/9DlAPKleU6L1piMrz5u3l/zfMY/k
6+SY/cRCesqZXr5UVigJSfR4G58XvZT/tEDUOwIDAQABAoIBAFJJiLGuDcbz/dd5
pKxqoywhP32El5ivjNb98IZZcE3leDwlZB/owoe3Co9UNNbIg5Jh3dmwlGnuNvQg
XESFsLCSW/DmHCZake4bdOS/8HqJUqjMOplBUEzceygYauY0+i9hhihYzJRVD+jJ
HRzAc6vG84d2cbah/gcmMteSW23W/oRdxk90xgWjaGT7Y2CgN27Mj/l3+eqDTPcG
2/pAT/q9W0Yi6c+p3JITDVhTe2qJRChQ8Zpmwfzf+TKy2Grl1PU1SRhx+BXNmJpz
etwoPlMwdaJULmOQLocC4qEZqWyGdTi2TubdJ9wVs89mKpPrtoFWjECRgyVMmTMG
H72ERGECgYEA8GlipUYZYKSBI95yw2H5uSIpJhd7rsObZIt/2tFdT7f9hCxC+ijg
scZ2RK4+2MGM70/eqFu16CPbvkXlqwk3V5PFRxjIZ5nn4eDRQjfqMEb8P0dtqPRD
EhMhLLNDHBtQKMMvqg1tI6DEWLy0O9pp5ihLwvLdYIZg/xAiJVAQ4zECgYEAwA0x
gj1NGLWFgTBjNG79XOxwW2DLMC6n1UMlIu/FOUFzx3Kjqa7l3FNgb8jrIgjlubr5
Cpk1AgPIWZTW5TDeDX2TVIqFDLtT708HzeiWGlUJ5rFbyon7DvISdqozV8WWDWGU
kftPZIDikJkyGLK4+VjoW9H6BynZJHhWnnacmysCgYEAqB+au6fNAXepU/MxYI94
us435oqPlQT3+5VOoTC+x4wMv0zQve6uS8RVWuxbyOt56rV5KVWRXbkN5/8rgLOe
PyF42aJsK39G2QCGdn9xx7csmfgSqQ/Ag7ha/86RBOvY39i30X04MK0yAjhc9mpk
mm7dpISA6gqvdE/NATj/xlECgYAMpRG8bILV/KWkouX1PtWJt7uSGKZoLro4LWqV
iUnoAio4WJD0DCLwRcEUuxrYK9PMTcY1725xCoS3eThI8NW996WqrFAkTXUyTXbL
FORFKZI0UTsk877G9iNHEt+8iLLfgKxCjFRm3qGMObn1rFbHfBYYbZPTwuqcHxw8
5Lxc7wKBgQDnbL3FLmiDAXV70q+5paqqFI1T1blrJHsiU7Kjk2JT5UmB+J9Xxl5O
qQJ/SQ/LzcMypueNGRvQi1nU3xAUYWfrVaS/gYsS6OHTsjqTsioArAPJheYjtl9z
R2/ybVHUEAeIf2nuRaUxDbgY9qj7ODcKsTSGODyeQxnrRW/R/0c20A==
-----END RSA PRIVATE KEY-----
"""

ca_cert = """-----BEGIN CERTIFICATE-----
MIID1TCCAr2gAwIBAgIJAIOVTvMIMD7OMA0GCSqGSIb3DQEBCwUAMIGAMQswCQYD
VQQGEwJVUzENMAsGA1UECAwEVXRhaDEXMBUGA1UEBwwOU2FsdCBMYWtlIENpdHkx
DzANBgNVBAoMBlZlbmFmaTEbMBkGA1UECwwSTk9UIEZPUiBQUk9EVUNUSU9OMRsw
GQYDVQQDDBJWQ2VydCBUZXN0IE1vZGUgQ0EwHhcNMTgwMzI3MTAyNTI5WhcNMzgw
MzIyMTAyNTI5WjCBgDELMAkGA1UEBhMCVVMxDTALBgNVBAgMBFV0YWgxFzAVBgNV
BAcMDlNhbHQgTGFrZSBDaXR5MQ8wDQYDVQQKDAZWZW5hZmkxGzAZBgNVBAsMEk5P
VCBGT1IgUFJPRFVDVElPTjEbMBkGA1UEAwwSVkNlcnQgVGVzdCBNb2RlIENBMIIB
IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0BobDKthxG5SuMfAp2heyDQN
/IL9NTEnFJUUl/CkLEQTSQT68M9US7TCxi+FOizIoev2k4Nkovgk7uM0q94aygbh
cHyTTL64uphHwcClu99ZQ6DIwzDH2gREsLWfj+KXw4bPsne+5tGxv2+0jG2at5or
p/nOQWYD1C1HB6ZQqvP3PypDjou7Uh+Y00bOfXkbYWr8GkX4XAL6UtC0jUnsBEZX
CuwO1BlIIoKNokhOV7Jcb3l/jurjzVWfem+tqwYb/Tkj6MI1YBqt6Yy2EsGsoAv1
E5/IGcjSQnLEqDWhpY0s2fA4o+bAMzyakDFKJoQbF982QhS2fT+d87vQlnMi1QID
AQABo1AwTjAdBgNVHQ4EFgQUzqRFDvLX0mz4AjPb45tLGavm8AcwHwYDVR0jBBgw
FoAUzqRFDvLX0mz4AjPb45tLGavm8AcwDAYDVR0TBAUwAwEB/zANBgkqhkiG9w0B
AQsFAAOCAQEAWbRgS1qUyGMh3ToJ060s5cdoKzyx/ji5pRPXRxrmzzSxP+dlKX7h
AKUgYOV9FU/k2f4C7TeCZSsir20x8fKRg4qs6r8vHTcWnkC6A08SNlT5kjyJl8vt
qQTEsemnyBFis8ZFUfYdmNYqZXuWSb7ZBfNkR7qMVna8A87NyEmTtlTBkZYSTOaB
NRuOli+/6akXg/OW/GfVUD11D413CtZsWNzKaxj1WH88mjBYwQx2pGRzMWHfWBka
f6ZUnA9hhqxO4CHqQWmKPHftbGscwx5yg/J6J7TfG+rYd5ZVVhrr2un2xpOTctjO
lriDCQa4FOwP9/x1OJRXEsSl5YFqBppX5A==
-----END CERTIFICATE-----"""

chain = [ca_cert, ca_cert]

log = logger.get_child("test-local")


class TestLocalMethods(unittest.TestCase):

    def test_parse_cloud_zone1(self):
        conn = CloudConnection(token="")
        p = conn._parse_policy_response_to_object(json.loads(POLICY_CLOUD1))
        self.assertEqual(p.id, "3da4ba30-c370-11e9-9e69-99559a9ae32a")
        self.assertEqual(p.SubjectCNRegexes[-1], ".*.test")
        self.assertTrue(p.SubjectCRegexes == p.SubjectLRegexes == p.SubjectORegexes == p.SubjectOURegexes
                        == p.SubjectSTRegexes == [".*"])
        self.assertEqual(p.key_types[0].key_type, KeyType.RSA)
        self.assertEqual(p.key_types[0].option, 2048)
        self.assertEqual(p.key_types[1].key_type, KeyType.RSA)
        self.assertEqual(p.key_types[1].option, 4096)
        self.assertTrue(len(p.key_types) == 2)

    def test_parse_policy_skips_unsupported_key_entries(self):
        # A CIT/policy may advertise key sizes/curves the client cannot represent (real example:
        # DigiCert/ZTPKI zones on NGTS advertise RSA 1024). The parse must skip those entries, not
        # raise BadData and brick read_zone_conf/get_policy/enrollment for the whole zone.
        conn = CloudConnection(token="")
        cit = {
            "id": "cit-1",
            "name": "RequestPolicyDC",
            "certificateAuthority": "DIGICERT",
            "keyTypes": [
                {"keyType": "RSA", "keyLengths": [2048, 1024, 4096]},
                {"keyType": "EC", "keyCurves": ["P256", "brainpoolP256r1", "P384"]},
            ],
        }
        p = conn._parse_policy_response_to_object(cit)  # must not raise
        rsa = [kt.option for kt in p.key_types if kt.key_type == KeyType.RSA]
        ec = [kt.option for kt in p.key_types if kt.key_type == KeyType.ECDSA]
        self.assertEqual(rsa, [2048, 4096])       # unsupported 1024 dropped
        self.assertEqual(ec, ["p256", "p384"])    # unknown brainpool dropped; curves normalized lowercase

    #  cloud doesnt support ecdsa yet. may be can be enabled in the future
    # def test_parse_cloud_zone2(self):
    #     conn = CloudConnection(token="")
    #     p = conn._parse_policy_responce_to_object(json.loads(POLICY_CLOUD2))
    #     self.assertTrue(len(p.key_types) == 2)
    #     self.assertEqual(p.key_types[1].key_type, KeyType.RSA)
    #     self.assertEqual(p.key_types[0].key_type,   KeyType.ECDSA)
    #     self.assertEqual(p.key_types[0].key_curves,  ["p521"])

    def test_ec_curve_casing_roundtrip(self):
        # E6: KeyType lowercases EC curves, so build_policy_spec used to emit "p256"/... which
        # validate_policy_spec then rejected ("not supported by VaaS") - breaking an EC
        # get_policy -> set_policy round-trip (Cloud and NGTS share this code). build_policy_spec must
        # emit uppercase curves and get_invalid_cloud_ec_value must be case-insensitive.
        conn = CloudConnection(token="")
        cit = conn._parse_policy_response_to_object({
            "id": "cit-ec",
            "certificateAuthority": "DIGICERT",
            "subjectCNRegexes": [".*"], "subjectORegexes": [".*"], "subjectOURegexes": [".*"],
            "subjectSTRegexes": [".*"], "subjectLRegexes": [".*"], "subjectCValues": [".*"],
            "sanRegexes": [".*"],
            "keyTypes": [{"keyType": "EC", "keyCurves": ["P256", "P384", "P521"]}],
        })
        info = CertificateAuthorityInfo("DIGICERT", "acct", "Product")
        ps = build_policy_spec(cit, info)
        self.assertEqual(ps.policy.key_pair.elliptic_curves, ["P256", "P384", "P521"])
        validate_policy_spec(ps)  # round-trip: build output must pass its own validation
        # get_invalid_cloud_ec_value is case-insensitive (also accepts a hand-written lowercase spec)
        self.assertIsNone(get_invalid_cloud_ec_value(["p256", "P384", "ed25519"]))
        self.assertEqual(get_invalid_cloud_ec_value(["bogus"]), "bogus")

    def test_ec_service_csr_matches_uppercase_policy_curve(self):
        # Regression guard for the EC service-CSR casing bug: KeyType lowercases the request curve
        # ("P384" -> "p384") while build_policy_spec now emits the policy curve list uppercase
        # ("P384"). value_matches_regex is case-sensitive, so before the fix
        # _get_service_generated_csr_attr raised ClientBadData ("Request value: p384, CIT values:
        # [P256, P384, P521]") for every EC service CSR. This exercises the exact interaction that
        # was only covered by the live test_enroll_ec_key_certificate (skipped under `make test`).
        conn = CloudConnection(token="")
        cit = conn._parse_policy_response_to_object({
            "id": "cit-ec",
            "certificateAuthority": "DIGICERT",
            "subjectCNRegexes": [".*"], "subjectORegexes": [".*"], "subjectOURegexes": [".*"],
            "subjectSTRegexes": [".*"], "subjectLRegexes": [".*"], "subjectCValues": [".*"],
            "sanRegexes": [".*"],
            "keyTypes": [{"keyType": "EC", "keyCurves": ["P256", "P384", "P521"]}],
        })
        ps = build_policy_spec(cit, CertificateAuthorityInfo("DIGICERT", "acct", "Product"))
        self.assertEqual(ps.policy.key_pair.elliptic_curves, ["P256", "P384", "P521"])  # uppercase

        request = CertificateRequest(
            common_name="host.venafi.example.com",
            san_dns=["host.venafi.example.com"],
            key_type=KeyType(KeyType.ECDSA, "P384"),
            csr_origin=CSR_ORIGIN_SERVICE,
        )
        self.assertEqual(request.key_type.option, "p384")  # KeyType lowercases the option

        with mock.patch.object(conn, "_get_policy", return_value=ps):
            attrs = conn._get_service_generated_csr_attr(request, "any-zone")  # must not raise
        self.assertEqual(attrs[CSR_ATTR_KEY_TYPE_PARAMS][CSR_ATTR_KEY_CURVE], "P384")

    def test_parse_tpp_zone1(self):
        conn = TPPConnection(url="http://example.com/", user="", password="")
        z = conn._parse_zone_data_to_object(json.loads(POLICY_TPP1))
        self.assertEqual(z.country.value, "US")
        self.assertEqual(z.locality.value, "Salt Lake")
        self.assertEqual(z.province.value, "Utah")
        self.assertEqual(z.organization.value, "Venafi Inc.")

    def test_parse_tpp_policy1(self):
        conn = TPPConnection(url="http://example.com/", user="", password="")
        raw_data = json.loads(POLICY_TPP1)
        p = conn._parse_zone_config_to_policy(raw_data)
        self.assertEqual(len(p.key_types), 8)
        raw_data['Policy']['KeyPair']['KeySize']['Locked'] = True
        p = conn._parse_zone_config_to_policy(raw_data)
        self.assertEqual(len(p.key_types), 5)
        raw_data['Policy']['KeyPair']['KeyAlgorithm']['Locked'] = True
        p = conn._parse_zone_config_to_policy(raw_data)
        self.assertEqual(len(p.key_types), 1)

    def test_update_request_with_zone_config(self):
        r = CertificateRequest()
        z = ZoneConfig(
            organization=CertField("Venafi"),
            organizational_unit=CertField(""),
            country=CertField(""),
            province=CertField(""),
            locality=CertField(""),
            policy=None,
            key_type=None
        )
        r.update_from_zone_config(z)
        self.assertEqual(r.organization, "Venafi")
        r = CertificateRequest(organization="Test")
        r.update_from_zone_config(z)
        self.assertEqual(r.organization, "Test")
        z = ZoneConfig(
            organization=CertField("Venafi", locked=True),
            organizational_unit=CertField(""),
            country=CertField(""),
            province=CertField(""),
            locality=CertField(""),
            policy=None,
            key_type=None
        )
        r.update_from_zone_config(z)
        self.assertEqual(r.organization, "Venafi")

    def test_tpp_service_csr_sends_key_spec_vc56449(self):
        # VC-56449: a service-generated CSR request must carry the key spec, otherwise TPP falls
        # back to the policy-folder default and silently ignores the requested size. On TPP 25.1+
        # this is PkixParameterSet (an OID); on older TPP the deprecated KeyAlgorithm/KeyBitSize/
        # EllipticCurve fields.
        def make_conn(version="25.3.0.2740"):
            c = TPPConnection(url="http://example.com/", user="", password="")
            c.read_zone_conf = mock.Mock(return_value=ZoneConfig(
                organization=CertField(""), organizational_unit=CertField(""),
                country=CertField(""), province=CertField(""), locality=CertField(""),
                policy=None, key_type=None))
            c.get_version = mock.Mock(return_value=version)
            c.post = mock.Mock(return_value=(HTTPStatus.OK,
                                             {'CertificateDN': r'\VED\Policy\z\cn', 'Guid': 'g'}))
            return c

        def sent_body(conn):
            return conn.post.call_args.args[0][conn.ARG_DATA]

        def request(conn, **kw):
            conn.request_cert(CertificateRequest(common_name="test.example.com", **kw), r"\VED\Policy\z")
            return sent_body(conn)

        # TPP 25.1+ : RSA 4096 -> PkixParameterSet OID, no deprecated fields
        body = request(make_conn("25.3.0.2740"), key_type=KeyType(KeyType.RSA, 4096),
                       csr_origin=CSR_ORIGIN_SERVICE)
        self.assertEqual(body.get('PkixParameterSet'), '1.3.6.1.4.1.28783.10.1.1.4096')
        self.assertNotIn('KeyBitSize', body)
        self.assertNotIn('KeyAlgorithm', body)

        # TPP 25.1+ : ECDSA p384 -> PkixParameterSet ECC OID
        body = request(make_conn("25.1.0.0"), key_type=KeyType(KeyType.ECDSA, "p384"),
                       csr_origin=CSR_ORIGIN_SERVICE)
        self.assertEqual(body.get('PkixParameterSet'), '1.3.6.1.4.1.28783.10.2.1.384')
        self.assertNotIn('EllipticCurve', body)

        # pre-25.1 : falls back to the deprecated fields
        body = request(make_conn("24.4.0.1"), key_type=KeyType(KeyType.RSA, 4096),
                       csr_origin=CSR_ORIGIN_SERVICE)
        self.assertEqual(body.get('KeyAlgorithm'), 'RSA')
        self.assertEqual(body.get('KeyBitSize'), 4096)
        self.assertNotIn('PkixParameterSet', body)

        # scope guard: a user-provided CSR must NOT carry key spec (the CSR is authoritative)
        body = request(make_conn("25.3.0.2740"), csr=EXAMPLE_CSR)
        self.assertNotIn('PkixParameterSet', body)
        self.assertNotIn('KeyBitSize', body)
        self.assertNotIn('KeyAlgorithm', body)

    def test_request_with_csr(self):
        req = CertificateRequest(common_name="test.example.com", csr=EXAMPLE_CSR)
        self.assertEqual(req.common_name, "test.example.com")
        with self.assertRaises(Exception):
            CertificateRequest(common_name="test2.example.com", csr=EXAMPLE_CSR)
        req = CertificateRequest(csr=EXAMPLE_CSR)
        self.assertEqual(req.common_name, None)

    def test_generate_rsa_csr(self):
        req = CertificateRequest(common_name="test.example.com", key_type=KeyType("rsa", 2048))
        req.build_csr()
        req = x509.load_pem_x509_csr(req.csr.encode(), default_backend())
        self.assertEqual(req.public_key().key_size, 2048)

    def test_generate_ecdsa_csr(self):
        req = CertificateRequest(common_name="test.exampe.com", key_type=KeyType("ecdsa", "p384"))
        req.build_csr()
        req = x509.load_pem_x509_csr(req.csr.encode(), default_backend())
        self.assertEqual(req.public_key().curve.name, "secp384r1")

    def test_generate_rsa_key(self):
        req = CertificateRequest(common_name="test.example.com", key_type=KeyType("rsa", 2048))
        req._gen_key()
        self.assertEqual(req.public_key.key_size, 2048)

    def test_generate_ecdsa_key(self):
        req = CertificateRequest(common_name="test.exampe.com", key_type=KeyType("ecdsa", "p384"))
        req._gen_key()
        self.assertEqual(req.public_key.curve.name, "secp384r1")

    def test_generate_ed25519_key(self):
        # B4: KeyType(ec, ed25519) previously fell through to a silent P-256 key. It must now produce
        # a real Ed25519 key (and __setattr__ must accept an Ed25519 private key, not raise).
        from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed
        req = CertificateRequest(common_name="test.example.com", key_type=KeyType("ecdsa", "ed25519"))
        req._gen_key()
        self.assertIsInstance(req.private_key, _ed.Ed25519PrivateKey)
        self.assertIsInstance(req.public_key, _ed.Ed25519PublicKey)
        self.assertEqual(req.key_type.option, "ed25519")

    def test_generate_ed25519_csr(self):
        # B5: build_csr must sign an Ed25519 key with algorithm=None and produce a valid CSR.
        from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed
        req = CertificateRequest(common_name="test.example.com", san_dns=["test.example.com"],
                                 key_type=KeyType("ecdsa", "ed25519"))
        req.build_csr()
        csr = x509.load_pem_x509_csr(req.csr.encode(), default_backend())
        self.assertTrue(csr.is_signature_valid)
        self.assertIsInstance(csr.public_key(), _ed.Ed25519PublicKey)

    def test_parse_key_arguments(self):
        k = KeyType("rsa", 2048)
        self.assertEqual(k.key_type, k.RSA)
        self.assertEqual(k.option, 2048)
        k = KeyType("Rsa", 4096)
        self.assertEqual(k.key_type, k.RSA)
        self.assertEqual(k.option, 4096)
        k = KeyType("ecdsa", "secp256r1")
        self.assertEqual(k.key_type, k.ECDSA)
        self.assertEqual(k.option, "p256")
        with self.assertRaises(Exception):
            k = KeyType("ololo", 2048)
        with self.assertRaises(Exception):
            k = KeyType("ecdsa", 2048)
        with self.assertRaises(Exception):
            k = KeyType("ecdsa", "secp256k1")
        with self.assertRaises(Exception):
            k = KeyType("rsa", "")
        with self.assertRaises(Exception):
            k = KeyType("rsa", 1024)
        with self.assertRaises(Exception):
            k = KeyType("rsa", None)

    def test_pass_invalid_key_type_to_request(self):
        with self.assertRaises(Exception):
            req = CertificateRequest(common_name="test.example.com", key_type="rsa")

    def test_return_pem_private_key(self):
        req = CertificateRequest(common_name="test.example.com", key_password="ololo")
        req.build_csr()
        self.assertIn("ENCRYPTED", req.private_key_pem)
        req = CertificateRequest(common_name="test.example.com")
        req.build_csr()
        self.assertNotIn("ENCRYPTED", req.private_key_pem)

    def test_return_pem_csr(self):
        req = CertificateRequest(common_name="test.example.com")
        req.build_csr()
        self.assertIn("CERTIFICATE REQUEST", req.csr)

    def test_return_pem_cert(self):
        conn = FakeConnection()
        req = CertificateRequest(common_name="test.example.com")
        conn.request_cert(req, "")
        cert = conn.retrieve_cert(req)
        self.assertIn("BEGIN CERTIFICATE", cert.cert)

    def test_fake_read_zone_conf_returns_zone_config(self):
        # Regression: FakeConnection previously defined read_zone_conf twice; the second definition
        # raised NotImplementedError and shadowed the working one, breaking test_mode enrollment.
        conn = FakeConnection()
        z = conn.read_zone_conf("")
        self.assertIsInstance(z, ZoneConfig)
        self.assertTrue(len(z.policy.key_types) > 0)
        self.assertEqual(z.policy.key_types[0].key_type, KeyType.RSA)

    def test_fake_enroll_reads_zone_conf(self):
        # Mirrors the test_mode enroll flow used by the ansible collection: read the zone config,
        # apply it to the request, then request + retrieve. Must not raise NotImplementedError.
        conn = FakeConnection()
        z = conn.read_zone_conf("")
        req = CertificateRequest(common_name="test.example.com")
        req.update_from_zone_config(z)
        conn.request_cert(req, "")
        cert = conn.retrieve_cert(req)
        self.assertIn("BEGIN CERTIFICATE", cert.cert)

    def test_tpp_url_normalization(self):
        conn = TPPConnection(url="localhost", user="user", password="password")
        self.assertEqual(conn._base_url, "https://localhost/")
        conn._base_url = "http://localhost:8080"
        self.assertEqual(conn._base_url, "https://localhost:8080/")
        conn._base_url = "http://localhost:8080/vedsdk"
        self.assertEqual(conn._base_url, "https://localhost:8080/")
        with self.assertRaises(Exception):
            conn._base_url = "ftp://example.com"
        with self.assertRaises(Exception):
            conn._base_url = ""
        with self.assertRaises(Exception):
            conn._base_url = "https://"

    def test_parse_pem_chain(self):
        cert = parse_pem(EXAMPLE_CHAIN, "last")
        self.assertEqual(len(cert.chain), 2)
        self.assertIn("PRIVATE", cert.key)
        c = x509.load_pem_x509_certificate(cert.cert.encode(), default_backend())
        for a in c.subject:
            if a.oid == x509.NameOID.COMMON_NAME:
                subject = a.value
        self.assertEqual(subject, "test2.example.com")

    def test_pkcs12_enc_pk(self):
        certificate = Certificate(cert=pkcs12_enc_cert, chain=chain, key=pkcs12_enc_pk)
        output = certificate.as_pkcs12(passphrase=pkcs12_enc_pk_pass)
        log.info(f"PKCS12 created successfully:\n{output}")

    def test_pkcs12_plain_pk(self):
        cert = Certificate(cert=pkcs12_plain_cert, chain=chain, key=pkcs12_plain_pk)
        output = cert.as_pkcs12()
        log.info(f"PKCS12 created successfully:\n{output}")

    # -- NGTS (offline) -----------------------------------------------------------------------

    @staticmethod
    def _ngts_conn(**kwargs):
        defaults = dict(
            client_id="cid",
            client_secret="csecret",
            token_url="https://auth.example.com/oauth2/token",
            tsg_id="1000000001",
            url="https://api.strata.paloaltonetworks.com/ngts",
        )
        defaults.update(kwargs)
        return NGTSConnection(**defaults)

    def test_parse_ngts_zone(self):
        # CIT-only: the whole (trimmed) string is the template alias, no backslash split.
        self.assertEqual(_parse_ngts_zone("MyTemplate"), "MyTemplate")
        self.assertEqual(_parse_ngts_zone("  MyTemplate  "), "MyTemplate")
        # A backslash is NOT a separator for NGTS - it is part of the alias.
        self.assertEqual(_parse_ngts_zone("App\\CIT"), "App\\CIT")
        with self.assertRaises(ClientBadData):
            _parse_ngts_zone("")
        with self.assertRaises(ClientBadData):
            _parse_ngts_zone(None)

    def test_ngts_scope_from_tsg_id(self):
        conn = self._ngts_conn()
        self.assertEqual(conn._scope, "tsg_id:1000000001")

    def test_ngts_explicit_scope_wins(self):
        conn = self._ngts_conn(scope="tsg_id:9999999999", tsg_id=None)
        self.assertEqual(conn._scope, "tsg_id:9999999999")

    def test_ngts_url_defaults_to_palo_alto_production(self):
        # Omitting url falls back to the published production endpoint (matches Go's normalizeURL);
        # CloudConnection's normalizer appends a trailing slash.
        conn = self._ngts_conn(url=None)
        self.assertEqual(conn._base_url, DEFAULT_API_URL + "/")

    def test_ngts_token_url_defaults_to_palo_alto_production(self):
        # Omitting token_url falls back to the published production OAuth2 endpoint. (Deliberate
        # divergence from Go, which still requires the token URL.)
        conn = self._ngts_conn(token_url=None)
        self.assertEqual(conn._token_url, DEFAULT_TOKEN_URL)

    def test_ngts_requires_scope_or_tsg_id(self):
        with self.assertRaises(ClientBadData):
            self._ngts_conn(tsg_id=None, scope=None)

    def test_ngts_rejects_non_10_digit_tsg_id(self):
        # Palo Alto TSG IDs are 10-digit integers (matches Go's validateScope regex).
        with self.assertRaises(ClientBadData):
            self._ngts_conn(tsg_id="123")

    def test_ngts_rejects_malformed_scope(self):
        with self.assertRaises(ClientBadData):
            self._ngts_conn(scope="1000000001", tsg_id=None)  # missing tsg_id: prefix
        with self.assertRaises(ClientBadData):
            self._ngts_conn(scope="tsg_id:notdigits", tsg_id=None)

    def test_ngts_scope_is_anchored(self):
        # fullmatch (not search): too-many digits or surrounding garbage must be rejected.
        with self.assertRaises(ClientBadData):
            self._ngts_conn(scope="tsg_id:10000000011", tsg_id=None)  # 11 digits
        with self.assertRaises(ClientBadData):
            self._ngts_conn(scope="x tsg_id:1000000001 x", tsg_id=None)  # embedded

    def test_ngts_token_url_forced_to_https(self):
        # Credentials are sent to token_url via Basic auth, so an http:// URL is upgraded.
        conn = self._ngts_conn(token_url="http://auth.example.com/oauth2/token")
        self.assertEqual(conn._token_url, "https://auth.example.com/oauth2/token")
        # A scheme-less URL is assumed to be https.
        conn = self._ngts_conn(token_url="auth.example.com/oauth2/token")
        self.assertEqual(conn._token_url, "https://auth.example.com/oauth2/token")

    def test_ngts_token_url_fallback_warns(self):
        # Omitting token_url silently used to be impossible (it errored); now it defaults, so the
        # fallback must be logged - a non-prod tenant whose token_url is unset would otherwise send
        # its credentials to production unnoticed.
        with self.assertLogs("vcert.connection-ngts", level="WARNING") as cm:
            self._ngts_conn(token_url=None)
        self.assertTrue(any("defaulting to the production endpoint" in m for m in cm.output))

    def test_ngts_token_url_untrusted_host_warns(self):
        # token_url is a credential sink; a host outside the trusted Palo Alto domain is flagged.
        with self.assertLogs("vcert.connection-ngts", level="WARNING") as cm:
            self._ngts_conn(token_url="https://auth.evil.example.com/oauth2/token")
        self.assertTrue(any("is outside" in m and TRUSTED_TOKEN_HOST_SUFFIX in m for m in cm.output))

    def test_ngts_trusted_token_host_does_not_warn(self):
        # A token_url inside paloaltonetworks.com (prod or documented non-prod) is not flagged.
        # (assertNoLogs is 3.10+; collect records manually so this also runs on 3.9.)
        records = []
        handler = logging.Handler()
        handler.setLevel(logging.WARNING)
        handler.emit = records.append
        ngts_log = logging.getLogger("vcert.connection-ngts")
        ngts_log.addHandler(handler)
        try:
            for url in ("https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token",
                        "https://auth.dev.appsvc.paloaltonetworks.com/auth/v1/oauth2/access_token"):
                self._ngts_conn(token_url=url)
        finally:
            ngts_log.removeHandler(handler)
        self.assertEqual([], [r.getMessage() for r in records])

    def test_ngts_get_access_token(self):
        conn = self._ngts_conn()
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {
            'access_token': 'abc.def.ghi',
            'token_type': 'Bearer',
            'expires_in': 900,
            'scope': 'tsg_id:1000000001',
        }
        with mock.patch('vcert.connection_ngts.requests.post', return_value=fake_resp) as post:
            token = conn._get_access_token()

        self.assertEqual(token, 'abc.def.ghi')
        self.assertEqual(conn._access_token, 'abc.def.ghi')
        self.assertIsNotNone(conn._token_expires)
        # client_id/client_secret go through HTTP Basic auth; the body carries grant_type + scope.
        _, kwargs = post.call_args
        self.assertEqual(kwargs['auth'], ('cid', 'csecret'))
        self.assertEqual(kwargs['data']['grant_type'], 'client_credentials')
        self.assertEqual(kwargs['data']['scope'], 'tsg_id:1000000001')

    def test_ngts_access_token_rejects_non_bearer(self):
        conn = self._ngts_conn()
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {'access_token': 'x', 'token_type': 'mac', 'expires_in': 900}
        with mock.patch('vcert.connection_ngts.requests.post', return_value=fake_resp):
            with self.assertRaises(ServerUnexptedBehavior):
                conn._get_access_token()

    def test_ngts_auth_header_is_bearer(self):
        conn = self._ngts_conn(access_token='pre.issued.token', token_url=None)
        headers = conn._auth_headers('application/json')
        self.assertEqual(headers['Authorization'], 'Bearer pre.issued.token')
        self.assertNotIn('tppl-api-key', headers)

    def test_ngts_get_sends_bearer_header(self):
        conn = self._ngts_conn(access_token='pre.issued.token', token_url=None)
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.headers = {'content-type': 'application/json'}
        fake_resp.json.return_value = {}
        with mock.patch('vcert.connection_ngts.requests.get', return_value=fake_resp) as get:
            conn._get("v1/certificateissuingtemplates")
        _, kwargs = get.call_args
        self.assertEqual(kwargs['headers']['Authorization'], 'Bearer pre.issued.token')

    # -- NGTS workspaces (offline) ------------------------------------------------------------
    #
    # A workspace is orthogonal to the zone: it never appears in the zone string, the URL path or
    # a request body, only as a `workspace_id` query parameter.

    def test_with_workspace_id_no_workspace_leaves_url_untouched(self):
        # The regression that matters most: existing callers pass no workspace, so their URLs must
        # be byte-for-byte what they were before workspaces existed.
        for url in ("https://api.example.com/ngts/outagedetection/v1/certificaterequests",
                    "https://api.example.com/ngts/x?chainOrder=EE_FIRST&format=PEM"):
            self.assertEqual(_with_workspace_id(url, ""), url)
            self.assertEqual(_with_workspace_id(url, None), url)

    def test_with_workspace_id_appends_to_url_without_query(self):
        self.assertEqual(_with_workspace_id("https://api.example.com/ngts/v1/x", "1234567890"),
                         "https://api.example.com/ngts/v1/x?workspace_id=1234567890")

    def test_with_workspace_id_preserves_existing_query(self):
        # retrieve_cert hand-builds ?chainOrder=...&format=PEM; those must survive.
        self.assertEqual(
            _with_workspace_id("https://api.example.com/ngts/v1/x?chainOrder=EE_FIRST&format=PEM", "7"),
            "https://api.example.com/ngts/v1/x?chainOrder=EE_FIRST&format=PEM&workspace_id=7")

    def test_with_workspace_id_is_idempotent(self):
        once = _with_workspace_id("https://api.example.com/ngts/v1/x?a=b", "7")
        self.assertEqual(_with_workspace_id(once, "7"), once)

    def test_with_workspace_id_overwrites_existing_workspace(self):
        self.assertEqual(_with_workspace_id("https://api.example.com/ngts/v1/x?workspace_id=1", "2"),
                         "https://api.example.com/ngts/v1/x?workspace_id=2")

    def test_with_workspace_id_preserves_percent_encoding(self):
        # Existing values must be kept byte-for-byte, not re-encoded (%20 must not become +).
        self.assertEqual(_with_workspace_id("https://api.example.com/ngts/v1/x?q=a%20b&r=c+d&e=", "7"),
                         "https://api.example.com/ngts/v1/x?q=a%20b&r=c+d&e=&workspace_id=7")

    def test_ngts_workspace_accepts_numeric_ids(self):
        # A uint32 rendered as a string: 1 to 10 digits, at most 4294967295.
        for workspace in ("7", "1234567890", "4294967295"):
            self.assertEqual(self._ngts_conn(workspace=workspace)._workspace, workspace)

    def test_ngts_workspace_defaults_to_none(self):
        self.assertIsNone(self._ngts_conn()._workspace)

    def test_ngts_workspace_rejects_non_numeric_ids(self):
        # A workspace is identified by its numeric ID, never its name.
        for bad in ("12345678901", "4294967296", "9999999999", "my-workspace", "123abc", "-1", " 7"):
            with self.assertRaises(ClientBadData):
                self._ngts_conn(workspace=bad)

    def test_ngts_workspace_rejects_falsy_and_non_string_values(self):
        # Only None means "no workspace"; other falsy or non-string values must raise, not vanish.
        for bad in ("", 0, False, 7):
            with self.assertRaises(ClientBadData):
                self._ngts_conn(workspace=bad)
            with self.assertRaises(ClientBadData):
                self._ngts_conn().set_workspace(bad)

    def test_ngts_set_workspace_can_clear(self):
        conn = self._ngts_conn(workspace="7")
        conn.set_workspace(None)
        self.assertIsNone(conn._workspace)
        self.assertNotIn("workspace_id", conn._resolve_url("v1/certificateissuingtemplates"))

    def test_ngts_get_sends_workspace(self):
        conn = self._ngts_conn(access_token='pre.issued.token', token_url=None, workspace='1234567890')
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.headers = {'content-type': 'application/json'}
        fake_resp.json.return_value = {}
        with mock.patch('vcert.connection_ngts.requests.get', return_value=fake_resp) as get:
            conn._get("v1/certificateissuingtemplates")
        args, _ = get.call_args
        self.assertEqual(args[0], f"{DEFAULT_API_URL}/v1/certificateissuingtemplates"
                                  f"?workspace_id=1234567890")

    def test_ngts_get_sends_workspace_alongside_existing_query(self):
        # The retrieve_cert path: Cloud appends its own query before _get sees the URL.
        conn = self._ngts_conn(access_token='pre.issued.token', token_url=None, workspace='7')
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.headers = {'content-type': 'application/json'}
        fake_resp.json.return_value = {}
        with mock.patch('vcert.connection_ngts.requests.get', return_value=fake_resp) as get:
            conn._get("outagedetection/v1/certificates/abc/contents?chainOrder=EE_FIRST&format=PEM")
        args, _ = get.call_args
        self.assertEqual(args[0], f"{DEFAULT_API_URL}/outagedetection/v1/certificates/abc/contents"
                                  f"?chainOrder=EE_FIRST&format=PEM&workspace_id=7")

    def test_ngts_get_params_cannot_duplicate_workspace(self):
        # The connection's workspace is already in the URL; a workspace_id in params is dropped so
        # the request never carries two values. Other params pass through.
        conn = self._ngts_conn(access_token='pre.issued.token', token_url=None, workspace='7')
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.headers = {'content-type': 'application/json'}
        fake_resp.json.return_value = {}
        with mock.patch('vcert.connection_ngts.requests.get', return_value=fake_resp) as get:
            conn._get("v1/x", params={'workspace_id': '9', 'a': 'b'})
        args, kwargs = get.call_args
        self.assertEqual(args[0], f"{DEFAULT_API_URL}/v1/x?workspace_id=7")
        self.assertEqual(kwargs['params'], {'a': 'b'})

    def test_ngts_post_and_put_send_workspace(self):
        # _post also covers GraphQL (CloudConnection._graphql posts through it), so REST and
        # GraphQL share this single choke point.
        conn = self._ngts_conn(access_token='pre.issued.token', token_url=None, workspace='7')
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.headers = {'content-type': 'application/json'}
        fake_resp.json.return_value = {}
        with mock.patch('vcert.connection_ngts.requests.post', return_value=fake_resp) as post:
            conn._post(URLS.CERTIFICATE_REQUESTS, data={})
        self.assertEqual(post.call_args[0][0],
                         f"{DEFAULT_API_URL}/{URLS.CERTIFICATE_REQUESTS}?workspace_id=7")
        with mock.patch('vcert.connection_ngts.requests.put', return_value=fake_resp) as put:
            conn._put(URLS.ISSUING_TEMPLATES_UPDATE.format("cit-id"), data={})
        self.assertEqual(put.call_args[0][0],
                         f"{DEFAULT_API_URL}/v1/certificateissuingtemplates/cit-id?workspace_id=7")

    def test_ngts_requests_omit_workspace_when_unset(self):
        # Complements the helper-level check: no workspace means no query parameter is added at
        # the verb level either.
        conn = self._ngts_conn(access_token='pre.issued.token', token_url=None)
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.headers = {'content-type': 'application/json'}
        fake_resp.json.return_value = {}
        with mock.patch('vcert.connection_ngts.requests.get', return_value=fake_resp) as get:
            conn._get("v1/certificateissuingtemplates")
        self.assertEqual(get.call_args[0][0], f"{DEFAULT_API_URL}/v1/certificateissuingtemplates")

    def test_ngts_access_token_request_does_not_send_workspace(self):
        # The token endpoint ignores workspace_id (tokens minted with and without it carry identical
        # claims), so sending it would only imply a scoping that does not happen.
        conn = self._ngts_conn(workspace='1234567890')
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {'access_token': 'a.b.c', 'token_type': 'Bearer', 'expires_in': 900}
        with mock.patch('vcert.connection_ngts.requests.post', return_value=fake_resp) as post:
            conn._get_access_token()
        self.assertEqual(post.call_args[0][0], "https://auth.example.com/oauth2/token")

    def test_ngts_access_token_request_preserves_token_url_query(self):
        conn = self._ngts_conn(token_url="https://auth.example.com/oauth2/token?foo=bar", workspace='7')
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {'access_token': 'a.b.c', 'token_type': 'Bearer', 'expires_in': 900}
        with mock.patch('vcert.connection_ngts.requests.post', return_value=fake_resp) as post:
            conn._get_access_token()
        self.assertEqual(post.call_args[0][0], "https://auth.example.com/oauth2/token?foo=bar")

    def test_ngts_access_token_request_omits_workspace_when_unset(self):
        conn = self._ngts_conn()
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {'access_token': 'a.b.c', 'token_type': 'Bearer', 'expires_in': 900}
        with mock.patch('vcert.connection_ngts.requests.post', return_value=fake_resp) as post:
            conn._get_access_token()
        self.assertEqual(post.call_args[0][0], "https://auth.example.com/oauth2/token")

    def test_ngts_set_policy_rejected_within_workspace(self):
        # Issuing templates are tenant-owned and read-only inside a workspace, so set_policy must
        # fail locally with a clear error rather than sending a request NGTS will reject (403/1002).
        conn = self._ngts_conn(access_token='pre.issued.token', token_url=None, workspace='7')
        ps = PolicySpecification()
        ps.policy = Policy(domains=["venafi.example"])
        with mock.patch('vcert.connection_ngts.requests.get') as get, \
                mock.patch('vcert.connection_ngts.requests.post') as post, \
                mock.patch('vcert.connection_ngts.requests.put') as put:
            with self.assertRaises(ClientBadData) as cm:
                conn.set_policy("MyTemplate", ps)
        self.assertIn("workspace", str(cm.exception))
        # Nothing may reach the network.
        get.assert_not_called()
        post.assert_not_called()
        put.assert_not_called()

    def test_ngts_get_policy_allowed_within_workspace(self):
        # The read side stays available in a workspace (templates are read-only there, not hidden).
        conn = self._ngts_conn(access_token='pre.issued.token', token_url=None, workspace='7')
        with mock.patch.object(conn, '_get_cit_or_fail', return_value={}) as get_cit, \
                mock.patch.object(conn, '_parse_policy_response_to_object'), \
                mock.patch.object(conn, '_get_ca_info', return_value=mock.MagicMock()), \
                mock.patch('vcert.connection_ngts.build_policy_spec', return_value="spec"):
            self.assertEqual(conn.get_policy("MyTemplate"), "spec")
        get_cit.assert_called_once_with("MyTemplate")

    def test_venafi_connection_passes_workspace_to_ngts(self):
        # Both NGTS paths: explicit platform, and auto-detection via client_id + client_secret.
        conn = venafi_connection(platform=VenafiPlatform.NGTS, client_id="cid", client_secret="csecret",
                                 tsg_id="1000000001", workspace="7")
        self.assertEqual(conn._workspace, "7")
        conn = venafi_connection(client_id="cid", client_secret="csecret", tsg_id="1000000001", workspace="7")
        self.assertEqual(conn._workspace, "7")

    def test_venafi_connection_rejects_workspace_for_non_ngts(self):
        # A workspace on a non-NGTS connector is an error, not a no-op.
        with self.assertRaises(VenafiError):
            venafi_connection(platform=VenafiPlatform.VAAS, api_key="key", workspace="7")
        with self.assertRaises(VenafiError):
            venafi_connection(platform=VenafiPlatform.TPP, url="https://tpp.example.com",
                              access_token="tok", workspace="7")
        with self.assertRaises(VenafiError):
            venafi_connection(fake=True, workspace="7")
        # A falsy workspace is still a workspace: it must not slip past the platform check.
        with self.assertRaises(VenafiError):
            venafi_connection(platform=VenafiPlatform.VAAS, api_key="key", workspace="")

    def test_venafi_connection_rejects_workspace_when_client_creds_do_not_select_ngts(self):
        # client_id + client_secret only imply NGTS when nothing overrides them: an explicit
        # non-NGTS platform, or fake=True (checked first during auto-detection), wins. The
        # workspace would be silently dropped in those cases, so it must raise instead.
        creds = dict(client_id="cid", client_secret="csecret", tsg_id="1000000001")
        with self.assertRaises(VenafiError):
            venafi_connection(platform=VenafiPlatform.VAAS, api_key="key", workspace="7", **creds)
        with self.assertRaises(VenafiError):
            venafi_connection(platform=VenafiPlatform.FAKE, workspace="7", **creds)
        with self.assertRaises(VenafiError):
            venafi_connection(fake=True, workspace="7", **creds)

    # -- NGTS policy management (offline) -----------------------------------------------------
    #
    # NGTS reuses Cloud's CIT/CA/policy-spec helpers (validate_policy_spec, build_cit_request,
    # build_policy_spec - already covered by tests/test_pm.py) and only differs in the
    # NGTS-specific delta: CIT-only zone, the global certificateissuingtemplates endpoint, and
    # NO Application/owner layer. These tests pin that delta. We mock at the helper-method
    # boundary so we exercise the NGTS orchestration without a live backend.

    @staticmethod
    def _ngts_policy_spec():
        ps = PolicySpecification()
        ps.policy = Policy()
        ps.policy.certificate_authority = "DIGICERT\\acct-key\\Product"
        return ps

    def test_ngts_set_policy_creates_cit_on_global_endpoint(self):
        # No existing CIT -> POST to the global issuing-templates endpoint, named by the zone.
        conn = self._ngts_conn(access_token='t', token_url=None)
        with mock.patch.object(conn, '_get_ca_details', return_value=CertificateAuthorityDetails('po-1', 'org-1')), \
                mock.patch('vcert.connection_ngts.validate_policy_spec'), \
                mock.patch('vcert.connection_ngts.build_cit_request', return_value={}), \
                mock.patch.object(conn, '_get_cit', return_value=None), \
                mock.patch.object(conn, '_post', return_value=(201, {})) as post, \
                mock.patch.object(conn, '_put') as put:
            conn.set_policy("my-template", self._ngts_policy_spec())

        post.assert_called_once()
        url, = post.call_args[0][:1]
        self.assertEqual(url, URLS.ISSUING_TEMPLATES)
        self.assertEqual(post.call_args[0][1]['name'], "my-template")
        put.assert_not_called()

    def test_ngts_set_policy_updates_existing_cit(self):
        # Existing CIT -> PUT to the per-id update endpoint, no create.
        conn = self._ngts_conn(access_token='t', token_url=None)
        with mock.patch.object(conn, '_get_ca_details', return_value=CertificateAuthorityDetails('po-1', 'org-1')), \
                mock.patch('vcert.connection_ngts.validate_policy_spec'), \
                mock.patch('vcert.connection_ngts.build_cit_request', return_value={}), \
                mock.patch.object(conn, '_get_cit', return_value={'id': 'cit-123', 'name': 'my-template'}), \
                mock.patch.object(conn, '_put', return_value=(200, {})) as put, \
                mock.patch.object(conn, '_post') as post:
            conn.set_policy("my-template", self._ngts_policy_spec())

        put.assert_called_once()
        self.assertEqual(put.call_args[0][0], URLS.ISSUING_TEMPLATES_UPDATE.format('cit-123'))
        post.assert_not_called()

    def test_ngts_set_policy_never_touches_application_endpoints(self):
        # The Application/owner layer (Cloud-only) must never be exercised on NGTS.
        conn = self._ngts_conn(access_token='t', token_url=None)
        with mock.patch.object(conn, '_get_ca_details', return_value=CertificateAuthorityDetails('po-1', 'org-1')), \
                mock.patch('vcert.connection_ngts.validate_policy_spec'), \
                mock.patch('vcert.connection_ngts.build_cit_request', return_value={}), \
                mock.patch.object(conn, '_get_cit', return_value=None), \
                mock.patch.object(conn, '_post', return_value=(201, {})), \
                mock.patch.object(conn, '_put'), \
                mock.patch.object(conn, '_get_user_details') as user_details, \
                mock.patch.object(conn, '_get_app_details_by_name') as app_details, \
                mock.patch.object(conn, 'resolve_owners') as resolve_owners:
            conn.set_policy("my-template", self._ngts_policy_spec())

        user_details.assert_not_called()
        app_details.assert_not_called()
        resolve_owners.assert_not_called()

    def test_ngts_set_policy_defaults_ca_when_absent(self):
        # Parity with Go NGTS: an unset certificate_authority defaults to DEFAULT_CA.
        conn = self._ngts_conn(access_token='t', token_url=None)
        ps = PolicySpecification()
        ps.policy = Policy()  # certificate_authority left as None
        with mock.patch.object(conn, '_get_ca_details',
                               return_value=CertificateAuthorityDetails('po-1', 'org-1')) as ca_details, \
                mock.patch('vcert.connection_ngts.validate_policy_spec'), \
                mock.patch('vcert.connection_ngts.build_cit_request', return_value={}), \
                mock.patch.object(conn, '_get_cit', return_value=None), \
                mock.patch.object(conn, '_post', return_value=(201, {})), \
                mock.patch.object(conn, '_put'):
            conn.set_policy("my-template", ps)

        ca_details.assert_called_once_with(DEFAULT_CA)
        self.assertEqual(ps.policy.certificate_authority, DEFAULT_CA)

    def test_ngts_get_policy_builds_spec_without_owners(self):
        # get_policy builds a real PolicySpecification from the CIT + CA info and, unlike Cloud,
        # never resolves Application owners (none exist on NGTS) -> users/owners stay empty.
        conn = self._ngts_conn(access_token='t', token_url=None)
        cit_dict = {
            'id': 'cit-123',
            'name': 'my-template',
            'certificateAuthority': 'DIGICERT',
            'certificateAuthorityAccountId': 'acct-1',
            'certificateAuthorityProductOptionId': 'po-1',
            'subjectCNRegexes': ['.*\\.example\\.com'],
            'sanRegexes': ['.*\\.example\\.com'],
            'keyReuse': False,
            'validityPeriod': 'P90D',
            'csrUploadAllowed': True,
            'keyGeneratedByVenafiAllowed': True,
            'keyTypes': [{'keyType': 'RSA', 'keyLengths': [2048]}],
        }
        info = CertificateAuthorityInfo('DIGICERT', 'acct-key', 'Product')
        with mock.patch.object(conn, '_get_cit', return_value=cit_dict), \
                mock.patch.object(conn, '_get_ca_info', return_value=info), \
                mock.patch.object(conn, 'resolve_cloud_owners_names') as resolve_owners:
            ps = conn.get_policy("my-template")

        resolve_owners.assert_not_called()
        self.assertIsInstance(ps, PolicySpecification)
        self.assertEqual(ps.policy.max_valid_days, 90)
        self.assertEqual(ps.policy.certificate_authority, "DIGICERT\\acct-key\\Product")
        self.assertEqual(ps.users, [])
        self.assertEqual(ps.owners, [])

    def test_ngts_get_policy_missing_cit_raises(self):
        conn = self._ngts_conn(access_token='t', token_url=None)
        with mock.patch.object(conn, '_get_cit', return_value=None):
            with self.assertRaises(VenafiError):
                conn.get_policy("does-not-exist")

    # -- NGTS service-generated CSR (offline) -------------------------------------------------
    #
    # Regression guard for the "Invalid Zone [...]. The zone format is incorrect" bug: on a bare
    # CIT-alias zone, csr_origin=service used to fall through to Cloud's _get_policy ->
    # _get_template_by_id -> _parse_zone (backslash split) and then resolve_cloud_owners_names ->
    # _get_app_details_by_name (Application API NGTS has no layer for). NGTS now overrides the
    # PRIVATE _get_policy, so the service path resolves the CIT the CIT-only, owner-free way.

    @staticmethod
    def _ngts_cit_dict(name="openssl-360d-max", cn_regexes=None):
        return {
            'id': 'cit-123',
            'name': name,
            'certificateAuthority': 'DIGICERT',
            'certificateAuthorityAccountId': 'acct-1',
            'certificateAuthorityProductOptionId': 'po-1',
            'subjectCNRegexes': cn_regexes or ['.*'],
            'sanRegexes': ['.*'],
            'keyReuse': False,
            'validityPeriod': 'P90D',
            'csrUploadAllowed': True,
            'keyGeneratedByVenafiAllowed': True,
            'keyTypes': [{'keyType': 'RSA', 'keyLengths': [2048, 4096]}],
        }

    def test_ngts_service_csr_uses_cit_only_zone(self):
        # THE regression test: a bare CIT-alias zone must NOT raise "zone format is incorrect", and
        # the owner-resolution landmine must stay dead.
        conn = self._ngts_conn(access_token='t', token_url=None)
        info = CertificateAuthorityInfo('DIGICERT', 'acct-key', 'Product')
        captured = {}

        def fake_post(url, data=None):
            captured['url'] = url
            captured['data'] = data
            return HTTPStatus.CREATED, {'certificateRequests': [{'id': 'req-1', 'certificateIds': ['c1']}]}

        req = CertificateRequest(common_name="host.example.com", csr_origin=CSR_ORIGIN_SERVICE)
        with mock.patch.object(conn, '_get_cit', return_value=self._ngts_cit_dict()), \
                mock.patch.object(conn, '_get_ca_info', return_value=info), \
                mock.patch.object(conn, '_post', side_effect=fake_post), \
                mock.patch.object(conn, 'resolve_cloud_owners_names') as resolve_owners:
            result = conn.request_cert(req, "openssl-360d-max")  # bare CIT alias, no backslash

        self.assertTrue(result)
        body = captured['data']
        self.assertTrue(body.get('isVaaSGenerated'))
        self.assertIn('applicationServerTypeId', body)
        self.assertEqual(body.get('certificateIssuingTemplateId'), 'cit-123')
        self.assertNotIn('applicationId', body)              # NGTS has no Application layer
        self.assertNotIn('certificateSigningRequest', body)  # service-generated: server makes the CSR
        resolve_owners.assert_not_called()                   # owner-resolution landmine must stay dead
        self.assertEqual(req.id, 'req-1')
        # Assert the csrAttributes CONTENTS, not just the key's presence: a build that dropped or
        # mangled the CN would still leave the key in place.
        self.assertEqual(body['csrAttributes'][CSR_ATTR_CN], 'host.example.com')

    def test_ngts_service_csr_includes_ip_only_sans(self):
        # Regression guard for the SAN-gating bug: the service-CSR csrAttributes builder used to nest
        # the whole subjectAlternativeNamesByType map under "if len(san_dns) > 0", silently dropping
        # IP/email/URI-only SANs. Each SAN type must now be emitted independently (Go parity).
        conn = self._ngts_conn(access_token='t', token_url=None)
        info = CertificateAuthorityInfo('DIGICERT', 'acct-key', 'Product')
        captured = {}

        def fake_post(url, data=None):
            captured['data'] = data
            return HTTPStatus.CREATED, {'certificateRequests': [{'id': 'req-1', 'certificateIds': ['c1']}]}

        req = CertificateRequest(common_name="host.example.com", csr_origin=CSR_ORIGIN_SERVICE)
        req.ip_addresses = ['10.0.0.5']  # IP SAN only; no DNS SAN
        with mock.patch.object(conn, '_get_cit', return_value=self._ngts_cit_dict()), \
                mock.patch.object(conn, '_get_ca_info', return_value=info), \
                mock.patch.object(conn, '_post', side_effect=fake_post), \
                mock.patch.object(conn, 'resolve_cloud_owners_names'):
            conn.request_cert(req, "openssl-360d-max")

        sans = captured['data']['csrAttributes'][CSR_ATTR_SANS_BY_TYPE]
        self.assertEqual(sans[CSR_ATTR_SANS_IP_ADDR], ['10.0.0.5'])

    def test_ngts_private_get_policy_is_cit_only_and_ownerless(self):
        # The PRIVATE _get_policy (used by the service-CSR path) resolves via the CIT-only path,
        # never resolves owners, and honours subject_cn_to_str (the service path passes False).
        conn = self._ngts_conn(access_token='t', token_url=None)
        info = CertificateAuthorityInfo('DIGICERT', 'acct-key', 'Product')

        def get_policy(subject_cn_to_str):
            with mock.patch.object(conn, '_get_cit',
                                   return_value=self._ngts_cit_dict(name='my-template',
                                                                    cn_regexes=['.*\\.example\\.com'])), \
                    mock.patch.object(conn, '_get_ca_info', return_value=info), \
                    mock.patch.object(conn, 'resolve_cloud_owners_names') as resolve_owners:
                ps = conn._get_policy("my-template", subject_cn_to_str=subject_cn_to_str)
            resolve_owners.assert_not_called()  # no Application owners on NGTS, either way
            return ps

        # subject_cn_to_str=False (the service-CSR path): domains stay the RAW regexes so the
        # inherited CN-vs-policy validation in _get_service_generated_csr_attr can re.match them.
        ps_false = get_policy(subject_cn_to_str=False)
        self.assertIsInstance(ps_false, PolicySpecification)
        self.assertEqual(ps_false.policy.domains, ['.*\\.example\\.com'])

        # subject_cn_to_str=True (the public get_policy path): the regex escaping is stripped to a
        # human-readable domain string. This is what proves the argument is actually honoured.
        ps_true = get_policy(subject_cn_to_str=True)
        self.assertEqual(ps_true.policy.domains, ['.*.example.com'])

    def test_ngts_service_csr_missing_cit_raises_clean_error(self):
        # An unknown CIT alias must fail with the NGTS "issuing template not found" error, not a
        # zone-format error. Two paths need covering:
        conn = self._ngts_conn(access_token='t', token_url=None)

        # (1) The NEW _get_policy override's own missing-CIT branch (this is the code the service-CSR
        #     path reaches via _get_service_generated_csr_attr). Call it directly: request_cert would
        #     short-circuit at its earlier _get_cit_or_fail and never enter _get_policy.
        with mock.patch.object(conn, '_get_cit', return_value=None):
            with self.assertRaises(VenafiError) as ctx:
                conn._get_policy("no-such-cit", subject_cn_to_str=False)
        self.assertIn("issuing template not found", str(ctx.exception))
        self.assertNotIn("zone format", str(ctx.exception))

        # (2) End-to-end request_cert also surfaces a clean error (from its line-327 guard), never a
        #     zone-format error.
        req = CertificateRequest(common_name="host.example.com", csr_origin=CSR_ORIGIN_SERVICE)
        with mock.patch.object(conn, '_get_cit', return_value=None):
            with self.assertRaises(VenafiError) as ctx:
                conn.request_cert(req, "no-such-cit")
        self.assertNotIn("zone format", str(ctx.exception))

    def test_service_generated_retrieve_encodes_passphrase_to_bytes(self):
        # Regression: the passphrase encryption requires bytes, but request.key_password is a str.
        # Without encoding, service-generated-CSR retrieval raised "TypeError: input message
        # must be bytes" (verified live on NGTS). The retrieve path is inherited from Cloud, so
        # this also covers VaaS service-generated CSR. A real NaCl key pair is used, so the sent
        # value must open to the passphrase bytes.
        conn = self._ngts_conn(access_token='t', token_url=None)
        private_key = PrivateKey.generate()
        dek = EdgeEncryptionKey({'key': base64.b64encode(bytes(private_key.public_key)).decode('utf-8'),
                                 'keyAlgorithm': "ED25519"})
        req = CertificateRequest(common_name="x.example.com", csr_origin=CSR_ORIGIN_SERVICE)
        req.key_password = "s3cret"
        req.cert_guid = "guid-1"

        def retrieve():
            with mock.patch('vcert.connection_cloud.zip_to_pem', return_value=("CERT", "CHAIN", "KEY")), \
                    mock.patch.object(conn, '_post', return_value=(HTTPStatus.OK, b'zipdata')) as post:
                cert = conn._retrieve_service_generated_cert(req, dek)
            sent = post.call_args[1]['data']['encryptedPrivateKeyPassphrase']
            return cert, SealedBox(private_key).decrypt(base64.b64decode(sent))

        cert, passphrase = retrieve()
        self.assertEqual(passphrase, b"s3cret")  # encrypted as bytes -> no TypeError
        self.assertEqual(cert.cert, "CERT")

        # None passphrase must not blow up either (encodes to empty bytes).
        req.key_password = None
        _, passphrase = retrieve()
        self.assertEqual(passphrase, b"")

    # -- Cloud / NGTS renew key handling (offline) --------------------------------------------
    #
    # renew_cert (reuse_key=False, no caller CSR) used to hardcode KeyType(RSA, c['keyStrength']),
    # which downgraded ECDSA certs and raised KeyError on EC certs (no keyStrength), and it rebuilt
    # the CSR from a possibly-stale in-memory key. reuse_key=True without a CSR used to raise.

    @staticmethod
    def _mock_ngts_renew(conn, cert_detail):
        """Patch the three network calls renew_cert makes; return a dict that captures the POST body."""
        posted = {}

        def fake_post(url, data=None, **kwargs):
            posted['d'] = data
            return HTTPStatus.CREATED, {'certificateRequests': [{'id': 'new-req'}]}

        status_resp = mock.Mock(certificateIds=['managed-1'], citId='cit-1', applicationId='app-1', csrId='req-1')
        conn._get_cert_status = mock.Mock(return_value=status_resp)
        conn._get = mock.Mock(return_value=(HTTPStatus.OK, cert_detail))
        conn._post = mock.Mock(side_effect=fake_post)
        return posted

    def test_ngts_renew_preserves_ec_key_type(self):
        conn = self._ngts_conn(access_token='t', token_url=None)
        posted = self._mock_ngts_renew(conn, {'certificateRequestId': 'req-1', 'subjectCN': ['x.vfidev.com'],
                                              'encryptionType': 'EC', 'keyCurve': 'P384'})
        conn.renew_cert(CertificateRequest(cert_id='req-1'))
        csr = x509.load_pem_x509_csr(posted['d']['certificateSigningRequest'].encode(), default_backend())
        self.assertEqual(csr.public_key().curve.name, 'secp384r1')  # not downgraded to RSA
        self.assertFalse(posted['d']['reuseCSR'])

    def test_ngts_renew_no_reuse_mints_fresh_key(self):
        conn = self._ngts_conn(access_token='t', token_url=None)
        # A request object reused from the initial enroll already carries a private key.
        req = CertificateRequest(cert_id='req-1', common_name='x.vfidev.com', key_type=KeyType(KeyType.RSA, 2048))
        req.build_csr()
        original_n = x509.load_pem_x509_csr(req.csr.encode(), default_backend()).public_key().public_numbers().n
        posted = self._mock_ngts_renew(conn, {'certificateRequestId': 'req-1', 'subjectCN': ['x.vfidev.com'],
                                              'encryptionType': 'RSA', 'keyStrength': 2048})
        conn.renew_cert(req)
        renewed_n = x509.load_pem_x509_csr(posted['d']['certificateSigningRequest'].encode(),
                                           default_backend()).public_key().public_numbers().n
        self.assertNotEqual(renewed_n, original_n)  # a fresh key was generated, not the stale one re-sent

    def test_ngts_renew_reuse_key_no_csr_sends_reusecsr(self):
        conn = self._ngts_conn(access_token='t', token_url=None)
        posted = self._mock_ngts_renew(conn, {'certificateRequestId': 'req-1'})
        conn.renew_cert(CertificateRequest(cert_id='req-1'), reuse_key=True)  # no caller CSR -> must not raise
        self.assertTrue(posted['d']['reuseCSR'])
        self.assertNotIn('certificateSigningRequest', posted['d'])

    def test_key_type_from_prev_cert(self):
        f = CloudConnection._key_type_from_prev_cert
        self.assertEqual(f({'encryptionType': 'RSA', 'keyStrength': 4096}), KeyType(KeyType.RSA, 4096))
        self.assertEqual(f({'encryptionType': 'EC', 'keyCurve': 'P256'}), KeyType(KeyType.ECDSA, 'p256'))
        self.assertEqual(f({}), KeyType(KeyType.RSA, 2048))                       # unknown -> safe default
        self.assertEqual(f({'encryptionType': 'RSA', 'keyStrength': 1024}), KeyType(KeyType.RSA, 2048))  # unsupported size -> default

    # -- NGTS retire by id (offline) ----------------------------------------------------------
    #
    # NGTS request.id is a certificateRequestId, but the retirement endpoint expects the managed
    # certificate id; passing the request id directly returns HTTP 500 (code 1000). The NGTS override
    # resolves it via the request status first, and falls back to using the id as-is when it is not a
    # request id (already a managed cert id).

    def test_ngts_retire_by_id_resolves_request_id_to_managed_cert_id(self):
        conn = self._ngts_conn(access_token='t', token_url=None)
        posted = {}

        def fake_post(url, data=None, **kwargs):
            posted['url'] = url
            posted['data'] = data
            return HTTPStatus.OK, {'ok': True}

        with mock.patch.object(conn, '_get_cert_status',
                               return_value=mock.Mock(certificateIds=['managed-guid-1'])) as gcs, \
                mock.patch.object(conn, '_post', side_effect=fake_post):
            result = conn.retire_cert(CertificateRequest(cert_id='request-id-1'))
        self.assertTrue(result)
        self.assertEqual(gcs.call_args.args[0].id, 'request-id-1')          # resolved from the request id
        self.assertEqual(posted['url'], URLS.CERTIFICATE_RETIRE)
        self.assertEqual(posted['data'], {'certificateIds': ['managed-guid-1']})  # managed id, not the request id

    def test_ngts_retire_by_id_falls_back_when_not_a_request_id(self):
        conn = self._ngts_conn(access_token='t', token_url=None)
        posted = {}

        def fake_post(url, data=None, **kwargs):
            posted['data'] = data
            return HTTPStatus.OK, {'ok': True}

        with mock.patch.object(conn, '_get_cert_status', side_effect=VenafiConnectionError("404")), \
                mock.patch.object(conn, '_post', side_effect=fake_post):
            result = conn.retire_cert(CertificateRequest(cert_id='already-managed-id'))
        self.assertTrue(result)
        self.assertEqual(posted['data'], {'certificateIds': ['already-managed-id']})

    # -- Cloud / NGTS revoke (offline) --------------------------------------------------------
    #
    # Cloud and NGTS revoke via the GraphQL CA-operations `revokeCertificate` mutation (no REST
    # endpoint). `revoke_cert` + `_graphql` live on CloudConnection; NGTS inherits them unchanged
    # and only differs in transport (Bearer auth + strata host), which the boundary tests pin.
    # The logic tests patch `_graphql`/`_post`; the boundary tests patch `requests.post`.

    @staticmethod
    def _cloud_conn(**kwargs):
        defaults = dict(token="apikey", url="https://api.venafi.cloud/")
        defaults.update(kwargs)
        return CloudConnection(**defaults)

    @staticmethod
    def _revoke_data(status="SUBMITTED", error=None, approval=None, fingerprint="AABB", cid="cid", serial="01"):
        # The inner `data` object _graphql returns (after unwrapping the GraphQL envelope).
        return {
            "revokeCertificate": {
                "id": cid,
                "fingerprint": fingerprint,
                "serialNumber": serial,
                "revocation": {"status": status, "error": error, "approvalDetails": approval},
            }
        }

    def test_revoke_requires_thumbprint(self):
        conn = self._cloud_conn()
        with self.assertRaises(ClientBadData):
            conn.revoke_cert(RevocationRequest())

    def test_revoke_rejects_ca_compromise_reason(self):
        # ca_compromise has no GraphQL enum (TPP-only in Go) -> rejected, not silently mismapped.
        conn = self._cloud_conn()
        req = RevocationRequest(thumbprint="AABB", reason=RevocationRequest.RevocationReasons.ca_compromise)
        with self.assertRaises(ClientBadData):
            conn.revoke_cert(req)

    def test_revoke_reason_mapping(self):
        conn = self._cloud_conn()
        cases = {
            RevocationRequest.RevocationReasons.NoReason: "UNSPECIFIED",
            RevocationRequest.RevocationReasons.key_compromise: "KEY_COMPROMISE",
            RevocationRequest.RevocationReasons.affiliation_changed: "AFFILIATION_CHANGED",
            RevocationRequest.RevocationReasons.superseded: "SUPERSEDED",
            RevocationRequest.RevocationReasons.cessation_of_operation: "CESSATION_OF_OPERATION",
        }
        for reason, enum_name in cases.items():
            with mock.patch.object(conn, '_graphql', return_value=self._revoke_data()) as gql:
                conn.revoke_cert(RevocationRequest(thumbprint="aabb", reason=reason, comments=""))
            variables = gql.call_args[0][1]
            self.assertEqual(variables["revocationReason"], enum_name)
            # all four variable keys are always present; nullable ones are None when unset.
            self.assertEqual(set(variables), {"fingerprint", "certificateAuthorityAccountId",
                                              "revocationReason", "revocationComment"})
            self.assertEqual(variables["fingerprint"], "AABB")  # normalized to uppercase
            self.assertIsNone(variables["certificateAuthorityAccountId"])
            self.assertIsNone(variables["revocationComment"])

    def test_revoke_success_returns_result(self):
        conn = self._cloud_conn()
        with mock.patch.object(conn, '_graphql', return_value=self._revoke_data(status="SUBMITTED")):
            result = conn.revoke_cert(RevocationRequest(thumbprint="aabb"))
        self.assertEqual(result["id"], "cid")
        self.assertEqual(result["thumbprint"], "AABB")
        self.assertEqual(result["status"], "SUBMITTED")
        self.assertEqual(result["serial"], "01")
        self.assertIsNone(result["rejection_reason"])

    def test_revoke_surfaces_revocation_error(self):
        conn = self._cloud_conn()
        data = self._revoke_data(status=None, error={"message": "boom", "code": 7, "arguments": ["x"]})
        with mock.patch.object(conn, '_graphql', return_value=data):
            with self.assertRaises(CertificateRevokeError):
                conn.revoke_cert(RevocationRequest(thumbprint="aabb"))

    def test_revoke_failed_status(self):
        conn = self._cloud_conn()
        with mock.patch.object(conn, '_graphql', return_value=self._revoke_data(status="FAILED")):
            with self.assertRaises(CertificateRevokeError):
                conn.revoke_cert(RevocationRequest(thumbprint="aabb"))

    def test_revoke_ca_account_not_found(self):
        # A supplied CA-account name not returned by ListCAAccounts is a caller/input error:
        # plain VenafiError, NOT CertificateRevokeError (reserved for backend/transport failures).
        conn = self._cloud_conn()
        req = RevocationRequest(thumbprint="aabb", ca_account_name="missing")
        with mock.patch.object(conn, '_graphql',
                               return_value={"certificateAuthorityAccounts": {"nodes": []}}):
            with self.assertRaises(VenafiError) as ctx:
                conn.revoke_cert(req)
        self.assertNotIsInstance(ctx.exception, CertificateRevokeError)

    def test_list_ca_accounts_failure(self):
        # A transport failure of the ListCAAccounts call surfaces as CertificateRevokeError
        # (distinct from the name-not-found VenafiError above).
        conn = self._cloud_conn()
        req = RevocationRequest(thumbprint="aabb", ca_account_name="acme")
        with mock.patch.object(conn, '_post', side_effect=VenafiConnectionError("boom")):
            with self.assertRaises(CertificateRevokeError):
                conn.revoke_cert(req)

    def test_graphql_raises_on_top_level_errors(self):
        conn = self._cloud_conn()
        with mock.patch.object(conn, '_post', return_value=(200, {"errors": [{"message": "bad"}]})):
            with self.assertRaises(CertificateRevokeError):
                conn._graphql("query {}", {}, "Op")

    def test_graphql_raises_on_transport_error(self):
        # Non-200/non-allowed statuses become VenafiConnectionError INSIDE process_server_response
        # (before _graphql sees them); _graphql rewraps to CertificateRevokeError. Mock _post to
        # RAISE (not return a tuple) to prove that path.
        conn = self._cloud_conn()
        with mock.patch.object(conn, '_post', side_effect=VenafiConnectionError("500")):
            with self.assertRaises(CertificateRevokeError):
                conn._graphql("query {}", {}, "Op")

    def test_graphql_raises_on_conflict(self):
        # 409 is the one non-2xx status process_server_response RETURNS (not raises), so _graphql
        # must handle it explicitly.
        conn = self._cloud_conn()
        with mock.patch.object(conn, '_post', return_value=(HTTPStatus.CONFLICT, {"x": 1})):
            with self.assertRaises(CertificateRevokeError):
                conn._graphql("query {}", {}, "Op")

    def test_cloud_revoke_post_boundary(self):
        # Exercises the real _graphql -> _post -> process_server_response path for Cloud: asserts
        # the graphql URL, the tppl-api-key header, and the {operationName, query, variables} body.
        conn = self._cloud_conn()
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.headers = {'content-type': 'application/json'}
        fake_resp.json.return_value = {"data": self._revoke_data()}
        with mock.patch('vcert.connection_cloud.requests.post', return_value=fake_resp) as post:
            conn.revoke_cert(RevocationRequest(thumbprint="aabb"))
        args, kwargs = post.call_args
        self.assertEqual(args[0], "https://api.venafi.cloud/graphql")
        self.assertEqual(kwargs['headers']['tppl-api-key'], "apikey")
        body = kwargs['json']
        self.assertEqual(body['operationName'], "RevokeCertificateRequest")
        self.assertIn("revokeCertificate", body['query'])
        self.assertEqual(set(body['variables']), {"fingerprint", "certificateAuthorityAccountId",
                                                  "revocationReason", "revocationComment"})
        self.assertEqual(body['variables']['fingerprint'], "AABB")

    def test_ngts_revoke_post_boundary(self):
        # The same path on NGTS proves inheritance + Bearer/strata transport with no override.
        conn = self._ngts_conn(access_token='t', token_url=None)
        fake_resp = mock.MagicMock()
        fake_resp.status_code = 200
        fake_resp.headers = {'content-type': 'application/json'}
        fake_resp.json.return_value = {"data": self._revoke_data()}
        with mock.patch('vcert.connection_ngts.requests.post', return_value=fake_resp) as post:
            conn.revoke_cert(RevocationRequest(thumbprint="aabb"))
        args, kwargs = post.call_args
        self.assertEqual(args[0], "https://api.strata.paloaltonetworks.com/ngts/graphql")
        self.assertEqual(kwargs['headers']['Authorization'], "Bearer t")
        self.assertEqual(kwargs['json']['operationName'], "RevokeCertificateRequest")


# -- Edge encryption keys (offline) -----------------------------------------------------------------
#
# The key passphrase of a service generated private key is encrypted for the VSatellite that owns the
# edge encryption key: a NaCl sealed box for ED25519 keys, HPKE (RFC 9180) for VSAT_HPKE keys.

_TEST_COMPANY_ID = "5c8f6a1e-2b3d-11ee-8000-000000000001"
_P384_ENC_LENGTH = 97

# Official HPKE test vectors, base mode (mode 0), KDF HKDF-SHA512 (0x0003), AEAD AES-256-GCM (0x0002), for
# DHKEM(P-256, HKDF-SHA256) (0x0010) and DHKEM(P-521, HKDF-SHA512) (0x0012). The file has no vector for
# DHKEM(P-384) (0x0011); the P-384 suite is checked against cryptography's HPKE and the vcert (Go) fix below.
# Source: https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json
_HPKE_OFFICIAL_VECTORS = [
    {
        'kem_id': 0x0010,
        'info': "4f6465206f6e2061204772656369616e2055726e",
        'skEm': "109449871ed61c0fdd8cecdc56be12fd6f946e13c5c7a863903c592e022904cc",
        'skRm': "9648e8711e9b6cb12dc19abf9da350cf61c3669c017b1db17bb36913b54a051d",
        'pkRm': "0400f209b1bf3b35b405d750ef577d0b2dc81784005d1c67ff4f6d2860d7640ca379e22ac7fa105d94bc195758f4dfc0b8"
                "2252098a8350c1bfeda8275ce4dd4262",
        'enc': "0404dc39344526dbfa728afba96986d575811b5af199c11f821a0e603a4d191b25544a402f25364964b2c129cb417b3c1"
               "dab4dfc0854f3084e843f731654392726",
        'shared_secret': "fcc960a01d9bc0f30605eb29cbd3f9c2b9dab0c7083e88bb266fb17951876376",
        'key': "490666b45bd4aece6eaab989af2e1eb1800ca326955db2be0ce31343c72efc76",
        'base_nonce': "ad23d477d0f9ec0c12282360",
        'aad': "436f756e742d30",
        'pt': "4265617574792069732074727574682c20747275746820626561757479",
        'ct': "949f58e87c39b3f55390b6a970de27dfac44aadc2fbc9d623dcde1a08b628c83ad07dbbee6aede7fcfbf955670",
    },
    {
        'kem_id': 0x0012,
        'info': "4f6465206f6e2061204772656369616e2055726e",
        'skEm': "014784c692da35df6ecde98ee43ac425dbdd0969c0c72b42f2e708ab9d535415a8569bdacfcc0a114c85b8e3f26acf4d68"
                "115f8c91a66178cdbd03b7bcc5291e374b",
        'skRm': "01462680369ae375e4b3791070a7458ed527842f6a98a79ff5e0d4cbde83c27196a3916956655523a6a2556a7af62c5cad"
                "abe2ef9da3760bb21e005202f7b2462847",
        'pkRm': "0401b45498c1714e2dce167d3caf162e45e0642afc7ed435df7902ccae0e84ba0f7d373f646b7738bbbdca11ed91bdeae3"
                "cdcba3301f2457be452f271fa6837580e661012af49583a62e48d44bed350c7118c0d8dc861c238c72a2bda17f64704f"
                "464b57338e7f40b60959480c0e58e6559b190d81663ed816e523b6b6a418f66d2451ec64",
        'enc': "040138b385ca16bb0d5fa0c0665fbbd7e69e3ee29f63991d3e9b5fa740aab8900aaeed46ed73a49055758425a0ce36507c"
               "54b29cc5b85a5cee6bae0cf1c21f2731ece2013dc3fb7c8d21654bb161b463962ca19e8c654ff24c94dd2898de12051f1e"
               "d0692237fb02b2f8d1dc1c73e9b366b529eb436e98a996ee522aef863dd5739d2f29b0",
        'shared_secret': "776ab421302f6eff7d7cb5cb1adaea0cd50872c71c2d63c30c4f1d5e43653336fef33b103c67e7a98add2d3b66e2fd"
                         "a95b5b2a667aa9dac7e59cc1d46d30e818",
        'key': "751e346ce8f0ddb2305c8a2a85c70d5cf559c53093656be636b9406d4d7d1b70",
        'base_nonce': "55ff7a7d739c69f44b25447b",
        'aad': "436f756e742d30",
        'pt': "4265617574792069732074727574682c20747275746820626561757479",
        'ct': "170f8beddfe949b75ef9c387e201baf4132fa7374593dfafa90768788b7b2b200aafcc6d80ea4c795a7c5b841a",
    },
]

# A VSAT_HPKE value produced by the vcert (Go) fix, util.EncryptForEdgeKey from vcert commit 9b77e16, for a
# P-384 key pair generated for this fixture only (it protects nothing). It was made once with a small Go
# program that generates the key pair, calls EncryptForEdgeKey(plaintext, key, "VSAT_HPKE", companyID) and
# prints the private scalar and the result.
_GO_FIXTURE_PRIVATE_KEY_HEX = ("1893bacd6bfdfce22fa7b0437005dbeb83e5390a0f68297935b6a5d34f7adfa43baf66635e911c0591b3a5"
                               "10d8f2d38d")
_GO_FIXTURE_COMPANY_ID = "5c8f6a1e-2b3d-11ee-8000-000000000001"
_GO_FIXTURE_PLAINTEXT = b"go-fixture-key-passphrase"
_GO_FIXTURE_CIPHERTEXT_B64 = ("BLlOzjbUs1CbLicyDeWH83uMRA98dPzKs2YnFICqSURTWEqEADdpvLgIHXi4s0Gyy8aO55u6JqP6iSDep3Oyh"
                              "ycVVWjrz3MnqUfXxaHY+KsyucwxYCPpnUIvophS/2SCNnwcloF21A5mX8fngp0HoWe2t4vKAcMy0HBFBeOnku3o"
                              "F8AOm2ywF3Xs")

# Test-side HPKE receiver (RFC 9180 base mode, HKDF-SHA512, AES-256-GCM), written separately from the SDK's
# sender: HKDF is done with HMAC directly. The official vectors check it (test_hpke_official_vectors_...).
_TEST_DHKEMS = {  # kem_id: (curve, hash of the DHKEM's HKDF, Nsecret)
    0x0010: (ec.SECP256R1, hashes.SHA256, 32),
    0x0011: (ec.SECP384R1, hashes.SHA384, 48),
    0x0012: (ec.SECP521R1, hashes.SHA512, 64),
}
_TEST_KDF_ID = 0x0003
_TEST_AEAD_ID = 0x0002


def _test_hmac(hash_cls, key, data):
    h = hmac.HMAC(key, hash_cls())
    h.update(data)
    return h.finalize()


def _test_labeled_extract(hash_cls, suite_id, salt, label, ikm):
    return _test_hmac(hash_cls, salt, b"HPKE-v1" + suite_id + label + ikm)


def _test_labeled_expand(hash_cls, suite_id, prk, label, info, length):
    labeled_info = length.to_bytes(2, 'big') + b"HPKE-v1" + suite_id + label + info
    output, block, counter = b"", b"", 1
    while len(output) < length:
        block = _test_hmac(hash_cls, prk, block + labeled_info + bytes([counter]))
        output += block
        counter += 1
    return output[:length]


def _hpke_receiver_secrets(kem_id, private_key, enc, info):
    """DHKEM Decap and the base-mode KeySchedule: returns (shared_secret, key, base_nonce)."""
    curve, kem_hash, secret_length = _TEST_DHKEMS[kem_id]
    kem_suite_id = b"KEM" + kem_id.to_bytes(2, 'big')
    ephemeral_public_key = ec.EllipticCurvePublicKey.from_encoded_point(curve(), enc)
    dh = private_key.exchange(ec.ECDH(), ephemeral_public_key)
    pk_rm = private_key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    eae_prk = _test_labeled_extract(kem_hash, kem_suite_id, b"", b"eae_prk", dh)
    shared_secret = _test_labeled_expand(kem_hash, kem_suite_id, eae_prk, b"shared_secret", enc + pk_rm,
                                         secret_length)

    suite_id = (b"HPKE" + kem_id.to_bytes(2, 'big') + _TEST_KDF_ID.to_bytes(2, 'big')
                + _TEST_AEAD_ID.to_bytes(2, 'big'))
    psk_id_hash = _test_labeled_extract(hashes.SHA512, suite_id, b"", b"psk_id_hash", b"")
    info_hash = _test_labeled_extract(hashes.SHA512, suite_id, b"", b"info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = _test_labeled_extract(hashes.SHA512, suite_id, shared_secret, b"secret", b"")
    key = _test_labeled_expand(hashes.SHA512, suite_id, secret, b"key", context, 32)
    base_nonce = _test_labeled_expand(hashes.SHA512, suite_id, secret, b"base_nonce", context, 12)
    return shared_secret, key, base_nonce


def _hpke_base_open(private_key, enc, info, aad, ciphertext, kem_id=0x0011):
    """Opens the first message of an HPKE base-mode context (sequence 0). Raises InvalidTag on failure."""
    _, key, base_nonce = _hpke_receiver_secrets(kem_id, private_key, enc, info)
    return AESGCM(key).decrypt(base_nonce, ciphertext, aad)


def _open_vsat_hpke(private_key, value_b64, company_id):
    """Decrypts a VSAT_HPKE value the way a VSatellite does: base64(enc || ciphertext), company ID as info and aad."""
    raw = base64.b64decode(value_b64)
    info = company_id.encode('utf-8')
    return _hpke_base_open(private_key, raw[:_P384_ENC_LENGTH], info, info, raw[_P384_ENC_LENGTH:])


def _open_sealed_box(private_key, value_b64):
    return SealedBox(private_key).decrypt(base64.b64decode(value_b64))


def _b64(data):
    return base64.b64encode(data).decode('utf-8')


def _uncompressed_public_bytes(private_key):
    return private_key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def _ed25519_edge_key_response(nacl_private_key, algorithm="ED25519"):
    response = {'key': _b64(bytes(nacl_private_key.public_key)), 'companyId': _TEST_COMPANY_ID}
    if algorithm is not None:
        response['keyAlgorithm'] = algorithm
    return response


def _vsat_hpke_edge_key_response(p384_private_key, company_id=_TEST_COMPANY_ID):
    return {'key': _b64(_uncompressed_public_bytes(p384_private_key)), 'keyAlgorithm': "VSAT_HPKE",
            'companyId': company_id}


class TestEdgeEncryption(unittest.TestCase):

    # -- ED25519: NaCl sealed box ---------------------------------------------------------------------

    def test_ed25519_roundtrip(self):
        private_key = PrivateKey.generate()
        edge_key = EdgeEncryptionKey(_ed25519_edge_key_response(private_key))

        value = encrypt_for_edge_key(b"s3cret", edge_key)

        self.assertEqual(_open_sealed_box(private_key, value), b"s3cret")

    def test_missing_algorithm_uses_nacl(self):
        private_key = PrivateKey.generate()

        # All three fields of the response are read.
        full = EdgeEncryptionKey(_ed25519_edge_key_response(private_key))
        self.assertEqual(full.key, _b64(bytes(private_key.public_key)))
        self.assertEqual(full.key_algorithm, "ED25519")
        self.assertEqual(full.company_id, _TEST_COMPANY_ID)

        # Older responses have no keyAlgorithm (or an empty one); those keys are ED25519.
        for response in (_ed25519_edge_key_response(private_key, algorithm=None),
                         _ed25519_edge_key_response(private_key, algorithm="")):
            edge_key = EdgeEncryptionKey(response)
            value = encrypt_for_edge_key(b"s3cret", edge_key)
            self.assertEqual(_open_sealed_box(private_key, value), b"s3cret")

    # -- VSAT_HPKE: HPKE with the company ID as info and additional data ------------------------------

    def test_vsat_hpke_roundtrip(self):
        private_key = ec.generate_private_key(ec.SECP384R1())
        edge_key = EdgeEncryptionKey(_vsat_hpke_edge_key_response(private_key))

        value = encrypt_for_edge_key(b"s3cret", edge_key)

        raw = base64.b64decode(value)
        self.assertEqual(raw[0], 0x04)  # enc is an uncompressed P-384 point
        self.assertEqual(len(raw), _P384_ENC_LENGTH + len(b"s3cret") + 16)  # enc || ciphertext || tag
        self.assertEqual(_open_vsat_hpke(private_key, value, _TEST_COMPANY_ID), b"s3cret")

    def test_vsat_hpke_wrong_company_fails(self):
        private_key = ec.generate_private_key(ec.SECP384R1())
        edge_key = EdgeEncryptionKey(_vsat_hpke_edge_key_response(private_key))

        value = encrypt_for_edge_key(b"s3cret", edge_key)

        with self.assertRaises(InvalidTag):
            _open_vsat_hpke(private_key, value, "another-company")

    def test_empty_passphrase_both_algorithms(self):
        nacl_private_key = PrivateKey.generate()
        ed25519_value = encrypt_for_edge_key(b"", EdgeEncryptionKey(_ed25519_edge_key_response(nacl_private_key)))
        self.assertEqual(_open_sealed_box(nacl_private_key, ed25519_value), b"")

        p384_private_key = ec.generate_private_key(ec.SECP384R1())
        hpke_value = encrypt_for_edge_key(b"", EdgeEncryptionKey(_vsat_hpke_edge_key_response(p384_private_key)))
        self.assertEqual(_open_vsat_hpke(p384_private_key, hpke_value, _TEST_COMPANY_ID), b"")

    def test_vsat_hpke_fresh_ephemeral_key_per_encryption(self):
        # Each encryption must use a fresh one-time key: reusing it would reuse the AES-GCM key and nonce.
        private_key = ec.generate_private_key(ec.SECP384R1())
        edge_key = EdgeEncryptionKey(_vsat_hpke_edge_key_response(private_key))
        info = _TEST_COMPANY_ID.encode('utf-8')

        first = encrypt_for_edge_key(b"s3cret", edge_key)
        second = encrypt_for_edge_key(b"s3cret", edge_key)

        self.assertNotEqual(first, second)
        first_raw, second_raw = base64.b64decode(first), base64.b64decode(second)
        first_enc, second_enc = first_raw[:_P384_ENC_LENGTH], second_raw[:_P384_ENC_LENGTH]
        self.assertEqual(len(first_enc), _P384_ENC_LENGTH)
        self.assertEqual(len(second_enc), _P384_ENC_LENGTH)
        self.assertNotEqual(first_enc, second_enc)
        for enc, raw in ((first_enc, first_raw), (second_enc, second_raw)):
            self.assertEqual(_hpke_base_open(private_key, enc, info, info, raw[_P384_ENC_LENGTH:]), b"s3cret")

    # -- HPKE correctness -----------------------------------------------------------------------------

    def test_hpke_official_vectors_p256_p521_sha512_aes256gcm(self):
        for v in _HPKE_OFFICIAL_VECTORS:
            with self.subTest(kem_id=hex(v['kem_id'])):
                curve, kem_hash, secret_length = _TEST_DHKEMS[v['kem_id']]
                suite = _HpkeSuite(kem_id=v['kem_id'], curve=curve, kem_hash=kem_hash,
                                   kem_secret_length=secret_length, kdf_id=0x0003, kdf_hash=hashes.SHA512,
                                   aead_id=0x0002, key_length=32, nonce_length=12)
                ephemeral_key = ec.derive_private_key(int(v['skEm'], 16), curve())
                recipient_key = ec.derive_private_key(int(v['skRm'], 16), curve())
                recipient_public_key = ec.EllipticCurvePublicKey.from_encoded_point(curve(),
                                                                                    bytes.fromhex(v['pkRm']))
                self.assertEqual(_uncompressed_public_bytes(recipient_key).hex(), v['pkRm'])

                # The SDK's sender reproduces enc and the first ciphertext byte for byte.
                enc, ct = _hpke_base_seal(suite, recipient_public_key, bytes.fromhex(v['info']),
                                          bytes.fromhex(v['aad']), bytes.fromhex(v['pt']),
                                          ephemeral_private_key=ephemeral_key)
                self.assertEqual(enc.hex(), v['enc'])
                self.assertEqual(ct.hex(), v['ct'])

                # The test-side receiver derives the same secrets and opens the vector's ciphertext.
                shared_secret, key, base_nonce = _hpke_receiver_secrets(v['kem_id'], recipient_key,
                                                                        bytes.fromhex(v['enc']),
                                                                        bytes.fromhex(v['info']))
                self.assertEqual(shared_secret.hex(), v['shared_secret'])
                self.assertEqual(key.hex(), v['key'])
                self.assertEqual(base_nonce.hex(), v['base_nonce'])
                self.assertEqual(_hpke_base_open(recipient_key, bytes.fromhex(v['enc']), bytes.fromhex(v['info']),
                                                 bytes.fromhex(v['aad']), bytes.fromhex(v['ct']),
                                                 kem_id=v['kem_id']).hex(), v['pt'])

    def test_hpke_p384_decrypts_with_cryptography_suite(self):
        private_key = ec.generate_private_key(ec.SECP384R1())
        info = _TEST_COMPANY_ID.encode('utf-8')

        # cryptography's single-shot HPKE uses empty additional data, so seal with aad=b"" here.
        enc, ct = _hpke_base_seal(_HPKE_P384_SHA512_AES256GCM, private_key.public_key(), info, b"", b"s3cret")

        suite = hpke.Suite(hpke.KEM.P384, hpke.KDF.HKDF_SHA512, hpke.AEAD.AES_256_GCM)
        self.assertEqual(suite.decrypt(enc + ct, private_key, info=info), b"s3cret")

    def test_hpke_go_fixture_decrypts(self):
        private_key = ec.derive_private_key(int(_GO_FIXTURE_PRIVATE_KEY_HEX, 16), ec.SECP384R1())

        plaintext = _open_vsat_hpke(private_key, _GO_FIXTURE_CIPHERTEXT_B64, _GO_FIXTURE_COMPANY_ID)

        self.assertEqual(plaintext, _GO_FIXTURE_PLAINTEXT)

    # -- Unusable edge keys ---------------------------------------------------------------------------

    def _assert_rejected(self, response, *message_parts):
        with self.assertRaises(EdgeEncryptionKeyError) as ctx:
            encrypt_for_edge_key(b"s3cret", EdgeEncryptionKey(response))
        self.assertIsInstance(ctx.exception, VenafiError)
        for part in message_parts:
            self.assertIn(part, str(ctx.exception))

    def test_unknown_algorithm_rejected(self):
        response = {'key': _b64(bytes(32)), 'keyAlgorithm': "RSA", 'companyId': _TEST_COMPANY_ID}
        self._assert_rejected(response, "unsupported VSatellite encryption key algorithm", "RSA")

    def test_ed25519_wrong_size_rejected(self):
        p384_key = ec.generate_private_key(ec.SECP384R1())
        response = {'key': _b64(_uncompressed_public_bytes(p384_key)), 'keyAlgorithm': "ED25519"}
        self._assert_rejected(response, "has 97 bytes, ED25519 needs 32")

    def test_vsat_hpke_wrong_size_rejected(self):
        response = {'key': _b64(bytes(PrivateKey.generate().public_key)), 'keyAlgorithm': "VSAT_HPKE",
                    'companyId': _TEST_COMPANY_ID}
        self._assert_rejected(response, "has 32 bytes, VSAT_HPKE needs 97")

    def test_vsat_hpke_missing_company_rejected(self):
        p384_key = ec.generate_private_key(ec.SECP384R1())
        for company_id in (None, ""):
            with self.subTest(company_id=company_id):
                response = _vsat_hpke_edge_key_response(p384_key, company_id=company_id)
                self._assert_rejected(response, "has no company ID", "VSAT_HPKE")
        response = _vsat_hpke_edge_key_response(p384_key)
        del response['companyId']
        self._assert_rejected(response, "has no company ID", "VSAT_HPKE")

    def test_vsat_hpke_invalid_point_rejected(self):
        not_on_curve = b"\x04" + bytes(_P384_ENC_LENGTH - 1)
        response = {'key': _b64(not_on_curve), 'keyAlgorithm': "VSAT_HPKE", 'companyId': _TEST_COMPANY_ID}
        self._assert_rejected(response, "invalid VSAT_HPKE VSatellite encryption key")

    def test_invalid_base64_rejected(self):
        response = {'key': "not base64!", 'keyAlgorithm': "ED25519"}
        self._assert_rejected(response, "failed to decode the VSatellite encryption key")

    # -- retrieve_cert on CM SaaS and NGTS (mocked HTTP) ----------------------------------------------

    @staticmethod
    def _connections():
        return [
            ("CloudConnection", TestLocalMethods._cloud_conn()),
            ("NGTSConnection", TestLocalMethods._ngts_conn(access_token='t', token_url=None)),
        ]

    @staticmethod
    def _service_request(key_password="s3cret"):
        req = CertificateRequest(common_name="x.example.com", csr_origin=CSR_ORIGIN_SERVICE)
        req.id = "req-1"
        req.key_password = key_password
        return req

    @staticmethod
    def _fake_get(cert_details, edge_key_response=None):
        """A _get that answers the retrieve_cert calls for request req-1 / certificate cert-1 / dekHash dek-1."""
        calls = []
        responses = {
            URLS.CERTIFICATE_STATUS.format("req-1"): {'status': "ISSUED", 'certificateIds': ["cert-1"],
                                                      'subjectDN': "CN=x.example.com"},
            URLS.CERTIFICATE_BY_ID.format("cert-1"): cert_details,
        }
        if edge_key_response is not None:
            responses[URLS.DEK_PUBLIC_KEY.format("dek-1")] = edge_key_response

        def fake_get(url, params=None):
            calls.append(url)
            if url in responses:
                return HTTPStatus.OK, responses[url]
            if url.startswith(URLS.CERTIFICATE_RETRIEVE.format("cert-1")):
                return HTTPStatus.OK, pkcs12_plain_cert
            raise AssertionError(f"unexpected GET {url}")

        return fake_get, calls

    def _retrieve(self, conn, req, cert_details, edge_key_response=None):
        """Runs retrieve_cert with mocked HTTP; returns (result, the GET URLs, the _post mock)."""
        fake_get, calls = self._fake_get(cert_details, edge_key_response)
        with mock.patch.object(conn, '_get', side_effect=fake_get), \
                mock.patch.object(conn, '_post', return_value=(HTTPStatus.OK, b'zipdata')) as post, \
                mock.patch('vcert.connection_cloud.zip_to_pem', return_value=("CERT", ["CHAIN"], "KEY")):
            result = conn.retrieve_cert(req)
        return result, calls, post

    def test_retrieve_cert_cloud_and_ngts_both_algorithms(self):
        # Regression: a VSAT_HPKE edge key made retrieval fail with
        # "The public key must be exactly 32 bytes long".
        for conn_name, conn in self._connections():
            nacl_private_key = PrivateKey.generate()
            p384_private_key = ec.generate_private_key(ec.SECP384R1())
            cases = [
                ("ED25519", _ed25519_edge_key_response(nacl_private_key),
                 lambda value, key=nacl_private_key: _open_sealed_box(key, value)),
                ("VSAT_HPKE", _vsat_hpke_edge_key_response(p384_private_key),
                 lambda value, key=p384_private_key: _open_vsat_hpke(key, value, _TEST_COMPANY_ID)),
            ]
            for algorithm, edge_key_response, open_value in cases:
                with self.subTest(connection=conn_name, algorithm=algorithm):
                    result, calls, post = self._retrieve(conn, self._service_request(), {'dekHash': "dek-1"},
                                                         edge_key_response)

                    self.assertIn(URLS.DEK_PUBLIC_KEY.format("dek-1"), calls)
                    post.assert_called_once()
                    self.assertEqual(post.call_args[0][0], URLS.CERTIFICATE_KEYSTORE_BY_ID.format("cert-1"))
                    sent = post.call_args[1]['data']['encryptedPrivateKeyPassphrase']
                    self.assertEqual(open_value(sent), b"s3cret")
                    self.assertIsInstance(result, Certificate)
                    self.assertEqual((result.cert, result.chain, result.key), ("CERT", ["CHAIN"], "KEY"))

    def test_retrieve_cert_bad_edge_key_sends_nothing(self):
        bad_key = {'key': _b64(bytes(PrivateKey.generate().public_key)), 'keyAlgorithm': "VSAT_HPKE",
                   'companyId': _TEST_COMPANY_ID}
        for conn_name, conn in self._connections():
            with self.subTest(connection=conn_name):
                fake_get, calls = self._fake_get({'dekHash': "dek-1"}, bad_key)
                with mock.patch.object(conn, '_get', side_effect=fake_get), \
                        mock.patch.object(conn, '_post') as post:
                    with self.assertRaises(EdgeEncryptionKeyError) as ctx:
                        conn.retrieve_cert(self._service_request())
                self.assertIsInstance(ctx.exception, VenafiError)
                self.assertIn("has 32 bytes, VSAT_HPKE needs 97", str(ctx.exception))
                post.assert_not_called()  # no keystore request

    def test_retrieve_cert_missing_edge_key_rejected(self):
        # Like the vcert (Go) fix: a certificate with a dekHash has a service generated private key, so an
        # edge key response without a usable key fails instead of returning the certificate without its key.
        for conn_name, conn in self._connections():
            for edge_key_response in ({'keyAlgorithm': "ED25519", 'companyId': _TEST_COMPANY_ID},
                                      {'key': "", 'keyAlgorithm': "ED25519", 'companyId': _TEST_COMPANY_ID}):
                with self.subTest(connection=conn_name, key=edge_key_response.get('key')):
                    fake_get, calls = self._fake_get({'dekHash': "dek-1"}, edge_key_response)
                    with mock.patch.object(conn, '_get', side_effect=fake_get), \
                            mock.patch.object(conn, '_post') as post:
                        with self.assertRaises(EdgeEncryptionKeyError) as ctx:
                            conn.retrieve_cert(self._service_request())
                    self.assertIn("has 0 bytes, ED25519 needs 32", str(ctx.exception))
                    post.assert_not_called()  # no keystore request
                    self.assertFalse(any(url.startswith(URLS.CERTIFICATE_RETRIEVE.format("cert-1"))
                                         for url in calls))  # no PEM download

    def test_retrieve_cert_without_dek_hash_unchanged(self):
        for conn_name, conn in self._connections():
            with self.subTest(connection=conn_name):
                req = CertificateRequest(common_name="x.example.com")
                req.id = "req-1"
                result, calls, post = self._retrieve(conn, req, {'id': "cert-1"})

                self.assertFalse(any("edgeencryptionkeys" in url for url in calls))  # no edge key request
                self.assertTrue(any(url.startswith(URLS.CERTIFICATE_RETRIEVE.format("cert-1")) for url in calls))
                post.assert_not_called()
                self.assertEqual(result.cert, pkcs12_plain_cert)
